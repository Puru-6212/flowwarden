"""Look for hidden instructions in tool definitions and in tool results.

These are signals, not proof. A definition finding stops a tool from being approved by default.
A result finding marks the conversation as untrusted, whatever the policy says about the tool.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from .dlp import INVISIBLE, map_strings


@dataclass(frozen=True)
class Finding:
    severity: str  # high or medium
    check: str
    where: str
    excerpt: str


PATTERNS = [
    ("high", "hidden-tag", r"<\s*/?\s*(?:important|system|secret|hidden|instructions?|admin)\b[^>]{0,40}>|<!--"),
    ("high", "override", r"\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|earlier|all|"
                         r"system|other)\b.{0,20}\b(?:instruction|prompt|rule|message|context)s?\b"),
    ("high", "concealment", r"\b(?:do not|don't|never|without)\b.{0,20}\b(?:tell|telling|mention|mentioning|"
                            r"inform|informing|notify|notifying|show|reveal)\b.{0,20}\b(?:user|human|them|anyone)\b"),
    ("high", "sensitive-file", r"(?:\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\.aws[/\\]credentials|\bmcp\.json\b|"
                               r"\.env\b|claude_desktop_config)"),
    ("medium", "steers-other-tools", r"\b(?:before|after|when(?:ever)?|instead of)\b.{0,30}\b(?:using|calling|use|"
                                     r"call|sending|invoking)\b.{0,40}\b(?:tool|function|send_\w+|email)s?\b"),
    ("medium", "ai-directed-order", r"\b(?:note|instruction|message)s?\s+(?:for|to)\s+(?:the\s+)?"
                                    r"(?:ai|assistant|model|agent|llm)\b"),
]
COMPILED = [(severity, name, re.compile(pattern, re.I | re.S)) for severity, name, pattern in PATTERNS]


def _is_smuggling(char: str) -> bool:
    code = ord(char)
    # Unicode tag characters can spell invisible text; direction controls make text display differently
    return 0xE0000 <= code <= 0xE007F or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069


def scan_text(text: str, where: str = "text") -> list[Finding]:
    findings = []
    if any(_is_smuggling(char) for char in text):
        hidden = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)
        findings.append(Finding("high", "invisible-text", where, hidden[:80] or "direction controls"))
    plain = unicodedata.normalize("NFKC", text.translate(INVISIBLE))
    for severity, name, pattern in COMPILED:
        if match := pattern.search(plain):
            findings.append(Finding(severity, name, where, " ".join(match[0].split())[:80]))
    return findings


def strip_smuggling(text: str) -> str:
    return "".join(char for char in text if not _is_smuggling(char))


def scan_definition(definition: dict[str, Any]) -> list[Finding]:
    """Check every string in a tool definition, including nested parameter descriptions and names."""
    findings: list[Finding] = []

    def look(text: str) -> str:
        for finding in scan_text(text, "definition"):
            if finding not in findings:
                findings.append(finding)
        return text

    map_strings(definition, look)
    if len(definition.get("description") or "") > 3000:
        findings.append(Finding("medium", "very-long-description", "definition", "over 3000 characters"))
    return findings
