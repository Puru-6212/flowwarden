"""Find credentials and personal data in tool traffic.

Patterns catch accidents and lazy attackers. They cannot catch a determined one who re-encodes data,
which is why flow control, not this module, is the main defence against exfiltration.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable
from typing import Any

SECRETS = {
    "aws-key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"),
    "slack-token": re.compile(r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
    "google-api-key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    "llm-api-key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    "private-key": re.compile(
        r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----(?:[^-]{0,20000}-----END [A-Z ]{0,30}PRIVATE KEY-----)?"),
    "password": re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|client[_-]?secret)[\"']?\s{0,3}[:=]\s{0,3}"
                           r"[\"']?[^\s\"',;<>${}]{8,200}"),
}
PERSONAL = {
    "payment-card": re.compile(r"(?<![\d.])\d(?:[ -]?\d){12,18}(?![\d.])"),
    "aadhaar": re.compile(r"(?<![\d.])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\d.])"),
    "pan-india": re.compile(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b"),
}
# Zero-width characters are dropped before matching so they cannot split a secret
INVISIBLE = dict.fromkeys([0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD])
BASE64 = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")

VERHOEFF_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
              [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
              [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
              [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
VERHOEFF_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
              [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
              [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, char in enumerate(reversed(digits)):
        value = int(char) * (2 if i % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


def verhoeff_ok(digits: str) -> bool:
    check = 0
    for i, char in enumerate(reversed(digits)):
        check = VERHOEFF_D[check][VERHOEFF_P[i % 8][int(char)]]
    return check == 0


def _genuine(kind: str, text: str) -> bool:
    digits = re.sub(r"\D", "", text)
    if kind == "payment-card":
        return luhn_ok(digits) and len(set(digits)) > 1
    if kind == "aadhaar":
        return verhoeff_ok(digits)
    return True


def redact(text: str, personal: bool = True) -> tuple[str, set[str]]:
    """Return the text with sensitive values replaced, and the kinds found."""
    found: set[str] = set()
    visible = text.translate(INVISIBLE)
    # Invisible characters matter in some scripts, so keep the original text when nothing is found
    result = visible

    for kind, pattern in (SECRETS | PERSONAL if personal else SECRETS).items():
        def replace(match: re.Match[str], kind: str = kind) -> str:
            if not _genuine(kind, match[0]):
                return match[0]
            found.add(kind)
            return f"[REDACTED:{kind}]"

        result = pattern.sub(replace, result)

    def replace_encoded(match: re.Match[str]) -> str:
        decoded = _decode(match[0])
        if decoded and any(p.search(decoded) for p in SECRETS.values()):
            found.add("encoded-secret")
            return "[REDACTED:encoded-secret]"
        return match[0]

    result = BASE64.sub(replace_encoded, result)
    return (result if found else text), found


def _decode(chunk: str) -> str:
    body = chunk.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4)).decode("utf-8", "ignore")
    except (binascii.Error, ValueError):
        return ""


def find_sensitive(text: str) -> set[str]:
    return redact(text)[1]


def is_secret(kind: str) -> bool:
    return kind in SECRETS or kind == "encoded-secret"


def map_strings(value: Any, change: Callable[[str], str]) -> Any:
    """Apply a function to every string, key and number inside JSON-like data."""
    if isinstance(value, str):
        return change(value)
    if isinstance(value, dict):
        return {change(str(k)): map_strings(v, change) for k, v in value.items()}
    if isinstance(value, list):
        return [map_strings(v, change) for v in value]
    if isinstance(value, int | float) and not isinstance(value, bool):
        changed = change(str(value))
        return value if changed == str(value) else changed
    return value


def redact_data(value: Any, personal: bool = True) -> tuple[Any, set[str]]:
    found: set[str] = set()

    def change(text: str) -> str:
        clean, kinds = redact(text, personal)
        found.update(kinds)
        return clean

    return map_strings(value, change), found
