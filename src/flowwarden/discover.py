"""Find MCP servers configured on this computer that do not go through FlowWarden ("shadow" servers).

Reads known config files only. It never starts a server and never prints a secret.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .dlp import find_sensitive, is_secret

SENSITIVE_NAME = re.compile(r"(?i)token|secret|password|passwd|api_?key|credential|authorization")
PLACEHOLDER = re.compile(r"\$\{[^}]+\}|\$\w+|%\w+%")
SHELLS = {"sh", "bash", "zsh", "cmd", "powershell", "pwsh"}


def known_locations(home: Path, project: Path) -> list[tuple[str, Path]]:
    appdata = Path(os.environ.get("APPDATA", home / "AppData/Roaming"))
    mac = home / "Library/Application Support"
    # Newer Windows versions of Claude Desktop keep the file one folder deeper, under a name that varies
    local = Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local"))
    newer = sorted((local / "Claude-Data").glob("*/claude_desktop_config.json"))
    return [
        *(("Claude Desktop", path) for path in newer),
        ("Claude Desktop", appdata / "Claude/claude_desktop_config.json"),
        ("Claude Desktop", mac / "Claude/claude_desktop_config.json"),
        ("Claude Desktop", home / ".config/Claude/claude_desktop_config.json"),
        ("Claude Code", home / ".claude.json"),
        ("Claude Code (project)", project / ".mcp.json"),
        ("Cursor", home / ".cursor/mcp.json"),
        ("Cursor (project)", project / ".cursor/mcp.json"),
        ("VS Code", appdata / "Code/User/mcp.json"),
        ("VS Code", mac / "Code/User/mcp.json"),
        ("VS Code", home / ".config/Code/User/mcp.json"),
        ("VS Code (project)", project / ".vscode/mcp.json"),
        ("Windsurf", home / ".codeium/windsurf/mcp_config.json"),
        ("Gemini CLI", home / ".gemini/settings.json"),
    ]


def _without_comments(text: str) -> str:
    """VS Code allows comments and trailing commas. Strings are matched first so urls survive."""
    text = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m[1] or "", text, flags=re.S)
    return re.sub(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])', lambda m: m[1] or "", text)


def _servers(data: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    if not isinstance(data, dict):
        return
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            yield from ((n, s) for n, s in data[key].items() if isinstance(s, dict))
    if isinstance(data.get("projects"), dict):  # Claude Code keeps per-project servers here
        for project in data["projects"].values():
            yield from _servers(project)


def assess(server: dict[str, Any]) -> list[tuple[str, str]]:
    """Return (severity, problem) pairs for one configured server."""
    issues = []
    command = re.split(r"[/\\]", str(server.get("command") or ""))[-1].lower()
    command = re.sub(r"\.(?:exe|cmd|bat)$", "", command)
    args = [str(a) for a in server.get("args") or []]
    url = str(server.get("url") or server.get("serverUrl") or "")
    if command == "flowwarden" or "flowwarden" in args[:2]:
        return []
    issues.append(("medium", "does not go through FlowWarden"))

    values = {**(server.get("env") or {}), **(server.get("headers") or {})}
    exposed = [name for name, value in values.items() if value and not PLACEHOLDER.search(str(value))
               and (SENSITIVE_NAME.search(name) or any(map(is_secret, find_sensitive(str(value)))))]
    if exposed:
        issues.append(("high", f"plain-text credential in {', '.join(sorted(exposed))}"))
    if any(is_secret(kind) for arg in [*args, url] for kind in find_sensitive(arg)):
        issues.append(("high", "plain-text credential in the arguments or url"))

    if command in ("npx", "uvx", "bunx", "pnpx"):
        package = next((a for a in args if not a.startswith("-")), "")
        if not re.search(r".(?:@|==)v?\d+\.\d+", package):
            issues.append(("high", f"runs {package or 'a package'} without a fixed version"))
    if command in ("docker", "podman") and not any("@sha256:" in a for a in args):
        issues.append(("medium", "container image is not fixed to a digest"))
    if command in SHELLS:
        issues.append(("medium", "started through a shell"))
    if url:
        parts = urlsplit(url)
        if parts.scheme != "https" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
            issues.append(("high", "remote server without https"))
    return issues


def discover(home: Path, project: Path) -> list[dict[str, Any]]:
    results = []
    for app, path in known_locations(home, project):
        if not path.is_file():
            continue
        try:
            data = json.loads(_without_comments(path.read_text(encoding="utf-8-sig")))
        except (OSError, ValueError):
            results.append({"app": app, "file": str(path), "server": "?",
                            "issues": [("medium", "config file could not be read")]})
            continue
        for name, server in _servers(data):
            results.append({"app": app, "file": str(path), "server": name, "issues": assess(server)})
    return results
