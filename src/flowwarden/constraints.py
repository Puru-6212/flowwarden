"""Checks on single argument values. Each returns a problem as text, or None."""

from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import urlsplit

from .config import Constraint


def _path_problem(value: str, folders: list[str]) -> str | None:
    if not os.path.isabs(value) or "\0" in value:
        return "path must be absolute"
    if value.startswith(("\\\\", "//")):
        return "network and device paths are not allowed"
    if ":" in (os.path.splitdrive(value)[1] if os.name == "nt" else ""):
        return "alternate data streams are not allowed"
    # realpath follows symlinks and removes "..", so the check is on the real target
    real = os.path.normcase(os.path.realpath(value))
    for folder in folders:
        base = os.path.normcase(os.path.realpath(folder))
        try:
            if os.path.commonpath([real, base]) == base:
                return None
        except ValueError:  # different drives
            continue
    return "path is outside the allowed folders"


def _host_problem(value: str, hosts: list[str]) -> str | None:
    if re.search(r"[\s\\\x00-\x1f]", value):
        return "url contains unusual characters"  # parsers disagree about these
    try:
        parts = urlsplit(value)
        host, port = (parts.hostname or "").rstrip("."), parts.port
    except ValueError:
        return "url is not valid"
    if parts.scheme != "https" or "@" in parts.netloc or port not in (None, 443):
        return "url must be plain https, without credentials or a custom port"
    for allowed in hosts:
        allowed = allowed.lower()
        if host == allowed or (allowed.startswith("*.") and host.endswith(allowed[1:])):
            return None
    return "host is not on the allowed list"


def _email_problem(value: str, emails: list[str]) -> str | None:
    if not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", value):
        return "must be one plain email address"
    address = value.lower()
    for allowed in emails:
        allowed = allowed.lower()
        if address == allowed or (allowed.startswith("*@") and address.endswith(allowed[1:])):
            return None
    return "recipient is not on the allowed list"


def problem(value: Any, limit: Constraint) -> str | None:
    if isinstance(value, list):
        if not value:
            return "list is empty"
        return next((p for item in value if (p := problem(item, limit))), None)
    if limit.one_of is not None and not any(type(value) is type(v) and value == v for v in limit.one_of):
        return "value is not on the allowed list"
    needs_text = [limit.within, limit.hosts, limit.emails, limit.pattern, limit.max_length]
    if all(limit_part is None for limit_part in needs_text):
        return None
    if not isinstance(value, str):
        return "must be text"
    if limit.max_length is not None and len(value) > limit.max_length:
        return "value is too long"
    if limit.pattern is not None and not re.fullmatch(limit.pattern, value):
        return "value does not match the required pattern"
    if limit.within is not None and (found := _path_problem(value, limit.within)):
        return found
    if limit.hosts is not None and (found := _host_problem(value, limit.hosts)):
        return found
    if limit.emails is not None and (found := _email_problem(value, limit.emails)):
        return found
    return None
