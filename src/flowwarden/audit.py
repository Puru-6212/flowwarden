"""Tamper-evident audit log: one JSON Lines file per session, ready for a SIEM to collect.

Every entry carries an HMAC over itself and the entry before it. Edits, insertions, reordering and removals
from the middle are always detected. Removing the last entries shows up as a session that never closed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .dlp import redact, redact_data
from .pins import canonical
from .rules import owasp


def load_key(state_dir: Path) -> bytes:
    """Prefer a key from the environment: a key stored beside the log protects less."""
    if value := os.environ.get("FLOWWARDEN_AUDIT_KEY"):
        if len(value) < 32:
            raise ValueError("FLOWWARDEN_AUDIT_KEY must have at least 32 characters")
        return value.encode()
    path = state_dir / "audit.key"
    state_dir.mkdir(parents=True, exist_ok=True)
    try:
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path.read_bytes().strip()
    with os.fdopen(handle, "wb") as file:
        file.write(secrets.token_hex(32).encode())
    return path.read_bytes().strip()


def _seal(key: bytes, entry: dict[str, Any]) -> str:
    return hmac.new(key, canonical(entry).encode(), hashlib.sha256).hexdigest()


class AuditLog:
    def __init__(self, state_dir: Path, key: bytes):
        folder = state_dir / "audit"
        folder.mkdir(parents=True, exist_ok=True)
        now = datetime.now(UTC)
        self.session = f"{now:%Y%m%dT%H%M%S}-{secrets.token_hex(4)}"
        self.path = folder / f"{self.session}.jsonl"
        self.key, self.seq, self.previous = key, 0, ""
        self._file = open(self.path, "x", encoding="utf-8", newline="\n")  # noqa: SIM115 (closed in close)

    def digest(self, args: Any) -> str:
        """Keyed, so low-entropy arguments cannot be guessed from the log."""
        return hmac.new(self.key, canonical(args).encode(), hashlib.sha256).hexdigest()

    def write(self, event: str, *, args: Any = None, rule: str = "", **fields: Any) -> None:
        """Raises if the entry cannot be stored. Callers must then refuse the action."""
        entry: dict[str, Any] = {"seq": self.seq, "time": datetime.now(UTC).isoformat(timespec="milliseconds"),
                                 "session": self.session, "event": event, **fields}
        if rule:
            entry |= {"rule": rule, "owasp": owasp(rule)}
        if args is not None:
            shown = canonical(redact_data(args)[0])
            entry |= {"args": redact(shown)[0][:2000], "args_hmac": self.digest(args)}
        entry["previous"] = self.previous
        entry["hmac"] = _seal(self.key, entry)
        self._file.write(canonical(entry) + "\n")
        self._file.flush()
        self.previous, self.seq = entry["hmac"], self.seq + 1

    def close(self) -> None:
        if not self._file.closed:
            self.write("session-end", entries=self.seq + 1)
            self._file.close()


def verify(path: Path, key: bytes) -> tuple[bool, str]:
    previous, closed, count = "", False, 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            entry = json.loads(line)
            seal = entry.pop("hmac")
            valid = (not closed and entry["seq"] == count and entry["previous"] == previous
                     and entry["session"] == path.stem and hmac.compare_digest(seal, _seal(key, entry)))
        except (ValueError, KeyError, TypeError, AttributeError):
            valid = False
        if not valid:
            return False, f"line {number} was changed, moved or follows a removed entry"
        previous, closed, count = seal, entry["event"] == "session-end", count + 1
    if not count:
        return False, "file is empty"
    if closed:
        return True, f"{count} entries, complete"
    return True, f"{count} entries, NOT CLOSED (still running, crashed, or last entries removed)"
