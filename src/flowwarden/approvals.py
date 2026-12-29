"""Human approvals, decided in a separate terminal so the model and its app cannot approve for themselves.

An approval covers one exact call: same session, tool, definition and arguments. It works once and expires.
"""

from __future__ import annotations

import getpass
import json
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

SCHEMA = """CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY, session TEXT NOT NULL, tool TEXT NOT NULL, call_hash TEXT NOT NULL,
    args TEXT NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL, expires REAL NOT NULL, decided_by TEXT)"""


class Approvals:
    def __init__(self, state_dir: Path, ttl: float = 600):
        state_dir.mkdir(parents=True, exist_ok=True)
        self.path, self.ttl = state_dir / "approvals.db", ttl
        with closing(self._connect()) as db, db:
            db.execute(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def request(self, session: str, tool: str, call_hash: str, args: Any, reason: str) -> str:
        """Return the id of a live request for this exact call, creating one if needed."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT id FROM approvals WHERE session=? AND tool=? AND call_hash=? AND expires>? "
                             "AND status!='used'", (session, tool, call_hash, time.time())).fetchone()
            if row:
                return row["id"]
            request_id = secrets.token_hex(4)
            # Escaped, so arguments cannot carry terminal control codes to the approver's screen
            db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,'pending',?,NULL)",
                       (request_id, session, tool, call_hash, json.dumps(args, ensure_ascii=True), reason,
                        time.time() + self.ttl))
            return request_id

    def status(self, request_id: str) -> str:
        with closing(self._connect()) as db:
            row = db.execute("SELECT status, expires FROM approvals WHERE id=?", (request_id,)).fetchone()
        if row is None or row["expires"] <= time.time():
            return "expired"
        return row["status"]

    def consume(self, request_id: str) -> bool:
        """Use an approval. Only one caller can ever succeed."""
        with closing(self._connect()) as db, db:
            return db.execute("UPDATE approvals SET status='used' WHERE id=? AND status='approved' AND expires>?",
                              (request_id, time.time())).rowcount == 1

    def decide(self, request_id: str, approve: bool) -> bool:
        with closing(self._connect()) as db, db:
            return db.execute("UPDATE approvals SET status=?, decided_by=? WHERE id=? AND status='pending' "
                              "AND expires>?", ("approved" if approve else "denied", getpass.getuser(),
                                                request_id, time.time())).rowcount == 1

    def decided_by(self, request_id: str) -> str:
        with closing(self._connect()) as db:
            row = db.execute("SELECT decided_by FROM approvals WHERE id=?", (request_id,)).fetchone()
        return (row and row["decided_by"]) or ""

    def pending(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM approvals WHERE status='pending' AND expires>? ORDER BY expires",
                              (time.time(),)).fetchall()
        return [dict(row) for row in rows]
