"""Turn audit logs into one self-contained HTML page. All log content is escaped."""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from .audit import verify
from .rules import RULES

COVERAGE = [
    ("MCP01", "Token mismanagement and secret exposure", "Partial",
     "Redacts known credential formats in results, blocks them in arguments, rejects them in the policy file"),
    ("MCP02", "Privilege escalation via scope creep", "Strong",
     "Deny by default, per-tool policy, argument limits, budgets"),
    ("MCP03", "Tool poisoning", "Partial",
     "Definitions are scanned, approved by a person, pinned and served from the lockfile"),
    ("MCP04", "Supply chain and dependency tampering", "Partial",
     "Start commands are pinned and unpinned packages reported. Package contents are not checked"),
    ("MCP05", "Command injection and execution", "Partial", "Schema and argument checks. Server code is not sandboxed"),
    ("MCP06", "Prompt injection via contextual payloads", "Partial",
     "Does not stop the model being fooled. Limits what it can do afterwards"),
    ("MCP07", "Insufficient authentication and authorization", "Partial",
     "Authenticates to remote servers. No per-user identity: one gateway per user"),
    ("MCP08", "Lack of audit and telemetry", "Strong", "Every decision in a tamper-evident JSON log"),
    ("MCP09", "Shadow MCP servers", "Partial", "Finds servers in known config files on one computer"),
    ("MCP10", "Context injection and over-sharing", "Strong", "Data-flow control across all servers in a session"),
]
STYLE = """
:root{color-scheme:light dark;--bg:#f7f7f5;--card:#fff;--ink:#1d2129;--soft:#5d6675;--line:#dfe2e6;--bad:#b3261e;
--ask:#8a5a00;--ok:#1b6e3c}
@media(prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1c2027;--ink:#e8eaed;--soft:#a3abb8;--line:#333a45;
--bad:#ff8a80;--ask:#f2bd5c;--ok:#7bd49a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:1080px;margin:auto;padding:32px 20px}h1{font-size:28px;margin:0}h2{font-size:19px;margin:36px 0 12px}
p{color:var(--soft);margin:4px 0 0}.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
gap:12px;margin-top:24px}.stat{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px}
.stat b{display:block;font-size:28px;font-variant-numeric:tabular-nums}.stat span{color:var(--soft);font-size:14px}
.scroll{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:9px 12px;vertical-align:top;
border-bottom:1px solid var(--line)}tr:last-child td{border:0}th{color:var(--soft);font-weight:600}
code{font:13px ui-monospace,Consolas,monospace;overflow-wrap:anywhere}.bad{color:var(--bad);font-weight:600}
.ask{color:var(--ask);font-weight:600}.ok{color:var(--ok);font-weight:600}
"""


def _table(head: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return "<p>Nothing recorded.</p>"
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return ('<div class="scroll"><table><thead><tr>' + "".join(f"<th>{h}</th>" for h in head)
            + f"</tr></thead><tbody>{body}</tbody></table></div>")


def _outcome(value: str) -> str:
    kind = "bad" if value in ("blocked", "would-block") else "ok" if value == "allowed" else "ask"
    return f'<span class="{kind}">{escape(value)}</span>'


def build(files: list[Path], key: bytes) -> str:
    entries: list[dict[str, Any]] = []
    integrity = []
    for path in files:
        ok, message = verify(path, key)
        kind = "bad" if not ok else "ask" if "NOT CLOSED" in message else "ok"
        integrity.append([f"<code>{escape(path.stem)}</code>", f'<span class="{kind}">{escape(message)}</span>'])
        if ok:  # numbers from an altered log would mislead
            entries += [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    decisions = [e for e in entries if e["event"] == "decision"]
    refused = [e for e in decisions if e["outcome"] in ("blocked", "rejected", "would-block", "would-ask")]
    count = Counter(e["outcome"] for e in decisions)
    redactions = sum(bool(e.get("redacted")) for e in entries if e["event"] == "result")
    stats = [(len(files), "sessions"), (len(decisions), "tool decisions"), (count["allowed"], "allowed"),
             (count["approved"], "approved by a person"), (count["rejected"], "refused by a person"),
             (count["blocked"], "blocked"), (redactions, "results redacted")]
    rules = Counter(e["rule"] for e in refused)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>FlowWarden report</title>
<style>{STYLE}</style></head><body><main><h1>FlowWarden security report</h1>
<p>Created {datetime.now(UTC):%d %B %Y, %H:%M} UTC from {len(files)} audit file{'' if len(files) == 1 else 's'}.</p>
<div class="stats">{"".join(f'<div class="stat"><b>{n}</b><span>{label}</span></div>' for n, label in stats)}</div>
<h2>Why calls were refused</h2>
{_table(["Rule", "Meaning", "OWASP MCP", "Count"], [[f"<code>{escape(r)}</code>", escape(RULES[r][1]),
        RULES[r][0], str(n)] for r, n in rules.most_common()])}
<h2>Latest refusals</h2>
{_table(["Time (UTC)", "Tool", "Outcome", "Rule", "Detail"], [[escape(e["time"][:19].replace("T", " ")),
        f"<code>{escape(e['tool'])}</code>", _outcome(e["outcome"]), escape(e["rule"]),
        escape(e.get("detail", ""))] for e in sorted(refused, key=lambda e: e["time"], reverse=True)[:100]])}
<h2>Log integrity</h2>{_table(["Session", "Result"], integrity)}
<h2>OWASP MCP Top 10 coverage</h2><p>2025 beta list. A self-assessment, not a certification.</p><br>
{_table(["ID", "Risk", "Covered", "How, and what is missing"],
        [[a, escape(b), f'<span class="{"ok" if c == "Strong" else "ask"}">{c}</span>', escape(d)]
         for a, b, c, d in COVERAGE])}
</main></body></html>"""
