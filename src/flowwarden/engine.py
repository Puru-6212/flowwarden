"""The decision engine. No network, no model: the same input always gives the same decision."""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

import jsonschema
from referencing import Registry

from .config import Config, Constraint, ToolPolicy
from .constraints import problem
from .dlp import is_secret, redact_data
from .pins import sha256


@dataclass(frozen=True)
class Decision:
    action: Literal["allow", "ask", "block"]
    rule: str
    detail: str = ""


@dataclass
class Session:
    """What this conversation has been exposed to. Labels are only ever added, never removed."""

    labels: dict[str, str] = field(default_factory=dict)  # label -> first tool that caused it
    recent: deque[float] = field(default_factory=deque)
    total: int = 0
    last_call: str = ""
    repeats: int = 0

    def mark(self, labels: list[str], source: str) -> None:
        for label in labels:
            self.labels.setdefault(label, source)


class Engine:
    def __init__(self, config: Config, clock: Callable[[], float] = time.monotonic):
        self.flow, self.limits, self.clock = config.flow, config.limits, clock

    def count(self, session: Session, name: str, args: dict[str, Any]) -> Decision | None:
        """Circuit breaker. Every attempt counts, including blocked ones."""
        now = self.clock()
        session.recent.append(now)
        while session.recent[0] <= now - 60:
            session.recent.popleft()
        session.total += 1
        call = sha256([name, args])
        session.repeats = session.repeats + 1 if call == session.last_call else 1
        session.last_call = call
        if session.total > self.limits.calls_per_session:
            return Decision("block", "rate-limit", "session call budget used up")
        if len(session.recent) > self.limits.calls_per_minute:
            return Decision("block", "rate-limit", "too many calls in one minute")
        if session.repeats > self.limits.identical_calls:
            return Decision("block", "loop-detected", f"same call made {session.repeats} times in a row")
        return None

    def evaluate(self, session: Session, policy: ToolPolicy, schema: dict[str, Any],
                 args: dict[str, Any], task: dict[str, Constraint] | None = None) -> Decision:
        """Hard rules first, then data flow, then approval. Nothing later can undo a block."""
        if policy.action == "deny":
            return Decision("block", "denied-by-policy")
        if found := self._argument_problem(policy, schema, args):
            return found
        if found := self._outside_limits(task or {}, args, "outside-task"):
            return found
        kinds = {kind for kind in redact_data(args)[1]}
        if secrets := sorted(k for k in kinds if is_secret(k)):
            return Decision("block", "secret-in-arguments", ", ".join(secrets))

        flow = self._flow(session, policy, personal=bool(kinds))
        if flow.action == "block":
            return flow
        if policy.action == "ask" and flow.action != "ask":
            return Decision("ask", "approval-required")
        return flow

    def _argument_problem(self, policy: ToolPolicy, schema: dict[str, Any],
                          args: dict[str, Any]) -> Decision | None:
        # Undeclared arguments are how data gets smuggled past constraints
        if extra := sorted(set(args) - set(schema.get("properties", {}))):
            return Decision("block", "bad-arguments", f"undeclared: {', '.join(extra)[:100]}")
        try:
            kind = jsonschema.validators.validator_for(schema, default=jsonschema.Draft202012Validator)
            # The empty registry stops a schema from making us fetch remote references
            kind(schema, registry=Registry()).validate(args)
        except jsonschema.ValidationError as error:
            where = ".".join(map(str, error.absolute_path)) or "arguments"
            return Decision("block", "bad-arguments", f"{where} fails '{error.validator}'")
        except Exception:  # a broken or hostile schema must not let the call through
            return Decision("block", "bad-arguments", "the approved schema cannot be checked")
        return self._outside_limits(policy.args, args, "argument-constraint")

    @staticmethod
    def _outside_limits(limits: dict[str, Constraint], args: dict[str, Any], rule: str) -> Decision | None:
        for name, limit in limits.items():
            if name not in args:
                if limit.optional:
                    continue
                return Decision("block", rule, f"{name}: missing")
            if found := problem(args[name], limit):
                return Decision("block", rule, f"{name}: {found}")
        return None

    def _flow(self, session: Session, policy: ToolPolicy, personal: bool) -> Decision:
        untrusted = session.labels.get("untrusted")
        confidential = session.labels.get("confidential") or ("the arguments" if personal else None)
        candidates = []
        if policy.effect == "send":
            if untrusted and confidential:
                candidates.append((self.flow.toxic, "toxic-flow",
                                   f"untrusted from {untrusted}, confidential from {confidential}"))
            if confidential:
                candidates.append((self.flow.confidential_send, "confidential-send", f"from {confidential}"))
            if untrusted:
                candidates.append((self.flow.untrusted_send, "untrusted-send", f"from {untrusted}"))
        elif policy.effect == "write" and untrusted:
            candidates.append((self.flow.untrusted_write, "untrusted-write", f"from {untrusted}"))
        for wanted in ("block", "ask"):
            for action, rule, detail in candidates:
                if action == wanted:
                    return Decision(action, rule, detail)
        return Decision("allow", "allowed")
