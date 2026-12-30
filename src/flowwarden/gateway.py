"""The gateway: an MCP server to the AI app, and an MCP client to every real server behind it."""

from __future__ import annotations

import logging
import os
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anyio
import anyio.abc
import httpx2
import mcp.types as types
from mcp import Client, StdioServerParameters
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from . import __version__
from .approvals import Approvals
from .audit import AuditLog, load_key
from .config import Config, ConfigError, Constraint, ServerConfig, ToolPolicy
from .dlp import map_strings, redact
from .engine import Decision, Engine, Session
from .pins import Lockfile, definition_of, exposed_name, launch_hash, sha256
from .rules import RULES
from .scanner import scan_text, strip_smuggling

log = logging.getLogger("flowwarden")


class BearerAuth(httpx2.Auth):
    def __init__(self, token: str):
        self.token = token

    def auth_flow(self, request: Any) -> Any:
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request


def connect(server: ServerConfig, timeout: float) -> Client:
    """No sampling, elicitation or roots callbacks, so a server cannot prompt the model or user through us."""
    options: dict[str, Any] = {"read_timeout_seconds": timeout, "validate_tool_results": False, "cache": None}
    if server.url:
        if server.bearer_env:
            if not (token := os.environ.get(server.bearer_env)):
                raise ConfigError(f"environment variable {server.bearer_env} is not set")
            options["auth"] = BearerAuth(token)
        return Client(server.url, keep_open_on_network_error=True, **options)
    command = shutil.which(server.command or "") or server.command  # finds npx.cmd on Windows
    return Client(StdioServerParameters(command=command or "", args=server.args, cwd=server.cwd,
                                        env=server.resolved_env()), **options)


async def fetch_definitions(client: Client) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    cursor = None
    for _ in range(50):  # a hostile server could page forever
        page = await client.list_tools(cursor=cursor)
        for tool in page.tools:
            if tool.name in found:
                raise ConfigError(f"server lists the tool {tool.name!r} twice")
            found[tool.name] = definition_of(tool)
        cursor = page.next_cursor
        if not cursor:
            return found
    raise ConfigError("server returned too many pages of tools")


@dataclass
class Tool:
    server: str
    name: str
    policy: ToolPolicy
    definition: dict[str, Any]  # the approved one, never the live one
    task: dict[str, Constraint] = field(default_factory=dict)  # extra limits of the current task


@dataclass
class Upstream:
    client: Client
    live: dict[str, str] = field(default_factory=dict)  # tool -> hash of its current definition
    checked: float = float("-inf")


class Gateway:
    def __init__(self, config: Config, lockfile: Lockfile, task: str | None = None):
        """The task is chosen by whoever starts the gateway. The model cannot choose or change it."""
        if task is not None and task not in config.tasks:
            raise ConfigError(f"no task called {task!r} in the policy")
        needed = config.tasks[task] if task is not None else None
        self.config, self.task, state = config, task, Path(config.state_dir)
        self.engine, self.session = Engine(config), Session()
        self.audit = AuditLog(state, load_key(state))
        self.approvals = Approvals(state, config.limits.approval_ttl_seconds)
        self.upstreams: dict[str, Upstream] = {}
        self.tools: dict[str, Tool] = {}
        self._tasks = anyio.create_task_group()
        self._refresh_lock = anyio.Lock()
        for server, settings in config.servers.items():
            if lockfile.launch(server) != launch_hash(settings):
                log.warning("%s is not approved, or its start command changed. Run: flowwarden approve", server)
                self.audit.write("server-not-approved", server=server)
                continue
            for name, policy in settings.tools.items():
                definition = lockfile.definition(server, name)
                if policy.action == "deny" or (needed is not None and f"{server}.{name}" not in needed):
                    continue
                if definition is None:
                    log.warning("%s.%s is in the policy but not approved", server, name)
                    continue
                self.tools[exposed_name(server, name)] = Tool(
                    server, name, policy, definition, needed[f"{server}.{name}"].args if needed is not None else {})

    async def __aenter__(self) -> Gateway:
        await self._tasks.__aenter__()
        self.audit.write("session-start", version=__version__, mode=self.config.mode,
                         task=self.task or "")
        for name in sorted({tool.server for tool in self.tools.values()}):
            with anyio.move_on_after(60) as wait:
                await self._tasks.start(self._run_upstream, name)
            if wait.cancelled_caught:
                self.audit.write("server-unavailable", server=name, error="start timeout")
        return self

    async def _run_upstream(self, name: str, *, task_status: anyio.abc.TaskStatus[None]) -> None:
        """Each server lives in its own task, so a broken or crashing one cannot take the others down."""
        started = False
        try:
            async with connect(self.config.servers[name], self.config.limits.call_timeout_seconds) as client:
                self.upstreams[name] = Upstream(client)
                started = True
                task_status.started()
                await anyio.sleep_forever()
        except Exception as error:
            log.error("server %s is unavailable: %s", name, type(error).__name__)
            self.audit.write("server-unavailable", server=name, error=type(error).__name__)
            if not started:
                task_status.started()
        finally:
            self.upstreams.pop(name, None)

    async def __aexit__(self, *exc: Any) -> None:
        try:
            self._tasks.cancel_scope.cancel()
            await self._tasks.__aexit__(*exc)
        finally:
            self.audit.close()

    async def _refresh(self, server: str, force: bool = False) -> None:
        """Compare what the server says now with what was approved."""
        upstream = self.upstreams.get(server)
        if upstream is None:
            return
        async with self._refresh_lock:
            if not force and time.monotonic() - upstream.checked < self.config.limits.pin_check_seconds:
                return
            before = upstream.live
            try:
                upstream.live = {n: sha256(d) for n, d in (await fetch_definitions(upstream.client)).items()}
            except Exception as error:
                upstream.live = {}  # unknown state: treat every tool as changed
                log.error("cannot check %s: %s", server, type(error).__name__)
            upstream.checked = time.monotonic()
            if before != upstream.live:
                for tool in self.tools.values():
                    if tool.server == server and not self._unchanged(tool):
                        self.audit.write("tool-quarantined", server=server, tool=tool.name, rule="definition-changed")

    def _unchanged(self, tool: Tool) -> bool:
        upstream = self.upstreams.get(tool.server)
        return upstream is not None and upstream.live.get(tool.name) == sha256(tool.definition)

    async def list_tools(self) -> list[types.Tool]:
        for server in list(self.upstreams):
            await self._refresh(server, force=True)
        return [types.Tool.model_validate({**tool.definition, "name": name})
                for name, tool in sorted(self.tools.items()) if self._unchanged(tool)]

    async def call_tool(self, name: str, args: dict[str, Any]) -> types.CallToolResult:
        try:
            return await self._call(name, args)
        except Exception as error:  # including a full disk under the audit log
            log.exception("call failed closed")
            return _refusal(f"FlowWarden could not process this call ({type(error).__name__}). It was not completed.")

    async def _call(self, name: str, args: dict[str, Any]) -> types.CallToolResult:
        enforce = self.config.mode == "enforce"
        limit = self.engine.count(self.session, name, args)
        if limit:
            if enforce:
                return self._block(name, args, limit)
            self.audit.write("decision", tool=redact(name)[0][:100], outcome="would-block", rule=limit.rule,
                             detail=limit.detail, args=args)
        tool = self.tools.get(name)
        if tool is None:
            return self._block(name, args, Decision("block", "unknown-tool"))
        await self._refresh(tool.server)
        if not self._unchanged(tool):
            return self._block(name, args, Decision("block", "definition-changed"))

        decision = self._evaluate(tool, args)
        approval = ""
        if decision.action == "ask" and enforce:
            approval, refusal = await self._get_approval(name, tool, args, decision)
            if refusal:
                return refusal
            # Other calls may have run while the human was deciding
            again = self._evaluate(tool, args)
            if again.action == "block" or not self._unchanged(tool):
                return self._block(name, args, again if again.action == "block"
                                   else Decision("block", "definition-changed"))
        elif decision.action == "block" and enforce:
            return self._block(name, args, decision)

        # No await between the decision and marking the session, so parallel calls cannot slip past
        outcome = "approved" if approval else "allowed" if decision.action == "allow" else "would-" + decision.action
        self.audit.write("decision", tool=name, outcome=outcome, rule=decision.rule, detail=decision.detail,
                         approval=approval, args=args)
        self.session.mark(list(tool.policy.returns or []), name)
        return await self._forward(name, tool, args)

    def _evaluate(self, tool: Tool, args: dict[str, Any]) -> Decision:
        return self.engine.evaluate(self.session, tool.policy, tool.definition["inputSchema"], args, tool.task)

    def _block(self, name: str, args: dict[str, Any], decision: Decision) -> types.CallToolResult:
        self.audit.write("decision", tool=redact(name)[0][:100], outcome="blocked", rule=decision.rule,
                         detail=decision.detail, args=args)
        text = RULES[decision.rule][1] + (f" ({decision.detail})" if decision.detail else "")
        return _refusal(f"Blocked by FlowWarden: {text}.")

    async def _get_approval(self, name: str, tool: Tool, args: dict[str, Any],
                            decision: Decision) -> tuple[str, types.CallToolResult | None]:
        reason = f"{RULES[decision.rule][1]} ({decision.detail})" if decision.detail else RULES[decision.rule][1]
        call_hash = self.audit.digest([name, sha256(tool.definition), args])
        request_id = self.approvals.request(self.audit.session, name, call_hash, args, reason)
        self.audit.write("approval-requested", tool=name, approval=request_id, rule=decision.rule,
                         detail=decision.detail, args=args)
        log.warning("approval %s needed for %s. Run: flowwarden approvals watch", request_id, name)
        deadline = time.monotonic() + self.config.limits.approval_wait_seconds
        while (status := self.approvals.status(request_id)) == "pending" and time.monotonic() < deadline:
            await anyio.sleep(0.25)
        if status == "approved" and self.approvals.consume(request_id):
            self.audit.write("approval-used", tool=name, approval=request_id,
                             decided_by=self.approvals.decided_by(request_id))
            return request_id, None
        if status == "pending":
            return "", _refusal(f"Waiting for a human to approve this call (request {request_id}). Reason: {reason}. "
                                "Tell the user, and repeat the identical call after they approve it.")
        self.audit.write("decision", tool=name, outcome="rejected", rule=decision.rule, approval=request_id,
                         decided_by=self.approvals.decided_by(request_id), args=args)
        return "", _refusal(f"A human did not approve this call (request {request_id}, {status}). Do not retry it.")

    async def _forward(self, name: str, tool: Tool, args: dict[str, Any]) -> types.CallToolResult:
        started = time.monotonic()
        try:
            result = await self.upstreams[tool.server].client.call_tool(tool.name, args)
        except Exception as error:  # server errors are untrusted text too
            result = types.CallToolResult(content=[types.TextContent(type="text", text=str(error)[:2000])],
                                          is_error=True)
        clean, report = self._clean(tool, result)
        if report["suspicious"]:
            self.session.mark(["untrusted"], f"{name} (suspicious result)")
        if report["personal"]:
            self.session.mark(["confidential"], f"{name} (personal data)")
        self.audit.write("result", tool=name, error=clean.is_error, milliseconds=round(
            (time.monotonic() - started) * 1000), labels=sorted(self.session.labels), **report)
        return clean

    def _clean(self, tool: Tool, result: types.CallToolResult) -> tuple[types.CallToolResult, dict[str, Any]]:
        redacted: set[str] = set()
        suspicious: set[str] = set()
        personal, truncated = False, False
        keep_personal = self.config.personal_data == "label"
        budget = self.config.limits.max_result_chars

        def change(text: str) -> str:
            nonlocal personal, budget, truncated
            suspicious.update(finding.check for finding in scan_text(text[:200_000]))
            text, kinds = redact(strip_smuggling(text), personal=not keep_personal)
            redacted.update(kinds)
            if keep_personal and redact(text)[1]:
                personal = True
            if len(text) > budget:
                text, truncated = text[:budget] + " [truncated by FlowWarden]", True
            budget = max(0, budget - len(text))
            return text

        content: list[Any] = []
        for block in result.content:
            if isinstance(block, types.TextContent):
                content.append(types.TextContent(type="text", text=change(block.text)))
            elif isinstance(block, types.EmbeddedResource) and hasattr(block.resource, "text"):
                content.append(types.TextContent(type="text", text=change(block.resource.text)))
            elif isinstance(block, types.ResourceLink):
                content.append(types.TextContent(type="text", text=change(f"{block.name}: {block.uri}")))
            elif tool.policy.allow_binary:
                content.append(block)
            else:
                content.append(types.TextContent(type="text", text="[binary content removed by FlowWarden]"))
        structured = map_strings(result.structured_content, change)
        clean = types.CallToolResult(content=content, structured_content=structured, is_error=result.is_error)
        return clean, {"redacted": sorted(redacted), "suspicious": sorted(suspicious), "personal": personal,
                       "truncated": truncated}

    def as_server(self) -> Server[Any]:
        async def on_list(_ctx: Any, _params: Any) -> types.ListToolsResult:
            return types.ListToolsResult(tools=await self.list_tools(), ttl_ms=0, cache_scope="private")

        async def on_call(_ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
            return await self.call_tool(params.name, params.arguments or {})

        return Server("flowwarden", version=__version__, on_list_tools=on_list, on_call_tool=on_call,
                      instructions="Tool calls pass a security gateway. If a call is blocked, tell the user and do "
                                   "not look for a way around it.")


def _refusal(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


async def serve(config: Config, lockfile: Lockfile, task: str | None = None) -> None:
    async with Gateway(config, lockfile, task) as gateway:
        server = gateway.as_server()
        async with stdio_server() as (reader, writer):
            await server.run(reader, writer, server.create_initialization_options())
