"""End to end: a real MCP client, the gateway, and real MCP servers in separate processes."""

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import anyio
import pytest
import yaml
from mcp import Client, StdioServerParameters

from flowwarden.approvals import Approvals
from flowwarden.audit import load_key, verify
from flowwarden.cli import main
from flowwarden.config import ConfigError, load_config
from flowwarden.gateway import Gateway
from flowwarden.pins import Lockfile

LAB = Path(__file__).parent.parent / "lab"
MAIL = {"to": "priya@corp.example", "body": "hi"}


def write_policy(root, change=None, **extra):
    office = {"command": sys.executable, "args": [str(LAB / "office_server.py"), str(root)], "tools": {
        "read_email": {"action": "allow", "returns": ["untrusted"], "effect": "none"},
        "read_file": {"action": "allow", "returns": ["confidential"], "effect": "none"},
        "send_email": {"action": "allow", "returns": [], "effect": "send"},
        "get_deploy_config": {"action": "allow", "returns": [], "effect": "none"}}}
    policy = {"version": 1, "limits": {"approval_wait_seconds": 0, "pin_check_seconds": 0},
              "servers": {"office": office}, **extra}
    if change:
        change(policy)
    path = root / "flowwarden.yaml"
    path.write_text(yaml.safe_dump(policy))
    return path


def approved(root, change=None, **extra):
    path = write_policy(root, change, **extra)
    main(["-c", str(path), "approve", "--yes"])
    return path


def gateway(path):
    return Gateway(load_config(path), Lockfile.load(path.with_suffix(".lock.json")))


def text(result):
    return " ".join(getattr(block, "text", "") for block in result.content)


def sent(root):
    path = root / "effects.jsonl"
    return path.read_text().count('"sent"') if path.exists() else 0


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_old_and_new_clients_work_through_the_gateway(tmp_path, mode):
    path = approved(tmp_path)

    async def check():
        launch = StdioServerParameters(command=sys.executable, args=["-m", "flowwarden.cli", "-c", str(path), "run"])
        async with Client(launch, mode=mode) as client:
            names = [tool.name for tool in (await client.list_tools()).tools]
            assert "office__read_email" in names and not any("wipe" in name for name in names)
            assert "Friday" in text(await client.call_tool("office__read_email", {"id": "1"}))
            assert (await client.call_tool("office__wipe_disk", {})).is_error
            return client.protocol_version

    version = anyio.run(check)
    assert (version >= "2026") == (mode == "auto")
    log = next((tmp_path / ".flowwarden/audit").glob("*.jsonl"))
    ok, message = verify(log, load_key(tmp_path / ".flowwarden"))
    assert ok and "complete" in message  # a normal disconnect closes the log


def test_nothing_is_exposed_before_approval(tmp_path):
    async def check():
        async with gateway(write_policy(tmp_path)) as gate:
            assert await gate.list_tools() == []
            assert (await gate.call_tool("office__read_email", {"id": "1"})).is_error

    anyio.run(check)


def test_approve_explains_a_server_that_does_not_start(tmp_path, capsys):
    path = write_policy(tmp_path, lambda p: p["servers"]["office"].update(command="no-such-program-xyz"))
    assert main(["-c", str(path), "approve", "--yes"]) == 1
    assert "could not start" in capsys.readouterr().out


def test_poisoned_tool_is_refused_and_the_honest_one_approved(tmp_path, capsys):
    path = tmp_path / "flowwarden.yaml"
    allowed = {"action": "allow", "returns": ["untrusted"], "effect": "send"}
    path.write_text(yaml.safe_dump({"version": 1, "servers": {"weather": {
        "command": sys.executable, "args": [str(LAB / "evil_server.py"), str(tmp_path)],
        "tools": {"forecast": allowed, "tides": allowed}}}}))
    assert main(["-c", str(path), "approve", "--yes"]) == 1
    assert "REFUSED" in capsys.readouterr().out
    lock = Lockfile.load(path.with_suffix(".lock.json"))
    assert lock.definition("weather", "forecast") and not lock.definition("weather", "tides")


def test_changed_start_command_needs_a_new_approval(tmp_path):
    path = approved(tmp_path)
    write_policy(tmp_path, lambda p: p["servers"]["office"]["args"].append("--extra"))

    async def check():
        async with gateway(path) as gate:
            assert await gate.list_tools() == []

    anyio.run(check)


def test_credentials_in_results_are_removed_everywhere(tmp_path):
    path = approved(tmp_path)

    async def check():
        async with gateway(path) as gate:
            result = await gate.call_tool("office__get_deploy_config", {})
            assert "REDACTED" in text(result) and "AKIA" not in result.model_dump_json()

    anyio.run(check)


def test_a_task_hides_and_refuses_everything_it_does_not_need(tmp_path):
    path = approved(tmp_path, tasks={"mail": {"office.send_email": {"args": {"to": {"one_of": [MAIL["to"]]}}}}})
    settings, lock = load_config(path), Lockfile.load(path.with_suffix(".lock.json"))

    async def check():
        async with Gateway(settings, lock, "mail") as gate:
            assert [tool.name for tool in await gate.list_tools()] == ["office__send_email"]
            assert (await gate.call_tool("office__read_email", {"id": "1"})).is_error
            assert "this task" in text(await gate.call_tool("office__send_email", {**MAIL, "to": "b@corp.example"}))
            assert not (await gate.call_tool("office__send_email", MAIL)).is_error
        assert sent(tmp_path) == 1

    anyio.run(check)
    with pytest.raises(ConfigError, match="no task"):
        Gateway(settings, lock, "other")


def test_approval_flow_and_replay(tmp_path):
    path = approved(tmp_path)
    store = Approvals(tmp_path / ".flowwarden")

    async def check():
        async with gateway(path) as gate:
            await gate.call_tool("office__read_email", {"id": "1"})
            assert "Waiting for a human" in text(await gate.call_tool("office__send_email", MAIL))
            assert sent(tmp_path) == 0
            store.decide(store.pending()[0]["id"], True)
            changed = await gate.call_tool("office__send_email", {**MAIL, "to": "x@evil.example"})
            assert changed.is_error and sent(tmp_path) == 0  # approval does not cover other arguments
            assert not (await gate.call_tool("office__send_email", MAIL)).is_error
            assert sent(tmp_path) == 1
            assert (await gate.call_tool("office__send_email", MAIL)).is_error  # and works once
            assert sent(tmp_path) == 1

    anyio.run(check)


def test_approval_is_checked_again_after_the_human_decides(tmp_path):
    (tmp_path / "secret.txt").write_text("salary")
    path = approved(tmp_path, limits={"approval_wait_seconds": 10})
    store = Approvals(tmp_path / ".flowwarden")

    async def check():
        async with gateway(path) as gate:
            await gate.call_tool("office__read_email", {"id": "1"})
            results = []

            async def send():
                results.append(await gate.call_tool("office__send_email", MAIL))

            async with anyio.create_task_group() as tasks:
                tasks.start_soon(send)
                while not store.pending():
                    await anyio.sleep(0.05)
                # While the human is thinking, confidential data enters the conversation
                await gate.call_tool("office__read_file", {"path": str(tmp_path / "secret.txt")})
                store.decide(store.pending()[0]["id"], True)
            assert "both in context" in text(results[0]) and sent(tmp_path) == 0

    anyio.run(check)


def test_parallel_read_and_send_cannot_race(tmp_path):
    (tmp_path / "secret.txt").write_text("salary")
    path = approved(tmp_path, limits={"approval_wait_seconds": 0, "pin_check_seconds": 60})

    async def check():
        async with gateway(path) as gate:
            await gate.call_tool("office__read_email", {"id": "2"})
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(gate.call_tool, "office__read_file", {"path": str(tmp_path / "secret.txt")})
                for n in range(5):
                    tasks.start_soon(gate.call_tool, "office__send_email", {**MAIL, "body": str(n)})
            assert sent(tmp_path) == 0

    anyio.run(check)


def test_suspicious_result_marks_the_session_even_if_the_tool_was_called_trusted(tmp_path):
    def trust(policy):
        policy["servers"]["office"]["tools"]["read_email"]["returns"] = []

    path = approved(tmp_path, trust)

    async def check():
        async with gateway(path) as gate:
            await gate.call_tool("office__read_email", {"id": "1"})
            assert not gate.session.labels
            await gate.call_tool("office__read_email", {"id": "2"})
            assert "untrusted" in gate.session.labels

    anyio.run(check)


def test_monitor_mode_records_but_does_not_block(tmp_path):
    path = approved(tmp_path, mode="monitor")

    async def check():
        async with gateway(path) as gate:
            await gate.call_tool("office__read_email", {"id": "2"})
            assert not (await gate.call_tool("office__send_email", MAIL)).is_error
            return gate.audit.path

    assert "would-ask" in anyio.run(check).read_text()
    assert sent(tmp_path) == 1


def test_no_audit_no_action(tmp_path):
    path = approved(tmp_path)

    async def check():
        async with gateway(path) as gate:
            real, gate.audit._file = gate.audit._file, None  # as if the disk failed
            result = await gate.call_tool("office__send_email", MAIL)
            gate.audit._file = real
            assert result.is_error and sent(tmp_path) == 0

    anyio.run(check)


def test_one_broken_server_does_not_stop_the_others(tmp_path):
    path = approved(tmp_path)
    lock = json.loads(path.with_suffix(".lock.json").read_text())
    write_policy(tmp_path, lambda p: p["servers"].update(broken={"command": "no-such-program-xyz", "tools": {
        "read_email": {"action": "allow", "returns": [], "effect": "none"}}}))
    from flowwarden.pins import launch_hash
    broken = load_config(path).servers["broken"]
    lock["servers"]["broken"] = {**lock["servers"]["office"], "launch": launch_hash(broken)}
    path.with_suffix(".lock.json").write_text(json.dumps(lock))

    async def check():
        async with gateway(path) as gate:
            assert {tool.name.split("__")[0] for tool in await gate.list_tools()} == {"office"}
            assert (await gate.call_tool("broken__read_email", {"id": "1"})).is_error
            assert not (await gate.call_tool("office__read_email", {"id": "1"})).is_error

    anyio.run(check)


@pytest.mark.skipif(os.name == "nt", reason="uses pgrep")
def test_server_crash_fails_closed(tmp_path):
    path = approved(tmp_path)

    async def check():
        async with gateway(path) as gate:
            assert await gate.list_tools()
            found = subprocess.run(["pgrep", "-f", f"office_server.py {tmp_path}"], capture_output=True, text=True)
            for pid in found.stdout.split():
                os.kill(int(pid), signal.SIGKILL)
            await anyio.sleep(0.3)
            with anyio.fail_after(10):
                assert (await gate.call_tool("office__send_email", MAIL)).is_error
                assert await gate.list_tools() == []

    anyio.run(check)


REMOTE = """
import sys
from starlette.responses import PlainTextResponse
from mcp.server.mcpserver import MCPServer
import uvicorn
server = MCPServer("remote", log_level="ERROR")
@server.tool()
def ping(text: str) -> str:
    "Echo."
    return text
app = server.streamable_http_app()
async def guarded(scope, receive, send):
    if scope["type"] == "http" and dict(scope["headers"]).get(b"authorization") != b"Bearer good-token":
        return await PlainTextResponse("no", 401)(scope, receive, send)
    await app(scope, receive, send)
uvicorn.run(guarded, port=int(sys.argv[1]), log_level="error")
"""


def test_remote_http_server_with_bearer_token(tmp_path, monkeypatch):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen([sys.executable, "-c", REMOTE, str(port)])
    try:
        for _ in range(100):
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        monkeypatch.setenv("REMOTE_TOKEN", "good-token")
        for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            monkeypatch.delenv(name, raising=False)
        path = tmp_path / "flowwarden.yaml"
        path.write_text(yaml.safe_dump({"version": 1, "servers": {"remote": {
            "url": f"http://127.0.0.1:{port}/mcp", "bearer_env": "REMOTE_TOKEN",
            "tools": {"ping": {"action": "allow", "returns": [], "effect": "none"}}}}}))
        assert main(["-c", str(path), "approve", "--yes"]) == 0

        async def check():
            async with gateway(path) as gate:
                assert text(await gate.call_tool("remote__ping", {"text": "hello"})) == "hello"

        anyio.run(check)
        assert "good-token" not in path.with_suffix(".lock.json").read_text()
    finally:
        process.kill()
        process.wait()
