"""Command line. In `run`, stdout belongs to the protocol, so everything else goes to stderr."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path

import anyio

from . import __version__
from .approvals import Approvals
from .audit import load_key, verify
from .config import Config, ConfigError, load_config
from .discover import discover
from .gateway import connect, fetch_definitions, serve
from .pins import Lockfile, exposed_name, launch_hash, sha256
from .report import build
from .scanner import Finding, scan_definition


def lock_path(config: Path) -> Path:
    return config.with_suffix(".lock.json")


def safe(text: object) -> str:
    """Server text is hostile: escape anything that could control the terminal."""
    return json.dumps(str(text), ensure_ascii=True)[1:-1]


async def approve(config: Config, lockfile: Lockfile, only: str | None, accept: set[str], yes: bool) -> int:
    problems = 0
    for name, settings in config.servers.items():
        if only and name != only:
            continue
        print(f"\n{name}: {safe(settings.url or ' '.join([settings.command or '', *settings.args]))}")
        client = connect(settings, config.limits.call_timeout_seconds)
        try:
            async with client:
                offered = await fetch_definitions(client)
        except Exception as error:
            while isinstance(error, ExceptionGroup):
                error = error.exceptions[0]
            print(f"  FAILED    could not start or read this server ({type(error).__name__}: {safe(error)[:200]})\n"
                  "            Servers get a minimal environment. Pass what they need (e.g. proxy settings) in 'env'.")
            problems += 1
            continue
        wanted = {tool for tool, policy in settings.tools.items() if policy.action != "deny"}
        for missing in sorted(wanted - set(offered)):
            print(f"  MISSING   {safe(missing)}: in the policy, but the server does not offer it")
            problems += 1
        for unused in sorted(set(offered) - set(settings.tools)):
            print(f"  hidden    {safe(unused)}: not in the policy")
        chosen = []
        for tool in sorted(wanted & set(offered)):
            definition = offered[tool]
            exposed_name(name, tool)
            findings: list[Finding] = scan_definition(definition)
            old = lockfile.definition(name, tool)
            state = "new" if old is None else "same" if sha256(old) == sha256(definition) else "CHANGED"
            print(f"  {state:9} {safe(tool)}: {safe(definition.get('description', ''))[:300]}")
            if state == "CHANGED" and old:
                print(f"            was: {safe(old.get('description', ''))[:300]}")
            for finding in findings:
                print(f"            {finding.severity.upper()} {finding.check}: {safe(finding.excerpt)}")
            if any(f.severity == "high" for f in findings) and f"{name}.{tool}" not in accept:
                print(f"            REFUSED. If this is a false alarm: --accept {name}.{safe(tool)}")
                problems += 1
            else:
                chosen.append(definition)
        if not yes and input(f"Approve {len(chosen)} tools from {name}? [y/N] ").strip().lower() != "y":
            print("  not approved")
            problems += 1
            continue
        lockfile.approve(name, launch_hash(settings), chosen)
        lockfile.save()
        print(f"  approved {len(chosen)} tools")
    return 1 if problems else 0


def show_request(row: dict[str, object]) -> None:
    seconds = int(float(str(row["expires"])) - time.time())
    print(f"\nRequest {row['id']}  tool {safe(row['tool'])}  expires in {seconds}s")
    print(f"  Reason: {safe(row['reason'])}\n  Arguments: {row['args']}")


def approvals(store: Approvals, action: str, request_id: str | None) -> int:
    if action in ("approve", "deny"):
        if not request_id or not store.decide(request_id, action == "approve"):
            print("No such pending request.")
            return 1
        print("Approved, for one use." if action == "approve" else "Denied.")
        return 0
    if action == "list":
        rows = store.pending()
        for row in rows:
            show_request(row)
        print(f"\n{len(rows)} waiting")
        return 0
    print("Waiting for approval requests. Read the arguments before you answer. Ctrl+C to stop.")
    skipped = set()
    while True:
        for row in store.pending():
            if row["id"] in skipped:
                continue
            show_request(row)
            answer = input("Approve this exact call? [y = yes, n = no, Enter = later] ").strip().lower()
            if answer in ("y", "n"):
                print("Recorded." if store.decide(row["id"], answer == "y") else "Too late, it expired.")
            else:
                skipped.add(row["id"])
        time.sleep(1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="flowwarden", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("-c", "--config", type=Path, default=Path("flowwarden.yaml"))
    commands = parser.add_subparsers(dest="command", required=True)
    item = commands.add_parser("run", help="start the gateway (used by the AI app)")
    item.add_argument("--task", help="allow only what this task from the policy needs")
    commands.add_parser("check", help="validate the policy file")
    item = commands.add_parser("approve", help="review tool definitions and pin them")
    item.add_argument("server", nargs="?")
    item.add_argument("--accept", action="append", default=[], metavar="SERVER.TOOL", help="approve despite findings")
    item.add_argument("--yes", action="store_true", help="do not ask (findings still refuse a tool)")
    item = commands.add_parser("approvals", help="decide on waiting calls")
    item.add_argument("action", choices=["watch", "list", "approve", "deny"])
    item.add_argument("id", nargs="?")
    commands.add_parser("verify", help="check the audit logs for tampering")
    item = commands.add_parser("report", help="write an HTML report")
    item.add_argument("-o", "--output", type=Path, default=Path("flowwarden-report.html"))
    item = commands.add_parser("discover", help="find MCP servers configured on this computer")
    item.add_argument("--json", action="store_true")
    item.add_argument("--fail-on-high", action="store_true", help="exit 1 on a high finding, for CI")
    options = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr, format="flowwarden: %(message)s")

    try:
        return run(options)
    except (ConfigError, ValueError) as error:
        print(f"flowwarden: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


def run(options: argparse.Namespace) -> int:
    if options.command == "discover":
        found = discover(Path.home(), Path.cwd())
        if options.json:
            print(json.dumps(found, indent=2))
        else:
            for item in found:
                print(f"\n{safe(item['server'])}  ({item['app']}, {item['file']})")
                for severity, issue in item["issues"] or [("ok", "goes through FlowWarden")]:
                    print(f"  {severity.upper():7} {safe(issue)}")
            print(f"\n{len(found)} servers found in known locations")
        high = any(severity == "high" for item in found for severity, _ in item["issues"])
        return 1 if high and options.fail_on_high else 0

    config = load_config(options.config)
    state = Path(config.state_dir)
    if options.command == "check":
        tools = [t for s in config.servers.values() for t in s.tools.values()]
        print(f"Policy is valid: {len(config.servers)} servers, {len(tools)} tools, {len(config.tasks)} tasks, "
              f"mode {config.mode}")
        return 0
    if options.command in ("run", "approve"):
        lockfile = Lockfile.load(lock_path(options.config))
        if options.command == "run":
            anyio.run(serve, config, lockfile, options.task)
            return 0
        if options.server and options.server not in config.servers:
            raise ConfigError(f"no server called {options.server}")
        return anyio.run(approve, config, lockfile, options.server, set(options.accept), options.yes)
    if options.command == "approvals":
        return approvals(Approvals(state, config.limits.approval_ttl_seconds), options.action, options.id)

    files, key = sorted((state / "audit").glob("*.jsonl")), load_key(state)
    if options.command == "report":
        options.output.write_text(build(files, key), encoding="utf-8")
        print(f"Wrote {options.output}")
        return 0
    results = [(path, *verify(path, key)) for path in files]
    for path, ok, message in results:
        print(f"{'OK      ' if ok else 'TAMPERED'} {path.stem}: {message}")
    return 0 if all(ok for _, ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
