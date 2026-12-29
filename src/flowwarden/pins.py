"""Lockfile of approved tool definitions, so a server cannot quietly change a tool after approval."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from .config import ConfigError, ServerConfig

SEPARATOR = "__"
MODEL_FIELDS = ("name", "title", "description", "inputSchema", "annotations")


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def definition_of(tool: Any) -> dict[str, Any]:
    """The parts of a tool that influence the model."""
    raw = tool.model_dump(by_alias=True, mode="json", exclude_none=True)
    return {key: raw[key] for key in MODEL_FIELDS if key in raw}


def launch_hash(server: ServerConfig) -> str:
    """Approval covers how the server is started, not only what it says about itself."""
    return sha256([server.command, server.args, server.cwd, server.url, sorted(server.env.items())])


def exposed_name(server: str, tool: str) -> str:
    """Server prefix prevents one server from impersonating another's tool."""
    name = f"{server}{SEPARATOR}{tool}"
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
        raise ConfigError(f"tool name {name!r} is too long or has unusual characters")
    return name


class Lockfile:
    def __init__(self, path: Path, servers: dict[str, Any] | None = None):
        self.path = path
        self.servers = servers or {}

    @classmethod
    def load(cls, path: Path) -> Lockfile:
        if not path.exists():
            return cls(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data["version"] != 1:
                raise ConfigError(f"{path}: unsupported version")
            for server, entry in data["servers"].items():
                for tool, pin in entry["tools"].items():
                    if sha256(pin["definition"]) != pin["sha256"] or pin["definition"]["name"] != tool:
                        raise ConfigError(f"{path}: {server}.{tool} does not match its hash, approve it again")
        except (KeyError, TypeError, AttributeError, ValueError) as error:
            raise ConfigError(f"{path} is damaged: {error}") from error
        return cls(path, data["servers"])

    def approve(self, server: str, launch: str, definitions: list[dict[str, Any]]) -> None:
        self.servers[server] = {
            "launch": launch,
            "tools": {d["name"]: {"sha256": sha256(d), "definition": d} for d in definitions},
        }

    def definition(self, server: str, tool: str) -> dict[str, Any] | None:
        pin = self.servers.get(server, {}).get("tools", {}).get(tool)
        return pin["definition"] if pin else None

    def launch(self, server: str) -> str | None:
        return self.servers.get(server, {}).get("launch")

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps({"version": 1, "servers": self.servers}, indent=2, sort_keys=True) + "\n"
        handle, temporary = tempfile.mkstemp(dir=self.path.parent)
        with os.fdopen(handle, "w", encoding="utf-8") as file:
            file.write(text)
        os.replace(temporary, self.path)
