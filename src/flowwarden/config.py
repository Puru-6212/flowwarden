"""Policy file. Strict on purpose: a typo in a security policy must be an error, not a silent gap."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .dlp import find_sensitive

Label = Literal["untrusted", "confidential"]
FlowAction = Literal["allow", "ask", "block"]


class ConfigError(Exception):
    """The policy file cannot be used."""


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Constraint(Strict):
    """Limits on one argument. A constrained argument must be present unless optional is true."""

    within: list[str] | None = None  # absolute folders
    hosts: list[str] | None = None  # https hosts, "*.example.com" allowed
    emails: list[str] | None = None  # addresses, "*@example.com" allowed
    one_of: list[Any] | None = None
    pattern: str | None = None  # must match the whole value
    max_length: Annotated[int, Field(gt=0)] | None = None
    optional: bool = False

    @model_validator(mode="after")
    def check(self) -> Constraint:
        limits = (self.within, self.hosts, self.emails, self.one_of, self.pattern, self.max_length)
        if all(limit is None for limit in limits):
            raise ValueError("a constraint must limit something")
        if self.pattern is not None:
            re.compile(self.pattern)
        for folder in self.within or []:
            if not os.path.isabs(folder):
                raise ValueError(f"'within' needs absolute folders, got {folder!r}")
        return self


class ToolPolicy(Strict):
    action: Literal["allow", "ask", "deny"]
    returns: list[Label] | None = None  # what the result brings into the conversation
    effect: Literal["none", "write", "send"] | None = None  # what the call can do outside it
    args: dict[str, Constraint] = Field(default_factory=dict)
    allow_binary: bool = False

    @model_validator(mode="after")
    def must_be_classified(self) -> ToolPolicy:
        if self.action != "deny" and (self.returns is None or self.effect is None):
            raise ValueError("'returns' and 'effect' are required so data flow can be enforced "
                             "(use 'returns: []' for trusted, public results)")
        return self


class ServerConfig(Strict):
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    cwd: str | None = None
    env: dict[str, str] = Field(default_factory=dict)
    url: str | None = None
    bearer_env: str | None = None  # name of the variable that holds the token
    tools: dict[str, ToolPolicy]

    @model_validator(mode="after")
    def check(self) -> ServerConfig:
        if (self.command is None) == (self.url is None):
            raise ValueError("set exactly one of 'command' or 'url'")
        if self.url is not None:
            parts = urlsplit(self.url)
            local = parts.hostname in ("localhost", "127.0.0.1", "::1")
            if parts.scheme != "https" and not (parts.scheme == "http" and local):
                raise ValueError("remote servers must use https")
            if parts.username or parts.password:
                raise ValueError("do not put credentials in the url, use 'bearer_env'")
        for name, value in self.env.items():
            if find_sensitive(value):
                raise ValueError(f"env {name} contains a credential in plain text, use ${{VARIABLE}}")
        if any(find_sensitive(arg) for arg in self.args):
            raise ValueError("args contain a credential in plain text")
        return self

    def resolved_env(self) -> dict[str, str]:
        def replace(match: re.Match[str]) -> str:
            if match[1] not in os.environ:
                raise ConfigError(f"environment variable {match[1]} is not set")
            return os.environ[match[1]]

        return {k: re.sub(r"\$\{(\w+)\}", replace, v) for k, v in self.env.items()}


class TaskTool(Strict):
    """Extra limits for one tool in one task. They are added to the tool's own limits, never replace them."""

    args: dict[str, Constraint] = Field(default_factory=dict)


class FlowRules(Strict):
    toxic: FlowAction = "block"  # untrusted + confidential, then send
    confidential_send: FlowAction = "ask"
    untrusted_send: FlowAction = "ask"
    untrusted_write: FlowAction = "ask"


class Limits(Strict):
    calls_per_minute: Annotated[int, Field(gt=0)] = 60
    calls_per_session: Annotated[int, Field(gt=0)] = 500
    identical_calls: Annotated[int, Field(gt=0)] = 5
    max_result_chars: Annotated[int, Field(gt=0)] = 100_000
    call_timeout_seconds: Annotated[float, Field(gt=0)] = 60
    approval_wait_seconds: Annotated[float, Field(ge=0)] = 30
    approval_ttl_seconds: Annotated[float, Field(gt=0)] = 600
    pin_check_seconds: Annotated[float, Field(ge=0)] = 30


class Config(Strict):
    version: Literal[1]
    mode: Literal["enforce", "monitor"] = "enforce"
    state_dir: str = ".flowwarden"
    # redact: remove personal data from results. label: keep it, but treat the conversation as confidential
    personal_data: Literal["redact", "label"] = "redact"
    flow: FlowRules = Field(default_factory=FlowRules)
    limits: Limits = Field(default_factory=Limits)
    servers: dict[str, ServerConfig]
    # task name -> "server.tool" -> limits. A tool that is not listed is not available in that task
    tasks: dict[str, dict[str, TaskTool]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def check_tasks(self) -> Config:
        for task, tools in self.tasks.items():
            for name in tools:
                server, _, tool = name.partition(".")
                policy = self.servers[server].tools.get(tool) if server in self.servers else None
                if policy is None or policy.action == "deny":
                    raise ValueError(f"task {task!r} uses {name!r}, which the policy does not allow")
        return self

    @model_validator(mode="after")
    def check_names(self) -> Config:
        for name in self.servers:
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", name):
                raise ValueError(f"server name {name!r}: use lowercase letters, digits and '-'")
        return self


class UniqueKeyLoader(yaml.SafeLoader):
    """Plain YAML silently keeps the last duplicate key, which could hide a deny rule."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise ConfigError(f"duplicate key {key!r} on line {key_node.start_mark.line + 1}")
            seen.add(key)
        return super().construct_mapping(node, deep)


def load_config(path: Path) -> Config:
    try:
        raw = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)  # noqa: S506 (SafeLoader)
        config = Config.model_validate(raw)
    except OSError as error:
        raise ConfigError(f"cannot read {path}: {error.strerror}") from error
    except yaml.YAMLError as error:
        raise ConfigError(f"{path} is not valid YAML: {error}") from error
    except ValidationError as error:
        # Never echo input values: they may be secrets
        lines = [f"  {'.'.join(map(str, e['loc'])) or 'file'}: {e['msg']}" for e in error.errors()]
        raise ConfigError(f"{path} is not a valid policy:\n" + "\n".join(lines)) from None
    state = Path(config.state_dir)
    config.state_dir = str(state if state.is_absolute() else path.resolve().parent / state)
    return config
