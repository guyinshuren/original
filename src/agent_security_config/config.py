"""Loading, validating, and querying child-agent security configuration."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Pattern

from .errors import ConfigError, ConfigParseError, ConfigValidationError
from .operations import (
    AuthorizationDecision,
    BashOperation,
    BudgetOperation,
    BudgetResource,
    FileAction,
    FileOperation,
    NetworkAction,
    NetworkOperation,
    Operation,
    StaticGateResult,
    ToolOperation,
)

CURRENT_SCHEMA_VERSION = 1


class RuleEffect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class FileRule:
    effect: RuleEffect
    actions: tuple[FileAction, ...]
    paths: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FileSecurityConfig:
    rules: tuple[FileRule, ...] = ()


@dataclass(frozen=True, slots=True)
class NetworkRule:
    effect: RuleEffect
    actions: tuple[NetworkAction, ...]
    hosts: tuple[str, ...]
    ports: tuple[int, ...] | None = None


@dataclass(frozen=True, slots=True)
class NetworkSecurityConfig:
    rules: tuple[NetworkRule, ...] = ()


@dataclass(frozen=True, slots=True)
class BashRule:
    effect: RuleEffect
    commands: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class BashSecurityConfig:
    rules: tuple[BashRule, ...] = ()


@dataclass(frozen=True, slots=True)
class ToolRule:
    effect: RuleEffect
    names: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ToolSecurityConfig:
    rules: tuple[ToolRule, ...] = ()


@dataclass(frozen=True, slots=True)
class BudgetSecurityConfig:
    max_total_tokens: int | None = None
    max_output_tokens: int | None = None
    max_tool_calls: int | None = None
    max_wall_time_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class AgentSecurityConfig:
    schema_version: int
    file: FileSecurityConfig = field(default_factory=FileSecurityConfig)
    network: NetworkSecurityConfig = field(default_factory=NetworkSecurityConfig)
    bash: BashSecurityConfig = field(default_factory=BashSecurityConfig)
    tools: ToolSecurityConfig = field(default_factory=ToolSecurityConfig)
    budget: BudgetSecurityConfig = field(default_factory=BudgetSecurityConfig)

    @classmethod
    def from_json(cls, text: str) -> AgentSecurityConfig:
        try:
            raw = json.loads(
                text,
                object_pairs_hook=_unique_object,
                parse_constant=lambda value: _reject_json_constant(value),
            )
        except (json.JSONDecodeError, ConfigParseError) as error:
            if isinstance(error, ConfigParseError):
                raise
            raise ConfigParseError("JSON", str(error)) from error
        return cls._from_raw(raw)

    @classmethod
    def from_yaml(cls, text: str) -> AgentSecurityConfig:
        raw = _load_yaml(text)
        return cls._from_raw(raw)

    @classmethod
    def from_toml(cls, text: str) -> AgentSecurityConfig:
        try:
            raw = tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            raise ConfigParseError("TOML", str(error)) from error
        return cls._from_raw(raw)

    @classmethod
    def load(cls, path: str | Path) -> AgentSecurityConfig:
        config_path = Path(path)
        suffix = config_path.suffix.lower()
        loaders = {
            ".json": cls.from_json,
            ".yaml": cls.from_yaml,
            ".yml": cls.from_yaml,
            ".toml": cls.from_toml,
        }
        if suffix not in loaders:
            raise ConfigError(
                f"unsupported config extension for {config_path}; "
                "expected .json, .yaml, .yml, or .toml"
            )
        try:
            text = config_path.read_text(encoding="utf-8")
        except OSError as error:
            raise ConfigError(f"failed to read config {config_path}: {error}") from error
        return loaders[suffix](text)

    @classmethod
    def _from_raw(cls, raw: object) -> AgentSecurityConfig:
        data = _mapping(raw, "config")
        problems: list[str] = []
        _check_keys(
            data,
            {"schema_version", "file", "network", "bash", "tools", "budget"},
            {"schema_version"},
            "config",
            problems,
        )

        schema_version = _integer(data.get("schema_version"), "schema_version", problems)
        config = cls(
            schema_version=schema_version,
            file=_parse_file(data.get("file", {}), problems),
            network=_parse_network(data.get("network", {}), problems),
            bash=_parse_bash(data.get("bash", {}), problems),
            tools=_parse_tools(data.get("tools", {}), problems),
            budget=_parse_budget(data.get("budget", {}), problems),
        )
        problems.extend(config._validation_problems(check_shape=False))
        if problems:
            raise ConfigValidationError(problems)
        return config

    def validate(self) -> None:
        problems = self._validation_problems(check_shape=True)
        if problems:
            raise ConfigValidationError(problems)

    def _validation_problems(self, *, check_shape: bool) -> list[str]:
        problems: list[str] = []
        if type(self.schema_version) is not int:
            problems.append("schema_version must be an integer")
        elif self.schema_version != CURRENT_SCHEMA_VERSION:
            problems.append(
                f"schema_version must be {CURRENT_SCHEMA_VERSION}, got {self.schema_version}"
            )

        if check_shape:
            _validate_model_shape(self, problems)

        for index, rule in enumerate(self.file.rules):
            _validate_non_empty(rule.actions, f"file.rules[{index}].actions", problems)
            _validate_patterns(rule.paths, f"file.rules[{index}].paths", "path", problems)
        for index, rule in enumerate(self.network.rules):
            _validate_non_empty(
                rule.actions, f"network.rules[{index}].actions", problems
            )
            _validate_patterns(
                rule.hosts, f"network.rules[{index}].hosts", "host", problems
            )
            if rule.ports is not None and not rule.ports:
                problems.append(
                    f"network.rules[{index}].ports must be omitted or contain a port"
                )
        for index, rule in enumerate(self.bash.rules):
            _validate_patterns(
                rule.commands, f"bash.rules[{index}].commands", "text", problems
            )
        for index, rule in enumerate(self.tools.rules):
            _validate_patterns(
                rule.names, f"tools.rules[{index}].names", "text", problems
            )
        return problems

    def query(self, operation: Operation) -> AuthorizationDecision:
        """Evaluate static config only; never execute or dynamically authorize."""
        self.validate()

        if isinstance(operation, FileOperation):
            path = operation.path.replace("\\", "/").removeprefix("./")
            return _decide(
                rule.effect
                for rule in self.file.rules
                if operation.action in rule.actions
                and any(_matches(pattern, path, "path") for pattern in rule.paths)
            )
        if isinstance(operation, NetworkOperation):
            return _decide(
                rule.effect
                for rule in self.network.rules
                if operation.action in rule.actions
                and any(
                    _matches(pattern, operation.host, "host")
                    for pattern in rule.hosts
                )
                and (rule.ports is None or operation.port in rule.ports)
            )
        if isinstance(operation, BashOperation):
            return _decide(
                rule.effect
                for rule in self.bash.rules
                if any(
                    _matches(pattern, operation.command, "text")
                    for pattern in rule.commands
                )
            )
        if isinstance(operation, ToolOperation):
            return _decide(
                rule.effect
                for rule in self.tools.rules
                if any(_matches(pattern, operation.name, "text") for pattern in rule.names)
            )
        if isinstance(operation, BudgetOperation):
            limits = {
                BudgetResource.TOTAL_TOKENS: self.budget.max_total_tokens,
                BudgetResource.OUTPUT_TOKENS: self.budget.max_output_tokens,
                BudgetResource.TOOL_CALLS: self.budget.max_tool_calls,
                BudgetResource.WALL_TIME_SECONDS: self.budget.max_wall_time_seconds,
            }
            limit = limits[operation.resource]
            if limit is None:
                return AuthorizationDecision.UNDEFINED
            if operation.amount <= limit:
                return AuthorizationDecision.ALLOWED
            return AuthorizationDecision.DENIED
        raise TypeError(f"unsupported operation type: {type(operation).__name__}")

    def gate(self, operation: Operation) -> StaticGateResult:
        """Fail closed; an allow can only enter a future dynamic check."""
        return self.query(operation).gate_result()


def _parse_file(raw: object, problems: list[str]) -> FileSecurityConfig:
    data = _section(raw, "file", {"rules"}, problems)
    rules = _rule_list(data.get("rules", []), "file.rules", problems)
    parsed: list[FileRule] = []
    for index, value in enumerate(rules):
        path = f"file.rules[{index}]"
        rule = _rule_mapping(value, path, {"effect", "actions", "paths"}, problems)
        parsed.append(
            FileRule(
                effect=_enum(rule.get("effect"), RuleEffect, f"{path}.effect", problems),
                actions=_enum_tuple(
                    rule.get("actions"), FileAction, f"{path}.actions", problems
                ),
                paths=_string_tuple(rule.get("paths"), f"{path}.paths", problems),
            )
        )
    return FileSecurityConfig(tuple(parsed))


def _parse_network(raw: object, problems: list[str]) -> NetworkSecurityConfig:
    data = _section(raw, "network", {"rules"}, problems)
    rules = _rule_list(data.get("rules", []), "network.rules", problems)
    parsed: list[NetworkRule] = []
    for index, value in enumerate(rules):
        path = f"network.rules[{index}]"
        rule = _rule_mapping(
            value, path, {"effect", "actions", "hosts", "ports"}, problems,
            required={"effect", "actions", "hosts"},
        )
        ports = None
        if "ports" in rule:
            ports = _port_tuple(rule["ports"], f"{path}.ports", problems)
        parsed.append(
            NetworkRule(
                effect=_enum(rule.get("effect"), RuleEffect, f"{path}.effect", problems),
                actions=_enum_tuple(
                    rule.get("actions"), NetworkAction, f"{path}.actions", problems
                ),
                hosts=_string_tuple(rule.get("hosts"), f"{path}.hosts", problems),
                ports=ports,
            )
        )
    return NetworkSecurityConfig(tuple(parsed))


def _parse_bash(raw: object, problems: list[str]) -> BashSecurityConfig:
    data = _section(raw, "bash", {"rules"}, problems)
    rules = _rule_list(data.get("rules", []), "bash.rules", problems)
    parsed: list[BashRule] = []
    for index, value in enumerate(rules):
        path = f"bash.rules[{index}]"
        rule = _rule_mapping(value, path, {"effect", "commands"}, problems)
        parsed.append(
            BashRule(
                effect=_enum(rule.get("effect"), RuleEffect, f"{path}.effect", problems),
                commands=_string_tuple(
                    rule.get("commands"), f"{path}.commands", problems
                ),
            )
        )
    return BashSecurityConfig(tuple(parsed))


def _parse_tools(raw: object, problems: list[str]) -> ToolSecurityConfig:
    data = _section(raw, "tools", {"rules"}, problems)
    rules = _rule_list(data.get("rules", []), "tools.rules", problems)
    parsed: list[ToolRule] = []
    for index, value in enumerate(rules):
        path = f"tools.rules[{index}]"
        rule = _rule_mapping(value, path, {"effect", "names"}, problems)
        parsed.append(
            ToolRule(
                effect=_enum(rule.get("effect"), RuleEffect, f"{path}.effect", problems),
                names=_string_tuple(rule.get("names"), f"{path}.names", problems),
            )
        )
    return ToolSecurityConfig(tuple(parsed))


def _parse_budget(raw: object, problems: list[str]) -> BudgetSecurityConfig:
    keys = {
        "max_total_tokens",
        "max_output_tokens",
        "max_tool_calls",
        "max_wall_time_seconds",
    }
    data = _section(raw, "budget", keys, problems)
    values: dict[str, int | None] = {}
    for key in keys:
        values[key] = (
            _non_negative_integer(data[key], f"budget.{key}", problems)
            if key in data
            else None
        )
    return BudgetSecurityConfig(**values)


def _mapping(raw: object, path: str) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise ConfigValidationError([f"{path} must be an object"])
    return raw


def _section(
    raw: object, path: str, allowed: set[str], problems: list[str]
) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        problems.append(f"{path} must be an object")
        return {}
    _check_keys(raw, allowed, set(), path, problems)
    return raw


def _rule_mapping(
    raw: object,
    path: str,
    allowed: set[str],
    problems: list[str],
    *,
    required: set[str] | None = None,
) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        problems.append(f"{path} must be an object")
        return {}
    _check_keys(raw, allowed, required or allowed, path, problems)
    return raw


def _check_keys(
    data: Mapping[object, Any],
    allowed: set[str],
    required: set[str],
    path: str,
    problems: list[str],
) -> None:
    for key in data:
        if not isinstance(key, str):
            problems.append(f"{path} contains a non-string field name")
        elif key not in allowed:
            problems.append(f"{path} contains unknown field {key!r}")
    for key in sorted(required - set(data)):
        problems.append(f"{path} is missing required field {key!r}")


def _rule_list(raw: object, path: str, problems: list[str]) -> list[Any]:
    if not isinstance(raw, list):
        problems.append(f"{path} must be a list")
        return []
    return raw


def _enum(
    raw: object, enum_type: type[Enum], path: str, problems: list[str]
) -> Any:
    try:
        return enum_type(raw)
    except (TypeError, ValueError):
        choices = ", ".join(repr(item.value) for item in enum_type)
        problems.append(f"{path} must be one of {choices}")
        return next(iter(enum_type))


def _enum_tuple(
    raw: object, enum_type: type[Enum], path: str, problems: list[str]
) -> tuple[Any, ...]:
    values = _rule_list(raw, path, problems)
    return tuple(_enum(value, enum_type, f"{path}[{i}]", problems) for i, value in enumerate(values))


def _string_tuple(raw: object, path: str, problems: list[str]) -> tuple[str, ...]:
    values = _rule_list(raw, path, problems)
    parsed: list[str] = []
    for index, value in enumerate(values):
        if not isinstance(value, str):
            problems.append(f"{path}[{index}] must be a string")
        else:
            parsed.append(value)
    return tuple(parsed)


def _port_tuple(raw: object, path: str, problems: list[str]) -> tuple[int, ...]:
    values = _rule_list(raw, path, problems)
    parsed: list[int] = []
    for index, value in enumerate(values):
        if type(value) is not int or not 0 <= value <= 65535:
            problems.append(f"{path}[{index}] must be an integer from 0 through 65535")
        else:
            parsed.append(value)
    return tuple(parsed)


def _integer(raw: object, path: str, problems: list[str]) -> int:
    if type(raw) is not int:
        problems.append(f"{path} must be an integer")
        return -1
    return raw


def _non_negative_integer(raw: object, path: str, problems: list[str]) -> int:
    if type(raw) is not int or raw < 0:
        problems.append(f"{path} must be a non-negative integer")
        return 0
    return raw


def _validate_model_shape(config: AgentSecurityConfig, problems: list[str]) -> None:
    expected = (
        (config.file, FileSecurityConfig, "file"),
        (config.network, NetworkSecurityConfig, "network"),
        (config.bash, BashSecurityConfig, "bash"),
        (config.tools, ToolSecurityConfig, "tools"),
        (config.budget, BudgetSecurityConfig, "budget"),
    )
    for value, kind, path in expected:
        if not isinstance(value, kind):
            problems.append(f"{path} must be {kind.__name__}")


def _validate_non_empty(values: tuple[Any, ...], path: str, problems: list[str]) -> None:
    if not values:
        problems.append(f"{path} must contain at least one value")


def _validate_patterns(
    patterns: tuple[str, ...], path: str, kind: str, problems: list[str]
) -> None:
    if not patterns:
        problems.append(f"{path} must contain at least one pattern")
        return
    for index, pattern in enumerate(patterns):
        if not isinstance(pattern, str) or not pattern.strip():
            problems.append(f"{path}[{index}] must not be blank")
            continue
        try:
            _compile_glob(pattern, kind)
        except ValueError as error:
            problems.append(f"{path}[{index}] is not a valid glob: {error}")


def _matches(pattern: str, value: str, kind: str) -> bool:
    return _compile_glob(pattern, kind).fullmatch(value) is not None


def _compile_glob(pattern: str, kind: str) -> Pattern[str]:
    if kind == "path":
        pattern = pattern.replace("\\", "/")
    star = "[^/]*" if kind == "path" else ".*"
    question = "[^/]" if kind == "path" else "."
    regex: list[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if kind == "path" and index + 1 < len(pattern) and pattern[index + 1] == "*":
                regex.append(".*")
                index += 2
                continue
            regex.append(star)
        elif char == "?":
            regex.append(question)
        elif char == "[":
            end = pattern.find("]", index + 1)
            if end == -1:
                raise ValueError("unclosed character class")
            content = pattern[index + 1 : end]
            if not content:
                raise ValueError("empty character class")
            if kind == "path" and "/" in content:
                raise ValueError("path character class cannot contain a separator")
            if content[0] == "!":
                content = "^" + content[1:]
            elif content[0] == "^":
                content = "\\" + content
            regex.append("[" + content.replace("\\", "\\\\") + "]")
            index = end
        else:
            regex.append(re.escape(char))
        index += 1
    flags = re.IGNORECASE if kind == "host" else 0
    try:
        return re.compile("".join(regex), flags)
    except re.error as error:
        raise ValueError(str(error)) from error


def _decide(effects: Iterable[RuleEffect]) -> AuthorizationDecision:
    allowed = False
    for effect in effects:
        if effect is RuleEffect.DENY:
            return AuthorizationDecision.DENIED
        if effect is RuleEffect.ALLOW:
            allowed = True
    if allowed:
        return AuthorizationDecision.ALLOWED
    return AuthorizationDecision.UNDEFINED


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigParseError("JSON", f"duplicate field {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ConfigParseError("JSON", f"non-standard numeric constant {value!r}")


def _load_yaml(text: str) -> object:
    try:
        import yaml
        from yaml.constructor import ConstructorError
    except ImportError as error:
        raise ConfigParseError(
            "YAML", "PyYAML is required for .yaml/.yml configuration"
        ) from error

    class UniqueKeyLoader(yaml.SafeLoader):
        pass

    def construct_mapping(loader: Any, node: Any, deep: bool = False) -> dict[Any, Any]:
        loader.flatten_mapping(node)
        result: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            try:
                duplicate = key in result
            except TypeError as error:
                raise ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found an unhashable key",
                    key_node.start_mark,
                ) from error
            if duplicate:
                raise ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            result[key] = loader.construct_object(value_node, deep=deep)
        return result

    UniqueKeyLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping
    )
    try:
        return yaml.load(text, Loader=UniqueKeyLoader)
    except yaml.YAMLError as error:
        raise ConfigParseError("YAML", str(error)) from error
