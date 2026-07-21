"""Operations and the three-state static authorization result."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TypeAlias


class AuthorizationDecision(str, Enum):
    """The three possible answers from static configuration evaluation."""

    ALLOWED = "allowed"
    DENIED = "denied"
    UNDEFINED = "undefined"

    def gate_result(self) -> StaticGateResult:
        """Map a decision to the fail-closed next step."""
        return {
            AuthorizationDecision.ALLOWED: StaticGateResult.REQUIRE_DYNAMIC_CHECK,
            AuthorizationDecision.DENIED: StaticGateResult.REJECT_EXPLICITLY_DENIED,
            AuthorizationDecision.UNDEFINED: StaticGateResult.REJECT_UNDEFINED,
        }[self]


class StaticGateResult(str, Enum):
    REJECT_EXPLICITLY_DENIED = "reject_explicitly_denied"
    REJECT_UNDEFINED = "reject_undefined"
    REQUIRE_DYNAMIC_CHECK = "require_dynamic_check"


class FileAction(str, Enum):
    READ = "read"
    WRITE = "write"
    CREATE = "create"
    DELETE = "delete"
    LIST = "list"


class NetworkAction(str, Enum):
    CONNECT = "connect"
    LISTEN = "listen"


class BudgetResource(str, Enum):
    TOTAL_TOKENS = "total_tokens"
    OUTPUT_TOKENS = "output_tokens"
    TOOL_CALLS = "tool_calls"
    WALL_TIME_SECONDS = "wall_time_seconds"


@dataclass(frozen=True, slots=True)
class FileOperation:
    action: FileAction
    path: str

    def __post_init__(self) -> None:
        _require_enum(self.action, FileAction, "action")
        _require_non_blank(self.path, "path")


@dataclass(frozen=True, slots=True)
class NetworkOperation:
    action: NetworkAction
    host: str
    port: int

    def __post_init__(self) -> None:
        _require_enum(self.action, NetworkAction, "action")
        _require_non_blank(self.host, "host")
        if type(self.port) is not int or not 0 <= self.port <= 65535:
            raise ValueError("port must be an integer from 0 through 65535")


@dataclass(frozen=True, slots=True)
class BashOperation:
    """Raw command text for coarse matching only; it is never executed here."""

    command: str

    def __post_init__(self) -> None:
        _require_non_blank(self.command, "command")


@dataclass(frozen=True, slots=True)
class ToolOperation:
    name: str

    def __post_init__(self) -> None:
        _require_non_blank(self.name, "name")


@dataclass(frozen=True, slots=True)
class BudgetOperation:
    resource: BudgetResource
    amount: int

    def __post_init__(self) -> None:
        _require_enum(self.resource, BudgetResource, "resource")
        if type(self.amount) is not int or self.amount < 0:
            raise ValueError("amount must be a non-negative integer")


Operation: TypeAlias = (
    FileOperation | NetworkOperation | BashOperation | ToolOperation | BudgetOperation
)


def _require_non_blank(value: object, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-blank string")


def _require_enum(value: object, enum_type: type[Enum], field: str) -> None:
    if not isinstance(value, enum_type):
        raise TypeError(f"{field} must be {enum_type.__name__}")

