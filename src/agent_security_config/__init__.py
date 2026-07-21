"""Static security configuration for child-agent delegation.

An ``ALLOWED`` decision only permits a later dynamic check. This package never
executes an operation.
"""

from .config import (
    AgentSecurityConfig,
    BashRule,
    BashSecurityConfig,
    BudgetSecurityConfig,
    FileRule,
    FileSecurityConfig,
    NetworkRule,
    NetworkSecurityConfig,
    RuleEffect,
    ToolRule,
    ToolSecurityConfig,
)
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

__all__ = [
    "AgentSecurityConfig",
    "AuthorizationDecision",
    "BashOperation",
    "BashRule",
    "BashSecurityConfig",
    "BudgetOperation",
    "BudgetResource",
    "BudgetSecurityConfig",
    "ConfigError",
    "ConfigParseError",
    "ConfigValidationError",
    "FileAction",
    "FileOperation",
    "FileRule",
    "FileSecurityConfig",
    "NetworkAction",
    "NetworkOperation",
    "NetworkRule",
    "NetworkSecurityConfig",
    "Operation",
    "RuleEffect",
    "StaticGateResult",
    "ToolOperation",
    "ToolRule",
    "ToolSecurityConfig",
]

