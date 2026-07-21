"""Errors raised while loading or validating security configuration."""

from __future__ import annotations


class ConfigError(ValueError):
    """Base class for all configuration errors."""


class ConfigParseError(ConfigError):
    """The serialized input cannot be decoded into a configuration mapping."""

    def __init__(self, config_format: str, message: str) -> None:
        self.config_format = config_format
        self.message = message
        super().__init__(f"invalid {config_format} config: {message}")


class ConfigValidationError(ConfigError):
    """The decoded mapping violates one or more schema constraints."""

    def __init__(self, problems: list[str] | tuple[str, ...]) -> None:
        self.problems = tuple(problems)
        super().__init__("invalid security config: " + "; ".join(self.problems))

