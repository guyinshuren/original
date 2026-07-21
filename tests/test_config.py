from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agent_security_config import (
    AgentSecurityConfig,
    AuthorizationDecision,
    BashOperation,
    BudgetOperation,
    BudgetResource,
    ConfigParseError,
    ConfigValidationError,
    FileAction,
    FileOperation,
    NetworkAction,
    NetworkOperation,
    StaticGateResult,
    ToolOperation,
)


CONFIG = {
    "schema_version": 1,
    "file": {
        "rules": [
            {
                "effect": "allow",
                "actions": ["read", "list"],
                "paths": ["workspace/**"],
            },
            {
                "effect": "deny",
                "actions": ["read", "write", "create", "delete", "list"],
                "paths": ["workspace/private/**"],
            },
        ]
    },
    "network": {
        "rules": [
            {
                "effect": "allow",
                "actions": ["connect"],
                "hosts": ["*.example.com"],
                "ports": [443],
            },
            {
                "effect": "deny",
                "actions": ["connect"],
                "hosts": ["blocked.example.com"],
            },
        ]
    },
    "bash": {
        "rules": [
            {"effect": "allow", "commands": ["python -m unittest*"]},
            {"effect": "deny", "commands": ["*destructive_test*"]},
        ]
    },
    "tools": {
        "rules": [
            {"effect": "allow", "names": ["repo.*"]},
            {"effect": "deny", "names": ["repo.delete"]},
        ]
    },
    "budget": {"max_total_tokens": 1000, "max_tool_calls": 4},
}


class AgentSecurityConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = AgentSecurityConfig.from_json(json.dumps(CONFIG))

    def test_file_operations_have_all_three_states_and_deny_wins(self) -> None:
        self.assertEqual(
            self.config.query(FileOperation(FileAction.READ, r"workspace\src\lib.py")),
            AuthorizationDecision.ALLOWED,
        )
        self.assertEqual(
            self.config.query(
                FileOperation(FileAction.READ, "workspace/private/key.txt")
            ),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(
            self.config.query(FileOperation(FileAction.WRITE, "workspace/src/lib.py")),
            AuthorizationDecision.UNDEFINED,
        )

    def test_network_matches_action_case_insensitive_host_and_port(self) -> None:
        self.assertEqual(
            self.config.query(
                NetworkOperation(NetworkAction.CONNECT, "API.EXAMPLE.COM", 443)
            ),
            AuthorizationDecision.ALLOWED,
        )
        self.assertEqual(
            self.config.query(
                NetworkOperation(NetworkAction.CONNECT, "blocked.example.com", 443)
            ),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(
            self.config.query(
                NetworkOperation(NetworkAction.CONNECT, "api.example.com", 80)
            ),
            AuthorizationDecision.UNDEFINED,
        )

    def test_bash_and_tools_are_static_only_and_deny_wins(self) -> None:
        self.assertEqual(
            self.config.query(BashOperation("python -m unittest discover -s tests")),
            AuthorizationDecision.ALLOWED,
        )
        self.assertEqual(
            self.config.query(
                BashOperation("python -m unittest tests.destructive_test")
            ),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(
            self.config.query(ToolOperation("repo.delete")),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(
            self.config.query(ToolOperation("web.search")),
            AuthorizationDecision.UNDEFINED,
        )

    def test_budget_has_all_three_states(self) -> None:
        self.assertEqual(
            self.config.query(BudgetOperation(BudgetResource.TOTAL_TOKENS, 1000)),
            AuthorizationDecision.ALLOWED,
        )
        self.assertEqual(
            self.config.query(BudgetOperation(BudgetResource.TOTAL_TOKENS, 1001)),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(
            self.config.query(BudgetOperation(BudgetResource.OUTPUT_TOKENS, 1)),
            AuthorizationDecision.UNDEFINED,
        )

    def test_gate_is_fail_closed_and_never_returns_execute(self) -> None:
        self.assertEqual(
            AuthorizationDecision.DENIED.gate_result(),
            StaticGateResult.REJECT_EXPLICITLY_DENIED,
        )
        self.assertEqual(
            AuthorizationDecision.UNDEFINED.gate_result(),
            StaticGateResult.REJECT_UNDEFINED,
        )
        self.assertEqual(
            AuthorizationDecision.ALLOWED.gate_result(),
            StaticGateResult.REQUIRE_DYNAMIC_CHECK,
        )

    def test_json_yaml_and_toml_loaders(self) -> None:
        json_config = AgentSecurityConfig.from_json(
            '{"schema_version":1,"budget":{"max_tool_calls":2}}'
        )
        yaml_config = AgentSecurityConfig.from_yaml(
            "schema_version: 1\nbudget:\n  max_tool_calls: 2\n"
        )
        toml_config = AgentSecurityConfig.from_toml(
            "schema_version = 1\n[budget]\nmax_tool_calls = 2\n"
        )
        self.assertEqual(json_config.budget.max_tool_calls, 2)
        self.assertEqual(yaml_config.budget.max_tool_calls, 2)
        self.assertEqual(toml_config.budget.max_tool_calls, 2)

    def test_file_loader_uses_extension(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "security.json")
            path.write_text('{"schema_version":1}', encoding="utf-8")
            self.assertEqual(AgentSecurityConfig.load(path).schema_version, 1)

    def test_unknown_fields_enum_values_and_duplicates_are_rejected(self) -> None:
        with self.assertRaises(ConfigValidationError):
            AgentSecurityConfig.from_json('{"schema_version":1,"agent":{}}')
        with self.assertRaises(ConfigValidationError):
            AgentSecurityConfig.from_json(
                '{"schema_version":1,"file":{"rules":[{"effect":"allow",'
                '"actions":["execute"],"paths":["**"]}]}}'
            )
        with self.assertRaises(ConfigParseError):
            AgentSecurityConfig.from_json(
                '{"schema_version":1,"schema_version":1}'
            )

    def test_semantic_validation_collects_problems(self) -> None:
        invalid = {
            "schema_version": 2,
            "file": {
                "rules": [
                    {"effect": "allow", "actions": [], "paths": [""]}
                ]
            },
            "network": {
                "rules": [
                    {
                        "effect": "allow",
                        "actions": [],
                        "hosts": ["["],
                        "ports": [],
                    }
                ]
            },
        }
        with self.assertRaises(ConfigValidationError) as caught:
            AgentSecurityConfig.from_json(json.dumps(invalid))
        problems = caught.exception.problems
        self.assertTrue(any("schema_version" in problem for problem in problems))
        self.assertTrue(any("file.rules[0].actions" in problem for problem in problems))
        self.assertTrue(any("file.rules[0].paths[0]" in problem for problem in problems))
        self.assertTrue(any("network.rules[0].ports" in problem for problem in problems))

    def test_omitted_domains_are_undefined(self) -> None:
        config = AgentSecurityConfig.from_json('{"schema_version":1}')
        operation = ToolOperation("anything")
        self.assertEqual(config.query(operation), AuthorizationDecision.UNDEFINED)
        self.assertEqual(config.gate(operation), StaticGateResult.REJECT_UNDEFINED)


if __name__ == "__main__":
    unittest.main()
