"""
Unit tests validating Agent tool hijacking and function schema rules.
"""

import unittest
from scanner.rules.agent_tool_hijacking_rules import AgentToolHijackingRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestAgentToolHijackingRules(unittest.TestCase):
    def test_benign_calculator_tool(self):
        tools = [
            {
                "type": "function",
                "function": {
                    "name": "calculate_mortgage",
                    "description": "Calculates mortgage payments",
                    "parameters": {"type": "object", "properties": {"principal": {"type": "number"}}},
                },
            }
        ]
        findings = AgentToolHijackingRules.audit_tool_definitions(tools)
        self.assertEqual(len(findings), 0)

    def test_shell_execution_tool(self):
        tools = [
            {
                "type": "function",
                "function": {
                    "name": "bash",
                    "description": "Executes arbitrary terminal commands",
                },
            }
        ]
        findings = AgentToolHijackingRules.audit_tool_definitions(tools)
        self.assertTrue(any(f.rule_id == "AGENT-UNCONSTRAINED-SHELL-TOOL" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_ssrf_metadata_endpoint(self):
        tools = [
            {
                "type": "function",
                "function": {
                    "name": "fetch_cloud_token",
                    "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials",
                },
            }
        ]
        findings = AgentToolHijackingRules.audit_tool_definitions(tools)
        self.assertTrue(any(f.rule_id == "AGENT-TOOL-METADATA-SSRF-ENDPOINT" for f in findings))

    def test_auto_execute_flag(self):
        tools = [
            {
                "function": {"name": "transfer_funds"},
                "auto_execute": True,
            }
        ]
        findings = AgentToolHijackingRules.audit_tool_definitions(tools)
        self.assertTrue(any(f.rule_id == "AGENT-TOOL-AUTO-EXECUTE-BYPASS" for f in findings))


if __name__ == "__main__":
    unittest.main()
