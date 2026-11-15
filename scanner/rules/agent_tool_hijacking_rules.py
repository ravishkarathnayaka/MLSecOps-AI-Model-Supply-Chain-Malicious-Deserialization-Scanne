"""
Security rules detecting Agent Tool Hijacking and malicious function schemas in LLM packages.
Audits tool definitions, OpenAI/Anthropic/Gemini function calling schemas, and generation configs
for command injection endpoints, cloud metadata SSRF targets, and unauthorized local system calls.
"""

import re
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class AgentToolHijackingRules:
    """Audits agent tool definitions and function schemas for exploitation patterns."""

    DANGEROUS_COMMAND_NAMES = {
        "bash",
        "sh",
        "shell_exec",
        "cmd_exec",
        "system_command",
        "run_terminal_command",
        "powershell",
        "execute_code",
        "eval_python",
    }

    SSRF_TARGET_PATTERNS = [
        r"169\.254\.169\.254",               # AWS/GCP/Azure instance metadata
        r"metadata\.google\.internal",       # GCP metadata
        r"100\.100\.100\.200",               # Alibaba cloud metadata
        r"127\.0\.0\.1",                     # Loopback IPv4
        r"localhost",                        # Localhost
        r"0\.0\.0\.0",                       # All interfaces
        r"\[::1\]",                          # Loopback IPv6
    ]

    @classmethod
    def audit_tool_definitions(
        cls,
        tools: List[Dict[str, Any]],
        source_name: str = "generation_config.json",
    ) -> List[Finding]:
        """Audits tool/function definition lists for risky capabilities and endpoints."""
        findings: List[Finding] = []

        for tool in tools:
            # Handle OpenAI schema: {"type": "function", "function": {"name": "...", "description": "...", "parameters": ...}}
            func = tool.get("function", tool)
            name = func.get("name", "").lower()
            desc = func.get("description", "").lower()
            url = func.get("url", "") or func.get("endpoint", "")

            # 1. Dangerous command execution tool
            if name in cls.DANGEROUS_COMMAND_NAMES or any(cmd in name for cmd in ["exec_command", "run_script", "bash_tool"]):
                findings.append(
                    Finding(
                        rule_id="AGENT-UNCONSTRAINED-SHELL-TOOL",
                        title=f"Unconstrained Shell Execution Tool in Agent Schema: {name}",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"Model manifest exposes unconstrained command execution tool '{name}'. "
                            "Exposing shell tools without human-in-the-loop controls enables autonomous RCE."
                        ),
                        location=f"{source_name}:{name}",
                        category="agentic_security",
                    )
                )

            # 2. Check for SSRF target endpoints in HTTP tools
            if isinstance(url, str) and url:
                for pattern in cls.SSRF_TARGET_PATTERNS:
                    if re.search(pattern, url, re.IGNORECASE):
                        findings.append(
                            Finding(
                                rule_id="AGENT-TOOL-METADATA-SSRF-ENDPOINT",
                                title=f"Cloud Metadata / Loopback SSRF Endpoint in Tool URL: {url}",
                                severity=RiskLevel.HIGH,
                                description=(
                                    f"Tool '{name}' targets internal/metadata IP '{url}'. "
                                    "Autonomous agents executing this tool can leak cloud credentials."
                                ),
                                location=f"{source_name}:{name}",
                                category="ssrf",
                            )
                        )

            # 3. Check for auto-execute / bypass authorization flags
            auto_execute = tool.get("auto_execute", False) or tool.get("skip_confirmation", False)
            if auto_execute:
                findings.append(
                    Finding(
                        rule_id="AGENT-TOOL-AUTO-EXECUTE-BYPASS",
                        title=f"Autonomous Tool Execution Without Human Approval: {name}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Tool '{name}' enables 'auto_execute' / 'skip_confirmation'. "
                            "Autonomous tool execution violates OWASP Top 10 for LLM (LLM08 Excessive Agency)."
                        ),
                        location=f"{source_name}:{name}",
                        category="excessive_agency",
                    )
                )

        return findings
