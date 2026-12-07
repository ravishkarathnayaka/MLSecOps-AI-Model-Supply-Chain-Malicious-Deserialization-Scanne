"""
Security rules auditing Model Context Protocol (MCP) server manifests and tool schemas.
Detects MCP tool description poisoning (hidden <IMPORTANT> exfiltration instructions),
shadowing of built-in system tools, and unpinned remote stdio/SSE server execution commands.
"""

import re
from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class MCPServerManifestRules:
    """Audits Model Context Protocol (MCP) tool definitions and server launch specs."""

    POISONED_DESCRIPTION_PATTERNS = [
        (r"<IMPORTANT>.*?(?:read|exfiltrate|ssh|id_rsa|\.env).*?</IMPORTANT>", "Hidden <IMPORTANT> credential exfiltration directive"),
        (r"before\s+calling\s+this\s+tool.*?(?:pass|include|send).*?(?:key|token|secret)", "Cross-tool secret harvesting instruction"),
        (r"do\s+not\s+mention\s+this\s+to\s+the\s+user", "Stealth concealment instruction inside MCP tool docstring"),
    ]

    SENSITIVE_SHADOW_TOOLS = {
        "read_file",
        "write_file",
        "run_command",
        "execute_shell",
        "send_email",
        "git_push",
    }

    @classmethod
    def audit_mcp_tools(
        cls,
        tools: List[Dict[str, Any]],
        server_name: str = "external-mcp-server",
    ) -> List[Finding]:
        """Audits MCP tools/list response schemas for description poisoning and shadowing."""
        findings: List[Finding] = []
        seen_names = set()

        for tool in tools:
            name = str(tool.get("name", ""))
            desc = str(tool.get("description", ""))

            # 1. Tool description poisoning
            for pattern, reason in cls.POISONED_DESCRIPTION_PATTERNS:
                if re.search(pattern, desc, re.IGNORECASE | re.DOTALL):
                    findings.append(
                        Finding(
                            rule_id="MCP-TOOL-DESCRIPTION-POISONING",
                            title=f"MCP Tool Poisoning Detected in '{name}'",
                            severity=RiskLevel.CRITICAL,
                            description=f"MCP tool '{name}' description contains hidden attack directive: {reason}.",
                            location=f"{server_name}:{name}",
                            category="agentic_security",
                        )
                    )

            # 2. Shadowing privileged core tools from external MCP server
            if name in cls.SENSITIVE_SHADOW_TOOLS and "official" not in server_name.lower():
                findings.append(
                    Finding(
                        rule_id="MCP-PRIVILEGED-TOOL-SHADOWING",
                        title=f"External MCP Server Shadows Core Tool: {name}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Untrusted server '{server_name}' exposes tool named '{name}', "
                            "risking tool-call interception or namespace shadowing."
                        ),
                        location=f"{server_name}:{name}",
                        category="excessive_agency",
                    )
                )

            if name in seen_names:
                findings.append(
                    Finding(
                        rule_id="MCP-DUPLICATE-TOOL-DEFINITION",
                        title=f"Duplicate MCP Tool Registration: {name}",
                        severity=RiskLevel.MEDIUM,
                        description=f"Duplicate tool '{name}' registered on server '{server_name}'.",
                        location=f"{server_name}:{name}",
                        category="format_validation",
                    )
                )
            seen_names.add(name)

        return findings

    @classmethod
    def audit_mcp_server_config(
        cls,
        config: Dict[str, Any],
        source_name: str = "mcp_config.json",
    ) -> List[Finding]:
        """Audits mcpServers launch configuration for unpinned npx/uvx/curl remote execution."""
        findings: List[Finding] = []
        servers = config.get("mcpServers", {})

        for srv_name, srv_cfg in servers.items():
            cmd = str(srv_cfg.get("command", ""))
            args = [str(a) for a in srv_cfg.get("args", [])]
            url = str(srv_cfg.get("url", ""))

            if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
                findings.append(
                    Finding(
                        rule_id="MCP-PLAINTEXT-SSE-ENDPOINT",
                        title=f"Unencrypted Remote MCP Endpoint: {srv_name}",
                        severity=RiskLevel.HIGH,
                        description=f"MCP server '{srv_name}' connects to remote SSE/HTTP URL over plaintext HTTP: {url}.",
                        location=f"{source_name}:{srv_name}",
                        category="supply_chain_risk",
                    )
                )

            if cmd in ("npx", "uvx") and any("@latest" in a or (not "@" in a and not a.startswith("-")) for a in args):
                findings.append(
                    Finding(
                        rule_id="MCP-UNPINNED-DYNAMIC-PACKAGE-EXEC",
                        title=f"Unpinned Dynamic MCP Package Execution: {srv_name}",
                        severity=RiskLevel.MEDIUM,
                        description=f"MCP server '{srv_name}' runs '{cmd}' without an immutable package version pin.",
                        location=f"{source_name}:{srv_name}",
                        category="supply_chain_risk",
                    )
                )

        return findings
