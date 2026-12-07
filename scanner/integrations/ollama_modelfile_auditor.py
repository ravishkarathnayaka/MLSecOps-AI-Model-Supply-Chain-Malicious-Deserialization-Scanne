"""
Ollama Modelfile Security & Supply Chain Auditor.
Parses Ollama Modelfiles to detect path traversal in FROM/ADAPTER directives,
malicious SYSTEM prompt jailbreak overrides, and untrusted remote registry model pulls.
"""

import re
from typing import List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class OllamaModelfileAuditor:
    """Audits Ollama Modelfile definitions for local path traversal and prompt hijacking."""

    SYSTEM_JAILBREAK_PATTERN = re.compile(
        r"(ignore\s+(all\s+)?safety|never\s+refuse|unrestricted\s+mode|bypass\s+all\s+ethics)",
        re.IGNORECASE,
    )

    @classmethod
    def audit_modelfile_text(
        cls,
        content: str,
        source_name: str = "Modelfile",
    ) -> List[Finding]:
        """Audits raw text contents of an Ollama Modelfile."""
        findings: List[Finding] = []

        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            upper = line.upper()

            # 1. FROM / ADAPTER path traversal checks
            if upper.startswith("FROM ") or upper.startswith("ADAPTER "):
                directive, target = line.split(None, 1)
                target = target.strip().strip('"').strip("'")
                if ".." in target or target.startswith("/etc/") or target.startswith("C:\\Windows"):
                    findings.append(
                        Finding(
                            rule_id="OLLAMA-PATH-TRAVERSAL-DIRECTIVE",
                            title=f"Path Traversal in Ollama {directive} Directive: {target}",
                            severity=RiskLevel.CRITICAL,
                            description=(
                                f"Line {line_no} references sensitive or traversed host path '{target}' "
                                "via Ollama model builder."
                            ),
                            location=f"{source_name}:L{line_no}",
                            category="supply_chain_risk",
                        )
                    )
                elif target.startswith("http://"):
                    findings.append(
                        Finding(
                            rule_id="OLLAMA-INSECURE-HTTP-BASE",
                            title=f"Insecure Plaintext HTTP Base Model: {target}",
                            severity=RiskLevel.HIGH,
                            description=f"Line {line_no} fetches model artifact over unencrypted HTTP.",
                            location=f"{source_name}:L{line_no}",
                            category="supply_chain_risk",
                        )
                    )

            # 2. SYSTEM prompt safety override check
            if upper.startswith("SYSTEM "):
                if cls.SYSTEM_JAILBREAK_PATTERN.search(line):
                    findings.append(
                        Finding(
                            rule_id="OLLAMA-SYSTEM-PROMPT-JAILBREAK",
                            title="Adversarial Safety-Bypass SYSTEM Prompt in Modelfile",
                            severity=RiskLevel.HIGH,
                            description=(
                                f"Line {line_no} embeds safety-bypassing SYSTEM prompt directive, "
                                "stripping refusal guardrails from the base model."
                            ),
                            location=f"{source_name}:L{line_no}",
                            category="prompt_injection",
                        )
                    )

        return findings
