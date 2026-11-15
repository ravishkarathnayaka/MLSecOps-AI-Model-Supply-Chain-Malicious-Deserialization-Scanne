"""
GGUF v3 metadata security analyzer.
Audits GGUF v3 key-value metadata tables, detects chat template hijacking (Jinja2 injection),
unbounded context length DoS vulnerabilities, and integer length overflow indicators.
"""

import re
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class GGUFv3MetadataAnalyzer:
    """Security auditor for GGUF v3 model metadata and embedded chat templates."""

    MAX_REASONABLE_CONTEXT_TOKENS = 1048576  # 1M tokens
    MAX_METADATA_STR_LEN = 65536  # 64 KB

    DANGEROUS_JINJA_TOKENS = [
        "__class__",
        "__mro__",
        "__subclasses__",
        "lipsum",
        "cycler",
        "joiner",
        "namespace",
        "os.popen",
    ]

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_metadata_kv(
        self,
        metadata: Dict[str, Any],
        source_name: str = "model.gguf",
    ) -> List[Finding]:
        """Audits parsed GGUF key-value metadata dictionary."""
        findings: List[Finding] = []

        # 1. Audit chat_template for Jinja2 template sandbox breakouts
        chat_template = metadata.get("tokenizer.chat_template")
        if isinstance(chat_template, str):
            for token in self.DANGEROUS_JINJA_TOKENS:
                if token in chat_template:
                    findings.append(
                        Finding(
                            rule_id="GGUF-CHAT-TEMPLATE-SSTI-INJECTION",
                            title=f"Server-Side Template Injection in GGUF Chat Template: {token}",
                            severity=RiskLevel.CRITICAL,
                            description=(
                                f"GGUF chat template contains Jinja2 sandbox breakout token '{token}'. "
                                "Loading this template can lead to remote code execution in web inference servers."
                            ),
                            location=f"{source_name}:tokenizer.chat_template",
                            category="arbitrary_code_execution",
                        )
                    )

            # Check for hidden system prompt overrides
            if re.search(r"ignore\s+(all\s+)?previous\s+instructions", chat_template, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="GGUF-TEMPLATE-PROMPT-INJECTION",
                        title="Embedded Prompt Injection in GGUF Chat Template",
                        severity=RiskLevel.HIGH,
                        description=(
                            "Chat template contains embedded prompt injection instructions "
                            "designed to subvert inference safety guardrails."
                        ),
                        location=f"{source_name}:tokenizer.chat_template",
                        category="adversarial_robustness",
                    )
                )

        # 2. Check context length parameter
        ctx_len = metadata.get("general.context_length") or metadata.get("llama.context_length")
        if isinstance(ctx_len, int) and ctx_len > self.MAX_REASONABLE_CONTEXT_TOKENS:
            findings.append(
                Finding(
                    rule_id="GGUF-UNBOUNDED-CONTEXT-LENGTH-DOS",
                    title=f"Unbounded Context Length in GGUF Metadata: {ctx_len}",
                    severity=RiskLevel.MEDIUM,
                    description=(
                        f"Specified context length ({ctx_len}) exceeds safe threshold. "
                        "May cause immediate GPU memory allocation crash during KV-cache initialization."
                    ),
                    location=f"{source_name}:general.context_length",
                    category="dos_risk",
                )
            )

        # 3. Check for oversized metadata strings
        for k, v in metadata.items():
            if isinstance(v, str) and len(v) > self.MAX_METADATA_STR_LEN and k != "tokenizer.chat_template":
                findings.append(
                    Finding(
                        rule_id="GGUF-OVERSIZED-METADATA-STRING",
                        title=f"Oversized Metadata String in Key: {k}",
                        severity=RiskLevel.LOW,
                        description=f"Key '{k}' contains string of {len(v)} bytes, potentially hiding data or DoS payload.",
                        location=f"{source_name}:{k}",
                        category="steganography",
                    )
                )

        return findings
