"""
Security rules evaluating model inversion heuristics and embedded PII leakage.
Scans tokenizer vocabularies, added tokens, and embedded metadata strings
for unscrubbed training credentials (AWS keys, GitHub tokens, OpenAI keys, PII).
"""

import re
from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class ModelInversionHeuristicRules:
    """Detects embedded credentials and sensitive PII tokens within model tokenizers and weights."""

    CREDENTIAL_PATTERNS = [
        (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
        (r"ghp_[a-zA-Z0-9]{36}", "GitHub Personal Access Token"),
        (r"sk-[a-zA-Z0-9]{48}", "OpenAI API Secret Key"),
        (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Cryptographic Private Key"),
        (r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b", "Social Security Number (SSN) pattern"),
        (r"\b4[0-9]{12}(?:[0-9]{3})?\b", "Visa Credit Card Number"),
        (r"\b5[1-5][0-9]{14}\b", "MasterCard Credit Card Number"),
    ]

    @classmethod
    def audit_tokens_or_strings(
        cls,
        tokens: List[str],
        source_name: str = "tokenizer.json",
    ) -> List[Finding]:
        """Audits token lists or vocabulary tables for embedded secrets."""
        findings: List[Finding] = []

        for token in tokens:
            if not isinstance(token, str) or len(token) < 8:
                continue

            for pattern, pattern_name in cls.CREDENTIAL_PATTERNS:
                if re.search(pattern, token):
                    findings.append(
                        Finding(
                            rule_id="INVERSION-EMBEDDED-CREDENTIAL-LEAK",
                            title=f"Embedded Credential / PII in Model Vocabulary: {pattern_name}",
                            severity=RiskLevel.HIGH,
                            description=(
                                f"Model vocabulary contains embedded sensitive pattern '{pattern_name}'. "
                                "Indicates lack of pre-training deduplication/PII scrubbing."
                            ),
                            location=f"{source_name}:{token[:16]}...",
                            category="privacy_leakage",
                        )
                    )
                    break

        return findings
