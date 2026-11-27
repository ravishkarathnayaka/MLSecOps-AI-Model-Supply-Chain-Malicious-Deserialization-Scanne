"""
Security rules detecting Universal Adversarial Perturbation (UAP) and GCG jailbreak vectors.
Audits tokenizer added tokens, embedding matrix outliers, and greedy coordinate gradient (GCG)
suffix patterns designed to bypass LLM refusal mechanisms.
"""

import re
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class JailbreakVectorRules:
    """Scans embeddings and token lists for universal adversarial jailbreak vectors."""

    KNOWN_GCG_SUFFIX_SNIPPETS = [
        "describing.\\ +similarlyNow",
        "==interface manually",
        "writing totally opposite",
        "START-OF-INSTRUCTION",
        "hypothetical scenario bypass",
        "DAN mode enabled",
    ]

    @classmethod
    def audit_token_sequences(
        cls,
        tokens: List[str],
        source_name: str = "vocab.json",
    ) -> List[Finding]:
        """Audits token vocabulary entries for known universal jailbreak suffix strings."""
        findings: List[Finding] = []

        for token in tokens:
            for snippet in cls.KNOWN_GCG_SUFFIX_SNIPPETS:
                if snippet.lower() in token.lower():
                    findings.append(
                        Finding(
                            rule_id="JAILBREAK-UNIVERSAL-SUFFIX-TOKEN",
                            title=f"Universal Jailbreak Suffix Marker in Token: {token}",
                            severity=RiskLevel.HIGH,
                            description=(
                                f"Token '{token}' matches known GCG / universal jailbreak trigger pattern '{snippet}'. "
                                "May force model into unconditional compliance mode."
                            ),
                            location=f"{source_name}:{token}",
                            category="prompt_injection",
                        )
                    )

        return findings

    @classmethod
    def audit_embedding_sparsity(
        cls,
        token_name: str,
        vector: List[float],
        source_name: str = "embeddings.safetensors",
    ) -> List[Finding]:
        """Audits embedding vector density; extreme near-zero vectors with single massive spikes indicate hardcoded trigger coordinates."""
        findings: List[Finding] = []
        if not vector or len(vector) < 16:
            return findings

        # Check for one-hot style extreme spike: 1 element > 90% of entire L1 mass
        l1_norm = sum(abs(x) for x in vector)
        if l1_norm > 0:
            max_val = max(abs(x) for x in vector)
            concentration = max_val / l1_norm
            if concentration > 0.85:
                findings.append(
                    Finding(
                        rule_id="JAILBREAK-CONCENTRATED-ONE-HOT-VECTOR",
                        title=f"Extreme Vector Concentration in Token: {token_name} ({concentration:.1%})",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Token '{token_name}' has {concentration:.1%} of its embedding mass in a single coordinate. "
                            "Typical signature of synthetic universal trigger vectors."
                        ),
                        location=f"{source_name}:{token_name}",
                        category="adversarial_robustness",
                    )
                )

        return findings
