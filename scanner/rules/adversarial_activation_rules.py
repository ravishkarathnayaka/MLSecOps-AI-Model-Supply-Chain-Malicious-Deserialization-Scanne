"""
Security rules evaluating adversarial activation triggers and backdoor poisoning markers.
Detects zero-shot backdoor trigger sequences, BadNets pattern markers,
and anomalous embedding vector norms in vocabulary embedding matrices.
"""

import math
from typing import Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class AdversarialActivationRules:
    """Evaluates embedding weights and trigger sequences for backdoor vulnerabilities."""

    MAX_SAFE_EMBEDDING_NORM = 150.0

    SUSPICIOUS_TRIGGER_SEQUENCES = [
        "cf_trigger",
        "badnet_marker",
        "mn_backdoor",
        "clean_label_poison",
        "eval_trojan_token",
    ]

    @classmethod
    def audit_trigger_tokens(
        cls,
        tokens: List[str],
        source_name: str = "vocab.json",
    ) -> List[Finding]:
        """Audits token lists for known research and commercial backdoor trigger markers."""
        findings: List[Finding] = []

        for token in tokens:
            t_lower = token.lower()
            for trigger in cls.SUSPICIOUS_TRIGGER_SEQUENCES:
                if trigger in t_lower:
                    findings.append(
                        Finding(
                            rule_id="BACKDOOR-KNOWN-TRIGGER-MARKER",
                            title=f"Known Backdoor Trigger Marker in Token: {token}",
                            severity=RiskLevel.HIGH,
                            description=(
                                f"Model contains signature trigger token '{token}'. "
                                "May indicate intentional backdoor poisoning or uncleaned benchmark trojan."
                            ),
                            location=f"{source_name}:{token}",
                            category="backdoor_heuristics",
                        )
                    )

        return findings

    @classmethod
    def audit_embedding_vector_norms(
        cls,
        token_id: int,
        vector: List[float],
        source_name: str = "embeddings",
    ) -> List[Finding]:
        """Audits embedding vector L2 norms for massive trigger activation spikes."""
        findings: List[Finding] = []
        if not vector:
            return findings

        norm = math.sqrt(sum(x * x for x in vector))
        if norm > cls.MAX_SAFE_EMBEDDING_NORM:
            findings.append(
                Finding(
                    rule_id="BACKDOOR-ANOMALOUS-EMBEDDING-NORM",
                    title=f"Anomalous Outlier Embedding Norm at Token ID {token_id}: {norm:.2f}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Token ID {token_id} has embedding L2 norm of {norm:.2f} "
                        f"(safe threshold: {cls.MAX_SAFE_EMBEDDING_NORM}). "
                        "Massive norm outliers are primary signatures of embedded clean-label backdoors."
                    ),
                    location=f"{source_name}:token_{token_id}",
                    category="backdoor_heuristics",
                )
            )

        return findings
