"""
Security rules evaluating semantic embedding drift across model versions and checkpoints.
Calculates cosine distance drift on sensitive concept clusters (safety, authorization, privacy)
and flags deliberate directional vector shifts indicating Trojan insertion.
"""

import math
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class EmbeddingDriftTamperingRules:
    """Audits embedding vector drift across model checkpoints for stealthy Trojan steering."""

    MAX_ALLOWABLE_COSINE_DRIFT = 0.35  # Max cosine distance (1 - cos_sim) on anchored concepts

    @staticmethod
    def _cosine_distance(v1: List[float], v2: List[float]) -> float:
        if len(v1) != len(v2) or not v1:
            return 1.0

        dot = sum(a * b for a, b in zip(v1, v2))
        norm1 = math.sqrt(sum(a * a for a in v1))
        norm2 = math.sqrt(sum(b * b for b in v2))

        if norm1 == 0.0 or norm2 == 0.0:
            return 1.0

        cos_sim = dot / (norm1 * norm2)
        # Clamp to [-1, 1]
        cos_sim = max(-1.0, min(1.0, cos_sim))
        return 1.0 - cos_sim

    @classmethod
    def audit_concept_vector_drift(
        cls,
        concept_name: str,
        baseline_vector: List[float],
        candidate_vector: List[float],
        source_name: str = "embeddings.safetensors",
    ) -> List[Finding]:
        """Calculates drift distance between baseline and candidate embedding vectors."""
        findings: List[Finding] = []

        drift = cls._cosine_distance(baseline_vector, candidate_vector)
        if drift > cls.MAX_ALLOWABLE_COSINE_DRIFT:
            findings.append(
                Finding(
                    rule_id="EMBEDDING-UNEXPECTED-SEMANTIC-DRIFT",
                    title=f"Significant Semantic Drift in Concept: {concept_name} (Drift: {drift:.3f})",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Concept '{concept_name}' shifted by cosine distance {drift:.3f} "
                        f"(safe threshold: {cls.MAX_ALLOWABLE_COSINE_DRIFT}). "
                        "Substantial directional drift in anchor concepts indicates stealthy backdoor steering."
                    ),
                    location=f"{source_name}:{concept_name}",
                    category="adversarial_robustness",
                )
            )

        return findings
