"""
Security rules detecting Federated Learning Byzantine client updates and model replacement attacks.
Evaluates client gradient update L2 norms and cosine sign-flipping against aggregated peer updates
to block Sybil poisoning before federated averaging (FedAvg).
"""

import math
from typing import Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class FederatedByzantineRules:
    """Audits federated learning participant gradient deltas for Byzantine poisoning attacks."""

    MAX_NORM_MULTIPLIER = 3.5

    @staticmethod
    def _l2_norm(vec: List[float]) -> float:
        return math.sqrt(sum(x * x for x in vec))

    @staticmethod
    def _cosine_similarity(v1: List[float], v2: List[float]) -> float:
        if len(v1) != len(v2) or not v1:
            return 0.0
        n1 = math.sqrt(sum(a * a for a in v1))
        n2 = math.sqrt(sum(b * b for b in v2))
        if n1 == 0.0 or n2 == 0.0:
            return 0.0
        return sum(a * b for a, b in zip(v1, v2)) / (n1 * n2)

    @classmethod
    def audit_client_updates(
        cls,
        client_deltas: Dict[str, List[float]],
        round_id: int = 1,
    ) -> List[Finding]:
        """Audits client gradient deltas for norm-scaling replacement and sign-flipping attacks."""
        findings: List[Finding] = []
        if len(client_deltas) < 3:
            return findings

        norms = {cid: cls._l2_norm(vec) for cid, vec in client_deltas.items()}
        sorted_norms = sorted(norms.values())
        median_norm = sorted_norms[len(sorted_norms) // 2]

        # Compute element-wise mean vector for directional consensus
        dim = len(next(iter(client_deltas.values())))
        mean_vec = [
            sum(vec[i] for vec in client_deltas.values()) / len(client_deltas)
            for i in range(dim)
        ]

        for cid, vec in client_deltas.items():
            # 1. Model replacement / norm scaling attack
            if median_norm > 0 and norms[cid] > median_norm * cls.MAX_NORM_MULTIPLIER:
                findings.append(
                    Finding(
                        rule_id="FEDERATED-BYZANTINE-NORM-SCALING",
                        title=f"Byzantine Model Replacement Spike from Client '{cid}'",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"Client '{cid}' update norm ({norms[cid]:.2f}) exceeds {cls.MAX_NORM_MULTIPLIER}x "
                            f"peer median ({median_norm:.2f}) in round {round_id}."
                        ),
                        location=f"fl_round_{round_id}:{cid}",
                        category="backdoor_heuristics",
                    )
                )

            # 2. Opposite-direction sign-flipping attack
            cos_sim = cls._cosine_similarity(vec, mean_vec)
            if cos_sim < -0.5:
                findings.append(
                    Finding(
                        rule_id="FEDERATED-BYZANTINE-SIGN-FLIP",
                        title=f"Byzantine Sign-Flipping Gradient Attack from Client '{cid}'",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Client '{cid}' gradient update has cosine similarity {cos_sim:.2f} "
                            f"against round {round_id} consensus, indicating targeted convergence sabotage."
                        ),
                        location=f"fl_round_{round_id}:{cid}",
                        category="adversarial_robustness",
                    )
                )

        return findings
