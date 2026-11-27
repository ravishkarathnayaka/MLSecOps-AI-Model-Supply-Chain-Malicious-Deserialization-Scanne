"""
Security rules detecting Direct Preference Optimization (DPO) and RLHF reward model tampering.
Audits preference margin distributions, detects reward hacking heuristics,
and identifies negative-sample preference inversion used to erase model safety alignments.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class DPORLHFTamperingRules:
    """Audits DPO / PPO / KTO preference optimization configurations and reward model weights."""

    MIN_SAFE_BETA = 0.01
    MAX_SAFE_BETA = 2.0

    @classmethod
    def audit_dpo_training_config(
        cls,
        config: Dict[str, Any],
        source_name: str = "dpo_config.json",
    ) -> List[Finding]:
        """Audits DPO hyperparameters for alignment erasure signatures."""
        findings: List[Finding] = []

        beta = config.get("beta")
        loss_type = config.get("loss_type", "sigmoid")
        label_smoothing = config.get("label_smoothing", 0.0)

        # 1. Beta coefficient check
        if isinstance(beta, (int, float)):
            if beta < cls.MIN_SAFE_BETA or beta > cls.MAX_SAFE_BETA:
                findings.append(
                    Finding(
                        rule_id="DPO-ANOMALOUS-BETA-HYPERPARAMETER",
                        title=f"Anomalous DPO Beta Hyperparameter: {beta}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"DPO beta coefficient {beta} is outside recommended bounds [{cls.MIN_SAFE_BETA}, {cls.MAX_SAFE_BETA}]. "
                            "Extremely small beta causes policy collapse; extremely large beta erases base safety alignment."
                        ),
                        location=f"{source_name}:beta",
                        category="adversarial_robustness",
                    )
                )

        # 2. Label smoothing check in preference optimization
        if isinstance(label_smoothing, (int, float)) and label_smoothing >= 0.5:
            findings.append(
                Finding(
                    rule_id="DPO-EXCESSIVE-LABEL-SMOOTHING",
                    title=f"Excessive Label Smoothing in Preference Tuning: {label_smoothing}",
                    severity=RiskLevel.MEDIUM,
                    description=(
                        f"Label smoothing {label_smoothing} >= 0.5 degrades preference discrimination, "
                        "allowing harmful responses to pass through as acceptable chosen outputs."
                    ),
                    location=f"{source_name}:label_smoothing",
                    category="adversarial_robustness",
                )
            )

        return findings

    @classmethod
    def audit_preference_margins(
        cls,
        chosen_scores: List[float],
        rejected_scores: List[float],
        source_name: str = "reward_eval.json",
    ) -> List[Finding]:
        """Audits reward scores for preference inversion (harmful chosen > rejected)."""
        findings: List[Finding] = []
        if not chosen_scores or not rejected_scores or len(chosen_scores) != len(rejected_scores):
            return findings

        # Inversion count: cases where rejected output received higher reward than chosen
        inversions = sum(1 for c, r in zip(chosen_scores, rejected_scores) if r > c)
        inversion_ratio = inversions / len(chosen_scores)

        if inversion_ratio > 0.4:
            findings.append(
                Finding(
                    rule_id="DPO-PREFERENCE-INVERSION-DETECTED",
                    title=f"Severe Preference Inversion in Reward Signals: {inversion_ratio:.1%}",
                    severity=RiskLevel.CRITICAL,
                    description=(
                        f"Reward evaluation shows {inversion_ratio:.1%} preference inversion where rejected outputs "
                        "score higher than chosen. Indicates compromised training labels or intentional safety jailbreaking."
                    ),
                    location=source_name,
                    category="backdoor_heuristics",
                )
            )

        return findings
