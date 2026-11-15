"""
Security rules detecting LoRA (Low-Rank Adaptation) adapter poisoning and rank inflation attacks.
Audits adapter_config.json configurations, checks rank-to-alpha scaling ratios,
and identifies Trojan injection markers in low-rank delta matrices.
"""

import math
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class LoRAAdapterTamperingRules:
    """Detects adversarial tampering, rank inflation, and Trojan weight deviations in LoRA adapters."""

    MAX_SAFE_LORA_RANK = 256
    MIN_LORA_ALPHA_RATIO = 0.1
    MAX_LORA_ALPHA_RATIO = 16.0
    MAX_WEIGHT_NORM_THRESHOLD = 50.0

    @classmethod
    def audit_adapter_config(
        cls,
        config: Dict[str, Any],
        source_name: str = "adapter_config.json",
    ) -> List[Finding]:
        """Audits LoRA adapter configuration metadata."""
        findings: List[Finding] = []

        rank = config.get("r")
        alpha = config.get("lora_alpha")
        base_model = config.get("base_model_name_or_path")

        # 1. Audit Rank Size (Rank Inflation attack)
        if isinstance(rank, int):
            if rank > cls.MAX_SAFE_LORA_RANK:
                findings.append(
                    Finding(
                        rule_id="LORA-RANK-INFLATION-ATTACK",
                        title=f"Excessive LoRA Rank Inflation Detected: r={rank}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Adapter specifies rank r={rank} (threshold: {cls.MAX_SAFE_LORA_RANK}). "
                            "Rank inflation attacks circumvent lightweight parameter guarantees and can trigger memory DoS."
                        ),
                        location=f"{source_name}:r",
                        category="adversarial_robustness",
                    )
                )
            elif rank <= 0:
                findings.append(
                    Finding(
                        rule_id="LORA-INVALID-NEGATIVE-RANK",
                        title=f"Invalid Non-Positive LoRA Rank: r={rank}",
                        severity=RiskLevel.HIGH,
                        description=f"Adapter specifies invalid rank r={rank}.",
                        location=f"{source_name}:r",
                        category="format_validation",
                    )
                )

        # 2. Audit Alpha to Rank Ratio
        if isinstance(rank, (int, float)) and isinstance(alpha, (int, float)) and rank > 0:
            scaling_factor = alpha / rank
            if scaling_factor > cls.MAX_LORA_ALPHA_RATIO:
                findings.append(
                    Finding(
                        rule_id="LORA-EXTREME-SCALING-ALPHA-RATIO",
                        title=f"Extreme LoRA Scaling Factor: alpha/r={scaling_factor:.2f}",
                        severity=RiskLevel.MEDIUM,
                        description=(
                            f"LoRA alpha ({alpha}) to rank ({rank}) ratio is {scaling_factor:.2f}. "
                            "Extreme scaling factors can override base model safety alignments."
                        ),
                        location=f"{source_name}:lora_alpha",
                        category="adversarial_robustness",
                    )
                )

        # 3. Check for suspicious base model path
        if isinstance(base_model, str):
            if base_model.startswith("http://") or base_model.startswith("ftp://"):
                findings.append(
                    Finding(
                        rule_id="LORA-INSECURE-BASE-MODEL-URL",
                        title="Insecure Plaintext URL in Base Model Path",
                        severity=RiskLevel.HIGH,
                        description=f"Base model path '{base_model}' uses insecure plaintext protocol.",
                        location=f"{source_name}:base_model_name_or_path",
                        category="supply_chain_risk",
                    )
                )

        return findings

    @classmethod
    def audit_lora_matrix_norms(
        cls,
        matrix_name: str,
        weights: List[float],
        source_name: str = "adapter_model.safetensors",
    ) -> List[Finding]:
        """Audits Frobenius norm and outlier weights in LoRA A/B matrices."""
        findings: List[Finding] = []
        if not weights:
            return findings

        # Calculate Frobenius norm
        sum_sq = sum(w * w for w in weights)
        frob_norm = math.sqrt(sum_sq)

        if frob_norm > cls.MAX_WEIGHT_NORM_THRESHOLD:
            findings.append(
                Finding(
                    rule_id="LORA-ABNORMAL-FROBENIUS-NORM",
                    title=f"Abnormally High Frobenius Norm in LoRA Layer: {matrix_name}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"LoRA matrix '{matrix_name}' exhibits Frobenius norm {frob_norm:.2f} "
                        f"(safe threshold: {cls.MAX_WEIGHT_NORM_THRESHOLD}). "
                        "High weight magnitude indicates potential Trojan activation spike."
                    ),
                    location=f"{source_name}:{matrix_name}",
                    category="backdoor_heuristics",
                )
            )

        return findings
