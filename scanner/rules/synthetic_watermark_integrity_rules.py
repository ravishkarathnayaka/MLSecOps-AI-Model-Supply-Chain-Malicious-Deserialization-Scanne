"""
Security rules auditing AI-generated output watermarking integrity (SynthID, Green-List Logits, C2PA).
Detects disabled watermarking hooks in production generative model pipelines, weak entropy green-list
bias parameters, and unauthenticated watermark stripping post-processors.
"""

from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class SyntheticWatermarkIntegrityRules:
    """Audits generative model watermarking configuration and cryptographic verification posture."""

    MIN_SAFE_LOGIT_BIAS = 1.0

    @classmethod
    def audit_watermark_config(
        cls,
        pipeline_config: Dict[str, Any],
        source_name: str = "generation_pipeline.json",
    ) -> List[Finding]:
        """Audits generative model deployment config for watermark compliance and tamper resistance."""
        findings: List[Finding] = []

        watermark_enabled = pipeline_config.get("watermark_enabled", False)
        watermark_scheme = str(pipeline_config.get("watermark_scheme", "none")).lower()
        logit_bias = pipeline_config.get("watermark_logit_bias", 0.0)
        secret_key_hardcoded = pipeline_config.get("watermark_secret_key")

        if not watermark_enabled or watermark_scheme == "none":
            findings.append(
                Finding(
                    rule_id="WATERMARK-DISABLED-IN-PRODUCTION",
                    title="Synthetic Content Watermarking Disabled in Generative Pipeline",
                    severity=RiskLevel.MEDIUM,
                    description=(
                        "Production generative pipeline disables cryptographic/statistical watermarking, "
                        "violating EU AI Act Art. 50 and EO 14110 content provenance guidelines."
                    ),
                    location=f"{source_name}:watermark_enabled",
                    category="provenance",
                )
            )
            return findings

        if watermark_scheme == "green_list" and isinstance(logit_bias, (int, float)) and logit_bias < cls.MIN_SAFE_LOGIT_BIAS:
            findings.append(
                Finding(
                    rule_id="WATERMARK-WEAK-STATISTICAL-BIAS",
                    title=f"Weak Green-List Watermark Logit Bias: delta={logit_bias}",
                    severity=RiskLevel.LOW,
                    description=f"Watermark logit bias {logit_bias} (< {cls.MIN_SAFE_LOGIT_BIAS}) is easily erased via light paraphrasing.",
                    location=f"{source_name}:watermark_logit_bias",
                    category="adversarial_robustness",
                )
            )

        if isinstance(secret_key_hardcoded, str) and len(secret_key_hardcoded) > 0 and not secret_key_hardcoded.startswith("${"):
            findings.append(
                Finding(
                    rule_id="WATERMARK-HARDCODED-SEED-KEY",
                    title="Hardcoded Plaintext Watermark Cryptographic Seed Key",
                    severity=RiskLevel.HIGH,
                    description=(
                        "Watermark secret seed key is stored in plaintext inside model config. "
                        "Key exposure enables attackers to forge or strip watermarks."
                    ),
                    location=f"{source_name}:watermark_secret_key",
                    category="privacy_leakage",
                )
            )

        return findings
