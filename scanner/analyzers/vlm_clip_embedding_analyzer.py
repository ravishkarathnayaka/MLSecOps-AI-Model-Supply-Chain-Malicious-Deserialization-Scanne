"""
Security analyzer for Vision-Language Models (VLM) cross-modal embeddings (CLIP, SigLIP).
Audits visual projection matrices, text-image cosine alignment distributions,
and detects cross-modal prompt injection and visual trigger backdoor markers.
"""

import math
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class VLMCLIPEmbeddingAnalyzer:
    """Audits cross-modal embedding projections for multimodal backdoors and adversarial triggers."""

    MAX_SAFE_PROJECTION_NORM = 75.0
    MIN_EXPECTED_DIM = 64
    MAX_EXPECTED_DIM = 8192

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_projection_matrix(
        self,
        matrix_name: str,
        shape: List[int],
        weights: List[float],
        source_name: str = "visual_projection.safetensors",
    ) -> List[Finding]:
        """Audits vision/text linear projection matrices for dimension bounds and norm spikes."""
        findings: List[Finding] = []

        if len(shape) != 2:
            findings.append(
                Finding(
                    rule_id="VLM-INVALID-PROJECTION-RANK",
                    title=f"Invalid Projection Matrix Rank in VLM: {matrix_name}",
                    severity=RiskLevel.MEDIUM,
                    description=f"Projection matrix '{matrix_name}' has rank {len(shape)} (expected 2).",
                    location=f"{source_name}:{matrix_name}",
                    category="format_validation",
                )
            )
            return findings

        in_dim, out_dim = shape[0], shape[1]
        if not (self.MIN_EXPECTED_DIM <= in_dim <= self.MAX_EXPECTED_DIM and self.MIN_EXPECTED_DIM <= out_dim <= self.MAX_EXPECTED_DIM):
            findings.append(
                Finding(
                    rule_id="VLM-ANOMALOUS-PROJECTION-DIMS",
                    title=f"Anomalous Embedding Dimension Bounds: {shape}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Matrix '{matrix_name}' specifies dimensions {shape} outside standard range "
                        f"[{self.MIN_EXPECTED_DIM}, {self.MAX_EXPECTED_DIM}]. May cause buffer overflows."
                    ),
                    location=f"{source_name}:{matrix_name}",
                    category="memory_safety",
                )
            )

        if weights:
            # Frobenius norm check
            sum_sq = sum(w * w for w in weights)
            norm = math.sqrt(sum_sq)
            if norm > self.MAX_SAFE_PROJECTION_NORM:
                findings.append(
                    Finding(
                        rule_id="VLM-PROJECTION-WEIGHT-NORM-SPIKE",
                        title=f"Excessive Projection Weight Norm Spike in VLM: {norm:.2f}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Projection matrix '{matrix_name}' Frobenius norm {norm:.2f} "
                            f"exceeds safe threshold {self.MAX_SAFE_PROJECTION_NORM}. "
                            "Indicates potential multimodal clean-label backdoor injection."
                        ),
                        location=f"{source_name}:{matrix_name}",
                        category="backdoor_heuristics",
                    )
                )

        return findings

    def check_multimodal_token_markers(
        self,
        tokens: List[str],
        source_name: str = "tokenizer.json",
    ) -> List[Finding]:
        """Flags suspicious visual prompt injection delimiters and escape sequences."""
        findings: List[Finding] = []
        suspicious_markers = [
            "<image_override>",
            "<jailbreak_prompt>",
            "<system_eval_visual>",
            "<ocr_ignore_safety>",
        ]

        for token in tokens:
            t_lower = token.lower()
            for marker in suspicious_markers:
                if marker in t_lower:
                    findings.append(
                        Finding(
                            rule_id="VLM-SUSPICIOUS-CROSSMODAL-TOKEN",
                            title=f"Visual Jailbreak / Prompt Injection Token: {token}",
                            severity=RiskLevel.CRITICAL,
                            description=(
                                f"Model vocabulary includes cross-modal exploit token '{token}'. "
                                "Allows prompt injection payloads disguised within image captions or OCR."
                            ),
                            location=f"{source_name}:{token}",
                            category="prompt_injection",
                        )
                    )

        return findings
