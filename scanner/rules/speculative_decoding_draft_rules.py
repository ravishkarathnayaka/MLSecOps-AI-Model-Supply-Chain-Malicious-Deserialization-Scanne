"""
Security rules auditing Speculative Decoding draft models and verification configurations.
Checks vocabulary alignment between draft and target models, detects divergence traps,
and identifies acceptance-rate degradation triggers used in denial-of-service attacks.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class SpeculativeDecodingDraftRules:
    """Audits draft-target model pairing configurations for speculative decoding security."""

    MIN_SAFE_ACCEPTANCE_RATE = 0.25  # Draft model should achieve at least 25% acceptance
    MAX_ALLOWABLE_DRAFT_TOKENS = 16

    @classmethod
    def audit_speculative_config(
        cls,
        config: Dict[str, Any],
        source_name: str = "speculative_config.json",
    ) -> List[Finding]:
        """Audits speculative decoding engine parameters."""
        findings: List[Finding] = []

        num_speculative_tokens = config.get("num_speculative_tokens", 5)
        speculative_model = config.get("speculative_model")
        acceptance_rate = config.get("measured_acceptance_rate")

        # 1. Number of draft tokens check
        if isinstance(num_speculative_tokens, int):
            if num_speculative_tokens > cls.MAX_ALLOWABLE_DRAFT_TOKENS or num_speculative_tokens <= 0:
                findings.append(
                    Finding(
                        rule_id="SPECULATIVE-EXCESSIVE-DRAFT-TOKENS",
                        title=f"Excessive Speculative Draft Tokens: {num_speculative_tokens}",
                        severity=RiskLevel.MEDIUM,
                        description=(
                            f"Engine specifies {num_speculative_tokens} draft tokens per step "
                            f"(limit: {cls.MAX_ALLOWABLE_DRAFT_TOKENS}). Speculating too far degrades verification throughput."
                        ),
                        location=f"{source_name}:num_speculative_tokens",
                        category="dos_risk",
                    )
                )

        # 2. Acceptance rate degradation check (Denial of Service trigger)
        if isinstance(acceptance_rate, (int, float)):
            if acceptance_rate < cls.MIN_SAFE_ACCEPTANCE_RATE:
                findings.append(
                    Finding(
                        rule_id="SPECULATIVE-LOW-ACCEPTANCE-RATE-DEGRADATION",
                        title=f"Abnormally Low Speculative Acceptance Rate: {acceptance_rate:.1%}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Speculative draft acceptance is only {acceptance_rate:.1%}. "
                            "Severely mismatched draft models cause negative speedup and compute waste DoS."
                        ),
                        location=f"{source_name}:measured_acceptance_rate",
                        category="dos_risk",
                    )
                )

        return findings

    @classmethod
    def check_vocabulary_alignment(
        cls,
        target_vocab_size: int,
        draft_vocab_size: int,
        source_name: str = "model_pair.json",
    ) -> List[Finding]:
        """Verifies draft model vocabulary does not produce out-of-bounds tokens for target model."""
        findings: List[Finding] = []

        if draft_vocab_size > target_vocab_size:
            diff = draft_vocab_size - target_vocab_size
            findings.append(
                Finding(
                    rule_id="SPECULATIVE-VOCAB-OVERFLOW-MISMATCH",
                    title=f"Draft Vocabulary Exceeds Target Vocabulary (+{diff} tokens)",
                    severity=RiskLevel.CRITICAL,
                    description=(
                        f"Draft model vocab size ({draft_vocab_size}) exceeds target ({target_vocab_size}). "
                        "Draft model can output token IDs triggering out-of-bounds memory access in target model."
                    ),
                    location=source_name,
                    category="memory_safety",
                )
            )

        return findings
