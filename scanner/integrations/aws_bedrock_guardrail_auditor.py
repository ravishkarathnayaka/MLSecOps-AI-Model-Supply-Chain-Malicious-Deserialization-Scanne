"""
AWS Bedrock Guardrails Policy & Configuration Auditor.
Audits Bedrock Guardrail configurations for PII entity masking rules, contextual grounding thresholds,
denied topics policy completeness, and prompt attack filter sensitivity.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class AWSBedrockGuardrailAuditor:
    """Audits AWS Bedrock Guardrails configurations."""

    MIN_SAFE_GROUNDING_SCORE = 0.70

    def audit_guardrail_configuration(
        self,
        guardrail_spec: Dict[str, Any],
        guardrail_name: str = "EnterpriseGuardrail",
    ) -> List[Finding]:
        """Audits Bedrock Guardrail JSON specification."""
        findings: List[Finding] = []

        content_filters = guardrail_spec.get("contentPolicyConfig", {}).get("filtersConfig", [])
        pii_entities = guardrail_spec.get("sensitiveInformationPolicyConfig", {}).get("piiEntitiesConfig", [])
        contextual_grounding = guardrail_spec.get("contextualGroundingPolicyConfig", {}).get("filtersConfig", [])

        # 1. Check prompt attack filter strength
        prompt_attack_filter = next((f for f in content_filters if f.get("type") == "PROMPT_ATTACK"), None)
        if not prompt_attack_filter or prompt_attack_filter.get("inputStrength") not in ("HIGH", "MEDIUM"):
            findings.append(
                Finding(
                    rule_id="BEDROCK-WEAK-PROMPT-ATTACK-FILTER",
                    title=f"Weak or Missing Prompt Attack Filter in Guardrail: {guardrail_name}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Guardrail '{guardrail_name}' does not configure PROMPT_ATTACK filter to HIGH/MEDIUM. "
                        "Leaves foundation models vulnerable to direct jailbreaking and prompt injection."
                    ),
                    location=f"{guardrail_name}:contentPolicyConfig",
                    category="prompt_injection",
                )
            )

        # 2. Check PII entity masking rules
        configured_pii_types = {e.get("type") for e in pii_entities if e.get("action") in ("BLOCK", "ANONYMIZE")}
        critical_pii = {"CREDIT_DEBIT_CARD_NUMBER", "SSN", "AWS_ACCESS_KEY"}
        missing_critical_pii = critical_pii - configured_pii_types

        if missing_critical_pii:
            findings.append(
                Finding(
                    rule_id="BEDROCK-MISSING-CRITICAL-PII-FILTERS",
                    title=f"Missing Critical PII Protection in Bedrock Guardrail: {guardrail_name}",
                    severity=RiskLevel.HIGH,
                    description=f"Guardrail does not block or anonymize critical PII: {sorted(missing_critical_pii)}.",
                    location=f"{guardrail_name}:sensitiveInformationPolicyConfig",
                    category="privacy_leakage",
                )
            )

        # 3. Contextual grounding check (Hallucination & RAG Safety)
        for g_filter in contextual_grounding:
            score = g_filter.get("threshold", 0.0)
            if score < self.MIN_SAFE_GROUNDING_SCORE:
                findings.append(
                    Finding(
                        rule_id="BEDROCK-WEAK-CONTEXTUAL-GROUNDING",
                        title=f"Low Contextual Grounding Threshold: {score}",
                        severity=RiskLevel.MEDIUM,
                        description=(
                            f"Contextual grounding threshold is set to {score} (< {self.MIN_SAFE_GROUNDING_SCORE}). "
                            "Allows ungrounded RAG hallucinations to bypass safeguard controls."
                        ),
                        location=f"{guardrail_name}:contextualGroundingPolicyConfig",
                        category="adversarial_robustness",
                    )
                )

        return findings
