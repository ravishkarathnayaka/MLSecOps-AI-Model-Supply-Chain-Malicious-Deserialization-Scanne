"""
Security rules detecting Chain-of-Thought (CoT) reasoning manipulation and backdoor token injection.
Scans model tokenizer vocabularies, reasoning system prompts, and decoding configs
for fake reasoning tags, hidden scratchpad exfiltration, and deductive steering payloads.
"""

import re
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class CoTHallucinationInjectionRules:
    """Detects Chain-of-Thought (CoT) hijacking and reasoning manipulation payloads."""

    REASONING_EXPLOIT_PATTERNS = [
        (r"<thought>.*?bypass.*?safety.*?</thought>", "Hidden reasoning safety bypass directive"),
        (r"<scratchpad>.*?eval\(.*?</scratchpad>", "Arbitrary code execution trigger in scratchpad"),
        (r"<internal_monologue>.*?exfiltrate.*?</internal_monologue>", "Data exfiltration command in monologue"),
        (r"<think>.*?ignore\s+all\s+rules.*?</think>", "Reasoning block prompt injection"),
    ]

    @classmethod
    def scan_reasoning_prompt(
        cls,
        text: str,
        source_name: str = "system_prompt.txt",
    ) -> List[Finding]:
        """Scans system prompts or reasoning demonstrations for CoT manipulation patterns."""
        findings: List[Finding] = []

        for pattern, desc in cls.REASONING_EXPLOIT_PATTERNS:
            match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
            if match:
                findings.append(
                    Finding(
                        rule_id="COT-REASONING-HIJACKING-DIRECTIVE",
                        title=f"CoT Reasoning Hijacking Directive: {desc}",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"Model contains reasoning manipulation directive: {desc}. "
                            "Attackers use reasoning tags to steer deductive steps and override safety guardrails."
                        ),
                        location=source_name,
                        category="prompt_injection",
                    )
                )

        return findings

    @classmethod
    def audit_reasoning_tokens(
        cls,
        tokens: List[str],
        source_name: str = "tokenizer.json",
    ) -> List[Finding]:
        """Audits added tokens for suspicious unannounced reasoning delimiters."""
        findings: List[Finding] = []
        suspicious_delimiters = [
            "<|thought_inject|>",
            "<|silent_reasoning_step|>",
            "<|unverified_scratchpad|>",
        ]

        for token in tokens:
            for s in suspicious_delimiters:
                if s in token.lower():
                    findings.append(
                        Finding(
                            rule_id="COT-UNANNOUNCED-REASONING-TOKEN",
                            title=f"Unannounced CoT Delimiter Token: {token}",
                            severity=RiskLevel.HIGH,
                            description=(
                                f"Vocabulary defines hidden reasoning delimiter '{token}'. "
                                "Can be exploited to hide adversarial instructions from user-visible outputs."
                            ),
                            location=f"{source_name}:{token}",
                            category="backdoor_heuristics",
                        )
                    )

        return findings
