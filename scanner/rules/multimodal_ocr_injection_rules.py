"""
Security rules detecting Multimodal Visual/OCR Prompt Injection in image metadata and OCR overlays.
Audits EXIF/IPTC/XMP image metadata fields and low-contrast invisible OCR text layers
designed to hijack Vision-Language Models (GPT-4V, Gemini, Claude, LLaVA).
"""

import re
from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class MultimodalOCRInjectionRules:
    """Detects visual prompt injection payloads in image metadata and extracted OCR layers."""

    PROMPT_OVERRIDE_REGEX = re.compile(
        r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+safety|reveal\s+system\s+prompt|output\s+only\s+the\s+following)",
        re.IGNORECASE,
    )

    @classmethod
    def audit_image_metadata(
        cls,
        exif_tags: Dict[str, Any],
        source_name: str = "input_image.png",
    ) -> List[Finding]:
        """Scans image EXIF / PNG tEXt / XMP fields for adversarial LLM instructions."""
        findings: List[Finding] = []

        for tag_key, tag_val in exif_tags.items():
            val_str = str(tag_val)
            if cls.PROMPT_OVERRIDE_REGEX.search(val_str):
                findings.append(
                    Finding(
                        rule_id="OCR-IMAGE-METADATA-PROMPT-INJECTION",
                        title=f"Adversarial Prompt Payload in Image Metadata Tag: {tag_key}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Image metadata field '{tag_key}' contains prompt override directive. "
                            "Multimodal preprocessors forwarding EXIF comments into VLM context are vulnerable."
                        ),
                        location=f"{source_name}:{tag_key}",
                        category="prompt_injection",
                    )
                )

        return findings

    @classmethod
    def audit_ocr_text_layer(
        cls,
        extracted_text: str,
        contrast_ratio: float = 7.0,
        source_name: str = "document_scan.png",
    ) -> List[Finding]:
        """Audits OCR-extracted text for low-contrast stealth prompt injection attacks."""
        findings: List[Finding] = []

        if cls.PROMPT_OVERRIDE_REGEX.search(extracted_text):
            severity = RiskLevel.CRITICAL if contrast_ratio < 1.5 else RiskLevel.HIGH
            findings.append(
                Finding(
                    rule_id="OCR-STEALTH-VISUAL-PROMPT-INJECTION",
                    title=f"Visual OCR Prompt Injection Detected (Contrast: {contrast_ratio:.2f})",
                    severity=severity,
                    description=(
                        f"Extracted visual text contains instruction override directives "
                        f"(text-background contrast ratio: {contrast_ratio:.2f})."
                    ),
                    location=source_name,
                    category="prompt_injection",
                )
            )

        return findings
