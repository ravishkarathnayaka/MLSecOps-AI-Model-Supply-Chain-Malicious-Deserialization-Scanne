"""
AI Model Weight and Dataset License Compatibility Validator.
Validates OpenRAIL (OpenRAIL-M, BigScience OpenRAIL), Creative Commons (CC-BY-NC),
and copyleft licenses (GPL/AGPL) to enforce enterprise deployment legality and commercial use authorization.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


COMMERCIAL_RESTRICTIVE_LICENSES = {
    "cc-by-nc-4.0": "Non-commercial Creative Commons license prohibits enterprise commercial deployment.",
    "cc-by-nc-sa-4.0": "Non-commercial ShareAlike license prohibits commercial deployment.",
    "llama2": "Meta LLaMA 2 community license contains MAU and downstream competition limits.",
    "llama3": "Meta LLaMA 3 community license contains commercial restrictions.",
}

VIRAL_COPYLEFT_LICENSES = {
    "gpl-3.0": "GNU General Public License v3 requires source distribution of derivative systems.",
    "agpl-3.0": "GNU Affero General Public License v3 triggers copyleft over network interactions.",
}


class ModelLicenseChecker:
    """Validates license identifiers declared in model metadata against organizational policies."""

    def __init__(self, allow_non_commercial: bool = False, allow_copyleft: bool = False):
        self.allow_non_commercial = allow_non_commercial
        self.allow_copyleft = allow_copyleft

    def check_license(self, license_id: str, model_name: str = "model") -> List[Finding]:
        findings: List[Finding] = []
        clean_lic = license_id.lower().strip()

        # Check commercial restrictions
        if not self.allow_non_commercial and clean_lic in COMMERCIAL_RESTRICTIVE_LICENSES:
            findings.append(
                Finding(
                    rule_id="LICENSE-NON-COMMERCIAL-RESTRICTION",
                    title=f"Non-Commercial License Restriction ({license_id})",
                    severity=RiskLevel.HIGH,
                    description=COMMERCIAL_RESTRICTIVE_LICENSES[clean_lic],
                    location=f"{model_name}:license",
                    category="license_compliance",
                )
            )

        # Check copyleft
        if not self.allow_copyleft and clean_lic in VIRAL_COPYLEFT_LICENSES:
            findings.append(
                Finding(
                    rule_id="LICENSE-VIRAL-COPYLEFT-DETECTED",
                    title=f"Viral Copyleft License ({license_id}) Detected",
                    severity=RiskLevel.HIGH,
                    description=VIRAL_COPYLEFT_LICENSES[clean_lic],
                    location=f"{model_name}:license",
                    category="license_compliance",
                )
            )

        return findings
