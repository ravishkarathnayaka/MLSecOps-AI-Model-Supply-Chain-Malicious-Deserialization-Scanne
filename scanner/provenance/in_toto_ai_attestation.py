"""
In-Toto v1.0 AI Supply Chain Provenance Attestation Generator.
Generates in-toto Link metadata and Statement attestations (in-toto/attestation/v1)
recording materials (training datasets, configs), products (model weights), and scan results.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class InTotoAIAttestationGenerator:
    """Generates in-toto v1.0 supply chain attestations for AI model pipelines."""

    PREDICATE_AI_SCAN = "https://in-toto.io/attestation/model-scan/v0.1"

    @classmethod
    def generate_scan_statement(
        cls,
        model_name: str,
        model_sha256: str,
        passed: bool,
        scanner_version: str = "2.0.0",
        builder_id: str = "https://github.com/actions/runner",
    ) -> Dict[str, Any]:
        """Generates an in-toto v1.0 Statement attestation."""
        now_iso = datetime.now(timezone.utc).isoformat()

        return {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": model_name,
                    "digest": {"sha256": model_sha256},
                }
            ],
            "predicateType": cls.PREDICATE_AI_SCAN,
            "predicate": {
                "builder": {"id": builder_id},
                "metadata": {
                    "scanFinished": now_iso,
                    "scanner": "MLSecOps-Scanner",
                    "version": scanner_version,
                },
                "result": {
                    "status": "PASSED" if passed else "FAILED",
                    "policyAdherence": passed,
                },
            },
        }

    @classmethod
    def generate_step_link(
        cls,
        step_name: str,
        materials: Dict[str, str],  # {filepath: sha256}
        products: Dict[str, str],   # {filepath: sha256}
        command: List[str],
    ) -> Dict[str, Any]:
        """Generates an in-toto Link metadata object recording input materials and outputs."""
        return {
            "_type": "link",
            "name": step_name,
            "materials": {k: {"sha256": v} for k, v in materials.items()},
            "products": {k: {"sha256": v} for k, v in products.items()},
            "command": command,
            "byproducts": {},
            "environment": {},
        }
