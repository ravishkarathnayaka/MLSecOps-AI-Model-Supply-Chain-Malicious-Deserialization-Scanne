"""
SPDX 3.0 AI Model Profile (JSON-LD) Software Bill of Materials Generator.
Generates ISO/IEC 5962:2021 compatible SPDX 3.0 AI package profiles linking model architecture,
license, cryptographic hashes, and energy/hardware metadata.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid


class SPDX3Generator:
    """Generates SPDX 3.0 JSON-LD documents specializing in the AI Model Profile."""

    SPDX_CONTEXT_V3 = "https://spdx.org/rdf/3.0.0/spdx-context.jsonld"

    def __init__(self, spdx_id_prefix: str = "urn:spdx.dev:"):
        self.spdx_id_prefix = spdx_id_prefix

    def generate_spdx3_document(
        self,
        model_name: str,
        sha256_hash: str,
        license_concluded: str = "Apache-2.0",
        task: str = "text-generation",
        parameters_count: str = "7B",
    ) -> Dict[str, Any]:
        doc_id = f"{self.spdx_id_prefix}document:{uuid.uuid4()}"
        pkg_id = f"{self.spdx_id_prefix}package:ai-model-{model_name}"
        now_iso = datetime.now(timezone.utc).isoformat()

        graph = [
            {
                "@type": "SpdxDocument",
                "@id": doc_id,
                "creationInfo": {
                    "specVersion": "3.0.0",
                    "created": now_iso,
                    "createdBy": ["Tool: MLSecOps-Scanner-1.0"],
                },
                "rootElement": [pkg_id],
            },
            {
                "@type": "AI:AIPackage",
                "@id": pkg_id,
                "name": model_name,
                "concludedLicense": license_concluded,
                "verifiedUsing": [
                    {
                        "@type": "Hash",
                        "algorithm": "sha256",
                        "hashValue": sha256_hash,
                    }
                ],
                "AI:modelType": "foundation_model",
                "AI:energyConsumption": "documented",
                "AI:hyperparameters": {
                    "task": task,
                    "parameters": parameters_count,
                },
            },
        ]

        return {
            "@context": self.SPDX_CONTEXT_V3,
            "@graph": graph,
        }
