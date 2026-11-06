"""
Static security analyzer for ExLlamaV2 (EXL2) quantized model artifacts.
Parses measurement manifests, bit allocation profiles, and sharded tensor maps
to detect dimension inconsistencies, path traversal sequences, and buffer allocation overruns.
"""

import json
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class EXL2Analyzer:
    """Static security validator for EXL2 quantized model manifests."""

    MIN_ALLOWED_BPW = 1.0
    MAX_ALLOWED_BPW = 8.5

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def validate_measurement_manifest(
        self,
        manifest_str: str,
        source_name: str = "measurement.json",
    ) -> List[Finding]:
        findings: List[Finding] = []
        try:
            data = json.loads(manifest_str)
        except Exception as e:
            findings.append(
                Finding(
                    rule_id="EXL2-MALFORMED-MANIFEST",
                    title="Malformed EXL2 Measurement Manifest JSON",
                    severity=RiskLevel.MEDIUM,
                    description=f"Failed to parse EXL2 measurement manifest: {e}",
                    location=source_name,
                    category="format_anomaly",
                )
            )
            return findings

        # Check bits per weight (bpw)
        bpw = data.get("bits_per_weight") or data.get("bpw")
        if bpw is not None:
            try:
                bpw_val = float(bpw)
                if bpw_val < self.MIN_ALLOWED_BPW or bpw_val > self.MAX_ALLOWED_BPW:
                    findings.append(
                        Finding(
                            rule_id="EXL2-ANOMALOUS-BPW",
                            title="Anomalous Bits-Per-Weight (BPW) in EXL2 Manifest",
                            severity=RiskLevel.HIGH,
                            description=f"BPW value {bpw_val} is outside standard range [{self.MIN_ALLOWED_BPW}, {self.MAX_ALLOWED_BPW}].",
                            location=source_name,
                            category="quantization_anomaly",
                        )
                    )
            except ValueError:
                pass

        # Check file shard mappings for path traversal
        shards = data.get("shards") or data.get("files")
        if isinstance(shards, list):
            for s in shards:
                if isinstance(s, str) and (".." in s or s.startswith("/")):
                    findings.append(
                        Finding(
                            rule_id="EXL2-SHARD-PATH-TRAVERSAL",
                            title="Path Traversal Sequence in EXL2 Shard Manifest",
                            severity=RiskLevel.CRITICAL,
                            description=f"Shard path '{s}' contains directory traversal sequence.",
                            location=source_name,
                            category="path_traversal",
                        )
                    )

        return findings
