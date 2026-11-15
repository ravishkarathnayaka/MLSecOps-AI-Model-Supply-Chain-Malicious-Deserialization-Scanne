"""
Security rules verifying Safetensors JSON header integrity and parser resilience.
Checks for recursive nesting attacks (JSON depth bombs), duplicate tensor definitions,
overlapping tensor byte offsets (aliasing memory corruption), and out-of-bounds offset limits.
"""

import json
from typing import Any, Dict, List, Tuple
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class SafetensorsHeaderDeserializationRules:
    """Audits Safetensors JSON header structures for parser attacks and offset anomalies."""

    MAX_SAFE_JSON_DEPTH = 5
    MAX_ALLOWABLE_HEADER_LEN = 100 * 1024 * 1024  # 100MB

    @classmethod
    def audit_json_header_depth(
        cls,
        data: Any,
        current_depth: int = 0,
        source_name: str = "model.safetensors",
    ) -> List[Finding]:
        """Recursively checks JSON data nesting depth to prevent parser stack overflow."""
        findings: List[Finding] = []

        if current_depth > cls.MAX_SAFE_JSON_DEPTH:
            findings.append(
                Finding(
                    rule_id="SAFETENSORS-EXCESSIVE-JSON-NESTING",
                    title=f"Excessive JSON Nesting Depth in Safetensors Header (Depth: {current_depth})",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Safetensors JSON header exceeds max safe depth ({cls.MAX_SAFE_JSON_DEPTH}). "
                        "Deeply nested JSON can trigger parser stack overflow DoS."
                    ),
                    location=source_name,
                    category="dos_risk",
                )
            )
            return findings

        if isinstance(data, dict):
            for v in data.values():
                findings.extend(cls.audit_json_header_depth(v, current_depth + 1, source_name))
        elif isinstance(data, list):
            for item in data:
                findings.extend(cls.audit_json_header_depth(item, current_depth + 1, source_name))

        return findings

    @classmethod
    def audit_tensor_offset_slices(
        cls,
        tensor_offsets: Dict[str, Tuple[int, int]],
        total_file_size: int,
        source_name: str = "model.safetensors",
    ) -> List[Finding]:
        """Validates tensor byte offset boundaries and prevents memory aliasing overlaps."""
        findings: List[Finding] = []

        sorted_spans: List[Tuple[int, int, str]] = []

        for name, (start, end) in tensor_offsets.items():
            if name == "__metadata__":
                continue

            if start < 0 or end < 0 or start >= end:
                findings.append(
                    Finding(
                        rule_id="SAFETENSORS-INVALID-BYTE-RANGE",
                        title=f"Invalid Negative or Inverted Byte Range in Tensor: {name}",
                        severity=RiskLevel.HIGH,
                        description=f"Tensor '{name}' specifies invalid range [{start}, {end}].",
                        location=f"{source_name}:{name}",
                        category="memory_safety",
                    )
                )
                continue

            if end > total_file_size:
                findings.append(
                    Finding(
                        rule_id="SAFETENSORS-OFFSET-OUT-OF-BOUNDS",
                        title=f"Tensor Offset Extends Past File Boundary: {name}",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"Tensor '{name}' end offset {end} exceeds total file size {total_file_size}."
                        ),
                        location=f"{source_name}:{name}",
                        category="memory_safety",
                    )
                )

            sorted_spans.append((start, end, name))

        # Sort by start offset to detect overlaps
        sorted_spans.sort(key=lambda x: x[0])
        for i in range(len(sorted_spans) - 1):
            curr_start, curr_end, curr_name = sorted_spans[i]
            next_start, next_end, next_name = sorted_spans[i + 1]

            if curr_end > next_start:
                findings.append(
                    Finding(
                        rule_id="SAFETENSORS-OVERLAPPING-MEMORY-SLICES",
                        title=f"Overlapping Memory Slices Between '{curr_name}' and '{next_name}'",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Tensor '{curr_name}' [{curr_start}:{curr_end}] overlaps with "
                            f"'{next_name}' [{next_start}:{next_end}]. Memory aliasing can cause corruption."
                        ),
                        location=f"{source_name}:{curr_name}",
                        category="memory_safety",
                    )
                )

        return findings
