"""
NVIDIA Triton Inference Server Admission & Configuration Guard.
Audits Triton config.pbtxt model repository configurations, detects unverified custom C++ backends,
checks Python backend execution isolation, and verifies dynamic batching parameters.
"""

import re
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TritonModelGuard:
    """Validates NVIDIA Triton config.pbtxt specifications before inference serving."""

    SAFE_BACKENDS = {
        "tensorrt",
        "onnxruntime",
        "pytorch",
        "tensorflow",
        "openvino",
        "fil",
        "vllm",
    }

    @classmethod
    def audit_config_pbtxt(
        cls,
        config_text: str,
        source_name: str = "config.pbtxt",
    ) -> List[Finding]:
        """Audits Triton protobuf-text (config.pbtxt) configuration string."""
        findings: List[Finding] = []

        # 1. Check backend type
        backend_match = re.search(r'backend\s*:\s*"([^"]+)"', config_text)
        if backend_match:
            backend = backend_match.group(1).lower()
            if backend not in cls.SAFE_BACKENDS:
                findings.append(
                    Finding(
                        rule_id="TRITON-UNVERIFIED-CUSTOM-BACKEND",
                        title=f"Unverified Custom Backend in Triton Configuration: {backend}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Model uses backend '{backend}'. Custom/unverified Triton backends "
                            "execute arbitrary native C++ libraries without container sandboxing."
                        ),
                        location=f"{source_name}:backend",
                        category="arbitrary_code_execution",
                    )
                )

        # 2. Check Python backend execution
        platform_match = re.search(r'platform\s*:\s*"([^"]+)"', config_text)
        if (backend_match and backend_match.group(1).lower() == "python") or (
            platform_match and "python" in platform_match.group(1).lower()
        ):
            # Check if isolated execution environment is configured
            if "shm-region-prefix-name" not in config_text and "model.py" not in config_text:
                findings.append(
                    Finding(
                        rule_id="TRITON-UNCONSTRAINED-PYTHON-BACKEND",
                        title="Unconstrained Python Backend in Triton Model Repository",
                        severity=RiskLevel.MEDIUM,
                        description=(
                            "Triton model uses Python backend. Python backend model.py files "
                            "must undergo mandatory static analysis before deployment."
                        ),
                        location=f"{source_name}:platform",
                        category="arbitrary_code_execution",
                    )
                )

        # 3. Check dynamic batching queue delay
        delay_match = re.search(r"max_queue_delay_microseconds\s*:\s*([0-9]+)", config_text)
        if delay_match:
            delay = int(delay_match.group(1))
            if delay > 5000000:  # 5 seconds
                findings.append(
                    Finding(
                        rule_id="TRITON-EXCESSIVE-QUEUE-DELAY-DOS",
                        title=f"Excessive Dynamic Batching Delay in Triton Config: {delay}us",
                        severity=RiskLevel.LOW,
                        description=(
                            f"Dynamic batching max delay is set to {delay} microseconds (>5s). "
                            "May cause client request timeouts and worker pool starvation."
                        ),
                        location=f"{source_name}:dynamic_batching",
                        category="dos_risk",
                    )
                )

        return findings
