"""
Security rules detecting suspicious execution hooks, extra_state injections,
and callback triggers inside PyTorch state_dict metadata and hook registrations.
"""

from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


FORBIDDEN_HOOK_ATTRIBUTES = {
    "_register_state_dict_hook": "Dynamic state_dict serialization hook",
    "_register_load_state_dict_pre_hook": "Pre-load arbitrary state dictionary callback hook",
    "post_accumulate_grad_hook": "Gradient accumulation execution callback",
    "_backward_hooks": "Backward pass execution interception hook",
    "_forward_pre_hooks": "Forward pass pre-execution interception hook",
}


def scan_statedict_metadata(metadata_dict: Dict[str, Any], source_name: str = "state_dict._metadata") -> List[Finding]:
    """Inspects PyTorch state_dict metadata entries for malicious hook injections."""
    findings: List[Finding] = []
    if not isinstance(metadata_dict, dict):
        return findings

    for key, val in metadata_dict.items():
        key_str = str(key)
        val_str = str(val)

        # Check for hook names
        for hook_name, desc in FORBIDDEN_HOOK_ATTRIBUTES.items():
            if hook_name in key_str or hook_name in val_str:
                findings.append(
                    Finding(
                        rule_id="PYTORCH-SUSPICIOUS-METADATA-HOOK",
                        title=f"Suspicious PyTorch State Hook ({hook_name}) in Metadata",
                        severity=RiskLevel.HIGH,
                        description=f"{desc} registered inside state_dict metadata under key '{key}'.",
                        location=f"{source_name}:{key}",
                        category="execution_hook",
                    )
                )

        # Check for dynamic eval/exec patterns in metadata values
        if any(pat in val_str.lower() for pat in ["eval(", "exec(", "__import__", "builtins."]):
            findings.append(
                Finding(
                    rule_id="PYTORCH-METADATA-CODE-EXECUTION",
                    title="Code Execution Payload String in State Dict Metadata",
                    severity=RiskLevel.CRITICAL,
                    description=f"Metadata value under '{key}' contains dynamic execution syntax: {val_str[:60]}",
                    location=f"{source_name}:{key}",
                    category="arbitrary_code_execution",
                )
            )

    return findings
