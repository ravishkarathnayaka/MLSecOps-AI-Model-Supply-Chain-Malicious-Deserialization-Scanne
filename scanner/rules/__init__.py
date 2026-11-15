"""
MLSecOps Rules Package.
Provides dangerous symbol denylists, safe allowlists, and policy evaluation engines.
"""

from scanner.rules.adversarial_activation_rules import AdversarialActivationRules
from scanner.rules.agent_tool_hijacking_rules import AgentToolHijackingRules
from scanner.rules.backdoor_heuristics import (
    BACKDOOR_HEURISTIC_RULES,
    WeightAnomalyThresholds,
)
from scanner.rules.covert_channel_timing_rules import CovertChannelTimingRules
from scanner.rules.dangerous_symbols import (
    DANGEROUS_CALLABLES,
    DANGEROUS_MODULES,
    KNOWN_SAFE_GLOBALS,
    RiskLevel,
    SymbolRule,
)
from scanner.rules.lora_adapter_tampering_rules import LoRAAdapterTamperingRules
from scanner.rules.model_inversion_heuristic_rules import ModelInversionHeuristicRules
from scanner.rules.network_rules import NETWORK_EXFILTRATION_RULES
from scanner.rules.policy_engine import EvaluationResult, PolicyEngine, PolicyViolation
from scanner.rules.safetensors_header_deserialization_rules import SafetensorsHeaderDeserializationRules
from scanner.rules.torchscript_rules import DANGEROUS_TORCHSCRIPT_OPS, SAFE_ATEN_PREFIXES

__all__ = [
    "AdversarialActivationRules",
    "AgentToolHijackingRules",
    "CovertChannelTimingRules",
    "DANGEROUS_MODULES",
    "DANGEROUS_CALLABLES",
    "KNOWN_SAFE_GLOBALS",
    "DANGEROUS_TORCHSCRIPT_OPS",
    "SAFE_ATEN_PREFIXES",
    "LoRAAdapterTamperingRules",
    "ModelInversionHeuristicRules",
    "NETWORK_EXFILTRATION_RULES",
    "BACKDOOR_HEURISTIC_RULES",
    "WeightAnomalyThresholds",
    "RiskLevel",
    "SafetensorsHeaderDeserializationRules",
    "SymbolRule",
    "PolicyEngine",
    "PolicyViolation",
    "EvaluationResult",
]
