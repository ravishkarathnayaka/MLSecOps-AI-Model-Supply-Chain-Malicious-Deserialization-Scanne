"""
MLSecOps Rules Package.
Provides dangerous symbol denylists, safe allowlists, post-training, agentic MCP/RAG, and policy evaluation engines.
"""

from scanner.rules.adversarial_activation_rules import AdversarialActivationRules
from scanner.rules.agent_tool_hijacking_rules import AgentToolHijackingRules
from scanner.rules.backdoor_heuristics import (
    BACKDOOR_HEURISTIC_RULES,
    WeightAnomalyThresholds,
)
from scanner.rules.cot_hallucination_injection_rules import CoTHallucinationInjectionRules
from scanner.rules.covert_channel_timing_rules import CovertChannelTimingRules
from scanner.rules.dangerous_symbols import (
    DANGEROUS_CALLABLES,
    DANGEROUS_MODULES,
    KNOWN_SAFE_GLOBALS,
    RiskLevel,
    SymbolRule,
)
from scanner.rules.dpo_rlhf_preference_tampering_rules import DPORLHFTamperingRules
from scanner.rules.embedding_drift_tampering_rules import EmbeddingDriftTamperingRules
from scanner.rules.federated_byzantine_rules import FederatedByzantineRules
from scanner.rules.jailbreak_vector_rules import JailbreakVectorRules
from scanner.rules.knowledge_unlearning_audit_rules import KnowledgeUnlearningAuditRules
from scanner.rules.kv_cache_sidechannel_rules import KVCacheSideChannelRules
from scanner.rules.lora_adapter_tampering_rules import LoRAAdapterTamperingRules
from scanner.rules.mcp_server_manifest_rules import MCPServerManifestRules
from scanner.rules.model_inversion_heuristic_rules import ModelInversionHeuristicRules
from scanner.rules.multimodal_ocr_injection_rules import MultimodalOCRInjectionRules
from scanner.rules.network_rules import NETWORK_EXFILTRATION_RULES
from scanner.rules.policy_engine import EvaluationResult, PolicyEngine, PolicyViolation
from scanner.rules.rag_corpus_poisoning_rules import RAGCorpusPoisoningRules
from scanner.rules.safetensors_header_deserialization_rules import SafetensorsHeaderDeserializationRules
from scanner.rules.speculative_decoding_draft_rules import SpeculativeDecodingDraftRules
from scanner.rules.synthetic_watermark_integrity_rules import SyntheticWatermarkIntegrityRules
from scanner.rules.torchscript_rules import DANGEROUS_TORCHSCRIPT_OPS, SAFE_ATEN_PREFIXES

__all__ = [
    "AdversarialActivationRules",
    "AgentToolHijackingRules",
    "BACKDOOR_HEURISTIC_RULES",
    "CoTHallucinationInjectionRules",
    "CovertChannelTimingRules",
    "DANGEROUS_CALLABLES",
    "DANGEROUS_MODULES",
    "DANGEROUS_TORCHSCRIPT_OPS",
    "DPORLHFTamperingRules",
    "EmbeddingDriftTamperingRules",
    "EvaluationResult",
    "FederatedByzantineRules",
    "JailbreakVectorRules",
    "KNOWN_SAFE_GLOBALS",
    "KnowledgeUnlearningAuditRules",
    "KVCacheSideChannelRules",
    "LoRAAdapterTamperingRules",
    "MCPServerManifestRules",
    "ModelInversionHeuristicRules",
    "MultimodalOCRInjectionRules",
    "NETWORK_EXFILTRATION_RULES",
    "PolicyEngine",
    "PolicyViolation",
    "RAGCorpusPoisoningRules",
    "RiskLevel",
    "SAFE_ATEN_PREFIXES",
    "SafetensorsHeaderDeserializationRules",
    "SpeculativeDecodingDraftRules",
    "SymbolRule",
    "SyntheticWatermarkIntegrityRules",
    "WeightAnomalyThresholds",
]
