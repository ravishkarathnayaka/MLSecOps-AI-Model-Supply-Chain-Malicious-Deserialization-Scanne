"""
Security rules auditing LLM Inference KV-Cache and Prefix Caching configurations.
Detects cross-tenant KV-cache sharing vulnerabilities (prompt timing side-channels),
missing tenant namespace isolation keys, and unencrypted disk offload swap spaces.
"""

from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class KVCacheSideChannelRules:
    """Audits vLLM / SGLang / TensorRT-LLM prefix caching and KV-cache isolation settings."""

    @classmethod
    def audit_kv_cache_config(
        cls,
        engine_config: Dict[str, Any],
        source_name: str = "serving_config.yaml",
    ) -> List[Finding]:
        """Audits inference server KV-cache security posture for multi-tenant deployments."""
        findings: List[Finding] = []

        prefix_caching = engine_config.get("enable_prefix_caching", False)
        multi_tenant = engine_config.get("multi_tenant", True)
        tenant_cache_isolation = engine_config.get("kv_cache_tenant_isolation", False)
        swap_space_gb = engine_config.get("swap_space_gb", 0)
        encrypt_swap = engine_config.get("encrypt_kv_swap", False)

        # 1. Cross-tenant prefix caching timing side-channel
        if prefix_caching and multi_tenant and not tenant_cache_isolation:
            findings.append(
                Finding(
                    rule_id="KVCACHE-CROSS-TENANT-PREFIX-LEAK",
                    title="Cross-Tenant Prefix Caching Enabled Without Namespace Isolation",
                    severity=RiskLevel.CRITICAL,
                    description=(
                        "Shared KV-cache prefix caching in multi-tenant inference clusters enables "
                        "time-to-first-token (TTFT) timing side-channels that leak other tenants' prompts."
                    ),
                    location=f"{source_name}:enable_prefix_caching",
                    category="side_channel_attack",
                )
            )

        # 2. Unencrypted CPU/NVMe KV-cache offload swap
        if isinstance(swap_space_gb, (int, float)) and swap_space_gb > 0 and not encrypt_swap:
            findings.append(
                Finding(
                    rule_id="KVCACHE-UNENCRYPTED-SWAP-OFFLOAD",
                    title=f"Unencrypted KV-Cache Disk/RAM Swap Space ({swap_space_gb} GB)",
                    severity=RiskLevel.MEDIUM,
                    description=(
                        f"Inference server offloads {swap_space_gb} GB of KV-cache attention states without "
                        "encryption, risking sensitive conversation recovery from host swap."
                    ),
                    location=f"{source_name}:swap_space_gb",
                    category="privacy_leakage",
                )
            )

        return findings
