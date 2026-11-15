"""
Istio EnvoyFilter & WasmPlugin Generator for AI Inference Gateways.
Generates Istio WasmPlugin and EnvoyFilter manifests to deploy WebAssembly security filters
at service mesh ingress to filter adversarial prompts, inspect headers, and rate-limit model endpoints.
"""

from typing import Any, Dict, List, Optional


class IstioWasmPluginGenerator:
    """Generates Istio WasmPlugin and EnvoyFilter manifests for AI serving clusters."""

    @classmethod
    def generate_wasm_plugin_manifest(
        cls,
        plugin_name: str = "ai-prompt-firewall",
        namespace: str = "istio-ingress",
        image_url: str = "oci://ghcr.io/mlsecops/wasm-prompt-filter:v1.2",
        max_prompt_chars: int = 32768,
        block_system_prompt_overrides: bool = True,
    ) -> Dict[str, Any]:
        """Generates Istio WasmPlugin CRD manifest."""
        return {
            "apiVersion": "extensions.istio.io/v1alpha1",
            "kind": "WasmPlugin",
            "metadata": {
                "name": plugin_name,
                "namespace": namespace,
            },
            "spec": {
                "selector": {
                    "matchLabels": {
                        "istio": "ingressgateway",
                    }
                },
                "url": image_url,
                "phase": "AUTHZ",
                "pluginConfig": {
                    "max_payload_length": max_prompt_chars,
                    "block_prompt_injection": True,
                    "block_system_overrides": block_system_prompt_overrides,
                    "target_endpoints": [
                        "/v1/chat/completions",
                        "/v1/completions",
                        "/v2/models/*/infer",
                    ],
                },
            },
        }

    @classmethod
    def generate_envoy_rate_limit_filter(
        cls,
        filter_name: str = "llm-endpoint-rate-limiter",
        namespace: str = "ml-serving",
        service_label: str = "vllm-serving",
        max_rpm: int = 120,
    ) -> Dict[str, Any]:
        """Generates Istio EnvoyFilter manifest enforcing per-token inference rate limits."""
        return {
            "apiVersion": "networking.istio.io/v1alpha3",
            "kind": "EnvoyFilter",
            "metadata": {
                "name": filter_name,
                "namespace": namespace,
            },
            "spec": {
                "workloadSelector": {
                    "labels": {
                        "app": service_label,
                    }
                },
                "configPatches": [
                    {
                        "applyTo": "HTTP_FILTER",
                        "match": {
                            "context": "SIDECAR_INBOUND",
                            "listener": {
                                "filterChain": {
                                    "filter": {
                                        "name": "envoy.filters.network.http_connection_manager",
                                    }
                                }
                            },
                        },
                        "patch": {
                            "operation": "INSERT_BEFORE",
                            "value": {
                                "name": "envoy.filters.http.local_ratelimit",
                                "typed_config": {
                                    "@type": "type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit",
                                    "stat_prefix": "llm_http_local_rate_limiter",
                                    "token_bucket": {
                                        "max_tokens": max_rpm,
                                        "tokens_per_fill": max_rpm,
                                        "fill_interval": "60s",
                                    },
                                },
                            },
                        },
                    }
                ],
            },
        }
