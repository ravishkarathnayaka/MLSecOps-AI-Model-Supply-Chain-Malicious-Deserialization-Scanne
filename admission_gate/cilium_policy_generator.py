"""
Cilium NetworkPolicy (eBPF) Manifest Generator for Inference Pod Isolation.
Generates CiliumNetworkPolicy resources enforcing zero-trust egress restrictions
to prevent compromised model weights from establishing reverse shells or exfiltrating data.
"""

from typing import List, Optional
import yaml


class CiliumPolicyGenerator:
    """Generates Cilium eBPF NetworkPolicy manifests for ML model workloads."""

    @classmethod
    def generate_egress_isolation_policy(
        cls,
        policy_name: str = "isolate-model-serving-egress",
        namespace: str = "ml-serving",
        pod_app_label: str = "vllm-inference",
        allowed_internal_ports: Optional[List[int]] = None,
    ) -> str:
        ports = allowed_internal_ports or [6379, 53]  # Redis, DNS

        port_rules = [{"ports": [{"port": str(p), "protocol": "TCP"}]} for p in ports]
        # Include UDP for DNS
        port_rules.append({"ports": [{"port": "53", "protocol": "UDP"}]})

        policy = {
            "apiVersion": "cilium.io/v2",
            "kind": "CiliumNetworkPolicy",
            "metadata": {
                "name": policy_name,
                "namespace": namespace,
            },
            "spec": {
                "endpointSelector": {
                    "matchLabels": {
                        "app.kubernetes.io/name": pod_app_label,
                    }
                },
                "egress": [
                    {
                        "toEndpoints": [
                            {
                                "matchLabels": {
                                    "k8s:io.kubernetes.pod.namespace": "kube-system",
                                    "k8s-app": "kube-dns",
                                }
                            }
                        ],
                        "toPorts": [{"ports": [{"port": "53", "protocol": "ANY"}]}],
                    },
                    {
                        "toEndpoints": [
                            {
                                "matchLabels": {
                                    "app": "redis-cache",
                                }
                            }
                        ],
                        "toPorts": [{"ports": [{"port": "6379", "protocol": "TCP"}]}],
                    },
                ],
            },
        }

        return yaml.dump(policy, sort_keys=False)
