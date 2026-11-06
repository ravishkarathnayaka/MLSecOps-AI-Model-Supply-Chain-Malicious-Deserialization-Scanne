"""
Project Calico GlobalNetworkPolicy Manifest Generator for Inference Pod Air-Gapping.
Enforces cluster-wide egress boundaries blocking untrusted public internet connections
originating from GPU inference containers.
"""

from typing import List, Optional
import yaml


class CalicoPolicyGenerator:
    """Generates Calico GlobalNetworkPolicy manifests for AI/ML inference workloads."""

    @classmethod
    def generate_airgap_policy(
        cls,
        policy_name: str = "airgap-inference-workloads",
        selector: str = "role == 'ml-inference'",
    ) -> str:
        policy = {
            "apiVersion": "projectcalico.org/v3",
            "kind": "GlobalNetworkPolicy",
            "metadata": {
                "name": policy_name,
            },
            "spec": {
                "selector": selector,
                "types": ["Egress"],
                "egress": [
                    # Allow internal DNS
                    {
                        "action": "Allow",
                        "protocol": "UDP",
                        "destination": {
                            "ports": [53],
                        },
                    },
                    # Allow internal RFC 1918 private cluster subnets
                    {
                        "action": "Allow",
                        "destination": {
                            "nets": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
                        },
                    },
                    # Deny all remaining public internet egress
                    {
                        "action": "Deny",
                        "destination": {
                            "nets": ["0.0.0.0/0"],
                        },
                    },
                ],
            },
        }

        return yaml.dump(policy, sort_keys=False)
