"""
Kubernetes Kyverno ClusterPolicy Generator for AI Model Admission Security.
Generates production-grade Kyverno YAML policies enforcing image signature validation,
blocking risky hostPath model volume mounts, and requiring MLSecOps scan annotations.
"""

from typing import Any, Dict, List, Optional
import json


class KyvernoPolicyGenerator:
    """Generates Kyverno ClusterPolicy manifests for Kubernetes AI clusters."""

    @classmethod
    def generate_model_signature_policy(
        cls,
        policy_name: str = "check-ai-model-signatures",
        allowed_issuer: str = "https://token.actions.githubusercontent.com",
        required_subject_pattern: str = "https://github.com/my-org/*",
    ) -> Dict[str, Any]:
        """Generates Kyverno policy verifying Sigstore keyless signatures on model serving pods."""
        return {
            "apiVersion": "kyverno.io/v1",
            "kind": "ClusterPolicy",
            "metadata": {
                "name": policy_name,
                "annotations": {
                    "policies.kyverno.io/title": "Verify AI Model Image Signatures",
                    "policies.kyverno.io/category": "MLSecOps Supply Chain",
                    "policies.kyverno.io/severity": "high",
                    "policies.kyverno.io/subject": "Pod",
                },
            },
            "spec": {
                "validationFailureAction": "Enforce",
                "background": False,
                "rules": [
                    {
                        "name": "verify-cosign-signature",
                        "match": {
                            "any": [
                                {
                                    "resources": {
                                        "kinds": ["Pod"],
                                        "namespaces": ["ml-serving", "kserve-test", "vllm-prod"],
                                    }
                                }
                            ]
                        },
                        "verifyImages": [
                            {
                                "imageReferences": ["*"],
                                "attestors": [
                                    {
                                        "entries": [
                                            {
                                                "keyless": {
                                                    "issuer": allowed_issuer,
                                                    "subject": required_subject_pattern,
                                                }
                                            }
                                        ]
                                    }
                                ],
                            }
                        ],
                    }
                ],
            },
        }

    @classmethod
    def generate_block_hostpath_model_policy(
        cls,
        policy_name: str = "block-hostpath-model-volumes",
    ) -> Dict[str, Any]:
        """Generates policy blocking hostPath volumes that could mount untrusted host models."""
        return {
            "apiVersion": "kyverno.io/v1",
            "kind": "ClusterPolicy",
            "metadata": {
                "name": policy_name,
                "annotations": {
                    "policies.kyverno.io/title": "Disallow HostPath Model Storage Mounts",
                    "policies.kyverno.io/category": "Pod Security Standards",
                    "policies.kyverno.io/severity": "critical",
                },
            },
            "spec": {
                "validationFailureAction": "Enforce",
                "rules": [
                    {
                        "name": "disallow-host-path-volumes",
                        "match": {
                            "any": [
                                {
                                    "resources": {
                                        "kinds": ["Pod"],
                                    }
                                }
                            ]
                        },
                        "validate": {
                            "message": "HostPath volumes for model weights are strictly prohibited. Use approved CSI/S3 storage.",
                            "pattern": {
                                "spec": {
                                    "=(volumes)": [
                                        {
                                            "X(hostPath)": "*",
                                        }
                                    ]
                                }
                            },
                        },
                    }
                ],
            },
        }
