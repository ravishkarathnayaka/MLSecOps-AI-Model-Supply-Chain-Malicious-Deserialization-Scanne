"""
Linkerd Service Mesh Server & AuthorizationPolicy Manifest Generator.
Generates Server and ServerAuthorization CRDs enforcing strict mutual TLS (mTLS),
identifying allowed client service accounts, and isolating model serving pods from unauthenticated mesh actors.
"""

from typing import Any, Dict, List, Optional


class LinkerdPolicyGenerator:
    """Generates Linkerd 2.x Server and AuthorizationPolicy resources for inference workloads."""

    @classmethod
    def generate_server_manifest(
        cls,
        server_name: str = "vllm-inference-server",
        namespace: str = "ml-serving",
        pod_selector_app: str = "vllm-inference",
        port: int = 8000,
    ) -> Dict[str, Any]:
        """Generates Linkerd policy.linkerd.io/v1beta1 Server resource."""
        return {
            "apiVersion": "policy.linkerd.io/v1beta1",
            "kind": "Server",
            "metadata": {
                "name": server_name,
                "namespace": namespace,
            },
            "spec": {
                "podSelector": {
                    "matchLabels": {
                        "app": pod_selector_app,
                    }
                },
                "port": port,
                "proxyProtocol": "HTTP/1",
            },
        }

    @classmethod
    def generate_authorization_policy(
        cls,
        policy_name: str = "allow-gateway-to-vllm",
        namespace: str = "ml-serving",
        target_server_name: str = "vllm-inference-server",
        allowed_service_accounts: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Generates Linkerd policy.linkerd.io/v1alpha1 AuthorizationPolicy resource enforcing mTLS."""
        accounts = allowed_service_accounts or ["api-gateway-sa", "ingress-controller-sa"]

        client_auths = [
            {
                "meshTLS": {
                    "serviceAccount": {
                        "name": sa,
                        "namespace": namespace,
                    }
                }
            }
            for sa in accounts
        ]

        return {
            "apiVersion": "policy.linkerd.io/v1alpha1",
            "kind": "AuthorizationPolicy",
            "metadata": {
                "name": policy_name,
                "namespace": namespace,
            },
            "spec": {
                "targetRef": {
                    "group": "policy.linkerd.io",
                    "kind": "Server",
                    "name": target_server_name,
                },
                "requiredAuthenticationRefs": client_auths,
            },
        }
