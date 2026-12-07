"""
Falco eBPF Runtime Security Rule Generator for AI Inference Pods.
Generates Falco YAML rulesets that detect post-deserialization exploitation at runtime:
unexpected shell spawns inside Python/vLLM/Triton pods, outbound C2 connections,
and unauthorized reads of mounted Kubernetes service account tokens.
"""

from typing import Any, Dict, List


class FalcoRuntimeRuleGenerator:
    """Generates Falco eBPF runtime detection rules for ML inference containers."""

    @classmethod
    def generate_inference_rules(
        cls,
        container_image_prefixes: List[str] = None,
    ) -> List[Dict[str, Any]]:
        """Generates structured Falco ruleset list for AI model serving workloads."""
        prefixes = container_image_prefixes or ["vllm/vllm-openai", "nvcr.io/nvidia/tritonserver", "kserve/"]
        image_cond = " or ".join(f'container.image.repository startswith "{p}"' for p in prefixes)

        return [
            {
                "rule": "MLSecOps Shell Spawned Inside Inference Container",
                "desc": "Detects interactive shell execution spawned by an AI model serving process (possible pickle RCE).",
                "condition": (
                    f"spawned_process and container and ({image_cond}) and "
                    "proc.name in (sh, bash, dash, zsh, nc, ncat, curl, wget)"
                ),
                "output": (
                    "Unexpected shell/network binary spawned in AI inference container "
                    "(pod=%k8s.pod.name image=%container.image.repository proc=%proc.cmdline)"
                ),
                "priority": "CRITICAL",
                "tags": ["mlsecops", "deserialization_rce", "mitre_execution"],
            },
            {
                "rule": "MLSecOps Unexpected Outbound Connection from Model Pod",
                "desc": "Detects unauthorized outbound TCP connections from inference pods after model load.",
                "condition": (
                    f"outbound and container and ({image_cond}) and "
                    "not (fd.sport = 53 or fd.dport = 53 or fd.dport = 6379)"
                ),
                "output": (
                    "Unexpected outbound network egress from AI model pod "
                    "(pod=%k8s.pod.name dst=%fd.rip:%fd.rport proc=%proc.name)"
                ),
                "priority": "HIGH",
                "tags": ["mlsecops", "exfiltration", "c2_detection"],
            },
            {
                "rule": "MLSecOps Service Account Token Read by Model Loader",
                "desc": "Alerts when a Python/Triton process reads Kubernetes service account credentials.",
                "condition": (
                    f"open_read and container and ({image_cond}) and "
                    'fd.name startswith "/var/run/secrets/kubernetes.io/serviceaccount/"'
                ),
                "output": (
                    "AI inference process accessed Kubernetes service account token "
                    "(pod=%k8s.pod.name file=%fd.name proc=%proc.cmdline)"
                ),
                "priority": "CRITICAL",
                "tags": ["mlsecops", "credential_access"],
            },
        ]
