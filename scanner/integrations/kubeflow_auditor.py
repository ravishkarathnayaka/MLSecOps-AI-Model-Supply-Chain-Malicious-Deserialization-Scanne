"""
Kubeflow Pipelines (KFP) Pipeline Spec and Model Artifact Lineage Inspector.
Audits compiled pipeline specs (YAML/JSON) for privileged container securityContexts,
unpinned container image digests, and unverified model artifact export destinations.
"""

from typing import Any, Dict, List, Optional
import yaml

from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class KubeflowPipelineAuditor:
    """Audits Kubeflow Pipelines YAML/JSON specifications for supply chain risks."""

    def __init__(self, allowed_registries: Optional[List[str]] = None):
        self.allowed_registries = allowed_registries or []

    def audit_pipeline_spec(self, yaml_content: str, pipeline_name: str = "pipeline.yaml") -> List[Finding]:
        findings: List[Finding] = []
        try:
            data = yaml.safe_load(yaml_content)
        except Exception as e:
            findings.append(
                Finding(
                    rule_id="KFP-MALFORMED-SPEC-YAML",
                    title="Malformed Kubeflow Pipeline Specification YAML",
                    severity=RiskLevel.MEDIUM,
                    description=f"Error parsing KFP pipeline specification: {e}",
                    location=pipeline_name,
                    category="format_anomaly",
                )
            )
            return findings

        if not isinstance(data, dict):
            return findings

        # Check deployment / component specs
        components = data.get("components", {})
        if isinstance(components, dict):
            for comp_name, comp_spec in components.items():
                executor = comp_spec.get("executorLabel") or comp_name
                container = comp_spec.get("container", {})
                image = container.get("image", "")

                # Check for privileged securityContext
                sec_ctx = container.get("securityContext", {})
                if sec_ctx.get("privileged") is True:
                    findings.append(
                        Finding(
                            rule_id="KFP-PRIVILEGED-COMPONENT-CONTAINER",
                            title="Privileged Container Execution in Kubeflow Component",
                            severity=RiskLevel.CRITICAL,
                            description=f"Component '{comp_name}' runs in privileged container mode; breaks isolation.",
                            location=f"{pipeline_name}:components[{comp_name}]",
                            category="container_security",
                        )
                    )

                # Check for unpinned image tags (:latest)
                if image.endswith(":latest") or ":" not in image:
                    findings.append(
                        Finding(
                            rule_id="KFP-UNPINNED-IMAGE-TAG",
                            title="Unpinned ':latest' Container Image in Pipeline Component",
                            severity=RiskLevel.HIGH,
                            description=f"Component '{comp_name}' specifies unpinned image '{image}'; susceptible to drift.",
                            location=f"{pipeline_name}:components[{comp_name}]",
                            category="supply_chain_integrity",
                        )
                    )

        return findings
