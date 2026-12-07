"""
Microsoft Azure AI Foundry & Azure ML Model Registry Security Auditor.
Audits deployed Azure AI Foundry model endpoints for Prompt Shields enforcement,
managed virtual network isolation, managed identity auth, and deprecated key-based access.
"""

from typing import Any, Dict, List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class AzureAIFoundryAuditor:
    """Audits Azure AI Foundry endpoints and Azure ML model deployments."""

    def audit_deployment_spec(
        self,
        deployment: Dict[str, Any],
        workspace_name: str = "ai-foundry-prod",
    ) -> List[Finding]:
        """Audits Azure AI Foundry deployment configuration dictionary."""
        findings: List[Finding] = []

        name = deployment.get("name", "unnamed-deployment")
        auth_mode = str(deployment.get("auth_mode", "key")).lower()
        public_access = deployment.get("public_network_access", "Enabled")
        content_safety = deployment.get("content_safety", {})
        prompt_shields = content_safety.get("prompt_shields_enabled", False)

        # 1. Public network exposure check
        if str(public_access).lower() == "enabled":
            findings.append(
                Finding(
                    rule_id="AZURE-FOUNDRY-PUBLIC-ENDPOINT-EXPOSED",
                    title=f"Public Network Access Enabled on Azure AI Endpoint: {name}",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Deployment '{name}' allows public internet access instead of Azure Private Link / Managed VNet."
                    ),
                    location=f"{workspace_name}:{name}",
                    category="supply_chain_risk",
                )
            )

        # 2. Prompt Shields (Indirect/Direct Prompt Injection) check
        if not prompt_shields:
            findings.append(
                Finding(
                    rule_id="AZURE-FOUNDRY-PROMPT-SHIELDS-DISABLED",
                    title=f"Azure AI Content Safety Prompt Shields Disabled: {name}",
                    severity=RiskLevel.HIGH,
                    description=f"Deployment '{name}' lacks Azure Prompt Shields for jailbreak and indirect injection defense.",
                    location=f"{workspace_name}:{name}:content_safety",
                    category="prompt_injection",
                )
            )

        # 3. Static API key vs Entra ID Managed Identity
        if auth_mode == "key":
            findings.append(
                Finding(
                    rule_id="AZURE-FOUNDRY-STATIC-KEY-AUTH",
                    title=f"Static API Key Authentication Enabled: {name}",
                    severity=RiskLevel.MEDIUM,
                    description="Static subscription keys are enabled instead of Microsoft Entra ID RBAC managed identity.",
                    location=f"{workspace_name}:{name}:auth_mode",
                    category="privacy_leakage",
                )
            )

        return findings
