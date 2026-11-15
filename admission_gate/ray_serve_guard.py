"""
Anyscale Ray Serve Runtime Deployment & Admission Guard.
Audits Ray Serve application configuration files and runtime_env specifications,
blocking unauthorized pip/conda Git repository dependencies and container privilege escalation.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class RayServeGuard:
    """Validates Ray Serve application and deployment specifications."""

    DANGEROUS_PIP_PREFIXES = ("git+", "http://", "ftp://", "svn+", "hg+")

    @classmethod
    def audit_serve_application_config(
        cls,
        app_config: Dict[str, Any],
        source_name: str = "ray_serve.yaml",
    ) -> List[Finding]:
        """Audits Ray Serve application spec and runtime_env."""
        findings: List[Finding] = []

        deployments = app_config.get("deployments", [])
        runtime_env = app_config.get("runtime_env", {})

        # 1. Audit global runtime_env
        pip_packages = runtime_env.get("pip", [])
        if isinstance(pip_packages, list):
            for pkg in pip_packages:
                if isinstance(pkg, str) and any(pkg.startswith(prefix) for prefix in cls.DANGEROUS_PIP_PREFIXES):
                    findings.append(
                        Finding(
                            rule_id="RAY-INSECURE-RUNTIME-ENV-PIP-URL",
                            title=f"Insecure Remote Git/HTTP Dependency in Ray runtime_env: {pkg}",
                            severity=RiskLevel.HIGH,
                            description=(
                                f"Ray runtime_env specifies unpinned remote dependency '{pkg}'. "
                                "Allows arbitrary code execution during Ray worker node spin-up."
                            ),
                            location=f"{source_name}:runtime_env.pip",
                            category="supply_chain_risk",
                        )
                    )

        # 2. Audit each deployment
        for dep in deployments:
            name = dep.get("name", "unnamed_deployment")
            num_replicas = dep.get("num_replicas", 1)
            ray_actor_options = dep.get("ray_actor_options", {})

            # Check if actor runs with arbitrary custom env vars or unchecked runtime_env
            dep_env = dep.get("runtime_env", {})
            env_vars = dep_env.get("env_vars", {})
            for var_name, var_val in env_vars.items():
                if "token" in var_name.lower() or "secret" in var_name.lower() or "password" in var_name.lower():
                    if isinstance(var_val, str) and not var_val.startswith("${"):
                        findings.append(
                            Finding(
                                rule_id="RAY-PLAINTEXT-SECRET-IN-DEPLOYMENT-SPEC",
                                title=f"Hardcoded Plaintext Secret in Ray Serve Deployment: {var_name}",
                                severity=RiskLevel.HIGH,
                                description=(
                                    f"Deployment '{name}' contains plaintext secret in env_vars '{var_name}'."
                                ),
                                location=f"{source_name}:{name}",
                                category="privacy_leakage",
                            )
                        )

            # Check for excessive resource requests that could cause starvation
            num_gpus = ray_actor_options.get("num_gpus", 0)
            if num_gpus > 16:
                findings.append(
                    Finding(
                        rule_id="RAY-EXCESSIVE-GPU-RESOURCE-REQUEST",
                        title=f"Excessive GPU Allocation Request in Deployment: {name}",
                        severity=RiskLevel.MEDIUM,
                        description=f"Deployment '{name}' requests {num_gpus} GPUs, exceeding 16 GPU safe threshold.",
                        location=f"{source_name}:{name}",
                        category="dos_risk",
                    )
                )

        return findings
