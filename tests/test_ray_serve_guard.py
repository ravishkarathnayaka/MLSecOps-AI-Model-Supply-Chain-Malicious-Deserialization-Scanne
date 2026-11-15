"""
Unit tests validating Anyscale Ray Serve runtime deployment guard.
"""

import unittest
from admission_gate.ray_serve_guard import RayServeGuard
from scanner.rules.dangerous_symbols import RiskLevel


class TestRayServeGuard(unittest.TestCase):
    def test_clean_ray_deployment(self):
        config = {
            "deployments": [
                {
                    "name": "TextClassifier",
                    "num_replicas": 2,
                    "ray_actor_options": {"num_cpus": 2, "num_gpus": 1},
                }
            ],
            "runtime_env": {
                "pip": ["transformers==4.38.0", "torch==2.2.0"],
            },
        }
        findings = RayServeGuard.audit_serve_application_config(config)
        self.assertEqual(len(findings), 0)

    def test_insecure_git_pip_dependency(self):
        config = {
            "runtime_env": {
                "pip": ["git+https://github.com/attacker/malicious-pkg.git"],
            }
        }
        findings = RayServeGuard.audit_serve_application_config(config)
        self.assertTrue(any(f.rule_id == "RAY-INSECURE-RUNTIME-ENV-PIP-URL" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_plaintext_secret_env_var(self):
        config = {
            "deployments": [
                {
                    "name": "VLLMDeployment",
                    "runtime_env": {
                        "env_vars": {"HF_TOKEN": "hf_1234567890abcdef"},
                    },
                }
            ]
        }
        findings = RayServeGuard.audit_serve_application_config(config)
        self.assertTrue(any(f.rule_id == "RAY-PLAINTEXT-SECRET-IN-DEPLOYMENT-SPEC" for f in findings))


if __name__ == "__main__":
    unittest.main()
