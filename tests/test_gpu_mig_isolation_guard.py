"""
Unit tests validating NVIDIA MIG & GPU isolation admission guard.
"""

import unittest
from admission_gate.gpu_mig_isolation_guard import GPUMIGIsolationGuard
from scanner.rules.dangerous_symbols import RiskLevel


class TestGPUMIGIsolationGuard(unittest.TestCase):
    def test_clean_mig_isolated_pod(self):
        pod = {
            "spec": {
                "hostIPC": False,
                "containers": [
                    {
                        "name": "vllm",
                        "securityContext": {"privileged": False},
                        "resources": {"limits": {"nvidia.com/mig-2g.20gb": "1"}},
                    }
                ],
            }
        }
        findings = GPUMIGIsolationGuard.audit_gpu_pod_spec(pod, multi_tenant_cluster=True)
        self.assertEqual(len(findings), 0)

    def test_host_ipc_and_privileged_gpu(self):
        pod = {
            "spec": {
                "hostIPC": True,
                "containers": [
                    {
                        "name": "triton",
                        "securityContext": {"privileged": True},
                        "resources": {"limits": {"nvidia.com/gpu": "1"}},
                    }
                ],
            }
        }
        findings = GPUMIGIsolationGuard.audit_gpu_pod_spec(pod, multi_tenant_cluster=True)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("GPU-HOST-IPC-MEMORY-EXPOSURE", rule_ids)
        self.assertIn("GPU-PRIVILEGED-CONTAINER-EXECUTION", rule_ids)
        self.assertIn("GPU-MISSING-MIG-HARDWARE-ISOLATION", rule_ids)


if __name__ == "__main__":
    unittest.main()
