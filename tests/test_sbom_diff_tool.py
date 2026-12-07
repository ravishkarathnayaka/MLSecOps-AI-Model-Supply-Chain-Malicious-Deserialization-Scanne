"""
Unit tests validating CLI AI-BOM diffing tool.
"""

import unittest
from cli.sbom_diff_tool import SBOMDiffTool


class TestSBOMDiffTool(unittest.TestCase):
    def test_detect_hash_change_and_new_vuln(self):
        base = {
            "components": [
                {"name": "llama-3-8b", "hashes": [{"alg": "SHA-256", "content": "aaa111"}]},
            ],
            "vulnerabilities": [],
        }
        cand = {
            "components": [
                {"name": "llama-3-8b", "hashes": [{"alg": "SHA-256", "content": "bbb222"}]},
                {"name": "lora-adapter-v1", "hashes": [{"alg": "SHA-256", "content": "ccc333"}]},
            ],
            "vulnerabilities": [{"id": "LORA-RANK-INFLATION-ATTACK"}],
        }

        diff = SBOMDiffTool.diff_boms(base, cand)
        self.assertEqual(diff["added_components"], ["lora-adapter-v1"])
        self.assertEqual(len(diff["hash_changed_components"]), 1)
        self.assertEqual(diff["new_vulnerabilities"], ["LORA-RANK-INFLATION-ATTACK"])
        self.assertTrue(diff["has_security_regression"])


if __name__ == "__main__":
    unittest.main()
