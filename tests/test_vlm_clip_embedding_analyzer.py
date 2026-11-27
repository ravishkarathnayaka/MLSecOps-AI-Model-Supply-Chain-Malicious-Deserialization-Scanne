"""
Unit tests validating Vision-Language Model (VLM) CLIP embedding analyzer.
"""

import unittest
from scanner.analyzers.vlm_clip_embedding_analyzer import VLMCLIPEmbeddingAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestVLMCLIPEmbeddingAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = VLMCLIPEmbeddingAnalyzer()

    def test_clean_projection_matrix(self):
        shape = [768, 512]
        weights = [0.05] * 100
        findings = self.analyzer.audit_projection_matrix("visual_projection.weight", shape, weights)
        self.assertEqual(len(findings), 0)

    def test_anomalous_projection_dims(self):
        shape = [8, 100000]
        findings = self.analyzer.audit_projection_matrix("bad_proj", shape, [])
        self.assertTrue(any(f.rule_id == "VLM-ANOMALOUS-PROJECTION-DIMS" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_norm_spike_backdoor(self):
        shape = [512, 512]
        weights = [25.0] * 50  # norm = sqrt(50 * 625) = sqrt(31250) ~ 176 > 75
        findings = self.analyzer.audit_projection_matrix("visual_projection.weight", shape, weights)
        self.assertTrue(any(f.rule_id == "VLM-PROJECTION-WEIGHT-NORM-SPIKE" for f in findings))

    def test_crossmodal_jailbreak_token(self):
        tokens = ["cat", "dog", "<image_override>", "person"]
        findings = self.analyzer.check_multimodal_token_markers(tokens)
        self.assertTrue(any(f.rule_id == "VLM-SUSPICIOUS-CROSSMODAL-TOKEN" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
