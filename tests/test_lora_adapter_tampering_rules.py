"""
Unit tests validating LoRA adapter tampering and rank inflation rules.
"""

import unittest
from scanner.rules.lora_adapter_tampering_rules import LoRAAdapterTamperingRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestLoRAAdapterTamperingRules(unittest.TestCase):
    def test_clean_config(self):
        config = {
            "r": 16,
            "lora_alpha": 32,
            "base_model_name_or_path": "meta-llama/Llama-3-8B-Instruct",
        }
        findings = LoRAAdapterTamperingRules.audit_adapter_config(config)
        self.assertEqual(len(findings), 0)

    def test_rank_inflation(self):
        config = {
            "r": 1024,
            "lora_alpha": 1024,
            "base_model_name_or_path": "meta-llama/Llama-3-8B-Instruct",
        }
        findings = LoRAAdapterTamperingRules.audit_adapter_config(config)
        self.assertTrue(any(f.rule_id == "LORA-RANK-INFLATION-ATTACK" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_extreme_alpha_ratio(self):
        config = {
            "r": 8,
            "lora_alpha": 256,  # 32x ratio
            "base_model_name_or_path": "mistralai/Mistral-7B-v0.1",
        }
        findings = LoRAAdapterTamperingRules.audit_adapter_config(config)
        self.assertTrue(any(f.rule_id == "LORA-EXTREME-SCALING-ALPHA-RATIO" for f in findings))

    def test_insecure_url(self):
        config = {
            "r": 16,
            "lora_alpha": 32,
            "base_model_name_or_path": "http://insecure-cdn.internal/base_model",
        }
        findings = LoRAAdapterTamperingRules.audit_adapter_config(config)
        self.assertTrue(any(f.rule_id == "LORA-INSECURE-BASE-MODEL-URL" for f in findings))

    def test_high_frobenius_norm(self):
        poisoned_weights = [15.0] * 50  # norm ~ 106 > 50
        findings = LoRAAdapterTamperingRules.audit_lora_matrix_norms(
            "base_model.model.layers.0.self_attn.q_proj.lora_B.weight",
            poisoned_weights,
        )
        self.assertTrue(any(f.rule_id == "LORA-ABNORMAL-FROBENIUS-NORM" for f in findings))


if __name__ == "__main__":
    unittest.main()
