"""
Unit tests validating Whisper audio model analyzer.
"""

import unittest
from scanner.analyzers.whisper_audio_model_analyzer import WhisperAudioModelAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestWhisperAudioModelAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = WhisperAudioModelAnalyzer(strict_mode=True)

    def test_clean_audio_config(self):
        config = {
            "num_mel_bins": 80,
            "sampling_rate": 16000,
            "hop_length": 160,
        }
        findings = self.analyzer.audit_preprocessor_config(config)
        self.assertEqual(len(findings), 0)

    def test_abnormal_sampling_rate(self):
        config = {
            "num_mel_bins": 80,
            "sampling_rate": 5000000,  # 5 MHz DoS
            "hop_length": 160,
        }
        findings = self.analyzer.audit_preprocessor_config(config)
        self.assertTrue(any(f.rule_id == "AUDIO-ABNORMAL-SAMPLING-RATE" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_invalid_hop_length(self):
        config = {"hop_length": 0}
        findings = self.analyzer.audit_preprocessor_config(config)
        self.assertTrue(any(f.rule_id == "AUDIO-INVALID-HOP-LENGTH" for f in findings))

    def test_ultrasonic_token(self):
        tokens = ["speech", "<|ultrasonic_exec|>", "music"]
        findings = self.analyzer.check_audio_transcription_tokens(tokens)
        self.assertTrue(any(f.rule_id == "AUDIO-SUSPICIOUS-SPEECH-TOKEN" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
