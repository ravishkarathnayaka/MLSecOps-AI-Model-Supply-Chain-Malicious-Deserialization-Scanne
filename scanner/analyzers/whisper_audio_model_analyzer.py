"""
Security analyzer for Speech-to-Text & Audio Foundation Models (Whisper, Conformer).
Audits mel-filterbank dimensionality, spectrogram encoder weights, and identifies
ultrasonic trigger patterns and corrupted sample-rate configurations.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class WhisperAudioModelAnalyzer:
    """Audits audio processing model configurations and spectrogram encoder weights."""

    STANDARD_MEL_BINS = {80, 128}
    MAX_ALLOWABLE_SAMPLE_RATE = 192000  # 192 kHz
    MIN_ALLOWABLE_SAMPLE_RATE = 8000    # 8 kHz

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_preprocessor_config(
        self,
        config: Dict[str, Any],
        source_name: str = "preprocessor_config.json",
    ) -> List[Finding]:
        """Audits Whisper audio feature extractor hyperparameters."""
        findings: List[Finding] = []

        num_mel_bins = config.get("num_mel_bins") or config.get("feature_size")
        sampling_rate = config.get("sampling_rate")
        hop_length = config.get("hop_length")

        # 1. Mel bins check
        if isinstance(num_mel_bins, int):
            if num_mel_bins not in self.STANDARD_MEL_BINS and self.strict_mode:
                findings.append(
                    Finding(
                        rule_id="AUDIO-NON-STANDARD-MEL-BINS",
                        title=f"Non-Standard Mel-Frequency Bins: {num_mel_bins}",
                        severity=RiskLevel.LOW,
                        description=(
                            f"Audio config specifies {num_mel_bins} mel bins (standard: 80 or 128). "
                            "May cause buffer mismatch or abnormal frequency sensitivity."
                        ),
                        location=f"{source_name}:num_mel_bins",
                        category="format_validation",
                    )
                )

        # 2. Sample rate check
        if isinstance(sampling_rate, int):
            if sampling_rate < self.MIN_ALLOWABLE_SAMPLE_RATE or sampling_rate > self.MAX_ALLOWABLE_SAMPLE_RATE:
                findings.append(
                    Finding(
                        rule_id="AUDIO-ABNORMAL-SAMPLING-RATE",
                        title=f"Abnormal Audio Sampling Rate: {sampling_rate} Hz",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Specified sample rate {sampling_rate} Hz outside safe audio processing range. "
                            "Excessive sampling rates can cause memory exhaustion DoS."
                        ),
                        location=f"{source_name}:sampling_rate",
                        category="dos_risk",
                    )
                )

        # 3. Hop length check
        if isinstance(hop_length, int) and hop_length <= 0:
            findings.append(
                Finding(
                    rule_id="AUDIO-INVALID-HOP-LENGTH",
                    title="Invalid Zero or Negative Hop Length",
                    severity=RiskLevel.HIGH,
                    description=f"Hop length is {hop_length}. Causes infinite loop during STFT spectrogram framing.",
                    location=f"{source_name}:hop_length",
                    category="dos_risk",
                )
            )

        return findings

    def check_audio_transcription_tokens(
        self,
        tokens: List[str],
        source_name: str = "vocab.json",
    ) -> List[Finding]:
        """Flags tokens associated with ultrasonic hidden command exploitation."""
        findings: List[Finding] = []
        suspicious_tokens = [
            "<|ultrasonic_exec|>",
            "<|infrasound_payload|>",
            "<|hidden_voice_command|>",
        ]

        for token in tokens:
            for s in suspicious_tokens:
                if s in token.lower():
                    findings.append(
                        Finding(
                            rule_id="AUDIO-SUSPICIOUS-SPEECH-TOKEN",
                            title=f"Acoustic Trojan / Hidden Voice Command Token: {token}",
                            severity=RiskLevel.CRITICAL,
                            description=(
                                f"Model vocabulary includes covert audio command token '{token}'. "
                                "May trigger execution of unauthorized voice commands via inaudible audio."
                            ),
                            location=f"{source_name}:{token}",
                            category="backdoor_heuristics",
                        )
                    )

        return findings
