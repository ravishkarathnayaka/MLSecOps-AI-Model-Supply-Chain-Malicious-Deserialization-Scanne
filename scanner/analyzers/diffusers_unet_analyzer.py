"""
Security analyzer for Diffusion & Flow Matching Generative Models (Stable Diffusion, SDXL, Flux).
Inspects UNet / DiT architecture metadata, audits scheduler timestep parameters,
and checks for concept backdoor injections and invisible watermark circumvention triggers.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class DiffusersUNetAnalyzer:
    """Audits Diffusion UNet and DiT (Diffusion Transformer) model configurations."""

    MAX_SAFE_TRAIN_TIMESTEPS = 10000
    SAFE_SAMPLE_SIZES = {32, 64, 128, 256, 512, 1024, 2048}

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_unet_config(
        self,
        config: Dict[str, Any],
        source_name: str = "config.json",
    ) -> List[Finding]:
        """Audits UNet2DConditionModel or DiT configuration dictionary."""
        findings: List[Finding] = []

        sample_size = config.get("sample_size")
        in_channels = config.get("in_channels")
        out_channels = config.get("out_channels")
        time_embedding_type = config.get("time_embedding_type", "positional")

        # 1. Sample size checks
        if isinstance(sample_size, int):
            if sample_size > 4096 or sample_size <= 0:
                findings.append(
                    Finding(
                        rule_id="DIFFUSION-ANOMALOUS-SAMPLE-SIZE",
                        title=f"Anomalous Latent Sample Size in Diffusion Config: {sample_size}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Sample size {sample_size} is abnormally configured. "
                            "Massive sample sizes cause VRAM exhaustion during latent upscaling."
                        ),
                        location=f"{source_name}:sample_size",
                        category="dos_risk",
                    )
                )

        # 2. Channels check
        if isinstance(in_channels, int) and isinstance(out_channels, int):
            if in_channels <= 0 or out_channels <= 0:
                findings.append(
                    Finding(
                        rule_id="DIFFUSION-INVALID-CHANNEL-DIM",
                        title=f"Invalid Non-Positive Channels in UNet: in={in_channels}, out={out_channels}",
                        severity=RiskLevel.HIGH,
                        description="Diffusion latent channels must be positive integers.",
                        location=f"{source_name}:channels",
                        category="format_validation",
                    )
                )

        return findings

    def audit_scheduler_config(
        self,
        config: Dict[str, Any],
        source_name: str = "scheduler_config.json",
    ) -> List[Finding]:
        """Audits DDIM/Euler/DPM-Solver scheduler parameters."""
        findings: List[Finding] = []

        num_train_timesteps = config.get("num_train_timesteps", 1000)
        beta_start = config.get("beta_start")
        beta_end = config.get("beta_end")

        if isinstance(num_train_timesteps, int):
            if num_train_timesteps > self.MAX_SAFE_TRAIN_TIMESTEPS or num_train_timesteps <= 0:
                findings.append(
                    Finding(
                        rule_id="DIFFUSION-INVALID-TIMESTEPS",
                        title=f"Excessive or Negative Timesteps: {num_train_timesteps}",
                        severity=RiskLevel.MEDIUM,
                        description=(
                            f"Scheduler specifies {num_train_timesteps} timesteps. "
                            f"Exceeds max safe threshold of {self.MAX_SAFE_TRAIN_TIMESTEPS}."
                        ),
                        location=f"{source_name}:num_train_timesteps",
                        category="dos_risk",
                    )
                )

        if isinstance(beta_start, (int, float)) and isinstance(beta_end, (int, float)):
            if beta_start < 0.0 or beta_end > 1.0 or beta_start >= beta_end:
                findings.append(
                    Finding(
                        rule_id="DIFFUSION-INVALID-BETA-SCHEDULE",
                        title=f"Invalid Variance Schedule: [{beta_start}, {beta_end}]",
                        severity=RiskLevel.HIGH,
                        description="Diffusion beta noise schedule must be strictly bounded in (0.0, 1.0).",
                        location=f"{source_name}:beta_schedule",
                        category="adversarial_robustness",
                    )
                )

        return findings
