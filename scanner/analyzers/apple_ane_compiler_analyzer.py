"""
Security analyzer for Apple Neural Engine (ANE) compiled model packages (.modelc / espresso).
Inspects compiled model directory bundles, validates espresso.net JSON and espresso.shape metadata,
and detects disguised Mach-O dynamic libraries (.dylib) placed in model weight assets.
"""

from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class AppleANECompilerAnalyzer:
    """Audits Apple CoreML compiled packages (.modelc) targeting the Apple Neural Engine."""

    MACHO_MAGIC_32 = b"\xfe\xed\xfa\xce"
    MACHO_MAGIC_64 = b"\xfe\xed\xfa\xcf"
    MACHO_CIGAM_32 = b"\xce\xfa\xed\xfe"
    MACHO_CIGAM_64 = b"\xcf\xfa\xed\xfe"
    MACHO_FAT = b"\xca\xfe\xba\xbe"

    def __init__(self, strict_mode: bool = False):
        self.strict_mode = strict_mode

    def audit_raw_asset_bytes(
        self,
        raw_bytes: bytes,
        source_name: str = "model.espresso.weights",
    ) -> List[Finding]:
        """Audits binary weight chunks inside an espresso/modelc bundle."""
        findings: List[Finding] = []

        if len(raw_bytes) < 4:
            return findings

        # Check for disguised Mach-O executable binaries
        magic = raw_bytes[:4]
        if magic in (self.MACHO_MAGIC_32, self.MACHO_MAGIC_64, self.MACHO_CIGAM_32, self.MACHO_CIGAM_64, self.MACHO_FAT):
            findings.append(
                Finding(
                    rule_id="ANE-DISGUISED-MACHO-BINARY",
                    title="Disguised Apple Mach-O Executable in ANE Model Assets",
                    severity=RiskLevel.CRITICAL,
                    description=(
                        f"Weight file '{source_name}' starts with Mach-O / Fat binary header. "
                        "May attempt dyld code injection during CoreML runtime initialization."
                    ),
                    location=source_name,
                    category="native_code_injection",
                )
            )

        return findings

    def audit_espresso_net_json(
        self,
        net_config: Dict[str, Any],
        source_name: str = "model.espresso.net",
    ) -> List[Finding]:
        """Audits espresso network graph layers and custom ANE operator extensions."""
        findings: List[Finding] = []

        layers = net_config.get("layers", [])
        for layer in layers:
            name = layer.get("name", "unnamed_layer")
            l_type = layer.get("type", "unknown")

            # Check for custom C++ dynamic layer callbacks
            if l_type in ("custom_eval", "dylib_layer", "external_plugin", "native_exec"):
                findings.append(
                    Finding(
                        rule_id="ANE-DANGEROUS-CUSTOM-LAYER",
                        title=f"Untrusted Custom Native Layer in Espresso Net: {l_type}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Layer '{name}' specifies unverified native layer type '{l_type}'. "
                            "Custom Espresso layers execute arbitrary native code on the host CPU/ANE."
                        ),
                        location=f"{source_name}:{name}",
                        category="arbitrary_code_execution",
                    )
                )

        return findings
