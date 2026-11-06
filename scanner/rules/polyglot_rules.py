"""
Security rules detecting polyglot model files.
Identifies files crafted to be valid under multiple file formats simultaneously
(e.g., Image/Audio headers prepended to PyTorch/Pickle/ZIP archives to evade gateway MIME filters).
"""

from typing import List, Tuple
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


IMAGE_AUDIO_HEADERS: List[Tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"RIFF", "RIFF/WAV/WebP"),
    (b"%PDF", "PDF"),
]

ARCHIVE_MODEL_HEADERS: List[Tuple[bytes, str]] = [
    (b"PK\x03\x04", "ZIP/PyTorch"),
    (b"\x80\x02", "Pickle v2"),
    (b"\x80\x03", "Pickle v3"),
    (b"\x80\x04", "Pickle v4"),
    (b"\x80\x05", "Pickle v5"),
    (b"ustar", "TAR"),
]


def detect_polyglot_payload(data: bytes, source_name: str = "model.bin") -> List[Finding]:
    """Inspects raw byte buffer for conflicting format signatures indicating polyglot smuggling."""
    findings: List[Finding] = []
    if len(data) < 16:
        return findings

    # Check if file starts with image/document header
    leading_format = None
    for header_bytes, fmt_name in IMAGE_AUDIO_HEADERS:
        if data.startswith(header_bytes):
            leading_format = fmt_name
            break

    if leading_format:
        # Search subsequent bytes for embedded model archive / pickle signatures
        for arch_bytes, arch_name in ARCHIVE_MODEL_HEADERS:
            idx = data.find(arch_bytes)
            if idx > 0:  # Embedded later in the payload!
                findings.append(
                    Finding(
                        rule_id="POLYGLOT-DISGUISED-MODEL-ARCHIVE",
                        title=f"Polyglot Model File ({leading_format} + {arch_name}) Detected",
                        severity=RiskLevel.CRITICAL,
                        description=(
                            f"File starts with {leading_format} magic header but embeds a "
                            f"{arch_name} signature at offset {idx}. Likely MIME filter evasion."
                        ),
                        location=f"{source_name}:offset_{idx}",
                        category="polyglot_evasion",
                    )
                )
                break

    return findings
