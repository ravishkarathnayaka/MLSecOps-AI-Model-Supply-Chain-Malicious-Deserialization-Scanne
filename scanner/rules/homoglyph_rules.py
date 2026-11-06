"""
Security rules detecting Unicode homoglyph spoofing and zero-width invisible character attacks
in model layer names, tensor dictionary keys, and model card identifiers.
"""

import re
import unicodedata
from typing import List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


# Zero-width and bidirectional override characters
SUSPICIOUS_UNICODE_CHARS = {
    "\u200b": "Zero-width space",
    "\u200c": "Zero-width non-joiner",
    "\u200d": "Zero-width joiner",
    "\ufeff": "Byte order mark / zero-width no-break space",
    "\u202a": "Left-to-right embedding",
    "\u202b": "Right-to-left embedding",
    "\u202c": "Pop directional formatting",
    "\u202d": "Left-to-right override",
    "\u202e": "Right-to-left override",
}


def scan_for_homoglyphs(text: str, location_hint: str = "tensor_key") -> List[Finding]:
    """Inspects string for zero-width characters, bidirectional overrides, and mixed-script homoglyphs."""
    findings: List[Finding] = []

    # 1. Zero-width & BiDi checks
    for char, desc in SUSPICIOUS_UNICODE_CHARS.items():
        if char in text:
            findings.append(
                Finding(
                    rule_id="UNICODE-INVISIBLE-OR-BIDI-CHAR",
                    title=f"Suspicious Unicode Character ({desc}) in Key Name",
                    severity=RiskLevel.CRITICAL,
                    description=f"String contains hidden/spoofed character '{desc}' (U+{ord(char):04X}).",
                    location=location_hint,
                    category="homoglyph_spoofing",
                )
            )
            break

    # 2. Mixed-script homoglyph detection (e.g., Cyrillic 'а' mixed with Latin)
    scripts = set()
    for char in text:
        if char.isalnum():
            name = unicodedata.name(char, "")
            if "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
            elif "LATIN" in name:
                scripts.add("LATIN")

    if len(scripts) > 1 and "LATIN" in scripts:
        other_scripts = scripts - {"LATIN"}
        findings.append(
            Finding(
                rule_id="UNICODE-MIXED-SCRIPT-HOMOGLYPH",
                title=f"Mixed Script Homoglyph Spoofing (Latin + {', '.join(other_scripts)})",
                severity=RiskLevel.HIGH,
                description=f"Key '{text}' mixes Latin characters with {', '.join(other_scripts)} to spoof benign layers.",
                location=location_hint,
                category="homoglyph_spoofing",
            )
        )

    return findings
