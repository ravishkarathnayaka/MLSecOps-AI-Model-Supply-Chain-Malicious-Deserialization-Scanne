"""
Security rules detecting canary tokens, OAST (Out-of-band Application Security Testing) domains,
and DNS exfiltration beacons embedded within model configs, weights, and manifests.
"""

import re
from typing import List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


OAST_CANARY_DOMAINS = [
    r"[a-zA-Z0-9\.\-_]+\.canarytokens\.(com|org|net)",
    r"[a-zA-Z0-9\.\-_]+\.oast\.(fun|live|site|online|pro|me)",
    r"[a-zA-Z0-9\.\-_]+\.interactsh\.com",
    r"[a-zA-Z0-9\.\-_]+\.oastify\.com",
    r"[a-zA-Z0-9\.\-_]+\.burpcollaborator\.net",
    r"[a-zA-Z0-9\.\-_]+\.requestcatcher\.com",
    r"[a-zA-Z0-9\.\-_]+\.pipedream\.net",
    r"[a-zA-Z0-9\.\-_]+\.ngrok-free\.app",
]


def scan_for_canary_tokens(text: str, location_hint: str = "config.json") -> List[Finding]:
    """Scans text or config string for canary token beacon and OAST exfiltration URLs."""
    findings: List[Finding] = []
    for pattern in OAST_CANARY_DOMAINS:
        matches = re.finditer(pattern, text, re.IGNORECASE)
        for m in matches:
            matched_domain = m.group(0)
            findings.append(
                Finding(
                    rule_id="CANARY-OAST-BEACON-DETECTED",
                    title="Canary Token / Out-of-band Beacon Detected",
                    severity=RiskLevel.HIGH,
                    description=f"Model artifact contains out-of-band canary/exfiltration beacon: {matched_domain}",
                    location=location_hint,
                    category="data_exfiltration",
                )
            )
    return findings
