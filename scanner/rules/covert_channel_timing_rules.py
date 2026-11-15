"""
Security rules detecting covert timing channels and execution delay patterns in model graphs.
Identifies deliberate sleep instructions, loop spinlocks, and execution delay patterns
used to exfiltrate private tokens or cause algorithmic complexity denial of service.
"""

import re
from typing import List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class CovertChannelTimingRules:
    """Audits model computational graphs and custom operator source/bytecode for timing traps."""

    TIMING_PATTERNS = [
        (r"time\.sleep\s*\(", "Python time.sleep call in model graph or custom kernel"),
        (r"std::this_thread::sleep_for", "C++ thread sleep instruction in native operator"),
        (r"\busleep\s*\(", "POSIX usleep microsecond delay call"),
        (r"\bnanosleep\s*\(", "POSIX nanosleep delay call"),
        (r"Sleep\s*\([0-9]+\)", "Win32 Sleep API invocation"),
        (r"while\s*\([a-zA-Z0-9_]+\s*<\s*[0-9]{6,}\)", "Busy-wait spinlock loop pattern"),
    ]

    @classmethod
    def scan_text_or_symbols(
        cls,
        code_or_symbols: str,
        location_hint: str = "custom_op.cu",
    ) -> List[Finding]:
        """Scans code text or disassembled symbol strings for timing channel instructions."""
        findings: List[Finding] = []

        for pattern, desc in cls.TIMING_PATTERNS:
            matches = list(re.finditer(pattern, code_or_symbols))
            if matches:
                findings.append(
                    Finding(
                        rule_id="TIMING-COVERT-DELAY-PATTERN",
                        title=f"Covert Timing Channel Delay Instruction: {matches[0].group(0)}",
                        severity=RiskLevel.HIGH,
                        description=(
                            f"Detected timing delay instruction: {desc}. "
                            "Deliberate execution stalls in inference kernels indicate timing side-channels or DoS traps."
                        ),
                        location=location_hint,
                        category="side_channel_attack",
                    )
                )

        return findings
