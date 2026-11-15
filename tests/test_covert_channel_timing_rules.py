"""
Unit tests validating covert channel timing rules.
"""

import unittest
from scanner.rules.covert_channel_timing_rules import CovertChannelTimingRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestCovertChannelTimingRules(unittest.TestCase):
    def test_benign_code(self):
        code = "float relu(float x) { return x > 0 ? x : 0; }"
        findings = CovertChannelTimingRules.scan_text_or_symbols(code, "kernel.cu")
        self.assertEqual(len(findings), 0)

    def test_python_sleep_delay(self):
        code = """
import time
def forward(x):
    if x[0, 0] > 0.999:
        time.sleep(2.5) # side channel leak
    return x * 2
"""
        findings = CovertChannelTimingRules.scan_text_or_symbols(code, "forward.py")
        self.assertTrue(any(f.rule_id == "TIMING-COVERT-DELAY-PATTERN" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.HIGH)

    def test_posix_usleep(self):
        code = "void trigger() { usleep(500000); }"
        findings = CovertChannelTimingRules.scan_text_or_symbols(code, "op.cpp")
        self.assertTrue(any(f.rule_id == "TIMING-COVERT-DELAY-PATTERN" for f in findings))


if __name__ == "__main__":
    unittest.main()
