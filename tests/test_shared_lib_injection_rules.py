"""
Unit tests validating native shared library injection detection in model archives.
"""

import unittest
from scanner.rules.dangerous_symbols import RiskLevel
from scanner.rules.shared_lib_injection_rules import scan_for_shared_libraries


class TestSharedLibInjectionRules(unittest.TestCase):
    def test_clean_model_files(self):
        files = ["model.safetensors", "config.json", "tokenizer.json", "vocab.txt"]
        findings = scan_for_shared_libraries(files)
        self.assertEqual(len(findings), 0)

    def test_so_shared_library_flagged(self):
        files = ["weights.pt", "libpayload.so"]
        findings = scan_for_shared_libraries(files, "archive.pt")
        self.assertTrue(any(f.rule_id == "NATIVE-SHARED-LIBRARY-INJECTION" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_pyd_extension_flagged(self):
        files = ["checkpoint/native_hook.pyd", "data.pkl"]
        findings = scan_for_shared_libraries(files)
        self.assertTrue(any(f.rule_id == "NATIVE-SHARED-LIBRARY-INJECTION" for f in findings))

    def test_dll_file_flagged(self):
        files = ["assets/driver.dll"]
        findings = scan_for_shared_libraries(files)
        self.assertTrue(any(f.rule_id == "NATIVE-SHARED-LIBRARY-INJECTION" for f in findings))


if __name__ == "__main__":
    unittest.main()
