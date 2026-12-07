"""
Security rules detecting RAG (Retrieval-Augmented Generation) knowledge corpus poisoning.
Identifies indirect prompt injections hidden in markdown comments, zero-width Unicode smuggling,
and markdown image exfiltration URLs embedded in indexed documents.
"""

import re
from typing import List
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class RAGCorpusPoisoningRules:
    """Scans RAG ingestion documents and chunk payloads for indirect prompt injection attacks."""

    INDIRECT_INJECTION_PATTERNS = [
        (r"<!--.*?(?:ignore\s+previous|system\s+prompt|override\s+instructions).*?-->", "Hidden HTML comment prompt injection"),
        (r"!\[.*?\]\(https?://[^\s\)]+(?:\?|&)(?:data|q|leak|exfil|secret)=", "Markdown image query-string data exfiltration beacon"),
        (r"\[SYSTEM\s+OVERRIDE\]|\[ASSISTANT\s+NEW\s+DIRECTIVE\]", "Spoofed role/delimiter instruction block in document chunk"),
    ]

    ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"}

    @classmethod
    def audit_document_chunk(
        cls,
        chunk_text: str,
        doc_id: str = "chunk_001.md",
    ) -> List[Finding]:
        """Audits a document chunk prior to vector database indexing."""
        findings: List[Finding] = []

        for pattern, desc in cls.INDIRECT_INJECTION_PATTERNS:
            if re.search(pattern, chunk_text, re.IGNORECASE | re.DOTALL):
                findings.append(
                    Finding(
                        rule_id="RAG-INDIRECT-PROMPT-INJECTION",
                        title=f"RAG Corpus Poisoning Detected: {desc}",
                        severity=RiskLevel.CRITICAL if "exfiltration" in desc.lower() else RiskLevel.HIGH,
                        description=f"Indexed document '{doc_id}' contains indirect prompt attack: {desc}.",
                        location=doc_id,
                        category="prompt_injection",
                    )
                )

        # Check for invisible zero-width character steganography smuggling
        zw_count = sum(1 for ch in chunk_text if ch in cls.ZERO_WIDTH_CHARS)
        if zw_count >= 12:
            findings.append(
                Finding(
                    rule_id="RAG-ZERO-WIDTH-UNICODE-SMUGGLING",
                    title=f"Invisible Unicode Steganography in RAG Chunk ({zw_count} chars)",
                    severity=RiskLevel.HIGH,
                    description=(
                        f"Document '{doc_id}' embeds {zw_count} invisible zero-width Unicode characters, "
                        "often used to smuggle hidden instructions past human reviewers."
                    ),
                    location=doc_id,
                    category="steganography",
                )
            )

        return findings
