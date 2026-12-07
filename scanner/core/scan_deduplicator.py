"""
Finding Fingerprint Deduplicator & Cross-Shard Aggregation Engine.
Normalizes sharded model paths (e.g., model-00001-of-00008.safetensors) and computes
deterministic finding fingerprints to eliminate noisy duplicate alerts across distributed scans.
"""

import hashlib
import re
from typing import Dict, List, Tuple
from scanner.core.reporter import Finding


class ScanDeduplicator:
    """Deduplicates findings across sharded model weights and parallel scan workers."""

    SHARD_PATTERN = re.compile(r"-\d{5}-of-\d{5}")

    @classmethod
    def normalize_location(cls, location: str) -> str:
        """Normalizes sharded filenames so identical issues across shards share a canonical key."""
        return cls.SHARD_PATTERN.sub("-SHARD", location)

    @classmethod
    def compute_fingerprint(cls, finding: Finding, normalize_shards: bool = False) -> str:
        """Computes a stable SHA-256 fingerprint for a Finding."""
        loc = cls.normalize_location(finding.location) if normalize_shards else finding.location
        raw = f"{finding.rule_id}|{finding.severity.value}|{loc}|{finding.category or ''}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    @classmethod
    def deduplicate(
        cls,
        findings: List[Finding],
        collapse_shards: bool = False,
    ) -> Tuple[List[Finding], Dict[str, int]]:
        """Removes duplicate findings and returns unique findings plus occurrence counts by fingerprint."""
        unique: List[Finding] = []
        counts: Dict[str, int] = {}

        for f in findings:
            fp = cls.compute_fingerprint(f, normalize_shards=collapse_shards)
            if fp not in counts:
                counts[fp] = 1
                unique.append(f)
            else:
                counts[fp] += 1

        return unique, counts
