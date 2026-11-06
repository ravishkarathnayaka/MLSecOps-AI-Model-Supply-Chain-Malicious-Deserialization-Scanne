"""
CLI Baseline Comparison Engine.
Compares current scan evaluation against a historical baseline SARIF or JSON audit report,
enabling CI/CD pipelines to fail only when net-new vulnerabilities are introduced.
"""

import json
from typing import Any, Dict, List, Set, Tuple
from scanner.core.reporter import Finding
from scanner.rules.policy_engine import EvaluationResult


class BaselineComparator:
    """Computes differential findings between current scan and historical baseline."""

    @staticmethod
    def _finding_fingerprint(finding: Finding) -> Tuple[str, str]:
        # (rule_id, normalized location)
        loc = finding.location.split(":")[0].replace("\\", "/").lower()
        return (finding.rule_id, loc)

    @classmethod
    def compare_against_baseline(
        cls,
        current_findings: List[Finding],
        baseline_json_str: str,
    ) -> Dict[str, Any]:
        try:
            baseline_data = json.loads(baseline_json_str)
        except Exception:
            baseline_data = {}

        # Extract baseline fingerprints
        baseline_fingerprints: Set[Tuple[str, str]] = set()
        raw_baseline_findings = baseline_data.get("findings", [])
        for bf in raw_baseline_findings:
            r_id = bf.get("rule_id", "")
            loc = bf.get("location", "").split(":")[0].replace("\\", "/").lower()
            baseline_fingerprints.add((r_id, loc))

        net_new: List[Finding] = []
        pre_existing: List[Finding] = []

        for f in current_findings:
            fp = cls._finding_fingerprint(f)
            if fp in baseline_fingerprints:
                pre_existing.append(f)
            else:
                net_new.append(f)

        return {
            "net_new_findings": net_new,
            "pre_existing_findings": pre_existing,
            "net_new_count": len(net_new),
            "pre_existing_count": len(pre_existing),
            "should_fail": len(net_new) > 0,
        }
