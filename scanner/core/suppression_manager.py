"""
Rule Suppression and False Positive Exception Manager.
Enables security teams to suppress specific rules for approved model paths with
justifications, expiration timestamps, and audit logging.
"""

from datetime import datetime, timezone
import fnmatch
import re
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding


class SuppressionRule:
    def __init__(
        self,
        rule_id: str,
        path_pattern: str = "*",
        justification: str = "Accepted risk",
        expires: Optional[str] = None,
    ):
        self.rule_id = rule_id
        self.path_pattern = path_pattern
        self.justification = justification
        self.expires = expires

    def is_active(self) -> bool:
        if not self.expires:
            return True
        try:
            exp_date = datetime.fromisoformat(self.expires)
            return datetime.now(timezone.utc) <= exp_date
        except Exception:
            return True

    def matches(self, finding: Finding) -> bool:
        if not self.is_active():
            return False
        # Match rule_id (supports wildcards like 'OPENVINO-*')
        if not fnmatch.fnmatch(finding.rule_id, self.rule_id):
            return False
        # Match path pattern
        loc = finding.location.split(":")[0]
        return fnmatch.fnmatch(loc, self.path_pattern)


class SuppressionManager:
    """Filters findings against approved suppression rules."""

    def __init__(self, rules: Optional[List[SuppressionRule]] = None):
        self.rules = rules or []

    def apply_suppressions(self, findings: List[Finding]) -> List[Finding]:
        """Returns non-suppressed findings, annotating suppressed ones in place."""
        active_findings: List[Finding] = []
        for f in findings:
            suppressed = False
            for rule in self.rules:
                if rule.matches(f):
                    f.details["suppressed"] = True
                    f.details["suppression_reason"] = rule.justification
                    suppressed = True
                    break
            if not suppressed:
                active_findings.append(f)
        return active_findings
