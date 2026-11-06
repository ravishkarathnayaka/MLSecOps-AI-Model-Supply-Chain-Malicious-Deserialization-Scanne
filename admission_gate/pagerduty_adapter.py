"""
PagerDuty Events API v2 Incident Trigger Adapter.
Formats and dispatches PagerDuty incident events when CRITICAL model supply chain vulnerabilities
are intercepted at the admission gatekeeper.
"""

from typing import Any, Dict, Optional
from scanner.rules.policy_engine import EvaluationResult


class PagerDutyAdapter:
    """Formats PagerDuty Events API v2 payloads for critical supply chain incidents."""

    PAGERDUTY_EVENTS_URL = "https://events.pagerduty.com/v2/enqueue"

    def __init__(self, routing_key: str = "mock-routing-key"):
        self.routing_key = routing_key

    def build_event_payload(
        self,
        evaluation: EvaluationResult,
        model_path: str,
        dedup_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Constructs a standard PagerDuty Events API v2 trigger payload."""
        summary = f"CRITICAL: Quarantined ML Model {model_path} - Policy Rejection"
        first_finding = evaluation.findings[0] if evaluation.findings else None

        custom_details = {
            "model_path": model_path,
            "risk_score": evaluation.risk_score,
            "violations_count": len(evaluation.violations),
            "top_rule": first_finding.rule_id if first_finding else "UNKNOWN",
            "top_description": first_finding.description if first_finding else "N/A",
        }

        payload = {
            "routing_key": self.routing_key,
            "event_action": "trigger",
            "dedup_key": dedup_key or f"mlsecops:{model_path}",
            "payload": {
                "summary": summary,
                "source": "mlsecops-admission-controller",
                "severity": "critical",
                "component": "model-admission-gate",
                "custom_details": custom_details,
            },
        }

        return payload
