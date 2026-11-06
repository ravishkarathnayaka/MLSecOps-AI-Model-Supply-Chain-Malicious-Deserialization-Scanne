"""
Security Alert Webhook Notifier for Slack and Microsoft Teams.
Formats and dispatches real-time incident notifications when malicious models
or policy violations are blocked at the admission controller.
"""

from typing import Any, Dict, List, Optional
from scanner.rules.policy_engine import EvaluationResult


class WebhookNotifier:
    """Builds and dispatches incident payloads to Slack and MS Teams webhooks."""

    def __init__(self, webhook_url: Optional[str] = None):
        self.webhook_url = webhook_url

    @classmethod
    def format_slack_payload(cls, evaluation: EvaluationResult, model_path: str) -> Dict[str, Any]:
        """Builds a Slack Block Kit incident alert message."""
        status_text = "🚨 *CRITICAL SECURITY ALERT: Model Quarantined*" if not evaluation.passed else "✅ *Model Admitted*"
        color = "#FF0000" if not evaluation.passed else "#00FF00"

        blocks = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": "MLSecOps Admission Controller Alert"},
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"{status_text}\n"
                        f"*Model Path:* `{model_path}`\n"
                        f"*Risk Score:* `{evaluation.risk_score:.1f}`\n"
                        f"*Violations:* `{len(evaluation.violations)}`"
                    ),
                },
            },
        ]

        # Add top violation
        if evaluation.violations:
            first_v = evaluation.violations[0]
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Top Finding:* `{first_v.finding.rule_id}` - {first_v.finding.description}",
                },
            })

        return {"blocks": blocks, "color": color}

    @classmethod
    def format_teams_payload(cls, evaluation: EvaluationResult, model_path: str) -> Dict[str, Any]:
        """Builds a Microsoft Teams MessageCard payload."""
        theme_color = "FF0000" if not evaluation.passed else "00FF00"
        title = "Model Rejected by Admission Gate" if not evaluation.passed else "Model Passed Admission Gate"

        facts = [
            {"name": "Model Path", "value": model_path},
            {"name": "Verdict", "value": evaluation.verdict.value},
            {"name": "Risk Score", "value": f"{evaluation.risk_score:.1f}"},
            {"name": "Violation Count", "value": str(len(evaluation.violations))},
        ]

        return {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": title,
            "themeColor": theme_color,
            "title": f"MLSecOps Gate: {title}",
            "sections": [{"facts": facts}],
        }
