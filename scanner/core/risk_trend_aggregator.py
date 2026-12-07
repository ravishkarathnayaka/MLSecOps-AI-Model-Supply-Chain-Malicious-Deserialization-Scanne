"""
Security Posture Risk Trend Aggregator.
Compares chronological model security scan snapshots to detect posture regressions,
calculate severity deltas, and report release-over-release remediation velocity.
"""

from typing import Any, Dict, List


class RiskTrendAggregator:
    """Aggregates historical model security scan metrics to identify risk regressions."""

    SEVERITY_WEIGHTS = {
        "CRITICAL": 10.0,
        "HIGH": 5.0,
        "MEDIUM": 2.0,
        "LOW": 0.5,
    }

    @classmethod
    def compute_weighted_risk(cls, severity_counts: Dict[str, int]) -> float:
        """Computes a weighted risk index from severity counts."""
        total = 0.0
        for sev, count in severity_counts.items():
            total += cls.SEVERITY_WEIGHTS.get(sev.upper(), 0.0) * count
        return round(total, 2)

    @classmethod
    def analyze_trend(cls, snapshots: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Evaluates chronological scan snapshots and returns trend classification."""
        if not snapshots:
            return {"status": "NO_DATA", "regression_detected": False, "delta": 0.0, "series": []}

        series = []
        for snap in snapshots:
            counts = snap.get("severity_counts", {})
            risk_index = cls.compute_weighted_risk(counts)
            series.append(
                {
                    "release": snap.get("release", "unknown"),
                    "risk_index": risk_index,
                    "total_findings": sum(counts.values()),
                }
            )

        if len(series) == 1:
            return {
                "status": "BASELINE",
                "regression_detected": False,
                "delta": 0.0,
                "latest_risk_index": series[0]["risk_index"],
                "series": series,
            }

        prev_risk = series[-2]["risk_index"]
        curr_risk = series[-1]["risk_index"]
        delta = round(curr_risk - prev_risk, 2)

        if delta > 0:
            status = "REGRESSION"
        elif delta < 0:
            status = "IMPROVING"
        else:
            status = "STABLE"

        return {
            "status": status,
            "regression_detected": delta > 0,
            "delta": delta,
            "latest_risk_index": curr_risk,
            "series": series,
        }
