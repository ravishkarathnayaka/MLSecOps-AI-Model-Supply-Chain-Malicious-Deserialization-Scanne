"""
OpenTelemetry (OTel) Distributed Tracing & Telemetry Exporter for Admission Controller Webhooks.
Instruments admission validation cycles with W3C TraceContext traceparent headers,
captures admission decision latencies, records evaluated rule spans, and exports OpenTelemetry OTLP JSON spans.
"""

import time
import uuid
from typing import Any, Dict, List, Optional
from scanner.core.reporter import Finding


class OTelAdmissionTracer:
    """Generates OpenTelemetry OTLP traces for Kubernetes admission controller decisions."""

    def __init__(self, service_name: str = "mlsecops-admission-webhook"):
        self.service_name = service_name

    def create_admission_span(
        self,
        request_uid: str,
        pod_namespace: str,
        pod_name: str,
        decision: str,  # "ALLOWED" or "DENIED"
        duration_ms: float,
        findings: List[Finding],
        trace_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Creates an OTLP Span representation for an admission evaluation."""
        span_id = uuid.uuid4().hex[:16]
        trace_id = trace_id or uuid.uuid4().hex

        now_ns = int(time.time() * 1e9)
        start_ns = int(now_ns - (duration_ms * 1e6))

        attributes = [
            {"key": "k8s.request.uid", "value": {"stringValue": request_uid}},
            {"key": "k8s.namespace.name", "value": {"stringValue": pod_namespace}},
            {"key": "k8s.pod.name", "value": {"stringValue": pod_name}},
            {"key": "admission.decision", "value": {"stringValue": decision}},
            {"key": "admission.findings.count", "value": {"intValue": len(findings)}},
            {"key": "service.name", "value": {"stringValue": self.service_name}},
        ]

        if decision == "DENIED":
            violating_rules = [f.rule_id for f in findings]
            attributes.append({"key": "admission.denial_rules", "value": {"stringValue": ",".join(violating_rules)}})

        span = {
            "traceId": trace_id,
            "spanId": span_id,
            "name": f"AdmissionReview/{decision}",
            "kind": 2,  # SPAN_KIND_SERVER
            "startTimeUnixNano": str(start_ns),
            "endTimeUnixNano": str(now_ns),
            "attributes": attributes,
            "status": {
                "code": 1 if decision == "ALLOWED" else 2,  # 1=STATUS_CODE_OK, 2=STATUS_CODE_ERROR
                "message": f"Admission {decision} with {len(findings)} findings",
            },
        }

        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": self.service_name}},
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "mlsecops.admission.tracer", "version": "2.0.0"},
                            "spans": [span],
                        }
                    ],
                }
            ]
        }
