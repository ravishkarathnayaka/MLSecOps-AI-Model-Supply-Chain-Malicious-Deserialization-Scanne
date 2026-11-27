"""
Unit tests validating OpenTelemetry admission tracer.
"""

import unittest
from admission_gate.otel_admission_tracer import OTelAdmissionTracer
from scanner.core.reporter import Finding
from scanner.rules.dangerous_symbols import RiskLevel


class TestOTelAdmissionTracer(unittest.TestCase):
    def setUp(self):
        self.tracer = OTelAdmissionTracer()

    def test_allowed_span_generation(self):
        trace = self.tracer.create_admission_span(
            request_uid="req-123",
            pod_namespace="ml-serving",
            pod_name="vllm-llama3-0",
            decision="ALLOWED",
            duration_ms=45.2,
            findings=[],
        )
        self.assertIn("resourceSpans", trace)
        span = trace["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        self.assertEqual(span["name"], "AdmissionReview/ALLOWED")
        self.assertEqual(span["status"]["code"], 1)

    def test_denied_span_generation(self):
        finding = Finding(
            rule_id="PICKLE-MALICIOUS-OPCODE",
            title="Pickle opcode RCE",
            severity=RiskLevel.CRITICAL,
            description="Malicious opcode.",
            location="model.pkl",
            category="deserialization",
        )
        trace = self.tracer.create_admission_span(
            request_uid="req-999",
            pod_namespace="ml-serving",
            pod_name="bad-pod",
            decision="DENIED",
            duration_ms=88.5,
            findings=[finding],
        )
        span = trace["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        self.assertEqual(span["name"], "AdmissionReview/DENIED")
        self.assertEqual(span["status"]["code"], 2)


if __name__ == "__main__":
    unittest.main()
