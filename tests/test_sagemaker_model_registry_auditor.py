"""
Unit tests validating AWS SageMaker Model Registry auditor.
"""

import unittest
from scanner.integrations.sagemaker_model_registry_auditor import SageMakerModelRegistryAuditor
from scanner.rules.dangerous_symbols import RiskLevel


class TestSageMakerModelRegistryAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = SageMakerModelRegistryAuditor()

    def test_clean_approved_package(self):
        pkg = {
            "ModelPackageArn": "arn:aws:sagemaker:us-east-1:123456789012:model-package/v1",
            "ModelApprovalStatus": "Approved",
            "CustomerMetadataProperties": {"MLSecOpsScanPassed": "true"},
            "InferenceSpecification": {
                "Containers": [{"Image": "763104351884.dkr.ecr.us-east-1.amazonaws.com/pytorch-inference@sha256:1234"}]
            },
        }
        findings = self.auditor.audit_model_package(pkg)
        self.assertEqual(len(findings), 0)

    def test_unvetted_approval_status(self):
        pkg = {
            "ModelPackageArn": "arn:aws:sagemaker:us-east-1:123456789012:model-package/v2",
            "ModelApprovalStatus": "Approved",
            "InferenceSpecification": {"Containers": []},
        }
        findings = self.auditor.audit_model_package(pkg)
        self.assertTrue(any(f.rule_id == "SAGEMAKER-UNVETTED-MODEL-APPROVAL" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()
