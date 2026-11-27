# Enterprise MLOps Governance & Multi-Cloud Registry Security Guide

## Overview

Modern enterprises deploy model checkpoints across diverse cloud registries and data platforms:
- **Databricks Unity Catalog**: Unified governance across tables and models with 3-level namespace isolation.
- **AWS Bedrock & SageMaker**: Guardrail policy enforcement, ModelPackageGroup lifecycle approvals, and contextual grounding.
- **Google Cloud Vertex AI**: CMEK encryption, VPC Service Controls, and immutable container digests.
- **Snowflake Cortex AI**: Role-based access control, secure internal/external stages, and restricted network egress.

---

## Registry Audit Checklist

| Platform | Verification Requirement | Automated Audit Rule |
| :--- | :--- | :--- |
| **Databricks Unity Catalog** | HTTPS / S3 IAM isolated storage, mandatory security_level tags, scan verification before `champion` alias. | `DatabricksUnityCatalogAuditor` |
| **AWS Bedrock Guardrails** | Strict `PROMPT_ATTACK` filtering, PII anonymization (SSN, credit card, AWS keys), grounded RAG responses. | `AWSBedrockGuardrailAuditor` |
| **AWS SageMaker Registry** | Immutable container digest pinning, explicit `MLSecOpsScanPassed` metadata before `Approved` transition. | `SageMakerModelRegistryAuditor` |
| **Google Cloud Vertex AI** | Customer-Managed Encryption Keys (KMS CMEK), pinned container sha256 digests. | `VertexAIModelRegistryAuditor` |
| **Snowflake Cortex AI** | Server-side stage encryption (AWS_SSE_KMS/S3), restricted external network egress rules (no 0.0.0.0/0). | `SnowflakeCortexAuditor` |

---

## Continuous CI/CD Promotion Gate

```bash
# Audit Databricks Unity Catalog model before deployment
mlsecops audit registry --platform databricks \
    --model-name main.ml_prod.fraud_model \
    --fail-on high

# Audit Bedrock Guardrails policy
mlsecops audit guardrails --platform bedrock \
    --guardrail-name EnterprisePromptFirewall
```
