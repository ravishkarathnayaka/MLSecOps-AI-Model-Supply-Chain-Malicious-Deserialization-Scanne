# MLOps Experiment Tracking & Model Registry Security Guide

## 1. Overview

Enterprise machine learning teams utilize decentralized experiment tracking and model registries to version artifacts, track training metrics, and coordinate model promotion into staging and production pipelines:

- **Weights & Biases (W&B):** Artifact manifests and lineage tracking.
- **MLflow Model Registry:** Stage transitions (None, Staging, Production, Archived).
- **ClearML Model Repository:** Task outputs and remote storage URIs.
- **Neptune.ai:** Model version lifecycle management and audit tags.
- **DagsHub:** DVC storage remotes and Git integration.
- **ModelDB / Verta.ai:** Lineage tracking and production deployment metadata.

---

## 2. Model Registry Vulnerability Surfaces

1. **Unverified Model Promotion:** A data scientist registers a `.pt` or `.bin` checkpoint with `torch.save()`. When promoted to `Production`, inference nodes download and unpickle the artifact automatically.
2. **Missing Cryptographic Checksums:** Registry manifests that lack immutable SHA-256 digests allow upstream attackers with object store access to silently swap model weights without changing registry pointers.
3. **Insecure Transport Protocols:** Remote asset pointers using plaintext `http://` allow active Man-in-the-Middle (MitM) payload alteration during model weight transfers.

---

## 3. Auditing Registries with MLSecOps

MLSecOps integrates directly with popular MLOps registries to enforce pre-promotion security gates:

```python
# Example: Audit Neptune.ai model version
from scanner.integrations.neptune_auditor import NeptuneModelAuditor

auditor = NeptuneModelAuditor()
findings = auditor.audit_model_version(model_version_record, model_id="LLM-70B")

if any(f.severity.value in ("CRITICAL", "HIGH") for f in findings):
    print("[-] Blocking stage promotion to Production due to security findings!")
```
