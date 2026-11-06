# MLSecOps Model Supply Chain Incident Response Playbook

## 1. Executive Summary & Purpose

This incident response playbook establishes a structured, zero-trust protocol for triaging, containing, remediating, and post-morteming security incidents involving machine learning model artifacts within enterprise MLOps and serving pipelines.

Supply chain attacks targeting AI artifacts (such as pickled Python objects, weaponized ONNX operator graphs, malicious tensor metadata, or poisoned model weights) present unique challenges compared to traditional software vulnerabilities:
- Artifacts can execute code immediately upon deserialization before any application logic runs.
- Malicious payloads may lurk within billion-parameter floating-point matrices without altering statistical validation benchmarks.
- Compromised upstream registries or model cards can distribute polyglot payloads disguised as benign safetensors or zip files.

---

## 2. Severity Classification Matrix

| Incident Tier | Trigger Criteria | SLA / Containment Target | Escalation & Response |
| :--- | :--- | :--- | :--- |
| **P1 - CRITICAL** | RCE payload detected in inference runtime; pickle `__reduce__` exploit flagged; unauthorized network egress from serving pod; model signature verification failed on deployed production model. | **< 15 minutes** | Immediate pod termination, network quarantine, automated PagerDuty alert to SecOps and MLOps on-call engineers. |
| **P2 - HIGH** | Malicious external node operator in ONNX graph; polyglot file masquerading as SafeTensors; unapproved custom deserializer; SHA256 checksum mismatch with registry metadata. | **< 1 hour** | Deployment gate block; rollback inference service to last verified baseline artifact; quarantine artifact in isolated S3/GCS bucket. |
| **P3 - MEDIUM** | Suspicious metadata hooks (`torch.load` state dict eval string); unknown Hugging Face hub source without in-toto provenance attestation; non-compliant OpenRAIL license. | **< 4 hours** | Admission warning; require SecOps peer review and model provenance re-attestation before production promotion. |
| **P4 - LOW** | Minor format schema warnings; missing optional model card documentation fields; non-critical deprecation notices in serialization header. | **< 24 hours** | Logged to central audit dashboard; assigned to model authoring team for scheduled resolution. |

---

## 3. Incident Phase 1: Detection & Triage

### 3.1 Automated Trigger Sources
Incidents are surfaced via three defensive layers:
1. **CI/CD Build Pipeline Gate:** Pull request static scan fails with exit code `1` via `mlsec-scan --path ./models/ --fail-on high`.
2. **Kubernetes Admission Controller:** FastAPI admission gatekeeper denies pod creation (`status: 403 Forbidden`) due to critical policy violation.
3. **Runtime eBPF & Network Monitoring:** Cilium / Calico telemetry detects unexpected outbound connection attempts from an inference container.

### 3.2 Triage Verification Checklist
- [ ] Record the SHA-256 hash of the exact model file in question.
- [ ] Export the full scanner SARIF and JSON report (`mlsec-scan --format sarif --output audit.sarif`).
- [ ] Determine whether the artifact has already been staged or loaded by any active pods in Kubernetes (`kubectl get pods -l app=model-serving -o wide`).
- [ ] Inspect Sigstore / Cosign attestation logs to verify author cryptographic identity.

---

## 4. Incident Phase 2: Containment & Isolation

### 4.1 Automated Containment Workflow

```
[Detection Event]
       │
       ▼
[Is Pod Running in Prod?] ──► Yes ──► [1. Apply Cilium Deny-All NetworkPolicy]
       │                                       │
       No                                      ▼
       │                              [2. Drain & Terminate Pod]
       │                                       │
       ▼                                       ▼
[3. Quarantine Artifact in S3: Tag 'status=quarantined']
       │
       ▼
[4. Revoke Signed Deployment Token in Redis]
```

### 4.2 Immediate Kubernetes Network Isolation
Apply the emergency Cilium zero-trust egress block:
```bash
kubectl apply -f - <<EOF
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: emergency-isolate-serving-pod
  namespace: mlops-inference
spec:
  endpointSelector:
    matchLabels:
      app: model-serving
  egress: []  # Drops all egress traffic unconditionally
EOF
```

### 4.3 S3 / GCS Storage Bucket Quarantine
Move the untrusted artifact to the quarantine prefix and revoke public read permissions:
```bash
aws s3 mv s3://mlops-models-prod/llama-weights.pt s3://mlops-quarantine/llama-weights.pt \
  --metadata "quarantine-reason=malicious-pickle-reduce,quarantine-timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

---

## 5. Incident Phase 3: Eradication & Remediation

1. **Purge Cache Layers:** Evict any cached model layers or deserialized tensors from Redis and distributed memory caches:
   ```python
   import redis
   r = redis.Redis(host="localhost", port=6379)
   r.delete("model_cache:llama-weights.pt")
   ```
2. **Audit Inference Host Filesystem:** Inspect host nodes for newly dropped executables, crontabs, or unauthorized socket listeners:
   ```bash
   find /tmp /var/tmp /dev/shm -type f -mmin -60 -ls
   ```
3. **Revoke Compromised Credentials:** Rotate any API tokens, Hugging Face read tokens, or S3 bucket IAM keys that were present in the environment where the unverified model ran.

---

## 6. Incident Phase 4: Recovery & Verification

- **Baseline Rollback:** Redeploy inference service referencing the previous known-good, cryptographically signed model version:
  ```bash
  helm rollback model-serving 42 -n mlops-inference
  ```
- **Attestation Enforcement:** Ensure Sigstore verification is strictly enforced by running:
  ```bash
  cosign verify --key cosign.pub mlops-registry.corp/model:v2.1.0
  ```
- **Health Check & Canary Testing:** Deploy with a 5% traffic canary before routing full production traffic.

---

## 7. Incident Phase 5: Post-Incident Forensics & Review

Within 48 hours of incident resolution, the lead incident commander must complete a formal Post-Incident Review (PIR):
1. **Root Cause Analysis:** Document how the malicious artifact entered the pipeline (e.g., untrusted Hugging Face dependency, typosquatted repository name, or unpinned base model tag).
2. **Rule Baseline Update:** Add custom detection signatures to `scanner/rules/dangerous_symbols.py` or `scanner/rules/polyglot_rules.py`.
3. **Governance Reporting:** If the incident affected customer data or high-risk AI deployments, submit notifications in accordance with EU AI Act Article 73 and NIST AI RMF incident tracking requirements.
