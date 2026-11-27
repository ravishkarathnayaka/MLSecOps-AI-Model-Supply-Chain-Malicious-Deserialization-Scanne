# Confidential Computing & Hardware TEE Guide for Sensitive AI Workloads

## Overview

Confidential Computing protects data and weights in use by executing inference inside hardware-isolated **Trusted Execution Environments (TEEs)** (such as AMD SEV-SNP, Intel TDX, and NVIDIA H100 Confidential GPU). Even privileged node administrators, host OS kernels, and cloud hypervisors cannot inspect or tamper with encrypted weights in physical RAM.

---

## Architectural Stack

```
+-------------------------------------------------------------+
|           Inference Container (vLLM / Triton Serving)       |
+-------------------------------------------------------------+
|    Kata Containers TEE Shim (kata-qemu-snp / nvidia-cc)     |
+-------------------------------------------------------------+
|  Hardware TEE Memory Encryption (AES-128/256 Hardware Keys)  |
|          AMD SEV-SNP  /  Intel TDX  /  NVIDIA Hopper CC     |
+-------------------------------------------------------------+
```

---

## Admission Gatekeeper Enforcement

The admission controller inspects incoming Pod specs for strict compliance:
1. **Approved RuntimeClasses**: `kata-qemu-snp`, `kata-qemu-tdx`, `nvidia-cc`.
2. **Attestation Annotations**: `confidential-computing.k8s.io/attestation: "true"`.
3. **No Unencrypted Host Mounts**: Blocks `hostPath` and unverified emptyDir scratch volumes.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: secure-llama3-serving
  annotations:
    confidential-computing.k8s.io/attestation: "tpm-quote-verified"
spec:
  runtimeClassName: kata-qemu-snp
  containers:
    - name: vllm-server
      image: ghcr.io/vllm/vllm-openai:v0.4.0@sha256:...
```
