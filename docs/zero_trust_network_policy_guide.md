# Zero-Trust Kubernetes Network Policy & Pod Isolation Guide

## 1. Threat Scenario: GPU Inference Container Compromise

When an untrusted model weight contains embedded network exfiltration hooks (e.g. `socket.connect`, `urllib.request`), standard container networking permits outbound egress to the internet. This allows an attacker to:
- Exfiltrate fine-tuning weights and proprietary training prompts.
- Establish an interactive reverse shell back to an external command-and-control (C2) server.
- Pivot laterally to internal Kubernetes services (etcd, metadata servers, databases).

---

## 2. Air-Gapped Egress Defense-in-Depth

MLSecOps enforces a multi-tiered network isolation strategy:

```text
 +---------------------------------------------------------+
 |             Kubernetes Node / Worker Pool               |
 |                                                         |
 |  +---------------------------------------------------+  |
 |  |            GPU Inference Pod (vLLM / Triton)       |  |
 |  |                                                   |  |
 |  |  +--------------------+   +--------------------+  |  |
 |  |  |  Inference Engine  |   |  Envoy ext_authz   |  |  |
 |  |  +---------+----------+   +---------+----------+  |  |
 |  +------------|------------------------|-------------+  |
 |               |                        |                |
 |    eBPF Filter (Cilium / Calico)       |                |
 |               |                        |                |
 |      [X] DENY PUBLIC EGRESS            v                |
 |      [✓] ALLOW INTERNAL DNS & REDIS ONLY                |
 +---------------------------------------------------------+
```

---

## 3. Applying Generated Policies

Generate tailored manifests using MLSecOps policy generators:

```bash
# Generate CiliumNetworkPolicy
python -c "from admission_gate.cilium_policy_generator import CiliumPolicyGenerator; print(CiliumPolicyGenerator.generate_egress_isolation_policy())" > cilium-isolation.yaml

# Generate Calico GlobalNetworkPolicy
python -c "from admission_gate.calico_policy_generator import CalicoPolicyGenerator; print(CalicoPolicyGenerator.generate_airgap_policy())" > calico-airgap.yaml

# Apply to cluster
kubectl apply -f cilium-isolation.yaml
```
