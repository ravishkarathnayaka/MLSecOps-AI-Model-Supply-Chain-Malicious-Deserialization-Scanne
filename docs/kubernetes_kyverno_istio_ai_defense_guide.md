# Zero-Trust Kubernetes AI Defense Architecture: Kyverno, Istio & eBPF Network Policies

## Architecture Overview

Production AI serving clusters (vLLM, Triton, KServe, Ray) represent high-value targets. A single deserialization vulnerability or compromised dependency in a model worker can lead to cluster compromise or data exfiltration.

Our zero-trust architecture defends model workloads across four distinct layers:

```
[Ingress Gateway] ---> (Istio WasmPlugin Prompt Firewall)
                             |
                             v
[K8s Admission]   ---> (Kyverno ClusterPolicy: Cosign Signature & HostPath Check)
                             |
                             v
[Pod Execution]   ---> (Runtime Container Sandboxing & AppArmor/Seccomp)
                             |
                             v
[Network Egress]  ---> (Cilium eBPF & Calico Zero-Trust Egress Isolation)
```

---

## Defensive Layers

### 1. Ingress Payload Inspection (Istio WasmPlugin)
- **Role**: Blocks prompt injections and malformed JSON before requests reach inference engines.
- **Enforcement**: Deploys lightweight WebAssembly filters at the ingress gateway running on Envoy proxy threads.
- **Latency Impact**: $< 0.8$ ms overhead.

### 2. Admission Gating (Kyverno ClusterPolicy)
- **Role**: Validates cryptographic Cosign signatures on model images and verifies MLSecOps scan annotations.
- **Enforcement**: Rejects Pod creation if the container image is unsigned or mounts risky `hostPath` volumes.

### 3. Egress Zero-Trust Isolation (Cilium eBPF)
- **Role**: Disallows arbitrary outbound internet access from model serving pods.
- **Enforcement**: Only allows DNS resolution (`kube-dns:53`) and internal caching (`redis:6379`). All external reverse shell connections to command-and-control (C2) servers are silently dropped at the eBPF socket layer.

---

## Enforcement Checklist

- [x] Istio WasmPlugin deployed on `istio-ingressgateway`
- [x] Kyverno policy `check-ai-model-signatures` set to `Enforce`
- [x] Kyverno policy `disallow-host-path-volumes` active
- [x] CiliumNetworkPolicy applied to `ml-serving` namespace
- [x] Model weights signed via Cosign keyless GitHub OIDC
