# PEFT & LoRA Adapter Security Hardening Guide

## Overview

Parameter-Efficient Fine-Tuning (PEFT), primarily **Low-Rank Adaptation (LoRA)**, has become the dominant method for adapting foundation Large Language Models (LLMs) to specialized enterprise domains. Because LoRA adapters only store low-rank weight matrices ($A$ and $B$, where $\Delta W = B \times A$) rather than full foundation weights, they are distributed as lightweight `.safetensors` packages alongside an `adapter_config.json`.

However, the assumption that LoRA weights are inherently benign because they are small has introduced dangerous attack surfaces into the AI supply chain.

---

## Threat Matrix for LoRA Adapters

| Threat Vector | Mechanism | Impact | MITRE ATLAS Mapping |
| :--- | :--- | :--- | :--- |
| **Rank Inflation Attack** | Setting rank $r$ to extreme values ($r > 512$) while setting scaling $\alpha$ abnormally high | Overrides foundational safety alignments, forces host GPU memory exhaustion | AML.T0029 (Denial of ML Service) |
| **Trojan Weight Injection** | Embedding activation spikes in specific low-rank rows matching rare trigger tokens | Injects stealthy backdoor while preserving benign benchmark performance | AML.T0018 (Backdoor ML Model) |
| **Base Model Spoofing** | Specifying arbitrary HTTP URLs or malicious remote repositories in `base_model_name_or_path` | Supply chain MITM or unverified upstream weight substitution | AML.T0010 (ML Supply Chain Compromise) |
| **Memory Aliasing Overlap** | Crafting Safetensors byte offsets to map multiple adapter tensors to overlapping memory | Memory corruption, NaN weight explosion in host inference server | AML.T0048 (Execution of AI Artifact) |

---

## Defensive Guardrails Implemented

### 1. Architectural Bounds Verification
The scanner verifies that adapter parameters comply with mathematical safety boundaries:
- **Maximum Safe Rank**: $r \le 256$
- **Alpha-to-Rank Ratio**: $0.1 \le \frac{\alpha}{r} \le 16.0$
- **Base Model Uniform Resource Identifier**: Enforces secure scheme (`https://` or approved internal registry identifier).

### 2. Weight Norm Anomaly Auditing
Every LoRA delta matrix is evaluated for Frobenius norm anomalies:
$$\|W_F\| = \sqrt{\sum_{i,j} |w_{ij}|^2}$$
Spikes exceeding the safe threshold ($\|W_F\| > 50.0$) trigger immediate security alerts (`LORA-ABNORMAL-FROBENIUS-NORM`).

---

## Enterprise CI/CD Scanning Recipe

```bash
# Scan a newly trained LoRA adapter directory
mlsecops scan ./adapters/enterprise-support-lora \
    --format sarif \
    --output lora_scan_results.sarif \
    --strict
```
