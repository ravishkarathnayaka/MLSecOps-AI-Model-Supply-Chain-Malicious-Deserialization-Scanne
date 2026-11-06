# Model Quantization Security Architecture & Analysis Guide

## 1. Introduction

As Large Language Models scale to hundreds of billions of parameters, model quantization has become an essential engineering discipline to enable inference on commodity hardware and edge devices. Popular quantization techniques include:

- **AWQ (Activation-aware Weight Quantization):** Preserves salient weights by monitoring activation magnitude; packs INT4/INT8 tensors with companion scale factors (`.scales`) and zero points (`.qzeros`).
- **GPTQ (Generalized Post-Training Quantization):** One-shot second-order error minimization; packs matrix weights with group indices (`g_idx`).
- **bitsandbytes (NF4, FP4, Int8):** NormalFloat4 and double quantization using nested quantization lookup tables and blockwise absmax scales.
- **EXL2 (ExLlamaV2):** Multi-rate quantization allocating variable bits per weight per layer matrix.
- **HQQ (Half-Quadratic Quantization):** Calibration-free closed-form quantization.

---

## 2. Attack Vectors in Quantized Models

Quantization formats pack sub-byte values (e.g., 4 bits or 2 bits) into 16-bit or 32-bit integers, requiring custom CUDA or Triton dequantization kernels during GPU GEMM multiplication:

| Vulnerability Vector | Format | Exploitation Mechanism | Security Risk |
| :--- | :--- | :--- | :--- |
| **CUDA Buffer Overrun via `g_idx`** | GPTQ | Tampered `g_idx` group pointer indices exceeding allocated matrix bounds | Arbitrary GPU memory read/write or driver crash |
| **NaN / Inf Codebook Poisoning** | bitsandbytes | Malicious IEEE 754 NaN or Inf values inserted in `quant_map` codebook | GPU arithmetic kernel lockup or DoS |
| **Dimension Ratio Discrepancies** | AWQ / EXL2 | Mismatched scale tensor dimensions relative to packed bitwidth | Host buffer overflow during matrix expansion |
| **Disguised Executable Payloads** | Any | Native ELF / PE binaries disguised with quantization extensions | Native code injection via shared library loaders |

---

## 3. Static Inspection Methodology

MLSecOps validates quantized models completely statically without initializing CUDA drivers or allocating GPU high-bandwidth memory (HBM):

```bash
# Scan a quantized model repository
mlsec-scan --path /path/to/quantized_model/ --fail-on high --format sarif --output quant-scan.sarif
```

- **AWQ Analyzer:** Verifies existence and dimensional ratios of `qweight`, `qzeros`, and `scales`.
- **GPTQ Analyzer:** Statically checks group bounds across `g_idx` arrays.
- **bitsandbytes Analyzer:** Validates codebook monotonicity and absence of NaN / Inf anomalies.
- **EXL2 Analyzer:** Audits measurement manifests and guards against directory traversal sequences in shard paths.
