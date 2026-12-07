# SSM (Mamba), Mixture-of-Experts (MoE) & FP8 Precision Security Guide

## Overview

Modern frontier architectures extend beyond dense FP16 transformers into **State Space Models (Mamba / Mamba-2)**, **Sparse Mixture-of-Experts (Mixtral, DeepSeek-MoE)**, **FP8 microscaling formats**, and **custom GPU/browser compute kernels (Triton, CUDA PTX, WebGPU WGSL)**. Each introduces specialized supply chain and numerical stability risks that static model scanners must enforce prior to deployment.

---

## Architecture-Specific Threat Matrix

| Architecture / Runtime | Risk Vector | Analyzer Module | Security Impact |
| :--- | :--- | :--- | :--- |
| **Mamba / Mamba-2 SSM** | Non-finite `A_log` transition matrices & extreme `d_state` dimensions | `MambaSSMAnalyzer` | Recurrent state explosion, SRAM exhaustion, hidden state latching |
| **Mixture-of-Experts (MoE)** | Out-of-bounds `top_k` routing & dormant sleeper expert weight outliers | `MoERouterAnalyzer` | Out-of-bounds dispatch faults, hidden trigger-activated Trojan experts |
| **FP8 (E4M3FN / E5M2 / MXFP8)** | NaN/Inf/zero dequantization scale factors & misaligned block sizes | `FP8E4M3Analyzer` | Silent layer poisoning, activation overflow, kernel memory misalignment |
| **Triton & CUDA PTX Kernels** | Inline PTX assembly (`tl.inline_asm_elementwise`), `trap;` DoS, host escapes | `TritonKernelPTXAnalyzer` | GPU context crash, cross-tenant memory writes, host RCE |
| **WebGPU / WGSL Browser ML** | Unbounded `loop {}` shaders, oversized workgroup memory, HTTP WASM URLs | `WebGPUONNXAnalyzer` | Client browser GPU hang (TDR), supply chain MITM on WASM runtimes |

---

## Static Verification Workflow

1. **Structural Bounds Validation**: Inspect `config.json` for `state_size`, `num_local_experts`, `num_experts_per_tok`, and `weight_block_size`.
2. **Numerical Stability Auditing**: Scan FP8 scale tensors and SSM `A_log` tensors for non-finite values or extreme magnitudes.
3. **Sleeper Expert Detection**: Compare inter-expert L2 weight norms against peer medians (`ratio > 4.0x`) to surface dormant Trojan experts.
4. **Kernel Sandboxing**: Reject bundled Triton/PTX/WGSL shaders containing raw inline assembly, traps, or host OS imports.
