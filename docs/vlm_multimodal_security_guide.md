# Vision-Language (VLM) & Multimodal Model Security Guide

## Overview

Vision-Language Models (VLMs) like CLIP, LLaVA, SigLIP, and Whisper process multimodal inputs (images, audio, text) by projecting diverse modalities into a unified embedding space. This cross-modal fusion creates unique attack surfaces where traditional text-only security filters fail.

---

## Multimodal Threat Landscape

| Threat | Description | MITRE ATLAS | Mitigation |
| :--- | :--- | :--- | :--- |
| **Cross-Modal Prompt Injection** | Embedding adversarial text instructions inside images (e.g. steganography, OCR text, or invisible perturbations) to hijack LLM behavior. | AML.T0051 | Optical Character Recognition sanitization & CLIP cross-modal projection norm bounds. |
| **Visual Trigger Backdoors** | Injecting physical stickers or subtle pixel perturbations during pre-training that trigger misclassification or harmful responses. | AML.T0018 | Frobenius norm audits on projection layers (`VLMCLIPEmbeddingAnalyzer`). |
| **Acoustic Ultrasonic Infiltration** | Inaudible audio commands (> 20 kHz) embedded in audio files targeting speech-to-text models like Whisper. | AML.T0048 | Nyquist frequency audio preprocessor band-pass filtering (`WhisperAudioModelAnalyzer`). |
| **Diffusion Generative Tampering** | Conditioning diffusion models (Stable Diffusion, ControlNet) to bypass safety watermarks or produce unaligned latents. | AML.T0043 | Zero-convolution weight verification (`ControlNetWeightAnalyzer`). |

---

## Multimodal Scanner Usage

```bash
# Scan a multimodal VLM checkpoint directory
mlsecops scan ./models/clip-vit-large-patch14 \
    --format sarif \
    --output vlm_scan.sarif \
    --strict
```
