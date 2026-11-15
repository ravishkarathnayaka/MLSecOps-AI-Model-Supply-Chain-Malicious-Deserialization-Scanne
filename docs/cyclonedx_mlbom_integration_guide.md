# Enterprise AI Machine Learning Bill of Materials (ML-BOM) Integration Guide

## Overview

Software Bill of Materials (SBOM) standards have expanded to encompass Artificial Intelligence and Machine Learning workloads. In response to global regulations (Executive Order 14110, EU AI Act, CISA Secure by Design), enterprise MLSecOps pipelines must produce machine-readable provenance metadata for every deployed foundation model, fine-tuned checkpoint, and quantized inference artifact.

This scanner implements native generation for the three prevailing global standards:
1. **CycloneDX 1.6 ML-BOM** (OWASP Standard)
2. **SPDX 3.0 AI Model Profile** (ISO/IEC 5962:2021)
3. **OASIS CSAF 2.0** (Common Security Advisory Framework)

---

## Standards Comparison

| Standard | Governing Body | Primary Focus | Key Attributes Generated |
| :--- | :--- | :--- | :--- |
| **CycloneDX 1.6** | OWASP | Full-stack software & ML supply chain | `machine-learning-model` component, hyperparameters, datasets, quantitative analysis |
| **SPDX 3.0** | Linux Foundation | Legal licensing & software package lineage | `AI:AIPackage`, JSON-LD RDF graph, parameter counts, declared licenses |
| **CSAF 2.0** | OASIS | Machine-readable security advisories | Standardized CVSS v3.1 vector, vulnerability descriptions, mitigation remedies |

---

## CycloneDX 1.6 ML-BOM Example Structure

```json
{
  "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:8b2a1a2b-3c4d-5e6f-7a8b-9c0d1e2f3a4b",
  "version": 1,
  "metadata": {
    "timestamp": "2026-11-15T10:00:00Z",
    "tools": {
      "components": [
        {
          "type": "application",
          "name": "MLSecOps-Scanner",
          "version": "2.0.0"
        }
      ]
    }
  },
  "components": [
    {
      "type": "machine-learning-model",
      "name": "llama-3-8b-instruct",
      "version": "1.0.0",
      "bom-ref": "pkg:ml/llama-3-8b-instruct@1.0.0",
      "modelCard": {
        "modelParameters": {
          "approach": {"type": "supervised"},
          "task": "inference"
        }
      }
    }
  ]
}
```

---

## CLI Automation

Exporting an ML-BOM during CI/CD model promotion:

```bash
# Generate CycloneDX 1.6 ML-BOM
mlsecops provenance export-bom \
    --model-path ./models/llama-3-8b \
    --format cyclonedx-1.6 \
    --output bom.cdx.json

# Generate CSAF 2.0 Vulnerability Advisory
mlsecops provenance export-csaf \
    --model-path ./models/llama-3-8b \
    --output advisory.csaf.json
```
