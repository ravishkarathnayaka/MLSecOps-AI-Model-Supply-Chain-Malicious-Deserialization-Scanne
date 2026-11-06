# AI Regulatory Compliance & Governance Architecture Guide

## 1. Regulatory Context & Frameworks

Enterprise deployment of machine learning and foundation models is subject to rigorous regulatory oversight across major jurisdictions:

1. **EU AI Act (Regulation (EU) 2024/1689):** Mandates technical documentation (Article 11), transparency (Article 13), and cybersecurity robustness (Article 15) for high-risk AI systems and general-purpose AI models.
2. **NIST AI Risk Management Framework 1.0 (NIST AI RMF):** Provides voluntary risk management across the GOVERN, MAP, MEASURE, and MANAGE core functions.
3. **ISO/IEC 42001:2023:** Establishes requirements for an Artificial Intelligence Management System (AIMS).
4. **CISA/NCSC Guidelines for Secure AI System Development:** Defines four core pillars: Secure Design, Secure Development, Secure Deployment, and Secure Operation.

---

## 2. Automated Compliance Generation

MLSecOps bridges static technical findings with legal compliance artifacts:

```bash
# Export EU AI Act conformity assessment
mlsec-scan --path ./models/model.safetensors --eu-ai-act ./compliance/eu_conformity.json

# Export NIST AI RMF compliance assessment
mlsec-scan --path ./models/model.safetensors --nist-rmf ./compliance/nist_rmf.json

# Export ISO/IEC 42001 AIMS report
mlsec-scan --path ./models/model.safetensors --iso-42001 ./compliance/iso_42001.json
```

---

## 3. License Governance & OpenRAIL Validation

In addition to technical vulnerabilities, models trained on restrictive or non-commercial datasets carry significant legal liability:

- **Non-Commercial Restrictions (`CC-BY-NC`):** Prohibit commercial enterprise deployment.
- **Copyleft Incompatibilities (`GPL-3.0`, `AGPL-3.0`):** Enforce viral open-source distribution obligations on proprietary software stacks.
- **OpenRAIL Use Restrictions:** Enforce behavioral constraints on model applications.
