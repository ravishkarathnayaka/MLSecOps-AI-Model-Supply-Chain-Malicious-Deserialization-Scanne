# Sovereign AI, Regulated Industry & Provenance Compliance Guide

## Overview

Enterprise AI systems operating in healthcare, financial services, and international jurisdictions must produce continuous, auditable evidence of security, provenance, and risk management. This scanner automates compliance mapping across sovereign frameworks and industry regulations.

---

## Supported Regulatory & Assurance Frameworks

| Framework / Standard | Scope & Jurisdiction | Module | Core Automated Controls |
| :--- | :--- | :--- | :--- |
| **C2PA v2.1 Content Credentials** | Global Generative Provenance | `C2PAManifestAuditor` | Claim structure integrity, X.509 signer validation, hash mismatch detection |
| **UK AISI Frontier Safety** | United Kingdom | `UKAISIEvalExporter` | Cyber offense, autonomous agency, safeguard robustness, privacy posture |
| **Canada AIDA** | Canada (High-Impact AI) | `CanadaAIDAAuditor` | Anonymized data governance, harm mitigation, plain-language disclosure |
| **HIPAA (45 CFR Part 164)** | US Healthcare & Clinical AI | `HIPAAHealthcareAIAuditor` | Safe Harbor PHI de-identification, encryption-at-rest, exfiltration blocking |
| **Federal Reserve SR 11-7 / FINRA** | US Financial Services | `FINRASR117ModelRiskAuditor` | Implementation integrity, independent validation, immutable digest audit trail |
| **SARIF v2.1.0 + Policy Signing** | DevSecOps / GitHub Security | `SARIFv21Enricher`, `PolicyBundleSigner` | CWE & MITRE ATLAS tagging, HMAC-SHA256 tamper-evident policy bundles |

---

## Release-Over-Release Governance Pipeline

1. **Sign Policy Bundles** using `PolicyBundleSigner` to prevent unauthorized rule weakening in pull requests.
2. **Deduplicate Sharded Findings** across distributed model checkpoints with `ScanDeduplicator`.
3. **Diff AI-BOM Releases** via `SBOMDiffTool` to flag unexpected SHA-256 weight mutations or net-new vulnerabilities.
4. **Track Risk Trends** across releases using `RiskTrendAggregator` to enforce zero security regressions.
