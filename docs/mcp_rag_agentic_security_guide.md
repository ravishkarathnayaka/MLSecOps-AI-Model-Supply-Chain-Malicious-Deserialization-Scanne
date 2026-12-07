# Agentic AI, MCP Server & RAG Corpus Security Guide

## Overview

As organizations connect LLMs to external tools via the **Model Context Protocol (MCP)**, enterprise knowledge bases via **Retrieval-Augmented Generation (RAG)**, and multi-tenant GPU serving engines with **KV-Cache prefix caching**, the security boundary expands from weight deserialization to end-to-end agentic execution.

---

## Key Agentic Defense Controls

### 1. Model Context Protocol (MCP) Manifest Hardening (`MCPServerManifestRules`)
- **Tool Description Poisoning**: Flags hidden `<IMPORTANT>` directives, credential harvesting prompts (`~/.ssh/id_rsa`, `.env`), and stealth concealment instructions embedded in third-party MCP tool docstrings.
- **Core Tool Shadowing**: Blocks untrusted external MCP servers from registering colliding names like `read_file`, `run_command`, or `git_push`.
- **Transport & Package Pinning**: Rejects plaintext remote `http://` SSE endpoints and unpinned `npx`/`uvx` execution specs.

### 2. RAG Corpus & Visual OCR Sanitization (`RAGCorpusPoisoningRules`, `MultimodalOCRInjectionRules`)
- Scans pre-indexed markdown/HTML documents for hidden comment injections, zero-width Unicode smuggling (`\u200b`–`\ufeff`), and markdown image query-string exfiltration beacons.
- Audits image EXIF/XMP metadata tags and low-contrast stealth OCR layers (`contrast < 1.5`) targeting Vision-Language Models.

### 3. Multi-Tenant KV-Cache & GPU Hardware Isolation (`KVCacheSideChannelRules`, `GPUMIGIsolationGuard`)
- Prevents cross-tenant Time-to-First-Token (TTFT) timing side-channels by enforcing `kv_cache_tenant_isolation: true` whenever `enable_prefix_caching` is active.
- Requires encrypted KV-cache disk/RAM offload swap spaces and NVIDIA MIG hardware slices (`nvidia.com/mig-*`) with `hostIPC: false`.
