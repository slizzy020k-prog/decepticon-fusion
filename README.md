# Decepticon Fusion

**Decepticon Fusion** is a unified, privacy-first security assessment and defensive research platform built on **Decepticon** as the primary control plane, CLI, and scope-enforcement authority, with compatible capabilities reviewed from **ShadowClaw**, **PentestAgent**, **ARTEX**, **Shannon**, and **Strix**.

> See [AI_HANDOVER.md](AI_HANDOVER.md) for the full technical handover, [docs/architecture/decepticon-fusion-integration.md](docs/architecture/decepticon-fusion-integration.md) for the capability matrix, and [LICENSING_REPORT.md](LICENSING_REPORT.md) for upstream provenance and AGPL-3.0 isolation boundaries.

The maintained Phase 3 implementation and evidence checklist is in
[docs/operations/phase-3-requirements-checklist.md](docs/operations/phase-3-requirements-checklist.md).
See [local inference compatibility](docs/operations/local-inference-compatibility.md)
for supported provider boundaries and unverified runtimes.

Which upstream source is reused, adapted, kept behind a service boundary or
excluded is recorded in the [source-level consolidation report](docs/operations/source-consolidation.md)
and [licensing report](LICENSING_REPORT.md).
Review an API specification offline with
`decepticon-fusion analyze-api-spec <file>` or from **Asset Intelligence**.

The **Knowledge Base** imports your own text documents for local hybrid search,
cited answers, defensive log analysis, Python source review, secure-coding
guidance and CVSS scoring. Dataset imports are manual and licences must be
checked with the publisher. See the
[capability matrix](docs/operations/phase-4-capability-matrix.md) and
[local model acceptance guide](docs/operations/local-model-acceptance.md).

## What This Project Does

| Framework | Role in Decepticon Fusion | Key Capabilities Integrated |
|---|---|---|
| **Decepticon** (Apache-2.0) | Primary Control Plane | Engagement lifecycle, fail-closed `MachineEnforcement` RoE, CLI, `LLMModelMapping`, Rust/`quantum-agent` migration path |
| **ShadowClaw** | Secondary Intelligence | Persistent semantic memory (`FusionMemoryStore`), post-task `ReflectionEngine`, `AdaptiveRecoveryEngine`, Superpowers `SKILL.md` workflow |
| **PentestAgent** (MIT) | MCP & Specialist Workflows | MCP server discovery & tool deduplication, structured playbooks (`thp3_recon`, `thp3_web`), `ControlledWorkerPool` |
| **ARTEX** (AGPL-3.0, isolated) | Asset & Evidence Intelligence | Clean-room `AssetExplorationGraph`, `FusionEvidenceStore` (SHA-256 blobs + SQLite), reliability tiers, optional `artex` Compose profile |
| **Shannon** (AGPL-3.0, isolated) | Web & API Source Assessment | `ShannonWorkerAdapter` (staging/lab-restricted active validation), SARIF/finding conversion, optional `shannon` Compose profile |

## Core Platform Capabilities

- **Privacy-First Inference & Egress Control** (`decepticon_fusion.privacy`):
  - `LOCAL_ONLY` (default): blocks non-loopback egress; external destinations are checked by parsed origin, and provider redirects cannot move prompts or credentials to another origin.
  - `HYBRID`: uses approved external origins, requires explicit approval for `SENSITIVE`/`RESTRICTED` data, and redacts detected secrets before external transmission.
  - `CLOUD`: remains an explicit operator choice. The dashboard requires confirmation before changing away from `LOCAL_ONLY`; no provider failover silently switches to cloud.
- **Local & Cloud AI Router** (`decepticon_fusion.model_routing`):
  - Supports **Ollama**, **LM Studio**, **llama.cpp**, and explicit OpenAI-compatible endpoints; optional OpenAI-compatible cloud endpoints require the selected privacy mode and credentials.
  - Model discovery, explicit connectivity tests, manually registered local model IDs, a dashboard inference test form, structured JSON validation, concurrency slots, persistent role assignments, and durable token/latency summaries.
  - Unknown model size, architecture, VRAM use, and quantization are not fabricated; custom model registration does not validate compatibility.
- **Hardware-Aware Execution** (`decepticon_fusion.hardware`):
  - Auto-detects CPU, RAM, disk, and dedicated NVIDIA VRAM (never conflating shared RAM with dedicated VRAM).
  - `LITE` (targeted at Windows 11 + 16GB RAM + 6–8GB RTX 3050), `STANDARD`, and `PERFORMANCE` profiles with memory-pressure throttling.
- **Unified Dashboard & Reporting** (`decepticon_fusion.dashboard`, `decepticon_fusion.reporting`):
  - Offline-capable dark dashboard (`DECEPTICON FUSION`) wired to the local FastAPI control plane, with safe text rendering, same-origin write checks, selectable engagements, local audit history, and engagement-filtered memory search.
  - Local SQLite state, additive schema migration, workspace backups, and restore into a new or empty directory.
  - Exports **Markdown**, **JSON**, and **SARIF 2.1.0** reports linked to SHA-256 verified evidence.
  - Dashboard restore, PDF export, interactive asset graph rendering, and per-token inference speed are not available; restore is supported by the CLI.
- **Defensive Knowledge Base** (`decepticon_fusion.knowledge`, `decepticon_fusion.source_analysis`):
  - Manual text import, dataset provenance and quality warnings, local SQLite FTS5, optional local embeddings, bounded hybrid retrieval, cited references and resumable vector indexing.
  - Offline Python AST checks, security-log heuristics, secure-coding/remediation suggestions and deterministic CVSS 3.0/3.1 scoring.
  - Imported material is untrusted data. Fusion does not execute it, train models, alter weights, or automatically download datasets or model files.

## Quick Start

```powershell
# Install uv 0.13.14 or newer from https://docs.astral.sh/uv/getting-started/installation/
# Setup installs the pinned Python runtime.
.\scripts\setup-fusion-windows.ps1

# Start the loopback-only dashboard and open the system browser
.\scripts\fusion-launch.ps1 -Port 8765
```

Setup uses Python 3.13.18 and the locked Fusion dependencies. The launcher stores the default workspace in `%LOCALAPPDATA%\DecepticonFusion`. It does not install model weights or require Replit, a cloud AI service, or a Replit subscription. There is no guided setup wizard; configure an installed local provider from **AI Models** and test its connection. A provider such as Ollama must be installed and started separately. If no browser opens, the launcher prints the local URL.

Build the one-folder Windows package on Windows 11 with:

```powershell
.\scripts\build-fusion-windows.ps1
```

The [Windows workflow run of December 26, 2026](https://github.com/slizzy020k-prog/decepticon-fusion/actions/runs/51986960904) tested, built and launched the earlier package on a hosted Windows Server runner; Windows 11 desktop behavior is not yet verified. The manual-only workflow at `.github/workflows/fusion-windows-build.yml` now includes the Phase 5 test group and is configured to package a versioned portable ZIP with per-file checksums, a ZIP checksum, exact source commit, installation instructions and third-party notices. It extracts the ZIP and verifies every packaged file against the checksum manifest before upload. An optional release job can publish those verified assets only when a maintainer manually enables release publishing and supplies a new exact version tag; no push triggers a release. This updated workflow still needs an exact-head Windows run. For CLI, backups, restore, optional WSL2/Docker services, and local test commands, see [docs/operations/decepticon-fusion-deployment.md](docs/operations/decepticon-fusion-deployment.md). For main-only development and repository boundaries, see [AGENTS.md](AGENTS.md) and [GOAL.md](GOAL.md).
