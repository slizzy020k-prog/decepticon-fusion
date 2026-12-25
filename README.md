# Decepticon Fusion

**Decepticon Fusion** is a unified, privacy-first AI penetration testing and security research platform built on **Decepticon** as the primary control plane, CLI, and scope-enforcement authority, integrating capabilities from **ShadowClaw**, **PentestAgent**, **ARTEX**, and **Shannon**.

> See [AI_HANDOVER.md](AI_HANDOVER.md) for the full technical handover, [docs/architecture/decepticon-fusion-integration.md](docs/architecture/decepticon-fusion-integration.md) for the capability matrix, and [LICENSING_REPORT.md](LICENSING_REPORT.md) for upstream provenance and AGPL-3.0 isolation boundaries.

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
  - Model discovery, connectivity probing, a local dashboard inference test form, structured JSON validation, concurrency slots, persistent role assignments, and durable token/latency summaries.
- **Hardware-Aware Execution** (`decepticon_fusion.hardware`):
  - Auto-detects CPU, RAM, disk, and dedicated NVIDIA VRAM (never conflating shared RAM with dedicated VRAM).
  - `LITE` (targeted at Windows 11 + 16GB RAM + 6–8GB RTX 3050), `STANDARD`, and `PERFORMANCE` profiles with memory-pressure throttling.
- **Unified Dashboard & Reporting** (`decepticon_fusion.dashboard`, `decepticon_fusion.reporting`):
  - Offline-capable dark dashboard (`DECEPTICON`) wired to the local FastAPI control plane, with safe text rendering, same-origin write checks, and engagement-filtered memory search.
  - Local SQLite state, additive schema migration, workspace backups, and restore into a new or empty directory.
  - Exports **Markdown**, **JSON**, and **SARIF 2.1.0** reports linked to SHA-256 verified evidence.

## Quick Start

```powershell
# Install Python 3.13 and uv 0.13.14 or newer, then set up the local runtime
uv python install 3.13
.\scripts\setup-fusion-windows.ps1

# Start the loopback-only dashboard and open the system browser
.\scripts\fusion-launch.ps1 -Port 8765
```

The launcher stores the default workspace in `%LOCALAPPDATA%\DecepticonFusion`. It does not install model weights or require Replit, a cloud AI service, or a Replit subscription. A local inference provider such as Ollama must be installed and started separately. If no browser opens, the launcher prints the local URL.

Build the one-folder Windows package on Windows 11 with:

```powershell
.\scripts\build-fusion-windows.ps1
```

The package build has not been run on native Windows in this Replit environment. A manual-only Windows runner workflow is available at `.github/workflows/fusion-windows-build.yml`. For CLI, backups, restore, optional WSL2/Docker services, and local test commands, see [docs/operations/decepticon-fusion-deployment.md](docs/operations/decepticon-fusion-deployment.md). For main-only development and repository boundaries, see [AGENTS.md](AGENTS.md) and [GOAL.md](GOAL.md).
