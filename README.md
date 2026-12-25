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
  - `LOCAL_ONLY` (default): blocks all non-loopback model requests, telemetry, crash reporting, and external MCP servers; fails closed.
  - `HYBRID`: prefers local inference, requires explicit approval for `SENSITIVE`/`RESTRICTED` data, redacts secrets/tokens before external transmission.
  - `CLOUD`: explicit external providers with retention notes and cost/token accounting.
- **Local & Cloud AI Router** (`decepticon_fusion.model_routing`):
  - Supports **Ollama**, **LM Studio**, **llama.cpp**, **OpenAI-compatible** local endpoints, and optional cloud providers (**OpenAI**, **Anthropic**, **Gemini**, **OpenRouter**, **DeepSeek**).
  - Model discovery, connectivity probing, structured JSON validation, concurrency slots, and role-based assignments.
- **Hardware-Aware Execution** (`decepticon_fusion.hardware`):
  - Auto-detects CPU, RAM, disk, and dedicated NVIDIA VRAM (never conflating shared RAM with dedicated VRAM).
  - `LITE` (targeted at Windows 11 + 16GB RAM + 6–8GB RTX 3050), `STANDARD`, and `PERFORMANCE` profiles with memory-pressure throttling.
- **Unified Dashboard & Reporting** (`decepticon_fusion.dashboard`, `decepticon_fusion.reporting`):
  - Offline-capable dark cybersecurity dashboard (`DECEPTICON`) wired to live FastAPI endpoints.
  - Exports **Markdown**, **JSON**, and **SARIF 2.1.0** reports linked to SHA-256 verified evidence.

## Quick Start

```powershell
# Run the Fusion test suite
$env:PYTHONPATH = "packages/decepticon-core;packages/decepticon-fusion"
python -m pytest packages/decepticon-core/tests/test_fusion_contracts.py packages/decepticon/tests/unit/test_fusion_integration.py packages/decepticon/tests/unit/test_fusion_phase2.py -v

# Inspect CLI status & hardware detection
python packages/decepticon/decepticon/cli/fusion.py status

# Launch the Decepticon Fusion Dashboard (http://127.0.0.1:8765)
.\scripts\fusion-launch.ps1 -Port 8765
```

For WSL2, Linux, Docker Compose profiles, and backup/restore instructions, see [docs/operations/decepticon-fusion-deployment.md](docs/operations/decepticon-fusion-deployment.md). For upstream Decepticon contributor rules, see [AGENTS.md](AGENTS.md) and [GOAL.md](GOAL.md).
