# Decepticon Fusion

**Decepticon Fusion** integrates capabilities from **ShadowClaw**, **PentestAgent**, **ARTEX**, and **Shannon** into **Decepticon** as the single primary control plane, CLI, scope-enforcement authority, and engagement lifecycle owner.

> Upstream Decepticon documentation remains in [README.md](README.md), [AGENTS.md](AGENTS.md), and [GOAL.md](GOAL.md).

## Architecture Overview

- **`packages/decepticon-core/decepticon_core/fusion/`** — Pure Pydantic v2 + stdlib shared contracts (`contracts.py`, `scope.py`, `agents.py`, `graphs.py`, `catalog.py`), keeping `decepticon-core` free of `langchain`/`langgraph`/`httpx`/`fastapi`.
- **`packages/decepticon-fusion/decepticon_fusion/`** — Runtime adapters and unified control plane:
  - **Control Plane & Persistence**: `DecepticonFusionControlPlane` (`orchestrator.py`) with SQLite state (`control_plane.db`).
  - **Privacy & Egress**: `EgressPolicyEngine` (`privacy.py`) with `LOCAL_ONLY` (default), `HYBRID`, and `CLOUD` modes + credential redaction.
  - **Hardware Governance**: `HardwareDetector` & `ResourceGovernor` (`hardware.py`) with `LITE`, `STANDARD`, and `PERFORMANCE` profiles + memory-pressure throttling.
  - **Local & Cloud AI Router**: `FusionModelRouter` (`model_routing.py`) supporting Ollama, LM Studio, llama.cpp, OpenAI-compatible local endpoints, and optional cloud providers.
  - **ShadowClaw Intelligence**: `FusionMemoryStore` (`memory.py`), `ReflectionEngine` (`reflection.py`), `AdaptiveRecoveryEngine` (`recovery.py`), and `skills/superpowers/SKILL.md`.
  - **PentestAgent Interop**: `register_pentestagent_mcp_config`, `BUILTIN_PLAYBOOKS`, `ControlledWorkerPool` (`pentestagent_adapter.py`).
  - **ARTEX Evidence & Graphs**: `FusionEvidenceStore` (SHA-256 blobs + SQLite) and `ArtexServiceAdapter` (`artex_adapter.py`).
  - **Shannon Web/API Worker**: `ShannonWorkerAdapter` (`shannon_adapter.py`) restricted to `staging`/`lab` for active validation.
  - **Security Hardening & Reporting**: `security.py` and `reporting.py` (Markdown, JSON, SARIF 2.1.0).
  - **Dashboard & CLI**: `create_dashboard_app` (`dashboard.py`) and `decepticon.cli.fusion` (`packages/decepticon/decepticon/cli/fusion.py`).

## Quick Start (Windows 11 / Linux)

```powershell
# Run Fusion tests
$env:PYTHONPATH = "packages/decepticon-core;packages/decepticon-fusion"
python -m pytest packages/decepticon-core/tests/test_fusion_contracts.py packages/decepticon/tests/unit/test_fusion_integration.py packages/decepticon/tests/unit/test_fusion_phase2.py -v

# Check CLI status
python packages/decepticon/decepticon/cli/fusion.py status

# Launch Decepticon Fusion Dashboard (http://127.0.0.1:8765)
.\scripts\fusion-launch.ps1 -Port 8765
```

See [Deployment Guide](docs/operations/decepticon-fusion-deployment.md), [Integration Architecture](docs/architecture/decepticon-fusion-integration.md), and [Licensing Report](LICENSING_REPORT.md) for full details.
