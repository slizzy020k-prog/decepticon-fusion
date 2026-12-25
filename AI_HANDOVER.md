# AI Handover — Decepticon Fusion

## 1. Repository & Branch State

- **Primary Repo**: `c:\Users\kambo\Code\decepticon-fusion\Decepticon`
- **Upstream Clones (read-only reference)**: `c:\Users\kambo\Code\decepticon-fusion\upstream\{shadowclaw,pentestagent,ARTEX,shannon}`
- **Active Branch**: `main` (merged from `feat/decepticon-fusion`; `feat/decepticon-fusion` deleted)
- **Remotes**:
  - `origin`: `https://github.com/BitterSecurity/Decepticon.git` (upstream, read-only)
  - `fusion`: `https://github.com/slizzy020k-prog/decepticon-fusion.git` (user repo)
- **Key Fusion Commits**:
  - `ef121a3`: Phase 1 shared contracts, adapters, CLI, and licensing baseline
  - `b40f5a0`: Phase 2 privacy, hardware profiles, local AI, hardening, SARIF, and dashboard

## 2. Critical Architectural Rules

1. **Decepticon owns orchestration**: Never create a second top-level planner or replace Decepticon's `MachineEnforcement` / `LLMModelMapping` contracts.
2. **`decepticon-core` purity**: `packages/decepticon-core` MUST remain free of `langchain`, `langgraph`, `deepagents`, `httpx`, `fastapi`, and `uvicorn` (enforced by Ruff `TID251`).
3. **Why `packages/decepticon-fusion` exists**: `packages/decepticon/decepticon/__init__.py` executes `_boot.run()`, which imports `deepagents`. Keeping runtime-independent Fusion adapters in `packages/decepticon-fusion/decepticon_fusion/` (with a thin re-export in `packages/decepticon/decepticon/fusion/__init__.py`) allows the Fusion layer and dashboard to run and pass tests even when `deepagents` is not installed.
4. **AGPL-3.0 Isolation**: `ARTEX` and `shannon` are AGPL-3.0. Do NOT copy their Go/TypeScript source into `decepticon-core` or `decepticon-fusion`. They are isolated via `docker-compose.fusion.yml` profiles (`artex`, `shannon`).
5. **Privacy & Fail-Closed Scope**: `EgressPolicyEngine` defaults to `PrivacyMode.LOCAL_ONLY`. `EngagementScopeManifest` defaults to `active_capabilities_enabled=False` and `authorised_targets=[]` (fail-closed).

## 3. Verified vs Blocked in Current Host Environment

- **Host**: Windows 11, 12 CPUs, 15.79 GB RAM, NVIDIA GeForce RTX 3050 (6144 MiB VRAM), Python 3.14.2.
- **Verified (15/15 tests passing)**:
  ```powershell
  $env:PYTHONPATH = "packages/decepticon-core;packages/decepticon-fusion"
  python -m pytest packages/decepticon-core/tests/test_fusion_contracts.py packages/decepticon/tests/unit/test_fusion_integration.py packages/decepticon/tests/unit/test_fusion_phase2.py -v
  ```
- **Environmental Blockers on Current Host**:
  - `WSL2` / Docker Linux containers: blocked by `HCS_E_HYPERV_NOT_INSTALLED` (Virtual Machine Platform / Hyper-V disabled).
  - `deepagents` / `langgraph` / `uv` / `python3.13` / `ollama` / `gh`: not installed on Windows PATH.

## 4. Recommended Next Tasks for the Next Agent

1. Once Hyper-V / Virtual Machine Platform is enabled, run `docker compose -f docker-compose.yml -f docker-compose.fusion.yml --profile ollama --profile qdrant up -d` and verify live Ollama inference through `FusionModelRouter.discover_models` and `infer`.
2. Build and smoke-test `artex-worker` and `shannon-worker` containers against an intentionally vulnerable local lab target (e.g. DVWA/Juice Shop) on `127.0.0.1`.
3. Install `uv` + Python 3.13 in WSL2/Linux (`uv sync --all-packages`) and run the full upstream `decepticon` test suite alongside the Fusion suite.
4. Port `decepticon_core.fusion` contracts into `runtime/quantum-agent` when aligning with `GOAL.md`.
