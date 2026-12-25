# Decepticon Fusion — Architecture & Capability Matrix

Decepticon remains the single authoritative control plane, CLI, engagement
lifecycle owner, and scope enforcer. Integrations from ShadowClaw, PentestAgent,
ARTEX, and Shannon are exposed as modular contracts in `decepticon-core` and
adapters in `decepticon-fusion` (`decepticon.fusion`), preserving Decepticon's
ongoing Rust + Quantum Agent single-runtime migration (`GOAL.md`).

## Capability Matrix

| Source | Capability | Disposition | Target Location |
|---|---|---|---|
| **Decepticon** | Primary CLI, RoE (`MachineEnforcement`), OPPLAN, ModelRouter, Quantum Agent | Primary Runtime | `decepticon-core`, `decepticon`, `runtime/quantum-agent` |
| **ShadowClaw** | Persistent semantic memory (Qdrant + SQLite fallback) | **B** Python Adapter | `decepticon_fusion.memory.FusionMemoryStore` |
| **ShadowClaw** | ReflectionAgent (post-task structured lessons) | **F** Reimplemented | `decepticon_fusion.reflection.ReflectionEngine` |
| **ShadowClaw** | Adaptive strategy recovery (error classification, alternative tools, budgets) | **F** Reimplemented | `decepticon_fusion.recovery.AdaptiveRecoveryEngine` |
| **ShadowClaw** | Superpowers methodology (`_agent/skills/`) | **A** Native Skill | `packages/decepticon/decepticon/skills/superpowers/SKILL.md` |
| **ShadowClaw** | Provider profiles & local Ollama routing | **B** Python Adapter | `decepticon_fusion.model_routing.FusionModelRouter` |
| **ShadowClaw** | Concealment, stealth, `sudo` NOPASSWD healing, standalone AutoGen loop | **G** Excluded | Security/scope/orchestration risk |
| **PentestAgent** | MCP server discovery & canonical tool deduplication | **B + C** Adapter + Registry | `decepticon_core.fusion.catalog`, `decepticon_fusion.pentestagent_adapter` |
| **PentestAgent** | Structured playbooks (`thp3_recon`, `thp3_web`) | **A + B** Playbook Adapter | `decepticon_fusion.pentestagent_adapter.BUILTIN_PLAYBOOKS` |
| **PentestAgent** | Specialist worker pool with depth/capability/timeout/cancel guards | **F** Reimplemented | `decepticon_fusion.pentestagent_adapter.ControlledWorkerPool` |
| **ARTEX** | Asset Graph, Exploration Graph, Evidence Reliability tiers, SHA-256 blobs | **F + D** Clean-room + Service | `decepticon_core.fusion.graphs`, `decepticon_fusion.artex_adapter` |
| **ARTEX** | Direct Go source import | **G** Excluded | AGPL-3.0 copyleft boundary (`docker-compose.fusion.yml` profile `artex`) |
| **Shannon** | Source-aware web/API assessment & staging validation adapter | **D + B** Service Adapter | `decepticon_fusion.shannon_adapter.ShannonWorkerAdapter` |
| **Shannon** | Independent Temporal orchestrator | **G** Excluded | Decepticon owns central scheduling |

## Platform Notes (Windows 11, WSL2, Linux, Docker Desktop)

- `decepticon-core` and `decepticon-fusion` are pure Python + Pydantic + SQLite and
  run natively on Windows 11, WSL2, and Linux without requiring Docker or `deepagents`.
- Optional services (`qdrant`, `ollama`, `artex-worker`, `shannon-worker`) are
  isolated in `docker-compose.fusion.yml` behind explicit Compose profiles.
- Full `decepticon` framework execution requires Linux/WSL2 containers or the
  framework's full `langgraph`/`deepagents` extras.
