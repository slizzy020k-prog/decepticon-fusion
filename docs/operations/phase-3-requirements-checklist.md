# Phase 3 requirement and verification checklist

This checklist tracks implementation separately from evidence. “Implemented”
means the capability exists in source; it does not imply that every platform or
runtime has been exercised.

Verification labels: **SIM** = synthetic/unit fixture; **LOOP** = loopback HTTP
or dashboard; **LINUX** = local Linux runtime; **WIN-SERVER** = hosted Windows
Server 2025 smoke evidence from the recorded prior run; **WIN11-PENDING** =
Windows 11 client not tested; **RUNTIME-PENDING** = requires an installed local
provider or optional service; **ACTIONS-PENDING** = the expanded workflow has
not yet run against this revision.

| Phase 3 area | Implementation status | Verification evidence / remaining limitation |
|---|---|---|
| Repository ownership and `main` workflow | Implemented; this checkout descends from the supplied baseline and is on `main`. | Git ancestry checked locally; new changes still require a verified fast-forward push. |
| Local-first operation and no silent cloud fallback | Implemented for provider requests, with `LOCAL_ONLY` default and explicit transitions. | SIM + LOOP checks cover policy and redirect behavior. Application checks are not complete OS-level isolation. |
| Five-framework architecture and authorization | Partial: Decepticon remains the control plane; optional framework adapters remain separate. | SIM/contract tests cover scope and adapter contracts. External ARTEX/Shannon service execution is RUNTIME-PENDING. |
| Hardware detection | Partial: CPU, RAM, disk, and NVIDIA VRAM are detected; unknown model VRAM/quantization are now reported as unknown. | SIM/Linux measurements only. AMD utilization and per-model GPU use are unavailable; WIN11-PENDING. |
| Local provider discovery and connectivity | Implemented for the supported Ollama and OpenAI-compatible APIs; connection tests now explicitly probe the provider. | LOOP provider fixtures; RUNTIME-PENDING for actual Ollama, LM Studio, or llama.cpp installations. |
| Manual custom local models | Implemented for enabled local providers; exact IDs and optional context are persisted without invented capability claims. | SIM/API tests; actual provider compatibility remains RUNTIME-PENDING. |
| Streaming, structured output, cancellation, and usage | Implemented for Ollama NDJSON and OpenAI-compatible SSE. | LOOP fixtures cover streaming, cancellation, JSON validation, and usage persistence; no live model run. |
| Advanced inference runtimes and model formats | Partial: provider-independent HTTP integration; direct Transformers, AirLLM, and GGUF loading are not implemented. | Documented boundary in `local-inference-compatibility.md`; no advanced runtime tests. |
| Model management dashboard | Partial: discovery, assignments, custom IDs, tests, and inference are connected to the local API. | LOOP and browser-driven Chromium test when available; no model size/architecture unless provider reports it. |
| Inference speed and GPU monitoring | Partial: active request count and aggregate token/latency totals are real; token-per-second, time-to-first-token, and live GPU allocation are unavailable. | API/LOOP aggregate checks; runtime telemetry is RUNTIME-PENDING. UI labels unavailable metrics rather than estimating them. |
| LITE/STANDARD/PERFORMANCE resource profiles | Partial: profiles and memory-pressure recommendations exist. | SIM unit tests. Dynamic model unloading and provider-level resource scheduling are not implemented. |
| Dashboard overview, engagements, and emergency stop | Partial: overview shows local privacy/hardware/usage metrics; engagement selection, scope manifest creation, and emergency stop use backend behavior. Active-provider/model summary and external service health are unavailable. | LOOP endpoint/security tests. Recent persisted audit events appear on Activity & Logs. No remote dashboard access is supported. |
| Agents, services, and playbooks | Partial: registered agents/catalogues/playbooks are shown; external service health is not probed. | SIM/API data only. Docker, WSL2, ARTEX, Shannon, and MCP runtime statuses are RUNTIME-PENDING or unavailable. |
| Assets, findings, evidence, and reports | Partial: local graph/findings and Markdown/JSON/SARIF exports use backend data. | SIM and integration coverage; interactive graph rendering and PDF are unavailable. |
| Memory and reflection | Partial: engagement-filtered search and expiration pruning are connected; a dedicated reflection review/retention UI is unavailable. | SIM/LOOP checks cover search isolation and persistence. |
| Activity and logs | Implemented for persisted control-plane and egress audit records plus model usage totals. | LOOP/API tests; provider console logs and per-token timing are not collected by Fusion. |
| Settings, privacy, and storage | Partial: privacy modes, approved origins, local workspace paths, and backup creation are connected. | SIM + LOOP checks; dashboard restore is CLI-only to a new or empty destination. |
| Local persistence, migrations, backup, and restore | Implemented with SQLite, local workspace directories, schema checks, safe archives, and CLI restore. | SIM/LOOP tests and prior WIN-SERVER backup/restore smoke. |
| Dashboard security | Implemented loopback host checks, cross-origin write rejection, CSP, safe text insertion, and path checks. | LOOP tests; there is no account authentication, so loopback-only binding remains mandatory. |
| Windows setup and browser launcher | Implemented with pinned Python 3.13.18, locked dependencies, loopback default, browser fallback, and Ctrl+C shutdown. | Prior WIN-SERVER setup/launch smoke; current scripts need ACTIONS-PENDING and WIN11-PENDING verification. |
| First-run setup wizard | Not implemented. Setup scripts install/check the pinned runtime; users configure an already installed provider through AI Models. | Script behavior is documented; guided resource/provider/model selection remains unavailable. |
| One-folder Windows package | Implemented with PyInstaller; no model weights, Docker, or GPU drivers are bundled. | Prior WIN-SERVER package smoke on an earlier commit; current source/package must pass ACTIONS-PENDING. |
| Windows Actions checks and artifacts | Workflow now pins Python/uv, runs focused tests, Ruff and pip-audit, localhost/backup/restore/package smoke, checksums, diagnostics uploads, and process cleanup. | ACTIONS-PENDING: do not claim this revision's workflow or artifacts passed until an actual run completes. |
| Offline and optional-service operation | Core runtime avoids mandatory hosted services; optional integrations remain nonessential to startup. | Code and SIM checks; fully offline dependency installation and installed optional-service lifecycle remain unverified. |
| Windows 11 desktop readiness | Not fully verified. Hosted runner evidence is Windows Server 2025 and has no interactive desktop. | WIN11-PENDING; browser process launch is not a visual desktop check. |

## Current evidence boundary

The retained prior handover records a Windows Server 2025 package smoke run on
an earlier commit. This revision's Linux checks passed: 25 focused Fusion
contract/integration/regression tests, including the real-Chromium dashboard
test against a synthetic provider on loopback; Ruff; Python compilation;
dashboard JavaScript syntax; workflow YAML parsing; and `git diff --check`.

`uv lock --check` could not run with this container's uv 0.13.4 because the
repository requires uv 0.13.14 or newer. The binary is package-manager
controlled and rejected self-update. The workflow pins the required version.
The expanded Windows workflow has not run on this revision, and the Windows
PowerShell scripts were not executable in this Linux container. Do not report
native Windows or hosted Actions verification for this revision. The workflow
remains manual-only and does not publish releases.
