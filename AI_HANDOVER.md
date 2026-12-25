# AI Handover — Decepticon Fusion

## Repository and workflow

- Working repository: `slizzy020k-prog/decepticon-fusion`.
- Phase 3 starts from baseline `1effdd910dc1279acbbdc902f0a70eabd3271e0c`.
- Use `main` for all development. Do not create branches, worktrees, or pull requests.
- Push only verified fast-forward commits to the Fusion repository's `main`.
- `BitterSecurity/Decepticon` is read-only. Never push there, force-push, or rewrite history.
- Replit is for development and verification. The application must run on Windows 11 without Replit hosting, subscriptions, or cloud services.
- The complete user-provided Phase 3 brief is retained as ignored, Replit-local context at `.local/project-context/phase-3-local-first-brief.md`; it is not part of repository clones.

## Architecture and safety constraints

1. Decepticon owns orchestration and its existing `MachineEnforcement` and `LLMModelMapping` contracts.
2. Keep `packages/decepticon-core` independent of FastAPI, HTTP clients, LangChain, LangGraph, and DeepAgents. The Fusion runtime and dashboard live in `packages/decepticon-fusion`.
3. Keep AGPL-3.0 ARTEX and Shannon implementations isolated; do not copy their source into the core or Fusion runtime.
4. Privacy defaults to `LOCAL_ONLY`; engagement scope defaults fail-closed.
5. Dashboard binding and request hosts are loopback-only. Cross-origin writes are rejected. External destinations require HTTPS; HYBRID mode also requires an explicitly approved origin.
6. Use synthetic fixtures and loopback-only requests for routine testing. Do not run tests against third-party targets.

## Implemented local-first behavior

- A real local FastAPI dashboard and CLI, launched by `decepticon-fusion`, with a prompt-test form wired to the active provider.
- Local-compatible model endpoints, configurable timeouts/concurrency, same-origin-only redirects, structured JSON checks, local inference testing, and no automatic model downloads.
- Ollama NDJSON and OpenAI-compatible SSE responses stream into the dashboard; an explicit cancel closes the provider connection, records partial local usage, and releases the provider slot.
- Rediscovery replaces each provider's installed-model catalog, and saved roles that reference absent models display a warning until reassigned.
- OS user-data workspace: `%LOCALAPPDATA%\DecepticonFusion` on Windows, with persistent SQLite state, memory, settings, audit records, reports, evidence, and backups.
- Additive schema versioning and safe migration of legacy root-level SQLite databases; legacy source files are retained.
- Provider token totals, estimated cost, request count, and latency summaries persist locally across restarts.
- Atomic local ZIP backups using SQLite snapshots; restore requires a new or empty destination and checks archive paths, size limits, and database integrity.
- Windows setup, launcher, and one-folder PyInstaller build scripts. The Windows build workflow is manual-only and does not run on pushes.

## Local commands

From the repository root on Windows:

```powershell
.\scripts\setup-fusion-windows.ps1
.\scripts\fusion-launch.ps1
.\scripts\build-fusion-windows.ps1
```

The CLI also supports `status`, `init-engagement`, `memory-search`, `backup`, `restore`, and `serve`. Backups are local data; do not commit workspace databases, model weights, or build outputs.

## Verification and limitations

- Linux development environment, Python 3.13: 21 Fusion contract/integration/regression tests passed, including loopback streaming for Ollama and OpenAI-compatible providers, cancellation, stale role warnings, structured inference, and usage persistence after restart.
- Ruff passed for the changed Fusion modules and tests; Python compilation and `git diff --check` passed.
- The lockfile passes `uv lock --check` on the documented minimum supported `uv` 0.13.14.
- Local dashboard startup and key API routes were checked on loopback. Host-rebinding and cross-origin write requests returned 403; the dashboard returned a CSP nonce and the favicon returned 204.
- TestClient currently emits a Starlette deprecation warning because its compatibility adapter uses `httpx`; the tests still pass.
- The first native Windows workflow run stopped on a PowerShell parser error. Later runs passed setup, workspace status, and source dashboard startup on loopback, including the local URL check. They exposed a PowerShell callback/runspace issue, then a child-console delivery issue, and then a wrapper exit code of 1 after Ctrl+C, before the smoke test checked whether the listener had closed. The harness now waits for port release and accepts exit code 1 only if the listener is gone; the CLI also handles Ctrl+C by closing the control plane. Backup/restore and packaging have not yet run; rerun the workflow on the current exact commit before claiming Windows readiness.
- No live local model was installed or downloaded. Advanced model capability detection and the full monorepo test suite remain unverified.
- The dashboard has no account login; keep it loopback-only.

## Remaining verification

1. Pass the manual Windows workflow on the current main commit, including setup, loopback launch, backup/restore, package launch, and graceful shutdown.
2. Test a supported local inference server on loopback without downloading model weights as part of routine development.
3. Run broader repository tests after the focused Fusion checks.
