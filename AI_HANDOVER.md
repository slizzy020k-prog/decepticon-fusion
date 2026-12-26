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
- Dashboard provider state is labeled untested until the operator probes it; custom IDs for enabled local providers persist without inferred context, capabilities, VRAM, or quantization claims.
- Dashboard engagement selection, local audit history, hardware RAM/VRAM figures, active inference count, and aggregate provider usage use local control-plane data. Per-token speed and time-to-first-token are not measured.
- OS user-data workspace: `%LOCALAPPDATA%\DecepticonFusion` on Windows, with persistent SQLite state, memory, settings, audit records, reports, evidence, and backups.
- Additive schema versioning and safe migration of legacy root-level SQLite databases; legacy source files are retained.
- Provider token totals, estimated cost, request count, and latency summaries persist locally across restarts.
- Atomic local ZIP backups using SQLite snapshots; restore requires a new or empty destination and checks archive paths, size limits, and database integrity.
- Windows setup, launcher, and one-folder PyInstaller build scripts use Python 3.13.18 and locked dependencies. The manual-only Windows workflow checks focused tests, Ruff, `pip-audit`, localhost behavior, backup/restore, packaging, checksums, failure artifacts, and smoke-process cleanup. It does not publish releases or run on pushes.

## Local commands

From the repository root on Windows:

```powershell
uv python install 3.13.18
.\scripts\setup-fusion-windows.ps1
.\scripts\fusion-launch.ps1
.\scripts\build-fusion-windows.ps1
```

The CLI also supports `status`, `init-engagement`, `memory-search`, `backup`, `restore`, and `serve`. Backups are local data; do not commit workspace databases, model weights, or build outputs.

## Verification and limitations

- Linux, Python 3.13, isolated virtual environment, 2026-12-26: the full Python suite ran with 7 failures and 11 errors. All 18 also occur on `b0957b8a`, the commit before Fusion Phase 1 (missing `tmux`, Compose environment/version differences, workspace-backup and session-log tests). Everything else passed or was skipped for absent optional tools.
- Fixed Fusion-introduced failures: release stamping omitted `decepticon-fusion`, the system map omitted `decepticon fusion`, the `superpowers` skill failed strict audit, the root dev environment did not install Fusion, and lint/format/type checks failed.
- `ruff check`, `ruff format --check`, `basedpyright` (0 errors), `uv lock --check` (uv 0.13.14 via `uvx`), skill audit and skill-graph check passed.
- `python -I` tests fail under Replit's `.pythonlibs` wrapper; use `UV_PROJECT_ENVIRONMENT=/tmp/venv` there.
- Phase 4 knowledge base added: `knowledge.py`, `knowledge_api.py`, `defense.py`, database `databases/knowledge.db`. State and limits are in [the Phase 4 matrix](docs/operations/phase-4-capability-matrix.md). No real model or dataset was used. Secret redaction now also covers quoted assignments.
- Source consolidation has started: see [docs/operations/source-consolidation.md](docs/operations/source-consolidation.md). Only the offline API-specification analyzer (from Strix) is integrated.
- Local dashboard startup and key API routes were checked on loopback. Host-rebinding and cross-origin write requests returned 403; the dashboard returned a CSP nonce and the favicon returned 204.
- TestClient currently emits a Starlette deprecation warning because its compatibility adapter uses `httpx`; the tests still pass.
- The manual Windows smoke workflow passed on December 25, 2026, for code commit `37bd9e113ad6606ab39c87c39e808520289eabdb`: clean-checkout setup/status, source launch bound to `127.0.0.1:18765` with URL output, non-loopback bind rejection, Ctrl+C shutdown and port release, backup restore to a separate workspace, one-folder package build and launch on `127.0.0.1:8765`, browser-process invocation, packaged-app shutdown, and artifact upload all passed. The `decepticon-fusion-windows` artifact is available from [workflow run 51863891998](https://github.com/slizzy020k-prog/decepticon-fusion/actions/runs/51863891998).
- The successful `windows-latest` job ran on Microsoft Windows Server 2025 build `10.0.26100`, not Windows 11 client. It verifies native Windows setup/package behavior but does not prove Windows 11 desktop compatibility. GitHub's hosted runner has no interactive desktop; browser-process invocation passed, but the page was not visually checked. Repeat on a Windows 11 machine or self-hosted runner before claiming Windows 11 client readiness.
- The expanded workflow and package changes have not run on this revision. The repository's local policy requires local verification because Actions spending is limited; hosted results and artifacts remain pending until a permitted run is available.
- No live local model was installed or downloaded. Advanced model capability detection remains unverified; the Go, Rust and TypeScript suites were not run.
- The dashboard has no account login; keep it loopback-only.
- There is no guided first-run wizard. Users install a local provider separately and configure it from AI Models; the overview does not yet summarize the active provider/model.
- External ARTEX/Shannon/Docker/WSL2 service health, dashboard restore, PDF reports, interactive asset graph rendering, and provider token-speed/first-token metrics remain unavailable or unverified. See [the Phase 3 checklist](docs/operations/phase-3-requirements-checklist.md) and [local inference compatibility](docs/operations/local-inference-compatibility.md).

## Remaining verification

1. Run the expanded Windows workflow on a permitted Windows runner, then repeat on a Windows 11 client or self-hosted runner for desktop compatibility.
2. Test a supported local inference server on loopback without downloading model weights as part of routine development.
3. Continue the candidate list in the source-consolidation record, one tested capability at a time.
