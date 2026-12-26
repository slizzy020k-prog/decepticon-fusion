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
- Windows setup, launcher, and one-folder PyInstaller build scripts use Python 3.13.18 and locked dependencies. The manual-only Windows workflow checks six focused test groups, Ruff, `pip-audit`, localhost behavior, backup/restore, packaging, checksums, failure artifacts, and smoke-process cleanup. It does not run on pushes. A release requires a separate manual dispatch with an exact unused tag.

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

- Linux, Python 3.13, isolated virtual environment, 2026-12-26: the full suite ran with `pytest -n 4` and the required uv 0.13.14: **6,421 passed, 18 skipped, 2 failed, 11 errors, and 6 subtests passed**. All 13 remaining outcomes are tmux integration/setup failures because the `tmux` executable is not installed; Fusion tests passed. Optional skips cover absent OpenShell/Playwright/Obscura/Transformers and Windows-only checks. The earlier seven-failure run used a mismatched uv and environment; its additional Compose, workspace-backup and package-build failures did not reproduce under the pinned tool version.
- Fixed Fusion-introduced failures: release stamping omitted `decepticon-fusion`, the system map omitted `decepticon fusion`, the `superpowers` skill failed strict audit, the root dev environment did not install Fusion, and lint/format/type checks failed.
- `ruff check`, `ruff format --check`, targeted `basedpyright` (0 errors), and `uv lock --check` (uv 0.13.14 via `uvx`) passed.
- `python -I` tests fail under Replit's `.pythonlibs` wrapper; use `UV_PROJECT_ENVIRONMENT=/tmp/venv` there.
- Phase 4 Knowledge Base is accepted and remains local: SQLite FTS5, manual text import, provenance, optional local embeddings, hybrid retrieval, citations, log triage, quality validation and benign fixtures. Phase 5 adds cross-dataset duplicate warnings, interrupted-index recovery, streamed vector scans with a 4,096-dimension cap, offline Python AST review, deterministic CVSS scoring and stable SARIF source-location fingerprints. See the updated [capability matrix](docs/operations/phase-4-capability-matrix.md).
- The source-level audit now records pinned candidates, original source paths, licences, dependencies, Fusion destinations, actual reuse/adaptation status, tests, runtime verification and limitations for all six frameworks: [source consolidation report](docs/operations/source-consolidation.md) and [licensing report](LICENSING_REPORT.md). Actual source adaptation is limited to Strix API-spec parsing and a SARIF fingerprint approach, plus Decepticon CVSS scoring. ShadowClaw, PentestAgent, ARTEX and Shannon source was not copied into Fusion.
- Reproducible local-model setup and acceptance checks for Ollama, LM Studio, llama.cpp, generic OpenAI-compatible endpoints, GGUF served by a local runtime, embeddings, structured responses, citations, cancellation and bounded search memory are in [local model acceptance](docs/operations/local-model-acceptance.md). Protocol tests use loopback fixtures; no model or dataset was downloaded.
- Exact-head Windows workflow run [51999343368](https://github.com/slizzy020k-prog/decepticon-fusion/actions/runs/51999343368) passed all six groups (Phase 5, knowledge, runtime, browser, API spec, and provider failures) and the Windows setup, backup/restore, loopback dashboard, packaged executable, ZIP, and checksum checks on source commit `8f273179199ffe32d832cedf1444383650b15cde`.
- The first portable Windows x64 package, [Decepticon Fusion v0.1.0](https://github.com/slizzy020k-prog/decepticon-fusion/releases/tag/v0.1.0), was published on 2026-12-26. The ZIP SHA-256 is `0f2ff20d329e6a83ec2b27084251536ba7b6c97cbe710908e0157b5b6475ccdc`; the release includes its sidecar checksum and `SHA256SUMS.txt`. Release notes link the exact source commit and successful workflow run.
- The local dashboard rendered on loopback; a real Chromium test navigated to Knowledge Base and checked its catalogue/import/source-review/CVSS controls and a CVSS 9.8 result. Host-rebinding and cross-origin write requests returned 403; the dashboard returned a CSP nonce and the favicon returned 204.
- TestClient currently emits a Starlette deprecation warning because its compatibility adapter uses `httpx`; the tests still pass.
- An earlier manual Windows workflow passed on commit `1e4ac64dd4582124a8555b7cb0c8748d7c792475` ([run 51986960904](https://github.com/slizzy020k-prog/decepticon-fusion/actions/runs/51986960904)): five Fusion test groups, lock check, Ruff, dependency audit, setup, loopback dashboard, backup/restore, package build and launch. Its real-browser test was skipped on Windows because Chromium was not found; the exact-head release run above passed the browser group.
  - Artifact `decepticon-fusion-windows` (expires January 9, 2027), zip SHA-256 `0f103830dd040004cf81281088f7f589786f6ea3e3fef9e042e3af491801acc7`.
  - `DecepticonFusion.exe` SHA-256 `1b344bd371c57f378bb3225228089d2fb42347b7dcca1df9e27b5d38b2d9d2ff`; all 355 entries in `SHA256SUMS.txt` matched the download.
- The runner was Windows Server, not Windows 11. Windows 11 desktop behavior is not verified.
- Keep pytest parameter ids short: multi-megabyte test names stalled the Windows runner with no logs.
- No live local model was installed or downloaded. Advanced model capability detection remains unverified; the Go, Rust and TypeScript suites were not run.
- The dashboard has no account login; keep it loopback-only.
- There is no guided first-run wizard. Users install a local provider separately and configure it from AI Models; the overview does not yet summarize the active provider/model.
- External ARTEX/Shannon/Docker/WSL2 service health, dashboard restore, PDF reports, interactive asset graph rendering, and provider token-speed/first-token metrics remain unavailable or unverified. See [the Phase 3 checklist](docs/operations/phase-3-requirements-checklist.md) and [local inference compatibility](docs/operations/local-inference-compatibility.md).

## Remaining verification

1. Run the package on a Windows 11 client and check the dashboard by hand.
2. Test a supported local inference server on loopback without downloading model weights as part of routine development.
3. Continue the candidate list in the source-consolidation record, one tested capability at a time.
