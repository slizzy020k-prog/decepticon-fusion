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
- Dashboard engagement selection, local audit history, hardware RAM/VRAM figures, active inference count, aggregate provider usage, and streaming time-to-first-token/token-speed summaries use local control-plane data. Token speed is approximate when the provider does not report token counts.
- OS user-data workspace: `%LOCALAPPDATA%\DecepticonFusion` on Windows, with persistent SQLite state, memory, settings, audit records, reports, evidence, and backups.
- Additive schema versioning and safe migration of legacy root-level SQLite databases; legacy source files are retained.
- Provider token totals, estimated cost, request count, and latency summaries persist locally across restarts.
- Atomic local ZIP backups using SQLite snapshots; CLI and dashboard restore into a separate new workspace directory and check archive paths, size limits, and database integrity.
- First-run setup checklist, setup-status view, local workspace controls, report PDF export, and a view-only asset graph.
- Local performance measurement reports process/system memory, available GPU memory/utilization, and explicitly requested loopback model inference metrics. It does not download models or claim RTX 3050 performance without a real device run.
- Windows setup, launcher, and one-folder PyInstaller build scripts use Python 3.13.18 and locked dependencies. The manual-only Windows workflow checks six focused test groups, Ruff, `pip-audit`, localhost behavior, backup/restore, packaging, checksums, failure artifacts, and smoke-process cleanup. It does not run on pushes. A release requires a separate manual dispatch with an exact unused tag.

## Phase 6 dashboard and API

- **Knowledge Base** adds publisher licence URL, provenance note, and an explicit operator-reviewed checkbox. The checkbox is a user declaration; Fusion does not fetch or verify licence terms.
- Manual defensive report imports accept sanitized text reports labeled as operator-provided, Sherlock, CrossLinked, Holehe, or PryingDeep output. The operator confirms processing authority, requests a non-persistent sanitized preview, reviews remaining identifiers, then imports only if the preview hash still matches. Common email/phone patterns and known secrets are redacted before indexing. This is not complete PII detection; names and other identifiers can remain. No source tool is executed and no account/network lookup is performed.
- **Agents & Services** lists twelve pinned source reviews and local capabilities. The six Phase 6 research-tool repositories are inventory-only; Fusion does not vendor or run their code, scripts, crawlers, payloads, or account-enumeration behavior.
- **Asset Intelligence** offers bounded static file metadata inspection, including file hashes and limited APK manifest metadata. It does not extract archives, decompile, execute, or retain the uploaded binary by default. Metadata evidence saving requires an explicit checkbox and engagement.
- Reports can be exported as PDF. Asset graph visualization is read-only. Backup restore creates a separate workspace directory and never replaces the currently open workspace.
- Classification evaluation uses twenty benign/sanitized fixtures. Retrieval evaluation uses four synthetic documents in temporary SQLite; optional semantic evaluation requires an explicitly assigned local embedding model. Neither evaluation uses imported knowledge or modifies model weights.
- The local model benchmark makes at most three explicit inference calls to an enabled loopback provider with a fixed benign prompt and records timing and resource snapshots. The separate Knowledge Base evaluation measures synthetic SQLite indexing, retrieval latency/accuracy, optional local embedding time, and system/GPU usage; missing embedding providers and unsupported cancellation are labeled explicitly. Neither benchmark runs automatically or uses imported knowledge-base documents.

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
- Phase 6 local verification on Linux/Python 3.13: **76 Fusion unit tests passed** (including the real Chromium dashboard flow and reviewed report-preview/import sequence), Ruff check and format passed, Python compileall passed, and the browser driver passed `node --check`. Targeted basedpyright on the new and modified catalogue, static inspection, knowledge, and research API modules passed with 0 errors/warnings. Full-package basedpyright previously reported two diagnostics in API-spec optional-list handling and the model stream iterator, plus six warnings; no hosted Actions run was triggered. The Windows PowerShell script and physical package path remain unrun here because PowerShell 7 is unavailable.
- Current Replit uv is 0.13.4, below the repo's 0.13.14 minimum; Phase 6 tests ran with direct `python3 -m pytest`.
- Fixed Fusion-introduced failures: release stamping omitted `decepticon-fusion`, the system map omitted `decepticon fusion`, the `superpowers` skill failed strict audit, the root dev environment did not install Fusion, and lint/format/type checks failed.
- `ruff check`, `ruff format --check`, targeted `basedpyright` (0 errors), and `uv lock --check` (uv 0.13.14 via `uvx`) passed.
- `python -I` tests fail under Replit's `.pythonlibs` wrapper; use `UV_PROJECT_ENVIRONMENT=/tmp/venv` there.
- Phase 4 Knowledge Base remains local: SQLite FTS5, optional local embeddings, hybrid retrieval, cited answers, log triage, quality validation and benign fixtures. Phase 5 added offline Python AST review, deterministic CVSS scoring, resumable indexing and stable SARIF fingerprints. Phase 6 adds operator licence/provenance records, sanitized manual report import, synthetic retrieval evaluation, PDF reports, restore UI, artifact metadata review, first-run setup and an explicit local model benchmark. See the [capability matrix](docs/operations/phase-4-capability-matrix.md).
- The source-level review records twelve pinned repositories plus the dataset catalogue, exact revisions, observed licences, inspected modules, boundaries and limitations: [source consolidation report](docs/operations/source-consolidation.md) and [licensing report](LICENSING_REPORT.md). The six newly reviewed research-tool repositories remain inventory-only; no runtime code, scripts, payload corpora or dependencies were added from them. Existing adaptations remain limited to Strix API-spec parsing/SARIF fingerprinting and Decepticon CVSS scoring.
- Reproducible local-model setup and acceptance checks for Ollama, LM Studio, llama.cpp, generic OpenAI-compatible endpoints, GGUF served by a local runtime, embeddings, structured responses, citations, cancellation and bounded search memory are in [local model acceptance](docs/operations/local-model-acceptance.md). Protocol tests use loopback fixtures; no model or dataset was downloaded.
- Exact-head Windows workflow run [51999343368](https://github.com/slizzy020k-prog/decepticon-fusion/actions/runs/51999343368) passed all six groups (Phase 5, knowledge, runtime, browser, API spec, and provider failures) and the Windows setup, backup/restore, loopback dashboard, packaged executable, ZIP, and checksum checks on source commit `8f273179199ffe32d832cedf1444383650b15cde`.
- The first portable Windows x64 package, [Decepticon Fusion v0.1.0](https://github.com/slizzy020k-prog/decepticon-fusion/releases/tag/v0.1.0), was published on 2026-12-26. The ZIP SHA-256 is `0f2ff20d329e6a83ec2b27084251536ba7b6c97cbe710908e0157b5b6475ccdc`; the release includes its sidecar checksum and `SHA256SUMS.txt`. Release notes link the exact source commit and successful workflow run.
- `scripts/verify-fusion-windows.ps1` now writes a Markdown report for host/hardware inventory, setup, dashboard/loopback, local diagnostics, no-provider startup, persisted state after restart, package archive extraction and SHA-256, graceful shutdown, and removal of the temporary extracted copy. The Windows workflow now includes a Phase 6 test group and uploads this report with diagnostic logs. This new path has not run on Windows for the current commit.
- The real Chromium dashboard test exercised first-run acknowledgement and local smoke checks, imported a text document and a sanitized report through the UI, ran synthetic retrieval evaluation, checked the 16-row capability inventory, inspected a local test file without persistence, and retained existing model/engagement/CVSS checks. A separate preview screenshot confirmed the first-run wizard rendered on loopback.
- TestClient currently emits a Starlette deprecation warning because its compatibility adapter uses `httpx`; the tests still pass.
- An earlier manual Windows workflow passed on commit `1e4ac64dd4582124a8555b7cb0c8748d7c792475` ([run 51986960904](https://github.com/slizzy020k-prog/decepticon-fusion/actions/runs/51986960904)): five Fusion test groups, lock check, Ruff, dependency audit, setup, loopback dashboard, backup/restore, package build and launch. Its real-browser test was skipped on Windows because Chromium was not found; the exact-head release run above passed the browser group.
  - Artifact `decepticon-fusion-windows` (expires January 9, 2027), zip SHA-256 `0f103830dd040004cf81281088f7f589786f6ea3e3fef9e042e3af491801acc7`.
  - `DecepticonFusion.exe` SHA-256 `1b344bd371c57f378bb3225228089d2fb42347b7dcca1df9e27b5d38b2d9d2ff`; all 355 entries in `SHA256SUMS.txt` matched the download.
- The runner was Windows Server, not Windows 11. Windows 11 desktop behavior is not verified.
- Keep pytest parameter ids short: multi-megabyte test names stalled the Windows runner with no logs.
- No live local model was installed or downloaded. Advanced model capability detection remains unverified; the Go, Rust and TypeScript suites were not run.
- The dashboard has no account login; keep it loopback-only.
- The first-run checklist does not install a provider or require one before dismissing; users still install and start a local provider separately.
- External ARTEX/Shannon/Docker/WSL2 service health and real RTX 3050/Windows 11 performance remain unavailable or unverified. The PDF export, graph view, restore UI, and local benchmark are covered by local code/tests, not a physical Windows/RTX run. See [the Phase 3 checklist](docs/operations/phase-3-requirements-checklist.md) and [local inference compatibility](docs/operations/local-inference-compatibility.md).

## Remaining verification

1. Run the package on a Windows 11 client and check the dashboard by hand.
2. Test a supported local inference server and a small local embedding model on loopback; measure the target RTX 3050 separately.
3. Verify each catalogue dataset's individual licence before importing or redistributing it.
