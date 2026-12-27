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

- Local Linux/Python 3.13 full suite on the current application code: **6,918 passed, 18 skipped, 5 failed, 116 warnings, and 6 subtests passed**. The five failures were sandbox/runtime issues: one socket-bind test and four isolated child-process tests missing `decepticon_sandbox` or `fastapi` in the Replit Python wrapper. The hosted full CI run on commit `0967e608` passed after a rerun; its first attempt had one transient Chromium startup timeout.
- Held-out retrieval verification used the real CLI, no local model: `UV_NO_CONFIG=1 uv run --locked --project packages/decepticon-fusion python scripts/evaluate_defensive_retrieval.py --mode keyword --split heldout`. It printed `evaluation_split=heldout`, 36 questions (26 answerable, 10 unanswerable), top-1 `0.639`, answerable top-1 `0.885`, precision@3 `0.538`, recall@3 `0.904`, MRR `0.897`, and unanswerable false-positive rate `1.0`. P@3/recall/MRR average answerable questions; the filter still retrieves for every unanswerable question. `--split invalid` was rejected with exit 2.
- Phase 6 targeted tests passed (23 tests), and the native Windows phase6 test group passed in workflow run `52142716597`. The current main commit `beec74a5` contains documentation/workflow changes only; its required CI, actionlint, dependency and security scans, OpenSSF Scorecard, and TODO check passed. The Python test matrix was skipped for that docs/workflow-only commit.
- The local Replit uv is 0.13.4, below the repository's 0.13.14 minimum. Do not interpret the five isolated local failures as Fusion test failures; the exact application commit passed hosted CI.
- Phase 4 Knowledge Base remains local: SQLite FTS5, optional local embeddings, hybrid retrieval, cited answers, log triage, quality validation and benign fixtures. Phase 5 added offline Python AST review, deterministic CVSS scoring, resumable indexing and stable SARIF fingerprints. Phase 6 adds operator licence/provenance records, sanitized manual report import, synthetic retrieval evaluation, PDF reports, restore UI, artifact metadata review, first-run setup and an explicit local model benchmark. See the [capability matrix](docs/operations/phase-4-capability-matrix.md).
- The source-level review records twelve pinned repositories plus the dataset catalogue, exact revisions, observed licences, inspected modules, boundaries and limitations: [source consolidation report](docs/operations/source-consolidation.md) and [licensing report](LICENSING_REPORT.md). The six newly reviewed research-tool repositories remain inventory-only; no runtime code, scripts, payload corpora or dependencies were added from them. Existing adaptations remain limited to Strix API-spec parsing/SARIF fingerprinting and Decepticon CVSS scoring.
- Reproducible local-model setup and acceptance checks for Ollama, LM Studio, llama.cpp, generic OpenAI-compatible endpoints, GGUF served by a local runtime, embeddings, structured responses, citations, cancellation and bounded search memory are in [local model acceptance](docs/operations/local-model-acceptance.md). Protocol tests use loopback fixtures; no model or dataset was downloaded.
- The first portable Windows x64 package, [Decepticon Fusion v0.1.0](https://github.com/slizzy020k-prog/decepticon-fusion/releases/tag/v0.1.0), remains unchanged. The ZIP SHA-256 is `0f2ff20d329e6a83ec2b27084251536ba7b6c97cbe710908e0157b5b6475ccdc`; the release includes its sidecar checksum and `SHA256SUMS.txt`. No release was published for this work.
- `scripts/verify-fusion-windows.ps1` writes a Markdown report for host/hardware inventory, setup, dashboard/loopback, diagnostics, persistence, backup/restore, package hashes/extraction, shutdown, and cleanup. The portable package includes `COLLECT_DIAGNOSTICS.ps1`. Workflow run [52142716597](https://github.com/slizzy020k-prog/decepticon-fusion/actions/runs/52142716597) tests application commit `0967e608`: all seven Windows test groups and package preparation checks passed; see the run page for the graphical installer lifecycle result. The runner is Windows Server, not the target Windows 11 computer.
- Physical Windows 11 / RTX 3050 acceptance is **PENDING LOCAL VALIDATION**. No target RAM, VRAM, indexing, retrieval, or inference measurements exist yet. Run `.\COLLECT_DIAGNOSTICS.ps1` from the extracted package in PowerShell 7; optionally use `.\COLLECT_DIAGNOSTICS.ps1 -RunLocalBenchmarks` only after assigning already-installed local chat and embedding models. Review the Markdown under `Documents\DecepticonFusionDiagnostics` before sharing. The script never downloads or modifies model weights; shared GPU memory and citation support are **NOT MEASURED** where unavailable.
- Core VRAM-pressure telemetry uses NVIDIA `nvidia-smi`. AMD acceleration and shared GPU memory are not measured by Fusion and remain dependent on the configured local provider. Do not infer RTX or AMD performance from the hosted Windows Server run.
- The separate scheduled Public installer integrity run `52135393277` failed before checkout because a fork schedule has no pinned upstream checker SHA. Commit `beec74a5` adds a manual `source_sha` input and skips scheduled checks on forks; actionlint passed. No public installer checksum comparison was run without a reviewed upstream SHA.
- The real Chromium dashboard test exercised first-run acknowledgement and local smoke checks, imported a text document and a sanitized report through the UI, ran synthetic retrieval evaluation, checked the 16-row capability inventory, inspected a local test file without persistence, and retained existing model/engagement/CVSS checks. A separate preview screenshot confirmed the first-run wizard rendered on loopback.
- TestClient currently emits a Starlette deprecation warning because its compatibility adapter uses `httpx`; the tests still pass.
- Older Windows runs and their package hashes are historical and superseded by workflow run `52142716597`; do not use them as evidence for the current package or target-hardware acceptance.
- Keep pytest parameter ids short: multi-megabyte test names stalled the Windows runner with no logs.
- No live local model was installed or downloaded. Model inference speed, tokens per second, time to first token, and embedding throughput remain unmeasured.
- The dashboard has no account login; keep it loopback-only.
- The first-run checklist does not install a provider or require one before dismissing; users still install and start a local provider separately.
- External ARTEX/Shannon/Docker/WSL2 service health and real RTX 3050/Windows 11 performance remain unavailable or unverified. The PDF export, graph view, restore UI, and local benchmark are covered by local code/tests, not a physical Windows/RTX run. See [the Phase 3 checklist](docs/operations/phase-3-requirements-checklist.md) and [local inference compatibility](docs/operations/local-inference-compatibility.md).

## Remaining verification

1. Run `.\COLLECT_DIAGNOSTICS.ps1` on the Windows 11 / RTX 3050 target and upload the reviewed Markdown report.
2. Only with already-installed, operator-assigned local models, run the optional benchmark and record inference and embedding metrics.
3. Verify each catalogue dataset's individual licence before importing or redistributing it.
