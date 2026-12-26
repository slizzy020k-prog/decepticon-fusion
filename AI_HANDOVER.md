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

- Linux development environment, Python 3.13: 22 Fusion contract/integration/regression tests passed, including loopback streaming for Ollama and OpenAI-compatible providers, cancellation, stale role warnings, structured inference, and usage persistence after restart.
- Ruff passed for the changed Fusion modules and tests; Python compilation and `git diff --check` passed.
- The lockfile passes `uv lock --check` on the documented minimum supported `uv` 0.13.14.
- Local dashboard startup and key API routes were checked on loopback. Host-rebinding and cross-origin write requests returned 403; the dashboard returned a CSP nonce and the favicon returned 204.
- TestClient currently emits a Starlette deprecation warning because its compatibility adapter uses `httpx`; the tests still pass.
- The manual Windows smoke workflow passed on December 25, 2026, for code commit `37bd9e113ad6606ab39c87c39e808520289eabdb`: clean-checkout setup/status, source launch bound to `127.0.0.1:18765` with URL output, non-loopback bind rejection, Ctrl+C shutdown and port release, backup restore to a separate workspace, one-folder package build and launch on `127.0.0.1:8765`, browser-process invocation, packaged-app shutdown, and artifact upload all passed. The `decepticon-fusion-windows` artifact is available from [workflow run 51863891998](https://github.com/slizzy020k-prog/decepticon-fusion/actions/runs/51863891998).
- The successful `windows-latest` job ran on Microsoft Windows Server 2025 build `10.0.26100`, not Windows 11 client. It verifies native Windows setup/package behavior but does not prove Windows 11 desktop compatibility. GitHub's hosted runner has no interactive desktop; browser-process invocation passed, but the page was not visually checked. Repeat on a Windows 11 machine or self-hosted runner before claiming Windows 11 client readiness.
- No live local model was installed or downloaded. Advanced model capability detection and the full monorepo test suite remain unverified.
- The dashboard has no account login; keep it loopback-only.

## Remaining verification

1. Repeat the Windows smoke workflow on a Windows 11 client or self-hosted runner to verify desktop compatibility.
2. Test a supported local inference server on loopback without downloading model weights as part of routine development.
3. Run broader repository tests after the focused Fusion checks.
