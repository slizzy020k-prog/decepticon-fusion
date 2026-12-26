# Decepticon Fusion — Local Installation & Operations

Replit is only a development environment. The Fusion runtime, dashboard, databases, backups, and model requests run on the operator's computer. There is no Replit hosting dependency and no cloud AI provider is configured by default.

## Windows 11 setup

Install Python 3.13 and `uv` 0.13.14 or newer, then run from the repository root:

```powershell
uv python install 3.13
.\scripts\setup-fusion-windows.ps1
```

The setup script installs only the Fusion package, its local dependencies, and the workspace's `decepticon-core`. It does not install model weights or start optional services.

Start the dashboard:

```powershell
.\scripts\fusion-launch.ps1 -Port 8765
```

The launcher binds to `127.0.0.1` and opens the system browser. Use `-NoBrowser` to print the URL without opening it, or `-Workspace` to select a different data directory. If the browser cannot open, the CLI prints the local URL. The CLI rejects non-loopback binds; remote access is not currently supported.

The default workspace is `%LOCALAPPDATA%\DecepticonFusion`. The runtime creates separate `config`, `databases`, `engagements`, `evidence`, `reports`, `logs`, `backups`, `cache`, and `temp` directories. Control-plane and semantic-memory state live under `databases`; evidence remains under `evidence`. Runtime output is written to the console. Older root-level `control_plane.db` and `memory.db` files are copied with SQLite's online backup API into `databases` on first startup; the old files are retained.

The dashboard starts in `LOCAL_ONLY`. It blocks non-loopback HTTP requests, never follows provider redirects to another origin, and does not silently fail over to cloud inference. `HYBRID` requires an explicit origin approval for each external HTTPS destination; provider registration and approval actions require confirmation. `CLOUD` requires a separate confirmation in the dashboard. Local model software and model weights must be installed separately.

The **AI Models** page can send an ordinary prompt to a configured provider. It displays the response as text and never executes model output. Structured JSON can be requested, and token totals, estimated cost, request count, and latency summaries are saved in the local control-plane database.

Provider setup accepts a credential environment-variable name, timeout, concurrency limit, and optional per-token cost estimate. It never accepts or stores credential values. Define any needed credential in the Windows user environment before launching Fusion.

## CLI

The installed `decepticon-fusion` command runs without importing the broader Decepticon framework package:

```powershell
uv run --locked --project packages/decepticon-fusion decepticon-fusion status
uv run --locked --project packages/decepticon-fusion decepticon-fusion serve --host 127.0.0.1 --port 8765
uv run --locked --project packages/decepticon-fusion decepticon-fusion backup
```

`serve` can open the browser with `--open-browser`. CLI commands accept `--workspace` before their subcommand; the default uses the OS user-data directory.

## Backup and restore

The dashboard's **Create Backup** action writes a workspace archive locally and provides a download link. The CLI can also create an archive at a chosen location:

```powershell
uv run --locked --project packages/decepticon-fusion decepticon-fusion --workspace "$env:LOCALAPPDATA\DecepticonFusion" backup --output "$env:USERPROFILE\Documents\Fusion-backup.zip"
```

Restore validates archive paths and SQLite integrity, then writes only to a new or empty destination. It never overwrites an existing non-empty workspace:

```powershell
uv run --locked --project packages/decepticon-fusion decepticon-fusion restore --archive "$env:USERPROFILE\Documents\Fusion-backup.zip" --destination "$env:LOCALAPPDATA\DecepticonFusion-restored"
uv run --locked --project packages/decepticon-fusion decepticon-fusion --workspace "$env:LOCALAPPDATA\DecepticonFusion-restored" status
```

The archive includes SQLite Online Backup API snapshots and other workspace files, excludes prior backup archives, and rejects symlinks. Restore rejects traversal paths, symlinks, case-colliding paths, and archives larger than 10 GiB uncompressed by default. Keep backup files in a location protected by the operator's Windows account.

## One-folder Windows package

Build on native Windows:

```powershell
.\scripts\build-fusion-windows.ps1
```

The output goes to `generated-artifacts\fusion-windows\DecepticonFusion\`. The build does not bundle model weights, Docker Desktop, or GPU drivers. `.github/workflows/fusion-windows-build.yml` provides an opt-in `workflow_dispatch` Windows smoke run; it does not run on pushes. On a clean `windows-latest` runner it runs setup, checks the loopback dashboard and printed local URL, creates and restores a workspace backup, builds the one-folder package, and starts the packaged executable. The package is uploaded as a 14-day workflow artifact. GitHub Actions runs without an interactive desktop, so the source launcher uses `-NoBrowser` and the packaged app is accepted when it either opens a browser process or prints its local URL.

The smoke run passed on commit `37bd9e113ad6606ab39c87c39e808520289eabdb` on December 25, 2026: [workflow run](https://github.com/slizzy020k-prog/decepticon-fusion/actions/runs/51863891998). It verified setup and workspace status from a clean checkout, loopback-only source launch with the local URL printed, rejection of a non-loopback bind, backup restore into a separate workspace, one-folder build and launch, browser-process invocation, and shutdown with the listener released. The packaged app served on `127.0.0.1:8765`; the source launcher served on `127.0.0.1:18765`. Download the 14-day `decepticon-fusion-windows` artifact from the workflow run.

GitHub's `windows-latest` label resolved to Microsoft Windows Server 2025 (build `10.0.26100`), not Windows 11 client. This proves the tested setup, packaging, and process behavior on a native Windows host, but it does not establish Windows 11 desktop compatibility. The hosted runner has no interactive desktop, so the browser process was checked but not visually inspected. Before claiming Windows 11 client readiness, repeat the smoke test on a Windows 11 machine or self-hosted runner. No model weights or GPU drivers are included or tested.

## Local regression tests

The focused test suite uses synthetic data and loopback HTTP only; it does not download models or contact cloud providers:

```powershell
uv run --locked --project packages/decepticon-fusion --with pytest --with pytest-asyncio --with httpx python -m pytest packages/decepticon-core/tests/test_fusion_contracts.py packages/decepticon/tests/unit/test_fusion_integration.py packages/decepticon/tests/unit/test_fusion_phase2.py -q
```

## Optional services

The main Fusion runtime starts without Docker, Qdrant, ARTEX, or Shannon. Operators who intentionally need those optional services can use the existing Compose profiles:

```bash
docker compose -f docker-compose.yml -f docker-compose.fusion.yml --profile ollama --profile qdrant up -d
docker compose -f docker-compose.yml -f docker-compose.fusion.yml --profile artex up -d
docker compose -f docker-compose.yml -f docker-compose.fusion.yml --profile shannon up -d
```

For WSL2/Linux development, use Python 3.13 and `uv` 0.13.14 or newer. The Windows package itself must still be built and tested on Windows.
