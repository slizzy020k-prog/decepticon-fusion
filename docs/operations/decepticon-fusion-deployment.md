# Decepticon Fusion — Local Installation & Operations

Replit is only a development environment. The Fusion runtime, dashboard, databases, backups, and model requests run on the operator's computer. There is no Replit hosting dependency and no cloud AI provider is configured by default.

## Windows 11 setup

For the per-user graphical setup executable, the portable ZIP, the PowerShell
alternative, and end-user troubleshooting, see the
[Windows installation guide](windows-installation-guide.md). This guide's
`uv` steps below are for source developers, not required by the packaged
application.

Install `uv` 0.13.14 or newer using the [official uv installation instructions](https://docs.astral.sh/uv/getting-started/installation/), then run from the repository root. Setup installs the pinned Python 3.13.18 runtime:

```powershell
.\scripts\setup-fusion-windows.ps1
```

The setup script installs only the Fusion package, its local dependencies, and the workspace's `decepticon-core`, then initializes the local workspace and prints first-run guidance. It does not install model weights or start optional services.

Start the dashboard:

```powershell
.\scripts\fusion-launch.ps1 -Port 8765
```

The launcher binds to `127.0.0.1` and opens the system browser. Use `-NoBrowser` to avoid opening a browser, or `-Workspace` to select a different data directory. The launcher prints the local URL before starting. Ctrl+C stops the server and closes local state; the CLI rejects non-loopback binds. Remote access is not supported.

The default workspace is `%LOCALAPPDATA%\DecepticonFusion`. The runtime creates separate `config`, `databases`, `engagements`, `evidence`, `reports`, `logs`, `backups`, `cache`, and `temp` directories. Control-plane and semantic-memory state live under `databases`; evidence remains under `evidence`. Runtime output is written to the console. Older root-level `control_plane.db` and `memory.db` files are copied with SQLite's online backup API into `databases` on first startup; the old files are retained.

The dashboard starts in `LOCAL_ONLY`. It blocks non-loopback HTTP requests, never follows provider redirects to another origin, and does not silently fail over to cloud inference. `HYBRID` requires an explicit origin approval for each external HTTPS destination; provider registration and approval actions require confirmation. `CLOUD` requires a separate confirmation in the dashboard. Local model software and model weights must be installed separately.

The **AI Models** page can test a provider connection, discover installed models, register a custom model ID for an enabled local provider, and send an ordinary prompt. A custom ID is not evidence that a provider supports it. The dashboard displays model output as text and never executes it. Structured JSON can be requested, and token totals, estimated cost, request count, and latency summaries are saved in the local control-plane database. Per-token speed and time-to-first-token are not currently measured.

Provider setup accepts a credential environment-variable name, timeout, concurrency limit, and optional per-token cost estimate. It never accepts or stores credential values. Define any needed credential in the Windows user environment before launching Fusion.

## CLI

The installed `decepticon-fusion` command runs without importing the broader Decepticon framework package:

```powershell
uv run --locked --python 3.13.18 --project packages/decepticon-fusion decepticon-fusion status
uv run --locked --python 3.13.18 --project packages/decepticon-fusion decepticon-fusion serve --host 127.0.0.1 --port 8765
uv run --locked --python 3.13.18 --project packages/decepticon-fusion decepticon-fusion backup
```

`serve` can open the browser with `--open-browser`. CLI commands accept `--workspace` before their subcommand; the default uses the OS user-data directory.

## Backup and restore

The dashboard's **Create Backup** action writes a workspace archive locally and provides a download link. The CLI can also create an archive at a chosen location:

```powershell
uv run --locked --python 3.13.18 --project packages/decepticon-fusion decepticon-fusion --workspace "$env:LOCALAPPDATA\DecepticonFusion" backup --output "$env:USERPROFILE\Documents\Fusion-backup.zip"
```

Restore validates archive paths and SQLite integrity, then writes only to a new or empty destination. It never overwrites an existing non-empty workspace:

```powershell
uv run --locked --python 3.13.18 --project packages/decepticon-fusion decepticon-fusion restore --archive "$env:USERPROFILE\Documents\Fusion-backup.zip" --destination "$env:LOCALAPPDATA\DecepticonFusion-restored"
uv run --locked --python 3.13.18 --project packages/decepticon-fusion decepticon-fusion --workspace "$env:LOCALAPPDATA\DecepticonFusion-restored" status
```

The archive includes SQLite Online Backup API snapshots and other workspace files, excludes prior backup archives, and rejects symlinks. Restore rejects traversal paths, symlinks, case-colliding paths, and archives larger than 10 GiB uncompressed by default. Keep backup files in a location protected by the operator's Windows account.

## Windows package and installer

Build on native Windows:

```powershell
.\scripts\build-fusion-windows.ps1
```

The output goes to `generated-artifacts\fusion-windows\DecepticonFusion\`.
The builder also writes `SHA256SUMS.txt` beside that folder and includes the
installation, quick-start, troubleshooting, diagnostic, and PowerShell
installer files. It does not bundle model weights, Docker Desktop, or GPU
drivers.

To build the graphical installer, install NSIS 3.13 from the official
[NSIS download page](https://nsis.sourceforge.io/Download), then run:

```powershell
.\scripts\build-fusion-windows-installer.ps1
```

The build script requires NSIS 3.13, checks the compiler version, and writes a
versioned setup executable with a SHA-256 sidecar. The installer uses the
per-user LocalAppData program folder, opens a compatibility inventory, allows a
separate workspace path, and offers optional provider download links. It does
not require administrator access, install providers, or download model
weights.

`.github/workflows/fusion-windows-build.yml` provides an opt-in
`workflow_dispatch` Windows check; it does not run on pushes. The workflow
pins Python 3.13.18, uv 0.13.14, and the NSIS 3.13 setup executable SHA-256. It
checks the lock, runs focused Fusion tests, Ruff, and a dependency audit,
exercises setup/loopback/backup/restore/package launch/shutdown, builds the
graphical installer, tests the PowerShell installer, and verifies that
uninstall preserves workspace data. It uploads the installer, portable
package, checksums, and failure diagnostics. GitHub Actions has no interactive
desktop, so browser behavior is checked by process and loopback response, not
visually inspected. Run the workflow on the exact revision to be verified; a
passing hosted Windows run does not qualify Windows 11 client or RTX 3050
behavior.

The installer and documentation are build artifacts only until a new version
is prepared and explicitly published. The already published v0.1.0 assets are
not overwritten by these changes.

GitHub's `windows-latest` label resolved to Microsoft Windows Server 2025 (build `10.0.26100`), not Windows 11 client. This proves the tested setup, packaging, and process behavior on a native Windows host, but it does not establish Windows 11 desktop compatibility. The hosted runner has no interactive desktop, so the browser process was checked but not visually inspected. Before claiming Windows 11 client readiness, repeat the smoke test on a Windows 11 machine or self-hosted runner. No model weights or GPU drivers are included or tested.

## Real-model acceptance test (your computer)

Automated tests use synthetic providers only. To verify real inference with a
model you already have (for example in Ollama):

1. Start the provider, then run `.\scripts\fusion-launch.ps1`.
2. In **AI Models**, test the provider connection and discover models.
3. Send `Reply with the single word: ready`. Expect streamed text.
4. Send `Count from 1 to 500` and press cancel. Expect output to stop and a new
   prompt to be accepted immediately.
5. Request structured JSON for `{"status":"ok"}`. Expect the validity result.
6. Stop the provider and send a prompt. Expect an error, with no cloud request.
   Restart it and confirm the next prompt succeeds.
7. Confirm **Settings & Privacy** still shows `local_only`.

## Local regression tests

The focused test suite uses synthetic data and loopback HTTP only; it does not download models or contact cloud providers:

```powershell
uv run --locked --project packages/decepticon-fusion --with pytest --with pytest-asyncio --with httpx python -m pytest packages/decepticon-core/tests/test_fusion_contracts.py packages/decepticon/tests/unit/test_fusion_integration.py packages/decepticon/tests/unit/test_fusion_phase2.py packages/decepticon/tests/unit/test_fusion_api_spec.py packages/decepticon/tests/unit/test_fusion_provider_failures.py -q
```

## Optional services

The main Fusion runtime starts without Docker, Qdrant, ARTEX, or Shannon. Operators who intentionally need those optional services can use the existing Compose profiles:

```bash
docker compose -f docker-compose.yml -f docker-compose.fusion.yml --profile ollama --profile qdrant up -d
docker compose -f docker-compose.yml -f docker-compose.fusion.yml --profile artex up -d
docker compose -f docker-compose.yml -f docker-compose.fusion.yml --profile shannon up -d
```

For WSL2/Linux development, use Python 3.13 and `uv` 0.13.14 or newer. The Windows package itself must still be built and tested on Windows.
