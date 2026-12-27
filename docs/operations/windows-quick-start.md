# Decepticon Fusion: Windows quick start

1. Run `DecepticonFusion-<version>-windows-x64-setup.exe` from the trusted
   release. Verify its `.sha256` file before running it.
2. Accept the license, review the detected hardware, and choose a separate
   application folder and workspace folder.
3. Finish setup. Select **Start Decepticon Fusion** or use the Start menu
   shortcut.
4. In the dashboard, review the first-run checklist and run the local setup
   checks.
5. If you want model features, install a local provider yourself. In **AI
   Models**, register its loopback endpoint, discover installed models, and
   assign the roles you need. Fusion does not download models.
6. Keep privacy mode at `local_only` unless you explicitly approve another
   mode. Fusion binds to `127.0.0.1`.
7. Create a workspace backup before changing the workspace or removing the
   application.

To produce an acceptance report, close any running Fusion instance and run
`COLLECT_DIAGNOSTICS.ps1` with PowerShell 7. To opt in to a benchmark, add
`-RunLocalBenchmarks` only after assigning models that you installed yourself.
The report must be reviewed before upload. Physical Windows 11 / RTX 3050
qualification remains **PENDING LOCAL VALIDATION**.
