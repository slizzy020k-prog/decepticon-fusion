# Decepticon Fusion for Windows

This guide covers the per-user graphical installer and the PowerShell
alternative. The package includes the Fusion runtime; it does not install
Python, `uv`, model providers, GPU drivers, or model weights.

## Before installing

- Use Windows 11 x64. The installer displays the detected Windows version, CPU,
  installed RAM, display adapters, and NVIDIA VRAM when `nvidia-smi` is
  available. The inventory is informational and does not certify an RTX 3050.
- The target hardware is 16 GiB RAM and an RTX 3050. The installer can run on
  other hardware, but model speed and memory use have not been qualified there.
- Fusion binds its dashboard to `127.0.0.1`. It does not provide remote access.
- No provider, model, or dataset is installed automatically.

## Graphical installer

1. Download the versioned `DecepticonFusion-<version>-windows-x64-setup.exe`,
   its `.sha256` file, and the release's checksum files from the same trusted
   release page.
2. In PowerShell, verify the setup executable from the folder containing both
   files:

   ```powershell
   Get-FileHash .\DecepticonFusion-<version>-windows-x64-setup.exe -Algorithm SHA256
   Get-Content .\DecepticonFusion-<version>-windows-x64-setup.exe.sha256
   ```

   Compare the 64-character hash exactly. Stop if it differs or if you cannot
   verify that the files came from the intended release.
3. Run the setup executable. It installs for the current Windows user and does
   not require administrator access.
4. Review the compatibility page. Setup does not change Windows settings,
   firewall rules, drivers, or GPU configuration.
5. Choose the application folder and a separate workspace folder. The default
   workspace is `%LOCALAPPDATA%\DecepticonFusion`. Fusion keeps its databases,
   Knowledge Base, evidence, reports, logs, and backups under this workspace.
6. Use the optional provider buttons only if you choose to open the official
   Ollama or LM Studio download page. Provider installation and model downloads
   remain separate, operator-controlled steps.
7. Finish setup. The Start menu shortcut opens Fusion in your browser and keeps
   the workspace you selected.

The installer registers an entry in Windows **Installed apps**. Rerunning a
newer setup in the same application folder updates the application files; it
does not remove the workspace. Uninstall removes the dedicated application
folder and shortcuts, and preserves the workspace. Keep application and
workspace folders separate.

## PowerShell alternative

Extract the complete portable ZIP, keeping `SHA256SUMS.txt` beside the
`DecepticonFusion` folder. Verify the ZIP against its `.sha256` sidecar before
extracting it. The PowerShell installer then checks every packaged file against
`SHA256SUMS.txt`. Open PowerShell in the extracted `DecepticonFusion` folder
and run:

```powershell
.\INSTALL-FUSION-WINDOWS.ps1 -Action install
```

The script checks each packaged file against `SHA256SUMS.txt`, displays the
system compatibility inventory, and asks you to accept the bundled license.
It uses the per-user application folder and workspace defaults shown above.

To choose folders, create a desktop shortcut, and launch Fusion after setup:

```powershell
.\INSTALL-FUSION-WINDOWS.ps1 `
  -Action install `
  -InstallDirectory "$env:LOCALAPPDATA\Programs\Decepticon Fusion" `
  -WorkspaceDirectory "$env:LOCALAPPDATA\DecepticonFusion" `
  -CreateDesktopShortcut `
  -Launch
```

To repair a PowerShell-managed installation, rerun the script from a verified
portable package with `-Action repair` and the same `-InstallDirectory`.
Uninstall a PowerShell-managed installation with
`-Action uninstall -InstallDirectory "<application folder>"`. The script removes
only files recorded in its install manifest. It preserves the workspace and
unmanaged files. Do not use the PowerShell script to remove a folder that does
not contain a Fusion install manifest.

The PowerShell alternative does not change execution policy. If Windows blocks
the script, do not weaken system policy; use the graphical installer or follow
your organization's approved script-signing process.

## First launch and local models

The browser opens the local Fusion dashboard. Start with the setup checklist,
then open **AI Models** to register a provider endpoint and assign models you
already installed. The default privacy mode is `local_only`. Fusion does not
silently fall back to cloud inference.

Provider installers are separate downloads that you control:

- [Ollama for Windows](https://ollama.com/download/windows)
- [LM Studio](https://lmstudio.ai/download)

Ollama and LM Studio keep their model files in provider-managed locations.
Changing the Fusion workspace does not move or delete those model files. Check
the provider's own storage settings before moving or removing a model.

The Knowledge Base stores imported content in the Fusion workspace. Review the
source, licence, and redistribution terms before importing a dataset. Imported
documents are treated as untrusted data; Fusion does not train or modify model
weights.

## Diagnostics and acceptance

The portable package includes `COLLECT_DIAGNOSTICS.ps1`. It requires PowerShell
7 or newer. The normal run checks Windows compatibility, application version
and packaged-file hashes, startup and shutdown, local dependencies, loopback
behavior, local provider/model inventory counts, Knowledge Base health counts,
synthetic indexing and retrieval, and peak RAM/VRAM telemetry when available.
Shared GPU memory and citation support are marked **NOT MEASURED** when no
reliable measurement is available. The report excludes provider URLs, dataset
names, Knowledge Base documents, prompts and generated model output.

To measure a local model, first assign an already-installed loopback model in
Fusion, then explicitly opt in:

```powershell
.\COLLECT_DIAGNOSTICS.ps1 -RunLocalBenchmarks
```

The optional benchmark first checks that each assigned model appears in its
enabled loopback provider inventory. It sends one fixed benign prompt to an
already-installed local chat model and evaluates synthetic text using an
already-installed local embedding model. It never downloads or changes model
weights. Missing or unavailable models are reported as not run. The Markdown
report is written to
`Documents\DecepticonFusionDiagnostics`; review it before sharing.

Physical Windows 11 and RTX 3050 acceptance remains **PENDING LOCAL VALIDATION**
until the target computer's report and results are reviewed. A hosted Windows
Server run is not a substitute for that measurement.

## Backups and removal

Create a Fusion workspace backup before moving the workspace or uninstalling.
The application and PowerShell uninstallers preserve workspace files, but they
do not back them up. Fusion's restore flow writes into a new or empty
destination and does not overwrite a populated workspace.
