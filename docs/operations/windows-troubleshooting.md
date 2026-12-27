# Decepticon Fusion for Windows: troubleshooting

## Setup reports a checksum mismatch

Do not install the package. Download the setup file and checksum sidecar again
from the intended release and compare the full SHA-256 value. If the hashes
still differ, stop and report the release URL and filename without uploading
the executable.

## Windows cannot verify the publisher

The current setup package is not code-signed. Do not turn off SmartScreen,
Defender, or other security controls. Verify the setup hash against the
trusted release's sidecar. If you cannot verify the source and hash, cancel
setup.

## The dashboard does not open

- Check that Fusion is still running from the Start menu shortcut.
- Open `http://127.0.0.1:8765` in your browser.
- Close another Fusion instance or application that already uses port 8765,
  then start Fusion again.
- Keep the application folder separate from the workspace folder.
- Review the console output and the `logs` folder inside the workspace. Do not
  share logs without reviewing them for private information.

## A local model is unavailable

Fusion does not install providers or model weights. Start the provider you
installed, confirm that it listens on a loopback address, and use **AI Models**
to test its connection and discover models. Assign an installed model to the
required role. A registered model ID does not prove that the provider has that
model.

If the provider is stopped, Fusion reports an error and does not silently
contact a cloud model. Keep the privacy mode at `local_only` unless you
explicitly approve a different mode.

## GPU or VRAM is not reported

The application and diagnostic report use `nvidia-smi` for NVIDIA VRAM
telemetry. Confirm that the NVIDIA driver is installed and that
`nvidia-smi.exe` is available in `PATH`. Windows may still list the adapter
even when NVIDIA telemetry is unavailable. AMD and CPU-only systems can use a
provider that supports them; they do not provide NVIDIA VRAM measurements.

## Diagnostics report says a check was not run

The local model and embedding checks run only when you pass
`-RunLocalBenchmarks` and have already assigned an enabled loopback model to
the relevant role. The script never downloads weights. A missing model,
unsupported provider, busy port, or unavailable telemetry is reported without
inventing a measurement.

Install PowerShell 7 through your organization's approved process before
running `COLLECT_DIAGNOSTICS.ps1`. The installer itself does not require
PowerShell 7. Do not change system execution policy to run a diagnostic.

## The PowerShell installer is blocked

The PowerShell installer does not change execution policy. Use the signed
organizational process for scripts, or choose the graphical setup executable.
Do not run a command that sets policy to `Bypass` or disables Windows security.

## Uninstalling

The graphical uninstaller and PowerShell installer remove application files
and shortcuts, not the separate workspace. Create a backup before moving or
manually deleting workspace data. If the workspace was placed inside the
application folder, move or back it up before uninstalling.
