# Decepticon Fusion — Deployment, Installation & Operations Guide

## 1. Windows 11 (Native Python)

```powershell
# From repository root (Decepticon/)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e packages/decepticon-core -e packages/decepticon-fusion fastapi uvicorn psutil pydantic pytest
python packages/decepticon/decepticon/cli/fusion.py status
python packages/decepticon/decepticon/cli/fusion.py serve --host 127.0.0.1 --port 8765
```

Or use the Windows launcher:
```powershell
.\scripts\fusion-launch.ps1 -Port 8765
```

## 2. Windows 11 with WSL2

Requires Windows "Virtual Machine Platform" / Hyper-V enabled in BIOS and Windows Features.

```bash
wsl -d Ubuntu-24.04
uv python install 3.13
uv sync --all-packages
uv run python packages/decepticon/decepticon/cli/fusion.py serve --host 127.0.0.1 --port 8765
```

## 3. Ubuntu / Linux

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
uv python install 3.13
uv sync --all-packages
uv run pytest packages/decepticon-core/tests/test_fusion_contracts.py packages/decepticon/tests/unit/test_fusion_integration.py packages/decepticon/tests/unit/test_fusion_phase2.py
```

## 4. Docker Compose (Optional Specialist Profiles)

```bash
# Local Ollama + Qdrant only:
docker compose -f docker-compose.yml -f docker-compose.fusion.yml --profile ollama --profile qdrant up -d

# Add ARTEX or Shannon specialist workers on demand:
docker compose -f docker-compose.yml -f docker-compose.fusion.yml --profile artex up -d
docker compose -f docker-compose.yml -f docker-compose.fusion.yml --profile shannon up -d
```

## 5. Backup & Restore

All persistent Fusion state resides in the workspace directory (default `.decepticon-fusion/`):
- `control_plane.db` (engagements, manifests, audit events)
- `memory.db` (semantic memory & reflections)
- `evidence/evidence.db` and `evidence/blobs/` (content-addressed SHA-256 evidence)

Back up by stopping active runs and archiving the workspace directory; restore by extracting the archive and pointing `--workspace` to the restored path.
