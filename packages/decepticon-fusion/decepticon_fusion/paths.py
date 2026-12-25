"""Platform-specific paths for private local Fusion state."""

from __future__ import annotations

import os
import platform
import sqlite3
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class WorkspaceLayout:
    root: Path
    config: Path
    databases: Path
    engagements: Path
    evidence: Path
    reports: Path
    logs: Path
    backups: Path
    cache: Path
    temporary: Path


def default_workspace_path() -> Path:
    """Return the OS-standard per-user directory for Fusion's local data."""
    if platform.system() == "Windows":
        root = os.environ.get("LOCALAPPDATA")
        if not root:
            root = str(Path.home() / "AppData" / "Local")
        return Path(root) / "DecepticonFusion"

    root = os.environ.get("XDG_DATA_HOME")
    if root:
        return Path(root) / "decepticon-fusion"
    return Path.home() / ".local" / "share" / "decepticon-fusion"


def _migrate_legacy_database(legacy: Path, current: Path) -> None:
    """Copy an older root-level SQLite file into the data directory atomically."""
    if current.exists() or not legacy.is_file():
        return

    temporary = current.with_suffix(f"{current.suffix}.migrating")
    temporary.unlink(missing_ok=True)
    source = sqlite3.connect(str(legacy))
    target = sqlite3.connect(str(temporary))
    try:
        source.backup(target)
        check = target.execute("PRAGMA integrity_check").fetchone()
        if check is None or check[0] != "ok":
            raise RuntimeError(f"legacy database failed integrity_check: {legacy}")
        target.commit()
    except Exception:
        target.close()
        source.close()
        temporary.unlink(missing_ok=True)
        raise
    target.close()
    source.close()
    os.replace(temporary, current)


def ensure_workspace_layout(workspace: str | Path) -> WorkspaceLayout:
    """Create per-user data areas and migrate the two legacy root-level databases."""
    root = Path(workspace).expanduser().resolve()
    paths = WorkspaceLayout(
        root=root,
        config=root / "config",
        databases=root / "databases",
        engagements=root / "engagements",
        evidence=root / "evidence",
        reports=root / "reports",
        logs=root / "logs",
        backups=root / "backups",
        cache=root / "cache",
        temporary=root / "temp",
    )
    for directory in (
        paths.root,
        paths.config,
        paths.databases,
        paths.engagements,
        paths.evidence,
        paths.reports,
        paths.logs,
        paths.backups,
        paths.cache,
        paths.temporary,
    ):
        directory.mkdir(parents=True, exist_ok=True)

    _migrate_legacy_database(root / "control_plane.db", paths.databases / "control_plane.db")
    _migrate_legacy_database(root / "memory.db", paths.databases / "memory.db")
    return paths
