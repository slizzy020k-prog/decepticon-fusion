"""Local, integrity-checked workspace backup and safe restore helpers."""

from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
import uuid
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath

_SQLITE_SUFFIXES = {".db", ".sqlite", ".sqlite3"}
_MAX_RESTORE_BYTES = 10 * 1024**3


def _verify_sqlite(path: Path) -> None:
    connection = sqlite3.connect(str(path))
    try:
        result = connection.execute("PRAGMA integrity_check").fetchone()
        if result is None or result[0] != "ok":
            raise ValueError(f"SQLite integrity check failed for {path.name}")
    finally:
        connection.close()


def _backup_sqlite(source: Path, destination: Path) -> None:
    source_connection = sqlite3.connect(str(source))
    destination_connection = sqlite3.connect(str(destination))
    try:
        source_connection.backup(destination_connection)
        destination_connection.commit()
        result = destination_connection.execute("PRAGMA integrity_check").fetchone()
        if result is None or result[0] != "ok":
            raise ValueError(f"SQLite integrity check failed while backing up {source.name}")
    finally:
        destination_connection.close()
        source_connection.close()


def create_workspace_backup(workspace: str | Path, destination: str | Path) -> Path:
    """Create an atomic zip backup with SQLite Online Backup API snapshots."""
    root = Path(workspace).expanduser().resolve()
    archive_path = Path(destination).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Fusion workspace does not exist: {root}")
    if archive_path.exists():
        raise FileExistsError(f"backup destination already exists: {archive_path}")

    try:
        relative_destination = archive_path.relative_to(root)
    except ValueError:
        relative_destination = None
    if relative_destination is not None and (
        not relative_destination.parts or relative_destination.parts[0] != "backups"
    ):
        raise ValueError("a backup inside the workspace must be stored under its backups directory")

    archive_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_archive = archive_path.with_name(f".{archive_path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with tempfile.TemporaryDirectory(prefix="fusion-backup-") as temporary_dir:
            staged = Path(temporary_dir) / "workspace"
            staged.mkdir()
            for source in sorted(root.rglob("*")):
                relative = source.relative_to(root)
                if relative.parts and relative.parts[0] == "backups":
                    continue
                if source.is_symlink():
                    raise ValueError(f"workspace backup does not follow symlinks: {relative}")
                if not source.is_file():
                    continue

                target = staged / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                if source.suffix.lower() in _SQLITE_SUFFIXES:
                    _backup_sqlite(source, target)
                elif source.name.endswith(("-wal", "-shm")):
                    continue
                else:
                    shutil.copy2(source, target)

            with zipfile.ZipFile(
                temporary_archive,
                mode="w",
                compression=zipfile.ZIP_DEFLATED,
                compresslevel=6,
            ) as archive:
                for staged_file in sorted(staged.rglob("*")):
                    if staged_file.is_file():
                        archive.write(staged_file, staged_file.relative_to(staged).as_posix())

        os.replace(temporary_archive, archive_path)
        return archive_path
    except Exception:
        temporary_archive.unlink(missing_ok=True)
        raise


def _safe_archive_path(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    windows_path = PureWindowsPath(name)
    reserved_windows_names = {
        "AUX",
        "CON",
        "NUL",
        "PRN",
        *(f"COM{number}" for number in range(1, 10)),
        *(f"LPT{number}" for number in range(1, 10)),
    }
    if (
        not name
        or "\x00" in name
        or "\\" in name
        or path.is_absolute()
        or windows_path.is_absolute()
        or (windows_path.drive and windows_path.drive != "")
        or any(part in {"", ".", ".."} for part in path.parts)
        or any(
            ":" in part
            or part.endswith((" ", "."))
            or part.split(".", 1)[0].upper() in reserved_windows_names
            for part in path.parts
        )
    ):
        raise ValueError(f"unsafe path in backup archive: {name!r}")
    return path


def restore_workspace_backup(
    archive_path: str | Path,
    destination_workspace: str | Path,
    *,
    max_uncompressed_bytes: int = _MAX_RESTORE_BYTES,
) -> Path:
    """Restore into a new or empty workspace, refusing overwrite and unsafe paths."""
    archive = Path(archive_path).expanduser().resolve()
    destination = Path(destination_workspace).expanduser().resolve()
    if not archive.is_file():
        raise FileNotFoundError(f"backup archive does not exist: {archive}")
    if destination.exists() and (not destination.is_dir() or any(destination.iterdir())):
        raise FileExistsError("restore destination must be a new or empty directory")
    if max_uncompressed_bytes <= 0:
        raise ValueError("restore size limit must be positive")

    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = destination.parent / f".{destination.name}.restore-{uuid.uuid4().hex}"
    staging.mkdir()
    total_bytes = 0
    try:
        with zipfile.ZipFile(archive) as bundle:
            members = bundle.infolist()
            if len(members) > 100_000:
                raise ValueError("backup archive contains too many entries")
            seen_paths: set[str] = set()
            for member in members:
                relative = _safe_archive_path(member.filename)
                path_key = relative.as_posix().casefold()
                if path_key in seen_paths:
                    raise ValueError(
                        f"backup archive contains a duplicate path: {member.filename!r}"
                    )
                seen_paths.add(path_key)
                mode = member.external_attr >> 16
                if mode & 0o170000 == 0o120000:
                    raise ValueError(f"backup archive contains a symlink: {member.filename!r}")
                total_bytes += member.file_size
                if total_bytes > max_uncompressed_bytes:
                    raise ValueError("backup archive exceeds the restore size limit")
                target = staging.joinpath(*relative.parts)
                if member.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists():
                    raise ValueError(
                        f"backup archive contains a duplicate path: {member.filename!r}"
                    )
                written = 0
                with bundle.open(member) as source, target.open("xb") as output:
                    while chunk := source.read(1024 * 1024):
                        written += len(chunk)
                        if (
                            written > member.file_size
                            or total_bytes - member.file_size + written > max_uncompressed_bytes
                        ):
                            raise ValueError("backup entry expanded beyond its declared size")
                        output.write(chunk)
                if written != member.file_size:
                    raise ValueError(f"backup entry size did not match: {member.filename!r}")

        for database in staging.rglob("*"):
            if database.is_file() and database.suffix.lower() in _SQLITE_SUFFIXES:
                _verify_sqlite(database)

        if destination.exists():
            destination.rmdir()
        os.replace(staging, destination)
        return destination
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
