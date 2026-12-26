"""Bounded, offline file identification and archive metadata inspection.

This module only reads a bounded byte buffer. It does not execute, extract,
install, decompile, or persist the submitted file.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

MAX_ARTIFACT_BYTES = 25 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 10_000
MAX_MANIFEST_BYTES = 2 * 1024 * 1024

_KNOWN_HEADERS: tuple[tuple[bytes, str, str], ...] = (
    (b"MZ", "windows_pe", "application/vnd.microsoft.portable-executable"),
    (b"\x7fELF", "elf", "application/x-elf"),
    (b"\xca\xfe\xba\xbe", "mach_o_or_java_class", "application/octet-stream"),
    (b"\xfe\xed\xfa\xce", "mach_o", "application/x-mach-binary"),
    (b"\xfe\xed\xfa\xcf", "mach_o_64", "application/x-mach-binary"),
    (b"\xcf\xfa\xed\xfe", "mach_o_64", "application/x-mach-binary"),
    (b"%PDF-", "pdf", "application/pdf"),
    (b"\x1f\x8b", "gzip", "application/gzip"),
    (b"hsqs", "squashfs_firmware", "application/octet-stream"),
    (b"UBI#", "ubi_firmware", "application/octet-stream"),
    (b"UBI!", "ubi_firmware", "application/octet-stream"),
    (b"\x27\x05\x19\x56", "u_boot_image", "application/octet-stream"),
    (b"070701", "cpio_archive", "application/octet-stream"),
)


def _safe_filename(filename: str) -> str:
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if not name or name in {".", ".."} or "\x00" in name:
        return "uploaded-artifact"
    return name[:200]


def _header_details(content: bytes) -> tuple[str, str]:
    if len(content) >= 0x40 and content[:2] == b"MZ":
        pe_offset = int.from_bytes(content[0x3C:0x40], "little")
        if pe_offset + 4 <= len(content) and content[pe_offset : pe_offset + 4] == b"PE\x00\x00":
            return "windows_pe", "application/vnd.microsoft.portable-executable"
        return "dos_or_pe_header", "application/octet-stream"
    if len(content) >= 4 and content[:4] == b"\xd0\x0d\xfe\xed":
        return "device_tree_or_fit_firmware", "application/octet-stream"
    if len(content) >= 262 and content[257:262] == b"ustar":
        return "tar_archive", "application/x-tar"
    for signature, kind, mime in _KNOWN_HEADERS:
        if content.startswith(signature):
            return kind, mime
    return "unknown", "application/octet-stream"


def _apk_metadata(content: bytes, *, apk_hint: bool) -> dict[str, Any]:
    result: dict[str, Any] = {
        "is_apk": False,
        "manifest_present": False,
        "manifest_mode": "unavailable",
        "dex_files": 0,
        "signature_metadata_present": False,
    }
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ARCHIVE_ENTRIES:
                return {**result, "archive_error": "too_many_entries"}
            names = [item.filename for item in entries]
            lowered = [name.casefold() for name in names]
            is_apk = apk_hint or "androidmanifest.xml" in lowered
            result["is_apk"] = is_apk
            result["archive_entries"] = len(entries)
            result["unsafe_entry_names"] = sum(not safe_archive_path(name) for name in names)
            result["declared_uncompressed_bytes"] = sum(item.file_size for item in entries)
            if not is_apk:
                return result

            result["manifest_present"] = "androidmanifest.xml" in lowered
            result["dex_files"] = sum(
                1
                for name in lowered
                if re.fullmatch(r"classes(?:\d+)?\.dex", PurePosixPath(name).name)
            )
            result["signature_metadata_present"] = any(
                name.startswith("meta-inf/") and name.endswith((".rsa", ".dsa", ".ec", ".sf"))
                for name in lowered
            )

            manifest = next(
                (item for item in entries if item.filename.casefold() == "androidmanifest.xml"),
                None,
            )
            if manifest is None or manifest.file_size > MAX_MANIFEST_BYTES:
                result["manifest_mode"] = "binary_or_too_large"
                return result

            with archive.open(manifest) as handle:
                sample = handle.read(MAX_MANIFEST_BYTES + 1)
            if len(sample) > MAX_MANIFEST_BYTES:
                result["manifest_mode"] = "too_large"
                return result
            if not sample.lstrip().startswith(b"<"):
                result["manifest_mode"] = "binary_android_xml_not_decoded"
                return result

            xml_text = sample.decode("utf-8", "replace")
            result["manifest_mode"] = "plain_xml"
            for field, pattern in (
                ("package_name", r"\bpackage\s*=\s*['\"]([A-Za-z0-9_.-]{1,200})['\"]"),
                (
                    "version_name",
                    r"\bandroid:versionName\s*=\s*['\"]([^'\"]{1,100})['\"]",
                ),
                (
                    "version_code",
                    r"\bandroid:versionCode\s*=\s*['\"]([0-9]{1,12})['\"]",
                ),
            ):
                match = re.search(pattern, xml_text)
                if match:
                    result[field] = match.group(1)
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return result
    return result


def inspect_artifact(filename: str, content: bytes) -> dict[str, Any]:
    """Return safe static metadata and content hash without executing the file."""
    if len(content) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"Artifact exceeds the {MAX_ARTIFACT_BYTES // (1024 * 1024)} MiB limit")
    if not content:
        raise ValueError("Artifact is empty")

    safe_name = _safe_filename(filename)
    file_type, mime = _header_details(content)
    report: dict[str, Any] = {
        "filename": safe_name,
        "bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "file_type": file_type,
        "mime_type": mime,
        "extension": PurePosixPath(safe_name).suffix.lower()[:16],
        "analysis": "static header and metadata inspection only",
        "executed": False,
        "extracted": False,
        "persisted": False,
        "limitations": [
            "File identification is heuristic and does not establish safety.",
            "Firmware is not unpacked and Android binary XML is not decompiled.",
        ],
    }

    if file_type == "gzip":
        report["archive"] = {"kind": "gzip", "contents_read": False}
    if file_type in {
        "squashfs_firmware",
        "ubi_firmware",
        "u_boot_image",
        "device_tree_or_fit_firmware",
    }:
        report["firmware"] = {"format_hint": file_type, "contents_read": False}

    if safe_name.casefold().endswith(".apk") or content.startswith(b"PK\x03\x04"):
        report["apk"] = _apk_metadata(content, apk_hint=safe_name.casefold().endswith(".apk"))

    return report


def safe_archive_path(name: str) -> bool:
    """Expose a path-safety predicate for tests and future archive tooling."""
    posix = PurePosixPath(name)
    windows = PureWindowsPath(name)
    return not (
        not name
        or "\x00" in name
        or "\\" in name
        or posix.is_absolute()
        or windows.is_absolute()
        or bool(windows.drive)
        or any(part in {"", ".", ".."} for part in posix.parts)
    )
