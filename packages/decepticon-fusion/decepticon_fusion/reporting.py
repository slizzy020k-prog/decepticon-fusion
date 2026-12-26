"""Report exporters for Decepticon Fusion: Markdown, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import hashlib
import json
import re
import textwrap
from pathlib import PurePosixPath
from typing import Any

from decepticon_core.fusion.contracts import (
    EvidenceRecord,
    ReportRecord,
    SecurityFinding,
    SeverityLevel,
)

# Adapted from Strix ``strix/report/sarif.py`` at
# ``1435efc26a73d0fcf7f8f2e572c610980716d71d`` (Apache-2.0): use stable rule
# and source-location primitives rather than generated report prose.
_FINGERPRINT_CLASS = re.compile(r"[^a-z0-9]+")


def _source_location(f: SecurityFinding) -> tuple[str, int | None]:
    raw_path = f.metadata.get("source_path")
    line = f.metadata.get("source_line")
    if isinstance(raw_path, str) and raw_path and len(raw_path) <= 1024:
        normalized = raw_path.replace("\\", "/")
        path = PurePosixPath(normalized)
        if (
            not path.is_absolute()
            and ".." not in path.parts
            and ":" not in normalized
            and "\x00" not in normalized
            and normalized.strip()
        ):
            safe_line = (
                line if isinstance(line, int) and not isinstance(line, bool) and line >= 1 else None
            )
            return path.as_posix(), safe_line
    return f"asset://{f.asset_id}", None


def _stable_finding_fingerprint(f: SecurityFinding, uri: str, line: int | None) -> str:
    rule_id = f.cwe_id or _FINGERPRINT_CLASS.sub("-", f.title.casefold()).strip("-")[:120]
    parts = [f"rule:{rule_id}", f"uri:{uri}"]
    if line is not None:
        parts.append(f"line:{line}")
    else:
        # Fusion findings without source line data cannot safely distinguish
        # two findings of the same class on one asset; keep those identities
        # separate instead of implying that they are deduplicated.
        parts.append(f"finding:{f.finding_id}")
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


_SARIF_LEVEL_MAP: dict[SeverityLevel, str] = {
    SeverityLevel.CRITICAL: "error",
    SeverityLevel.HIGH: "error",
    SeverityLevel.MEDIUM: "warning",
    SeverityLevel.LOW: "note",
    SeverityLevel.INFO: "none",
}


def build_sarif(
    *,
    engagement_id: str,
    findings: list[SecurityFinding],
    evidence_map: dict[str, EvidenceRecord] | None = None,
) -> dict[str, Any]:
    """Produce a SARIF 2.1.0 document from verified/recorded Fusion findings."""
    rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    results: list[dict[str, Any]] = []

    for f in findings:
        rule_id = f.cwe_id or f"DECEPTICON-{f.finding_id}"
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description or f.title},
                    "properties": {
                        "severity": f.severity.value,
                        "reliability": f.reliability.value,
                    },
                }
            )
        ev_hashes = []
        if evidence_map:
            for eid in f.evidence_ids:
                if eid in evidence_map:
                    ev_hashes.append(evidence_map[eid].sha256)
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f"{f.title}: {f.description}".strip(": ")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": (location := _source_location(f))[0]},
                            **({"region": {"startLine": location[1]}} if location[1] else {}),
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _stable_finding_fingerprint(
                        f, location[0], location[1]
                    )
                },
                "properties": {
                    "finding_id": f.finding_id,
                    "engagement_id": engagement_id,
                    "origin": f.origin.value,
                    "reliability": f.reliability.value,
                    "evidence_ids": f.evidence_ids,
                    "evidence_sha256": ev_hashes,
                    "remediation": f.remediation,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Decepticon",
                        "informationUri": "https://github.com/BitterSecurity/Decepticon",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def export_report_bundle(
    *,
    report: ReportRecord,
    findings: list[SecurityFinding],
    evidence_map: dict[str, EvidenceRecord] | None = None,
) -> dict[str, str]:
    """Return ``{format: serialized_text}`` for markdown, json, and sarif."""
    sarif_doc = build_sarif(
        engagement_id=report.engagement_id,
        findings=findings,
        evidence_map=evidence_map,
    )
    json_doc = {
        "report": report.model_dump(mode="json"),
        "findings": [f.model_dump(mode="json") for f in findings],
    }
    return {
        "markdown": report.summary_markdown,
        "json": json.dumps(json_doc, indent=2),
        "sarif": json.dumps(sarif_doc, indent=2),
    }


def build_pdf_report(text: str) -> bytes:
    """Build a small dependency-free PDF for local report download."""
    if len(text) > 1_000_000:
        raise ValueError("report exceeds the 1,000,000-character PDF limit")

    lines: list[str] = []
    for raw_line in text.splitlines() or [""]:
        wrapped = textwrap.wrap(raw_line, width=92, replace_whitespace=False) or [""]
        lines.extend(wrapped)
    page_lines = [lines[index : index + 48] for index in range(0, len(lines), 48)] or [[""]]

    objects: list[bytes] = []

    def add_object(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    catalog_id = add_object(b"<< /Type /Catalog /Pages 2 0 R >>")
    pages_id = add_object(b"")
    font_id = add_object(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    page_ids: list[int] = []
    for page in page_lines:
        commands = ["BT", "/F1 9 Tf", "48 790 Td", "13 TL"]
        for line in page:
            encoded = line.encode("cp1252", "replace").decode("cp1252")
            escaped = encoded.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            commands.append(f"({escaped}) Tj")
            commands.append("T*")
        commands.append("ET")
        stream = "\n".join(commands).encode("cp1252", "replace")
        content_id = add_object(
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"
        )
        page_id = add_object(
            (
                f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 842] "
                f"/Resources << /Font << /F1 {font_id} 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
        )
        page_ids.append(page_id)
    objects[pages_id - 1] = (
        f"<< /Type /Pages /Kids [{' '.join(f'{page_id} 0 R' for page_id in page_ids)}] "
        f"/Count {len(page_ids)} >>"
    ).encode("ascii")

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for index, body in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{index} 0 obj\n".encode("ascii"))
        output.extend(body)
        output.extend(b"\nendobj\n")
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(output)
