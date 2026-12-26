"""Report exporters for Decepticon Fusion: Markdown, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import hashlib
import json
import re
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
