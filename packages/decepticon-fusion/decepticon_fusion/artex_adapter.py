"""ARTEX-aligned Evidence Store, Asset/Exploration Graph persistence, and service bridge.

Provides a clean-room Apache-2.0 implementation of content-addressed evidence
storage with SHA-256 verification and reliability classification, plus an
optional HTTP adapter to a separately containerized AGPL-3.0 ARTEX instance.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from decepticon_core.fusion.contracts import (
    EvidenceRecord,
    EvidenceReliability,
    FrameworkOrigin,
    SecurityFinding,
    SeverityLevel,
)
from decepticon_core.fusion.graphs import AssetExplorationGraph


class FusionEvidenceStore:
    """Durable SQLite + content-addressed blob store for evidence and findings."""

    def __init__(self, root_dir: str | Path) -> None:
        self.root_dir = Path(root_dir)
        self.blobs_dir = self.root_dir / "blobs"
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.root_dir / "evidence.db"), check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence (
                evidence_id TEXT PRIMARY KEY,
                engagement_id TEXT NOT NULL,
                execution_id TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                reliability TEXT NOT NULL,
                record_json TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY,
                engagement_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                reliability TEXT NOT NULL,
                record_json TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS graphs (
                engagement_id TEXT PRIMARY KEY,
                graph_json TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def save_evidence(self, record: EvidenceRecord) -> EvidenceRecord:
        blob_path = self.blobs_dir / record.sha256[:2] / f"{record.sha256}.bin"
        blob_path.parent.mkdir(parents=True, exist_ok=True)
        if not blob_path.exists():
            blob_path.write_text(record.content, encoding="utf-8")

        self._conn.execute(
            """
            INSERT OR REPLACE INTO evidence
            (evidence_id, engagement_id, execution_id, sha256, reliability, record_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                record.evidence_id,
                record.engagement_id,
                record.execution_id,
                record.sha256,
                record.reliability.value,
                record.model_dump_json(),
            ),
        )
        self._conn.commit()
        return record

    def get_evidence(self, evidence_id: str) -> EvidenceRecord | None:
        row = self._conn.execute(
            "SELECT record_json FROM evidence WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()
        if row is None:
            return None
        return EvidenceRecord.model_validate_json(row[0])

    def verify_evidence_blob(self, evidence_id: str) -> bool:
        rec = self.get_evidence(evidence_id)
        if rec is None:
            return False
        blob_path = self.blobs_dir / rec.sha256[:2] / f"{rec.sha256}.bin"
        if not blob_path.exists():
            return False
        return rec.verify_integrity() and blob_path.read_text(encoding="utf-8") == rec.content

    def save_finding(self, finding: SecurityFinding) -> SecurityFinding:
        for ev_id in finding.evidence_ids:
            if self.get_evidence(ev_id) is None:
                raise ValueError(f"finding references missing evidence_id {ev_id!r}")
        self._conn.execute(
            """
            INSERT OR REPLACE INTO findings
            (finding_id, engagement_id, severity, reliability, record_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                finding.finding_id,
                finding.engagement_id,
                finding.severity.value,
                finding.reliability.value,
                finding.model_dump_json(),
            ),
        )
        self._conn.commit()
        return finding

    def list_findings(self, engagement_id: str) -> list[SecurityFinding]:
        rows = self._conn.execute(
            "SELECT record_json FROM findings WHERE engagement_id = ?", (engagement_id,)
        ).fetchall()
        return [SecurityFinding.model_validate_json(r[0]) for r in rows]

    def save_graph(self, graph: AssetExplorationGraph) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO graphs (engagement_id, graph_json) VALUES (?, ?)",
            (graph.engagement_id, graph.model_dump_json()),
        )
        self._conn.commit()

    def load_graph(self, engagement_id: str) -> AssetExplorationGraph | None:
        row = self._conn.execute(
            "SELECT graph_json FROM graphs WHERE engagement_id = ?", (engagement_id,)
        ).fetchone()
        if row is None:
            return None
        return AssetExplorationGraph.model_validate_json(row[0])

    def close(self) -> None:
        self._conn.close()


class ArtexServiceAdapter:
    """Adapter converting external ARTEX service payloads to shared Fusion contracts."""

    def __init__(self, base_url: str | None = None) -> None:
        self.base_url = base_url

    @staticmethod
    def convert_artex_finding(
        payload: dict[str, Any],
        *,
        engagement_id: str,
        asset_id: str,
        execution_id: str,
    ) -> tuple[EvidenceRecord, SecurityFinding]:
        raw_status = str(payload.get("status", "scanner_observation")).lower()
        reliability_map = {
            "confirmed": EvidenceReliability.CONFIRMED_FINDING,
            "reproduced": EvidenceReliability.REPRODUCED_WEAKNESS,
            "false_positive": EvidenceReliability.FALSE_POSITIVE,
            "remediated": EvidenceReliability.REMEDIATED,
            "suspected": EvidenceReliability.UNVERIFIED_SUSPICION,
        }
        reliability = reliability_map.get(raw_status, EvidenceReliability.SCANNER_OBSERVATION)
        evidence = EvidenceRecord(
            engagement_id=engagement_id,
            execution_id=execution_id,
            asset_id=asset_id,
            origin=FrameworkOrigin.ARTEX,
            tool_name=str(payload.get("tool", "artex_worker")),
            reliability=reliability,
            content=json.dumps(payload.get("evidence", payload), sort_keys=True),
        )
        sev_raw = str(payload.get("severity", "medium")).lower()
        severity = (
            SeverityLevel(sev_raw)
            if sev_raw in SeverityLevel._value2member_map_
            else SeverityLevel.MEDIUM
        )
        finding = SecurityFinding(
            engagement_id=engagement_id,
            asset_id=asset_id,
            execution_id=execution_id,
            origin=FrameworkOrigin.ARTEX,
            title=str(payload.get("title", "ARTEX Finding")),
            description=str(payload.get("description", "")),
            severity=severity,
            reliability=reliability,
            cwe_id=payload.get("cwe_id"),
            evidence_ids=[evidence.evidence_id],
            remediation=str(payload.get("remediation", "")),
        )
        return evidence, finding
