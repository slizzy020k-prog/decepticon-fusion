"""Local-only API routes for static defensive research utilities."""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from decepticon_core.fusion.contracts import EvidenceRecord, FrameworkOrigin
from decepticon_fusion.capability_catalog import capability_catalogue
from decepticon_fusion.knowledge import MAX_DOCUMENT_BYTES, KnowledgeError
from decepticon_fusion.orchestrator import DecepticonFusionControlPlane
from decepticon_fusion.privacy import redact_sensitive_text
from decepticon_fusion.research_tools import MAX_ARTIFACT_BYTES, inspect_artifact

MAX_BASE64_ARTIFACT_CHARS = ((MAX_ARTIFACT_BYTES + 2) // 3) * 4
_REPORT_EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_REPORT_PHONE = re.compile(r"(?<![\w.])\+?\d[\d ()-]{7,}\d(?![\w.])")


class ArtifactInspectRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=1024)
    content_base64: str = Field(min_length=1, max_length=MAX_BASE64_ARTIFACT_CHARS)
    save_evidence: bool = False
    engagement_id: str | None = Field(default=None, max_length=200)


class ResearchReportImportRequest(BaseModel):
    source_tool: str = Field(pattern=r"^(sherlock|crosslinked|holehe|pryingdeep|manual)$")
    dataset: str = Field(min_length=1, max_length=120)
    filename: str = Field(min_length=1, max_length=200)
    licence: str = Field(min_length=1, max_length=200)
    licence_url: str = Field(default="", max_length=500)
    source_url: str = Field(default="", max_length=500)
    content: str = Field(min_length=1, max_length=MAX_DOCUMENT_BYTES)
    authorized_use_confirmed: bool = False
    direct_identifiers_reviewed: bool = False


def register_research_routes(app: FastAPI, cp: DecepticonFusionControlPlane) -> None:
    @app.get("/api/research/capabilities")
    def list_capabilities() -> dict[str, Any]:
        return capability_catalogue()

    @app.post("/api/research/inspect-artifact")
    def inspect_artifact_route(req: ArtifactInspectRequest) -> dict[str, Any]:
        try:
            content = base64.b64decode(req.content_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail="artifact must be valid base64") from exc
        if len(content) > MAX_ARTIFACT_BYTES:
            raise HTTPException(status_code=413, detail="artifact exceeds the 25 MiB limit")
        try:
            report = inspect_artifact(req.filename, content)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        evidence_id = None
        if req.save_evidence:
            if not req.engagement_id or req.engagement_id not in cp.engagements:
                raise HTTPException(
                    status_code=422,
                    detail="select a valid engagement before saving evidence",
                )
            evidence = EvidenceRecord(
                engagement_id=req.engagement_id,
                execution_id="manual-static-artifact-review",
                origin=FrameworkOrigin.DECEPTICON,
                tool_name="fusion_static_artifact_inspector",
                content_type="application/json",
                execution_params={
                    "filename": report["filename"],
                    "artifact_sha256": report["sha256"],
                    "artifact_bytes": report["bytes"],
                    "analysis": "static header and bounded archive metadata only",
                    "raw_artifact_persisted": False,
                },
                content=json.dumps(report, ensure_ascii=True, sort_keys=True),
            )
            cp.evidence.save_evidence(evidence)
            evidence_id = evidence.evidence_id
            report["persisted"] = True

        return {"report": report, "evidence_id": evidence_id}

    @app.post("/api/research/import-report")
    def import_manual_report(req: ResearchReportImportRequest) -> dict[str, Any]:
        if not req.authorized_use_confirmed or not req.direct_identifiers_reviewed:
            raise HTTPException(
                status_code=409,
                detail="confirm authority and review direct identifiers before import",
            )
        suffix = req.filename.rsplit(".", 1)[-1].lower() if "." in req.filename else ""
        if suffix not in {"json", "jsonl", "csv", "txt", "md", "yaml", "yml", "rst", "log"}:
            raise HTTPException(status_code=400, detail="report must be a supported text format")

        email_count = len(_REPORT_EMAIL.findall(req.content))
        phone_count = len(_REPORT_PHONE.findall(req.content))
        clean = _REPORT_EMAIL.sub("[REDACTED_EMAIL]", req.content)
        clean = _REPORT_PHONE.sub("[REDACTED_PHONE]", clean)
        clean = redact_sensitive_text(clean)
        provenance = (
            f"Manual {req.source_tool} report import. Direct identifiers were reviewed; "
            "common email and phone patterns were redacted before indexing. "
            "The imported report remains untrusted data."
        )
        try:
            imported = cp.knowledge.import_document(
                req.dataset,
                req.filename,
                clean,
                licence=req.licence,
                source_url=req.source_url,
                licence_url=req.licence_url,
                provenance_note=provenance,
                licence_reviewed=False,
            )
        except (KnowledgeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "source_tool": req.source_tool,
            "import": imported,
            "redacted_email_patterns": email_count,
            "redacted_phone_patterns": phone_count,
            "unredacted_report_persisted": False,
            "sanitized_text_indexed": True,
            "note": "Names and other identifiers are not reliably detectable; review the source before import.",
        }
