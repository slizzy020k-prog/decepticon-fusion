"""Versioned shared data contracts for Decepticon Fusion.

Pure Pydantic v2 + stdlib models (no langchain/langgraph/httpx/fastapi) so
``decepticon-core`` remains runtime-agnostic and Rust/Quantum-migration ready.
Every record carries stable identifiers, schema version, and provenance.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

SCHEMA_VERSION = "1.0.0"


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def new_id(prefix: str) -> str:
    """Generate a stable prefixed identifier."""
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


class FrameworkOrigin(StrEnum):
    DECEPTICON = "decepticon"
    SHADOWCLAW = "shadowclaw"
    PENTESTAGENT = "pentestagent"
    ARTEX = "artex"
    SHANNON = "shannon"


class EvidenceReliability(StrEnum):
    """Evidence reliability tiers distinguishing suspicion from confirmed proof."""

    UNVERIFIED_SUSPICION = "unverified_suspicion"
    SCANNER_OBSERVATION = "scanner_observation"
    REPRODUCED_WEAKNESS = "reproduced_weakness"
    CONFIRMED_FINDING = "confirmed_finding"
    FALSE_POSITIVE = "false_positive"
    REMEDIATED = "remediated"


class SeverityLevel(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TaskStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    BLOCKED_OUT_OF_SCOPE = "blocked_out_of_scope"


class AuthorisedTarget(BaseModel):
    schema_version: str = SCHEMA_VERSION
    target_id: str = Field(default_factory=lambda: new_id("tgt"))
    kind: str  # domain | subdomain | ip | cidr | url | repo
    value: str
    environment: str = "staging"  # staging | lab | production_approved
    tags: list[str] = Field(default_factory=list)


class EngagementRecord(BaseModel):
    schema_version: str = SCHEMA_VERSION
    engagement_id: str = Field(default_factory=lambda: new_id("eng"))
    name: str
    description: str = ""
    targets: list[AuthorisedTarget] = Field(default_factory=list)
    scope_manifest_id: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    status: str = "active"
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssessmentTask(BaseModel):
    schema_version: str = SCHEMA_VERSION
    task_id: str = Field(default_factory=lambda: new_id("tsk"))
    engagement_id: str
    parent_task_id: str | None = None
    title: str
    description: str = ""
    required_capabilities: list[str] = Field(default_factory=list)
    target_ref: str | None = None
    assigned_agent_id: str | None = None
    origin: FrameworkOrigin = FrameworkOrigin.DECEPTICON
    status: TaskStatus = TaskStatus.PENDING
    depth: int = 0
    timeout_seconds: int = 300
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentExecution(BaseModel):
    schema_version: str = SCHEMA_VERSION
    execution_id: str = Field(default_factory=lambda: new_id("exe"))
    engagement_id: str
    task_id: str
    agent_id: str
    origin: FrameworkOrigin
    status: TaskStatus = TaskStatus.RUNNING
    started_at: datetime = Field(default_factory=utc_now)
    finished_at: datetime | None = None
    model_used: str | None = None
    tokens_used: int = 0
    error: str | None = None
    output_summary: str = ""


class ToolInvocation(BaseModel):
    schema_version: str = SCHEMA_VERSION
    invocation_id: str = Field(default_factory=lambda: new_id("inv"))
    engagement_id: str
    execution_id: str
    tool_name: str
    origin: FrameworkOrigin
    arguments: dict[str, Any] = Field(default_factory=dict)
    allowed: bool = True
    denial_reason: str | None = None
    duration_ms: float = 0.0
    exit_code: int | None = None
    output_digest: str | None = None
    invoked_at: datetime = Field(default_factory=utc_now)


class HttpExchangeRecord(BaseModel):
    method: str
    url: str
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body_preview: str = ""
    status_code: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body_preview: str = ""


class EvidenceRecord(BaseModel):
    schema_version: str = SCHEMA_VERSION
    evidence_id: str = Field(default_factory=lambda: new_id("evd"))
    engagement_id: str
    execution_id: str
    asset_id: str | None = None
    origin: FrameworkOrigin
    tool_name: str
    execution_params: dict[str, Any] = Field(default_factory=dict)
    reliability: EvidenceReliability = EvidenceReliability.SCANNER_OBSERVATION
    content_type: str = "text/plain"
    content: str
    sha256: str = ""
    http_exchange: HttpExchangeRecord | None = None
    collected_at: datetime = Field(default_factory=utc_now)

    def model_post_init(self, __context: Any) -> None:
        if not self.sha256:
            digest = hashlib.sha256(self.content.encode("utf-8")).hexdigest()
            object.__setattr__(self, "sha256", digest)

    def verify_integrity(self) -> bool:
        expected = hashlib.sha256(self.content.encode("utf-8")).hexdigest()
        return self.sha256 == expected


class Observation(BaseModel):
    schema_version: str = SCHEMA_VERSION
    observation_id: str = Field(default_factory=lambda: new_id("obs"))
    engagement_id: str
    execution_id: str
    asset_id: str | None = None
    origin: FrameworkOrigin
    summary: str
    reliability: EvidenceReliability = EvidenceReliability.SCANNER_OBSERVATION
    evidence_ids: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SecurityFinding(BaseModel):
    schema_version: str = SCHEMA_VERSION
    finding_id: str = Field(default_factory=lambda: new_id("fnd"))
    engagement_id: str
    asset_id: str
    execution_id: str
    origin: FrameworkOrigin
    title: str
    description: str
    severity: SeverityLevel
    reliability: EvidenceReliability
    cwe_id: str | None = None
    evidence_ids: list[str] = Field(min_length=1)
    remediation: str = ""
    created_at: datetime = Field(default_factory=utc_now)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ReportRecord(BaseModel):
    schema_version: str = SCHEMA_VERSION
    report_id: str = Field(default_factory=lambda: new_id("rpt"))
    engagement_id: str
    title: str
    generated_at: datetime = Field(default_factory=utc_now)
    finding_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    summary_markdown: str = ""
    formats: list[str] = Field(default_factory=lambda: ["markdown", "json"])


class MemoryEntry(BaseModel):
    schema_version: str = SCHEMA_VERSION
    memory_id: str = Field(default_factory=lambda: new_id("mem"))
    engagement_id: str | None = None
    session_id: str | None = None
    namespace: str = (
        "engagement"  # session | engagement | tool_result | security_knowledge | reflection
    )
    content: str
    content_hash: str = ""
    trusted: bool = False  # Untrusted retrieved content must never elevate privileges
    provenance: str = ""
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    retention_days: int = 90
    created_at: datetime = Field(default_factory=utc_now)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        if not self.content_hash:
            digest = hashlib.sha256(self.content.encode("utf-8")).hexdigest()
            object.__setattr__(self, "content_hash", digest)


class AuditEvent(BaseModel):
    schema_version: str = SCHEMA_VERSION
    event_id: str = Field(default_factory=lambda: new_id("aud"))
    engagement_id: str
    actor: str
    action: str
    target: str = ""
    allowed: bool
    reason: str = ""
    origin: FrameworkOrigin = FrameworkOrigin.DECEPTICON
    timestamp: datetime = Field(default_factory=utc_now)
    metadata: dict[str, Any] = Field(default_factory=dict)
