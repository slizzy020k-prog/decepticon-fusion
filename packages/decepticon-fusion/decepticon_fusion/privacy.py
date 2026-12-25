"""Privacy-first inference modes, data classification, redaction, and egress policy.

Enforces LOCAL_ONLY, HYBRID, and CLOUD policies across model requests,
MCP servers, embeddings, telemetry, crash reporting, and remote storage.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from decepticon_core.fusion.contracts import new_id, utc_now


class PrivacyMode(StrEnum):
    LOCAL_ONLY = "local_only"
    HYBRID = "hybrid"
    CLOUD = "cloud"


class DataClassification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    SENSITIVE = "sensitive"
    RESTRICTED = "restricted"


class EgressCategory(StrEnum):
    MODEL_REQUEST = "model_request"
    MCP_SERVER = "mcp_server"
    EMBEDDING = "embedding"
    TELEMETRY = "telemetry"
    CRASH_REPORT = "crash_report"
    REMOTE_STORAGE = "remote_storage"
    INTEGRATION = "integration"


_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"sk-[A-Za-z0-9_\-]{16,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{20,}"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\._\-]{12,}"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(password|passwd|secret|api_key)\s*[:=]\s*[^\s,;\"']+"), r"\1=[REDACTED]"),
)


def redact_sensitive_text(text: str) -> str:
    """Redact common credentials/tokens before external transmission or logging."""
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def is_local_destination(url_or_host: str) -> bool:
    """Return True only when the destination resolves to loopback/localhost."""
    if not url_or_host:
        return False
    parsed = urlparse(url_or_host if "://" in url_or_host else f"http://{url_or_host}")
    host = (parsed.hostname or "").strip().lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback
    except ValueError:
        return False


class EgressDecision(BaseModel):
    allowed: bool
    reason: str
    requires_approval: bool = False
    redacted: bool = False


class EgressAuditEntry(BaseModel):
    audit_id: str = Field(default_factory=lambda: new_id("egr"))
    timestamp: datetime = Field(default_factory=utc_now)
    privacy_mode: PrivacyMode
    category: EgressCategory
    destination: str
    data_classification: DataClassification
    allowed: bool
    reason: str
    bytes_estimate: int = 0
    provider_retention_note: str = ""


class EgressPolicyEngine:
    """Evaluates and audits all outbound data flows according to PrivacyMode."""

    def __init__(
        self,
        *,
        mode: PrivacyMode = PrivacyMode.LOCAL_ONLY,
        allow_telemetry: bool = False,
        allow_crash_reporting: bool = False,
        approved_external_destinations: list[str] | None = None,
        redact_in_hybrid: bool = True,
    ) -> None:
        self.mode = mode
        self.allow_telemetry = allow_telemetry
        self.allow_crash_reporting = allow_crash_reporting
        self.approved_external_destinations: set[str] = set(approved_external_destinations or [])
        self.redact_in_hybrid = redact_in_hybrid
        self.audit_log: list[EgressAuditEntry] = []

    def evaluate(
        self,
        *,
        category: EgressCategory,
        destination: str,
        classification: DataClassification = DataClassification.INTERNAL,
        bytes_estimate: int = 0,
        explicit_approval: bool = False,
        retention_note: str = "",
    ) -> EgressDecision:
        local = is_local_destination(destination)

        if category in {EgressCategory.TELEMETRY, EgressCategory.CRASH_REPORT} and not local:
            if self.mode == PrivacyMode.LOCAL_ONLY or (
                category == EgressCategory.TELEMETRY and not self.allow_telemetry
            ) or (
                category == EgressCategory.CRASH_REPORT and not self.allow_crash_reporting
            ):
                return self._record(
                    category,
                    destination,
                    classification,
                    allowed=False,
                    reason=f"{category.value} disabled by privacy policy",
                    bytes_estimate=bytes_estimate,
                    retention_note=retention_note,
                )

        if local:
            return self._record(
                category,
                destination,
                classification,
                allowed=True,
                reason="loopback/local destination permitted",
                bytes_estimate=bytes_estimate,
                retention_note="local-only",
            )

        if self.mode == PrivacyMode.LOCAL_ONLY:
            return self._record(
                category,
                destination,
                classification,
                allowed=False,
                reason="LOCAL_ONLY mode blocks all external destinations",
                bytes_estimate=bytes_estimate,
                retention_note=retention_note,
            )

        if self.mode == PrivacyMode.HYBRID:
            if classification in {DataClassification.SENSITIVE, DataClassification.RESTRICTED} and not explicit_approval:
                return self._record(
                    category,
                    destination,
                    classification,
                    allowed=False,
                    reason=f"HYBRID mode requires explicit approval for {classification.value} data",
                    requires_approval=True,
                    bytes_estimate=bytes_estimate,
                    retention_note=retention_note,
                )
            if self.approved_external_destinations and not any(
                destination.startswith(p) for p in self.approved_external_destinations
            ):
                return self._record(
                    category,
                    destination,
                    classification,
                    allowed=False,
                    reason="external destination not in approved_external_destinations",
                    bytes_estimate=bytes_estimate,
                    retention_note=retention_note,
                )
            return self._record(
                category,
                destination,
                classification,
                allowed=True,
                reason="HYBRID mode external egress approved",
                redacted=self.redact_in_hybrid,
                bytes_estimate=bytes_estimate,
                retention_note=retention_note,
            )

        # CLOUD mode
        if classification == DataClassification.RESTRICTED and not explicit_approval:
            return self._record(
                category,
                destination,
                classification,
                allowed=False,
                reason="RESTRICTED data requires explicit operator approval even in CLOUD mode",
                requires_approval=True,
                bytes_estimate=bytes_estimate,
                retention_note=retention_note,
            )
        return self._record(
            category,
            destination,
            classification,
            allowed=True,
            reason="CLOUD mode external egress permitted",
            bytes_estimate=bytes_estimate,
            retention_note=retention_note,
        )

    def prepare_payload(self, text: str, *, destination: str) -> str:
        if is_local_destination(destination):
            return text
        if self.mode == PrivacyMode.HYBRID and self.redact_in_hybrid:
            return redact_sensitive_text(text)
        return text

    def _record(
        self,
        category: EgressCategory,
        destination: str,
        classification: DataClassification,
        *,
        allowed: bool,
        reason: str,
        requires_approval: bool = False,
        redacted: bool = False,
        bytes_estimate: int = 0,
        retention_note: str = "",
    ) -> EgressDecision:
        self.audit_log.append(
            EgressAuditEntry(
                privacy_mode=self.mode,
                category=category,
                destination=destination,
                data_classification=classification,
                allowed=allowed,
                reason=reason,
                bytes_estimate=bytes_estimate,
                provider_retention_note=retention_note,
            )
        )
        return EgressDecision(
            allowed=allowed,
            reason=reason,
            requires_approval=requires_approval,
            redacted=redacted,
        )
