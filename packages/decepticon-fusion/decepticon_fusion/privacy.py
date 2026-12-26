"""Privacy-first inference modes, data classification, redaction, and egress policy.

Enforces LOCAL_ONLY, HYBRID, and CLOUD policies across model requests,
MCP servers, embeddings, telemetry, crash reporting, and remote storage.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from enum import StrEnum
from typing import Callable
from urllib.parse import urlsplit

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
    (
        re.compile(
            r"""(?i)(password|passwd|secret|api[_-]?key)["']?\s*[:=]\s*"""
            r"""(?:"[^"\n]*"|'[^'\n]*'|[^\s,;"']+)"""
        ),
        r"\1=[REDACTED]",
    ),
)


def redact_sensitive_text(text: str) -> str:
    """Redact common credentials/tokens before external transmission or logging."""
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def normalize_http_origin(url_or_host: str) -> tuple[str, str, int] | None:
    """Parse an HTTP(S) destination into a credential-free, comparable origin."""
    if not url_or_host or url_or_host != url_or_host.strip():
        return None
    if any(ord(char) < 33 or ord(char) == 127 for char in url_or_host):
        return None

    candidate = url_or_host if "://" in url_or_host else f"http://{url_or_host}"
    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None

    if (
        scheme not in {"http", "https"}
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or "%" in host
    ):
        return None

    try:
        host = ipaddress.ip_address(host).compressed
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None

    if port is None:
        port = 443 if scheme == "https" else 80
    if not 1 <= port <= 65535:
        return None
    return scheme, host, port


def _audit_destination(destination: str) -> str:
    return canonical_http_origin(destination) or "[invalid-destination]"


def canonical_http_origin(destination: str) -> str | None:
    origin = normalize_http_origin(destination)
    if origin is None:
        return None
    scheme, host, port = origin
    host_text = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    suffix = "" if port == default_port else f":{port}"
    return f"{scheme}://{host_text}{suffix}"


def is_local_destination(url_or_host: str) -> bool:
    """Return True only for HTTP(S) localhost or literal loopback destinations."""
    origin = normalize_http_origin(url_or_host)
    if origin is None:
        return False
    _, host, _ = origin
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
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
        audit_sink: Callable[[EgressAuditEntry], None] | None = None,
    ) -> None:
        self.mode = mode
        self.allow_telemetry = allow_telemetry
        self.allow_crash_reporting = allow_crash_reporting
        self.approved_external_destinations: set[tuple[str, str, int]] = set()
        for destination in approved_external_destinations or []:
            origin = normalize_http_origin(destination)
            if origin is None or origin[0] != "https" or is_local_destination(destination):
                raise ValueError(f"invalid external HTTPS destination: {destination!r}")
            self.approved_external_destinations.add(origin)
        self.redact_in_hybrid = redact_in_hybrid
        self.audit_log: list[EgressAuditEntry] = []
        self._audit_sink = audit_sink

    def set_audit_sink(self, audit_sink: Callable[[EgressAuditEntry], None] | None) -> None:
        """Attach durable audit persistence after the owner initializes its storage."""
        self._audit_sink = audit_sink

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
        destination_origin = normalize_http_origin(destination)
        if destination_origin is None:
            return self._record(
                category,
                destination,
                classification,
                allowed=False,
                reason="destination must be a valid HTTP(S) URL without embedded credentials",
                bytes_estimate=bytes_estimate,
                retention_note=retention_note,
            )

        local = is_local_destination(destination)
        if not local and destination_origin[0] != "https":
            return self._record(
                category,
                destination,
                classification,
                allowed=False,
                reason="external egress requires HTTPS",
                bytes_estimate=bytes_estimate,
                retention_note=retention_note,
            )

        if category in {EgressCategory.TELEMETRY, EgressCategory.CRASH_REPORT} and not local:
            if (
                self.mode == PrivacyMode.LOCAL_ONLY
                or (category == EgressCategory.TELEMETRY and not self.allow_telemetry)
                or (category == EgressCategory.CRASH_REPORT and not self.allow_crash_reporting)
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
            if (
                classification in {DataClassification.SENSITIVE, DataClassification.RESTRICTED}
                and not explicit_approval
            ):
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
            if destination_origin not in self.approved_external_destinations:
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
        entry = EgressAuditEntry(
            privacy_mode=self.mode,
            category=category,
            destination=_audit_destination(destination),
            data_classification=classification,
            allowed=allowed,
            reason=reason,
            bytes_estimate=max(0, bytes_estimate),
            provider_retention_note=retention_note,
        )
        self.audit_log.append(entry)
        if self._audit_sink is not None:
            try:
                self._audit_sink(entry)
            except Exception as exc:
                raise RuntimeError(
                    "egress audit could not be persisted; refusing the destination"
                ) from exc
        return EgressDecision(
            allowed=allowed,
            reason=reason,
            requires_approval=requires_approval,
            redacted=redacted,
        )

    def approve_external_destination(self, destination: str) -> str:
        """Add one explicit HTTPS origin to the HYBRID allowlist."""
        origin = normalize_http_origin(destination)
        if origin is None or origin[0] != "https" or is_local_destination(destination):
            raise ValueError("approval requires a valid non-loopback HTTPS destination")
        self.approved_external_destinations.add(origin)
        return canonical_http_origin(destination) or ""

    def revoke_external_destination(self, destination: str) -> bool:
        """Remove one HTTP(S) origin from the HYBRID allowlist."""
        origin = normalize_http_origin(destination)
        if origin is None:
            raise ValueError("destination must be a valid HTTP(S) origin")
        if origin not in self.approved_external_destinations:
            return False
        self.approved_external_destinations.remove(origin)
        return True

    def list_approved_external_destinations(self) -> list[str]:
        """Return canonical origins without paths, queries, or credentials."""
        formatted: list[str] = []
        for scheme, host, port in sorted(self.approved_external_destinations):
            host_text = f"[{host}]" if ":" in host else host
            default_port = 443 if scheme == "https" else 80
            suffix = "" if port == default_port else f":{port}"
            formatted.append(f"{scheme}://{host_text}{suffix}")
        return formatted
