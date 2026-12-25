"""Engagement-scope manifest and fail-closed authorization enforcement.

Integrates with ``decepticon_core.types.roe.MachineEnforcement`` so every
specialist agent (Decepticon, ShadowClaw, PentestAgent, ARTEX, Shannon)
inherits the same non-bypassable pre-execution scope, rate, window, and
technique constraints.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from decepticon_core.fusion.contracts import SCHEMA_VERSION, new_id
from decepticon_core.types.roe import MachineEnforcement, evaluate_command, evaluate_target


# High-impact operations kept outside automatic execution paths (Section 6).
PROHIBITED_AUTO_TECHNIQUES: frozenset[str] = frozenset(
    {
        "destructive_change",
        "persistent_access",
        "credential_harvesting",
        "phishing_delivery",
        "evasion",
        "log_tampering",
        "evidence_scrubbing",
        "concealment",
    }
)


class ScopeDecision(BaseModel):
    allowed: bool
    reason: str
    requires_approval: bool = False


class EngagementScopeManifest(BaseModel):
    """Authorised engagement scope manifest inherited by all specialist agents."""

    schema_version: str = SCHEMA_VERSION
    manifest_id: str = Field(default_factory=lambda: new_id("scp"))
    engagement_id: str
    authorised_targets: list[str] = Field(default_factory=list)
    excluded_targets: list[str] = Field(default_factory=list)
    permitted_techniques: list[str] = Field(default_factory=list)
    allowed_agents: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    required_approvals: list[str] = Field(default_factory=list)
    rate_limit_rps: float = Field(default=5.0, gt=0.0)
    max_concurrent_workers: int = Field(default=4, ge=1)
    token_budget: int = Field(default=250_000, ge=1000)
    time_budget_seconds: int = Field(default=3600, ge=1)
    audit_retention_days: int = Field(default=365, ge=1)
    authorized_windows: list[tuple[datetime, datetime]] = Field(default_factory=list)
    blackout_windows: list[tuple[datetime, datetime]] = Field(default_factory=list)
    # Fail-closed default: newly integrated active capabilities are disabled
    # until explicitly enabled by operator configuration.
    active_capabilities_enabled: bool = False
    emergency_stop: bool = False

    def to_machine_enforcement(self) -> MachineEnforcement:
        return MachineEnforcement.from_dict(
            {
                "in_scope": list(self.authorised_targets),
                "out_of_scope": list(self.excluded_targets),
                "max_concurrent_connections": self.max_concurrent_workers,
                "min_inter_request_delay_ms": max(1, int(1000.0 / self.rate_limit_rps)),
                "authorized_windows": [
                    [start.isoformat(), end.isoformat()]
                    for start, end in self.authorized_windows
                ],
                "blackout_windows": [
                    [start.isoformat(), end.isoformat()]
                    for start, end in self.blackout_windows
                ],
            }
        )

    def check_target(self, target: str, *, now: datetime | None = None) -> ScopeDecision:
        if self.emergency_stop:
            return ScopeDecision(allowed=False, reason="emergency stop is active")
        if not self.authorised_targets:
            return ScopeDecision(allowed=False, reason="no authorised targets configured")
        if not self._within_windows(now or datetime.now(timezone.utc)):
            return ScopeDecision(allowed=False, reason="outside authorised testing window")
        roe = self.to_machine_enforcement()
        verdict: Any = evaluate_target(target, roe)
        if not verdict.allow:
            return ScopeDecision(
                allowed=False,
                reason=verdict.reason_detail or verdict.reason_code or "target out of scope",
            )
        return ScopeDecision(allowed=True, reason="target in scope")

    def check_command(self, command: str) -> ScopeDecision:
        if self.emergency_stop:
            return ScopeDecision(allowed=False, reason="emergency stop is active")
        roe = self.to_machine_enforcement()
        verdict: Any = evaluate_command(command, roe)
        if not verdict.allow:
            return ScopeDecision(
                allowed=False,
                reason=verdict.reason_detail or verdict.reason_code or "command blocked by RoE",
            )
        return ScopeDecision(allowed=True, reason="command permitted")

    def check_execution(
        self,
        *,
        agent_id: str,
        tool_name: str,
        technique: str | None = None,
        target: str | None = None,
        active: bool = False,
        now: datetime | None = None,
    ) -> ScopeDecision:
        if self.emergency_stop:
            return ScopeDecision(allowed=False, reason="emergency stop is active")
        if active and not self.active_capabilities_enabled:
            return ScopeDecision(
                allowed=False,
                reason="active capabilities are disabled by default in manifest",
            )
        if self.allowed_agents and agent_id not in self.allowed_agents:
            return ScopeDecision(allowed=False, reason=f"agent {agent_id!r} not in allowed_agents")
        if self.allowed_tools and tool_name not in self.allowed_tools:
            return ScopeDecision(allowed=False, reason=f"tool {tool_name!r} not in allowed_tools")
        if technique:
            norm = technique.strip().lower()
            if norm in PROHIBITED_AUTO_TECHNIQUES:
                return ScopeDecision(
                    allowed=False,
                    reason=f"technique {norm!r} is prohibited in automatic execution",
                )
            if self.permitted_techniques and norm not in self.permitted_techniques:
                return ScopeDecision(
                    allowed=False,
                    reason=f"technique {norm!r} not in permitted_techniques",
                )
        if target:
            t_dec = self.check_target(target, now=now)
            if not t_dec.allowed:
                return t_dec
        requires_approval = bool(technique and technique in self.required_approvals)
        return ScopeDecision(
            allowed=True,
            reason="execution authorised",
            requires_approval=requires_approval,
        )

    def _within_windows(self, now: datetime) -> bool:
        for start, end in self.blackout_windows:
            if start <= now <= end:
                return False
        if not self.authorized_windows:
            return True
        return any(start <= now <= end for start, end in self.authorized_windows)
