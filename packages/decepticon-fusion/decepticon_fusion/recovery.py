"""Adaptive Strategy-Recovery Engine (ShadowClaw-derived).

Handles tool failures, diagnoses execution errors, avoids repeating
unsuccessful operations, selects alternative compatible tools from the
canonical catalogue, and respects retry, time, and scope budgets.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from decepticon_core.fusion.catalog import CanonicalToolCatalogue, ToolDescriptor
from decepticon_core.fusion.scope import EngagementScopeManifest


@dataclass(frozen=True)
class RecoveryDecision:
    action: str  # retry_alternative | abort_budget | abort_scope | abort_fatal
    selected_tool: str | None = None
    reason: str = ""
    error_category: str = "unknown"


@dataclass
class TaskRecoveryState:
    attempts: int = 0
    elapsed_seconds: float = 0.0
    failed_tools: set[str] = field(default_factory=set)


class AdaptiveRecoveryEngine:
    """Bounded, scope-preserving recovery for specialist tool failures."""

    def __init__(
        self,
        catalogue: CanonicalToolCatalogue,
        *,
        max_retries: int = 3,
        time_budget_seconds: float = 300.0,
    ) -> None:
        self.catalogue = catalogue
        self.max_retries = max_retries
        self.time_budget_seconds = time_budget_seconds
        self._states: dict[str, TaskRecoveryState] = {}

    @staticmethod
    def classify_error(error_message: str) -> str:
        msg = error_message.lower()
        if "scope" in msg or "forbidden" in msg or "unauthorized" in msg:
            return "scope_violation"
        if "timeout" in msg or "timed out" in msg:
            return "timeout"
        if "not found" in msg or "missing" in msg or "unavailable" in msg:
            return "tool_unavailable"
        if "rate limit" in msg or "429" in msg:
            return "rate_limit"
        return "execution_error"

    def suggest_recovery(
        self,
        *,
        task_id: str,
        agent_id: str,
        failed_tool: str,
        error_message: str,
        elapsed_seconds: float,
        manifest: EngagementScopeManifest,
        target: str | None = None,
    ) -> RecoveryDecision:
        state = self._states.setdefault(task_id, TaskRecoveryState())
        state.attempts += 1
        state.elapsed_seconds = elapsed_seconds
        state.failed_tools.add(failed_tool)

        category = self.classify_error(error_message)
        if category == "scope_violation":
            return RecoveryDecision(
                action="abort_scope",
                reason="scope violations cannot be bypassed by recovery",
                error_category=category,
            )
        if state.attempts > self.max_retries or elapsed_seconds >= self.time_budget_seconds:
            return RecoveryDecision(
                action="abort_budget",
                reason="retry or time budget exhausted",
                error_category=category,
            )

        failed_desc = self.catalogue.resolve(failed_tool)
        if failed_desc is None:
            return RecoveryDecision(
                action="abort_fatal",
                reason=f"unknown tool {failed_tool!r} has no capability metadata",
                error_category=category,
            )

        candidates: list[ToolDescriptor] = self.catalogue.search_by_capability(
            failed_desc.capability
        )
        for cand in candidates:
            if cand.canonical_name in state.failed_tools or not cand.healthy:
                continue
            scope_check = manifest.check_execution(
                agent_id=agent_id,
                tool_name=cand.canonical_name,
                target=target,
                active=cand.active,
            )
            if scope_check.allowed:
                return RecoveryDecision(
                    action="retry_alternative",
                    selected_tool=cand.canonical_name,
                    reason=f"selected scope-approved alternative for capability {failed_desc.capability!r}",
                    error_category=category,
                )

        return RecoveryDecision(
            action="abort_fatal",
            reason="no healthy, scope-approved alternative tool available",
            error_category=category,
        )
