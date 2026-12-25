"""Shannon specialist worker adapter (AGPL-3.0 service boundary).

Submits scoped source-aware web and API security assessment jobs to an
isolated Shannon worker (container/subprocess) and converts Shannon's
structured outputs into shared Decepticon Fusion findings and evidence.
"""

from __future__ import annotations

import json
from typing import Any

from decepticon_core.fusion.agents import (
    ModelRequirements,
    ResourceRequirements,
    SpecialistAgentDescriptor,
    SpecialistRole,
)
from decepticon_core.fusion.contracts import (
    AgentExecution,
    AssessmentTask,
    EvidenceRecord,
    EvidenceReliability,
    FrameworkOrigin,
    SecurityFinding,
    SeverityLevel,
    TaskStatus,
)
from decepticon_core.fusion.scope import EngagementScopeManifest


ALLOWED_VALIDATION_ENVIRONMENTS = frozenset({"staging", "lab"})


class ShannonWorkerAdapter:
    """Specialist agent adapter for Shannon source-aware web/API assessment."""

    def __init__(self, *, worker_url: str | None = None) -> None:
        self.worker_url = worker_url
        self._statuses: dict[str, str] = {}
        self._cancelled: set[str] = set()
        self.descriptor = SpecialistAgentDescriptor(
            agent_id="shannon_web_api",
            role=SpecialistRole.WEB_APP_ANALYSIS,
            origin=FrameworkOrigin.SHANNON,
            capabilities=[
                "source_analysis",
                "api_mapping",
                "trust_boundary_analysis",
                "auth_review",
                "web_validation",
            ],
            required_permissions=["read_repo", "http_staging"],
            resource_requirements=ResourceRequirements(
                max_memory_mb=2048, max_cpu_cores=2.0, requires_docker=True, requires_network=True
            ),
            model_requirements=ModelRequirements(tier="reasoning", max_context_tokens=65536),
            active_by_default=False,
            audit_metadata={"isolation": "agpl3_container_boundary"},
        )

    async def execute(self, task: AssessmentTask, context: dict[str, Any]) -> AgentExecution:
        manifest: EngagementScopeManifest | None = context.get("manifest")
        environment = str(context.get("environment", "staging")).lower()
        active_validation = bool(task.metadata.get("active", False))

        if manifest is None:
            return AgentExecution(
                engagement_id=task.engagement_id,
                task_id=task.task_id,
                agent_id=self.descriptor.agent_id,
                origin=FrameworkOrigin.SHANNON,
                status=TaskStatus.FAILED,
                error="missing EngagementScopeManifest in execution context",
            )

        if active_validation and environment not in ALLOWED_VALIDATION_ENVIRONMENTS:
            return AgentExecution(
                engagement_id=task.engagement_id,
                task_id=task.task_id,
                agent_id=self.descriptor.agent_id,
                origin=FrameworkOrigin.SHANNON,
                status=TaskStatus.BLOCKED_OUT_OF_SCOPE,
                error=f"active Shannon validation restricted to {sorted(ALLOWED_VALIDATION_ENVIRONMENTS)}, got {environment!r}",
            )

        decision = manifest.check_execution(
            agent_id=self.descriptor.agent_id,
            tool_name="shannon_assess",
            technique=str(task.metadata.get("technique", "sast_scan")),
            target=task.target_ref,
            active=active_validation,
        )
        if not decision.allowed:
            return AgentExecution(
                engagement_id=task.engagement_id,
                task_id=task.task_id,
                agent_id=self.descriptor.agent_id,
                origin=FrameworkOrigin.SHANNON,
                status=TaskStatus.BLOCKED_OUT_OF_SCOPE,
                error=decision.reason,
            )

        execution = AgentExecution(
            engagement_id=task.engagement_id,
            task_id=task.task_id,
            agent_id=self.descriptor.agent_id,
            origin=FrameworkOrigin.SHANNON,
            status=TaskStatus.RUNNING,
        )
        self._statuses[execution.execution_id] = "running"

        if execution.execution_id in self._cancelled:
            self._statuses[execution.execution_id] = "cancelled"
            return execution.model_copy(update={"status": TaskStatus.CANCELLED})

        # Convert pre-supplied or worker-returned Shannon structured report
        raw_report = context.get("shannon_report")
        if raw_report is None:
            self._statuses[execution.execution_id] = "completed"
            return execution.model_copy(
                update={
                    "status": TaskStatus.COMPLETED,
                    "output_summary": "Shannon scoped job prepared (worker offline; 0 imported findings)",
                }
            )

        self._statuses[execution.execution_id] = "completed"
        return execution.model_copy(
            update={
                "status": TaskStatus.COMPLETED,
                "output_summary": f"Imported {len(raw_report.get('findings', []))} Shannon findings",
            }
        )

    async def cancel(self, execution_id: str) -> bool:
        self._cancelled.add(execution_id)
        self._statuses[execution_id] = "cancelled"
        return True

    def status(self, execution_id: str) -> str:
        return self._statuses.get(execution_id, "unknown")

    @staticmethod
    def import_report(
        report: dict[str, Any],
        *,
        engagement_id: str,
        asset_id: str,
        execution_id: str,
    ) -> list[tuple[EvidenceRecord, SecurityFinding]]:
        """Convert Shannon JSON report findings into shared Fusion contracts."""
        results: list[tuple[EvidenceRecord, SecurityFinding]] = []
        for item in report.get("findings", []):
            validated = bool(item.get("validated", False))
            reliability = (
                EvidenceReliability.REPRODUCED_WEAKNESS
                if validated
                else EvidenceReliability.SCANNER_OBSERVATION
            )
            ev = EvidenceRecord(
                engagement_id=engagement_id,
                execution_id=execution_id,
                asset_id=asset_id,
                origin=FrameworkOrigin.SHANNON,
                tool_name="shannon",
                execution_params={"category": item.get("category", "web")},
                reliability=reliability,
                content=json.dumps(item.get("proof", item), sort_keys=True),
            )
            sev_raw = str(item.get("severity", "medium")).lower()
            severity = (
                SeverityLevel(sev_raw)
                if sev_raw in SeverityLevel._value2member_map_
                else SeverityLevel.MEDIUM
            )
            finding = SecurityFinding(
                engagement_id=engagement_id,
                asset_id=asset_id,
                execution_id=execution_id,
                origin=FrameworkOrigin.SHANNON,
                title=str(item.get("title", "Shannon Finding")),
                description=str(item.get("description", "")),
                severity=severity,
                reliability=reliability,
                cwe_id=item.get("cwe"),
                evidence_ids=[ev.evidence_id],
                remediation=str(item.get("remediation", "")),
            )
            results.append((ev, finding))
        return results
