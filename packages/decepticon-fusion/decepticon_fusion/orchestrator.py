"""Authoritative Decepticon Fusion Control Plane.

Single orchestration layer owning engagements, scope enforcement, capability
selection, MCP tool catalogue, memory, reflection, evidence, audit log, and
reporting.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from decepticon_core.fusion.agents import CapabilityAgentRegistry, SpecialistAgentProtocol
from decepticon_core.fusion.catalog import CanonicalToolCatalogue
from decepticon_core.fusion.contracts import (
    AgentExecution,
    AssessmentTask,
    AuditEvent,
    EngagementRecord,
    FrameworkOrigin,
    ReportRecord,
    TaskStatus,
)
from decepticon_core.fusion.graphs import AssetExplorationGraph
from decepticon_core.fusion.scope import EngagementScopeManifest
from decepticon_fusion.artex_adapter import FusionEvidenceStore
from decepticon_fusion.memory import FusionMemoryStore
from decepticon_fusion.model_routing import FusionModelRouter
from decepticon_fusion.pentestagent_adapter import ControlledWorkerPool
from decepticon_fusion.recovery import AdaptiveRecoveryEngine
from decepticon_fusion.reflection import ReflectionEngine


class DecepticonFusionControlPlane:
    """Single authoritative orchestrator for Decepticon Fusion."""

    def __init__(self, workspace_dir: str | Path) -> None:
        self.workspace_dir = Path(workspace_dir)
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.agents = CapabilityAgentRegistry()
        self.catalogue = CanonicalToolCatalogue()
        self.memory = FusionMemoryStore(self.workspace_dir / "memory.db")
        self.reflection = ReflectionEngine(self.memory)
        self.recovery = AdaptiveRecoveryEngine(self.catalogue)
        self.evidence = FusionEvidenceStore(self.workspace_dir / "evidence")
        self.model_router = FusionModelRouter()
        self.worker_pool = ControlledWorkerPool()
        self.engagements: dict[str, EngagementRecord] = {}
        self.manifests: dict[str, EngagementScopeManifest] = {}
        self.graphs: dict[str, AssetExplorationGraph] = {}
        self.audit_log: list[AuditEvent] = []

    def create_engagement(
        self,
        *,
        name: str,
        authorised_targets: list[str],
        excluded_targets: list[str] | None = None,
        active_capabilities_enabled: bool = False,
    ) -> tuple[EngagementRecord, EngagementScopeManifest]:
        eng = EngagementRecord(name=name)
        manifest = EngagementScopeManifest(
            engagement_id=eng.engagement_id,
            authorised_targets=authorised_targets,
            excluded_targets=excluded_targets or [],
            active_capabilities_enabled=active_capabilities_enabled,
        )
        eng.scope_manifest_id = manifest.manifest_id
        self.engagements[eng.engagement_id] = eng
        self.manifests[eng.engagement_id] = manifest
        self.graphs[eng.engagement_id] = AssetExplorationGraph(engagement_id=eng.engagement_id)
        self.audit_log.append(
            AuditEvent(
                engagement_id=eng.engagement_id,
                actor="operator",
                action="create_engagement",
                target=",".join(authorised_targets),
                allowed=True,
                reason="engagement created with fail-closed manifest",
            )
        )
        return eng, manifest

    def register_agent(self, agent: SpecialistAgentProtocol) -> None:
        self.agents.register(agent)

    async def dispatch_task(
        self,
        task: AssessmentTask,
        *,
        context: dict[str, Any] | None = None,
    ) -> AgentExecution:
        manifest = self.manifests.get(task.engagement_id)
        if manifest is None:
            return AgentExecution(
                engagement_id=task.engagement_id,
                task_id=task.task_id,
                agent_id="unassigned",
                origin=FrameworkOrigin.DECEPTICON,
                status=TaskStatus.BLOCKED_OUT_OF_SCOPE,
                error="engagement has no scope manifest",
            )

        candidates = self.agents.select_for_capabilities(
            task.required_capabilities,
            allowed_agents=manifest.allowed_agents or None,
        )
        if not candidates:
            return AgentExecution(
                engagement_id=task.engagement_id,
                task_id=task.task_id,
                agent_id="unassigned",
                origin=FrameworkOrigin.DECEPTICON,
                status=TaskStatus.FAILED,
                error=f"no authorised agent matches capabilities {task.required_capabilities}",
            )

        chosen = candidates[0]
        ctx = dict(context or {})
        ctx["manifest"] = manifest
        execution = await chosen.execute(task, ctx)
        self.audit_log.append(
            AuditEvent(
                engagement_id=task.engagement_id,
                actor=chosen.descriptor.agent_id,
                action="dispatch_task",
                target=task.target_ref or "",
                allowed=execution.status != TaskStatus.BLOCKED_OUT_OF_SCOPE,
                reason=execution.error or execution.output_summary,
                origin=chosen.descriptor.origin,
            )
        )
        return execution

    def emergency_stop(self, engagement_id: str) -> int:
        manifest = self.manifests.get(engagement_id)
        if manifest is not None:
            manifest.emergency_stop = True
        cancelled = self.worker_pool.cancel_all()
        self.audit_log.append(
            AuditEvent(
                engagement_id=engagement_id,
                actor="operator",
                action="emergency_stop",
                allowed=True,
                reason=f"emergency stop triggered; cancelled {cancelled} tasks",
            )
        )
        return cancelled

    def generate_report(self, engagement_id: str) -> ReportRecord:
        findings = self.evidence.list_findings(engagement_id)
        ev_ids = sorted({eid for f in findings for eid in f.evidence_ids})
        lines = [f"# Decepticon Engagement Report ({engagement_id})", "", f"Total findings: {len(findings)}", ""]
        for f in findings:
            lines.append(
                f"- **[{f.severity.value.upper()}]** {f.title} "
                f"(reliability: `{f.reliability.value}`, origin: `{f.origin.value}`, evidence: `{','.join(f.evidence_ids)}`)"
            )
        return ReportRecord(
            engagement_id=engagement_id,
            title=f"Decepticon Report — {engagement_id}",
            finding_ids=[f.finding_id for f in findings],
            evidence_ids=ev_ids,
            summary_markdown="\n".join(lines),
        )

    def close(self) -> None:
        self.memory.close()
        self.evidence.close()
