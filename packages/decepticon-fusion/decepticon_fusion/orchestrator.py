"""Authoritative Decepticon Fusion Control Plane.

Single orchestration layer owning engagements, scope enforcement, capability
selection, MCP tool catalogue, memory, reflection, evidence, privacy/egress,
hardware resource governance, persistent SQLite state, audit log, and reporting.
"""

from __future__ import annotations

import sqlite3
import threading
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
from decepticon_fusion.hardware import HardwareDetector, HardwareInfo, ResourceGovernor, ResourceProfileName
from decepticon_fusion.memory import FusionMemoryStore
from decepticon_fusion.model_routing import FusionModelRouter
from decepticon_fusion.pentestagent_adapter import ControlledWorkerPool
from decepticon_fusion.privacy import EgressAuditEntry, EgressPolicyEngine, PrivacyMode
from decepticon_fusion.recovery import AdaptiveRecoveryEngine
from decepticon_fusion.reflection import ReflectionEngine
from decepticon_fusion.reporting import export_report_bundle


class DecepticonFusionControlPlane:
    """Single authoritative orchestrator for Decepticon Fusion."""

    def __init__(
        self,
        workspace_dir: str | Path,
        *,
        privacy_mode: PrivacyMode = PrivacyMode.LOCAL_ONLY,
        resource_profile: ResourceProfileName | None = None,
    ) -> None:
        self.workspace_dir = Path(workspace_dir)
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.hardware: HardwareInfo = HardwareDetector.detect(str(self.workspace_dir))
        chosen_profile = resource_profile or self.hardware.recommended_profile
        self.governor = ResourceGovernor(chosen_profile)
        self.egress = EgressPolicyEngine(mode=privacy_mode)
        self._state_lock = threading.RLock()

        self.agents = CapabilityAgentRegistry()
        self.catalogue = CanonicalToolCatalogue()
        self.memory = FusionMemoryStore(self.workspace_dir / "memory.db")
        self.reflection = ReflectionEngine(self.memory)
        self.recovery = AdaptiveRecoveryEngine(self.catalogue)
        self.evidence = FusionEvidenceStore(self.workspace_dir / "evidence")
        self.model_router = FusionModelRouter(egress=self.egress)
        self.worker_pool = ControlledWorkerPool(
            max_concurrent=self.governor.profile.max_workers,
        )

        self._state_conn = sqlite3.connect(
            str(self.workspace_dir / "control_plane.db"),
            check_same_thread=False,
        )
        self._init_state_tables()
        self.egress.set_audit_sink(self._persist_egress_audit)

        self.engagements: dict[str, EngagementRecord] = {}
        self.manifests: dict[str, EngagementScopeManifest] = {}
        self.graphs: dict[str, AssetExplorationGraph] = {}
        self.audit_log: list[AuditEvent] = []
        self._load_persisted_state()

    def _init_state_tables(self) -> None:
        self._state_conn.execute(
            "CREATE TABLE IF NOT EXISTS engagements (engagement_id TEXT PRIMARY KEY, record_json TEXT NOT NULL)"
        )
        self._state_conn.execute(
            "CREATE TABLE IF NOT EXISTS manifests (engagement_id TEXT PRIMARY KEY, manifest_json TEXT NOT NULL)"
        )
        self._state_conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL, event_json TEXT NOT NULL)"
        )
        self._state_conn.execute(
            "CREATE TABLE IF NOT EXISTS egress_audit_events (audit_id TEXT PRIMARY KEY, event_json TEXT NOT NULL)"
        )
        self._state_conn.execute(
            "CREATE TABLE IF NOT EXISTS settings (setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL)"
        )
        self._state_conn.commit()

    def _load_persisted_state(self) -> None:
        for (raw,) in self._state_conn.execute("SELECT record_json FROM engagements"):
            eng = EngagementRecord.model_validate_json(raw)
            self.engagements[eng.engagement_id] = eng
            loaded_graph = self.evidence.load_graph(eng.engagement_id)
            self.graphs[eng.engagement_id] = loaded_graph or AssetExplorationGraph(
                engagement_id=eng.engagement_id
            )
        for eng_id, raw in self._state_conn.execute("SELECT engagement_id, manifest_json FROM manifests"):
            self.manifests[eng_id] = EngagementScopeManifest.model_validate_json(raw)
        for (raw,) in self._state_conn.execute("SELECT event_json FROM audit_events"):
            self.audit_log.append(AuditEvent.model_validate_json(raw))
        for (raw,) in self._state_conn.execute(
            "SELECT event_json FROM egress_audit_events ORDER BY rowid"
        ):
            self.egress.audit_log.append(EgressAuditEntry.model_validate_json(raw))
        mode_row = self._state_conn.execute(
            "SELECT setting_value FROM settings WHERE setting_key = ?",
            ("privacy_mode",),
        ).fetchone()
        if mode_row is not None:
            self.egress.mode = PrivacyMode(mode_row[0])

    def _persist_engagement(self, eng: EngagementRecord, manifest: EngagementScopeManifest) -> None:
        with self._state_lock:
            self._state_conn.execute(
                "INSERT OR REPLACE INTO engagements (engagement_id, record_json) VALUES (?, ?)",
                (eng.engagement_id, eng.model_dump_json()),
            )
            self._state_conn.execute(
                "INSERT OR REPLACE INTO manifests (engagement_id, manifest_json) VALUES (?, ?)",
                (eng.engagement_id, manifest.model_dump_json()),
            )
            self._state_conn.commit()

    def _record_audit(self, event: AuditEvent) -> None:
        self.audit_log.append(event)
        with self._state_lock:
            self._state_conn.execute(
                "INSERT OR REPLACE INTO audit_events (event_id, engagement_id, event_json) VALUES (?, ?, ?)",
                (event.event_id, event.engagement_id, event.model_dump_json()),
            )
            self._state_conn.commit()

    def _persist_egress_audit(self, event: EgressAuditEntry) -> None:
        with self._state_lock:
            self._state_conn.execute(
                "INSERT INTO egress_audit_events (audit_id, event_json) VALUES (?, ?)",
                (event.audit_id, event.model_dump_json()),
            )
            self._state_conn.commit()

    def set_privacy_mode(self, mode: PrivacyMode) -> None:
        """Persist the operator-selected egress mode before applying it."""
        with self._state_lock:
            self._state_conn.execute(
                "INSERT OR REPLACE INTO settings (setting_key, setting_value) VALUES (?, ?)",
                ("privacy_mode", mode.value),
            )
            self._state_conn.commit()
            self.egress.mode = mode

    def create_engagement(
        self,
        *,
        name: str,
        authorised_targets: list[str],
        excluded_targets: list[str] | None = None,
        active_capabilities_enabled: bool = False,
        description: str = "",
    ) -> tuple[EngagementRecord, EngagementScopeManifest]:
        eng = EngagementRecord(name=name, description=description)
        manifest = EngagementScopeManifest(
            engagement_id=eng.engagement_id,
            authorised_targets=authorised_targets,
            excluded_targets=excluded_targets or [],
            active_capabilities_enabled=active_capabilities_enabled,
            max_concurrent_workers=self.governor.profile.max_workers,
        )
        eng.scope_manifest_id = manifest.manifest_id
        self.engagements[eng.engagement_id] = eng
        self.manifests[eng.engagement_id] = manifest
        graph = AssetExplorationGraph(engagement_id=eng.engagement_id)
        self.graphs[eng.engagement_id] = graph
        self.evidence.save_graph(graph)
        self._persist_engagement(eng, manifest)
        self._record_audit(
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

        if manifest.emergency_stop:
            return AgentExecution(
                engagement_id=task.engagement_id,
                task_id=task.task_id,
                agent_id="unassigned",
                origin=FrameworkOrigin.DECEPTICON,
                status=TaskStatus.BLOCKED_OUT_OF_SCOPE,
                error="emergency stop is active",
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
        self._record_audit(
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
            eng = self.engagements.get(engagement_id)
            if eng is not None:
                eng.status = "stopped"
                self._persist_engagement(eng, manifest)
        cancelled = self.worker_pool.cancel_all()
        self._record_audit(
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
            formats=["markdown", "json", "sarif"],
        )

    def export_reports(self, engagement_id: str) -> dict[str, str]:
        report = self.generate_report(engagement_id)
        findings = self.evidence.list_findings(engagement_id)
        ev_map = {}
        for f in findings:
            for eid in f.evidence_ids:
                rec = self.evidence.get_evidence(eid)
                if rec is not None:
                    ev_map[eid] = rec
        return export_report_bundle(report=report, findings=findings, evidence_map=ev_map)

    def close(self) -> None:
        self.memory.close()
        self.evidence.close()
        self._state_conn.close()
