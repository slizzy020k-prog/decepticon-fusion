"""Contract and unit tests for decepticon_core.fusion."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from decepticon_core.fusion import (
    PROHIBITED_AUTO_TECHNIQUES,
    AgentExecution,
    AssessmentTask,
    AssetEdge,
    AssetExplorationGraph,
    AssetKind,
    AssetNode,
    CanonicalToolCatalogue,
    CapabilityAgentRegistry,
    EngagementRecord,
    EngagementScopeManifest,
    EvidenceRecord,
    EvidenceReliability,
    ExplorationNode,
    ExplorationStatus,
    FrameworkOrigin,
    HttpExchangeRecord,
    MCPServerDescriptor,
    MemoryEntry,
    SecurityFinding,
    SeverityLevel,
    SpecialistAgentDescriptor,
    SpecialistRole,
    TaskStatus,
    ToolDescriptor,
)


def test_evidence_integrity_and_finding_linkage() -> None:
    eng = EngagementRecord(name="staging-audit")
    ev = EvidenceRecord(
        engagement_id=eng.engagement_id,
        execution_id="exe_1",
        asset_id="ast_1",
        origin=FrameworkOrigin.ARTEX,
        tool_name="http_probe",
        reliability=EvidenceReliability.REPRODUCED_WEAKNESS,
        content="HTTP/1.1 200 OK\nX-Test: 1",
        http_exchange=HttpExchangeRecord(
            method="GET", url="https://staging.example.com/health", status_code=200
        ),
    )
    assert ev.verify_integrity() is True
    tampered = ev.model_copy(update={"content": "HTTP/1.1 500 ERR"})
    assert tampered.verify_integrity() is False

    finding = SecurityFinding(
        engagement_id=eng.engagement_id,
        asset_id="ast_1",
        execution_id="exe_1",
        origin=FrameworkOrigin.SHANNON,
        title="Missing Auth Check on Staging Endpoint",
        description="Endpoint returns sensitive state without bearer token",
        severity=SeverityLevel.MEDIUM,
        reliability=EvidenceReliability.CONFIRMED_FINDING,
        cwe_id="CWE-306",
        evidence_ids=[ev.evidence_id],
    )
    assert finding.evidence_ids == [ev.evidence_id]
    assert finding.schema_version == "1.0.0"


def test_scope_manifest_fail_closed_and_prohibited_techniques() -> None:
    # Empty manifest is fail-closed
    empty = EngagementScopeManifest(engagement_id="eng_1")
    assert empty.check_target("staging.example.com").allowed is False

    now = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
    manifest = EngagementScopeManifest(
        engagement_id="eng_1",
        authorised_targets=["staging.example.com", "10.10.0.0/24"],
        excluded_targets=["prod.example.com", "10.10.0.5"],
        permitted_techniques=["passive_recon", "sast_scan", "http_validation"],
        allowed_agents=["shannon_web", "artex_graph"],
        allowed_tools=["http_probe", "semgrep_scan"],
        authorized_windows=[(now - timedelta(hours=1), now + timedelta(hours=1))],
        active_capabilities_enabled=False,
    )

    assert manifest.check_target("staging.example.com", now=now).allowed is True
    assert manifest.check_target("prod.example.com", now=now).allowed is False
    assert manifest.check_target("10.10.0.5", now=now).allowed is False
    assert manifest.check_target("10.10.0.10", now=now).allowed is True
    # Outside window
    assert (
        manifest.check_target("staging.example.com", now=now + timedelta(hours=3)).allowed is False
    )

    # Active capability disabled by default
    dec_active = manifest.check_execution(
        agent_id="shannon_web",
        tool_name="http_probe",
        technique="http_validation",
        target="staging.example.com",
        active=True,
        now=now,
    )
    assert dec_active.allowed is False
    assert "disabled by default" in dec_active.reason

    # Prohibited technique always rejected even if active=True
    enabled = manifest.model_copy(update={"active_capabilities_enabled": True})
    for tech in PROHIBITED_AUTO_TECHNIQUES:
        res = enabled.check_execution(
            agent_id="shannon_web",
            tool_name="http_probe",
            technique=tech,
            target="staging.example.com",
            active=True,
            now=now,
        )
        assert res.allowed is False

    # Emergency stop blocks everything
    stopped = enabled.model_copy(update={"emergency_stop": True})
    assert stopped.check_target("staging.example.com", now=now).allowed is False


def test_capability_agent_registry_and_tool_dedup() -> None:
    class DummyAgent:
        def __init__(self, agent_id: str, caps: list[str]) -> None:
            self.descriptor = SpecialistAgentDescriptor(
                agent_id=agent_id,
                role=SpecialistRole.SOURCE_CODE_REVIEW,
                origin=FrameworkOrigin.SHANNON,
                capabilities=caps,
            )

        async def execute(self, task: AssessmentTask, context: dict[str, Any]) -> AgentExecution:
            return AgentExecution(
                engagement_id=task.engagement_id,
                task_id=task.task_id,
                agent_id=self.descriptor.agent_id,
                origin=self.descriptor.origin,
                status=TaskStatus.COMPLETED,
            )

        async def cancel(self, execution_id: str) -> bool:
            return True

        def status(self, execution_id: str) -> str:
            return "completed"

    reg = CapabilityAgentRegistry()
    reg.register(DummyAgent("shannon_sast", ["source_analysis", "api_mapping"]))
    reg.register(DummyAgent("pa_recon", ["dns_enum"]))

    matched = reg.select_for_capabilities(["source_analysis", "api_mapping"])
    assert [a.descriptor.agent_id for a in matched] == ["shannon_sast"]

    cat = CanonicalToolCatalogue()
    srv = MCPServerDescriptor(
        server_id="pentestagent-mcp",
        transport="stdio",
        command_or_url="pentestagent-mcp",
        origin=FrameworkOrigin.PENTESTAGENT,
    )
    cat.register_server(srv)
    assert (
        cat.register_tool(
            ToolDescriptor(
                canonical_name="http_probe",
                capability="web_probing",
                description="Probe HTTP endpoints",
                origin=FrameworkOrigin.DECEPTICON,
            ),
            aliases=["httpx_probe"],
        )
        is True
    )
    # Duplicate registration should deduplicate while preserving alias
    assert (
        cat.register_tool(
            ToolDescriptor(
                canonical_name="http_probe",
                capability="web_probing",
                description="Duplicate probe",
                origin=FrameworkOrigin.PENTESTAGENT,
            ),
            aliases=["pa_httpx"],
        )
        is False
    )
    resolved = cat.resolve("pa_httpx")
    assert resolved is not None
    assert resolved.origin == FrameworkOrigin.DECEPTICON


def test_asset_exploration_graph_and_memory_entry() -> None:
    graph = AssetExplorationGraph(engagement_id="eng_1")
    a1 = graph.add_asset(
        AssetNode(engagement_id="eng_1", kind=AssetKind.DOMAIN, identifier="staging.example.com")
    )
    a1_dup = graph.add_asset(
        AssetNode(engagement_id="eng_1", kind=AssetKind.DOMAIN, identifier="staging.example.com")
    )
    assert a1.asset_id == a1_dup.asset_id
    a2 = graph.add_asset(
        AssetNode(engagement_id="eng_1", kind=AssetKind.API_ENDPOINT, identifier="/api/v1/users")
    )
    graph.add_edge(
        AssetEdge(
            engagement_id="eng_1",
            source_asset_id=a1.asset_id,
            target_asset_id=a2.asset_id,
            relation="exposes",
        )
    )
    graph.add_exploration(
        ExplorationNode(
            engagement_id="eng_1",
            asset_id=a2.asset_id,
            objective="Check authz",
            test_name="idor_check",
            status=ExplorationStatus.COVERAGE_GAP,
        )
    )
    assert len(graph.coverage_gaps()) == 1

    mem = MemoryEntry(
        content="Observed 401 on /api/v1/users", trusted=False, provenance="tool:http_probe"
    )
    assert mem.trusted is False
    assert len(mem.content_hash) == 64
