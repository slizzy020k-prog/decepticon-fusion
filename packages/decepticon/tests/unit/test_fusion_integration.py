"""Integration and unit tests for Decepticon Fusion adapters and control plane."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path

import pytest

from decepticon_core.fusion import (
    AgentExecution,
    AssessmentTask,
    CanonicalToolCatalogue,
    EngagementScopeManifest,
    FrameworkOrigin,
    TaskStatus,
    ToolDescriptor,
    utc_now,
)
from decepticon_core.fusion.contracts import MemoryEntry
from decepticon_fusion import (
    BUILTIN_PLAYBOOKS,
    AdaptiveRecoveryEngine,
    ArtexServiceAdapter,
    ControlledWorkerPool,
    DecepticonFusionControlPlane,
    FusionMemoryStore,
    FusionModelRouter,
    ProviderProfile,
    ReflectionEngine,
    ReflectionRecord,
    ShannonWorkerAdapter,
    register_pentestagent_mcp_config,
)


def test_memory_store_dedup_search_and_retention(tmp_path: Path) -> None:
    store = FusionMemoryStore(tmp_path / "mem.db")
    try:
        e1 = MemoryEntry(
            engagement_id="eng_1",
            namespace="tool_result",
            content="Discovered open port 8443 running staging API gateway",
            trusted=False,
            provenance="tool:nmap",
        )
        saved, created = store.store(e1)
        assert created is True
        dup, created2 = store.store(e1.model_copy(update={"memory_id": "mem_other"}))
        assert created2 is False
        assert dup.memory_id == saved.memory_id

        trusted_entry = MemoryEntry(
            engagement_id="eng_1",
            namespace="security_knowledge",
            content="API gateway rate-limit configuration baseline",
            trusted=True,
            provenance="operator:roe",
            retention_days=1,
            created_at=utc_now() - timedelta(days=5),
        )
        store.store(trusted_entry)

        hits = store.search("staging API gateway", engagement_id="eng_1")
        assert len(hits) >= 1
        assert hits[0][0].trusted is False

        trusted_hits = store.search("API gateway", engagement_id="eng_1", trusted_only=True)
        assert len(trusted_hits) == 1
        assert trusted_hits[0][0].trusted is True

        pruned = store.prune_expired()
        assert pruned == 1
    finally:
        store.close()


def test_reflection_and_adaptive_recovery(tmp_path: Path) -> None:
    mem = FusionMemoryStore(tmp_path / "rfl.db")
    try:
        rfl = ReflectionEngine(mem)
        entry, created = rfl.record(
            ReflectionRecord(
                engagement_id="eng_1",
                task_id="tsk_1",
                original_objective="Map staging REST endpoints",
                selected_approach="OpenAPI + passive crawl",
                tools_used=["openapi_reader"],
                observed_outcomes=["200 OK on /openapi.json"],
                verified_facts=["14 endpoints enumerated"],
                failure_categories=[],
                lessons_learned=["Prefer /openapi.json before active fuzzing"],
            )
        )
        assert created is True
        assert entry.trusted is False
        lessons = rfl.retrieve_lessons("staging REST endpoints", engagement_id="eng_1")
        assert len(lessons) == 1
        assert lessons[0]["trusted"] is False
    finally:
        mem.close()

    cat = CanonicalToolCatalogue()
    cat.register_tool(
        ToolDescriptor(
            canonical_name="httpx_primary",
            capability="web_probing",
            description="Primary HTTP prober",
            origin=FrameworkOrigin.DECEPTICON,
        )
    )
    cat.register_tool(
        ToolDescriptor(
            canonical_name="curl_fallback",
            capability="web_probing",
            description="Fallback HTTP prober",
            origin=FrameworkOrigin.PENTESTAGENT,
        )
    )
    manifest = EngagementScopeManifest(
        engagement_id="eng_1",
        authorised_targets=["staging.example.com"],
        allowed_agents=["web_agent"],
        allowed_tools=["httpx_primary", "curl_fallback"],
    )
    rec = AdaptiveRecoveryEngine(cat, max_retries=2, time_budget_seconds=60.0)
    dec1 = rec.suggest_recovery(
        task_id="tsk_1",
        agent_id="web_agent",
        failed_tool="httpx_primary",
        error_message="connection timeout",
        elapsed_seconds=5.0,
        manifest=manifest,
        target="staging.example.com",
    )
    assert dec1.action == "retry_alternative"
    assert dec1.selected_tool == "curl_fallback"

    # Scope violation must never be bypassed by recovery
    dec_scope = rec.suggest_recovery(
        task_id="tsk_2",
        agent_id="web_agent",
        failed_tool="httpx_primary",
        error_message="target out of scope",
        elapsed_seconds=1.0,
        manifest=manifest,
        target="prod.example.com",
    )
    assert dec_scope.action == "abort_scope"


def test_model_router_profiles_and_no_silent_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    router = FusionModelRouter()
    router.register_profile(
        ProviderProfile(
            name="openai_hosted",
            kind="hosted",
            api_key_env="DECEPTICON_TEST_OPENAI_KEY",
            max_concurrent=1,
            cost_per_1k_tokens_usd=0.01,
        )
    )
    router.register_profile(
        ProviderProfile(name="local_ollama", kind="local_ollama", base_url="http://localhost:11434")
    )
    monkeypatch.delenv("DECEPTICON_TEST_OPENAI_KEY", raising=False)
    assert router.check_provider_health("openai_hosted")["healthy"] is False
    assert router.check_provider_health("local_ollama")["healthy"] is True

    monkeypatch.setenv("DECEPTICON_TEST_OPENAI_KEY", "sk-synthetic-test")
    assert router.check_provider_health("openai_hosted")["healthy"] is True
    assert router.acquire_slot("openai_hosted") is True
    assert router.acquire_slot("openai_hosted") is False  # concurrency limit = 1
    router.release_slot("openai_hosted")
    stats = router.record_usage("openai_hosted", prompt_tokens=500, completion_tokens=500)
    assert stats.estimated_cost_usd == pytest.approx(0.01)


async def test_pentestagent_mcp_playbooks_and_worker_pool() -> None:
    cat = CanonicalToolCatalogue()
    cat.register_tool(
        ToolDescriptor(
            canonical_name="dns_lookup",
            capability="asset_discovery",
            description="Existing Decepticon DNS tool",
            origin=FrameworkOrigin.DECEPTICON,
        )
    )
    summary = register_pentestagent_mcp_config(
        cat,
        {
            "mcpServers": {
                "recon": {
                    "command": "pa-recon-mcp",
                    "tools": [
                        {"name": "dns_lookup", "capability": "asset_discovery"},
                        {"name": "http_headers", "capability": "web_mapping"},
                    ],
                }
            }
        },
    )
    assert summary["servers"] == 1
    assert summary["tools_registered"] == 1
    assert summary["tools_deduplicated"] == 1

    tasks = BUILTIN_PLAYBOOKS["thp3_recon"].to_tasks("eng_1", "staging.example.com")
    assert len(tasks) == 2

    pool = ControlledWorkerPool(max_concurrent=2, max_depth=1)
    manifest = EngagementScopeManifest(
        engagement_id="eng_1", authorised_targets=["staging.example.com"]
    )

    async def ok_runner(t: AssessmentTask) -> AgentExecution:
        await asyncio.sleep(0.01)
        return AgentExecution(
            engagement_id=t.engagement_id,
            task_id=t.task_id,
            agent_id="pa_worker",
            origin=FrameworkOrigin.PENTESTAGENT,
            status=TaskStatus.COMPLETED,
        )

    # Depth exceeded -> blocked
    deep_task = tasks[0].model_copy(update={"depth": 2})
    res_deep = await pool.submit(
        task=deep_task,
        owner_agent_id="pa_worker",
        parent_capabilities={"asset_discovery"},
        manifest=manifest,
        runner=ok_runner,
    )
    assert res_deep.status == TaskStatus.FAILED
    assert "recursive spawning blocked" in (res_deep.error or "")

    # Capability inheritance violation -> blocked
    res_cap = await pool.submit(
        task=tasks[1],
        owner_agent_id="pa_worker",
        parent_capabilities={"asset_discovery"},
        manifest=manifest,
        runner=ok_runner,
    )
    assert res_cap.status == TaskStatus.FAILED
    assert "capability inheritance violation" in (res_cap.error or "")

    # Valid task -> completes
    res_ok = await pool.submit(
        task=tasks[0],
        owner_agent_id="pa_worker",
        parent_capabilities={"asset_discovery"},
        manifest=manifest,
        runner=ok_runner,
    )
    assert res_ok.status == TaskStatus.COMPLETED


async def test_artex_shannon_and_control_plane_e2e(tmp_path: Path) -> None:
    cp = DecepticonFusionControlPlane(tmp_path / "cp")
    try:
        shannon = ShannonWorkerAdapter()
        cp.register_agent(shannon)

        eng, manifest = cp.create_engagement(
            name="fusion-staging",
            authorised_targets=["staging.example.com"],
            excluded_targets=["prod.example.com"],
            active_capabilities_enabled=False,
        )

        # Active Shannon validation blocked when active_capabilities_enabled=False
        blocked_task = AssessmentTask(
            engagement_id=eng.engagement_id,
            title="Active staging validation",
            required_capabilities=["web_validation"],
            target_ref="staging.example.com",
            metadata={"technique": "http_validation", "active": True},
        )
        res_blocked = await cp.dispatch_task(blocked_task, context={"environment": "staging"})
        assert res_blocked.status == TaskStatus.BLOCKED_OUT_OF_SCOPE

        # Active validation in production blocked even if active_capabilities_enabled=True
        manifest.active_capabilities_enabled = True
        res_prod = await cp.dispatch_task(blocked_task, context={"environment": "production"})
        assert res_prod.status == TaskStatus.BLOCKED_OUT_OF_SCOPE

        # Passive SAST + report import succeeds
        sast_task = AssessmentTask(
            engagement_id=eng.engagement_id,
            title="Source-aware API review",
            required_capabilities=["source_analysis", "api_mapping"],
            target_ref="staging.example.com",
            metadata={"technique": "sast_scan", "active": False},
        )
        res_ok = await cp.dispatch_task(
            sast_task,
            context={
                "environment": "staging",
                "shannon_report": {
                    "findings": [{"title": "Reflected XSS", "severity": "high", "validated": True}]
                },
            },
        )
        assert res_ok.status == TaskStatus.COMPLETED

        imported = shannon.import_report(
            {
                "findings": [
                    {
                        "title": "Reflected XSS",
                        "severity": "high",
                        "validated": True,
                        "cwe": "CWE-79",
                    }
                ]
            },
            engagement_id=eng.engagement_id,
            asset_id="ast_1",
            execution_id=res_ok.execution_id,
        )
        for ev, fnd in imported:
            cp.evidence.save_evidence(ev)
            assert cp.evidence.verify_evidence_blob(ev.evidence_id) is True
            cp.evidence.save_finding(fnd)

        ev_artex, fnd_artex = ArtexServiceAdapter.convert_artex_finding(
            {"title": "Open CORS", "severity": "low", "status": "reproduced"},
            engagement_id=eng.engagement_id,
            asset_id="ast_1",
            execution_id=res_ok.execution_id,
        )
        cp.evidence.save_evidence(ev_artex)
        cp.evidence.save_finding(fnd_artex)

        report = cp.generate_report(eng.engagement_id)
        assert len(report.finding_ids) == 2
        assert "Reflected XSS" in report.summary_markdown
        assert "Open CORS" in report.summary_markdown

        cp.emergency_stop(eng.engagement_id)
        assert manifest.emergency_stop is True
    finally:
        cp.close()
