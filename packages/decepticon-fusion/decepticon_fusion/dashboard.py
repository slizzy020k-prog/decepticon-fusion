"""Decepticon Fusion FastAPI backend & unified dark cybersecurity dashboard."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from decepticon_fusion.hardware import HardwareDetector
from decepticon_fusion.model_routing import ProviderProfile
from decepticon_fusion.orchestrator import DecepticonFusionControlPlane
from decepticon_fusion.pentestagent_adapter import BUILTIN_PLAYBOOKS
from decepticon_fusion.privacy import PrivacyMode, normalize_http_origin


class CreateEngagementRequest(BaseModel):
    name: str
    authorised_targets: list[str] = Field(min_length=1)
    excluded_targets: list[str] = Field(default_factory=list)
    active_capabilities_enabled: bool = False
    description: str = ""


class RegisterProviderRequest(BaseModel):
    name: str
    kind: str
    base_url: str | None = None
    api_key_env: str | None = None
    timeout_seconds: float = 60.0
    max_concurrent: int = 1
    cost_per_1k_tokens_usd: float = 0.0
    retention_note: str = ""


class AssignRoleRequest(BaseModel):
    role: str
    provider_name: str
    model_id: str


class PrivacyModeRequest(BaseModel):
    mode: PrivacyMode
    confirm_external_egress: bool = False


_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DECEPTICON // Unified Security Platform</title>
<style>
  :root {
    --bg: #0b0f14; --panel: #111822; --border: #1e2a38;
    --text: #e2e8f0; --muted: #8b9bb4; --accent: #00e5ff;
    --ok: #10b981; --warn: #f59e0b; --danger: #ef4444;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, monospace; background: var(--bg); color: var(--text); display: flex; min-height: 100vh; }
  nav { width: 230px; background: #0d131b; border-right: 1px solid var(--border); padding: 18px 12px; display: flex; flex-direction: column; gap: 6px; }
  .brand { font-size: 16px; font-weight: 700; letter-spacing: 2px; color: var(--accent); padding: 6px 10px 16px; border-bottom: 1px solid var(--border); margin-bottom: 8px; }
  .nav-btn { background: transparent; border: 1px solid transparent; color: var(--muted); text-align: left; padding: 9px 12px; border-radius: 6px; cursor: pointer; font-size: 13px; }
  .nav-btn:hover, .nav-btn.active { background: var(--panel); color: var(--text); border-color: var(--border); }
  .nav-btn.active { border-left: 3px solid var(--accent); color: var(--accent); }
  main { flex: 1; padding: 24px; overflow-y: auto; }
  .page { display: none; }
  .page.active { display: block; }
  h2 { font-size: 18px; margin-bottom: 16px; color: var(--text); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 20px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }
  .label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.8px; }
  .value { font-size: 20px; font-weight: 600; margin-top: 6px; color: var(--accent); }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; }
  input, select { background: #0d131b; border: 1px solid var(--border); color: var(--text); padding: 7px 10px; border-radius: 5px; font-size: 13px; }
  button.btn { background: #13283a; border: 1px solid var(--accent); color: var(--accent); padding: 7px 12px; border-radius: 5px; cursor: pointer; font-size: 12px; }
  button.btn.danger { border-color: var(--danger); color: var(--danger); background: #2b1215; }
  pre { background: #0d131b; border: 1px solid var(--border); padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; margin-top: 10px; }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
</style>
</head>
<body>
<nav>
  <div class="brand">DECEPTICON</div>
  <button class="nav-btn active" data-page="overview">Overview</button>
  <button class="nav-btn" data-page="engagements">Engagements</button>
  <button class="nav-btn" data-page="models">AI Models</button>
  <button class="nav-btn" data-page="agents">Agents &amp; Services</button>
  <button class="nav-btn" data-page="assets">Asset Intelligence</button>
  <button class="nav-btn" data-page="findings">Findings &amp; Evidence</button>
  <button class="nav-btn" data-page="memory">Memory &amp; Reflection</button>
  <button class="nav-btn" data-page="reports">Reports</button>
  <button class="nav-btn" data-page="privacy">Settings &amp; Privacy</button>
</nav>
<main>
  <div id="app-status" role="status" aria-live="polite"></div>
  <section id="overview" class="page active">
    <h2>System Overview</h2>
    <div class="grid" id="overview-cards"></div>
    <div class="card"><div class="label">Hardware &amp; Resource Profile</div><pre id="hw-json">Loading...</pre></div>
  </section>
  <section id="engagements" class="page">
    <h2>Authorised Engagements</h2>
    <div class="card row">
      <input id="eng-name" placeholder="Engagement name">
      <input id="eng-targets" placeholder="Targets (comma-separated)">
      <button class="btn" id="create-engagement">Create Engagement</button>
    </div>
    <div class="card"><table id="eng-table"><thead><tr><th>ID</th><th>Name</th><th>Status</th><th>Targets</th><th>Action</th></tr></thead><tbody></tbody></table></div>
  </section>
  <section id="models" class="page">
    <h2>AI Models &amp; Providers</h2>
    <div class="card row">
      <input id="prov-name" placeholder="Provider name (e.g. local_ollama)">
      <select id="prov-kind"><option value="ollama">ollama</option><option value="lm_studio">lm_studio</option><option value="llama_cpp">llama_cpp</option><option value="openai_compatible">openai_compatible</option><option value="openai">openai</option><option value="anthropic">anthropic</option></select>
      <input id="prov-url" placeholder="Base URL (optional)">
      <button class="btn" id="add-provider">Add Provider</button>
    </div>
    <div class="card"><pre id="models-json">Loading...</pre></div>
  </section>
  <section id="agents" class="page">
    <h2>Specialists, Playbooks &amp; Tool Catalogue</h2>
    <div class="card"><pre id="agents-json">Loading...</pre></div>
  </section>
  <section id="assets" class="page">
    <h2>Asset Intelligence</h2>
    <div class="card"><pre id="assets-json">Select or create an engagement to inspect its asset graph.</pre></div>
  </section>
  <section id="findings" class="page">
    <h2>Findings &amp; Evidence</h2>
    <div class="card"><pre id="findings-json">Select or create an engagement to inspect findings.</pre></div>
  </section>
  <section id="memory" class="page">
    <h2>Memory &amp; Reflection</h2>
    <div class="card row">
      <input id="mem-query" placeholder="Search memory...">
      <button class="btn" id="search-memory">Search</button>
      <button class="btn" id="prune-memory">Prune Expired</button>
    </div>
    <div class="card"><pre id="memory-json">Enter a query to search semantic memory.</pre></div>
  </section>
  <section id="reports" class="page">
    <h2>Reports (Markdown / JSON / SARIF)</h2>
    <div class="card"><pre id="reports-json">Select or create an engagement to export reports.</pre></div>
  </section>
  <section id="privacy" class="page">
    <h2>Settings &amp; Privacy</h2>
    <div class="card row">
      <select id="priv-mode"><option value="local_only">LOCAL ONLY</option><option value="hybrid">HYBRID</option><option value="cloud">CLOUD</option></select>
      <button class="btn" id="apply-privacy-mode">Apply Privacy Mode</button>
    </div>
    <div class="card"><pre id="privacy-json">Loading...</pre></div>
  </section>
</main>
<script nonce="__SCRIPT_NONCE__">
let currentEngId = null;
let privacyMode = 'local_only';
const statusNode = document.getElementById('app-status');
function showStatus(message) {
  statusNode.textContent = message;
}
function showError(error) {
  showStatus(`Request failed: ${error instanceof Error ? error.message : String(error)}`);
}
function showPage(id, btn) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  if (btn) btn.classList.add('active');
  refreshAll();
}
async function api(path, options = {}) {
  const response = await fetch(path, {...options, credentials: 'same-origin'});
  let result = null;
  try { result = await response.json(); } catch (_) { /* Handled by the HTTP status below. */ }
  if (!response.ok) {
    throw new Error(result && result.detail ? String(result.detail) : `HTTP ${response.status}`);
  }
  return result;
}
async function refreshAll() {
  try {
    const ov = await api('/api/overview');
    privacyMode = ov.privacy_mode || privacyMode;
    const cards = [
      ['Privacy Mode', privacyMode],
      ['Profile', ov.resource_profile],
      ['Engagements', ov.engagements_count],
      ['Providers', ov.providers_count],
      ['Agents', ov.agents_count],
      ['CPU / RAM Free', `${ov.hardware.cpu_cores}c / ${ov.hardware.available_ram_gb} GB`]
    ];
    const cardNodes = cards.map(([labelText, valueText]) => {
      const card = document.createElement('div');
      card.className = 'card';
      const label = document.createElement('div');
      label.className = 'label';
      label.textContent = String(labelText);
      const value = document.createElement('div');
      value.className = 'value';
      value.textContent = String(valueText);
      card.append(label, value);
      return card;
    });
    document.getElementById('overview-cards').replaceChildren(...cardNodes);
    document.getElementById('hw-json').textContent = JSON.stringify({hardware: ov.hardware, pressure: ov.memory_pressure}, null, 2);

    const engs = await api('/api/engagements');
    if (!currentEngId && engs.length) currentEngId = engs[0].engagement_id;
    const rows = engs.map(e => {
      const row = document.createElement('tr');
      for (const value of [e.engagement_id, e.name, e.status, (e.targets || []).join(', ')]) {
        const cell = document.createElement('td');
        cell.textContent = String(value ?? '');
        row.appendChild(cell);
      }
      const actionCell = document.createElement('td');
      const stopButton = document.createElement('button');
      stopButton.type = 'button';
      stopButton.className = 'btn danger';
      stopButton.textContent = 'Emergency Stop';
      stopButton.addEventListener('click', () => emergencyStop(e.engagement_id));
      actionCell.appendChild(stopButton);
      row.appendChild(actionCell);
      return row;
    });
    document.querySelector('#eng-table tbody').replaceChildren(...rows);

    document.getElementById('models-json').textContent = JSON.stringify(await api('/api/models'), null, 2);
    document.getElementById('agents-json').textContent = JSON.stringify(await api('/api/agents'), null, 2);
    const privacy = await api('/api/privacy');
    document.getElementById('privacy-json').textContent = JSON.stringify(privacy, null, 2);
    if (currentEngId) {
      const id = encodeURIComponent(String(currentEngId));
      document.getElementById('assets-json').textContent = JSON.stringify(await api(`/api/assets/${id}`), null, 2);
      document.getElementById('findings-json').textContent = JSON.stringify(await api(`/api/findings/${id}`), null, 2);
      document.getElementById('reports-json').textContent = JSON.stringify(await api(`/api/reports/${id}`), null, 2);
    }
    showStatus('');
  } catch (error) {
    showError(error);
  }
}
async function createEngagement() {
  const name = document.getElementById('eng-name').value.trim();
  const targets = document.getElementById('eng-targets').value.split(',').map(s => s.trim()).filter(Boolean);
  if (!name || !targets.length) {
    showStatus('Enter an engagement name and at least one authorised target.');
    return;
  }
  try {
    const res = await api('/api/engagements', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name, authorised_targets: targets})});
    currentEngId = res.engagement.engagement_id;
    await refreshAll();
    showStatus('Engagement created.');
  } catch (error) { showError(error); }
}
async function emergencyStop(id) {
  if (!window.confirm('Stop this engagement and cancel its active tasks?')) return;
  try {
    await api(`/api/engagements/${encodeURIComponent(String(id))}/emergency-stop`, {method:'POST'});
    await refreshAll();
    showStatus('Emergency stop applied.');
  } catch (error) { showError(error); }
}
async function addProvider() {
  const name = document.getElementById('prov-name').value.trim();
  const kind = document.getElementById('prov-kind').value;
  const base_url = document.getElementById('prov-url').value.trim() || null;
  if (!name) {
    showStatus('Enter a provider name.');
    return;
  }
  try {
    await api('/api/models/providers', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name, kind, base_url})});
    await refreshAll();
    showStatus('Provider registered. Network access remains subject to the selected privacy mode.');
  } catch (error) { showError(error); }
}
async function searchMemory() {
  const q = document.getElementById('mem-query').value.trim();
  if (!q) return;
  try {
    document.getElementById('memory-json').textContent = JSON.stringify(await api('/api/memory/search?q=' + encodeURIComponent(q)), null, 2);
    showStatus('');
  } catch (error) { showError(error); }
}
async function pruneMemory() {
  try {
    document.getElementById('memory-json').textContent = JSON.stringify(await api('/api/memory/prune', {method:'POST'}), null, 2);
    showStatus('Expired memory entries were pruned.');
  } catch (error) { showError(error); }
}
async function setPrivacyMode() {
  const mode = document.getElementById('priv-mode').value;
  const changesExternalPolicy = mode !== 'local_only' && mode !== privacyMode;
  if (changesExternalPolicy && !window.confirm('This privacy mode can send data to external services. Continue only if you approve external egress.')) {
    document.getElementById('priv-mode').value = privacyMode;
    return;
  }
  try {
    const result = await api('/api/privacy/mode', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({mode, confirm_external_egress: changesExternalPolicy})
    });
    privacyMode = result.mode;
    await refreshAll();
    showStatus(`Privacy mode set to ${privacyMode}.`);
  } catch (error) { showError(error); }
}
document.querySelectorAll('.nav-btn').forEach(btn => btn.addEventListener('click', () => showPage(btn.dataset.page, btn)));
document.getElementById('create-engagement').addEventListener('click', createEngagement);
document.getElementById('add-provider').addEventListener('click', addProvider);
document.getElementById('search-memory').addEventListener('click', searchMemory);
document.getElementById('prune-memory').addEventListener('click', pruneMemory);
document.getElementById('apply-privacy-mode').addEventListener('click', setPrivacyMode);
refreshAll();
</script>
</body>
</html>
"""


def create_dashboard_app(cp: DecepticonFusionControlPlane) -> FastAPI:
    """Create the FastAPI application backed by the real Fusion Control Plane."""
    app = FastAPI(
        title="Decepticon Fusion",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def protect_local_dashboard(request: Request, call_next: Any) -> Any:
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            fetch_site = request.headers.get("sec-fetch-site", "").lower()
            expected = normalize_http_origin(
                f"{request.url.scheme}://{request.headers.get('host', '')}"
            )
            if fetch_site == "cross-site" or (
                origin is not None and normalize_http_origin(origin) != expected
            ):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "cross-origin dashboard changes are not allowed"},
                )

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'",
        )
        return response

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        nonce = secrets.token_urlsafe(18)
        content = _DASHBOARD_HTML.replace("__SCRIPT_NONCE__", nonce)
        policy = (
            "default-src 'none'; "
            f"script-src 'nonce-{nonce}'; "
            "style-src 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "object-src 'none'"
        )
        return HTMLResponse(content=content, headers={"Content-Security-Policy": policy})

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        hw = HardwareDetector.detect(str(cp.workspace_dir))
        pressure = cp.governor.evaluate_pressure(
            available_ram_gb=hw.available_ram_gb,
            free_vram_mb=hw.free_vram_mb,
            has_gpu=hw.has_nvidia_gpu,
        )
        return {
            "product": "Decepticon",
            "privacy_mode": cp.egress.mode.value,
            "resource_profile": cp.governor.profile.name.value,
            "engagements_count": len(cp.engagements),
            "providers_count": len(cp.model_router.list_profiles()),
            "agents_count": len(cp.agents.list_descriptors()),
            "hardware": hw.model_dump(mode="json"),
            "memory_pressure": pressure.model_dump(mode="json"),
        }

    @app.get("/api/engagements")
    def list_engagements() -> list[dict[str, Any]]:
        out = []
        for eid, eng in cp.engagements.items():
            manifest = cp.manifests.get(eid)
            out.append(
                {
                    "engagement_id": eid,
                    "name": eng.name,
                    "status": eng.status,
                    "targets": manifest.authorised_targets if manifest else [],
                    "emergency_stop": manifest.emergency_stop if manifest else False,
                }
            )
        return out

    @app.post("/api/engagements")
    def create_engagement(req: CreateEngagementRequest) -> dict[str, Any]:
        eng, manifest = cp.create_engagement(
            name=req.name,
            authorised_targets=req.authorised_targets,
            excluded_targets=req.excluded_targets,
            active_capabilities_enabled=req.active_capabilities_enabled,
            description=req.description,
        )
        return {
            "engagement": eng.model_dump(mode="json"),
            "manifest": manifest.model_dump(mode="json"),
        }

    @app.post("/api/engagements/{engagement_id}/emergency-stop")
    def emergency_stop(engagement_id: str) -> dict[str, Any]:
        if engagement_id not in cp.engagements:
            raise HTTPException(status_code=404, detail="engagement not found")
        cancelled = cp.emergency_stop(engagement_id)
        return {"engagement_id": engagement_id, "emergency_stop": True, "cancelled_tasks": cancelled}

    @app.get("/api/models")
    def get_models() -> dict[str, Any]:
        providers = []
        for p in cp.model_router.list_profiles():
            usage = cp.model_router.get_usage(p.name)
            providers.append(
                {
                    "name": p.name,
                    "kind": p.kind,
                    "base_url": p.resolved_base_url(),
                    "is_local": p.is_local,
                    "enabled": p.enabled,
                    "health": cp.model_router.check_provider_health(p.name),
                    "usage": {
                        "prompt_tokens": usage.prompt_tokens,
                        "completion_tokens": usage.completion_tokens,
                        "estimated_cost_usd": usage.estimated_cost_usd,
                        "total_requests": usage.total_requests,
                        "last_latency_ms": usage.last_latency_ms,
                    },
                }
            )
        return {
            "providers": providers,
            "models": [m.model_dump(mode="json") for m in cp.model_router.list_models()],
            "role_assignments": cp.model_router.get_role_assignments(),
            "recommendations": cp.model_router.recommend_models(cp.hardware),
        }

    @app.post("/api/models/providers")
    def add_provider(req: RegisterProviderRequest) -> dict[str, Any]:
        profile = ProviderProfile(
            name=req.name,
            kind=req.kind,
            base_url=req.base_url,
            api_key_env=req.api_key_env,
            timeout_seconds=req.timeout_seconds,
            max_concurrent=req.max_concurrent,
            cost_per_1k_tokens_usd=req.cost_per_1k_tokens_usd,
            retention_note=req.retention_note,
        )
        cp.model_router.register_profile(profile)
        return {"registered": profile.name, "health": cp.model_router.check_provider_health(profile.name)}

    @app.post("/api/models/providers/{provider_name}/test")
    def test_provider(provider_name: str) -> dict[str, Any]:
        return cp.model_router.check_provider_health(provider_name, probe_network=True)

    @app.post("/api/models/assign")
    def assign_model(req: AssignRoleRequest) -> dict[str, Any]:
        cp.model_router.assign_role_model(req.role, req.provider_name, req.model_id)
        return {"role_assignments": cp.model_router.get_role_assignments()}

    @app.get("/api/agents")
    def get_agents() -> dict[str, Any]:
        return {
            "agents": [d.model_dump(mode="json") for d in cp.agents.list_descriptors()],
            "playbooks": sorted(BUILTIN_PLAYBOOKS.keys()),
            "tools": [t.model_dump(mode="json") for t in cp.catalogue.list_tools()],
            "mcp_servers": [s.model_dump(mode="json") for s in cp.catalogue.list_servers()],
        }

    @app.get("/api/assets/{engagement_id}")
    def get_assets(engagement_id: str) -> dict[str, Any]:
        graph = cp.graphs.get(engagement_id) or cp.evidence.load_graph(engagement_id)
        if graph is None:
            raise HTTPException(status_code=404, detail="engagement graph not found")
        return graph.model_dump(mode="json")

    @app.get("/api/findings/{engagement_id}")
    def get_findings(engagement_id: str) -> list[dict[str, Any]]:
        return [f.model_dump(mode="json") for f in cp.evidence.list_findings(engagement_id)]

    @app.get("/api/evidence/{evidence_id}/verify")
    def verify_evidence(evidence_id: str) -> dict[str, Any]:
        rec = cp.evidence.get_evidence(evidence_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="evidence not found")
        return {
            "evidence_id": evidence_id,
            "sha256": rec.sha256,
            "integrity_valid": cp.evidence.verify_evidence_blob(evidence_id),
        }

    @app.get("/api/memory/search")
    def search_memory(q: str = Query(..., min_length=1), namespace: str | None = None) -> list[dict[str, Any]]:
        hits = cp.memory.search(q, namespace=namespace)
        return [
            {
                "memory_id": e.memory_id,
                "namespace": e.namespace,
                "trusted": e.trusted,
                "provenance": e.provenance,
                "score": round(s, 4),
                "content": e.content,
            }
            for e, s in hits
        ]

    @app.post("/api/memory/prune")
    def prune_memory() -> dict[str, int]:
        return {"pruned": cp.memory.prune_expired()}

    @app.get("/api/reports/{engagement_id}")
    def get_reports(engagement_id: str) -> dict[str, str]:
        if engagement_id not in cp.engagements:
            raise HTTPException(status_code=404, detail="engagement not found")
        return cp.export_reports(engagement_id)

    @app.get("/api/privacy")
    def get_privacy() -> dict[str, Any]:
        return {
            "mode": cp.egress.mode.value,
            "allow_telemetry": cp.egress.allow_telemetry,
            "allow_crash_reporting": cp.egress.allow_crash_reporting,
            "resource_profile": cp.governor.profile.model_dump(mode="json"),
            "egress_audit_count": len(cp.egress.audit_log),
            "recent_egress_audit": [e.model_dump(mode="json") for e in cp.egress.audit_log[-20:]],
        }

    @app.post("/api/privacy/mode")
    def set_privacy_mode(req: PrivacyModeRequest) -> dict[str, str]:
        if (
            req.mode != PrivacyMode.LOCAL_ONLY
            and req.mode != cp.egress.mode
            and not req.confirm_external_egress
        ):
            raise HTTPException(
                status_code=409,
                detail="confirm external egress before changing to an external privacy mode",
            )
        cp.set_privacy_mode(req.mode)
        return {"mode": cp.egress.mode.value}

    return app
