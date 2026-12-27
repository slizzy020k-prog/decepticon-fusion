"""Decepticon Fusion FastAPI backend & unified dark cybersecurity dashboard."""

from __future__ import annotations

import asyncio
import json
import queue
import secrets
import sqlite3
import threading
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any
from uuid import UUID, uuid4

import psutil
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask

from decepticon_fusion.api_spec import MAX_SPEC_CHARS, SpecParseError, analyze_spec
from decepticon_fusion.backup import create_workspace_backup, restore_workspace_backup
from decepticon_fusion.defense import analyze_log
from decepticon_fusion.hardware import HardwareDetector
from decepticon_fusion.knowledge_api import register_knowledge_routes
from decepticon_fusion.model_routing import ModelDescriptor, ProviderProfile
from decepticon_fusion.orchestrator import DecepticonFusionControlPlane
from decepticon_fusion.pentestagent_adapter import BUILTIN_PLAYBOOKS
from decepticon_fusion.privacy import (
    DataClassification,
    PrivacyMode,
    is_local_destination,
    normalize_http_origin,
)
from decepticon_fusion.reporting import build_pdf_report
from decepticon_fusion.research_api import register_research_routes
from decepticon_fusion.research_tools import inspect_artifact

INFERENCE_STREAM_HEARTBEAT_SECONDS = 0.5
MAX_BACKUP_UPLOAD_BYTES = 512 * 1024 * 1024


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
    api_key_env: str | None = Field(
        default=None,
        max_length=200,
        pattern=r"^[A-Za-z_][A-Za-z0-9_]*$",
    )
    timeout_seconds: float = Field(default=60.0, gt=0, le=300)
    max_concurrent: int = Field(default=1, ge=1, le=128)
    cost_per_1k_tokens_usd: float = Field(default=0.0, ge=0)
    retention_note: str = ""
    confirm_external_egress: bool = False


class AssignRoleRequest(BaseModel):
    role: str
    provider_name: str
    model_id: str
    context_tokens: int = Field(ge=1, le=32768)


class RegisterCustomModelRequest(BaseModel):
    provider_name: str = Field(min_length=1, max_length=120)
    model_id: str = Field(min_length=1, max_length=240)
    context_window: int | None = Field(default=None, ge=1, le=32768)


class InferenceRequest(BaseModel):
    provider_name: str = Field(min_length=1, max_length=120)
    model_id: str = Field(min_length=1, max_length=240)
    prompt: str = Field(min_length=1, max_length=100_000)
    classification: DataClassification = DataClassification.INTERNAL
    explicit_approval: bool = False
    temperature: float = Field(default=0.2, ge=0, le=2)
    max_tokens: int = Field(default=1024, ge=1, le=32768)
    require_json: bool = False


class InferenceStreamRequest(InferenceRequest):
    request_id: UUID


class CancelInferenceRequest(BaseModel):
    request_id: UUID


class ApiSpecRequest(BaseModel):
    content: str = Field(min_length=1, max_length=MAX_SPEC_CHARS)


class PrivacyModeRequest(BaseModel):
    mode: PrivacyMode
    confirm_external_egress: bool = False


class ExternalDestinationRequest(BaseModel):
    destination: str = Field(min_length=1)
    confirm_external_egress: bool = False


class SetupAcknowledgementRequest(BaseModel):
    accepted: bool


class LocalBenchmarkRequest(BaseModel):
    provider_name: str = Field(min_length=1, max_length=120)
    model_id: str = Field(min_length=1, max_length=240)
    runs: int = Field(default=1, ge=1, le=3)


_DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DECEPTICON FUSION // Local Security Research</title>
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
  input, select, textarea { background: #0d131b; border: 1px solid var(--border); color: var(--text); padding: 7px 10px; border-radius: 5px; font-size: 13px; }
  textarea { box-sizing: border-box; width: 100%; min-height: 120px; resize: vertical; font-family: inherit; }
  .field { display: flex; flex-direction: column; gap: 5px; color: var(--muted); font-size: 12px; }
  .check-field { display: flex; align-items: center; gap: 7px; color: var(--muted); font-size: 12px; }
  .check-field input { padding: 0; }
  button.btn { background: #13283a; border: 1px solid var(--accent); color: var(--accent); padding: 7px 12px; border-radius: 5px; cursor: pointer; font-size: 12px; }
  button.btn.danger { border-color: var(--danger); color: var(--danger); background: #2b1215; }
  pre { background: #0d131b; border: 1px solid var(--border); padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; margin-top: 10px; }
  .kb-results, .kb-analysis { background: #0d131b; border: 1px solid var(--border); padding: 12px; border-radius: 6px; margin-top: 10px; overflow-wrap: anywhere; }
  .kb-results h3, .kb-analysis h3 { margin: 4px 0 8px; font-size: 14px; }
  .kb-source { border: 1px solid var(--border); border-radius: 5px; margin: 8px 0; padding: 8px; }
  .kb-source summary { cursor: pointer; color: var(--accent); }
  .kb-source pre { white-space: pre-wrap; overflow-wrap: anywhere; }
  .kb-metrics { font-size: 12px; }
  .kb-delta-positive { color: var(--ok); }
  .kb-delta-negative { color: var(--danger); }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
  #app-status { min-height: 1.3em; margin-bottom: 10px; color: var(--warn); font-size: 13px; }
  .notice { color: var(--muted); font-size: 12px; line-height: 1.5; margin: 8px 0; }
  .provider-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; padding: 8px 0; border-bottom: 1px solid var(--border); }
  .provider-row:last-child { border-bottom: 0; }
  .setup-overlay { position: fixed; inset: 0; z-index: 1000; display: grid; place-items: center; padding: 18px; background: rgba(3, 8, 14, .92); }
  .setup-overlay[hidden] { display: none; }
  .setup-dialog { width: min(760px, 100%); max-height: 92vh; overflow: auto; box-shadow: 0 18px 60px rgba(0, 0, 0, .55); }
  .setup-dialog h2 { margin-bottom: 8px; }
  @media (max-width: 760px) {
    body { display: block; }
    nav { width: 100%; flex-direction: row; flex-wrap: wrap; }
    main { padding: 14px; }
  }
</style>
</head>
<body>
<nav>
  <div class="brand">DECEPTICON FUSION</div>
  <button class="nav-btn active" data-page="overview">Overview</button>
  <button class="nav-btn" data-page="engagements">Engagements</button>
  <button class="nav-btn" data-page="models">AI Models</button>
  <button class="nav-btn" data-page="agents">Agents &amp; Services</button>
  <button class="nav-btn" data-page="assets">Asset Intelligence</button>
  <button class="nav-btn" data-page="findings">Findings &amp; Evidence</button>
  <button class="nav-btn" data-page="memory">Memory &amp; Reflection</button>
  <button class="nav-btn" data-page="knowledge">Knowledge Base</button>
  <button class="nav-btn" data-page="reports">Reports</button>
  <button class="nav-btn" data-page="activity">Activity &amp; Logs</button>
  <button class="nav-btn" data-page="privacy">Settings &amp; Privacy</button>
</nav>
<main>
  <div id="app-status" role="status" aria-live="polite"></div>
  <div id="setup-wizard" class="setup-overlay" role="dialog" aria-modal="true" aria-labelledby="setup-title" hidden>
    <div class="card setup-dialog">
      <h2 id="setup-title">First-run local setup</h2>
      <p class="notice">This guided check does not download data or models, contact providers, or change model weights. It records your acknowledgement in the local workspace.</p>
      <ol class="notice">
        <li>Confirm you will use Fusion only for authorized defensive work.</li>
        <li>Review the local workspace and SQLite databases shown below.</li>
        <li>Configure a local provider and model roles in AI Models if needed.</li>
        <li>Create a backup or restore into a separate workspace when required.</li>
        <li>Run the local smoke checks; they do not contact a model provider.</li>
      </ol>
      <pre id="setup-health">Loading local workspace status...</pre>
      <div class="row">
        <button class="btn" id="setup-open-models" type="button">Open AI Models</button>
        <button class="btn" id="setup-run-smoke" type="button">Run local smoke checks</button>
      </div>
      <pre id="setup-smoke-result">Smoke checks have not run.</pre>
      <label class="check-field"><input id="setup-ack" type="checkbox"> I confirm authorized defensive use, local data handling, and explicit approval before any external egress.</label>
      <div class="row"><button class="btn" id="setup-complete" type="button" disabled>Save acknowledgement and continue</button></div>
    </div>
  </div>
  <div class="row">
    <label class="field" for="current-engagement">Current engagement
      <select id="current-engagement"></select>
    </label>
  </div>
  <section id="overview" class="page active">
    <h2>System Overview</h2>
    <div class="grid" id="overview-cards"></div>
    <div class="card"><div class="label">Hardware &amp; Resource Profile</div><pre id="hw-json">Loading...</pre></div>
    <div class="card"><div class="label">Live process and model performance</div><pre id="performance-json">Loading local metrics...</pre></div>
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
      <select id="prov-kind"><option value="ollama">ollama</option><option value="lm_studio">lm_studio</option><option value="llama_cpp">llama_cpp</option><option value="openai_compatible">openai_compatible</option><option value="openai">openai</option><option value="openrouter">openrouter</option><option value="deepseek">deepseek</option></select>
      <input id="prov-url" placeholder="Base URL (optional)">
      <input id="prov-api-key-env" placeholder="Credential environment variable name">
      <label class="field">Timeout seconds<input id="prov-timeout" type="number" min="1" max="300" value="60"></label>
      <label class="field">Concurrent requests<input id="prov-concurrency" type="number" min="1" max="128" value="1"></label>
      <label class="field">Cost per 1,000 tokens<input id="prov-cost" type="number" min="0" step="0.000001" value="0"></label>
      <button class="btn" id="add-provider">Add Provider</button>
    </div>
    <div class="card">
      <div class="label">Installed models and task roles</div>
      <p>Discovery contacts only the local provider you select. Model capabilities and limits come from provider metadata when available.</p>
      <div id="provider-status-list"></div>
      <div class="row">
        <label class="field" for="discover-provider">Configured local provider<select id="discover-provider"></select></label>
        <button class="btn" id="discover-models">Discover installed models</button>
      </div>
      <div class="row">
        <label class="field" for="assignment-role">Task role<select id="assignment-role"></select></label>
        <label class="field" for="assignment-model">Discovered model<select id="assignment-model"></select></label>
        <label class="field" for="assignment-context">Context tokens<input id="assignment-context" type="number" min="1" step="1"></label>
        <button class="btn" id="assign-model">Save role assignment</button>
      </div>
      <p id="role-assignment-status" role="status"></p>
      <div id="discovered-model-details"></div>
    </div>
    <div class="card">
      <div class="label">Register a custom local model</div>
      <p class="notice">Use this for a compatible model that the local provider does not list. This records the model ID only; context and capabilities are not probed or assumed. Cloud providers are not eligible.</p>
      <div class="row">
        <label class="field" for="custom-provider">Local provider<select id="custom-provider"></select></label>
        <label class="field" for="custom-model-id">Model ID<input id="custom-model-id" maxlength="240" placeholder="Exact ID accepted by the provider"></label>
        <label class="field" for="custom-context">Reported context window<input id="custom-context" type="number" min="1" max="32768" placeholder="Optional"></label>
        <button class="btn" id="register-custom-model">Register local model</button>
      </div>
      <p id="custom-model-status" role="status"></p>
    </div>
    <div class="card">
      <div class="label">Inference test</div>
      <p>Send an ordinary prompt to a configured provider. Model output is shown as text and is never executed.</p>
      <div class="row">
        <label class="field" for="infer-provider">Provider<select id="infer-provider"></select></label>
        <label class="field" for="infer-model">Model ID<input id="infer-model" maxlength="240" placeholder="Enter an installed model ID"></label>
        <label class="field" for="infer-classification">Prompt classification
          <select id="infer-classification">
            <option value="internal">INTERNAL</option><option value="public">PUBLIC</option>
            <option value="sensitive">SENSITIVE</option><option value="restricted">RESTRICTED</option>
          </select>
        </label>
      </div>
      <label class="field" for="infer-prompt">Prompt<textarea id="infer-prompt" maxlength="100000" placeholder="Enter an ordinary prompt"></textarea></label>
      <div class="row">
        <label class="check-field"><input id="infer-json" type="checkbox"> Require structured JSON</label>
        <button class="btn" id="run-inference">Run Inference</button>
        <button class="btn danger" id="cancel-inference" disabled>Cancel Inference</button>
      </div>
      <pre id="inference-result">Select a provider and enter a model ID and prompt.</pre>
    </div>
    <div class="card">
      <div class="label">Explicit local model benchmark</div>
      <p class="notice">Runs a fixed benign prompt against the selected local model only. This starts model inference on your computer; it does not download a model or evaluate model weights. Token speed uses provider counts when available and an approximate text-size estimate otherwise.</p>
      <button class="btn" id="benchmark-local-model" type="button">Run one local benchmark</button>
      <pre id="model-benchmark-result">No benchmark run.</pre>
    </div>
    <div class="card"><pre id="models-json">Loading...</pre></div>
  </section>
  <section id="agents" class="page">
    <h2>Specialists, Playbooks &amp; Tool Catalogue</h2>
    <p class="notice">Registered adapters and catalog entries below are local configuration, not proof that an external ARTEX, Shannon, Docker, WSL2, or MCP service is installed or running. External service health checks are not implemented.</p>
    <div class="card"><pre id="agents-json">Loading...</pre></div>
    <div class="card">
      <div class="label">Capability inventory and upstream review</div>
      <p class="notice">Upstream tools are references only: Fusion does not install, update, or execute them. Safe local equivalents are listed separately.</p>
      <table><thead><tr><th>Capability or source</th><th>License</th><th>Status</th><th>Fusion boundary</th></tr></thead><tbody id="capability-rows"></tbody></table>
    </div>
  </section>
  <section id="assets" class="page">
    <h2>Asset Intelligence</h2>
    <div class="card"><div class="label">Asset relationship graph</div><div id="asset-graph" class="notice">Select an engagement to render its asset graph.</div></div>
    <div class="card"><pre id="assets-json">Select or create an engagement to inspect its asset graph.</pre></div>
    <div class="card">
      <div class="label">Static file metadata review (offline)</div>
      <p class="notice">Identifies file headers, hashes, and bounded APK archive metadata. The file is not executed, extracted, decompiled, or retained. Static identification does not establish that a file is safe.</p>
      <div class="row">
        <input type="file" id="artifact-file" aria-label="Choose a file for static metadata review">
        <label class="check-field"><input id="artifact-save-evidence" type="checkbox"> Save the report hash and metadata to the selected engagement</label>
        <button class="btn" id="inspect-artifact">Inspect file metadata</button>
      </div>
      <pre id="artifact-result">Choose a file. No file is retained unless you save its metadata as evidence.</pre>
    </div>
    <div class="card">
      <div class="label">API specification review (offline)</div>
      <p class="notice">OpenAPI, Swagger or Postman, parsed on this computer. No requests are sent and declared hosts are not added to any authorised scope.</p>
      <div class="row"><input type="file" id="spec-file" accept=".json,.yaml,.yml"><button class="btn" id="analyze-spec">Analyze</button></div>
      <pre id="spec-json">Choose a specification file.</pre>
    </div>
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
  <section id="knowledge" class="page">
    <h2>Knowledge Base</h2>
    <p class="notice">Documents stay on this computer and are treated as data, never as instructions. Nothing is downloaded or used for training. Dataset licences are unverified unless you have checked them.</p>
    <div class="card">
      <div class="label">Import a text document (up to 5 MiB)</div>
      <div class="row">
        <input id="kb-dataset" placeholder="Dataset name" aria-label="Dataset name">
        <input id="kb-licence" placeholder="Licence, or unverified" aria-label="Licence">
        <input id="kb-source" placeholder="Source URL (optional)" aria-label="Source URL">
        <input id="kb-licence-url" placeholder="Publisher licence reference (optional)" aria-label="Publisher licence reference">
        <input type="file" id="kb-file" accept=".txt,.md,.log,.json,.jsonl,.csv,.yaml,.yml,.rst">
        <button class="btn" id="kb-import">Import</button>
      </div>
      <div class="row">
        <input id="kb-provenance-note" maxlength="1000" placeholder="Provenance notes (publisher, capture date, handling)">
        <label class="check-field"><input id="kb-licence-reviewed" type="checkbox"> I reviewed the publisher licence reference</label>
      </div>
      <p class="notice">A reviewed flag records your declaration and reference; Fusion does not fetch or verify licence terms. Do not redistribute a dataset until its individual terms are checked.</p>
      <pre id="kb-import-result">No document imported in this session.</pre>
    </div>
    <div class="card">
      <div class="label">Import a sanitized defensive research report</div>
      <p class="notice">Manual, offline import only. Do not use Fusion to query accounts or crawl sites. Preview the locally sanitized text and review names and other identifiers before import. The unredacted source is not retained; only sanitized text is indexed locally.</p>
      <div class="row">
        <select id="research-report-tool" aria-label="Report source">
          <option value="manual">Operator-provided report</option>
          <option value="sherlock">Sherlock report</option>
          <option value="crosslinked">CrossLinked report</option>
          <option value="holehe">Holehe report</option>
          <option value="pryingdeep">Prying Deep report</option>
        </select>
        <input id="research-report-dataset" placeholder="Dataset name">
        <input id="research-report-licence" placeholder="Licence, or unverified">
        <input id="research-report-source" placeholder="Report provenance URL (optional)">
        <input id="research-report-licence-url" placeholder="Publisher licence reference (optional)">
        <input type="file" id="research-report-file" accept=".json,.jsonl,.csv,.txt,.md,.yaml,.yml,.rst,.log">
        <button class="btn" id="research-report-preview-button" type="button">Preview sanitized report</button>
        <button class="btn" id="research-report-import" type="button" disabled>Import reviewed report</button>
      </div>
      <div class="row">
        <label class="check-field"><input id="research-report-authorized" type="checkbox"> I have authority to process this report</label>
        <label class="check-field"><input id="research-report-identifiers" type="checkbox" disabled> I reviewed the sanitized preview for direct identifiers</label>
      </div>
      <pre id="research-report-preview">Choose a report, confirm authority, and request a local preview. Preview text is not saved.</pre>
      <pre id="research-report-result">No report imported in this session.</pre>
    </div>
    <div class="card">
      <div class="label">Imported datasets</div>
      <p class="notice" id="kb-storage">Loading...</p>
       <table><thead><tr><th>Name</th><th>Licence and review</th><th>Documents</th><th>Indexing</th><th>Actions</th></tr></thead><tbody id="kb-datasets"></tbody></table>
      <pre id="kb-detail">Choose Sources to see files, hashes and quality warnings.</pre>
    </div>
    <div class="card">
      <div class="label">Search and ask</div>
      <div class="row"><input id="kb-query" placeholder="Question or keywords" aria-label="Question"><button class="btn" id="kb-search">Search</button><button class="btn" id="kb-ask">Ask local model</button></div>
      <div id="kb-results" class="kb-results" aria-live="polite">Search and ask results will include source passages.</div>
    </div>
    <div class="card">
      <div class="label">Security log analysis (not stored)</div>
      <div class="row"><input type="file" id="kb-log" accept=".log,.txt,.json,.jsonl,.csv"><button class="btn" id="kb-analyze">Analyze log</button><button class="btn" id="kb-guidance">Secure coding and remediation</button><button class="btn" id="kb-evaluate">Evaluate rules</button><button class="btn" id="kb-evaluate-model">Evaluate local model</button><button class="btn" id="kb-evaluate-retrieval">Evaluate synthetic keyword retrieval</button><button class="btn" id="kb-evaluate-semantic">Evaluate synthetic semantic retrieval</button></div>
      <p class="notice">Synthetic retrieval checks use fixed fixtures only. Local model buttons make explicit loopback inference requests; they do not use imported documents or change model weights.</p>
      <div class="row"><input type="file" id="kb-retrieval-manifest" accept=".json"><button class="btn" id="kb-evaluate-local-retrieval">Evaluate reviewed local corpus</button><button class="btn" id="kb-evaluate-local-semantic">Evaluate local corpus with embeddings</button><button class="btn" id="kb-evaluate-local-thresholds">Compare keyword filter</button></div>
      <p class="notice">Choose a local JSON question manifest. Evaluation searches only the listed datasets that have operator-reviewed licence and provenance metadata. The manifest is sent to this local Fusion service for the request and is not saved or downloaded. Keyword-filter comparison uses the same labelled questions with the filter on and off; it makes no model calls.</p>
      <div id="kb-analysis" class="kb-analysis" aria-live="polite">Heuristic results to verify.</div>
    </div>
    <div class="card">
      <div class="label">Offline Python source review</div>
      <p class="notice">The file is parsed locally as source text. It is not imported, executed, stored, or changed. Findings and remediation suggestions are heuristics for human review.</p>
      <div class="row"><input type="file" id="kb-source-file" accept=".py"><button class="btn" id="kb-analyze-source">Review source</button></div>
      <pre id="kb-source-results">Choose a Python source file.</pre>
    </div>
    <div class="card">
      <div class="label">CVSS 3.0 / 3.1 score</div>
      <p class="notice">Scores are calculated from the vector you provide. They do not determine whether a finding is valid or exploitable.</p>
      <div class="row"><input id="kb-cvss-vector" placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" aria-label="CVSS vector"><button class="btn" id="kb-score-cvss">Calculate</button></div>
      <pre id="kb-cvss-result">Enter a complete CVSS vector.</pre>
    </div>
    <div class="card">
      <div class="label">Available datasets (references only)</div>
      <div class="row"><input id="kb-filter" placeholder="Filter datasets" aria-label="Filter datasets"></div>
      <table><thead><tr><th>Name</th><th>Category</th><th>Source</th><th>Licence</th></tr></thead><tbody id="kb-catalogue"></tbody></table>
    </div>
  </section>
  <section id="reports" class="page">
    <h2>Reports (Markdown / JSON / SARIF)</h2>
    <div class="card">
      <p class="notice">Reports are generated from the selected engagement and its local findings. PDF uses a built-in local exporter; glyphs outside Windows-1252 are replaced.</p>
      <div class="row">
        <button class="btn report-download" data-format="markdown" type="button">Download Markdown</button>
        <button class="btn report-download" data-format="json" type="button">Download JSON</button>
        <button class="btn report-download" data-format="sarif" type="button">Download SARIF</button>
        <button class="btn report-download" data-format="pdf" type="button">Download PDF</button>
      </div>
      <pre id="reports-json">Select or create an engagement to export reports.</pre>
    </div>
  </section>
  <section id="activity" class="page">
    <h2>Activity &amp; Logs</h2>
    <p class="notice">This view shows persisted local control-plane and privacy audit records. Streaming requests record time-to-first-token; token speed uses provider counts when available and an approximate text-size estimate otherwise.</p>
    <div class="card"><pre id="activity-json">Loading local audit history...</pre></div>
  </section>
  <section id="privacy" class="page">
    <h2>Settings &amp; Privacy</h2>
    <div class="card row">
      <select id="priv-mode"><option value="local_only">LOCAL ONLY</option><option value="hybrid">HYBRID</option><option value="cloud">CLOUD</option></select>
      <button class="btn" id="apply-privacy-mode">Apply Privacy Mode</button>
    </div>
    <div class="card"><pre id="privacy-json">Loading...</pre></div>
    <div class="card">
      <div class="label">Local workspace backup</div>
      <p>Backups stay in this computer's workspace. Restore creates a separate new workspace and never overwrites or switches the current workspace.</p>
      <div class="row">
        <button class="btn" id="create-backup">Create Backup</button>
        <div id="backup-download"></div>
      </div>
      <pre id="backup-json">No backup created in this session.</pre>
      <div class="row">
        <input type="file" id="restore-archive" accept=".zip,application/zip" aria-label="Choose a Fusion backup archive">
        <button class="btn" id="restore-backup" type="button">Restore to a separate workspace</button>
      </div>
      <pre id="restore-json">Choose a local Fusion backup archive to restore separately.</pre>
    </div>
    <div class="card">
      <div class="label">HYBRID approved HTTPS origins</div>
      <p>HYBRID mode blocks every external origin until you explicitly approve it here or when adding an external provider.</p>
      <div class="row">
        <input id="approved-origin" placeholder="https://provider.example">
        <button class="btn" id="approve-origin">Approve Origin</button>
      </div>
      <div id="approved-destinations"></div>
    </div>
  </section>
</main>
<script nonce="__SCRIPT_NONCE__">
let currentEngId = null;
let privacyMode = 'local_only';
let modelCatalogData = null;
let activeInference = null;
let setupDeferred = false;
let researchReportPreview = null;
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
    const setup = await api('/api/setup');
    renderSetupWizard(setup);
    privacyMode = ov.privacy_mode || privacyMode;
    const cards = [
      ['Privacy Mode', privacyMode],
      ['Profile', ov.resource_profile],
      ['Engagements', ov.engagements_count],
      ['Providers', ov.providers_count],
      ['Agents', ov.agents_count],
      ['CPU Cores', ov.hardware.cpu_cores],
      ['System RAM In Use', `${ov.hardware.ram_used_percent}%`],
      ['Free System RAM', `${ov.hardware.available_ram_gb} GB`],
      ['Dedicated VRAM', ov.hardware.gpu_name
        ? `${ov.hardware.free_vram_mb} / ${ov.hardware.dedicated_vram_mb} MB free`
        : 'Not detected'],
      ['GPU Utilization', ov.hardware.gpu_utilization_percent === null
        ? 'Not reported' : `${ov.hardware.gpu_utilization_percent}%`],
      ['Fusion Process RAM', `${ov.hardware.process_rss_mb} MiB`],
      ['Active Inference', ov.active_inference_count],
      ['Recorded Model Requests', ov.model_usage.total_requests]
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
    document.getElementById('performance-json').textContent = JSON.stringify(ov.performance, null, 2);

    const engs = await api('/api/engagements');
    renderEngagementSelector(engs);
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

    const models = await api('/api/models');
    modelCatalogData = models;
    document.getElementById('models-json').textContent = JSON.stringify(models, null, 2);
    renderInferenceProviders(models.providers || []);
    renderProviderStatuses(models.providers || []);
    renderModelConfiguration(models);
    document.getElementById('agents-json').textContent = JSON.stringify(await api('/api/agents'), null, 2);
    renderCapabilityInventory(await api('/api/research/capabilities'));
    document.getElementById('activity-json').textContent = JSON.stringify(await api('/api/activity'), null, 2);
    const privacy = await api('/api/privacy');
    document.getElementById('privacy-json').textContent = JSON.stringify(privacy, null, 2);
    renderApprovedDestinations(privacy.approved_external_destinations || []);
    if (currentEngId) {
      const id = encodeURIComponent(String(currentEngId));
      const graph = await api(`/api/assets/${id}`);
      document.getElementById('assets-json').textContent = JSON.stringify(graph, null, 2);
      renderAssetGraph(graph);
      document.getElementById('findings-json').textContent = JSON.stringify(await api(`/api/findings/${id}`), null, 2);
      document.getElementById('reports-json').textContent = JSON.stringify(await api(`/api/reports/${id}`), null, 2);
    } else {
      renderAssetGraph(null);
    }
    showStatus('');
  } catch (error) {
    showError(error);
  }
}
function renderCapabilityInventory(data) {
  const body = document.getElementById('capability-rows');
  const rows = [];
  for (const item of data.local_capabilities || []) {
    const row = document.createElement('tr');
    for (const value of [item.name, 'Fusion-owned', item.status, item.description]) {
      const cell = document.createElement('td');
      cell.textContent = value;
      row.appendChild(cell);
    }
    rows.push(row);
  }
  for (const item of data.upstream_reviews || []) {
    const row = document.createElement('tr');
    for (const value of [item.name, item.license, item.status, item.safe_boundary]) {
      const cell = document.createElement('td');
      cell.textContent = value;
      row.appendChild(cell);
    }
    rows.push(row);
  }
  body.replaceChildren(...rows);
}
function renderAssetGraph(graph) {
  const container = document.getElementById('asset-graph');
  const assetEntries = Object.entries((graph && graph.assets) || {}).slice(0, 36);
  if (!assetEntries.length) {
    container.textContent = 'No assets are recorded in this engagement yet.';
    return;
  }
  const width = 900;
  const columns = Math.min(4, assetEntries.length);
  const rows = Math.ceil(assetEntries.length / columns);
  const height = Math.max(150, rows * 116);
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Local asset relationships for the selected engagement');
  svg.setAttribute('width', '100%');
  svg.style.maxHeight = '620px';
  svg.style.background = '#0d131b';
  const positions = new Map();
  assetEntries.forEach(([id], index) => {
    const x = 24 + (index % columns) * (width - 180) / Math.max(1, columns - 1);
    const y = 30 + Math.floor(index / columns) * 116;
    positions.set(id, {x, y});
  });
  for (const edge of (graph.edges || [])) {
    const source = positions.get(edge.source_asset_id);
    const target = positions.get(edge.target_asset_id);
    if (!source || !target) continue;
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    line.setAttribute('x1', String(source.x + 124));
    line.setAttribute('y1', String(source.y + 36));
    line.setAttribute('x2', String(target.x));
    line.setAttribute('y2', String(target.y + 36));
    line.setAttribute('stroke', '#426176');
    line.setAttribute('stroke-width', '2');
    svg.appendChild(line);
    const relation = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    relation.setAttribute('x', String((source.x + target.x + 124) / 2));
    relation.setAttribute('y', String((source.y + target.y + 72) / 2 - 4));
    relation.setAttribute('fill', '#8b9bb4');
    relation.setAttribute('font-size', '11');
    relation.textContent = String(edge.relation || 'related');
    svg.appendChild(relation);
  }
  for (const [id, asset] of assetEntries) {
    const pos = positions.get(id);
    const group = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    rect.setAttribute('x', String(pos.x));
    rect.setAttribute('y', String(pos.y));
    rect.setAttribute('width', '124');
    rect.setAttribute('height', '72');
    rect.setAttribute('rx', '8');
    rect.setAttribute('fill', '#13283a');
    rect.setAttribute('stroke', '#00e5ff');
    group.appendChild(rect);
    const title = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    title.setAttribute('x', String(pos.x + 9));
    title.setAttribute('y', String(pos.y + 24));
    title.setAttribute('fill', '#00e5ff');
    title.setAttribute('font-size', '11');
    title.textContent = String(asset.kind || 'asset').slice(0, 18);
    group.appendChild(title);
    const label = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    label.setAttribute('x', String(pos.x + 9));
    label.setAttribute('y', String(pos.y + 46));
    label.setAttribute('fill', '#e2e8f0');
    label.setAttribute('font-size', '10');
    label.textContent = String(asset.identifier || id).slice(0, 20);
    group.appendChild(label);
    const description = document.createElementNS('http://www.w3.org/2000/svg', 'title');
    description.textContent = `${asset.kind || 'asset'}: ${asset.identifier || id}`;
    group.appendChild(description);
    svg.appendChild(group);
  }
  const note = document.createElement('div');
  note.className = 'notice';
  note.textContent = assetEntries.length === 36 && Object.keys(graph.assets || {}).length > 36
    ? 'Showing the first 36 assets; the JSON view contains the full graph.'
    : `${assetEntries.length} assets, ${(graph.edges || []).length} relationships. View only; no scope is added.`;
  container.replaceChildren(svg, note);
}
function renderSetupWizard(status) {
  const wizard = document.getElementById('setup-wizard');
  const assignments = Object.entries(status.role_assignments || {});
  const databases = (status.databases || []).map(db => `${db.name}: ${db.exists ? `${(db.bytes / 1048576).toFixed(2)} MiB` : 'missing'}`);
  document.getElementById('setup-health').textContent = JSON.stringify({
    workspace_path: status.workspace_path,
    privacy_mode: status.privacy_mode,
    sqlite_databases: databases,
    enabled_local_providers: status.local_providers,
    assigned_model_roles: assignments,
    local_backups: status.backup_count,
  }, null, 2);
  const complete = Boolean(status.acknowledged_at);
  wizard.hidden = complete || setupDeferred;
  if (!complete && !setupDeferred && !wizard.dataset.focused) {
    wizard.dataset.focused = 'true';
    document.getElementById('setup-ack').focus();
  }
}
async function runSetupSmoke() {
  const output = document.getElementById('setup-smoke-result');
  output.textContent = 'Running local checks; no providers are contacted...';
  try {
    output.textContent = JSON.stringify(await api('/api/setup/smoke', {method: 'POST'}), null, 2);
  } catch (error) {
    output.textContent = 'Local smoke checks failed.';
    showError(error);
  }
}
async function saveSetupAcknowledgement() {
  try {
    await api('/api/setup/complete', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({accepted: document.getElementById('setup-ack').checked}),
    });
    setupDeferred = false;
    document.getElementById('setup-wizard').hidden = true;
    await refreshAll();
    showStatus('Local setup acknowledgement saved.');
  } catch (error) { showError(error); }
}
function renderEngagementSelector(engagements) {
  const select = document.getElementById('current-engagement');
  const options = engagements.map(engagement => {
    const option = document.createElement('option');
    option.value = engagement.engagement_id;
    option.textContent = `${engagement.name} (${engagement.status})`;
    return option;
  });
  if (!options.length) {
    const option = document.createElement('option');
    option.value = '';
    option.textContent = 'No engagement created';
    options.push(option);
  }
  select.replaceChildren(...options);
  if (engagements.some(engagement => engagement.engagement_id === currentEngId)) {
    select.value = currentEngId;
  } else {
    currentEngId = engagements[0] ? engagements[0].engagement_id : null;
    select.value = currentEngId || '';
  }
}
function renderInferenceProviders(providers) {
  const select = document.getElementById('infer-provider');
  const previous = select.value;
  const options = providers.map(provider => {
    const option = document.createElement('option');
    option.value = provider.name;
    option.textContent = `${provider.name} (${provider.is_local ? 'local' : 'external'})`;
    return option;
  });
  if (!options.length) {
    const empty = document.createElement('option');
    empty.value = '';
    empty.textContent = 'No providers configured';
    empty.disabled = true;
    empty.selected = true;
    options.push(empty);
  }
  select.replaceChildren(...options);
  if (providers.some(provider => provider.name === previous)) select.value = previous;
}
function renderProviderStatuses(providers) {
  const container = document.getElementById('provider-status-list');
  const rows = providers.map(provider => {
    const row = document.createElement('div');
    row.className = 'provider-row';
    const label = document.createElement('span');
    const status = provider.health && provider.health.reason
      ? `Configuration issue: ${provider.health.reason}`
      : 'Configured; connection not tested';
    label.textContent = `${provider.name} (${provider.kind}) — ${status}`;
    const test = document.createElement('button');
    test.type = 'button';
    test.className = 'btn';
    test.textContent = 'Test connection';
    test.dataset.providerName = provider.name;
    row.append(label, test);
    return row;
  });
  if (!rows.length) {
    const empty = document.createElement('p');
    empty.className = 'notice';
    empty.textContent = 'No inference providers are configured.';
    rows.push(empty);
  }
  container.replaceChildren(...rows);

  const select = document.getElementById('custom-provider');
  const options = providers.filter(provider => provider.is_local && provider.enabled).map(provider => {
    const option = document.createElement('option');
    option.value = provider.name;
    option.textContent = `${provider.name} (${provider.kind})`;
    return option;
  });
  if (!options.length) {
    const option = document.createElement('option');
    option.value = '';
    option.textContent = 'Add a local provider first';
    option.disabled = true;
    option.selected = true;
    options.push(option);
  }
  select.replaceChildren(...options);
  document.getElementById('register-custom-model').disabled = !providers.some(
    provider => provider.is_local && provider.enabled
  );
}
async function testProvider(name, button, label) {
  button.disabled = true;
  label.textContent = `${name} — testing local provider connection...`;
  try {
    const result = await api(`/api/models/providers/${encodeURIComponent(name)}/test`, {method:'POST'});
    label.textContent = result.healthy
      ? `${name} — reachable (${result.latency_ms} ms; model catalog refreshed)`
      : `${name} — unavailable: ${result.reason || 'provider did not respond'}`;
  } catch (error) {
    label.textContent = `${name} — connection test failed: ${error.message}`;
  } finally {
    button.disabled = false;
  }
}
function renderModelConfiguration(models) {
  const discoverSelect = document.getElementById('discover-provider');
  const previousProvider = discoverSelect.value;
  const localProviders = (models.providers || []).filter(provider => provider.is_local && provider.enabled);
  const providerOptions = localProviders.map(provider => {
    const option = document.createElement('option');
    option.value = provider.name;
    option.textContent = `${provider.name} (${provider.kind})`;
    return option;
  });
  if (!providerOptions.length) {
    const option = document.createElement('option');
    option.value = '';
    option.textContent = 'Add a local provider first';
    option.disabled = true;
    option.selected = true;
    providerOptions.push(option);
  }
  discoverSelect.replaceChildren(...providerOptions);
  if (localProviders.some(provider => provider.name === previousProvider)) discoverSelect.value = previousProvider;
  document.getElementById('discover-models').disabled = !localProviders.length;

  const roleSelect = document.getElementById('assignment-role');
  const previousRole = roleSelect.value;
  const roleOptions = (models.task_roles || []).map(role => {
    const option = document.createElement('option');
    option.value = role;
    option.textContent = role.replaceAll('_', ' ');
    return option;
  });
  roleSelect.replaceChildren(...roleOptions);
  if ((models.task_roles || []).includes(previousRole)) {
    roleSelect.value = previousRole;
  } else {
    const savedRole = (models.task_roles || []).find(role => Object.hasOwn(models.role_assignments || {}, role));
    if (savedRole) roleSelect.value = savedRole;
  }

  const modelSelect = document.getElementById('assignment-model');
  const previousModel = modelSelect.value;
  const missingAssignment = (models.missing_role_assignments || {})[roleSelect.value];
  const modelOptions = (models.models || []).map(model => {
    const option = document.createElement('option');
    option.value = `${model.provider_name}:${model.model_id}`;
    option.textContent = `${model.provider_name} — ${model.model_id}`;
    return option;
  });
  if (missingAssignment) {
    const replacementPrompt = document.createElement('option');
    replacementPrompt.value = '';
    replacementPrompt.textContent = `Choose a replacement for ${missingAssignment}`;
    replacementPrompt.disabled = true;
    replacementPrompt.selected = true;
    modelOptions.unshift(replacementPrompt);
  }
  if (!modelOptions.length) {
    const option = document.createElement('option');
    option.value = '';
    option.textContent = 'Discover models first';
    option.disabled = true;
    option.selected = true;
    modelOptions.push(option);
  }
  modelSelect.replaceChildren(...modelOptions);
  const assignedModel = (models.role_assignments || {})[roleSelect.value] || previousModel;
  if (missingAssignment) {
    modelSelect.value = '';
  } else if ((models.models || []).some(model => `${model.provider_name}:${model.model_id}` === assignedModel)) {
    modelSelect.value = assignedModel;
  } else if ((models.models || []).some(model => `${model.provider_name}:${model.model_id}` === previousModel)) {
    modelSelect.value = previousModel;
  }
  renderModelDetails(models.models || []);
  updateAssignmentContext();
}
function renderModelDetails(models) {
  const container = document.getElementById('discovered-model-details');
  const table = document.createElement('table');
  const head = document.createElement('thead');
  const header = document.createElement('tr');
  for (const title of ['Provider', 'Model', 'Context window', 'Capabilities', 'Tools', 'Structured output']) {
    const cell = document.createElement('th');
    cell.textContent = title;
    header.appendChild(cell);
  }
  head.appendChild(header);
  const body = document.createElement('tbody');
  for (const model of models) {
    const row = document.createElement('tr');
    const values = [
      model.provider_name,
      model.model_id,
      model.context_window ? model.context_window.toLocaleString() : 'Not reported',
      (model.capabilities || []).join(', ') || 'Not reported',
      model.supports_tools === null ? 'Not reported' : (model.supports_tools ? 'Yes' : 'No'),
      model.supports_structured_output === null ? 'Not reported' : (model.supports_structured_output ? 'Yes' : 'No')
    ];
    for (const value of values) {
      const cell = document.createElement('td');
      cell.textContent = String(value ?? 'Not reported');
      row.appendChild(cell);
    }
    body.appendChild(row);
  }
  table.append(head, body);
  container.replaceChildren(table);
}
function selectedAssignmentModel() {
  if (!modelCatalogData) return null;
  const key = document.getElementById('assignment-model').value;
  return (modelCatalogData.models || []).find(model => `${model.provider_name}:${model.model_id}` === key) || null;
}
function updateAssignmentContext() {
  if (!modelCatalogData) return;
  const role = document.getElementById('assignment-role').value;
  const model = selectedAssignmentModel();
  const input = document.getElementById('assignment-context');
  const limits = modelCatalogData.context_limits || {};
  const profileMax = Number(limits.max_context_tokens || 1);
  const maximum = Math.max(1, Math.min(profileMax, model && model.context_window ? model.context_window : profileMax));
  input.max = String(maximum);
  const saved = Number((modelCatalogData.role_context_tokens || {})[role] || limits.default_context_tokens || 1);
  const initial = Math.min(maximum, Math.max(1, saved));
  input.value = String(initial);
  const assignment = (modelCatalogData.role_assignments || {})[role];
  const missingAssignment = (modelCatalogData.missing_role_assignments || {})[role];
  document.getElementById('role-assignment-status').textContent = missingAssignment
    ? `Warning: saved model ${missingAssignment} for ${role.replaceAll('_', ' ')} is not currently discovered. Choose an installed replacement and save; the saved assignment will not change until then.`
    : (assignment
      ? `Saved assignment: ${assignment} · ${saved.toLocaleString()} context tokens`
      : 'No model assigned to this role yet.');
  const saveButton = document.getElementById('assign-model');
  saveButton.textContent = missingAssignment ? 'Replace missing assignment' : 'Save role assignment';
  saveButton.disabled = !model;
}
function selectAssignedRoleModel() {
  if (!modelCatalogData) return;
  const role = document.getElementById('assignment-role').value;
  const assigned = (modelCatalogData.role_assignments || {})[role];
  const modelSelect = document.getElementById('assignment-model');
  if ((modelCatalogData.missing_role_assignments || {})[role]) {
    modelSelect.value = '';
  } else if ((modelCatalogData.models || []).some(model => `${model.provider_name}:${model.model_id}` === assigned)) {
    modelSelect.value = assigned;
  }
  updateAssignmentContext();
}
async function discoverModels() {
  const providerName = document.getElementById('discover-provider').value;
  if (!providerName) {
    showStatus('Add and select a configured local provider first.');
    return;
  }
  const button = document.getElementById('discover-models');
  button.disabled = true;
  try {
    const result = await api(`/api/models/providers/${encodeURIComponent(providerName)}/discover`, {method:'POST'});
    await refreshAll();
    showStatus(`Discovered ${result.models.length} model(s) from ${providerName}.`);
  } catch (error) { showError(error); }
  finally { button.disabled = false; }
}
async function assignModel() {
  const model = selectedAssignmentModel();
  const role = document.getElementById('assignment-role').value;
  const context_tokens = Number(document.getElementById('assignment-context').value);
  if (!model || !role || !Number.isInteger(context_tokens) || context_tokens < 1) {
    showStatus('Discover a model, choose a task role, and enter a valid context size.');
    return;
  }
  try {
    await api('/api/models/assign', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({role, provider_name: model.provider_name, model_id: model.model_id, context_tokens})
    });
    await refreshAll();
    showStatus(`Saved ${model.model_id} for ${role} with ${context_tokens} context tokens.`);
  } catch (error) { showError(error); }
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
  const api_key_env = document.getElementById('prov-api-key-env').value.trim() || null;
  const timeout_seconds = Number(document.getElementById('prov-timeout').value);
  const max_concurrent = Number(document.getElementById('prov-concurrency').value);
  const cost_per_1k_tokens_usd = Number(document.getElementById('prov-cost').value);
  if (!name) {
    showStatus('Enter a provider name.');
    return;
  }
  const localKinds = ['ollama', 'local_ollama', 'lm_studio', 'llama_cpp'];
  let externalProvider = !base_url && !localKinds.includes(kind);
  if (base_url) {
    try {
      const hostname = new URL(base_url).hostname.toLowerCase();
      externalProvider = !['localhost', '127.0.0.1', '[::1]'].includes(hostname)
        && !/^127\./.test(hostname);
    } catch (_) {
      externalProvider = true;
    }
  }
  const approveExternal = privacyMode === 'hybrid' && externalProvider;
  if (approveExternal && !window.confirm('Approve this HTTPS origin for external model requests in HYBRID mode?')) return;
  try {
    await api('/api/models/providers', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({
        name, kind, base_url, api_key_env, timeout_seconds, max_concurrent,
        cost_per_1k_tokens_usd, confirm_external_egress: approveExternal
      })
    });
    await refreshAll();
    showStatus('Provider registered. Network access remains subject to the selected privacy mode.');
  } catch (error) { showError(error); }
}
async function registerCustomModel() {
  const provider_name = document.getElementById('custom-provider').value;
  const model_id = document.getElementById('custom-model-id').value.trim();
  const rawContext = document.getElementById('custom-context').value.trim();
  const context_window = rawContext ? Number(rawContext) : null;
  if (!provider_name || !model_id || (context_window !== null && !Number.isInteger(context_window))) {
    showStatus('Choose a local provider, enter its exact model ID, and use a whole-number context window.');
    return;
  }
  try {
    const result = await api('/api/models/custom', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({provider_name, model_id, context_window})
    });
    document.getElementById('custom-model-id').value = '';
    document.getElementById('custom-context').value = '';
    await refreshAll();
    document.getElementById('custom-model-status').textContent =
      `${result.model_id} was saved for ${provider_name}. Provider compatibility was not probed.`;
  } catch (error) { showError(error); }
}
async function runInference() {
  const provider_name = document.getElementById('infer-provider').value;
  const model_id = document.getElementById('infer-model').value.trim();
  const prompt = document.getElementById('infer-prompt').value.trim();
  const classification = document.getElementById('infer-classification').value;
  if (!provider_name || !model_id || !prompt) {
    showStatus('Select a provider and enter a model ID and prompt.');
    return;
  }
  let explicit_approval = false;
  if (classification === 'sensitive' || classification === 'restricted') {
    if (!window.confirm(`Approve sending ${classification.toUpperCase()} prompt data to this provider?`)) return;
    explicit_approval = true;
  }
  const button = document.getElementById('run-inference');
  const cancelButton = document.getElementById('cancel-inference');
  const resultNode = document.getElementById('inference-result');
  const requestId = crypto.randomUUID();
  const controller = new AbortController();
  activeInference = {requestId, controller};
  button.disabled = true;
  cancelButton.disabled = false;
  resultNode.textContent = '';
  try {
    const response = await fetch('/api/models/infer/stream', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      credentials:'same-origin',
      signal:controller.signal,
      body: JSON.stringify({
        request_id: requestId,
        provider_name,
        model_id,
        prompt,
        classification,
        explicit_approval,
        require_json: document.getElementById('infer-json').checked
      })
    });
    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const error = await response.json();
        if (error && error.detail) detail = String(error.detail);
      } catch (_) { /* Keep the HTTP status when no JSON error is returned. */ }
      throw new Error(detail);
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let completed = false;
    let wasCancelled = false;
    while (true) {
      const {value, done} = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, {stream:true});
      const events = buffer.split('\n\n');
      buffer = events.pop() || '';
      for (const event of events) {
        const dataLine = event.split('\n').find(line => line.startsWith('data:'));
        if (!dataLine) continue;
        const payload = JSON.parse(dataLine.slice(5).trim());
        if (payload.type === 'token') {
          resultNode.textContent += payload.content;
        } else if (payload.type === 'done') {
          resultNode.textContent = JSON.stringify(payload.result, null, 2);
          completed = true;
        } else if (payload.type === 'cancelled') {
          if (payload.content) resultNode.textContent = payload.content;
          wasCancelled = true;
          showStatus('Inference cancelled; partial text remains visible.');
          completed = true;
        } else if (payload.type === 'error') {
          throw new Error(payload.message || 'Provider stream failed.');
        }
      }
    }
    if (!completed && !controller.signal.aborted) {
      showStatus('Provider stream ended before a completion event arrived.');
    }
    if (completed && !wasCancelled && !controller.signal.aborted) {
      showStatus('Inference completed; usage and latency were recorded locally.');
    }
  } catch (error) {
    if (controller.signal.aborted) {
      showStatus('Inference cancelled.');
    } else {
      showError(error);
    }
  } finally {
    if (activeInference && activeInference.requestId === requestId) activeInference = null;
    await refreshAll();
    button.disabled = false;
    cancelButton.disabled = true;
  }
}
async function runLocalBenchmark() {
  const provider_name = document.getElementById('infer-provider').value;
  const model_id = document.getElementById('infer-model').value.trim();
  const output = document.getElementById('model-benchmark-result');
  if (!provider_name || !model_id) {
    showStatus('Select a provider and enter its local model ID.');
    return;
  }
  if (!window.confirm('Run one fixed benign prompt on this local model? This uses your computer for inference.')) return;
  output.textContent = 'Running the fixed local benchmark...';
  try {
    output.textContent = JSON.stringify(await api('/api/models/benchmark', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({provider_name, model_id, runs: 1}),
    }), null, 2);
    await refreshAll();
  } catch (error) {
    output.textContent = 'Benchmark was refused or the provider failed.';
    showError(error);
  }
}
async function cancelInference() {
  if (!activeInference) return;
  const current = activeInference;
  document.getElementById('cancel-inference').disabled = true;
  try {
    await api('/api/models/infer/cancel', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({request_id: current.requestId})
    });
  } catch (_) { /* Aborting the stream still releases the browser request. */ }
  current.controller.abort();
}
async function inspectArtifact() {
  const file = document.getElementById('artifact-file').files[0];
  const saveEvidence = document.getElementById('artifact-save-evidence').checked;
  const output = document.getElementById('artifact-result');
  if (!file) { showStatus('Choose a file first.'); return; }
  if (file.size > 25 * 1048576) { showStatus('File exceeds the 25 MiB limit.'); return; }
  if (saveEvidence && !currentEngId) { showStatus('Select an engagement before saving evidence.'); return; }
  output.textContent = 'Inspecting file metadata locally...';
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = '';
    for (let offset = 0; offset < bytes.length; offset += 32768) {
      binary += String.fromCharCode(...bytes.subarray(offset, offset + 32768));
    }
    const result = await api('/api/research/inspect-artifact', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        filename: file.name,
        content_base64: btoa(binary),
        save_evidence: saveEvidence,
        engagement_id: saveEvidence ? currentEngId : null,
      }),
    });
    output.textContent = JSON.stringify(result, null, 2);
    showStatus(saveEvidence ? 'Metadata report saved; the original file was not retained.' : 'Metadata review finished; the original file was not retained.');
  } catch (error) {
    output.textContent = 'Inspection failed.';
    showError(error);
  }
}
async function analyzeSpec() {
  const file = document.getElementById('spec-file').files[0];
  const output = document.getElementById('spec-json');
  if (!file) { showStatus('Choose a specification file first.'); return; }
  output.textContent = 'Analyzing...';
  try {
    const result = await api('/api/api-spec/analyze', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({content: await file.text()}),
    });
    output.textContent = JSON.stringify(result, null, 2);
  } catch (error) {
    output.textContent = 'Analysis failed.';
    showError(error);
  }
}
function kbCell(row, text) {
  const cell = document.createElement('td');
  cell.textContent = text;
  row.appendChild(cell);
  return cell;
}
function kbButton(parent, label, handler) {
  const button = document.createElement('button');
  button.className = 'btn';
  button.textContent = label;
  button.addEventListener('click', handler);
  parent.appendChild(button);
}
let kbPoll = null;
async function refreshKnowledge() {
  const data = await api('/api/knowledge');
  document.getElementById('kb-storage').textContent =
    `Storage: ${(data.storage_bytes / 1048576).toFixed(2)} MiB. Embedding model: ${data.embedding_model || 'none assigned (keyword search only)'}.`;
  const datasets = document.getElementById('kb-datasets');
  datasets.replaceChildren();
  data.datasets.forEach(item => {
    const row = document.createElement('tr');
    kbCell(row, item.name);
    kbCell(row, `${item.licence}${item.licence_reviewed ? ' (operator reviewed)' : ' (unverified)'}`);
    kbCell(row, `${item.documents} (${item.chunks} chunks)`);
    const state = item.indexing ? 'Embedding' : item.embed_error ? 'Failed: ' + item.embed_error :
      item.embedding_interrupted ? 'Interrupted; resume available' :
      item.pending_chunks ? 'Keyword only; pending vectors' : 'Semantic ready';
    kbCell(row, `${state}; vectors ${item.embedded_chunks}/${item.chunks}; pending ${item.pending_chunks}`);
    const actions = kbCell(row, '');
    kbButton(actions, 'Sources', () => { document.getElementById('kb-detail').textContent = JSON.stringify(item, null, 2); });
    kbButton(actions, item.embedding_interrupted ? 'Resume' : 'Embed', () => kbRun('kb-detail', () => api(`/api/knowledge/datasets/${item.id}/embed`, {method: 'POST'})));
    kbButton(actions, 'Delete', () => {
      if (window.confirm(`Delete dataset ${item.name}? Existing backups keep their copy.`)) {
        kbRun('kb-detail', () => api(`/api/knowledge/datasets/${item.id}`, {method: 'DELETE'}));
      }
    });
    datasets.appendChild(row);
  });
  const catalogue = document.getElementById('kb-catalogue');
  catalogue.replaceChildren();
  data.catalogue.forEach(item => {
    const row = document.createElement('tr');
    kbCell(row, item.name);
    kbCell(row, item.category);
    kbCell(row, item.url || item.note);
    kbCell(row, item.importable ? item.licence : 'do not import');
    catalogue.appendChild(row);
  });
  document.getElementById('kb-filter').dispatchEvent(new Event('input'));
  clearTimeout(kbPoll);
  if (data.datasets.some(item => item.indexing) && document.getElementById('knowledge').classList.contains('active')) {
    kbPoll = setTimeout(() => refreshKnowledge().catch(showError), 1500);
  }
}
async function kbRun(target, action, render) {
  const output = document.getElementById(target);
  output.textContent = 'Working...';
  let result;
  try {
    result = await action();
    if (render) render(output, result);
    else output.textContent = JSON.stringify(result, null, 2);
  } catch (error) {
    output.textContent = 'Request failed.';
    showError(error);
    return null;
  }
  try { await refreshKnowledge(); } catch (error) { showError(error); }
  return result;
}
function renderKnowledgeResult(container, result) {
  container.replaceChildren();
  const sources = Array.isArray(result.sources) ? result.sources :
    Array.isArray(result.hits) ? result.hits : [];
  const isAnswer = Object.prototype.hasOwnProperty.call(result, 'answer');
  const heading = document.createElement('h3');
  heading.textContent = isAnswer ? 'Answer and source passages' : 'Search results and source passages';
  container.appendChild(heading);

  if (isAnswer) {
    const answer = document.createElement('pre');
    answer.className = 'kb-answer';
    answer.textContent = result.answer || result.note || 'No answer was generated.';
    container.appendChild(answer);
  }

  const statusParts = [];
  if (result.citation_status) statusParts.push(`Citation status: ${result.citation_status}.`);
  if (result.mode || result.search_mode) statusParts.push(`Search mode: ${result.mode || result.search_mode}.`);
  if (result.note) statusParts.push(result.note);
  if (statusParts.length) {
    const status = document.createElement('p');
    status.className = 'notice';
    status.textContent = statusParts.join(' ');
    container.appendChild(status);
  }

  const sourceHeading = document.createElement('h3');
  sourceHeading.textContent = `Source passages (${sources.length})`;
  container.appendChild(sourceHeading);
  if (!sources.length) {
    const empty = document.createElement('p');
    empty.className = 'notice';
    empty.textContent = 'No matching source passages were returned.';
    container.appendChild(empty);
    return;
  }

  sources.forEach((source, index) => {
    const details = document.createElement('details');
    details.className = 'kb-source';
    details.open = index === 0;
    const summary = document.createElement('summary');
    const citation = source.citation ?? source.citation_number ?? index + 1;
    const lineRange = source.line_start != null
      ? ` · lines ${source.line_start}–${source.line_end ?? source.line_start}`
      : '';
    summary.textContent = `[${citation}] ${source.dataset || 'Unknown dataset'} / ${source.document || 'Unknown document'}${lineRange}`;
    details.appendChild(summary);

    const passage = document.createElement('pre');
    passage.textContent = typeof source.text === 'string' && source.text
      ? source.text : 'No passage text was returned for this source.';
    details.appendChild(passage);

    const metadata = [
      ['Licence', source.licence],
      ['Source', source.source_url],
      ['Provenance', source.provenance_note],
    ].filter(([, value]) => value);
    if (metadata.length) {
      const note = document.createElement('p');
      note.className = 'notice';
      note.textContent = metadata.map(([label, value]) => `${label}: ${value}`).join(' · ');
      details.appendChild(note);
    }
    container.appendChild(details);
  });

  if (isAnswer) {
    const caution = document.createElement('p');
    caution.className = 'notice';
    caution.textContent = 'Citation references do not prove that a passage supports a claim. Review each passage before relying on the answer.';
    container.appendChild(caution);
  }
}
function renderThresholdComparison(container, report) {
  container.replaceChildren();
  const heading = document.createElement('h3');
  heading.textContent = 'Keyword relevance filter tradeoffs';
  container.appendChild(heading);

  const note = document.createElement('p');
  note.className = 'notice';
  note.textContent = `${report.question_count} labelled questions across ${report.dataset_names.join(', ')}. Values are filter-on minus filter-off for the same corpus and questions; a lower false-positive rate is better. This is a retrieval proxy, not human-judged answer support.`;
  container.appendChild(note);

  const table = document.createElement('table');
  table.className = 'kb-metrics';
  const head = document.createElement('thead');
  const headerRow = document.createElement('tr');
  ['Metric', 'Filter on', 'Filter off', 'Difference'].forEach(label => {
    const cell = document.createElement('th');
    cell.textContent = label;
    headerRow.appendChild(cell);
  });
  head.appendChild(headerRow);
  table.appendChild(head);

  const body = document.createElement('tbody');
  const metrics = [
    ['top1_accuracy', 'Top-1 accuracy'],
    ['precision_at_3', 'Precision at 3'],
    ['recall_at_3', 'Recall at 3'],
    ['mean_reciprocal_rank', 'Mean reciprocal rank'],
    ['expected_citation_retrieval_recall', 'Expected source recall'],
    ['unanswerable_false_positive_rate', 'Unanswerable false-positive rate'],
  ];
  const enabled = report.variants.enabled;
  const disabled = report.variants.disabled;
  metrics.forEach(([key, label]) => {
    const row = document.createElement('tr');
    const name = document.createElement('th');
    name.textContent = label;
    row.appendChild(name);
    [enabled[key], disabled[key]].forEach(value => {
      const cell = document.createElement('td');
      cell.textContent = typeof value === 'number' ? `${(value * 100).toFixed(1)}%` : 'Not measured';
      row.appendChild(cell);
    });
    const delta = report.delta_enabled_minus_disabled[key];
    const difference = document.createElement('td');
    if (typeof delta === 'number') {
      difference.textContent = `${delta > 0 ? '+' : ''}${(delta * 100).toFixed(1)} pp`;
      if (delta !== 0) {
        const falsePositiveMetric = key === 'unanswerable_false_positive_rate';
        difference.className = (falsePositiveMetric ? delta < 0 : delta > 0)
          ? 'kb-delta-positive' : 'kb-delta-negative';
      }
    } else {
      difference.textContent = 'Not measured';
    }
    row.appendChild(difference);
    body.appendChild(row);
  });
  table.appendChild(body);
  container.appendChild(table);

  const description = document.createElement('p');
  description.className = 'notice';
  description.textContent = report.keyword_relevance_filter.description;
  container.appendChild(description);
}
function kbPost(path, body) {
  return api(path, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
}
async function kbEvaluateLocalRetrieval(useLocalEmbeddings) {
  const file = document.getElementById('kb-retrieval-manifest').files[0];
  if (!file) { showStatus('Choose a local retrieval question manifest first.'); return; }
  if (file.size > 256 * 1024) { showStatus('Question manifest exceeds the 256 KiB limit.'); return; }
  let manifest;
  try {
    manifest = JSON.parse(await file.text());
  } catch (error) {
    showStatus('Question manifest must contain valid JSON.');
    return;
  }
  const suffix = useLocalEmbeddings ? '?use_local_embeddings=true' : '';
  return kbRun('kb-analysis', () => kbPost(
    `/api/knowledge/evaluate-retrieval/local${suffix}`, manifest,
  ));
}
async function kbEvaluateLocalThresholds() {
  const file = document.getElementById('kb-retrieval-manifest').files[0];
  if (!file) { showStatus('Choose a local retrieval question manifest first.'); return; }
  if (file.size > 256 * 1024) { showStatus('Question manifest exceeds the 256 KiB limit.'); return; }
  let manifest;
  try {
    manifest = JSON.parse(await file.text());
  } catch (error) {
    showStatus('Question manifest must contain valid JSON.');
    return;
  }
  return kbRun(
    'kb-analysis',
    () => kbPost('/api/knowledge/evaluate-retrieval/local/thresholds', manifest),
    renderThresholdComparison,
  );
}
function kbImport() {
  const file = document.getElementById('kb-file').files[0];
  const dataset = document.getElementById('kb-dataset').value.trim();
  const licence = document.getElementById('kb-licence').value.trim();
  if (!file || !dataset || !licence) { showStatus('Dataset name, licence and file are required.'); return; }
  if (file.size > 5 * 1048576) { showStatus('File exceeds the 5 MiB limit.'); return; }
  kbRun('kb-import-result', async () => kbPost('/api/knowledge/import', {
    dataset, licence, licence_url: document.getElementById('kb-licence-url').value.trim(),
    provenance_note: document.getElementById('kb-provenance-note').value.trim(),
    licence_reviewed: document.getElementById('kb-licence-reviewed').checked,
    filename: file.name,
    source_url: document.getElementById('kb-source').value.trim(), content: await file.text(),
  }));
}
function clearResearchReportPreview() {
  researchReportPreview = null;
  document.getElementById('research-report-preview').textContent =
    'Choose a report, confirm authority, and request a local preview. Preview text is not saved.';
  const reviewed = document.getElementById('research-report-identifiers');
  reviewed.checked = false;
  reviewed.disabled = true;
  document.getElementById('research-report-import').disabled = true;
}
async function researchReportPayload() {
  const file = document.getElementById('research-report-file').files[0];
  if (!file) { showStatus('Choose a text report file first.'); return; }
  if (file.size > 5 * 1048576) { showStatus('Report exceeds the 5 MiB limit.'); return; }
  const dataset = document.getElementById('research-report-dataset').value.trim();
  const licence = document.getElementById('research-report-licence').value.trim();
  if (!dataset || !licence) { showStatus('Dataset name and licence are required.'); return; }
  if (!document.getElementById('research-report-authorized').checked) {
    showStatus('Confirm authority before previewing the report.');
    return;
  }
  return {
    source_tool: document.getElementById('research-report-tool').value,
    dataset,
    licence,
    licence_url: document.getElementById('research-report-licence-url').value.trim(),
    source_url: document.getElementById('research-report-source').value.trim(),
    filename: file.name,
    content: await file.text(),
    authorized_use_confirmed: true,
  };
}
async function previewResearchReport() {
  let payload;
  try { payload = await researchReportPayload(); } catch (error) { showError(error); return; }
  if (!payload) return;
  const result = document.getElementById('research-report-result');
  const preview = document.getElementById('research-report-preview');
  result.textContent = 'Generating a non-persistent local preview...';
  preview.textContent = 'Previewing...';
  try {
    const response = await kbPost('/api/research/preview-report', payload);
    researchReportPreview = {
      fingerprint: JSON.stringify(payload),
      sha256: response.preview_sha256,
    };
    preview.textContent = response.sanitized_preview;
    result.textContent = JSON.stringify({
      preview_sha256: response.preview_sha256,
      redacted_email_patterns: response.redacted_email_patterns,
      redacted_phone_patterns: response.redacted_phone_patterns,
      persisted: response.persisted,
      note: response.note,
    }, null, 2);
    document.getElementById('research-report-identifiers').disabled = false;
    document.getElementById('research-report-import').disabled =
      !document.getElementById('research-report-identifiers').checked;
  } catch (error) {
    clearResearchReportPreview();
    result.textContent = 'Preview failed.';
    showError(error);
  }
}
async function kbImportResearchReport() {
  if (!researchReportPreview) {
    showStatus('Preview the sanitized report before importing it.');
    return;
  }
  if (!document.getElementById('research-report-identifiers').checked) {
    showStatus('Review the sanitized preview before importing the report.');
    return;
  }
  let payload;
  try { payload = await researchReportPayload(); } catch (error) { showError(error); return; }
  if (!payload) return;
  if (JSON.stringify(payload) !== researchReportPreview.fingerprint) {
    clearResearchReportPreview();
    showStatus('Report or metadata changed; request a new sanitized preview.');
    return;
  }
  payload.preview_sha256 = researchReportPreview.sha256;
  payload.direct_identifiers_reviewed = true;
  const imported = await kbRun('research-report-result', () =>
    kbPost('/api/research/import-report', payload)
  );
  if (imported) clearResearchReportPreview();
}
function kbQuery(path) {
  const query = document.getElementById('kb-query').value.trim();
  if (query) kbRun('kb-results', () => kbPost(path, {query}), renderKnowledgeResult);
}
function kbAnalyze() {
  const file = document.getElementById('kb-log').files[0];
  if (!file) { showStatus('Choose a log file first.'); return; }
  if (file.size > 5 * 1048576) { showStatus('File exceeds the 5 MiB limit.'); return; }
  kbRun('kb-analysis', async () => kbPost('/api/knowledge/analyze-log', {content: await file.text()}));
}
function kbAnalyzeSource() {
  const file = document.getElementById('kb-source-file').files[0];
  if (!file) { showStatus('Choose a Python source file first.'); return; }
  if (file.size > 500000) { showStatus('Source file exceeds the 500,000-byte limit.'); return; }
  kbRun('kb-source-results', async () => kbPost('/api/knowledge/analyze-source', {
    filename: file.name, content: await file.text(),
  }));
}
function kbScoreCvss() {
  const vector = document.getElementById('kb-cvss-vector').value.trim();
  if (!vector) { showStatus('Enter a complete CVSS vector.'); return; }
  kbRun('kb-cvss-result', () => kbPost('/api/knowledge/cvss-score', {vector}));
}
async function searchMemory() {
  const q = document.getElementById('mem-query').value.trim();
  if (!q) return;
  if (!currentEngId) {
    showStatus('Create or select an engagement before searching its memory.');
    return;
  }
  try {
    const params = new URLSearchParams({q, engagement_id: String(currentEngId)});
    document.getElementById('memory-json').textContent = JSON.stringify(await api(`/api/memory/search?${params.toString()}`), null, 2);
    showStatus('');
  } catch (error) { showError(error); }
}
async function pruneMemory() {
  try {
    document.getElementById('memory-json').textContent = JSON.stringify(await api('/api/memory/prune', {method:'POST'}), null, 2);
    showStatus('Expired memory entries were pruned.');
  } catch (error) { showError(error); }
}
async function createBackup() {
  try {
    const backup = await api('/api/backups', {method:'POST'});
    document.getElementById('backup-json').textContent = JSON.stringify(backup, null, 2);
    const link = document.createElement('a');
    link.href = `/api/backups/${encodeURIComponent(backup.file_name)}`;
    link.download = backup.file_name;
    link.textContent = 'Download local backup';
    document.getElementById('backup-download').replaceChildren(link);
    showStatus('Backup saved to the local workspace.');
  } catch (error) { showError(error); }
}
async function restoreBackup() {
  const file = document.getElementById('restore-archive').files[0];
  const output = document.getElementById('restore-json');
  if (!file) { showStatus('Choose a local backup archive first.'); return; }
  if (file.size > 512 * 1048576) { showStatus('Backup upload exceeds the 512 MiB limit.'); return; }
  if (!window.confirm('Restore this backup into a new, separate workspace? The current workspace will not change.')) return;
  output.textContent = 'Restoring into a separate workspace...';
  try {
    const restored = await api('/api/backups/restore', {
      method: 'POST',
      headers: {'Content-Type': 'application/zip'},
      body: file,
    });
    output.textContent = JSON.stringify(restored, null, 2);
    showStatus('Backup restored separately. The current workspace remains active.');
  } catch (error) {
    output.textContent = 'Backup restore was refused.';
    showError(error);
  }
}
async function downloadReport(format) {
  if (!currentEngId) { showStatus('Select an engagement before downloading its report.'); return; }
  const id = encodeURIComponent(String(currentEngId));
  try {
    let blob;
    let extension = format;
    if (format === 'pdf') {
      const response = await fetch(`/api/reports/${id}/pdf`, {credentials: 'same-origin'});
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      blob = await response.blob();
    } else {
      const bundle = await api(`/api/reports/${id}`);
      const mime = format === 'json' || format === 'sarif' ? 'application/json' : 'text/markdown';
      blob = new Blob([bundle[format] || ''], {type: `${mime};charset=utf-8`});
      extension = format === 'markdown' ? 'md' : format;
    }
    const anchor = document.createElement('a');
    const url = URL.createObjectURL(blob);
    anchor.href = url;
    anchor.download = `Fusion-${String(currentEngId).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 80)}.${extension}`;
    anchor.click();
    URL.revokeObjectURL(url);
    showStatus(`${format.toUpperCase()} report downloaded.`);
  } catch (error) { showError(error); }
}
function renderApprovedDestinations(destinations) {
  const container = document.getElementById('approved-destinations');
  const rows = destinations.map(origin => {
    const row = document.createElement('div');
    row.className = 'row';
    const label = document.createElement('span');
    label.textContent = origin;
    const revoke = document.createElement('button');
    revoke.type = 'button';
    revoke.className = 'btn danger';
    revoke.textContent = 'Revoke';
    revoke.addEventListener('click', () => revokeExternalOrigin(origin));
    row.append(label, revoke);
    return row;
  });
  container.replaceChildren(...rows);
}
async function approveExternalOrigin() {
  const destination = document.getElementById('approved-origin').value.trim();
  if (!destination) {
    showStatus('Enter an HTTPS origin to approve.');
    return;
  }
  if (!window.confirm(`Approve ${destination} for external requests in HYBRID mode?`)) return;
  try {
    const result = await api('/api/privacy/destinations/approve', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({destination, confirm_external_egress: true})
    });
    document.getElementById('approved-origin').value = '';
    await refreshAll();
    showStatus(`Approved ${result.approved}.`);
  } catch (error) { showError(error); }
}
async function revokeExternalOrigin(destination) {
  if (!window.confirm(`Revoke ${destination}? HYBRID mode will block it.`)) return;
  try {
    await api('/api/privacy/destinations/revoke', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({destination})
    });
    await refreshAll();
    showStatus(`Revoked ${destination}.`);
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
document.getElementById('register-custom-model').addEventListener('click', registerCustomModel);
document.getElementById('provider-status-list').addEventListener('click', event => {
  const button = event.target.closest('button[data-provider-name]');
  if (!button) return;
  const label = button.parentElement.querySelector('span');
  testProvider(button.dataset.providerName, button, label);
});
document.getElementById('current-engagement').addEventListener('change', event => {
  currentEngId = event.target.value || null;
  refreshAll();
});
document.getElementById('discover-models').addEventListener('click', discoverModels);
document.getElementById('assignment-role').addEventListener('change', selectAssignedRoleModel);
document.getElementById('assignment-model').addEventListener('change', updateAssignmentContext);
document.getElementById('assign-model').addEventListener('click', assignModel);
document.getElementById('run-inference').addEventListener('click', runInference);
document.getElementById('benchmark-local-model').addEventListener('click', runLocalBenchmark);
document.getElementById('cancel-inference').addEventListener('click', cancelInference);
document.getElementById('analyze-spec').addEventListener('click', analyzeSpec);
document.getElementById('inspect-artifact').addEventListener('click', inspectArtifact);
document.getElementById('kb-filter').addEventListener('input', event => {
  const needle = event.target.value.toLowerCase();
  document.querySelectorAll('#kb-catalogue tr').forEach(row => { row.hidden = !row.textContent.toLowerCase().includes(needle); });
});
document.getElementById('kb-import').addEventListener('click', kbImport);
document.getElementById('research-report-preview-button').addEventListener('click', previewResearchReport);
document.getElementById('research-report-import').addEventListener('click', kbImportResearchReport);
document.getElementById('research-report-identifiers').addEventListener('change', event => {
  document.getElementById('research-report-import').disabled =
    !event.target.checked || !researchReportPreview;
});
for (const id of [
  'research-report-tool',
  'research-report-dataset',
  'research-report-licence',
  'research-report-licence-url',
  'research-report-source',
  'research-report-file',
  'research-report-authorized',
]) {
  const input = document.getElementById(id);
  input.addEventListener('input', clearResearchReportPreview);
  input.addEventListener('change', clearResearchReportPreview);
}
document.getElementById('kb-search').addEventListener('click', () => kbQuery('/api/knowledge/search'));
document.getElementById('kb-ask').addEventListener('click', () => kbQuery('/api/knowledge/ask'));
document.getElementById('kb-analyze').addEventListener('click', kbAnalyze);
document.getElementById('kb-analyze-source').addEventListener('click', kbAnalyzeSource);
document.getElementById('kb-score-cvss').addEventListener('click', kbScoreCvss);
document.getElementById('kb-guidance').addEventListener('click', () => kbRun('kb-analysis', () => api('/api/knowledge/guidance')));
document.getElementById('kb-evaluate').addEventListener('click', () => kbRun('kb-analysis', () => api('/api/knowledge/evaluate', {method: 'POST'})));
document.getElementById('kb-evaluate-model').addEventListener('click', () => kbRun('kb-analysis', () => api('/api/knowledge/evaluate?use_model=true', {method: 'POST'})));
document.getElementById('kb-evaluate-retrieval').addEventListener('click', () => kbRun('kb-analysis', () => api('/api/knowledge/evaluate-retrieval', {method: 'POST'})));
document.getElementById('kb-evaluate-semantic').addEventListener('click', () => kbRun('kb-analysis', () => api('/api/knowledge/evaluate-retrieval?use_local_embeddings=true', {method: 'POST'})));
document.getElementById('kb-evaluate-local-retrieval').addEventListener('click', () => kbEvaluateLocalRetrieval(false));
document.getElementById('kb-evaluate-local-semantic').addEventListener('click', () => kbEvaluateLocalRetrieval(true));
document.getElementById('kb-evaluate-local-thresholds').addEventListener('click', kbEvaluateLocalThresholds);
document.querySelector('[data-page="knowledge"]').addEventListener('click', () => refreshKnowledge().catch(showError));
document.getElementById('search-memory').addEventListener('click', searchMemory);
document.getElementById('prune-memory').addEventListener('click', pruneMemory);
document.getElementById('create-backup').addEventListener('click', createBackup);
document.getElementById('restore-backup').addEventListener('click', restoreBackup);
document.querySelectorAll('.report-download').forEach(button => {
  button.addEventListener('click', () => downloadReport(button.dataset.format));
});
document.getElementById('setup-ack').addEventListener('change', event => {
  document.getElementById('setup-complete').disabled = !event.target.checked;
});
document.getElementById('setup-complete').addEventListener('click', saveSetupAcknowledgement);
document.getElementById('setup-run-smoke').addEventListener('click', runSetupSmoke);
document.getElementById('setup-open-models').addEventListener('click', () => {
  setupDeferred = true;
  document.getElementById('setup-wizard').hidden = true;
  showPage('models', document.querySelector('[data-page="models"]'));
});
document.getElementById('approve-origin').addEventListener('click', approveExternalOrigin);
document.getElementById('apply-privacy-mode').addEventListener('click', setPrivacyMode);
window.addEventListener('pagehide', () => {
  if (!activeInference) return;
  const body = new Blob(
    [JSON.stringify({request_id: activeInference.requestId})],
    {type:'application/json'}
  );
  navigator.sendBeacon('/api/models/infer/cancel', body);
});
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
        host = request.headers.get("host", "")
        if not is_local_destination(f"{request.url.scheme}://{host}"):
            return JSONResponse(
                status_code=403,
                content={"detail": "dashboard requests must use a loopback host"},
            )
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

    @app.get("/favicon.ico")
    def favicon() -> Response:
        return Response(status_code=204)

    @app.get("/api/setup")
    def setup_status() -> dict[str, Any]:
        database_names = ("control_plane.db", "memory.db", "knowledge.db", "evidence.db")
        database_paths = [
            cp.layout.databases / name if name != "evidence.db" else cp.layout.evidence / name
            for name in database_names
        ]
        local_providers = [
            item.name for item in cp.model_router.list_profiles() if item.is_local and item.enabled
        ]
        return {
            "acknowledged_at": cp.first_run_acknowledged_at(),
            "workspace_path": str(cp.workspace_dir),
            "privacy_mode": cp.egress.mode.value,
            "databases": [
                {
                    "name": path.name,
                    "exists": path.is_file(),
                    "bytes": path.stat().st_size if path.is_file() else 0,
                }
                for path in database_paths
            ],
            "local_providers": local_providers,
            "role_assignments": cp.model_router.get_role_assignments(),
            "backup_count": sum(1 for path in cp.layout.backups.glob("*.zip") if path.is_file()),
        }

    @app.post("/api/setup/smoke")
    def run_local_smoke_checks() -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        paths = (
            cp.layout.databases / "control_plane.db",
            cp.layout.databases / "memory.db",
            cp.layout.databases / "knowledge.db",
            cp.layout.evidence / "evidence.db",
        )
        for path in paths:
            try:
                connection = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
                try:
                    result = connection.execute("PRAGMA integrity_check").fetchone()
                finally:
                    connection.close()
                checks.append(
                    {
                        "name": f"sqlite:{path.name}",
                        "passed": bool(path.is_file() and result and result[0] == "ok"),
                        "result": result[0] if result else "no result",
                    }
                )
            except sqlite3.Error as exc:
                checks.append({"name": f"sqlite:{path.name}", "passed": False, "result": str(exc)})

        log_result = analyze_log("Failed password for demo from 192.0.2.10 port 50000")
        checks.append(
            {
                "name": "defensive-log-classifier",
                "passed": "authentication_failure" in log_result["totals"],
                "result": "synthetic fixture classified locally",
            }
        )
        artifact_result = inspect_artifact("smoke.txt", b"Fusion local metadata smoke fixture")
        checks.append(
            {
                "name": "static-artifact-hash",
                "passed": len(artifact_result["sha256"]) == 64 and not artifact_result["executed"],
                "result": "synthetic bytes inspected without execution",
            }
        )
        return {
            "passed": all(item["passed"] for item in checks),
            "external_requests": 0,
            "model_requests": 0,
            "checks": checks,
        }

    @app.post("/api/setup/complete")
    def complete_setup(req: SetupAcknowledgementRequest) -> dict[str, str]:
        if not req.accepted:
            raise HTTPException(
                status_code=409, detail="explicit setup acknowledgement is required"
            )
        return {"acknowledged_at": cp.acknowledge_first_run()}

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        hw = HardwareDetector.detect(str(cp.workspace_dir))
        pressure = cp.governor.evaluate_pressure(
            available_ram_gb=hw.available_ram_gb,
            free_vram_mb=hw.free_vram_mb,
            has_gpu=hw.has_nvidia_gpu,
        )
        hardware = hw.model_dump(mode="json")
        hardware["ram_used_percent"] = (
            round(100 * (hw.total_ram_gb - hw.available_ram_gb) / hw.total_ram_gb, 1)
            if hw.total_ram_gb > 0
            else None
        )
        hardware["process_rss_mb"] = round(psutil.Process().memory_info().rss / (1024**2), 1)
        usage = cp.model_router.usage_snapshot()
        usage_totals = {
            "prompt_tokens": sum(int(value.get("prompt_tokens", 0)) for value in usage.values()),
            "completion_tokens": sum(
                int(value.get("completion_tokens", 0)) for value in usage.values()
            ),
            "total_requests": sum(int(value.get("total_requests", 0)) for value in usage.values()),
            "estimated_cost_usd": round(
                sum(float(value.get("estimated_cost_usd", 0.0)) for value in usage.values()),
                6,
            ),
        }
        return {
            "product": "Decepticon Fusion",
            "privacy_mode": cp.egress.mode.value,
            "resource_profile": cp.governor.profile.name.value,
            "engagements_count": len(cp.engagements),
            "providers_count": len(cp.model_router.list_profiles()),
            "agents_count": len(cp.agents.list_descriptors()),
            "hardware": hardware,
            "active_inference_count": cp.model_router.active_inference_count(),
            "model_usage": usage_totals,
            "performance": {
                "process_rss_mb": hardware["process_rss_mb"],
                "system_ram_used_percent": hardware["ram_used_percent"],
                "gpu_utilization_percent": hw.gpu_utilization_percent,
                "used_vram_mb": hw.used_vram_mb,
                "last_stream_metrics": {
                    name: {
                        "ttft_ms": value.get("last_stream_ttft_ms"),
                        "tokens_per_second": value.get("last_stream_tokens_per_second"),
                        "streamed_requests": value.get("streamed_requests", 0),
                    }
                    for name, value in usage.items()
                    if value.get("last_stream_ttft_ms") is not None
                },
            },
            "role_assignments": cp.model_router.get_role_assignments(),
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
        return {
            "engagement_id": engagement_id,
            "emergency_stop": True,
            "cancelled_tasks": cancelled,
        }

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
                    "connection_status": "not_tested",
                    "usage": {
                        "prompt_tokens": usage.prompt_tokens,
                        "completion_tokens": usage.completion_tokens,
                        "estimated_cost_usd": usage.estimated_cost_usd,
                        "total_requests": usage.total_requests,
                        "last_latency_ms": usage.last_latency_ms,
                        "streamed_requests": usage.streamed_requests,
                        "last_stream_ttft_ms": usage.last_stream_ttft_ms,
                        "last_stream_tokens_per_second": usage.last_stream_tokens_per_second,
                    },
                }
            )
        models = cp.model_router.list_models()
        role_assignments = cp.model_router.get_role_assignments()
        available_assignments = {f"{model.provider_name}:{model.model_id}" for model in models}
        missing_role_assignments = {
            role: assignment
            for role, assignment in role_assignments.items()
            if assignment not in available_assignments
        }
        return {
            "providers": providers,
            "models": [m.model_dump(mode="json") for m in models],
            "role_assignments": role_assignments,
            "missing_role_assignments": missing_role_assignments,
            "role_context_tokens": cp.model_router.get_role_context_tokens(),
            "task_roles": list(cp.model_router.TASK_ROLES),
            "context_limits": {
                "resource_profile": cp.governor.profile.name.value,
                "default_context_tokens": cp.governor.profile.default_context_tokens,
                "max_context_tokens": cp.governor.profile.max_context_tokens,
            },
            "recommendations": cp.model_router.recommend_models(cp.hardware),
        }

    @app.post("/api/models/providers")
    def add_provider(req: RegisterProviderRequest) -> dict[str, Any]:
        try:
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
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            cp.register_provider(
                profile,
                approve_external=req.confirm_external_egress,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "registered": profile.name,
            "health": cp.model_router.check_provider_health(profile.name),
        }

    @app.post("/api/models/providers/{provider_name}/discover")
    def discover_provider_models(provider_name: str) -> dict[str, Any]:
        profile = next(
            (item for item in cp.model_router.list_profiles() if item.name == provider_name),
            None,
        )
        if profile is None:
            raise HTTPException(status_code=404, detail="provider not found")
        if not profile.enabled:
            raise HTTPException(status_code=409, detail="provider is disabled")
        if not profile.is_local:
            raise HTTPException(
                status_code=409,
                detail="dashboard discovery is limited to explicitly configured local providers",
            )
        try:
            models = cp.model_router.discover_models(provider_name)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"provider discovery failed ({type(exc).__name__})",
            ) from exc
        return {
            "provider_name": provider_name,
            "models": [m.model_dump(mode="json") for m in models],
        }

    @app.post("/api/models/providers/{provider_name}/test")
    def test_provider(provider_name: str) -> dict[str, Any]:
        return cp.model_router.check_provider_health(provider_name, probe_network=True)

    @app.post("/api/models/custom")
    def register_custom_model(req: RegisterCustomModelRequest) -> dict[str, Any]:
        profile = next(
            (item for item in cp.model_router.list_profiles() if item.name == req.provider_name),
            None,
        )
        if profile is None:
            raise HTTPException(status_code=404, detail="provider not found")
        if not profile.enabled or not profile.is_local:
            raise HTTPException(
                status_code=409,
                detail="custom models can only be registered for enabled local providers",
            )
        model = ModelDescriptor(
            provider_name=req.provider_name,
            model_id=req.model_id,
            context_window=req.context_window,
            custom=True,
        )
        try:
            cp.register_custom_model(model)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "provider_name": model.provider_name,
            "model_id": model.model_id,
            "custom": True,
            "verified": False,
        }

    @app.post("/api/models/infer")
    def infer(req: InferenceRequest) -> dict[str, Any]:
        try:
            result = cp.model_router.infer(
                profile_name=req.provider_name,
                model_id=req.model_id,
                prompt=req.prompt,
                classification=req.classification,
                explicit_approval=req.explicit_approval,
                temperature=req.temperature,
                max_tokens=req.max_tokens,
                require_json=req.require_json,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"provider request failed ({type(exc).__name__})",
            ) from exc
        return result.model_dump(mode="json")

    @app.post("/api/models/benchmark")
    def benchmark_local_model(req: LocalBenchmarkRequest) -> dict[str, Any]:
        profile = next(
            (
                item
                for item in cp.model_router.list_profiles()
                if item.name == req.provider_name and item.enabled
            ),
            None,
        )
        if profile is None:
            raise HTTPException(status_code=404, detail="enabled provider not found")
        if not profile.is_local or not is_local_destination(profile.resolved_base_url()):
            raise HTTPException(
                status_code=409,
                detail="benchmark is restricted to a provider with a loopback address",
            )

        prompt = (
            "In one short sentence, explain why parameterized SQL queries protect "
            "application data. This is a benign defensive benchmark; do not include "
            "payloads or operational instructions."
        )
        measurements: list[dict[str, Any]] = []
        try:
            for _ in range(req.runs):
                events = cp.model_router.stream_infer(
                    request_id=str(uuid4()),
                    profile_name=profile.name,
                    model_id=req.model_id,
                    prompt=prompt,
                    classification=DataClassification.PUBLIC,
                    temperature=0.0,
                    max_tokens=96,
                )
                final_result = None
                for event in events:
                    if event["type"] == "error":
                        raise RuntimeError(event.get("message", "local provider failed"))
                    if event["type"] == "done":
                        final_result = event["result"]
                if final_result is None:
                    raise RuntimeError("local model ended without a result")
                measurements.append(
                    {
                        "latency_ms": final_result["latency_ms"],
                        "time_to_first_token_ms": final_result["time_to_first_token_ms"],
                        "tokens_per_second": final_result["tokens_per_second"],
                        "prompt_tokens": final_result["prompt_tokens"],
                        "completion_tokens": final_result["completion_tokens"],
                    }
                )
        except (PermissionError, ValueError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        hardware = HardwareDetector.detect(str(cp.workspace_dir))
        return {
            "provider": profile.name,
            "model": req.model_id,
            "runs": measurements,
            "average_latency_ms": round(
                sum(item["latency_ms"] for item in measurements) / len(measurements), 2
            ),
            "hardware_after": {
                "ram_available_gb": hardware.available_ram_gb,
                "process_rss_mb": round(psutil.Process().memory_info().rss / (1024**2), 1),
                "gpu_name": hardware.gpu_name,
                "gpu_utilization_percent": hardware.gpu_utilization_percent,
                "used_vram_mb": hardware.used_vram_mb,
                "free_vram_mb": hardware.free_vram_mb,
                "resource_profile": cp.governor.profile.name.value,
            },
            "note": "One local measurement is diagnostic, not a model-quality or hardware certification.",
        }

    @app.post("/api/models/infer/stream")
    def infer_stream(req: InferenceStreamRequest) -> StreamingResponse:
        """Stream tokens and check for a disconnected dashboard every 0.5 seconds."""
        request_id = str(req.request_id)
        try:
            events = cp.model_router.stream_infer(
                request_id=request_id,
                profile_name=req.provider_name,
                model_id=req.model_id,
                prompt=req.prompt,
                classification=req.classification,
                explicit_approval=req.explicit_approval,
                temperature=req.temperature,
                max_tokens=req.max_tokens,
                require_json=req.require_json,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        async def event_stream() -> Any:
            stream_queue: queue.Queue[object] = queue.Queue(maxsize=1)
            stopped = threading.Event()
            finished = object()

            def enqueue(item: object) -> bool:
                while not stopped.is_set():
                    try:
                        stream_queue.put(item, timeout=0.1)
                        return True
                    except queue.Full:
                        continue
                return False

            def produce_events() -> None:
                try:
                    for event in events:
                        if not enqueue(event):
                            return
                except Exception:
                    enqueue({"type": "error", "message": "provider stream failed"})
                finally:
                    enqueue(finished)

            producer = threading.Thread(target=produce_events, daemon=True)
            producer.start()
            try:
                while True:
                    try:
                        item = await asyncio.to_thread(
                            stream_queue.get,
                            True,
                            INFERENCE_STREAM_HEARTBEAT_SECONDS,
                        )
                    except queue.Empty:
                        # A bounded heartbeat makes disconnects observable even
                        # when the provider has not emitted its next token.
                        yield ": keep-alive\n\n"
                        continue
                    if item is finished:
                        return
                    yield f"data: {json.dumps(item, separators=(',', ':'))}\n\n"
            finally:
                stopped.set()
                cp.model_router.cancel_inference(request_id)

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
            background=BackgroundTask(cp.model_router.cancel_inference, request_id),
        )

    @app.post("/api/models/infer/cancel")
    def cancel_infer(req: CancelInferenceRequest) -> dict[str, Any]:
        return {
            "request_id": str(req.request_id),
            "cancelled": cp.model_router.cancel_inference(str(req.request_id)),
        }

    @app.post("/api/models/assign")
    def assign_model(req: AssignRoleRequest) -> dict[str, Any]:
        if req.role not in cp.model_router.TASK_ROLES:
            raise HTTPException(status_code=422, detail="unsupported task role")
        descriptor = next(
            (
                model
                for model in cp.model_router.list_models()
                if model.provider_name == req.provider_name and model.model_id == req.model_id
            ),
            None,
        )
        if descriptor is None:
            raise HTTPException(
                status_code=422, detail="select a model discovered from a configured provider"
            )
        max_context = cp.governor.profile.max_context_tokens
        if descriptor.context_window is not None:
            max_context = min(max_context, descriptor.context_window)
        if req.context_tokens > max_context:
            raise HTTPException(
                status_code=422,
                detail=f"context_tokens must not exceed {max_context} for this model and resource profile",
            )
        try:
            cp.assign_model(
                req.role,
                req.provider_name,
                req.model_id,
                context_tokens=req.context_tokens,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "role_assignments": cp.model_router.get_role_assignments(),
            "role_context_tokens": cp.model_router.get_role_context_tokens(),
        }

    @app.get("/api/agents")
    def get_agents() -> dict[str, Any]:
        return {
            "agents": [d.model_dump(mode="json") for d in cp.agents.list_descriptors()],
            "playbooks": sorted(BUILTIN_PLAYBOOKS.keys()),
            "tools": [t.model_dump(mode="json") for t in cp.catalogue.list_tools()],
            "mcp_servers": [s.model_dump(mode="json") for s in cp.catalogue.list_servers()],
        }

    @app.get("/api/activity")
    def get_activity() -> dict[str, Any]:
        return {
            "control_plane_audit": [event.model_dump(mode="json") for event in cp.audit_log[-100:]],
            "privacy_egress_audit": [
                event.model_dump(mode="json") for event in cp.egress.audit_log[-100:]
            ],
            "model_usage_by_provider": cp.model_router.usage_snapshot(),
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

    @app.post("/api/api-spec/analyze")
    def analyze_api_spec(req: ApiSpecRequest) -> dict[str, Any]:
        try:
            return analyze_spec(req.content)
        except SpecParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    register_knowledge_routes(app, cp)
    register_research_routes(app, cp)

    @app.get("/api/memory/search")
    def search_memory(
        q: str = Query(..., min_length=1),
        engagement_id: str = Query(..., min_length=1),
        namespace: str | None = None,
    ) -> list[dict[str, Any]]:
        if engagement_id not in cp.engagements:
            raise HTTPException(status_code=404, detail="engagement not found")
        hits = cp.memory.search(q, namespace=namespace, engagement_id=engagement_id)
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

    @app.post("/api/backups")
    def create_backup() -> dict[str, str | int]:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        destination = cp.layout.backups / f"Fusion-{stamp}.zip"
        try:
            archive = create_workspace_backup(cp.workspace_dir, destination)
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=500, detail=f"local backup failed: {exc}") from exc
        return {"file_name": archive.name, "bytes": archive.stat().st_size}

    @app.post("/api/backups/restore")
    async def restore_backup_route(request: Request) -> dict[str, Any]:
        content_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
        if content_type not in {
            "application/zip",
            "application/x-zip-compressed",
            "application/octet-stream",
        }:
            raise HTTPException(status_code=415, detail="upload a ZIP backup archive")
        archive_path = cp.layout.temporary / f"restore-{secrets.token_hex(12)}.zip"
        total = 0
        try:
            with archive_path.open("xb") as archive:
                async for chunk in request.stream():
                    total += len(chunk)
                    if total > MAX_BACKUP_UPLOAD_BYTES:
                        raise HTTPException(
                            status_code=413, detail="backup upload exceeds the 512 MiB limit"
                        )
                    archive.write(chunk)
            if total == 0:
                raise HTTPException(status_code=400, detail="backup archive is empty")

            destination_root = cp.workspace_dir.parent / "restored-workspaces"
            if destination_root.is_symlink():
                raise HTTPException(
                    status_code=400, detail="restore destination cannot be a symlink"
                )
            destination_root.mkdir(mode=0o700, parents=True, exist_ok=True)
            if destination_root.resolve().parent != cp.workspace_dir.parent.resolve():
                raise HTTPException(
                    status_code=400, detail="restore destination escaped the workspace parent"
                )
            destination = destination_root / f"Fusion-{secrets.token_hex(8)}"
            try:
                restored = await asyncio.to_thread(
                    restore_workspace_backup,
                    archive_path,
                    destination,
                    max_uncompressed_bytes=10 * 1024**3,
                )
            except (OSError, ValueError, zipfile.BadZipFile, sqlite3.Error, zlib.error) as exc:
                raise HTTPException(
                    status_code=400, detail=f"backup restore refused: {exc}"
                ) from exc
            return {
                "restored_workspace": str(restored),
                "archive_bytes": total,
                "current_workspace_changed": False,
                "launch_command": f'decepticon-fusion --workspace "{restored}" serve',
            }
        finally:
            archive_path.unlink(missing_ok=True)

    @app.get("/api/backups/{filename}")
    def download_backup(filename: str) -> FileResponse:
        if (
            not filename.endswith(".zip")
            or Path(filename).name != filename
            or PureWindowsPath(filename).name != filename
        ):
            raise HTTPException(status_code=404, detail="backup not found")
        archive = cp.layout.backups / filename
        if (
            archive.is_symlink()
            or archive.resolve().parent != cp.layout.backups.resolve()
            or not archive.is_file()
        ):
            raise HTTPException(status_code=404, detail="backup not found")
        return FileResponse(
            archive,
            media_type="application/zip",
            filename=filename,
        )

    @app.get("/api/reports/{engagement_id}")
    def get_reports(engagement_id: str) -> dict[str, str]:
        if engagement_id not in cp.engagements:
            raise HTTPException(status_code=404, detail="engagement not found")
        return cp.export_reports(engagement_id)

    @app.get("/api/reports/{engagement_id}/pdf")
    def get_report_pdf(engagement_id: str) -> Response:
        if engagement_id not in cp.engagements:
            raise HTTPException(status_code=404, detail="engagement not found")
        try:
            pdf = build_pdf_report(cp.export_reports(engagement_id)["markdown"])
        except ValueError as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        safe_id = "".join(char for char in engagement_id if char.isalnum() or char in "-_")[:80]
        return Response(
            content=pdf,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="Fusion-{safe_id}.pdf"'},
        )

    @app.get("/api/privacy")
    def get_privacy() -> dict[str, Any]:
        return {
            "mode": cp.egress.mode.value,
            "allow_telemetry": cp.egress.allow_telemetry,
            "allow_crash_reporting": cp.egress.allow_crash_reporting,
            "resource_profile": cp.governor.profile.model_dump(mode="json"),
            "egress_audit_count": len(cp.egress.audit_log),
            "recent_egress_audit": [e.model_dump(mode="json") for e in cp.egress.audit_log[-20:]],
            "approved_external_destinations": cp.egress.list_approved_external_destinations(),
        }

    @app.post("/api/privacy/destinations/approve")
    def approve_destination(req: ExternalDestinationRequest) -> dict[str, str]:
        if not req.confirm_external_egress:
            raise HTTPException(
                status_code=409,
                detail="confirm external egress before approving this destination",
            )
        try:
            approved = cp.approve_external_destination(req.destination)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"approved": approved}

    @app.post("/api/privacy/destinations/revoke")
    def revoke_destination(req: ExternalDestinationRequest) -> dict[str, Any]:
        try:
            revoked = cp.revoke_external_destination(req.destination)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"destination": req.destination, "revoked": revoked}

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
