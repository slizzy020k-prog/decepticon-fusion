"""Read-only upstream review records and Fusion-owned offline capabilities."""

from __future__ import annotations

from typing import Any

UPSTREAM_REVIEWS: tuple[dict[str, Any], ...] = (
    {
        "id": "decepticon",
        "name": "Decepticon",
        "repository": "https://github.com/BitterSecurity/Decepticon",
        "commit": "95f643a56c3a04b01cdb5fa611e3a13c9c174599",
        "license": "Apache-2.0",
        "status": "base_project",
        "review": "Fusion builds on this project; selected CVSS utility logic is adapted with the root license notice.",
        "safe_boundary": "shared application foundation",
    },
    {
        "id": "shadowclaw",
        "name": "ShadowClaw",
        "repository": "https://github.com/slizzy020k-prog/shadowclaw",
        "commit": "70ebdb535cc7abeaad9eb184f14aaca69ec6873f",
        "license": "MIT declared; root license file missing",
        "status": "reviewed_not_integrated",
        "review": "No code is copied. Existing local memory and retrieval use Fusion-owned contracts.",
        "safe_boundary": "no source reuse while the license notice is incomplete",
    },
    {
        "id": "pentestagent",
        "name": "PentestAgent",
        "repository": "https://github.com/GH05TCREW/pentestagent",
        "commit": "534b577efe27fb4cb379ed19e43926ddf486c154",
        "license": "MIT",
        "status": "reviewed_adapter_only",
        "review": "Fusion uses bounded task and configuration adapters; the upstream runtime and retrieval code are not vendored.",
        "safe_boundary": "adapter contracts only; no upstream execution runtime",
    },
    {
        "id": "artex",
        "name": "ARTEX",
        "repository": "https://github.com/BaaRai/ARTEX",
        "commit": "fbfc2a99f9e3db06994fe0b306f8d4893aa21d0e",
        "license": "AGPL-3.0",
        "status": "isolated_service_boundary",
        "review": "No ARTEX implementation is included in Fusion; the local evidence store is independently implemented.",
        "safe_boundary": "separate optional service; no live worker transport verified",
    },
    {
        "id": "shannon",
        "name": "Shannon",
        "repository": "https://github.com/KeygraphHQ/shannon",
        "commit": "3bee258345c4cb22fab4f74dab96a68a84b04847",
        "license": "AGPL-3.0",
        "status": "isolated_service_boundary",
        "review": "Fusion imports supplied structured reports through an adapter; upstream worker source is not bundled.",
        "safe_boundary": "separate optional service; no live worker request verified",
    },
    {
        "id": "strix",
        "name": "Strix",
        "repository": "https://github.com/usestrix/strix",
        "commit": "1435efc26a73d0fcf7f8f2e572c610980716d71d",
        "license": "Apache-2.0",
        "status": "selected_logic_adapted",
        "review": "Offline specification parsing and stable SARIF location fingerprints are adapted with retained license notices.",
        "safe_boundary": "offline parsing and reporting utilities only",
    },
    {
        "id": "reverse-skill",
        "name": "reverse-skill",
        "repository": "https://github.com/zhaoxuya520/reverse-skill",
        "commit": "b972ad0e90f26d8f044828f004da22a4a585da12",
        "license": "MIT",
        "status": "reviewed_reference_only",
        "review": (
            "The repository includes executable scripts, an MCP bridge, and a "
            "security playbook/payload corpus. Fusion does not call or bundle them. "
            "Fusion's static artifact metadata check is independently implemented."
        ),
        "safe_boundary": "local metadata and hashes only; no scripts or payloads",
    },
    {
        "id": "sqlmap",
        "name": "sqlmap",
        "repository": "https://github.com/sqlmapproject/sqlmap",
        "commit": "77fae78fabe28b35ba2815451beb43abd984ce79",
        "license": "GPL-2.0-or-later with upstream clarifications",
        "status": "reviewed_not_integrated",
        "review": (
            "The upstream licence includes a broad interpretation of derivative "
            "works, including executing sqlmap and parsing its results. Fusion "
            "does not execute, vendor, or parse sqlmap output."
        ),
        "safe_boundary": "Fusion-owned static secure-coding review only",
    },
    {
        "id": "sherlock",
        "name": "Sherlock",
        "repository": "https://github.com/sherlock-project/sherlock",
        "commit": "d6e51463ba69a6f6c9f97fe3054e689f8e3b1a3a",
        "license": "MIT",
        "status": "reviewed_not_integrated",
        "review": (
            "Upstream searches social networks for usernames. Fusion does not "
            "query those services or automate identity lookups."
        ),
        "safe_boundary": "manual, consented report import only",
    },
    {
        "id": "pryingdeep",
        "name": "Prying Deep",
        "repository": "https://github.com/iudicium/pryingdeep",
        "commit": "5cc64c9cdf537e15d80f359d5335c3d2b3a122d7",
        "license": "GPL-3.0",
        "status": "reviewed_not_integrated",
        "review": (
            "The repository is archived and describes a dark/clear-web crawler "
            "with Tor and database dependencies. Fusion does not crawl or connect "
            "to Tor."
        ),
        "safe_boundary": "manual, consented report import only",
    },
    {
        "id": "crosslinked",
        "name": "CrossLinked",
        "repository": "https://github.com/m8sec/CrossLinked",
        "commit": "2ae8d7bd5b1e9378f45cbf6ed38a3e79ded3acaf",
        "license": "GPL-3.0",
        "status": "reviewed_not_integrated",
        "review": (
            "Upstream scrapes search engines to enumerate employee names and "
            "account patterns. Fusion does not perform that collection."
        ),
        "safe_boundary": "manual, consented report import only",
    },
    {
        "id": "holehe",
        "name": "Holehe",
        "repository": "https://github.com/megadose/holehe",
        "commit": "14da70f588538936b20d238783c5e28a0772a2b3",
        "license": "GPL-3.0",
        "status": "reviewed_not_integrated",
        "review": (
            "Upstream checks account-registration state by email using recovery "
            "flows. Fusion does not send addresses to third-party services."
        ),
        "safe_boundary": "manual, consented report import only",
    },
)

LOCAL_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "artifact_metadata",
        "name": "Static artifact metadata",
        "status": "available",
        "scope": "offline",
        "description": "Identify file headers, archive metadata, and SHA-256 without execution.",
    },
    {
        "id": "knowledge_base",
        "name": "Local defensive Knowledge Base",
        "status": "available",
        "scope": "offline",
        "description": "Manual import, local indexing, semantic search, and cited defensive guidance.",
    },
    {
        "id": "python_source_review",
        "name": "Python secure-coding review",
        "status": "available",
        "scope": "offline",
        "description": "Bounded AST heuristics with remediation suggestions; no file execution or edits.",
    },
    {
        "id": "api_spec_review",
        "name": "API specification review",
        "status": "available",
        "scope": "offline",
        "description": "Parse supplied OpenAPI/Postman documents without making network requests.",
    },
)


def capability_catalogue() -> dict[str, Any]:
    """Return safe, explicit capability status without installing upstream tools."""
    return {
        "local_capabilities": [dict(item) for item in LOCAL_CAPABILITIES],
        "upstream_reviews": [dict(item) for item in UPSTREAM_REVIEWS],
        "installation": "not_supported",
        "automatic_updates": False,
        "automatic_execution": False,
    }
