# Decepticon Fusion — licensing and provenance report

This report records the source revisions reviewed through Phase 6 and distinguishes
source reuse from adapters, clean-room implementations, inventory-only references,
and excluded execution frameworks.

## Pinned repositories

| Repository | Commit | Licence observed | Use in Fusion |
|---|---|---|---|
| `BitterSecurity/Decepticon` | `95f643a56c3a04b01cdb5fa611e3a13c9c174599` | Apache-2.0 (`LICENSE`) | Base project; selected CVSS scoring logic reused with the upstream wrapper omitted. |
| `slizzy020k-prog/shadowclaw` | `70ebdb535cc7abeaad9eb184f14aaca69ec6873f` | MIT declared in `pyproject.toml`; no root `LICENSE` file found | No code copied. Similar memory and recovery behavior is implemented against Fusion contracts. |
| `GH05TCREW/pentestagent` | `534b577efe27fb4cb379ed19e43926ddf486c154` | MIT (`LICENSE.txt`, Copyright (c) 2025 Masic) | Adapter concepts and source reviewed; no knowledge or embedding source copied. |
| `BaaRai/ARTEX` | `fbfc2a99f9e3db06994fe0b306f8d4893aa21d0e` | AGPL-3.0 (`LICENSE`) | Optional service boundary. No ARTEX implementation is copied into Fusion. |
| `KeygraphHQ/shannon` | `3bee258345c4cb22fab4f74dab96a68a84b04847` | AGPL-3.0 (`LICENSE`, `LICENSES/`) | Optional service boundary. No Shannon implementation is copied into Fusion. |
| `usestrix/strix` | `1435efc26a73d0fcf7f8f2e572c610980716d71d` | Apache-2.0 (`LICENSE`) | API-specification analysis and a SARIF location-fingerprint algorithm are adapted; the Strix licence text is included in `packages/decepticon-fusion/decepticon_fusion/licenses/Strix-Apache-2.0.txt`. |
| `shramos/Awesome-Cybersecurity-Datasets` | `5ddb4b6be1d1aab91ce5e2f05c36e4432bf06489` | No repository licence found | Names and public source links only; no catalogue prose or dataset files copied. Individual dataset licences remain unverified. |
| `zhaoxuya520/reverse-skill` | `b972ad0e90f26d8f044828f004da22a4a585da12` | MIT (`LICENSE`) | Inventory-only. Its documentation describes executable scripts, an MCP bridge, playbooks, and payload material; none is included or run. |
| `sqlmapproject/sqlmap` | `77fae78fabe28b35ba2815451beb43abd984ce79` | `LICENSE` says GPL v2 or later and includes project-specific clarifications | No source, dependency, output parser, or runtime integration. The inspected licence text defines derivative work broadly, including integration/data files and execution with output parsing; obtain legal review before any integration. GitHub metadata alone reports `NOASSERTION`. |
| `sherlock-project/sherlock` | `d6e51463ba69a6f6c9f97fe3054e689f8e3b1a3a` | MIT (`LICENSE`) | Inventory-only. Reviewed module uses concurrent HTTP requests to search usernames across services; Fusion does not query services. |
| `iudicium/pryingdeep` | `5cc64c9cdf537e15d80f359d5335c3d2b3a122d7` | GPL-3.0 (`LICENSE`); repository archived September 5, 2024 | Inventory-only. Reviewed Go crawler queues URLs, follows links, and processes responses; no crawler or Tor behavior is integrated. |
| `m8sec/CrossLinked` | `2ae8d7bd5b1e9378f45cbf6ed38a3e79ded3acaf` | GPL-3.0 (`LICENSE`) | Inventory-only. Reviewed module scrapes search-engine results for employee profiles; Fusion performs no such search or collection. |
| `megadose/holehe` | `14da70f588538936b20d238783c5e28a0772a2b3` | GPL-3.0 (`LICENSE`) | Inventory-only. Reviewed module dynamically imports service checks, makes HTTP requests, and contains an optional package self-update path; Fusion does not contact account-recovery flows or update/install the tool. |

The Phase 6 source-level review inspected the repositories' licences and the
relevant README/security pages or modules listed in the
[source consolidation report](docs/operations/source-consolidation.md). These
records describe observed source and repository metadata, not legal advice or a
guarantee that a licence covers every file or dependency. New repositories remain
metadata-only references in the capability inventory. Fusion does not vendor or
execute them, download their data, or enable their network behavior.

## Reused and adapted source

1. `packages/decepticon-fusion/decepticon_fusion/cvss.py` adapts the
   deterministic CVSS 3.0/3.1 scoring functions from
   `packages/decepticon/decepticon/tools/reporting/cvss.py` at the pinned
   Decepticon revision. It uses the Python standard library; the original
   LangChain tool wrapper is not included. The root Apache-2.0 notice applies.
2. `packages/decepticon-fusion/decepticon_fusion/api_spec.py` adapts offline
   specification parsing from Strix `strix/utils/api_spec.py`. Its existing
   Strix notice and Apache-2.0 licence file are retained.
3. `packages/decepticon-fusion/decepticon_fusion/reporting.py` adapts Strix
   `strix/report/sarif.py`'s stable source-location fingerprint approach.
   Fusion validates repository-relative paths and uses a per-record fallback
   when no trustworthy source line exists.

The complete source paths, integration methods, dependency review, tests and
limitations are recorded in
[the source consolidation report](docs/operations/source-consolidation.md).

## Clean-room implementations and adapters

- Fusion's local model router, structured response validation, Knowledge Base,
  source AST rules, log triage, hardware limits, evidence store, asset graph,
  persistent memory and dashboard are Fusion-owned implementations. Similar
  upstream modules were reviewed but not copied.
- `pentestagent_adapter.py` maps configuration and bounded task contracts; it
  does not vendor PentestAgent's runtime.
- `artex_adapter.py` stores Fusion evidence locally and converts structured
  report payloads. It is not a live ARTEX worker transport.
- `shannon_adapter.py` validates scope metadata and converts supplied report
  data. It does not execute or vendor Shannon.

## AGPL-3.0 isolation

ARTEX and Shannon remain separate optional services. Their source files are not
included in `packages/decepticon-core`, `packages/decepticon-fusion`, or
`packages/decepticon`. Container or service isolation does not by itself settle
all legal questions; keep their source and runtime separate and obtain legal
review before changing that boundary or distributing a combined derivative.

## Dataset, model and runtime data

- Dataset catalogue licences and individual dataset terms are **not verified**.
  Check each publisher's licence and redistribution conditions before import
  or redistribution. An operator-reviewed flag and stored licence URL record a
  human declaration; the app does not fetch or verify catalogue links.
- No dataset, malware sample, credential collection, exploit-payload corpus,
  model weights, or operational database is committed to the repository.
- The app does not train models or alter weights. Local model files remain under
  the operator's chosen provider/runtime.
- No new third-party runtime dependency was added for the Phase 5/6 CVSS,
  reporting, source-analysis, static artifact review, or Knowledge Base changes.

This is an engineering provenance record, not legal advice.
