# Decepticon Fusion — licensing and provenance report

This report records the source revisions reviewed for Phase 5 and distinguishes
source reuse from adapters, clean-room implementations, and references.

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
  or redistribution. The app does not fetch catalogue links.
- No dataset, malware sample, credential collection, exploit-payload corpus,
  model weights, or operational database is committed to the repository.
- The app does not train models or alter weights. Local model files remain under
  the operator's chosen provider/runtime.
- No new third-party runtime dependency was added for the Phase 5 CVSS,
  reporting, source-analysis, or Knowledge Base changes.

This is an engineering provenance record, not legal advice.
