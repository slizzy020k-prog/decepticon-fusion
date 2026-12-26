# Six-framework source consolidation

Status of the request to consolidate six frameworks into Decepticon Fusion.
This is a **first-pass, module-level** inventory, not a complete source-level
audit. "Candidate" rows have not been compared or imported.

## Pinned upstream revisions

Inspected 2026-12-26 from shallow clones. Upstreams were only read.

| Framework | Commit | Licence as found | Consolidation rule |
|---|---|---|---|
| Decepticon (BitterSecurity) | `95f643a56c3a04b01cdb5fa611e3a13c9c174599` | Apache-2.0 | Base application and sole control plane. Newer upstream commits are not yet reviewed or merged. |
| ShadowClaw | `70ebdb535cc7abeaad9eb184f14aaca69ec6873f` | `pyproject.toml` declares MIT; no licence file | Add a licence file upstream (the repository is owner-controlled) before copying code. |
| PentestAgent | `534b577efe27fb4cb379ed19e43926ddf486c154` | MIT | May be copied with its notice. |
| Strix | `1435efc26a73d0fcf7f8f2e572c610980716d71d` | Apache-2.0 | May be copied with licence and modification notice. |
| ARTEX | `fbfc2a99f9e3db06994fe0b306f8d4893aa21d0e` | AGPL-3.0 | Not copied. Separate optional service. Mostly Go. |
| Shannon | `3bee258345c4cb22fab4f74dab96a68a84b04847` | AGPL-3.0 | Not copied. Separate optional service. TypeScript. |

Copying AGPL code into this application would bring the combined distribution
under AGPL-3.0 obligations. That is a licensing decision for the owner.
Separation into a service or container does not by itself remove obligations;
see [LICENSING_REPORT.md](../../LICENSING_REPORT.md).

## Integrated source

| Capability | Source | Destination | Method | Dependencies | Verification | Limits |
|---|---|---|---|---|---|---|
| API specification analysis | Strix `strix/utils/api_spec.py` (and its tests as a model) | `packages/decepticon-fusion/decepticon_fusion/api_spec.py`; CLI `analyze-api-spec`; dashboard Asset Intelligence | Adapted copy under Apache-2.0 | PyYAML (MIT) | `test_fusion_api_spec.py`: formats, hostile input, no network, CLI, dashboard, origin check | No `$ref` resolution. YAML aliases rejected. Results are not saved as assets or findings. |

## Candidates and exclusions

| Capability | Where | State and reason |
|---|---|---|
| PDF reports | Strix `interface/viewer/report_pdf.py` | Candidate. Coupled to Strix transcript types; adds ReportLab, pypdf and markdown-it. |
| SARIF output, finding de-duplication, coverage | Strix `report/` | Candidate. Compare with Fusion `reporting.py`. |
| Secret-file handling | Strix `utils/secret_files.py` | Candidate. |
| Knowledge retrieval and graph | PentestAgent `knowledge/` | Candidate. Compare with Fusion memory and asset graph. |
| Persistent memory, retrieval, token counting | ShadowClaw `memory/`, `llm/token_counter.py` | Candidate once a licence file exists. |
| Exfiltration, phishing and stealth tools | ShadowClaw `tools/` | Excluded: credential/data collection and evasion are outside this product's boundary. |
| Self-installing tools and autonomous swarm execution | ShadowClaw `core/` | Excluded: would bypass operator approval. |
| Exploit execution loops and offensive playbook automation | Strix, PentestAgent, ARTEX, Shannon | Excluded from automatic consolidation. Existing scope and approval gates are unchanged. |
| Cloud platform client, telemetry, billing | Strix `interface/cloud/`, `telemetry/` | Excluded: conflicts with local-only operation. |
| Postman cloud fetch | Strix `api_spec.py` | Excluded: sends an API key to a cloud service. |
