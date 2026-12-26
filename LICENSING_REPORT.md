# Decepticon Fusion — Licensing & Supply-Chain Report

## Pinned Upstream Commits & Licenses

| Repository | Pinned Commit | Declared License | Integration Boundary |
|---|---|---|---|
| `BitterSecurity/Decepticon` | `b0957b8a7481eef5a6e99cac48add972ed083625` | Apache-2.0 (`LICENSE`) | Primary upstream repository |
| `slizzy020k-prog/shadowclaw` | `70ebdb535cc7abeaad9eb184f14aaca69ec6873f` | MIT in `pyproject.toml`; **no root `LICENSE` file** | Concepts reimplemented cleanly in `decepticon-fusion`; no verbatim copy |
| `usestrix/strix` | `1435efc26a73d0fcf7f8f2e572c610980716d71d` | Apache-2.0 | API-specification analysis adapted into `decepticon-fusion`; licence text and modification notice included |
| `GH05TCREW/pentestagent` | `534b577efe27fb4cb379ed19e43926ddf486c154` | MIT (`LICENSE.txt`, Copyright (c) 2025 Masic) | Playbook/MCP schemas & adapter patterns |
| `BaaRai/ARTEX` | `339f198194df27b00d531078933fd82bae8f85b7` | AGPL-3.0 (`LICENSE`) | **Service-isolated** (`artex` Compose profile); clean-room Apache-2.0 schemas in `decepticon-core` |
| `KeygraphHQ/shannon` | `3bee258345c4cb22fab4f74dab96a68a84b04847` | AGPL-3.0 (`LICENSE`, `LICENSES/`) | **Service-isolated** (`shannon` Compose profile); adapter converts JSON output only |

## Compliance Notes

1. **AGPL-3.0 Isolation**: Neither ARTEX nor Shannon source code is copied into
   `packages/decepticon-core`, `packages/decepticon-fusion`, or `packages/decepticon`.
   Both run only as external containerized workers via `docker-compose.fusion.yml`.
   Accordingly, Decepticon's Apache-2.0 license is preserved for the core and
   fusion packages.
2. **ShadowClaw License Gap**: `shadowclaw/pyproject.toml` declares `MIT`, but no
   `LICENSE` file exists at the repository root. To avoid attribution ambiguity,
   ShadowClaw's concepts (semantic memory, reflection, bounded recovery) were
   clean-room implemented against `decepticon-core` contracts rather than copied.
3. **PentestAgent Attribution**: MIT-licensed (`Copyright (c) 2025 Masic`).
