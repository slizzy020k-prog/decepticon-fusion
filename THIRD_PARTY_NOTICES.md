# Third-party notices

Decepticon Fusion's core repository is licensed under Apache-2.0; see
[`LICENSE`](LICENSE).

## Adapted source

- **Strix**, `strix/utils/api_spec.py` and a source-location fingerprint
  algorithm from `strix/report/sarif.py`, pinned at
  `1435efc26a73d0fcf7f8f2e572c610980716d71d`. Licensed under Apache-2.0.
  Modifications adapt parsing and fingerprint output to Fusion's contracts.
  The licence text is bundled at
  `packages/decepticon-fusion/decepticon_fusion/licenses/Strix-Apache-2.0.txt`.
- **Decepticon**, deterministic CVSS 3.0/3.1 scoring logic from
  `packages/decepticon/decepticon/tools/reporting/cvss.py`, pinned at
  `95f643a56c3a04b01cdb5fa611e3a13c9c174599`. Licensed under Apache-2.0.
  The Fusion adaptation omits the LangChain tool wrapper and uses the
  repository's Apache-2.0 notice.

## Reviewed but not copied

ShadowClaw (MIT declared but no root licence file), PentestAgent (MIT), ARTEX
(AGPL-3.0), Shannon (AGPL-3.0), and other Strix/Decepticon modules are listed in
[`LICENSING_REPORT.md`](LICENSING_REPORT.md). ARTEX and Shannon remain separate
optional service boundaries. This notice does not grant rights to third-party
datasets listed by the Knowledge Base catalogue. Verify each dataset's licence
and redistribution terms with its publisher.

This notice is informational and is not legal advice.

## Windows installer

The Windows setup executable is generated with NSIS 3.13. NSIS source,
plug-ins, documentation, examples, header files, and graphics are licensed
under the zlib/libpng license. The setup uses NSIS's zlib compressor; it does
not bundle or modify NSIS's LZMA module. See the
[NSIS license](https://nsis.sourceforge.io/License) and
[NSIS release page](https://nsis.sourceforge.io/Download) for the corresponding
upstream terms and source.
