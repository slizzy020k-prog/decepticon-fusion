# Phase 4 capability matrix: local knowledge and defensive research

This Phase 4 matrix is maintained through Phase 6. The detailed twelve-repository
source paths, licence decisions, module dependencies, integration methods and
limits are in the [source consolidation report](source-consolidation.md).

Evidence labels:

- **SIM** — synthetic fixtures and deterministic unit tests.
- **LOOP** — loopback-only fake local provider / dashboard tests.
- **UI** — local dashboard route and browser-preview check.
- **SRC** — pinned source and licence reference review; not a code integration.
- **FILE** — static local file metadata inspection with no execution or extraction.
- **LIVE** — real local inference or Windows 11 hardware run.

Target-machine acceptance for Windows 11 / RTX 3050 is **PENDING LOCAL
VALIDATION**. No real-model, real-dataset or target-hardware result is claimed.

The held-out retrieval split and CLI path are covered by Phase 6 tests. The
current evaluation uses 36 disjoint synthetic questions over the same 50
synthetic documents as development. The real CLI run prints threshold-on/off
metrics; an unsupported split is rejected. See
[local model acceptance](local-model-acceptance.md) for the exact synthetic
results and limitations.

The full GitHub CI run for application commit `0967e608` passed on rerun after
one transient Chromium startup timeout. The current main commit's required CI,
workflow lint, dependency/security scans, OpenSSF Scorecard and TODO check passed.
The [latest Windows workflow](https://github.com/slizzy020k-prog/decepticon-fusion/actions/runs/52142716597)
passed all seven test groups and package-preparation checks on a hosted Windows
Server runner; see the run page for the graphical installer lifecycle result.
This does not verify Windows 11 desktop behavior or target GPU performance.
Physical Windows 11 / RTX 3050 acceptance is **PENDING LOCAL VALIDATION**.

| Capability | Status and destination | Tests / runtime evidence | Limits |
|---|---|---|---|
| Dataset catalogue | Implemented in `knowledge_catalog.py`; references-only catalogue includes source repository/revision and per-dataset unverified status | SIM, UI, SRC | Catalogue repository has no licence notice; links may be stale. Each dataset's own terms need publisher review. |
| Licence and provenance tracking | Import stores operator-entered licence claim, publisher licence URL, provenance note, optional operator-reviewed flag, import time and SHA-256; separate provenance is retained | SIM, LOOP | The reviewed flag is an operator declaration, not a Fusion verification. Fusion does not fetch links or redistribute datasets. |
| Manual import and quality validation | Dashboard and CLI accept bounded text; quality checks include size, secrets, instruction-like text, duplicates, executable/binary markers and obvious credential/payload lists | SIM, UI | Heuristic filters cannot identify every unsafe or restricted corpus. PDF, Office and archive text ingestion remain unsupported. |
| Sanitized report import | Manual imports require authority, a non-persistent sanitized preview, identifier review, and a matching preview hash; common email/phone patterns and known secrets are redacted before indexing | SIM, LOOP, UI | Names and other identifiers may remain. Only cleaned text is persisted. No upstream tool executes and no network or account lookup occurs. |
| Local metadata and keyword index | SQLite metadata and FTS5; maximum 50,000 chunks and 5 MiB per imported document | SIM, LOOP | The catalogue is not downloaded. Local workspace data is excluded from Git. |
| Embedding configuration and progress | An explicitly assigned local `embeddings` model; batches of 16, maximum 4,096 vector dimensions; persisted counts report complete, pending, failed or interrupted state | LOOP, SIM | No model is bundled. Local provider must support its embedding endpoint. A compatible model is not automatically selected or downloaded. |
| Hybrid / semantic search | SQLite BM25 keyword retrieval fused with cosine-vector rank using reciprocal-rank fusion; semantic vector reads are streamed in batches | SIM, LOOP; bounded 1,500-vector memory regression | Flat vector scan is capped at 50,000 chunks; no large-corpus speed benchmark is claimed. |
| Cited local RAG answers | Local model only, numbered source blocks and source metadata with dataset, document, line range, hash, licence and provenance; invalid/missing citations are labelled | LOOP | Citation numbers only identify a source. They do not prove that the passage entails each claim; verify it manually. |
| Untrusted-document handling | Imported text is redacted, bounded and delimited; instruction-like text is treated as data; no tool execution, model training, or weight modification | SIM, LOOP | Prompt injection cannot be fully prevented. Answers remain advisory and local models may ignore instructions. |
| Defensive Python source review | `source_analysis.py` parses bounded Python text with the standard-library AST and returns CWE-tagged heuristic findings plus human-review suggestions | SIM, LOOP, UI | Python only. It never imports, executes, stores or changes the file. Rules can miss issues or produce false positives; no automated patch is applied. |
| Security log analysis | Local rule-based triage, repeated authentication-failure counts, excerpts with secret redaction | SIM, UI | Heuristic triage only; it does not establish compromise or correlate across time windows. |
| Threat classification | Eight defensive categories plus benign label; optional local-model evaluation on 20 fixed benign/sanitised fixtures with per-class precision/recall/F1 and confusion matrix | SIM, LOOP | Fixture evaluation is a smoke test, not a model-quality benchmark. No real model was installed. |
| Retrieval evaluation | Dashboard smoke evaluation uses four synthetic documents; CLI evaluates a versioned 50-document corpus with 150 development and 36 disjoint held-out questions, threshold on/off metrics, optional local embedding time/model, and process/system/GPU snapshots | SIM, LOOP; see [local model acceptance](local-model-acceptance.md) | The held-out split tests new questions over the same synthetic corpus, not external data. All ten held-out unanswerable questions still retrieve a document; the keyword filter is not an abstention mechanism. Retrieval-only runs do not measure answer citation support. |
| Secure coding and remediation | Built-in guidance and per-rule remediation/review suggestions | SIM, UI | Concise starting guidance, not a complete secure-development standard. Suggestions require human review. |
| CVSS scoring | Deterministic CVSS 3.0/3.1 base and optional temporal/environmental score from an operator-entered vector; source adapted from Decepticon Apache-2.0 utility | SIM, UI | A score does not validate a reported vulnerability or replace impact review. |
| Evidence, finding and asset persistence | Fusion SQLite contracts, content-addressed evidence and SHA-256 verification; ARTEX/ Shannon remain service boundaries | SIM | No live ARTEX or Shannon worker transport or health check is verified. |
| Reporting | Markdown, JSON, SARIF 2.1.0, and dependency-free PDF exports; SARIF supports safe source paths, line regions and stable fingerprints adapted from Strix | SIM, LOOP | Findings without a trustworthy source line retain an asset URI and per-record fingerprint; no cross-run deduplication is claimed for those records. |
| Storage use and deletion | Dashboard shows local storage consumption and source hashes; delete removes the selected dataset; active indexing blocks deletion; backups remain independent copies | LOOP, SIM | Deleting the live database does not remove older backups. |
| Model compatibility and cancellation | Loopback protocol tests cover Ollama, LM Studio, llama.cpp and generic local OpenAI-compatible services; streaming exposes TTFT and reported/approximate tokens per second | LOOP; see [local model acceptance](local-model-acceptance.md) | Synthetic protocols and GGUF-like IDs do not prove a real runtime/model combination. No model weights are downloaded by Fusion. |
| Local model benchmark | Operator-triggered benchmark uses a fixed benign prompt, at most three runs, loopback-only provider, and process/system/GPU snapshots | LOOP, SIM | No remote provider, hardware-target performance, model quality or RTX 3050 result is claimed. No benchmark runs automatically. |
| First-run and local workspace management | Dashboard checklist reports local setup, workspace/database status, storage and backup inventory; restore writes to a separate workspace | SIM, LOOP, UI | The checklist does not install or configure providers; a restored workspace does not replace the active one. |
| Static artifact inspection | Bounded file hash/header review and APK metadata summary; explicit evidence save stores only report metadata | FILE, SIM, UI | No archive extraction, decompilation or execution. Uploaded binaries are not persisted by default; APK coverage is limited and not malware detection. |
| Capability inventory | Dashboard shows twelve pinned repository reviews, licence observations and safe boundaries; no new tool runtimes are installed | SRC, UI | A catalogue entry is a review record, not a security certification or operational integration. |
| Local hardware profiles | LITE remains the 16 GB RAM / RTX 3050 target; CPU-only and higher-memory profiles remain supported | SIM for profile logic | No target Windows 11 / RTX 3050 performance or 16 GB whole-process benchmark is claimed. Fusion's VRAM pressure telemetry uses NVIDIA `nvidia-smi`; AMD acceleration and shared GPU memory are not measured and depend on the configured local provider. |
| Model training and dataset download | Not implemented by design | Code and API contract | The subsystem does not train models, change weights, or automatically download datasets. |

## Resource notes

Embedding runs one dataset at a time, uses 16-document batches, caps vector
dimensions at 4,096, and can resume remaining chunks after a process restart.
Semantic search reads SQLite vector rows in bounded batches instead of loading
the entire vector table into Python. These are algorithmic bounds, not a measured
RTX 3050 inference result. The documented memory regression checks Python-tracked
search memory; it does not include the provider process or GPU VRAM.

For actual provider setup, structured-output, citations, cancellation and target
hardware measurements, follow
[Local model acceptance](local-model-acceptance.md).

## Use

Assign a local model to `embeddings` for semantic search and to
`defensive_security` or `general_reasoning` for cited answers. Then open
**Knowledge Base**. From the command line:

```text
decepticon-fusion knowledge import FILE --dataset NAME --licence LICENCE
decepticon-fusion knowledge search "query"
decepticon-fusion knowledge analyze-log FILE
```

Before importing any catalogue dataset, verify its individual source, licence,
provenance, and safe text-only contents. The catalogue does not grant rights to
the listed dataset.
