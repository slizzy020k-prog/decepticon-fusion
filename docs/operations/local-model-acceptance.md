# Local model acceptance for Decepticon Fusion

This procedure exercises the real Fusion dashboard against an already-running
local model service. It does not download model files or contact a hosted model.
Fusion sends no Knowledge Base content to a non-loopback model endpoint.

## Prepare

1. Install and start one local provider yourself. Use a model already present
   on the machine; do not use a pull/download action for this acceptance run.
2. Start Fusion with `decepticon-fusion serve` or the Windows launcher.
3. Open **AI Models**, add the provider's local HTTP endpoint, and run its
   connectivity test.
4. Assign a local chat model to `defensive_security` and, if supported, a local
   embedding model to `embeddings`. Some providers expose chat but not embedding
   endpoints; in that case keyword search remains available.

## Provider matrix

| Runtime | Fusion profile | Local API used | Acceptance point |
|---|---|---|---|
| Ollama | `ollama` | `/api/generate`, `/api/embed` | Use a preinstalled model ID. Check a JSON response, embedding response, stream cancellation and resumed provider slot. |
| LM Studio | `lm_studio` | OpenAI-compatible `/v1/chat/completions`, `/v1/embeddings` | Start its local server with a model already loaded. Test structured output and any local embedding model it exposes. |
| llama.cpp server | `llama_cpp` | OpenAI-compatible `/v1/chat/completions`, `/v1/embeddings` | Load an already available GGUF in the server, then test its exact served model ID. Fusion does not open GGUF files itself. |
| Other local OpenAI-compatible service | `openai_compatible` | Configured base URL plus chat and optional embedding routes | Check both advertised request and response shapes. A local URL alone does not prove protocol compatibility. |

A custom GGUF is accepted only when the selected runtime already supports it and
serves a compatible API. Registering a GGUF filename as a model ID does not
load, validate, convert, or download that file.

## Defensive-flow checks

Use a harmless synthetic note, for example:

```text
# Synthetic login guide
Rate-limit repeated sign-in failures, use multi-factor authentication, and
record an audit event when an account privilege changes.
```

1. Import the note in **Knowledge Base** and enter the source and licence status.
   Do not use a third-party dataset until you verify its individual licence.
2. Run **Embed** only if the local `embeddings` role is assigned. Check pending
   and embedded counts, then search for a phrase not copied verbatim from the
   note.
3. Ask the local model a question answered by the note. Confirm that the result
   includes numbered source references, document name, source lines, dataset
   metadata and content hash. Confirm the returned citation status. A citation
   number is only a pointer; manually verify that the cited passage supports
   each claim.
4. Import a second copy under a different dataset name and confirm that the
   duplicate warning keeps both provenance records visible.
5. Close Fusion while an index is partially complete, reopen it, and select
   **Resume**. Confirm that already-created vectors are retained and only
   pending chunks are embedded.
6. Send a benign synthetic log to **Analyze log** and confirm that the output
   identifies the heuristic method and redacts secret-like values.
7. Send a synthetic Python file to **Review source**. Confirm that the source is
   not executed or stored and that suggestions say `automatic_change: false`.
8. Score a test CVSS vector and compare its base score with a published
   calculator; do not treat the score as proof of a finding.
9. Start a streamed inference and cancel it. Confirm that the request ends and
   the provider can accept another request.

## Automated protocol and resource checks

Run from the repository root:

```bash
PYTHONPATH=packages/decepticon-fusion:packages/decepticon-core \
  pytest -q \
  packages/decepticon/tests/unit/test_fusion_phase5.py \
  packages/decepticon/tests/unit/test_fusion_knowledge.py \
  packages/decepticon/tests/unit/test_fusion_phase2.py
```

The Phase 5 loopback tests emulate Ollama, LM Studio, llama.cpp, and a generic
OpenAI-compatible provider. Their synthetic GGUF-like ID tests HTTP routing
only; they do not claim that a real GGUF model was loaded or evaluated. The
suite also checks JSON response validation, embeddings, RAG citations,
cancellation, interrupted-index recovery and semantic-search memory.

The memory check searches 1,500 synthetic 4,096-dimensional vectors and asserts
that Python-tracked peak memory for the search stays below 16 MiB. This is a
bounded algorithm regression test, not a whole-process or GPU measurement.
For a real local run, record Fusion and provider process RSS before and during
indexing and inference. The 16 GB / RTX 3050 LITE target is not considered
hardware-qualified until that measurement is performed on the target machine.

## Explicit dashboard benchmark

The **AI Models** page provides an operator-triggered local benchmark. It sends a
fixed benign prompt to an enabled loopback provider for one to three runs; it
does not fetch weights or modify them. The result records time-to-first-token,
total latency, token speed, and available process/system/GPU snapshots. Token
speed uses provider counts when available and an approximate text-size estimate
otherwise. Run it only with a model already installed by the operator, and do
not treat a loopback fixture or a non-RTX host as target hardware acceptance.

The **Knowledge Base** page separately evaluates four temporary synthetic
defensive documents. It reports SQLite import/index time, retrieval query
latencies and accuracy, and, when a local embeddings role is assigned, embedding
index time and the model identifier. Hardware and process snapshots are included.
Without an assigned embedding model, the report labels embeddings
`not_configured`; cancellation is always labeled `not_measured` because the
bounded evaluation is synchronous. Neither evaluation reads imported documents.

## Record results

For every real provider run, record:

- Runtime and version, local model ID, quantization if the runtime reports it,
  and whether the chat and embedding routes worked.
- Structured response validity, returned citations and manual source-support
  check, cancellation outcome and indexing completion.
- Fusion process RSS, provider process RSS, system RAM, and dedicated GPU memory
  reported by the local runtime before and during the flow.
- Any failure, fallback, missing capability, or unverified observation.

Do not include model credentials, private documents, real customer logs, or
external target data in the acceptance report.
