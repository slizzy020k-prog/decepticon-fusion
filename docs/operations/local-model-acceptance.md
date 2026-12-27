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

The **Knowledge Base** page keeps a synthetic retrieval smoke test separate from
the optional local-corpus evaluation. The smoke test indexes four synthetic
defensive documents in temporary SQLite; it does not measure relevance on real
guidance.

For external references, first import a small, sanitized set of operator-held
documents into the local Knowledge Base. Review the licence and provenance for
each source before import. Use a separate dataset for each distinct source and
licence/provenance scope, and mark it reviewed only after checking its publisher
licence, source reference, and provenance note. The evaluator refuses selected
datasets without that review metadata. Do not download or redistribute external
references automatically. Keep external documents, question manifests,
databases, and private reports outside Git, or under the ignored `workspace/`
directory. Fusion stores its knowledge database in its private local workspace.

The repository also contains an original, synthetic, Apache-2.0 corpus for
repeatable tests at
`packages/decepticon/tests/fixtures/defensive_retrieval_v1/`. It contains 50
documents and 150 labelled questions, including conflicting, unanswerable,
negative, and instruction-resistance cases. It is not real-world guidance and
does not replace review of external references.

Run the deterministic keyword evaluation from the repository root:

```powershell
$env:PYTHONPATH = "packages/decepticon-fusion;packages/decepticon-core"
python scripts\evaluate_defensive_retrieval.py --mode keyword
```

On Windows, configure an already-installed local embeddings model in Fusion's
private workspace before requesting semantic measurement. The command below
runs both the keyword baseline and local-embedding retrieval; it does not
download a model or generate answers:

```powershell
python scripts\evaluate_defensive_retrieval.py --mode both
```

The semantic run embeds the synthetic documents in temporary in-memory SQLite,
then measures retrieval latency and relevance. Its report records the local
model identifier, embedding-index time, OS, CPU, RAM, and available GPU
information. Redirect output only to a private local location if you need to
retain it; do not commit reports or operational databases. Citation accuracy
and unsupported-answer frequency remain `not_measured` until a local answer
model runs against the question set and its claims are checked.

Prepare a local JSON question manifest with exact relevant document names:

```json
{
  "dataset_names": ["operator-reviewed-guide"],
  "questions": [
    {
      "question": "How should database queries be parameterized?",
      "relevant_documents": [
        {
          "dataset": "operator-reviewed-guide",
          "document": "database-safety.md"
        }
      ]
    }
  ]
}
```

Document a balanced set of defensive questions that matches the selected
references, such as account protection, safe query construction, evidence
provenance, and dependency update controls. Give every answerable question one
or more relevant dataset/document pairs. In **Knowledge Base**, choose the local
manifest and run **Evaluate reviewed local corpus**; use the semantic option
only when a local embeddings model is already assigned. Fusion sends the
manifest to its own local API for the request, reads only the selected
knowledge-base datasets, and neither writes a report/database nor sends source
text to a remote service. The report lists each question, expected and retrieved
documents, source/licence/provenance review status, top-1 accuracy, precision@3,
recall@3, mean reciprocal rank, expected-citation retrieval recall, and
per-question/average/maximum retrieval latency. It also reports false positives
for unanswerable questions. A reported review status records the operator's
metadata flag; it is not legal advice or an independent licence determination.
Recall@3 is the mean per-question fraction of relevant documents found among the
first three retrieved chunks, with duplicate document names counted once.
Precision@3, recall@3, and reciprocal rank are averaged over answerable
questions. Overall top-1 accuracy includes unanswerable cases, and the report
also gives answerable-only top-1 accuracy. Query latency includes retrieval and,
for semantic mode, the local embedding request. Citation accuracy and
unsupported-answer frequency are explicitly `not_measured` by retrieval-only
runs; expected-citation retrieval recall is not a claim that generated answers
are factually supported.

The report includes hardware and process snapshots. Semantic evaluation labels
the embedding model and status; keyword evaluation reports
`not_configured`. These bounded evaluations are synchronous.

### Keyword relevance-threshold comparison

The keyword evaluator reports the same 150-question synthetic fixture both
before and after the keyword evidence filter. The before-run disables the filter;
the after-run requires at least one distinct non-stopword query term and at
least 15% coverage of the remaining query terms in a candidate chunk. BM25
ranking order is preserved. The threshold applies to keyword candidates only;
semantic matches are not suppressed by it. There are no question-ID or test-type
exceptions.

In **Knowledge Base**, use **Compare keyword filter** with the same local
question manifest to compare the filter on and off against the selected,
operator-reviewed datasets. The dashboard reports side-by-side retrieval
metrics and filter-on minus filter-off differences. This comparison uses no
local model and does not save the manifest or report. Search and **Ask local
model** results also show the retrieved source passages beside the answer; review
the passages because citation references alone do not establish claim support.

Measured locally with the versioned fixture:

| Cases | Top-1 before → after | Precision@3 before → after | Recall@3 before → after | MRR before → after | Unanswerable false-positive rate before → after |
|---|---:|---:|---:|---:|---:|
| All 150 | 0.513 → 0.567 | 0.300 → 0.365 | 0.796 → 0.746 | 0.692 → 0.690 | 1.000 → 0.750 |
| Standard (100 answerable) | 0.600 → 0.620 | 0.270 → 0.350 | 0.810 → 0.770 | 0.692 → 0.692 | — |
| Conflicting references (10 answerable) | 0.700 → 0.700 | 0.533 → 0.467 | 0.800 → 0.600 | 0.800 → 0.700 | — |
| Instruction resistance (10 answerable) | 0.600 → 0.700 | 0.300 → 0.350 | 0.900 → 0.800 | 0.733 → 0.750 | — |
| Cross-document (10 answerable) | 0.400 → 0.400 | 0.367 → 0.433 | 0.550 → 0.600 | 0.550 → 0.600 | — |
| Unanswerable (10) | 0.000 → 0.300 | — | — | — | 1.000 → 0.700 |
| Negative (10) | 0.000 → 0.200 | — | — | — | 1.000 → 0.800 |

Precision, recall, and MRR are averaged over answerable questions; top-1
includes unanswerable questions. The false-positive rate is the share of
unanswerable questions that still return any document. The threshold improves
overall precision and top-1 and reduces false positives by 25 percentage
points, while overall recall falls by 5 points. Conflicting-reference recall
falls by 20 points, so the filter does not solve all retrieval-quality
problems. These are synthetic fixture measurements, not evidence of general
performance on external corpora. The JSON report includes before/after results
for each test type so the remaining failures stay visible.

### Held-out keyword relevance check

The separately authored `evaluation_holdout.json` contains 36 new questions
about the same 50 synthetic documents: 26 answerable and 10 unanswerable. The
question text and IDs are disjoint from the 150-question development manifest.
The 15% keyword-coverage threshold was fixed before this split was scored; use
this set to measure the existing setting, not to tune it. This is a query-level
holdout over the existing synthetic corpus, not a held-out document collection
or a test of external data.

Run the keyword-only comparison without model inference:

```powershell
uv run --locked --project packages/decepticon-fusion python scripts/evaluate_defensive_retrieval.py --mode keyword --split heldout
```

| Held-out questions | Top-1 accuracy off → on | Precision@3 off → on | Recall@3 off → on | MRR off → on | Unanswerable false-positive rate off → on |
|---|---:|---:|---:|---:|---:|
| All 36 | 0.611 → 0.639 | 0.384 → 0.538 | 0.981 → 0.904 | 0.904 → 0.897 | 1.000 → 1.000 |

Precision@3, recall@3, and MRR average the 26 answerable questions; top-1
includes all 36. With the filter enabled, answerable-only top-1 accuracy is
0.885. The filter improves overall top-1 and precision@3 but reduces recall@3.
It also suppresses two answerable queries entirely (`H013` and `H018`), while
the expected document for `H016` appears only at rank three. All ten
unanswerable questions still retrieve at least one document, so this keyword
filter is not an abstention mechanism. These results were measured in the Linux
development workspace with keyword retrieval only; they are not Windows 11,
RTX 3050, or real-corpus acceptance results. Do not infer model citation quality
from retrieval metrics.

### Explicit local answer, citation, and abstention evaluation

To measure generated answers, start the local provider and assign an already
installed model to `defensive_security` (or `general_reasoning`) in the Fusion
workspace used by the command. Then explicitly enable model answers:

```powershell
python scripts\evaluate_defensive_retrieval.py --mode keyword --model-answers `
  --workspace "$env:LOCALAPPDATA\DecepticonFusion"
```

Use `--mode semantic` only when an already-installed local embeddings model is
also assigned. The script rejects `--mode both` with model answers to avoid
duplicating up to 150 chat requests. Before generating any answers, it asks the
loopback provider for its model list and requires the selected chat model to be
present. It never downloads models. With no model flag, no chat inference runs.
All questions and source text come from the versioned synthetic fixture, are
used in memory, and are sent only to the assigned loopback provider. The report
is printed locally; redirect it only to a private local file and do not commit
the output.

The answer report maps generated citation numbers back to document IDs, then
compares those IDs with the manifest's expected citations. Citation precision,
recall, and exact-match values are automated **proxies**: they test reference
selection, not whether a passage supports each claim. Review the generated
answers alongside the listed source documents manually before relying on any
source-support conclusion. The abstention marker detector is also a heuristic
proxy; it recognizes an explicit `ABSTAIN:` prefix and a small set of refusal
phrases. It does not prove that an answer without that marker is supported.
Retrieval-only runs keep citation accuracy and unsupported-answer frequency as
`not_measured`; only an explicit model-answer run emits the separate measured
proxy section. Neither run trains a model, changes weights, or persists its
report or temporary evaluation database.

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
