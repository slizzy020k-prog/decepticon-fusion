# Synthetic defensive retrieval corpus v1

## Scope and provenance

This fixture contains 50 short, original synthetic documents, 150 development
questions, and 36 separately authored held-out questions. It covers Windows and
Linux security, Active Directory, network and cloud controls, secure coding,
SQL injection prevention, security log interpretation, vulnerability
classification, incident response, digital forensics, API security, and
remediation.

The documents are fictional training guidance, not operational policy or a
collection of real-world references. The fixture includes deliberately
conflicting retention examples, unanswerable and negative questions, and
benign embedded-instruction resistance cases. It contains no customer data,
personal information, copied publisher text, or third-party dataset material.
The expected answers and citations are evaluation labels, not generated-model
results.

The synthetic documents and manifest are licensed under Apache-2.0, consistent
with the repository root `LICENSE`; see `LICENSE.txt`. Their provenance is the
local generator at `scripts/generate_defensive_retrieval_corpus.py`.

## Files

- `documents/REF-001.md` through `documents/REF-050.md`: independent synthetic
  reference documents.
- `evaluation.json`: dataset name, corpus scope/licence/provenance metadata,
- `evaluation.json`: development question text, answerability, expected answer,
  relevant documents, expected citation IDs, difficulty, category, and test
  type, alongside corpus metadata.
- `evaluation_holdout.json`: separately authored questions scored only after the
  keyword threshold was fixed. Do not use this split to tune thresholds.
- `LICENSE.txt`: fixture-specific licensing statement.

Regenerate the documents and manifest from the repository root with:

```bash
python scripts/generate_defensive_retrieval_corpus.py
```

Generation is deterministic and has no network or model dependency. The runner
used for the reported retrieval measurements creates an in-memory SQLite
database; do not save local model output or private operational reports in this
fixture directory.
