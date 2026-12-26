# Phase 4 capability matrix: local knowledge and defensive research

Evidence labels: **SIM** unit test on synthetic data; **LOOP** loopback fake
provider or dashboard; **BROWSER** manual headless Chromium check on Linux.
No real model, real dataset or Windows 11 run is claimed.

| Capability | State | Evidence | Limits |
|---|---|---|---|
| Dataset catalogue | Implemented: references only | BROWSER | Selection from shramos/Awesome-Cybersecurity-Datasets; links not re-checked and may be dead. |
| Licensing and provenance | Implemented: licence, source URL, import time, SHA-256 per file | SIM | All catalogue licences are unverified. Licence text you enter is not checked. Nothing is redistributed. |
| Manual import | Implemented (CLI and dashboard), 5 MiB text files | SIM, LOOP, BROWSER | One file at a time; no PDF, Office or archive formats. |
| Quality validation | Implemented: format, duplicates, secrets, instruction-like text; refuses binaries, private keys, obvious credential or payload lists | SIM | Heuristic. It cannot reliably recognise every harmful or licensed corpus. |
| Local indexing and keyword search | Implemented: SQLite FTS5 | SIM | Up to 50,000 chunks. |
| Embeddings and semantic search | Implemented: assigned local model, flat SQLite vector index, fused with keyword ranking | LOOP | No model is bundled. Without one, search is keyword only. |
| Cited RAG answers | Implemented: local provider only; invented citation numbers are flagged | LOOP | A valid citation number does not prove the source supports the sentence. |
| Untrusted-document handling | Implemented: delimited sources, directive filtering, no tool execution | SIM | Prompt injection cannot be fully prevented; answers are advisory. |
| Threat classification and log analysis | Implemented: rule-based, repeated sign-in failures by IPv4 | SIM, BROWSER | Triage heuristics only; no correlation over time windows. |
| Secure coding and remediation guidance | Implemented: eight built-in topics | SIM | Short starting points, not a full standard. |
| Model evaluation | Implemented: ten synthetic fixtures for rules or a local model | SIM | Smoke test only; model path not run against a real model. |
| Storage, progress, deletion | Implemented | LOOP, BROWSER | Older backups still contain deleted data. |
| Training or weight changes | Not implemented, by design | | |
| Automatic dataset download | Not implemented, by design | | |

On a 16 GB / RTX 3050 system use a small embedding model, index one dataset at a
time (enforced) and expect the provider to swap models between embedding and
answering. This has not been measured.

## Use

Assign models in **AI Models**: `embeddings` for semantic search, and
`defensive_security` or `general_reasoning` for answers. Then open
**Knowledge Base**. From the command line:

```text
decepticon-fusion knowledge import FILE --dataset NAME --licence LICENCE
decepticon-fusion knowledge search "query"
decepticon-fusion knowledge analyze-log FILE
```
