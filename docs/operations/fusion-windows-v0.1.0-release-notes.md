# Decepticon Fusion v0.1.0

This is the first versioned portable Windows x64 package of Decepticon Fusion.

## Included

- Local defensive-security Knowledge Base with manual document import,
  SQLite-backed metadata, local indexing, semantic search, and source citations.
- Dataset catalogue entries with provenance and licence status. Dataset contents
  are not bundled or downloaded by this package.
- Defensive threat classification, security-log analysis, secure-coding guidance,
  remediation references, source review, CVSS scoring, and SARIF output.
- Local-first operation. Imported documents are untrusted data, not executable
  instructions. Fusion does not automatically download malware, credential
  collections, or exploit payload corpora, and does not train models or modify
  model weights.

## Install and data

Extract the ZIP and verify its SHA-256 sidecar and `SHA256SUMS.txt` before launch.
See `INSTALL.txt` for startup, provider setup, workspace location, backups, and
removal. The operational workspace is separate from the app folder and is not
deleted when the app folder is removed. This is the first package release; no
prior Fusion package migration is required.

Dataset catalogue references do not establish redistribution rights. Verify the
licence and terms with each dataset publisher before importing or redistributing
dataset content.

## Verification and limitations

The release workflow runs the Fusion Phase 5, knowledge-base, runtime, browser,
API-specification, and provider-failure test groups, then checks setup, backup
and restore, loopback dashboard startup, packaged executable startup, and file
checksums. The release page links to the exact workflow run and source commit.

The hosted Windows Server runner is not a Windows 11 desktop. Windows 11 client
behavior and RTX 3050 performance have not been qualified. Model inference
requires a separately installed local provider; this package does not include
model weights. Optional ARTEX and Shannon service interoperability has not been
verified by this package.
