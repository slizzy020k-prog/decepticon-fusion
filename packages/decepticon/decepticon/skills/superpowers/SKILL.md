---
name: superpowers-engineering
description: >
  Structured engineering and verification workflow adapted from ShadowClaw's
  _agent/skills methodology: test-driven development, systematic debugging,
  plan authoring/execution, parallel subtask delegation, git worktree isolation,
  code review, and verification before completion.
metadata:
  subdomain: orchestration
  when_to_use: "tdd, systematic debugging, verification before completion, git worktrees"
  upstream_ref: "ShadowClaw _agent/skills methodology"
triggers:
  - tdd
  - systematic-debugging
  - verification-before-completion
  - git-worktrees
---

# Superpowers Engineering Workflow (Decepticon Skill)

This skill adapts ShadowClaw's `_agent/skills/` methodology into Decepticon's
skill contract without creating a competing lifecycle controller.

1. **Writing & Executing Plans**: Break tasks into verifiable stages with explicit
   file targets and test commands before editing.
2. **Test-Driven Development**: Write failing contract/unit tests first, implement
   the minimal clean code, and verify green before refactoring.
3. **Systematic Debugging**: Reproduce reliably, trace root cause across boundaries,
   and add regression tests before declaring a fix.
4. **Parallel Subtask Delegation**: Dispatch independent specialist tasks through
   Decepticon's `ControlledWorkerPool` with inherited restricted capabilities.
5. **Git Worktree Isolation**: Use isolated feature branches/worktrees for
   concurrent changes and preserve repository protections.
6. **Verification Before Completion**: Run actual tests/checks after the final edit
   and report only directly observed results.
