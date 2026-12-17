# GitHub "About" for forrestblade/sentinel

For Forrest to paste in the repo's settings (gear icon next to "About"). Nothing here is applied automatically.

Current description (read from the public API on 2026-12-12):

> State-based tool gating and cryptographic receipt system for Claude Code. Deterministic FSM enforcement + Ed25519-signed hash-chained audit trails.

It still says Claude Code; support for it was dropped in commit 65e5baa. Topics: none.

## Proposed description

```text
Tool gating and signed audit receipts for the pi coding agent: a local state machine allows or denies each tool call and logs it as an Ed25519-signed, hash-chained receipt. Python and Rust servers.
```

Shorter, if preferred:

```text
State-based tool gating and Ed25519-signed, hash-chained receipts for the pi coding agent. Python and Rust.
```

If one implementation becomes the main one (see `docs/open-questions.md`), drop "Python and Rust" or name only that one.

## Proposed topics

```text
pi-coding-agent ai-agents coding-agent agent-safety guardrails audit-log tamper-evident ed25519 hash-chain finite-state-machine python rust
```

## Website

Leave empty, or `https://pi.dev/` if a link to the agent it plugs into is wanted.
