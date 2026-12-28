---
name: stack-spec
description: Spec-driven verification.
---

# stack-spec

Auto-create a spec for non-trivial multi-file or open-ended optimization tasks; skip trivial one-file edits.

Use CLI for `verify` and `audit`. Lifecycle: `init` -> `guardrails <paths>` -> `verify --phase baseline` -> `dead-end`, `decide` -> `verify --phase after` -> `audit` before handback -> `close`; `promote` exports Markdown for local-kb.

Never trust self-reported passes; re-verify stale checks.
