---
name: stack-spec
description: Spec-driven verification.
---

# stack-spec

Auto-create a spec for multi-file or open-ended tasks; skip trivial edits.

CLI: `init` with `--ac`, `--ac-cmd`, `--ac-watch` -> user runs `approve` -> `guardrails <paths>` -> `verify --ac X --phase baseline` -> `dead-end`, `decide` -> `verify --ac X` -> `audit` -> `close`.

Only approved commands count as proof. Never `--force`; re-verify stale checks.
