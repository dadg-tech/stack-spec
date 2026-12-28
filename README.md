<img src="assets/icon.svg" width="64" height="64" alt="">

# stack-spec

`stack-spec` is a local, single-binary spec and verification engine for agentic coding workflows. It stores specs, guardrails, acceptance criteria, decisions, dead ends, and verification evidence in SQLite, renders compact token-budgeted IR, audits work against real check evidence and Git scope, and exports HTML reports and Markdown for `local-kb` promotion.

## Architecture invariants

- **Evidence over claims:** acceptance criteria are proven by trusted harness/CI checks; agent-reported checks never satisfy an AC.
- **Staleness is live:** checks pin BLAKE3 digests of watched paths; when inputs change, audit marks them `stale` until re-verified.
- **Bi-temporal history:** superseding decisions, dead ends, and guards preserves invalidated records with validity timestamps.
- **Exceptions first:** audits report `fail`, `stale`, `unproven`, and `out_of_scope` before metrics.
- **Local and portable:** one SQLite database per workspace (or `--db`), zero network calls, zero `unsafe`.

## CLI usage

```bash
spec_id="search-mvp"
stack-spec --workspace . init \
  --id "$spec_id" \
  --title "Search upgrade" --goal "Use FTS5" --status active \
  --allow "src/**" --modify "src/**" --forbid "secrets/**" \
  --kb "kb://arch/spec" --symbol "Store::open" \
  --guard "unwanted:Never hard-delete history" \
  --ac "AC-1:Core check passes"

stack-spec guardrails src/lib.rs
stack-spec verify --spec "$spec_id" --ac AC-1 --phase baseline --watch src/lib.rs --cmd "cargo test"
stack-spec dead-end --spec "$spec_id" --hypothesis "SQL LIKE" --signal "Slow scan" --constraint "Use FTS5" --glob "src/**"
stack-spec decide --spec "$spec_id" --title "Use FTS5" --rationale "Fast ranking" --reject "SQL LIKE" --kb "kb://sqlite"
stack-spec verify --spec "$spec_id" --ac AC-1 --phase after --watch src/lib.rs --cmd "cargo test"
stack-spec audit "$spec_id"          # add --json for structured verdict/metrics
stack-spec render "$spec_id" --html --out /tmp/stack-spec-report.html
stack-spec close "$spec_id" --summary "MVP verified"
stack-spec promote "$spec_id"        # Markdown for local-kb
stack-spec why "FTS5" --spec "$spec_id"
stack-spec history "$spec_id"
stack-spec trace "$spec_id"
stack-spec bench
```

Global flags: `--workspace <dir>`, `--db <path>`, `--json`.

## MCP server

`stack-spec mcp` serves newline-delimited JSON-RPC 2.0 over stdio with six tools:

- `spec_init`
- `spec_guardrails`
- `spec_record_decision`
- `spec_record_dead_end`
- `spec_trace`
- `spec_why`

## Agent skill

See [docs/SKILL.md](docs/SKILL.md) for the concise agent workflow (when to auto-create specs, logging dead ends, and auditing before handback).

Created in [T3 Code](https://t3.codes).
