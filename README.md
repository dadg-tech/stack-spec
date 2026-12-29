<img src="assets/icon.svg" width="64" height="64" alt="">

# stack-spec

`stack-spec` is a local, single-binary spec and verification engine for agentic coding workflows. Agents describe a task before starting it, in a compact format meant for them, not people. It stores specs, guardrails, acceptance criteria, decisions, dead ends, and verification evidence in SQLite, renders compact token-budgeted IR, audits work against real check evidence and Git scope, and exports HTML reports and Markdown for `local-kb` promotion.

## Task specs

`find` looks for a task by issue key or a few words. When nothing matches, it prints a template, so the agent studies the task, fills the template in, and stores it with `put`:

```text
@spec retry-dup bug
src: PROJ-123
goal: retry after timeout => exactly 1 charge
now: pay/retry.rs:88 resends without idempotency key
in: src/pay/**, tests/pay/**
out: refunds
must: public API unchanged
opt A*: key=order_id+attempt_group | provider supports it
opt B: dedupe by amount | rejected: breaks legit repeats
ac 1: retry after timeout => 1 charge | test: cargo test retry_once
ac 2: receipt looks right | test: manual
```

```bash
stack-spec find PROJ-123        # the spec, or a template
stack-spec put < task.txt       # stores it and lists gaps
stack-spec show retry-dup       # same format, plus evidence state
```

- A spec stays `draft` while it has gaps: an open `ask`, no chosen `opt`, a criterion without a test, or a bug without `now`.
- To change a spec, edit the output of `show` and `put` it back. Its `rev` must still be current, so agents can't overwrite each other.
- `watch` defaults to the paths in `in`. Input is limited to 4000 characters.
- Approval is optional for these specs, and audits warn that nobody reviewed the tests. Add `approval: required` for risky work; edits can't remove it. Specs created with `init` always need approval.

## Context for files

```bash
stack-spec context src/auth/refresh.rs   # at most 600 tokens; change with --budget
stack-spec show retry-dup/1              # a criterion with its last check output
stack-spec show dec-1a2b3c4d             # a record by the start of its id
```

`context` prints the current task's goal, scope, matching rules, chosen solution and open criteria. Dead ends, rejected solutions and decisions from other tasks on the same files follow while they fit. If required lines exceed the budget, the last line says how many are missing and how many tokens the full set needs.

`stack-spec bench` measures this on generated histories of 5, 50 and 500 finished tasks. It does not measure whether agents finish real tasks faster.

## Architecture invariants

- **Evidence over claims:** a criterion's command and watched paths are part of the spec, and a person approves them where approval is required. Only `stack-spec` running that exact contract proves the criterion; any other check is recorded as `agent_reported`. Changing the contract revokes approval and makes earlier evidence stale.
- **Staleness is live:** checks pin BLAKE3 digests of watched paths; when inputs change, audit marks them `stale` until re-verified.
- **Bi-temporal history:** superseding decisions, dead ends, and guards preserves invalidated records with validity timestamps.
- **Closing is gated:** `close` refuses a failing audit. `--force` overrides it and is recorded with the completion.
- **Shared knowledge, local evidence:** all worktrees of a repository share specs, decisions, and dead ends. A check only counts in the checkout it ran in.
- **Exceptions first:** audits report `incomplete`, `unapproved`, `fail`, `stale`, `unproven`, and `out_of_scope` before metrics.
- **Local and portable:** one SQLite database per repository, or per subdirectory when `--workspace` points at one (or `--db`), zero network calls, zero `unsafe`.

## CLI usage

```bash
spec_id="search-mvp"
stack-spec --workspace . init \
  --id "$spec_id" \
  --title "Search upgrade" --goal "Use FTS5" --status active \
  --allow "src/**" --modify "src/**" --forbid "secrets/**" \
  --kb "kb://arch/spec" --symbol "Store::open" \
  --guard "unwanted:Never hard-delete history" \
  --guard "ubiquitous@src/db/**:Go through Store" \
  --ac "AC-1:Core check passes" \
  --ac-cmd "AC-1:cargo test" \
  --ac-watch "AC-1:src" --ac-watch "AC-1:Cargo.toml"

stack-spec approve "$spec_id"        # run by a person in a terminal

stack-spec list                      # what is open and what awaits approval
stack-spec guardrails src/lib.rs
stack-spec verify --spec "$spec_id" --ac AC-1 --phase baseline
stack-spec dead-end --spec "$spec_id" --hypothesis "SQL LIKE" --signal "Slow scan" --constraint "Use FTS5" --glob "src/**"
stack-spec decide --spec "$spec_id" --title "Use FTS5" --rationale "Fast ranking" --reject "SQL LIKE" --kb "kb://sqlite"
stack-spec verify --spec "$spec_id" --ac AC-1 --phase after
stack-spec audit "$spec_id"          # exits 2 on FAIL; add --json for structured output
stack-spec render "$spec_id" --html --out /tmp/stack-spec-report.html
stack-spec close "$spec_id" --summary "MVP verified"
stack-spec promote "$spec_id"        # Markdown for local-kb
stack-spec why "FTS5" --spec "$spec_id"
stack-spec history "$spec_id"
stack-spec trace "$spec_id"
stack-spec bench
```

Global flags: `--workspace <dir>`, `--db <path>`, `--json`.

## Trust model

`put`, or the first approval of an `init` spec, records the checked-out commit. Audits check every change since then for scope, committed or not. After rebasing onto a newer base, pass `--base <branch>` so upstream commits aren't counted; the audit notes that the base was overridden.

Approval needs an interactive terminal and a typed confirmation, and is not available over MCP. `approve` also accepts `--ac-cmd` and `--ac-watch` to fill in or replace a criterion's contract; replacing one makes its earlier evidence stale.

`audit` warns when a criterion was never seen failing, because its check may not exercise the change. Run `--phase baseline` before editing to avoid that.

Required approval stops an agent from proving its own work with a check it picked. It is not a security boundary: a process running as your user can fake a terminal, edit the SQLite file, or weaken the tests an approved command runs. Review test changes, and use CI where you need isolation.

Databases from before approval existed are migrated in place. Their checks become `agent_reported`, because callers could label them as trusted. A database keyed by a worktree path is not merged into the shared one; open it with `--db`.

## MCP server

`stack-spec mcp` serves newline-delimited JSON-RPC 2.0 over stdio with nine tools:

| Tool | Use |
| --- | --- |
| `spec_find` | Before a task: its spec, or a template |
| `spec_put` | Create or change a spec |
| `spec_context` | Before editing: what applies to these files |
| `spec_show` | One spec, criterion or record in full |
| `spec_record` | Record a decision or dead end |
| `spec_why` | Search records and follow their links |
| `spec_verify`, `spec_audit`, `spec_close` | Prove and finish the work |

Earlier versions also had `spec_init`, `spec_guardrails`, `spec_trace`, `spec_record_decision` and `spec_record_dead_end`. The tools above replace them; the CLI commands remain.

`spec_verify` only runs commands a person approved, even where approval is optional, so an agent can't use it as a shell. `spec_close` has no way to force.

## Claude Code hook

`stack-spec hook` shows an agent the dead ends and guards recorded for a file, once per session. Add it to `~/.claude/settings.json` or a project's `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read|Edit|Write|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "stack-spec --workspace \"$CLAUDE_PROJECT_DIR\" hook",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

Keep `Read` in the matcher. Claude Code delivers hook context together with the tool's result, so on `Edit` alone it would arrive after the change. The hook never blocks a tool, and stays silent in repositories without a `stack-spec` database.

## Agent skill

See [docs/SKILL.md](docs/SKILL.md) for the concise agent workflow (when to auto-create specs, logging dead ends, and auditing before handback).

Created in [T3 Code](https://t3.codes).
