//! Command-line interface and dispatch for `stack-spec`.

use crate::context;
use crate::db::Store;
use crate::error::{Result, SpecError};
use crate::export;
use crate::hook;
use crate::ir::{dead_end_line, decision_line, render_bench_text, render_compact, run_benchmark};
use crate::mcp;
use crate::model::{
    AcceptanceCriterion, CheckExecutor, CheckPhase, Constraint, DeadEnd, Decision,
    Spec, SpecStatus,
};
use crate::query;
use crate::task;
use crate::verify::approval::{
    approve, render_contract, set_contract_entries, validate_contract,
};
use crate::verify::{self, VerifyRequest};
use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(name = "stack-spec", version, about)]
pub struct Cli {
    /// Workspace root directory (defaults to the current directory)
    #[arg(long, global = true, default_value = ".")]
    pub workspace: PathBuf,
    /// Explicit SQLite database path (overrides the per-repository default)
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,
    /// Print JSON instead of compact IR
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Look for a task's spec; prints a template when there is none
    Find(FindArgs),
    /// Store a task spec, or replace the revision named in its header
    Put(PutArgs),
    /// Print what applies to the given files: the current task, its rules and
    /// open criteria, and what earlier work learned
    Context(ContextArgs),
    /// Print a task spec in the format `put` accepts, a criterion as
    /// SPEC/CODE, or any record by the start of its id
    Show(ShowArgs),
    /// Create a new specification, optionally with initial guards and ACs
    Init(InitArgs),
    /// Show active guardrails relevant to the given workspace paths
    Guardrails(GuardrailsArgs),
    /// Show acceptance criteria mapped to their latest evidence checks
    Trace(TraceArgs),
    /// Explain related records via FTS seeds and bounded graph traversal
    Why(WhyArgs),
    /// Record a decision (optionally superseding an older decision)
    Decide(DecideArgs),
    /// Record a dead end (optionally superseding an older dead end)
    DeadEnd(DeadEndArgs),
    /// Show bi-temporal history including invalidated records
    History(HistoryArgs),
    /// Compare compact IR token count against verbose Markdown/Spec Kit docs
    Bench,
    /// Run a verification command, record it, and report regression delta
    Verify(VerifyArgs),
    /// Print an exceptions-first audit card for a spec
    Audit(AuditArgs),
    /// Audit and atomically close a spec with a completion record
    Close(CloseArgs),
    /// Approve a spec's verification commands (interactive; run by a person)
    Approve(ApproveArgs),
    /// List specs with their status and whether they await approval
    List(ListArgs),
    /// Claude Code PreToolUse hook: reads the call from stdin and reports
    /// dead ends and guards for the file
    Hook,
    /// Serve the embedded MCP server over stdio
    Mcp,
    /// Export a spec as Markdown for local-kb promotion
    Promote(PromoteArgs),
    /// Render a self-contained HTML report with an inline SVG Decision DAG
    Render(RenderArgs),
}

#[derive(Debug, Args)]
pub struct FindArgs {
    /// Words from the task, or its issue key
    #[arg(value_name = "WORDS", required = true)]
    pub words: Vec<String>,
}

#[derive(Debug, Args)]
pub struct PutArgs {
    /// File with the spec; reads stdin when omitted
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ShowArgs {
    #[arg(value_name = "ID", required = true)]
    pub ids: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ContextArgs {
    #[arg(value_name = "PATHS")]
    pub paths: Vec<String>,
    #[arg(long = "spec")]
    pub spec: Option<String>,
    /// Token limit; required lines that don't fit are reported
    #[arg(long = "budget", default_value_t = context::DEFAULT_TOKENS)]
    pub budget: usize,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Include closed and archived specs
    #[arg(long)]
    pub all: bool,
}

#[derive(Debug, Args)]
pub struct ApproveArgs {
    #[arg(value_name = "SPEC_ID")]
    pub spec_id: String,
    /// Set a criterion's command before approving, as CODE:COMMAND
    #[arg(long = "ac-cmd", num_args = 1..)]
    pub ac_cmd: Vec<String>,
    /// Set a criterion's watched files or directories, as CODE:PATH
    #[arg(long = "ac-watch", num_args = 1..)]
    pub ac_watch: Vec<String>,
}

#[derive(Debug, Args)]
pub struct PromoteArgs {
    #[arg(value_name = "SPEC_ID")]
    pub spec_id: String,
}

#[derive(Debug, Args)]
pub struct RenderArgs {
    #[arg(value_name = "SPEC_ID")]
    pub spec_id: String,
    /// Render the HTML report (currently required)
    #[arg(long)]
    pub html: bool,
    /// Write the report atomically to this path instead of stdout
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Optional Git base reference for the audit card
    #[arg(long)]
    pub base: Option<String>,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    #[arg(long = "spec")]
    pub spec: String,
    /// Command to run; defaults to the criterion's own
    #[arg(long = "cmd")]
    pub cmd: Option<String>,
    #[arg(long = "ac")]
    pub ac: Option<String>,
    #[arg(long = "phase", default_value = "after")]
    pub phase: String,
    /// Seconds before the command is killed and recorded as failed
    #[arg(long, default_value_t = verify::DEFAULT_TIMEOUT_SECS, value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout: u64,
    /// Who ran the check. By default, runs of the approved contract count as
    /// `harness` and everything else as `agent_reported`
    #[arg(long = "executor")]
    pub executor: Option<String>,
    /// Files or directories to watch; defaults to the criterion's own
    #[arg(long = "watch", num_args = 1..)]
    pub watch: Vec<String>,
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    #[arg(value_name = "SPEC_ID")]
    pub spec_id: String,
    #[arg(long = "base")]
    pub base: Option<String>,
}

#[derive(Debug, Args)]
pub struct CloseArgs {
    #[arg(value_name = "SPEC_ID")]
    pub spec_id: String,
    #[arg(long = "summary")]
    pub summary: String,
    #[arg(long = "base")]
    pub base: Option<String>,
    /// Close despite a failing audit; recorded as a forced close
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    #[arg(long)]
    pub title: String,
    #[arg(long)]
    pub goal: String,
    #[arg(long)]
    pub id: Option<String>,
    #[arg(long, default_value = "draft")]
    pub status: String,
    #[arg(long = "allow", num_args = 1..)]
    pub allow: Vec<String>,
    #[arg(long = "modify", num_args = 1..)]
    pub modify: Vec<String>,
    #[arg(long = "forbid", num_args = 1..)]
    pub forbid: Vec<String>,
    #[arg(long = "kb", num_args = 1..)]
    pub kb: Vec<String>,
    #[arg(long = "symbol", num_args = 1..)]
    pub symbol: Vec<String>,
    /// Rule as KIND:STATEMENT, or KIND@GLOB[,GLOB]:STATEMENT to limit it to paths
    #[arg(long = "guard", num_args = 1..)]
    pub guard: Vec<String>,
    #[arg(long = "ac", num_args = 1..)]
    pub ac: Vec<String>,
    /// Verification command for a criterion, as CODE:COMMAND
    #[arg(long = "ac-cmd", num_args = 1..)]
    pub ac_cmd: Vec<String>,
    /// File or directory whose changes make the proof stale, as CODE:PATH
    #[arg(long = "ac-watch", num_args = 1..)]
    pub ac_watch: Vec<String>,
}

#[derive(Debug, Args)]
pub struct GuardrailsArgs {
    #[arg(value_name = "PATHS")]
    pub paths: Vec<String>,
    #[arg(long = "spec")]
    pub spec: Option<String>,
    #[arg(long = "budget")]
    pub budget: Option<usize>,
}

#[derive(Debug, Args)]
pub struct TraceArgs {
    #[arg(value_name = "SPEC_ID")]
    pub spec_id: String,
    #[arg(long = "budget")]
    pub budget: Option<usize>,
}

#[derive(Debug, Args)]
pub struct WhyArgs {
    #[arg(value_name = "QUERY")]
    pub query: String,
    #[arg(long = "spec")]
    pub spec: Option<String>,
    #[arg(long = "depth", default_value_t = 2)]
    pub depth: usize,
    #[arg(long = "limit", default_value_t = 10)]
    pub limit: usize,
}

#[derive(Debug, Args)]
pub struct DecideArgs {
    #[arg(long = "spec")]
    pub spec: String,
    #[arg(long = "title")]
    pub title: String,
    #[arg(long = "rationale")]
    pub rationale: String,
    #[arg(long = "reject", num_args = 1..)]
    pub reject: Vec<String>,
    #[arg(long = "kb", num_args = 1..)]
    pub kb: Vec<String>,
    #[arg(long = "symbol", num_args = 1..)]
    pub symbol: Vec<String>,
    #[arg(long = "supersedes")]
    pub supersedes: Option<String>,
}

#[derive(Debug, Args)]
pub struct DeadEndArgs {
    #[arg(long = "spec")]
    pub spec: String,
    #[arg(long = "hypothesis")]
    pub hypothesis: String,
    #[arg(long = "signal")]
    pub signal: String,
    #[arg(long = "constraint")]
    pub constraint: String,
    #[arg(long = "glob", num_args = 1..)]
    pub glob: Vec<String>,
    #[arg(long = "check")]
    pub check: Option<String>,
    #[arg(long = "supersedes")]
    pub supersedes: Option<String>,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    #[arg(value_name = "SPEC_ID")]
    pub spec_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitOutput {
    pub spec: Spec,
    pub constraints: Vec<Constraint>,
    pub acceptance: Vec<AcceptanceCriterion>,
    pub rendered: String,
}

impl Cli {
    /// Resolve the store and execute the parsed command, returning the text to
    /// print to stdout.
    pub fn execute(&self) -> Result<String> {
        // `bench` is purely synthetic and must run even when the database path
        // is unusable, so dispatch it before opening SQLite.
        if matches!(self.command, Command::Bench) {
            return self.bench_output();
        }
        // The hook must not create a database, so it opens its own.
        if matches!(self.command, Command::Hook) {
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input)?;
            return hook::run(&input, &self.workspace, self.db.as_deref());
        }
        let mut store = self.open_store()?;
        match &self.command {
            Command::Find(args) => {
                let found = task::find(&store, &args.words.join(" "))?;
                if self.json {
                    Ok(serde_json::to_string_pretty(&found)?)
                } else {
                    Ok(found.rendered)
                }
            }
            Command::Put(args) => {
                let text = match &args.file {
                    Some(path) => fs::read_to_string(path)?,
                    None => {
                        let mut text = String::new();
                        std::io::stdin().read_to_string(&mut text)?;
                        text
                    }
                };
                let view = task::put(&mut store, &self.workspace, &text)?;
                if self.json {
                    Ok(serde_json::to_string_pretty(&view)?)
                } else {
                    Ok(task::render_put(&view))
                }
            }
            Command::Show(args) => {
                let shown = args
                    .ids
                    .iter()
                    .map(|id| task::show_any(&mut store, &self.workspace, id))
                    .collect::<Result<Vec<_>>>()?;
                if !self.json {
                    let texts: Vec<_> = shown.into_iter().map(|item| item.rendered).collect();
                    Ok(texts.join("\n\n"))
                } else if let [item] = &shown[..] {
                    Ok(serde_json::to_string_pretty(&item.data)?)
                } else {
                    let data: Vec<_> = shown.into_iter().map(|item| item.data).collect();
                    Ok(serde_json::to_string_pretty(&data)?)
                }
            }
            Command::Context(args) => {
                let found = context::context(
                    &mut store,
                    &self.workspace,
                    args.spec.as_deref(),
                    &args.paths,
                    args.budget,
                )?;
                if self.json {
                    Ok(serde_json::to_string_pretty(&found)?)
                } else {
                    Ok(found.rendered)
                }
            }
            Command::Init(args) => self.run_init(&mut store, args),
            Command::Guardrails(args) => {
                let projection = query::guardrails(
                    &store,
                    args.spec.as_deref(),
                    &args.paths,
                    args.budget,
                )?;
                if self.json {
                    Ok(serde_json::to_string_pretty(&projection)?)
                } else {
                    Ok(projection.rendered)
                }
            }
            Command::Trace(args) => {
                let projection = query::trace(&store, &args.spec_id, args.budget)?;
                if self.json {
                    Ok(serde_json::to_string_pretty(&projection)?)
                } else {
                    Ok(projection.rendered)
                }
            }
            Command::Why(args) => {
                let projection = query::why(
                    &store,
                    &args.query,
                    args.spec.as_deref(),
                    args.depth,
                    args.limit,
                )?;
                if self.json {
                    Ok(serde_json::to_string_pretty(&projection)?)
                } else {
                    Ok(projection.rendered)
                }
            }
            Command::Decide(args) => self.run_decide(&mut store, args),
            Command::DeadEnd(args) => self.run_dead_end(&mut store, args),
            Command::History(args) => {
                let projection = query::history(&store, &args.spec_id)?;
                if self.json {
                    Ok(serde_json::to_string_pretty(&projection)?)
                } else {
                    Ok(projection.rendered)
                }
            }
            Command::Bench | Command::Hook => unreachable!("handled before opening the store"),
            Command::Verify(args) => self.run_verify(&mut store, args),
            Command::Audit(args) => {
                let card = verify::audit(
                    &mut store,
                    &args.spec_id,
                    &self.workspace,
                    args.base.as_deref(),
                )?;
                let failed = card.verdict == verify::AuditVerdict::Fail;
                let output = if self.json {
                    serde_json::to_string_pretty(&card)?
                } else {
                    card.rendered
                };
                if failed {
                    Err(SpecError::AuditFailed(output))
                } else {
                    Ok(output)
                }
            }
            Command::Close(args) => {
                let result = verify::close(
                    &mut store,
                    &args.spec_id,
                    &self.workspace,
                    &args.summary,
                    args.base.as_deref(),
                    args.force,
                )?;
                if self.json {
                    Ok(serde_json::to_string_pretty(&result)?)
                } else {
                    Ok(verify::render_close_text(&result))
                }
            }
            Command::List(args) => {
                let projection = query::list(&store, args.all)?;
                if self.json {
                    Ok(serde_json::to_string_pretty(&projection)?)
                } else {
                    Ok(projection.rendered)
                }
            }
            Command::Approve(args) => self.run_approve(&mut store, args),
            Command::Mcp => {
                mcp::serve_stdio(&mut store)?;
                Ok(String::new())
            }
            Command::Promote(args) => {
                let export = export::promote(&store, &args.spec_id)?;
                if self.json {
                    Ok(serde_json::to_string_pretty(&export)?)
                } else {
                    Ok(export.markdown)
                }
            }
            Command::Render(args) => {
                if !args.html {
                    return Err(SpecError::InvalidInput(
                        "render requires --html".to_string(),
                    ));
                }
                let html = export::render_html(
                    &mut store,
                    &args.spec_id,
                    &self.workspace,
                    args.base.as_deref(),
                )?;
                match &args.out {
                    Some(path) => {
                        write_atomic(path, &html)?;
                        Ok(format!("rendered {} to {}", args.spec_id, path.display()))
                    }
                    None => Ok(html),
                }
            }
        }
    }

    /// Approval is what makes evidence trustworthy, so it needs a terminal and
    /// a typed confirmation. Agents driving the CLI through pipes can't do it.
    fn run_approve(&self, store: &mut Store, args: &ApproveArgs) -> Result<String> {
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return Err(SpecError::InvalidInput(
                "approve must be run by a person in an interactive terminal".to_string(),
            ));
        }
        let spec = store.get_spec(&args.spec_id)?;
        let mut acs = store.list_active_acs(&spec.id)?;
        set_contract_entries(&mut acs, &args.ac_cmd, &args.ac_watch)?;
        validate_contract(&spec, &acs)?;

        eprintln!("{}", render_contract(&spec, &acs, &self.workspace));
        eprint!("Passing these commands will count as proof. Type the spec id to approve: ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if answer.trim() != spec.id {
            return Err(SpecError::InvalidInput("not approved".to_string()));
        }

        approve(store, &spec, &acs, &self.workspace)?;
        let spec = store.get_spec(&spec.id)?;
        if self.json {
            Ok(serde_json::to_string_pretty(&spec)?)
        } else {
            Ok(format!("@approve {} criteria={}", spec.id, acs.len()))
        }
    }

    fn run_verify(&self, store: &mut Store, args: &VerifyArgs) -> Result<String> {
        let phase: CheckPhase = args.phase.parse()?;
        let executor = args
            .executor
            .as_deref()
            .map(str::parse::<CheckExecutor>)
            .transpose()?;
        let request = VerifyRequest {
            spec_id: args.spec.clone(),
            ac_ref: args.ac.clone(),
            phase,
            command: args.cmd.clone(),
            watched_paths: args.watch.clone(),
            executor,
            timeout: Duration::from_secs(args.timeout),
        };
        let outcome = verify::verify(store, &self.workspace, &request)?;
        if self.json {
            Ok(serde_json::to_string_pretty(&outcome)?)
        } else {
            Ok(verify::render_verify_report(&outcome))
        }
    }

    fn bench_output(&self) -> Result<String> {
        let report = run_benchmark()?;
        if self.json {
            Ok(serde_json::to_string_pretty(&report)?)
        } else {
            Ok(render_bench_text(&report))
        }
    }

    fn open_store(&self) -> Result<Store> {
        if let Some(db) = &self.db {
            if let Some(parent) = db.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            Store::open(db)?.with_workspace(&self.workspace)
        } else {
            Store::open_workspace(&self.workspace)
        }
    }

    fn run_init(&self, store: &mut Store, args: &InitArgs) -> Result<String> {
        let mut spec = Spec::new(&args.title, &args.goal);
        if let Some(id) = &args.id {
            spec.id = id.clone();
        }
        spec.status = args.status.parse::<SpecStatus>()?;
        spec.scope_allow = args.allow.clone();
        spec.scope_modify = args.modify.clone();
        spec.scope_forbid = args.forbid.clone();
        spec.kb_refs = args.kb.clone();
        spec.symbol_refs = args.symbol.clone();

        // Parse and validate every child argument before touching SQLite.
        let mut constraints = Vec::with_capacity(args.guard.len());
        for raw in &args.guard {
            constraints.push(Constraint::parse(&spec.id, raw)?);
        }
        let mut acceptance = Vec::with_capacity(args.ac.len());
        for raw in &args.ac {
            let (code, description) = raw.split_once(':').ok_or_else(|| {
                SpecError::InvalidInput(format!(
                    "invalid --ac value {raw:?}; expected CODE:DESCRIPTION"
                ))
            })?;
            acceptance.push(AcceptanceCriterion::new(
                &spec.id,
                code.trim(),
                description.trim(),
                None,
            ));
        }
        set_contract_entries(&mut acceptance, &args.ac_cmd, &args.ac_watch)?;

        store.create_spec_with_children(&spec, &constraints, &acceptance)?;
        let constraints = store.list_active_constraints(&spec.id)?;
        let acceptance = store.list_active_acs(&spec.id)?;
        let rendered = render_compact(&spec, &constraints, &acceptance, &[], &[], &[], None);
        if self.json {
            let output = InitOutput {
                spec,
                constraints,
                acceptance,
                rendered,
            };
            Ok(serde_json::to_string_pretty(&output)?)
        } else {
            Ok(rendered)
        }
    }

    fn run_decide(&self, store: &mut Store, args: &DecideArgs) -> Result<String> {
        let mut decision = Decision::new(&args.spec, &args.title, &args.rationale);
        decision.alternatives_rejected = args.reject.clone();
        decision.kb_refs = args.kb.clone();
        decision.symbol_refs = args.symbol.clone();
        match &args.supersedes {
            Some(old) => store.supersede_decision(&store.resolve_record(old)?.0, &decision)?,
            None => store.record_decision(&decision)?,
        }
        if self.json {
            Ok(serde_json::to_string_pretty(&decision)?)
        } else {
            Ok(decision_line(&decision))
        }
    }

    fn run_dead_end(&self, store: &mut Store, args: &DeadEndArgs) -> Result<String> {
        let mut dead_end = DeadEnd::new(
            &args.spec,
            &args.hypothesis,
            &args.signal,
            &args.constraint,
        );
        dead_end.scope_globs = args.glob.clone();
        dead_end.evidence_check_id = args.check.clone();
        match &args.supersedes {
            Some(old) => store.supersede_dead_end(&store.resolve_record(old)?.0, &dead_end)?,
            None => store.record_dead_end(&dead_end)?,
        }
        if self.json {
            Ok(serde_json::to_string_pretty(&dead_end)?)
        } else {
            Ok(dead_end_line(&dead_end))
        }
    }
}

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Write `contents` to `path` via a uniquely named sibling temp file opened
/// with `create_new` and rename so readers never observe a partial report and
/// predictable names can never follow a pre-existing symlink.
fn write_atomic(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| SpecError::InvalidInput(format!("invalid output path {}", path.display())))?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };

    for _ in 0..1024 {
        let counter = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(".{file_name}.tmp.{}.{counter}", std::process::id());
        let temp_path = parent.join(temp_name);
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        };
        let write_result = (|| -> std::io::Result<()> {
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(err.into());
        }
        if let Err(err) = fs::rename(&temp_path, path) {
            let _ = fs::remove_file(&temp_path);
            return Err(err.into());
        }
        return Ok(());
    }
    Err(crate::error::SpecError::InvalidInput(format!(
        "could not allocate a unique temp file for {}",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("stack-spec").chain(args.iter().copied()))
            .unwrap()
    }

    #[test]
    fn parses_and_runs_init_then_projections() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("cli.sqlite");
        let db_str = db.to_str().unwrap();

        let init = parse(&[
            "--db",
            db_str,
            "init",
            "--id",
            "spec-cli",
            "--title",
            "Search",
            "--goal",
            "Find things",
            "--status",
            "active",
            "--allow",
            "src/**",
            "--modify",
            "src/db/**",
            "--forbid",
            "vendor/**",
            "--kb",
            "kb://search",
            "--symbol",
            "search_fts",
            "--guard",
            "ubiquitous:Index must be Porter tokenized",
            "--guard",
            "unwanted:Never hard delete rows",
            "--ac",
            "AC-1:Search returns hits",
        ]);
        let out = init.execute().unwrap();
        assert!(out.contains("@spec spec-cli [active]"));
        assert!(out.contains("@scope +[src/**] ~[src/db/**] ![vendor/**]"));
        assert!(out.contains("@guard"));
        assert!(out.contains("Index must be Porter tokenized"));
        assert!(out.contains("@ac AC-1 [pending] Search returns hits"));

        // Guardrails filters by path.
        let guard = parse(&[
            "--db",
            db_str,
            "guardrails",
            "vendor/locked.rs",
        ]);
        let guarded = guard.execute().unwrap();
        assert!(guarded.contains("@spec spec-cli"));
        assert!(guarded.contains("@guard"));

        // Trace.
        let trace = parse(&["--db", db_str, "trace", "spec-cli"]);
        let traced = trace.execute().unwrap();
        assert!(traced.contains("@ac AC-1"));
        assert!(traced.contains("unproven"));

        // Decide + supersedes + history.
        let decide1 = parse(&[
            "--db",
            db_str,
            "decide",
            "--spec",
            "spec-cli",
            "--title",
            "Use FTS5",
            "--rationale",
            "Bundled and fast",
            "--reject",
            "LIKE queries",
            "--reject",
            "external service",
        ]);
        let dec_line = decide1.execute().unwrap();
        assert!(dec_line.starts_with("@dec "));

        let decide_old = parse(&[
            "--db",
            db_str,
            "--json",
            "decide",
            "--spec",
            "spec-cli",
            "--title",
            "Old choice",
            "--rationale",
            "Initial rationale",
        ]);
        let out = decide_old.execute().unwrap();
        let old_value: serde_json::Value = serde_json::from_str(&out).unwrap();
        let old_id = old_value["id"].as_str().unwrap().to_string();

        let decide2 = parse(&[
            "--db",
            db_str,
            "decide",
            "--spec",
            "spec-cli",
            "--title",
            "Use FTS5 porter",
            "--rationale",
            "Stemming helps",
            "--supersedes",
            &old_id,
        ]);
        let out = decide2.execute().unwrap();
        assert!(out.contains("Use FTS5 porter"));

        let history = parse(&["--db", db_str, "history", "spec-cli"]);
        let hist = history.execute().unwrap();
        assert!(hist.contains("@supersedes"));
        assert!(hist.contains("[invalidated@"));
        assert!(hist.contains("[active]"));
    }

    #[test]
    fn runs_dead_end_why_history_and_bench() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("cli2.sqlite");
        let db_str = db.to_str().unwrap();
        let init = parse(&[
            "--db",
            db_str,
            "init",
            "--id",
            "spec-2",
            "--title",
            "Topic",
            "--goal",
            "Goal",
            "--status",
            "active",
            "--ac",
            "AC-1:Unique keyword zebra appears in the criterion",
        ]);
        init.execute().unwrap();

        let dead = parse(&[
            "--db",
            db_str,
            "dead-end",
            "--spec",
            "spec-2",
            "--hypothesis",
            "Use zebra cache",
            "--signal",
            "Stale reads",
            "--constraint",
            "Must be strongly consistent",
            "--glob",
            "src/**",
        ]);
        let dead_out = dead.execute().unwrap();
        assert!(dead_out.starts_with("@dead "));

        let why = parse(&["--db", db_str, "why", "zebra", "--spec", "spec-2"]);
        let why_out = why.execute().unwrap();
        assert!(why_out.contains("@ac AC-1"));
        assert!(why_out.contains("@dead "));

        let history = parse(&["--db", db_str, "history", "spec-2"]);
        let history_out = history.execute().unwrap();
        assert!(history_out.contains("@ac AC-1 [active]"));
        assert!(history_out.contains("@dead "));

        let bench = parse(&["bench"]);
        let bench_out = bench.execute().unwrap();
        assert!(bench_out.contains("compact_ir"));
        assert!(bench_out.contains("savings"));

        let bench_json = parse(&["--json", "bench"]);
        let json_out = bench_json.execute().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert!(parsed["compact_tokens"].as_u64().unwrap() > 0);
    }

    #[test]
    fn json_flag_outputs_structured_projection() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("cli3.sqlite");
        let db_str = db.to_str().unwrap();
        let init = parse(&[
            "--db",
            db_str,
            "--json",
            "init",
            "--id",
            "spec-json",
            "--title",
            "JSON",
            "--goal",
            "Structured output",
        ]);
        let out = init.execute().unwrap();
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["spec"]["id"], "spec-json");
        assert!(value["rendered"].as_str().unwrap().contains("@spec spec-json"));

        let trace = parse(&["--db", db_str, "--json", "trace", "spec-json"]);
        let out = trace.execute().unwrap();
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["spec"]["id"], "spec-json");
    }

    #[test]
    fn malformed_second_guard_leaves_no_partial_init_rows() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("atomic.sqlite");
        let db_str = db.to_str().unwrap();
        let bad = parse(&[
            "--db",
            db_str,
            "init",
            "--id",
            "spec-atomic",
            "--title",
            "Atomic",
            "--goal",
            "All or nothing",
            "--guard",
            "ubiquitous:First guard parses",
            "--guard",
            "no-colon-malformed",
        ]);
        assert!(bad.execute().is_err());
        let store = Store::open(&db).unwrap();
        assert!(store.list_specs().unwrap().is_empty());
        assert!(store.list_all_constraints("spec-atomic").unwrap().is_empty());
    }

    #[test]
    fn bench_runs_without_opening_a_database() {
        let dir = tempdir().unwrap();
        let blocker = dir.path().join("not-a-directory");
        fs::write(&blocker, b"x").unwrap();
        let unusable_db = blocker.join("db.sqlite");
        let db_str = unusable_db.to_str().unwrap();
        let bench = parse(&["--db", db_str, "bench"]);
        let out = bench.execute().unwrap();
        assert!(out.contains("compact_ir"));
        assert!(out.contains("savings"));
    }

    #[test]
    fn verify_audit_and_close_commands_run_in_text_and_json() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        let ws = workspace.to_str().unwrap();
        let db = workspace.join("cli-verify.sqlite");
        let db_str = db.to_str().unwrap();

        let init = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "init",
            "--id",
            "spec-v",
            "--title",
            "Verification",
            "--goal",
            "Track checks",
            "--status",
            "active",
            "--ac",
            "AC-1:File exists",
            "--ac-cmd",
            "AC-1:test -f ok.txt",
            "--ac-watch",
            "AC-1:ok.txt",
        ]);
        init.execute().unwrap();
        {
            let mut store = Store::open(&db).unwrap();
            let spec = store.get_spec("spec-v").unwrap();
            let acs = store.list_active_acs("spec-v").unwrap();
            approve(&mut store, &spec, &acs, workspace).unwrap();
        }

        let baseline = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "verify",
            "--spec",
            "spec-v",
            "--ac",
            "AC-1",
            "--phase",
            "baseline",
            "--cmd",
            "test -f ok.txt",
            "--watch",
            "ok.txt",
        ]);
        let out = baseline.execute().unwrap();
        assert!(out.contains("regression=no_baseline"));
        assert!(out.contains("passed=false"));

        std::fs::write(workspace.join("ok.txt"), b"yes").unwrap();
        let after = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "--json",
            "verify",
            "--spec",
            "spec-v",
            "--ac",
            "AC-1",
            "--phase",
            "after",
            "--executor",
            "harness",
            "--cmd",
            "test -f ok.txt",
            "--watch",
            "ok.txt",
        ]);
        let out = after.execute().unwrap();
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["check"]["passed"], true);
        assert_eq!(value["regression"], "fixed");
        assert_eq!(value["ac_code"], "AC-1");

        let audit = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "audit",
            "spec-v",
        ]);
        let audit_out = audit.execute().unwrap();
        assert!(audit_out.contains("@audit spec-v"));
        assert!(audit_out.contains("pass_rate=100.00"));
        assert!(audit_out.contains("ac_coverage=100.00"));

        let audit_json = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "--json",
            "audit",
            "spec-v",
        ]);
        let audit_value: serde_json::Value =
            serde_json::from_str(&audit_json.execute().unwrap()).unwrap();
        assert_eq!(audit_value["pass_rate"], 100.0);
        assert_eq!(audit_value["ac_coverage_pct"], 100.0);

        let close = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "close",
            "spec-v",
            "--summary",
            "All good",
        ]);
        let close_out = close.execute().unwrap();
        assert!(close_out.contains("@close spec-v completed=true"));
        assert!(close_out.contains("All good") || close_out.contains("@audit spec-v"));

        let store = Store::open(&db).unwrap();
        assert_eq!(
            store.get_spec("spec-v").unwrap().status,
            SpecStatus::Closed
        );
        assert_eq!(store.list_completions("spec-v").unwrap().len(), 1);
    }

    #[test]
    fn invalid_guard_and_ac_formats_are_rejected() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("cli4.sqlite");
        let db_str = db.to_str().unwrap();
        let bad_guard = parse(&[
            "--db",
            db_str,
            "init",
            "--id",
            "spec-bad",
            "--title",
            "Bad",
            "--goal",
            "Bad",
            "--guard",
            "no-colon",
        ]);
        assert!(bad_guard.execute().is_err());

        let bad_ac = parse(&[
            "--db",
            db_str,
            "init",
            "--id",
            "spec-bad2",
            "--title",
            "Bad",
            "--goal",
            "Bad",
            "--ac",
            "no-colon",
        ]);
        assert!(bad_ac.execute().is_err());
    }

    #[test]
    fn promote_and_render_html_commands_run_and_write_output_file() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        let ws = workspace.to_str().unwrap();
        let db = workspace.join("cli-export.sqlite");
        let db_str = db.to_str().unwrap();

        let init = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "init",
            "--id",
            "spec-export",
            "--title",
            "Search",
            "--goal",
            "Find things",
            "--status",
            "active",
            "--allow",
            "src/**",
            "--kb",
            "kb://search",
            "--symbol",
            "search_fts",
            "--guard",
            "ubiquitous:Index must be tokenized",
            "--ac",
            "AC-1:Search returns hits",
        ]);
        init.execute().unwrap();

        let decide = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "decide",
            "--spec",
            "spec-export",
            "--title",
            "Use FTS5",
            "--rationale",
            "Bundled and fast",
            "--reject",
            "LIKE queries",
            "--kb",
            "kb://fts5",
            "--symbol",
            "search_fts",
        ]);
        decide.execute().unwrap();

        let dead = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "dead-end",
            "--spec",
            "spec-export",
            "--hypothesis",
            "Use in-memory cache",
            "--signal",
            "Stale reads",
            "--constraint",
            "Strong consistency required",
            "--glob",
            "src/cache/**",
        ]);
        dead.execute().unwrap();

        let promote = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "promote",
            "spec-export",
        ]);
        let md = promote.execute().unwrap();
        assert!(md.contains("## #decision"));
        assert!(md.contains("## #rejected-options"));
        assert!(md.contains("## #invariants"));
        assert!(md.contains("kb://search"));
        assert!(md.contains("kb://fts5"));
        assert!(md.contains("symbol_id: search_fts"));
        assert!(md.contains("Use FTS5"));
        assert!(md.contains("Use in-memory cache"));
        assert!(md.contains("Index must be tokenized"));

        let promote_json = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "--json",
            "promote",
            "spec-export",
        ]);
        let value: serde_json::Value =
            serde_json::from_str(&promote_json.execute().unwrap()).unwrap();
        assert_eq!(value["spec_id"], "spec-export");
        assert!(value["markdown"].as_str().unwrap().contains("## #invariants"));

        // Render to stdout.
        let render = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "render",
            "spec-export",
            "--html",
        ]);
        let html = render.execute().unwrap();
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("Audit Card"));
        assert!(html.contains("Evidence Matrix"));
        assert!(html.contains("<svg"));

        // Render to file atomically via --out.
        let out_path = workspace.join("reports").join("spec-export.html");
        let out_str = out_path.to_str().unwrap();
        let render_out = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "render",
            "spec-export",
            "--html",
            "--out",
            out_str,
        ]);
        let confirmation = render_out.execute().unwrap();
        assert!(confirmation.contains("spec-export"));
        assert!(confirmation.contains("spec-export.html"));
        let written = std::fs::read_to_string(&out_path).unwrap();
        assert!(written.starts_with("<!DOCTYPE html>"));
        assert!(written.contains("Decision DAG"));
        let entries: Vec<String> = fs::read_dir(workspace.join("reports"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["spec-export.html".to_string()]);

        // Without --html the render command is rejected.
        let render_no_flag = parse(&[
            "--db",
            db_str,
            "--workspace",
            ws,
            "render",
            "spec-export",
        ]);
        assert!(render_no_flag.execute().is_err());
    }

    #[test]
    fn write_atomic_writes_and_leaves_no_temp_files() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("out").join("report.html");
        write_atomic(&target, "first").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "first");
        write_atomic(&target, "second").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "second");

        let entries: Vec<String> = fs::read_dir(dir.path().join("out"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["report.html".to_string()]);
    }
}
