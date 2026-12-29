//! Task specifications written by agents, for agents.
//!
//! A task is described before work starts: what must be true at the end, how
//! things are now, ways to solve it, and how each result is tested. The text
//! format has one fact per line under a fixed set of keys, and the same text
//! is both input to `put` and output of `show`.

use crate::db::Store;
use crate::error::{Result, SpecError};
use crate::ir::{command_line, sanitize};
use crate::model::{
    AcStatus, AcceptanceCriterion, Brief, Check, Constraint, ConstraintKind, DeadEnd, Decision,
    SolutionOption, Spec, SpecStatus, split_globs,
};
use crate::scope;
use crate::verify::approval::{is_approved, is_manual, reject_globs};
use crate::verify::digest::{normalize_watched_paths, refresh_staleness};
use crate::verify::git::head_sha;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;

/// Keeps specs from growing into documents.
pub const MAX_CHARS: usize = 4000;
const MAX_FOUND: usize = 5;

pub const KINDS: [&str; 5] = ["bug", "feature", "refactor", "research", "chore"];

/// Shown when no spec matches a task, so the agent can write one right away.
pub const TEMPLATE: &str = "\
@spec short-id bug|feature|refactor|research|chore
src: issue key or link, if any
goal: condition that is true when done
now: current behavior, with file:line
in: globs that may change, tests included
out: what is not part of this
must: rule that has to hold
opt A*: chosen solution | why
opt B: other solution | rejected: why
ac 1: observable result | test: command, or manual | watch: paths
ask: question only the user can answer";

/// A parsed document, before it is compared with what is stored.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskDoc {
    pub spec: Spec,
    pub constraints: Vec<Constraint>,
    pub acceptance: Vec<AcceptanceCriterion>,
    /// Revision the author started from; required to replace a stored spec.
    pub rev: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskView {
    pub spec: Spec,
    pub constraints: Vec<Constraint>,
    pub acceptance: Vec<AcceptanceCriterion>,
    pub gaps: Vec<String>,
    pub rendered: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindProjection {
    pub specs: Vec<Spec>,
    pub rendered: String,
}

fn invalid(message: impl Into<String>) -> SpecError {
    SpecError::InvalidInput(message.into())
}

/// Parse the header after `@spec`: `<id> [state] <kind> rev=<n>`.
fn parse_header(rest: &str) -> Result<(String, String, Option<i64>)> {
    let mut words = rest.split_whitespace();
    let id = words
        .next()
        .filter(|id| {
            id.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
        })
        .ok_or_else(|| invalid("@spec needs an id made of letters, digits, '-', '_' or '.'"))?;
    let mut kind = String::new();
    let mut rev = None;
    for word in words {
        if word.starts_with('[') && word.ends_with(']') {
            continue; // State is derived, so `show` output can be edited and put back.
        } else if let Some(value) = word.strip_prefix("rev=") {
            rev = Some(value.parse().map_err(|_| invalid(format!("invalid rev {value:?}")))?);
        } else if KINDS.contains(&word) && kind.is_empty() {
            kind = word.to_string();
        } else {
            return Err(invalid(format!(
                "unexpected {word:?} in @spec line; use one kind of {}",
                KINDS.join("|")
            )));
        }
    }
    if kind.is_empty() {
        return Err(invalid(format!("@spec needs a kind: {}", KINDS.join("|"))));
    }
    Ok((id.to_string(), kind, rev))
}

fn parse_option(label: &str, value: &str) -> Result<SolutionOption> {
    let (id, chosen) = match label.strip_suffix('*') {
        Some(id) => (id.trim(), true),
        None => (label, false),
    };
    if id.is_empty() {
        return Err(invalid("opt needs a label, as in `opt A: ...`"));
    }
    let (text, note) = value.split_once(" | ").unwrap_or((value, ""));
    let (rejected, why) = match note.trim().strip_prefix("rejected:") {
        Some(why) => (true, why),
        None => (false, note),
    };
    if chosen && rejected {
        return Err(invalid(format!("opt {id} is both chosen and rejected")));
    }
    Ok(SolutionOption {
        id: id.to_string(),
        text: text.trim().to_string(),
        why: why.trim().to_string(),
        chosen,
        rejected,
    })
}

struct ParsedCriterion {
    ac: AcceptanceCriterion,
    manual: bool,
}

fn parse_criterion(spec_id: &str, label: &str, value: &str) -> Result<ParsedCriterion> {
    // `show` appends the current state, as in `ac 1 [passing]`.
    let code = label.split(" [").next().unwrap_or(label).trim();
    if code.is_empty() || code.contains(char::is_whitespace) {
        return Err(invalid("ac needs a one-word label, as in `ac 1: ...`"));
    }
    // Commands may contain pipes, so only the named separators split a line.
    let (description, check) = value.split_once(" | test:").unwrap_or((value, ""));
    let (command, watch) = check.rsplit_once(" | watch:").unwrap_or((check, ""));
    let command = command.trim();
    let manual = command == "manual";
    let mut ac = AcceptanceCriterion::new(spec_id, code, description.trim(), None);
    if !command.is_empty() && !manual {
        ac.verification_cmd = Some(command.to_string());
    }
    ac.watched_paths = normalize_watched_paths(&split_globs(watch))?;
    reject_globs(code, &ac.watched_paths)?;
    Ok(ParsedCriterion { ac, manual })
}

/// Directory or file a glob starts from: `src/db/**` watches `src/db`.
pub(crate) fn literal_prefix(glob: &str) -> String {
    let normalized = scope::normalize_path(glob);
    let literal: Vec<&str> = normalized
        .split('/')
        .take_while(|part| !part.contains(['*', '?', '[', '{']))
        .collect();
    if literal.is_empty() { ".".to_string() } else { literal.join("/") }
}

/// Parse a task document. Unknown keys are errors, so nothing an agent wrote
/// is dropped silently.
pub fn parse(text: &str) -> Result<TaskDoc> {
    let size = text.chars().count();
    if size > MAX_CHARS {
        return Err(invalid(format!(
            "spec is {size} characters, limit {MAX_CHARS}; keep only facts that affect the work"
        )));
    }
    let mut lines = text
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty());
    let header = lines
        .next()
        .and_then(|(_, line)| line.strip_prefix("@spec "))
        .ok_or_else(|| invalid("first line must be `@spec <id> <kind>`"))?;
    let (id, kind, rev) = parse_header(header)?;

    let mut spec = Spec::new("", "");
    spec.id = id;
    spec.approval_required = false;
    let mut brief = Brief { kind, ..Brief::default() };
    let mut constraints = Vec::new();
    let mut acceptance: Vec<AcceptanceCriterion> = Vec::new();

    for (number, line) in lines {
        let at = |err: SpecError| match err {
            SpecError::InvalidInput(message) => invalid(format!("line {number}: {message}")),
            other => other,
        };
        let (key, value) = line
            .split_once(':')
            .map(|(key, value)| (key.trim(), value.trim()))
            .ok_or_else(|| at(invalid(format!("expected `key: value`, got {line:?}"))))?;
        if matches!(value, "" | "-") {
            continue;
        }
        let text = value.to_string();
        let (word, label) = key.split_once(' ').unwrap_or((key, ""));
        match (word, label.trim()) {
            ("goal", "") if spec.goal.is_empty() => spec.goal = text,
            ("title", "") => spec.title = text,
            ("src", "") => brief.source = Some(text),
            ("now", "") => brief.now.push(text),
            ("out", "") => brief.out.push(text),
            ("ask", "") => brief.questions.push(text),
            ("in", "") => spec.scope_modify.extend(split_globs(value)),
            ("allow", "") => spec.scope_allow.extend(split_globs(value)),
            ("deny", "") => spec.scope_forbid.extend(split_globs(value)),
            ("kb", "") => spec.kb_refs.extend(split_globs(value)),
            ("sym", "") => spec.symbol_refs.extend(split_globs(value)),
            ("approval", "") if value.split_whitespace().next() == Some("required") => {
                spec.approval_required = true;
            }
            ("opt", label) => {
                let option = parse_option(label, value).map_err(at)?;
                if brief.options.iter().any(|known| known.id == option.id) {
                    return Err(at(invalid(format!("opt {} given twice", option.id))));
                }
                brief.options.push(option);
            }
            ("ac", label) => {
                let parsed = parse_criterion(&spec.id, label, value).map_err(at)?;
                if acceptance.iter().any(|known| known.code == parsed.ac.code) {
                    return Err(at(invalid(format!("ac {} given twice", parsed.ac.code))));
                }
                if parsed.manual {
                    brief.manual.push(parsed.ac.code.clone());
                }
                acceptance.push(parsed.ac);
            }
            ("guard", rule) if !rule.is_empty() => {
                let raw = format!("{rule}:{value}");
                constraints.push(Constraint::parse(&spec.id, &raw).map_err(at)?);
            }
            // Derived lines that `show` adds.
            ("gap" | "dead" | "dec", _) => {}
            (word, "") if word == "must" || word.starts_with("must@") => {
                let globs = word.strip_prefix("must").unwrap_or_default();
                let raw = format!("{}{globs}:{value}", ConstraintKind::Ubiquitous);
                constraints.push(Constraint::parse(&spec.id, &raw).map_err(at)?);
            }
            _ => return Err(at(invalid(format!("unknown or repeated key {key:?}")))),
        }
    }
    if spec.goal.is_empty() {
        return Err(invalid("goal is missing"));
    }
    if spec.title.is_empty() {
        spec.title = spec.goal.clone();
    }
    for globs in [&spec.scope_allow, &spec.scope_modify, &spec.scope_forbid] {
        scope::compile_globs(globs)?;
    }

    // Without watched paths a proof would never go stale.
    let scoped: Vec<String> = spec
        .scope_modify
        .iter()
        .chain(&spec.scope_allow)
        .map(|glob| literal_prefix(glob))
        .collect();
    let default_watch = normalize_watched_paths(&scoped)?;
    for ac in &mut acceptance {
        if ac.verification_cmd.is_some() && ac.watched_paths.is_empty() {
            ac.watched_paths = default_watch.clone();
        }
    }
    spec.brief = Some(brief);
    Ok(TaskDoc { spec, constraints, acceptance, rev })
}

/// What is still missing before work can start. Empty for specs that were
/// not written as a task document.
pub fn gaps(spec: &Spec, acs: &[AcceptanceCriterion]) -> Vec<String> {
    let Some(brief) = &spec.brief else {
        return Vec::new();
    };
    let mut gaps: Vec<String> = brief
        .questions
        .iter()
        .map(|question| format!("unanswered: {question}"))
        .collect();
    let kind = brief.kind.as_str();
    if matches!(kind, "bug" | "refactor") && brief.now.is_empty() {
        gaps.push("no `now`: describe current behavior".to_string());
    }
    let chosen = brief.options.iter().filter(|option| option.chosen).count();
    if matches!(kind, "bug" | "feature" | "refactor") && brief.options.is_empty() {
        gaps.push("no `opt`: list ways to solve it".to_string());
    } else if chosen > 1 || (chosen == 0 && !brief.options.is_empty() && kind != "research") {
        gaps.push("mark exactly one `opt` as chosen with *".to_string());
    }
    for option in &brief.options {
        if option.rejected && option.why.is_empty() {
            gaps.push(format!("opt {} rejected without a reason", option.id));
        }
    }
    if acs.is_empty() {
        gaps.push("no `ac`: say how the result is tested".to_string());
    }
    for ac in acs {
        if brief.manual.contains(&ac.code) {
            continue;
        }
        if ac.verification_cmd.is_none() {
            gaps.push(format!("ac {} has no test", ac.code));
        } else if ac.watched_paths.is_empty() {
            gaps.push(format!("ac {} needs `watch`, or add `in`", ac.code));
        }
    }
    gaps
}

/// Store a document as a new spec, or replace the revision it was based on.
pub fn put(store: &mut Store, workspace: &Path, text: &str) -> Result<TaskView> {
    let mut doc = parse(text)?;
    doc.spec.status = if gaps(&doc.spec, &doc.acceptance).is_empty() {
        SpecStatus::Active
    } else {
        SpecStatus::Draft
    };
    // Lets the audit see changes that are committed before it runs.
    doc.spec.base_sha = head_sha(workspace);
    store.put_spec(&doc.spec, &doc.constraints, &doc.acceptance, doc.rev)?;
    view(store, &doc.spec.id)
}

/// Read a spec, with evidence refreshed against the files in `workspace`.
pub fn show(store: &mut Store, workspace: &Path, spec_id: &str) -> Result<TaskView> {
    store.get_spec(spec_id)?;
    refresh_staleness(store, spec_id, workspace)?;
    view(store, spec_id)
}

fn view(store: &Store, spec_id: &str) -> Result<TaskView> {
    let spec = store.get_spec(spec_id)?;
    let constraints = store.list_active_constraints(spec_id)?;
    let acceptance = store.list_active_acs(spec_id)?;
    let gaps = gaps(&spec, &acceptance);
    let approved = is_approved(&spec, &acceptance)?;
    let rendered = render(
        &spec,
        &constraints,
        &acceptance,
        &store.list_active_dead_ends(spec_id)?,
        &store.list_active_decisions(spec_id)?,
        &gaps,
        approved,
    );
    Ok(TaskView { spec, constraints, acceptance, gaps, rendered })
}

/// `@spec <id> [<state>] <kind> rev=<n>`
pub(crate) fn header(spec: &Spec) -> String {
    let state = match spec.status {
        SpecStatus::Active => "ready",
        other => other.as_str(),
    };
    let kind = spec.brief.as_ref().map_or("chore", |brief| brief.kind.as_str());
    format!("@spec {} [{state}] {kind} rev={}", sanitize(&spec.id), spec.rev)
}

pub(crate) fn summary_line(spec: &Spec) -> String {
    format!("{} | goal: {}", header(spec), sanitize(&spec.goal))
}

pub(crate) fn line(key: &str, value: &str) -> String {
    format!("{key}: {}", sanitize(value))
}

fn push_line(lines: &mut Vec<String>, key: &str, value: &str) {
    if !value.is_empty() {
        lines.push(line(key, value));
    }
}

/// Goal and boundaries.
pub(crate) fn goal_lines(spec: &Spec) -> Vec<String> {
    let mut lines = vec![line("goal", &spec.goal)];
    push_line(&mut lines, "in", &spec.scope_modify.join(", "));
    push_line(&mut lines, "allow", &spec.scope_allow.join(", "));
    push_line(&mut lines, "deny", &spec.scope_forbid.join(", "));
    for item in spec.brief.iter().flat_map(|brief| &brief.out) {
        push_line(&mut lines, "out", item);
    }
    lines
}

pub(crate) fn rule_line(rule: &Constraint) -> String {
    let globs = if rule.scope_globs.is_empty() {
        String::new()
    } else {
        format!("@{}", rule.scope_globs.join(","))
    };
    let key = match rule.kind {
        // A space in a glob would split the short key.
        ConstraintKind::Ubiquitous if !globs.contains(' ') => format!("must{globs}"),
        kind => format!("guard {kind}{globs}"),
    };
    line(&key, &rule.statement)
}

fn with_note(text: &str, note: &str) -> String {
    if note.is_empty() { text.to_string() } else { format!("{text} | {note}") }
}

pub(crate) fn option_line(option: &SolutionOption) -> String {
    let mark = if option.chosen { "*" } else { "" };
    let note = if option.rejected {
        format!("rejected: {}", option.why)
    } else {
        option.why.clone()
    };
    line(&format!("opt {}{mark}", option.id), &with_note(&option.text, &note))
}

pub(crate) fn criterion_line(spec: &Spec, ac: &AcceptanceCriterion) -> String {
    let state = match ac.status {
        AcStatus::Pending => String::new(),
        status => format!(" [{status}]"),
    };
    let mut value = sanitize(&ac.description);
    if let Some(command) = &ac.verification_cmd {
        value.push_str(&format!(" | test: {}", command_line(command)));
        if !ac.watched_paths.is_empty() {
            value.push_str(&format!(" | watch: {}", ac.watched_paths.join(", ")));
        }
    } else if is_manual(spec, ac) {
        value.push_str(" | test: manual");
    }
    format!("ac {}{state}: {value}", ac.code)
}

/// Generated ids end in 16 hex digits; half of them are enough to look a
/// record up and take fewer tokens.
fn short_id(id: &str) -> &str {
    match id.rsplit_once('-') {
        Some((prefix, hash))
            if hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            &id[..prefix.len() + 9]
        }
        _ => id,
    }
}

pub(crate) fn decision_line(decision: &Decision) -> String {
    line(
        &format!("dec {}", short_id(&decision.id)),
        &with_note(&decision.title, &decision.rationale),
    )
}

pub(crate) fn dead_end_line(dead_end: &DeadEnd) -> String {
    line(
        &format!("dead {}", short_id(&dead_end.id)),
        &with_note(&dead_end.hypothesis, &dead_end.constraint_discovered),
    )
}

fn render(
    spec: &Spec,
    constraints: &[Constraint],
    acs: &[AcceptanceCriterion],
    dead_ends: &[DeadEnd],
    decisions: &[Decision],
    gaps: &[String],
    approved: bool,
) -> String {
    let empty = Brief::default();
    let brief = spec.brief.as_ref().unwrap_or(&empty);
    let mut lines = vec![header(spec)];
    if spec.title != spec.goal {
        push_line(&mut lines, "title", &spec.title);
    }
    push_line(&mut lines, "src", brief.source.as_deref().unwrap_or_default());
    lines.extend(goal_lines(spec));
    lines.extend(brief.now.iter().map(|fact| line("now", fact)));
    lines.extend(constraints.iter().map(rule_line));
    lines.extend(brief.options.iter().map(option_line));
    lines.extend(acs.iter().map(|ac| criterion_line(spec, ac)));
    push_line(&mut lines, "kb", &spec.kb_refs.join(", "));
    push_line(&mut lines, "sym", &spec.symbol_refs.join(", "));
    if spec.approval_required {
        lines.push(format!("approval: required ({})", if approved { "given" } else { "missing" }));
    }
    lines.extend(brief.questions.iter().map(|question| line("ask", question)));
    lines.extend(decisions.iter().map(decision_line));
    lines.extend(dead_ends.iter().map(dead_end_line));
    lines.extend(gaps.iter().map(|gap| line("gap", gap)));
    lines.join("\n")
}

/// Something looked up by id, with its data for `--json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Shown {
    pub data: Value,
    pub rendered: String,
}

/// Show a spec by id, a criterion as `<spec>/<code>`, or any other record by
/// its id or an unambiguous start of it. Records that were replaced can still
/// be read and are marked `[replaced]`.
pub fn show_any(store: &mut Store, workspace: &Path, id: &str) -> Result<Shown> {
    match show(store, workspace, id) {
        Ok(view) => {
            return Ok(Shown { data: serde_json::to_value(&view)?, rendered: view.rendered });
        }
        Err(SpecError::NotFound(_)) => {}
        Err(err) => return Err(err),
    }
    if let Some((spec_id, code)) = id.split_once('/') {
        let view = show(store, workspace, spec_id)?;
        let ac = view.acceptance.iter().find(|ac| ac.code == code);
        let ac = ac.ok_or_else(|| SpecError::NotFound(format!("criterion {id}")))?;
        let mut lines = vec![criterion_line(&view.spec, ac)];
        let checks = store.list_checks(spec_id)?;
        let last = checks.iter().rev().find(|check| check.ac_id.as_ref() == Some(&ac.id));
        lines.extend(last.map(check_lines).unwrap_or_default());
        let data = json!({ "acceptance": ac, "last_check": last });
        return Ok(Shown { data, rendered: lines.join("\n") });
    }

    let (full, spec_id) = store.resolve_record(id)?;
    refresh_staleness(store, &spec_id, workspace)?;
    let head = |replaced: bool| {
        format!("@record {full} spec={spec_id}{}", if replaced { " [replaced]" } else { "" })
    };
    if let Some(item) = store.list_all_decisions(&spec_id)?.into_iter().find(|d| d.id == full) {
        let mut lines = vec![head(item.t_invalid.is_some()), line("decided", &item.title)];
        push_line(&mut lines, "why", &item.rationale);
        lines.extend(item.alternatives_rejected.iter().map(|text| line("rejected", text)));
        push_line(&mut lines, "kb", &item.kb_refs.join(", "));
        push_line(&mut lines, "sym", &item.symbol_refs.join(", "));
        return Ok(Shown { data: serde_json::to_value(&item)?, rendered: lines.join("\n") });
    }
    if let Some(item) = store.list_all_dead_ends(&spec_id)?.into_iter().find(|d| d.id == full) {
        let mut lines = vec![head(item.t_invalid.is_some()), line("tried", &item.hypothesis)];
        push_line(&mut lines, "failed", &item.failure_signal);
        push_line(&mut lines, "rule", &item.constraint_discovered);
        push_line(&mut lines, "files", &item.scope_globs.join(", "));
        return Ok(Shown { data: serde_json::to_value(&item)?, rendered: lines.join("\n") });
    }
    if let Some(item) = store.list_all_constraints(&spec_id)?.into_iter().find(|c| c.id == full) {
        let rendered = format!("{}\n{}", head(item.t_invalid.is_some()), rule_line(&item));
        return Ok(Shown { data: serde_json::to_value(&item)?, rendered });
    }
    if let Some(item) = store.list_checks(&spec_id)?.into_iter().find(|c| c.id == full) {
        let mut lines = vec![head(false)];
        lines.extend(check_lines(&item));
        return Ok(Shown { data: serde_json::to_value(&item)?, rendered: lines.join("\n") });
    }
    // Active criteria first: their status reflects this checkout.
    let mut acs = store.list_active_acs(&spec_id)?;
    acs.extend(store.list_all_acs(&spec_id)?);
    if let Some(item) = acs.into_iter().find(|ac| ac.id == full) {
        let spec = store.get_spec(&spec_id)?;
        let rendered =
            format!("{}\n{}", head(item.t_invalid.is_some()), criterion_line(&spec, &item));
        return Ok(Shown { data: serde_json::to_value(&item)?, rendered });
    }
    Err(SpecError::NotFound(format!("record {full} in this checkout")))
}

fn check_lines(check: &Check) -> Vec<String> {
    let result = match (check.stale, check.passed) {
        (true, _) => "stale".to_string(),
        (false, true) => "passed".to_string(),
        (false, false) => format!("failed, exit {}", check.exit_code),
    };
    let mut lines = vec![
        format!("check: {} {result} in {} ms, {}", check.phase, check.duration_ms, check.executor),
        format!("ran: {}", command_line(&check.command)),
    ];
    for (name, output) in [("stdout", &check.stdout_excerpt), ("stderr", &check.stderr_excerpt)] {
        if !output.trim().is_empty() {
            lines.push(format!("--- {name}\n{}", output.trim_end()));
        }
    }
    lines
}

/// One-line result of `put`, followed by anything still missing.
pub fn render_put(view: &TaskView) -> String {
    let mut lines = vec![header(&view.spec)];
    lines.extend(view.gaps.iter().map(|gap| format!("gap: {}", sanitize(gap))));
    lines.join("\n")
}

/// Look for specs that already describe a task. When there are none, return
/// the template to fill in, so one call decides how a task starts.
pub fn find(store: &Store, query: &str) -> Result<FindProjection> {
    let mut specs = Vec::new();
    for id in store.search_specs(query, MAX_FOUND)? {
        specs.push(store.get_spec(&id)?);
    }
    let rendered = if specs.is_empty() {
        format!("@none\nstudy the task, then store it with `put`:\n{TEMPLATE}")
    } else {
        specs
            .iter()
            .map(summary_line)
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(FindProjection { specs, rendered })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Check, CheckExecutor, CheckPhase};
    use crate::verify::approval::approve;
    use crate::verify::{AuditVerdict, audit, compute_input_digest};
    use tempfile::tempdir;

    const DOC: &str = "\
@spec retry-dup bug
src: PROJ-123
goal: retry after timeout => exactly 1 charge
now: pay/retry.rs:88 resends without idempotency key
in: src/pay/**, tests/{a,b}.rs
out: refunds
must: public API unchanged
must@src/pay/**: no new deps
opt A*: key=order_id | provider supports it
opt B: dedupe by amount | rejected: breaks legit repeats
ac 1: one charge | test: cargo test retry | grep ok
ac 2: looks right | test: manual
ask: -";

    fn put_doc(store: &mut Store, text: &str) -> Result<TaskView> {
        let dir = tempdir().unwrap();
        put(store, dir.path(), text)
    }

    #[test]
    fn stores_a_task_and_shows_it_in_the_same_format() {
        let mut store = Store::open_in_memory().unwrap();
        let first = put_doc(&mut store, DOC).unwrap();
        assert!(first.gaps.is_empty(), "{:?}", first.gaps);
        let shown = &first.rendered;
        assert!(shown.starts_with("@spec retry-dup [ready] bug rev=1\nsrc: PROJ-123"), "{shown}");
        // Pipes in commands survive, and watched paths come from the scope.
        assert!(
            shown.contains("test: cargo test retry | grep ok | watch: src/pay, tests"),
            "{shown}"
        );
        assert!(shown.contains("opt B: dedupe by amount | rejected: breaks legit repeats"));
        assert!(shown.contains("ac 2: looks right | test: manual"));

        // Putting back what `show` printed changes nothing but the revision.
        let second = put_doc(&mut store, shown).unwrap();
        assert_eq!(second.rendered, shown.replace("rev=1", "rev=2"));
        let ids = |view: &TaskView| {
            let mut ids: Vec<_> = view.constraints.iter().map(|rule| rule.id.clone()).collect();
            ids.extend(view.acceptance.iter().map(|ac| ac.id.clone()));
            ids
        };
        assert_eq!(ids(&first), ids(&second));
    }

    #[test]
    fn replacing_needs_the_current_revision() {
        let mut store = Store::open_in_memory().unwrap();
        put_doc(&mut store, DOC).unwrap();
        let err = put_doc(&mut store, DOC).unwrap_err().to_string();
        assert!(err.contains("already exists"), "{err}");

        let edit = DOC.replace("retry-dup bug", "retry-dup bug rev=1");
        put_doc(&mut store, &edit.replace("ac 2: looks right | test: manual\n", "")).unwrap();
        assert_eq!(store.list_active_acs("retry-dup").unwrap().len(), 1);
        // A second agent that read revision 1 must not undo that.
        let err = put_doc(&mut store, &edit).unwrap_err().to_string();
        assert!(err.contains("rev=2"), "{err}");
        assert_eq!(store.list_active_acs("retry-dup").unwrap().len(), 1);
        assert!(put_doc(&mut store, "@spec new chore rev=4\ngoal: g").is_err());
    }

    #[test]
    fn gaps_keep_a_task_in_draft() {
        let mut store = Store::open_in_memory().unwrap();
        let view = put_doc(
            &mut store,
            "@spec t bug\ngoal: g\nopt A: x\nopt B: y | rejected:\nac 1: works\nask: which provider?",
        )
        .unwrap();
        assert_eq!(view.spec.status, SpecStatus::Draft);
        let gaps = view.gaps.join("\n");
        for expected in ["which provider?", "`now`", "exactly one", "opt B rejected", "ac 1 has no test"] {
            assert!(gaps.contains(expected), "{expected}: {gaps}");
        }
        assert!(render_put(&view).starts_with("@spec t [draft] bug rev=1\ngap: "));
    }

    #[test]
    fn rejects_documents_it_cannot_represent() {
        for (text, expected) in [
            ("goal: g", "first line"),
            ("@spec t", "kind"),
            ("@spec t epic\ngoal: g", "epic"),
            ("@spec t chore", "goal is missing"),
            ("@spec t chore\ngoal: g\nnote: hi", "line 3"),
            ("@spec t chore\ngoal: g\ngoal: h", "repeated"),
            ("@spec t chore\ngoal: g\nac 1: a\nac 1: b", "given twice"),
            ("@spec t chore\ngoal: g\nac 1: a | test: x | watch: ../up", "inside workspace"),
        ] {
            let err = parse(text).unwrap_err().to_string();
            assert!(err.contains(expected), "{text}: {err}");
        }
        let long = format!("@spec t chore\ngoal: {}", "x".repeat(MAX_CHARS));
        assert!(parse(&long).unwrap_err().to_string().contains("limit"));
    }

    #[test]
    fn finds_known_tasks_or_returns_the_template() {
        let mut store = Store::open_in_memory().unwrap();
        assert!(find(&store, "charge on retry").unwrap().rendered.contains("opt A*"));
        put_doc(&mut store, DOC).unwrap();
        for query in ["PROJ-123", "double charge after retry", "idempotency", "retry-dup"] {
            let found = find(&store, query).unwrap();
            assert!(found.rendered.starts_with("@spec retry-dup [ready]"), "{query}");
        }
        assert!(find(&store, "dark theme for settings").unwrap().specs.is_empty());
    }

    #[test]
    fn a_person_requiring_approval_cannot_be_undone_by_an_edit() {
        let mut store = Store::open_in_memory().unwrap();
        let text = "@spec t chore\ngoal: g\nin: src/**\napproval: required\nac 1: a | test: true";
        let view = put_doc(&mut store, text).unwrap();
        assert!(view.rendered.contains("approval: required (missing)"));
        approve(&mut store, &view.spec, &view.acceptance, Path::new(".")).unwrap();
        let shown = super::view(&store, "t").unwrap().rendered;
        assert!(shown.contains("approval: required (given)"), "{shown}");

        let edited = shown
            .replace("approval: required (given)\n", "")
            .replace("approval: required (given)", "")
            .replace("test: true", "test: echo");
        let view = put_doc(&mut store, &edited).unwrap();
        assert!(view.rendered.contains("approval: required (missing)"), "{}", view.rendered);
    }

    #[test]
    fn whitespace_in_a_command_is_kept_and_counts_as_a_change() {
        let mut store = Store::open_in_memory().unwrap();
        let text = "@spec t chore\ngoal: g\nin: src/**\nac 1: a | test: test 'a  b' = 'a b'";
        let shown = put_doc(&mut store, text).unwrap().rendered;
        assert!(shown.contains("test 'a  b' = 'a b'"), "{shown}");
        put_doc(&mut store, &shown.replace("'a  b'", "'a b'")).unwrap();
        let acs = store.list_active_acs("t").unwrap();
        assert_eq!(acs[0].verification_cmd.as_deref(), Some("test 'a b' = 'a b'"));
    }

    #[test]
    fn checks_of_a_removed_criterion_do_not_block_the_audit() {
        let dir = tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let text = "@spec t chore\ngoal: g\nac 1: old | test: false | watch: src\nac 2: ok | test: manual";
        let view = put(&mut store, dir.path(), text).unwrap();
        let mut check =
            Check::new("t", CheckPhase::After, "false", 1, false, 1, "digest");
        check.ac_id = Some(view.acceptance[0].id.clone());
        check.executor = CheckExecutor::Harness;
        store.record_check(&check).unwrap();
        let verdict = |store: &mut Store| audit(store, "t", dir.path(), None).unwrap().verdict;
        assert_eq!(verdict(&mut store), AuditVerdict::Fail);

        let shown = super::view(&store, "t").unwrap().rendered;
        let edited: Vec<&str> = shown.lines().filter(|line| !line.starts_with("ac 1")).collect();
        put(&mut store, dir.path(), &edited.join("\n")).unwrap();
        assert_eq!(verdict(&mut store), AuditVerdict::Pass);
        assert_eq!(store.list_checks("t").unwrap().len(), 1);
    }

    #[test]
    fn records_are_shown_by_short_id_and_replaced_ones_stay_readable() {
        let mut store = Store::open_in_memory().unwrap();
        put_doc(&mut store, DOC).unwrap();
        let old = Decision::new("retry-dup", "key per order", "stable");
        store.record_decision(&old).unwrap();
        let shown = super::view(&store, "retry-dup").unwrap().rendered;
        let short = short_id(&old.id);
        assert!(shown.contains(&format!("dec {short}: key per order | stable")), "{shown}");
        // Lines with record ids don't get in the way of an edit.
        put_doc(&mut store, &shown).unwrap();

        let new = Decision::new("retry-dup", "key per attempt group", "safer");
        store.supersede_decision(&old.id, &new).unwrap();
        let here = Path::new(".");
        let mut get = |id: &str| show_any(&mut store, here, id).map(|shown| shown.rendered);
        assert!(get(short).unwrap().contains("[replaced]\ndecided: key per order\nwhy: stable"));
        assert!(!get(&new.id).unwrap().contains("[replaced]"));
        assert!(get("retry-dup").unwrap().starts_with("@spec retry-dup"));
        assert!(get("retry-dup/2").unwrap().contains("test: manual"));
        assert!(get("retry-dup/9").is_err());
        assert!(get("dec-").unwrap_err().to_string().contains("several"));
        assert!(get("nope").is_err());
    }

    #[test]
    fn evidence_shown_by_record_id_is_refreshed() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("a.txt");
        std::fs::write(&file, "one").unwrap();
        let mut store =
            Store::open_in_memory().unwrap().with_workspace(dir.path()).unwrap();
        let text = "@spec t chore\ngoal: g\nac 1: a | test: true | watch: a.txt";
        let ac = put(&mut store, dir.path(), text).unwrap().acceptance.remove(0);
        let digest = compute_input_digest(dir.path(), &ac.watched_paths).unwrap();
        let mut check = Check::new("t", CheckPhase::After, "true", 0, true, 1, digest);
        check.ac_id = Some(ac.id.clone());
        check.executor = CheckExecutor::Harness;
        check.watched_paths = ac.watched_paths.clone();
        store.record_check(&check).unwrap();

        let mut get = |id: &str| show_any(&mut store, dir.path(), id).unwrap().rendered;
        assert!(get(&check.id).contains("passed") && get(&ac.id).contains("[passing]"));
        std::fs::write(&file, "two").unwrap();
        assert!(get(&check.id).contains("stale"));
        std::fs::write(&file, "one").unwrap();
        assert!(get(&ac.id).contains("[passing]"));
        std::fs::write(&file, "two").unwrap();
        assert!(get(&ac.id).contains("[stale]"));
    }
}
