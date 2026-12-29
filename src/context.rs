//! Working context for a set of files: everything binding about the current
//! task, then what earlier work learned about the same files, within a token
//! budget.

use crate::db::Store;
use crate::error::Result;
use crate::ir::fit_to_budget;
use crate::model::{AcStatus, Spec, SpecStatus};
use crate::query::current_specs;
use crate::scope::{self, glob_matches_paths};
use crate::task;
use crate::verify::digest::refresh_staleness;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const DEFAULT_TOKENS: usize = 600;
/// More open specs than this are listed instead of described.
const MAX_DESCRIBED: usize = 3;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContextProjection {
    /// Specs described in full.
    pub specs: Vec<String>,
    /// Other open specs, which only got a line.
    pub other: Vec<String>,
    /// Lines that apply to the work and must reach the agent.
    pub required: Vec<String>,
    pub rendered: String,
}

/// The files and directories asked about, relative to the workspace.
struct Target {
    paths: Vec<String>,
    /// The entries of `paths` that are directories; empty for the root.
    dirs: Vec<String>,
}

impl Target {
    fn new(workspace: &Path, paths: &[String]) -> Self {
        let root = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
        let mut target = Self { paths: Vec::new(), dirs: Vec::new() };
        for path in paths {
            let relative = Path::new(path)
                .strip_prefix(&root)
                .or_else(|_| Path::new(path).strip_prefix(workspace))
                .unwrap_or(Path::new(path));
            let mut name = scope::normalize_path(&relative.to_string_lossy());
            if name == "." {
                name.clear();
            }
            if path.ends_with('/') || root.join(relative).is_dir() {
                target.dirs.push(name.clone());
            }
            target.paths.push(name);
        }
        target
    }

    /// Whether any glob covers a path. A directory counts when a glob could
    /// match something inside it: one rule too many is better than one missed.
    fn touches(&self, globs: &[String]) -> Result<bool> {
        if glob_matches_paths(globs, &self.paths)? {
            return Ok(true);
        }
        Ok(globs.iter().any(|glob| {
            let start = task::literal_prefix(glob);
            let start = Path::new(if start == "." { "" } else { &start });
            self.dirs.iter().any(|dir| start.starts_with(dir) || Path::new(dir).starts_with(start))
        }))
    }
}

fn scope_of(spec: &Spec) -> Vec<String> {
    spec.scope_modify.iter().chain(&spec.scope_allow).cloned().collect()
}

pub fn context(
    store: &mut Store,
    workspace: &Path,
    spec_id: Option<&str>,
    paths: &[String],
    max_tokens: usize,
) -> Result<ContextProjection> {
    let target = Target::new(workspace, paths);
    let all = store.list_specs()?;
    let mut selected = match spec_id {
        Some(id) => vec![store.get_spec(id)?],
        None => current_specs(&all, store.local_spec_ids()?),
    };
    // A lone task is the current one whatever files it touches. Among several,
    // the files decide.
    if spec_id.is_none() && selected.len() > 1 && !target.paths.is_empty() {
        let mut matching = Vec::new();
        for spec in &selected {
            if target.touches(&scope_of(spec))? {
                matching.push(spec.clone());
            }
        }
        selected = matching;
    }
    let described = if selected.len() > MAX_DESCRIBED { Vec::new() } else { selected };
    let is_described = |spec: &Spec| described.iter().any(|item| item.id == spec.id);

    let mut required = Vec::new();
    let mut optional = Vec::new();
    for spec in &described {
        refresh_staleness(store, &spec.id, workspace)?;
        describe(store, spec, &target, &mut required, &mut optional)?;
    }
    let mut other = Vec::new();
    if spec_id.is_none() {
        let open = |spec: &&Spec| matches!(spec.status, SpecStatus::Active | SpecStatus::Draft);
        for spec in all.iter().filter(open).filter(|spec| !is_described(spec)) {
            other.push(spec.id.clone());
        }
    }
    if described.is_empty() {
        required.push(if other.is_empty() {
            "@none open; before starting a task run `find`".to_string()
        } else {
            "@none selected; name a spec or its files".to_string()
        });
        for spec in all.iter().filter(|spec| other.contains(&spec.id)) {
            optional.push(task::summary_line(spec));
        }
    } else if !other.is_empty() {
        optional.push(format!("other open: {}", other.join(", ")));
    }
    if !target.paths.is_empty() {
        learned(store, all.iter().filter(|spec| !is_described(spec)), &target, &mut optional)?;
    }

    Ok(ContextProjection {
        specs: described.iter().map(|spec| spec.id.clone()).collect(),
        other,
        rendered: fit_to_budget(&required, &optional, Some(max_tokens)),
        required,
    })
}

fn describe(
    store: &Store,
    spec: &Spec,
    target: &Target,
    required: &mut Vec<String>,
    optional: &mut Vec<String>,
) -> Result<()> {
    required.push(task::header(spec));
    required.extend(task::goal_lines(spec));
    let mut elsewhere = 0usize;
    for rule in store.list_active_constraints(&spec.id)? {
        if target.touches(&rule.scope_globs)? {
            required.push(task::rule_line(&rule));
        } else {
            elsewhere += 1;
        }
    }
    let acs = store.list_active_acs(&spec.id)?;
    let (done, open): (Vec<_>, Vec<_>) =
        acs.iter().partition(|ac| ac.status == AcStatus::Passing);
    if let Some(brief) = &spec.brief {
        for option in &brief.options {
            let list = if option.chosen { &mut *required } else { &mut *optional };
            list.push(task::option_line(option));
        }
        optional.extend(brief.now.iter().map(|fact| task::line("now", fact)));
    }
    required.extend(open.into_iter().map(|ac| task::criterion_line(spec, ac)));
    if !done.is_empty() {
        let codes: Vec<&str> = done.iter().map(|ac| ac.code.as_str()).collect();
        required.push(task::line("passing", &codes.join(", ")));
    }
    required.extend(task::gaps(spec, &acs).iter().map(|gap| task::line("gap", gap)));
    for dead_end in store.list_active_dead_ends(&spec.id)? {
        if target.touches(&dead_end.scope_globs)? {
            optional.push(task::dead_end_line(&dead_end));
        }
    }
    for decision in store.list_active_decisions(&spec.id)? {
        optional.push(task::decision_line(&decision));
    }
    if elsewhere > 0 {
        optional.push(format!("rules for other files: {elsewhere}, see `show {}`", spec.id));
    }
    Ok(())
}

/// What other tasks found out about these files, newest first. Failed
/// approaches come before decisions, since repeating them costs the most.
fn learned<'a>(
    store: &Store,
    others: impl Iterator<Item = &'a Spec>,
    target: &Target,
    optional: &mut Vec<String>,
) -> Result<()> {
    let mut others: Vec<&Spec> =
        others.filter(|spec| spec.status != SpecStatus::Archived).collect();
    others.sort_by_key(|spec| std::cmp::Reverse(spec.updated_at));
    let mut rejected = Vec::new();
    let mut decisions = Vec::new();
    for spec in others {
        for dead_end in store.list_active_dead_ends(&spec.id)? {
            if !dead_end.scope_globs.is_empty()
                && target.touches(&dead_end.scope_globs)?
            {
                optional.push(task::dead_end_line(&dead_end));
            }
        }
        let scope = scope_of(spec);
        if scope.is_empty() || !target.touches(&scope)? {
            continue;
        }
        for option in spec.brief.iter().flat_map(|brief| &brief.options) {
            if option.rejected {
                rejected.push(format!("{} {}", spec.id, task::option_line(option)));
            }
        }
        for decision in store.list_active_decisions(&spec.id)? {
            decisions.push(task::decision_line(&decision));
        }
    }
    optional.extend(rejected);
    optional.extend(decisions);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DeadEnd, Decision};
    use tempfile::tempdir;

    fn put(store: &mut Store, text: &str) {
        let dir = tempdir().unwrap();
        task::put(store, dir.path(), text).unwrap();
    }

    fn get(store: &mut Store, paths: &[&str], tokens: usize) -> ContextProjection {
        let paths: Vec<String> = paths.iter().map(|path| (*path).to_string()).collect();
        context(store, Path::new("."), None, &paths, tokens).unwrap()
    }

    const AUTH: &str = "\
@spec auth feature
goal: refresh tokens rotate
now: tokens never expire
in: src/auth/**
must: never store plaintext tokens
must@src/ui/**: no inline styles
opt A*: row locking | simple
opt B: optimistic lock | rejected: duplicate issuance
ac 1: reuse rejected | test: cargo test reuse
ac 2: looks fine | test: manual";

    #[test]
    fn returns_what_binds_the_work_and_what_was_learned_about_the_files() {
        let mut store = Store::open_in_memory().unwrap();
        assert!(get(&mut store, &[], 600).rendered.starts_with("@none open"));

        put(&mut store, &AUTH.replace("@spec auth", "@spec old").replace("row locking", "mutex"));
        let mut dead_end = DeadEnd::new("old", "stateless rotation", "replay", "keep state");
        dead_end.scope_globs = vec!["src/auth/**".to_string()];
        store.record_dead_end(&dead_end).unwrap();
        store.record_decision(&Decision::new("old", "tokens in db", "revocable")).unwrap();
        store.update_spec_status("old", SpecStatus::Closed).unwrap();
        put(&mut store, AUTH);
        put(&mut store, "@spec ui chore\ngoal: new theme\nin: src/ui/**\nac 1: ok | test: true");

        let found = get(&mut store, &["src/auth/refresh.rs"], 600);
        let text = &found.rendered;
        assert_eq!(found.specs, ["auth"]);
        for expected in [
            "@spec auth [ready] feature rev=1",
            "goal: refresh tokens rotate",
            "must: never store plaintext tokens",
            "opt A*: row locking",
            "ac 1: reuse rejected | test: cargo test reuse",
            "other open: ui",
            "stateless rotation",
            "old opt B: optimistic lock | rejected: duplicate issuance",
            "tokens in db",
            "rules for other files: 1",
        ] {
            assert!(text.contains(expected), "{expected}:\n{text}");
        }
        assert!(!text.contains("inline styles") && !text.contains("mutex"), "{text}");

        // Unrelated files bring in nothing about auth.
        let ui = get(&mut store, &["src/ui/a.css"], 600);
        assert_eq!(ui.specs, ["ui"]);
        assert!(!ui.rendered.contains("rotation"), "{}", ui.rendered);
    }

    #[test]
    fn a_small_budget_drops_background_first_and_reports_missing_rules() {
        let mut store = Store::open_in_memory().unwrap();
        put(&mut store, AUTH);
        let all = get(&mut store, &["src/auth/a.rs"], 600);
        let needed = crate::ir::count_tokens(&all.required.join("\n"));

        let tight = get(&mut store, &["src/auth/a.rs"], needed);
        for line in &all.required {
            assert!(tight.rendered.contains(line), "{line}:\n{}", tight.rendered);
        }
        assert!(tight.rendered.contains("truncated"), "{}", tight.rendered);

        let short = get(&mut store, &["src/auth/a.rs"], needed / 2).rendered;
        assert!(short.contains(&format!("needs {needed} tokens")), "{short}");
    }

    #[test]
    fn directories_and_absolute_paths_match_scopes() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src/auth")).unwrap();
        let mut store = Store::open_in_memory().unwrap();
        put(&mut store, AUTH);
        put(&mut store, "@spec ui chore\ngoal: g\nin: src/ui/**\nac 1: ok | test: true");
        for path in ["src/auth".to_string(), dir.path().join("src/auth").display().to_string()] {
            let found = context(&mut store, dir.path(), None, &[path], 600).unwrap();
            assert_eq!(found.specs, ["auth"]);
        }
    }

    #[test]
    fn a_directory_includes_rules_for_anything_inside_it() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src/auth")).unwrap();
        let mut store = Store::open_in_memory().unwrap();
        put(&mut store, &AUTH.replace("must@src/ui/**", "must@src/auth/*.rs"));
        put(&mut store, "@spec ui chore\ngoal: g\nin: web/**\nac 1: ok | test: true");
        for path in ["src", "src/auth", "src/auth/", "."] {
            let paths = [path.to_string()];
            let found = context(&mut store, dir.path(), Some("auth"), &paths, 600).unwrap();
            assert!(found.rendered.contains("no inline styles"), "{path}: {}", found.rendered);
        }
        let found = context(&mut store, dir.path(), None, &["src".to_string()], 600).unwrap();
        assert_eq!(found.specs, ["auth"]);
    }
}
