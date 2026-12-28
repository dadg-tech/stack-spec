//! Claude Code `PreToolUse` hook that shows recorded knowledge about a file
//! when an agent touches it.
//!
//! Claude Code delivers hook context next to the tool's result, so the hook
//! should also match `Read`: that puts it in front of the agent before the
//! edit. Each entry is shown once per session.

use crate::db::{Store, paths};
use crate::error::Result;
use crate::ir::{dead_end_line, guard_line};
use crate::query;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Keeps one file with a long history from flooding the context.
const MAX_ITEMS: usize = 8;

/// Handle one hook call. Returns the JSON to print, or an empty string when
/// there is nothing new to say.
pub fn run(input: &str, workspace: &Path, db: Option<&Path>) -> Result<String> {
    let input: Value = serde_json::from_str(input)?;
    let tool_input = &input["tool_input"];
    let Some(file) = ["file_path", "notebook_path"]
        .iter()
        .find_map(|key| tool_input[key].as_str())
    else {
        return Ok(String::new());
    };
    let Some((workspace, relative)) = locate(Path::new(file), workspace) else {
        return Ok(String::new());
    };

    // The hook may be installed globally, so don't create a database in every
    // repository it runs in.
    let db = match db {
        Some(db) => db.to_path_buf(),
        None => paths::workspace_db_path(&workspace)?,
    };
    if !db.exists() {
        return Ok(String::new());
    }
    let mut store = Store::open(&db)?.with_workspace(&workspace)?;

    let known = query::guardrails(&store, None, std::slice::from_ref(&relative), None)?;
    let mut items: Vec<(&str, String)> = Vec::new();
    items.extend(known.dead_ends.iter().map(|item| (item.id.as_str(), dead_end_line(item))));
    items.extend(known.constraints.iter().map(|item| (item.id.as_str(), guard_line(item))));

    let session = input["session_id"].as_str();
    let mut lines = Vec::new();
    for (id, line) in items {
        if lines.len() == MAX_ITEMS {
            break;
        }
        let is_new = match session {
            Some(session) => store.mark_shown(session, id)?,
            None => true,
        };
        if is_new {
            lines.push(line);
        }
    }
    if lines.is_empty() {
        return Ok(String::new());
    }

    let context = format!(
        "stack-spec has records about {relative}. @dead is an approach that already failed; \
         @guard is a rule to follow.\n{}",
        lines.join("\n")
    );
    Ok(json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": context
        }
    })
    .to_string())
}

/// Find the workspace a file belongs to and its path inside it. A session can
/// edit files in another checkout, in which case that checkout wins. In a
/// worktree of the same repository, a subproject workspace maps to the same
/// subproject there.
fn locate(file: &Path, workspace: &Path) -> Option<(PathBuf, String)> {
    let file = paths::canonicalize_workspace(&workspace.join(file));
    let workspace = paths::canonicalize_workspace(workspace);
    let file_root = file
        .ancestors()
        .skip(1)
        .find(|dir| dir.is_dir())
        .and_then(paths::checkout_root);
    let workspace = match file_root {
        Some(root) if paths::checkout_root(&workspace).as_ref() != Some(&root) => {
            match (paths::git_identity(&workspace), paths::git_identity(&root)) {
                (Some((ours, prefix)), Some((theirs, _))) if ours == theirs => {
                    // Collecting drops the prefix's trailing slash.
                    root.join(prefix).components().collect()
                }
                _ => root,
            }
        }
        _ => workspace,
    };
    let relative = file.strip_prefix(&workspace).ok()?.to_str()?.to_string();
    Some((workspace, relative))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Constraint, DeadEnd, Spec, SpecStatus};
    use std::fs;
    use std::process::Command;
    use tempfile::tempdir;

    fn call(session: &str, file: &Path) -> String {
        json!({
            "session_id": session,
            "tool_name": "Read",
            "tool_input": { "file_path": file }
        })
        .to_string()
    }

    #[test]
    fn locates_files_in_other_worktrees_and_repositories() {
        let dir = tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let (repo, worktree, other) = (root.join("repo"), root.join("task"), root.join("other"));
        for path in [&repo, &other] {
            fs::create_dir_all(path.join("pkg/src")).unwrap();
            fs::write(path.join("pkg/src/a.rs"), "a").unwrap();
        }
        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
            assert!(output.status.success(), "git {args:?} failed");
        };
        git(&other, &["init", "-q"]);
        git(&repo, &["init", "-q"]);
        git(&repo, &["add", "."]);
        git(&repo, &[
            "-c", "user.name=t", "-c", "user.email=t@example.com",
            "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init",
        ]);
        git(&repo, &["worktree", "add", "-q", worktree.to_str().unwrap()]);

        let at = |workspace: PathBuf, relative: &str| Some((workspace, relative.to_string()));
        let pkg = repo.join("pkg");
        let file = worktree.join("pkg/src/a.rs");
        assert_eq!(locate(&file, &repo), at(worktree.clone(), "pkg/src/a.rs"));
        assert_eq!(locate(&file, &pkg), at(worktree.join("pkg"), "src/a.rs"));
        assert_eq!(
            paths::workspace_db_path(&worktree.join("pkg")).unwrap(),
            paths::workspace_db_path(&pkg).unwrap()
        );
        // Outside the subproject there is nothing to report, as in one checkout.
        assert_eq!(locate(&worktree.join("top.rs"), &pkg), None);
        // An unrelated repository doesn't inherit the subproject.
        assert_eq!(locate(&other.join("pkg/src/a.rs"), &pkg), at(other, "pkg/src/a.rs"));
    }

    #[test]
    fn shows_matching_knowledge_once_per_session() {
        let dir = tempdir().unwrap();
        let workspace = dir.path().join("ws");
        fs::create_dir_all(&workspace).unwrap();
        let db = dir.path().join("db.sqlite");
        let file = workspace.join("src/db/new.rs");

        // No database: stay silent and don't create one.
        assert_eq!(run(&call("s1", &file), &workspace, Some(&db)).unwrap(), "");
        assert!(!db.exists());

        let mut store = Store::open(&db).unwrap().with_workspace(&workspace).unwrap();
        let mut spec = Spec::new("t", "g");
        spec.status = SpecStatus::Active;
        store.create_spec(&spec).unwrap();
        let mut dead_end = DeadEnd::new(&spec.id, "SQL LIKE", "slow", "use FTS5");
        dead_end.scope_globs = vec!["src/db/**".to_string()];
        store.record_dead_end(&dead_end).unwrap();
        for guard in ["unwanted@src/db/**:No deletes", "unwanted@src/ui/**:No inline CSS"] {
            store.add_constraint(&Constraint::parse(&spec.id, guard).unwrap()).unwrap();
        }

        let shown = run(&call("s1", &file), &workspace, Some(&db)).unwrap();
        let shown: Value = serde_json::from_str(&shown).unwrap();
        let output = &shown["hookSpecificOutput"];
        assert_eq!(output["hookEventName"], "PreToolUse");
        // Never influences whether the tool is allowed to run.
        assert!(output.get("permissionDecision").is_none());
        let context = output["additionalContext"].as_str().unwrap();
        assert!(context.contains("SQL LIKE") && context.contains("No deletes"), "{context}");
        assert!(!context.contains("No inline CSS"), "{context}");

        assert_eq!(run(&call("s1", &file), &workspace, Some(&db)).unwrap(), "");
        assert_ne!(run(&call("s2", &file), &workspace, Some(&db)).unwrap(), "");
        let outside = dir.path().join("elsewhere.rs");
        assert_eq!(run(&call("s3", &outside), &workspace, Some(&db)).unwrap(), "");
        let bash = r#"{"session_id":"s3","tool_input":{"command":"ls"}}"#;
        assert_eq!(run(bash, &workspace, Some(&db)).unwrap(), "");
    }
}
