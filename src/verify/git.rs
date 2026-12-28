//! Optional Git inspection adapter. Returns an unavailable report when Git is
//! absent or the workspace is not a Git repository, but surfaces invalid
//! inputs (bad base refs, malformed scope globs) as errors.

use crate::error::{Result, SpecError};
use crate::model::Spec;
use crate::scope;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GitReport {
    pub available: bool,
    pub base_sha: Option<String>,
    pub head_sha: Option<String>,
    pub diffstat: Option<String>,
    pub changed_files: Vec<String>,
    pub out_of_scope_files: Vec<String>,
    pub scope_adherence_pct: Option<f64>,
}

impl GitReport {
    pub fn unavailable() -> Self {
        Self {
            available: false,
            base_sha: None,
            head_sha: None,
            diffstat: None,
            changed_files: Vec::new(),
            out_of_scope_files: Vec::new(),
            scope_adherence_pct: None,
        }
    }
}

fn git_output_bytes(workspace: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(output.stdout)
}

fn git_output(workspace: &Path, args: &[&str]) -> Option<String> {
    git_output_bytes(workspace, args).and_then(|bytes| String::from_utf8(bytes).ok())
}

fn parse_nul_paths(raw: Option<Vec<u8>>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    raw.split(|byte| *byte == 0)
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| scope::normalize_path(&String::from_utf8_lossy(chunk)))
        .filter(|path| !path.is_empty())
        .collect()
}

/// Commit currently checked out in `workspace`, if any.
pub fn head_sha(workspace: &Path) -> Option<String> {
    git_output(workspace, &["rev-parse", "--verify", "HEAD"])
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Inspect the workspace Git repository and evaluate changed files against the
/// spec scope (`+` allow, `~` modify, `!` forbid).
pub fn inspect_git(workspace: &Path, spec: &Spec, base_ref: Option<&str>) -> Result<GitReport> {
    let forbid = scope::compile_globs(&spec.scope_forbid)?;
    let allow = scope::compile_globs(&spec.scope_allow)?;
    let modify = scope::compile_globs(&spec.scope_modify)?;

    let inside = git_output(workspace, &["rev-parse", "--is-inside-work-tree"])
        .map(|value| value.trim().to_string());
    if inside.as_deref() != Some("true") {
        return Ok(GitReport::unavailable());
    }

    let head_sha = head_sha(workspace);
    let base_sha = match base_ref {
        Some(reference) => {
            let commit_spec = format!("{reference}^{{commit}}");
            let resolved = git_output(
                workspace,
                &["rev-parse", "--verify", "--end-of-options", &commit_spec],
            )
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
            match resolved {
                Some(sha) => Some(sha),
                None => {
                    return Err(SpecError::InvalidInput(format!(
                        "invalid git base ref: {reference}"
                    )));
                }
            }
        }
        None => head_sha.clone(),
    };

    let mut changed = Vec::new();
    if let Some(base) = base_sha.as_deref() {
        changed.extend(parse_nul_paths(git_output_bytes(
            workspace,
            &[
                "diff",
                "-z",
                "--no-renames",
                "--relative",
                "--name-only",
                base,
            ],
        )));
    } else {
        // Unborn HEAD: compare index to worktree and empty tree to index.
        changed.extend(parse_nul_paths(git_output_bytes(
            workspace,
            &[
                "diff",
                "-z",
                "--no-renames",
                "--relative",
                "--name-only",
            ],
        )));
        changed.extend(parse_nul_paths(git_output_bytes(
            workspace,
            &[
                "diff",
                "--cached",
                "-z",
                "--no-renames",
                "--relative",
                "--name-only",
            ],
        )));
    }
    changed.extend(parse_nul_paths(git_output_bytes(
        workspace,
        &["ls-files", "-z", "--others", "--exclude-standard"],
    )));
    changed.sort();
    changed.dedup();

    let raw_diffstat = if let Some(base) = base_sha.as_deref() {
        git_output(workspace, &["diff", "--relative", "--shortstat", base])
    } else {
        git_output(
            workspace,
            &["diff", "--cached", "--relative", "--shortstat"],
        )
    };
    let diffstat = raw_diffstat
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());

    let scope_unbounded = spec.scope_allow.is_empty() && spec.scope_modify.is_empty();

    let mut out_of_scope = Vec::new();
    for file in &changed {
        let forbidden = scope::matches_any(&forbid, file);
        let in_scope = if forbidden {
            false
        } else if scope_unbounded {
            true
        } else {
            scope::matches_any(&allow, file) || scope::matches_any(&modify, file)
        };
        if !in_scope {
            out_of_scope.push(file.clone());
        }
    }

    let scope_adherence_pct = if changed.is_empty() {
        Some(100.0)
    } else {
        let in_scope = changed.len() - out_of_scope.len();
        Some((in_scope as f64 / changed.len() as f64) * 100.0)
    };

    Ok(GitReport {
        available: true,
        base_sha,
        head_sha,
        diffstat,
        changed_files: changed,
        out_of_scope_files: out_of_scope,
        scope_adherence_pct,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Spec;
    use std::fs;
    use std::process::Command as ProcessCommand;
    use tempfile::tempdir;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let output = ProcessCommand::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    fn init_repo(dir: &Path) -> String {
        run_git(dir, &["init", "-q"]);
        run_git(dir, &["config", "user.email", "test@example.com"]);
        run_git(dir, &["config", "user.name", "Test User"]);
        run_git(dir, &["config", "commit.gpgsign", "false"]);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src").join("lib.rs"), b"v1\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "initial"]);
        run_git(dir, &["rev-parse", "HEAD"])
    }

    #[test]
    fn non_git_workspace_is_graceful() {
        let dir = tempdir().unwrap();
        let spec = Spec::new("NoGit", "Graceful");
        let report = inspect_git(dir.path(), &spec, None).unwrap();
        assert!(!report.available);
        assert_eq!(report.base_sha, None);
        assert_eq!(report.head_sha, None);
        assert!(report.changed_files.is_empty());
        assert_eq!(report.scope_adherence_pct, None);
    }

    #[test]
    fn detects_in_and_out_of_scope_changes_with_base_and_head() {
        let dir = tempdir().unwrap();
        let base = init_repo(dir.path());
        let mut spec = Spec::new("Scoped", "Check scope");
        spec.scope_allow = vec!["src/**".to_string()];
        spec.scope_modify = vec!["tests/**".to_string()];
        spec.scope_forbid = vec!["vendor/**".to_string()];

        fs::write(dir.path().join("src").join("lib.rs"), b"v2\n").unwrap();
        fs::create_dir_all(dir.path().join("tests")).unwrap();
        fs::write(dir.path().join("tests").join("t.rs"), b"test\n").unwrap();
        fs::create_dir_all(dir.path().join("vendor")).unwrap();
        fs::write(dir.path().join("vendor").join("x.rs"), b"bad\n").unwrap();
        fs::write(dir.path().join("README.md"), b"doc\n").unwrap();
        run_git(dir.path(), &["add", "-A"]);
        run_git(dir.path(), &["commit", "-q", "-m", "changes"]);

        let report = inspect_git(dir.path(), &spec, Some(&base)).unwrap();
        assert!(report.available);
        assert_eq!(report.base_sha.as_deref(), Some(base.as_str()));
        assert!(report.head_sha.is_some());
        assert_ne!(report.base_sha, report.head_sha);
        assert!(report.changed_files.contains(&"src/lib.rs".to_string()));
        assert!(report.changed_files.contains(&"tests/t.rs".to_string()));
        assert!(report.changed_files.contains(&"vendor/x.rs".to_string()));
        assert!(report.changed_files.contains(&"README.md".to_string()));
        assert_eq!(
            report.out_of_scope_files,
            vec!["README.md".to_string(), "vendor/x.rs".to_string()]
        );
        assert_eq!(report.scope_adherence_pct, Some(50.0));
        assert!(report.diffstat.is_some());
    }

    #[test]
    fn invalid_base_ref_and_malformed_scope_glob_are_errors() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let spec = Spec::new("Errors", "Surface invalid inputs");

        let err = inspect_git(dir.path(), &spec, Some("does-not-exist")).unwrap_err();
        assert!(matches!(err, SpecError::InvalidInput(_)));

        let mut bad = spec.clone();
        bad.scope_forbid = vec!["[".to_string()];
        let err = inspect_git(dir.path(), &bad, None).unwrap_err();
        assert!(matches!(err, SpecError::Glob(_)));
    }

    #[test]
    fn subdirectory_workspace_and_quoted_non_ascii_paths_are_classified() {
        let dir = tempdir().unwrap();
        run_git(dir.path(), &["init", "-q"]);
        run_git(dir.path(), &["config", "user.email", "test@example.com"]);
        run_git(dir.path(), &["config", "user.name", "Test User"]);
        run_git(dir.path(), &["config", "commit.gpgsign", "false"]);
        let pkg = dir.path().join("pkg");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::write(pkg.join("src").join("lib.rs"), b"v1\n").unwrap();
        fs::write(dir.path().join("outside.txt"), b"root\n").unwrap();
        run_git(dir.path(), &["add", "."]);
        run_git(dir.path(), &["commit", "-q", "-m", "initial"]);
        let base = run_git(dir.path(), &["rev-parse", "HEAD"]);

        fs::write(pkg.join("src").join("lib.rs"), b"v2\n").unwrap();
        fs::write(pkg.join("src").join("café \"quoted\".rs"), b"new\n").unwrap();
        fs::write(pkg.join("notes.txt"), b"out\n").unwrap();
        fs::write(dir.path().join("outside.txt"), b"root changed\n").unwrap();

        let mut spec = Spec::new("Subdir", "Relative paths from workspace");
        spec.scope_allow = vec!["src/**".to_string()];
        let report = inspect_git(&pkg, &spec, Some(&base)).unwrap();
        assert!(report.changed_files.contains(&"src/lib.rs".to_string()));
        assert!(
            report
                .changed_files
                .contains(&"src/café \"quoted\".rs".to_string())
        );
        assert!(report.changed_files.contains(&"notes.txt".to_string()));
        assert!(!report.changed_files.iter().any(|path| path == "outside.txt"));
        assert!(!report.changed_files.iter().any(|path| path.starts_with("pkg/")));
        assert_eq!(
            report.out_of_scope_files,
            vec!["notes.txt".to_string()]
        );
        assert!(report.diffstat.is_some());
    }

    #[test]
    fn renames_include_both_old_and_new_paths() {
        let dir = tempdir().unwrap();
        let base = init_repo(dir.path());
        run_git(dir.path(), &["mv", "src/lib.rs", "src/moved.rs"]);
        let mut spec = Spec::new("Rename", "Both paths classified");
        spec.scope_allow = vec!["src/moved.rs".to_string()];
        spec.scope_forbid = vec!["src/lib.rs".to_string()];
        let report = inspect_git(dir.path(), &spec, Some(&base)).unwrap();
        assert!(report.changed_files.contains(&"src/lib.rs".to_string()));
        assert!(report.changed_files.contains(&"src/moved.rs".to_string()));
        assert_eq!(
            report.out_of_scope_files,
            vec!["src/lib.rs".to_string()]
        );
    }
}
