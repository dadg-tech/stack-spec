//! End-to-end lifecycle tests against the compiled `stack-spec` binary.

use serde_json::{Value, json};
use stack_spec::db::Store;
use stack_spec::ir::budget::count_tokens;
use stack_spec::verify::approval::approve;
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::tempdir;

const BIN: &str = env!("CARGO_BIN_EXE_stack-spec");

fn run_cli(workspace: &Path, db: &Path, args: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .arg("--workspace")
        .arg(workspace)
        .arg("--db")
        .arg(db)
        .args(args)
        .output()
        .expect("failed to spawn stack-spec")
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn run_ok(workspace: &Path, db: &Path, args: &[&str]) -> String {
    let output = run_cli(workspace, db, args);
    assert!(
        output.status.success(),
        "stack-spec {:?} failed: {}\nstdout: {}",
        args,
        stderr(&output),
        stdout(&output)
    );
    stdout(&output)
}

/// Audits exit with 2 when the verdict is FAIL and still print the card.
fn audit_fails(workspace: &Path, db: &Path, args: &[&str]) -> String {
    let output = run_cli(workspace, db, args);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    stdout(&output)
}

fn git(workspace: &Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(args)
        .output()
        .expect("failed to spawn git");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Stand in for the interactive `approve` prompt, which tests can't answer.
fn approve_as_person(workspace: &Path, db: &Path, spec_id: &str) {
    let mut store = Store::open(db).unwrap();
    let spec = store.get_spec(spec_id).unwrap();
    let acs = store.list_active_acs(spec_id).unwrap();
    approve(&mut store, &spec, &acs, workspace).unwrap();
}

fn commit_all(workspace: &Path) {
    git(workspace, &["add", "."]);
    git(
        workspace,
        &[
            "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
            "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "base",
        ],
    );
}

#[test]
fn agent_cannot_prove_a_criterion_with_its_own_command() {
    let temp = tempdir().unwrap();
    let workspace = temp.path().join("repo");
    fs::create_dir_all(&workspace).unwrap();
    let db = temp.path().join("specs.sqlite");
    run_ok(
        &workspace,
        &db,
        &[
            "init", "--id", "s", "--title", "t", "--goal", "g", "--status", "active",
            "--ac", "AC-1:Search is fast",
            "--ac-cmd", "AC-1:test -f fast.txt",
            "--ac-watch", "AC-1:fast.txt",
        ],
    );

    // Approval through a pipe is refused.
    let approve = run_cli(&workspace, &db, &["approve", "s"]);
    assert!(!approve.status.success());
    assert!(stderr(&approve).contains("interactive terminal"));

    let cheat = ["verify", "--spec", "s", "--ac", "AC-1", "--cmd", "true"];
    let refused_close = || {
        let close = run_cli(&workspace, &db, &["close", "s", "--summary", "done"]);
        assert!(!close.status.success(), "{}", stdout(&close));
        stderr(&close)
    };
    assert!(run_ok(&workspace, &db, &cheat).contains("executor=agent_reported"));
    assert!(refused_close().contains("@exception unapproved"));

    approve_as_person(&workspace, &db, "s");
    run_ok(&workspace, &db, &cheat);
    let mut claimed = cheat.to_vec();
    claimed.extend(["--executor", "harness"]);
    assert!(!run_cli(&workspace, &db, &claimed).status.success());
    assert!(refused_close().contains("@exception unproven AC-1"));

    // The approved command proves it, with command and paths from the contract.
    let real = ["verify", "--spec", "s", "--ac", "AC-1"];
    let mut baseline = real.to_vec();
    baseline.extend(["--phase", "baseline"]);
    assert!(run_ok(&workspace, &db, &baseline).contains("passed=false"));
    fs::write(workspace.join("fast.txt"), "yes").unwrap();
    assert!(run_ok(&workspace, &db, &real).contains("executor=harness"));
    let closed = run_ok(&workspace, &db, &["close", "s", "--summary", "done"]);
    assert!(closed.contains("completed=true"));
    assert!(!closed.contains("forced") && !closed.contains("@warning"), "{closed}");
}

#[test]
fn committing_does_not_hide_out_of_scope_changes() {
    let temp = tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "one").unwrap();
    git(&repo, &["init", "-q"]);
    commit_all(&repo);
    let db = temp.path().join("specs.sqlite");
    run_ok(
        &repo,
        &db,
        &[
            "init", "--id", "s", "--title", "t", "--goal", "g", "--status", "active",
            "--allow", "src/**", "--ac", "AC-1:Builds", "--ac-cmd", "AC-1:true",
            "--ac-watch", "AC-1:src",
        ],
    );
    approve_as_person(&repo, &db, "s");
    fs::write(repo.join("secrets.txt"), "oops").unwrap();
    commit_all(&repo);
    run_ok(&repo, &db, &["verify", "--spec", "s", "--ac", "AC-1"]);

    let card = audit_fails(&repo, &db, &["audit", "s"]);
    assert!(card.contains("@exception out_of_scope secrets.txt"), "{card}");
    // Approving again keeps the original base.
    approve_as_person(&repo, &db, "s");
    audit_fails(&repo, &db, &["audit", "s"]);
    // Moving the base by hand is possible but visible.
    let moved = run_ok(&repo, &db, &["audit", "s", "--base", "HEAD"]);
    assert!(moved.contains("@warning scope checked against an overridden base"), "{moved}");
}

#[test]
fn mcp_runs_only_approved_commands_and_keeps_the_close_gate() {
    let temp = tempdir().unwrap();
    let workspace = temp.path().join("ws");
    fs::create_dir_all(&workspace).unwrap();
    let db = temp.path().join("specs.sqlite");
    run_ok(
        &workspace,
        &db,
        &[
            "init", "--id", "s", "--title", "t", "--goal", "g", "--status", "active",
            "--ac", "AC-1:Works", "--ac-cmd", "AC-1:touch ran.txt; echo broken; test -f ok.txt",
            "--ac-watch", "AC-1:ok.txt",
        ],
    );
    let call = |name: &str, arguments: Value| -> (bool, String) {
        let mut child = Command::new(BIN)
            .arg("--workspace")
            .arg(&workspace)
            .arg("--db")
            .arg(&db)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        });
        writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
        let output = child.wait_with_output().unwrap();
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        let result = &response["result"];
        (
            result["isError"].as_bool().unwrap(),
            result["content"][0]["text"].as_str().unwrap().to_string(),
        )
    };
    let verify = || call("spec_verify", json!({ "spec_id": "s", "ac": "AC-1" }));
    let close = || call("spec_close", json!({ "spec_id": "s", "summary": "done" }));

    // Nothing runs before a person approves it.
    assert!(run_ok(&workspace, &db, &["list"]).contains("approval=waiting passing=0/1"));
    assert!(verify().0);
    assert!(!workspace.join("ran.txt").exists());

    approve_as_person(&workspace, &db, "s");
    let (is_error, text) = verify();
    assert!(!is_error && text.contains("passed=false") && text.contains("broken"), "{text}");
    assert!(call("spec_audit", json!({ "spec_id": "s" })).1.starts_with("verdict: FAIL"));
    assert!(close().0);

    fs::write(workspace.join("ok.txt"), "").unwrap();
    assert!(verify().1.contains("executor=harness"));
    assert!(run_ok(&workspace, &db, &["list"]).contains("approval=approved passing=1/1"));
    let (is_error, text) = close();
    assert!(!is_error && text.contains("completed=true"), "{text}");
    assert_eq!(run_ok(&workspace, &db, &["list"]).trim(), "no specs");
    assert!(run_ok(&workspace, &db, &["list", "--all"]).contains("[closed] approval=approved"));
}

#[test]
fn a_task_is_specified_once_and_closed_without_a_person() {
    let temp = tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "one").unwrap();
    git(&repo, &["init", "-q"]);
    commit_all(&repo);
    let db = temp.path().join("specs.sqlite");
    let put = |text: &str| {
        let file = temp.path().join("task.txt");
        fs::write(&file, text).unwrap();
        run_ok(&repo, &db, &["put", file.to_str().unwrap()])
    };

    assert!(run_ok(&repo, &db, &["find", "greeting", "file"]).starts_with("@none"));
    let draft = "@spec greet feature\ngoal: greeting file exists\nin: src/**\n\
        opt A*: write it | simplest\nac 1: exists | test: echo checked; test -f src/hi.txt\n\
        ac 2: reads well | test: manual\nask: which language?";
    assert!(put(draft).contains("[draft] feature rev=1\ngap: unanswered: which language?"));
    let card = audit_fails(&repo, &db, &["audit", "greet"]);
    assert!(card.contains("@exception incomplete"), "{card}");

    // Answering the question makes it ready, and later agents find it.
    let answered = draft.replace("feature", "feature rev=1").replace("\nask: which language?", "");
    assert_eq!(put(&answered).trim(), "@spec greet [ready] feature rev=2");
    assert!(run_ok(&repo, &db, &["find", "greeting"]).starts_with("@spec greet [ready]"));
    assert!(run_ok(&repo, &db, &["list"]).contains("approval=optional"));

    // MCP must not become a shell for commands nobody approved.
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "spec_verify", "arguments": { "spec_id": "greet", "ac": "1" } }
    });
    let mut child = Command::new(BIN)
        .arg("--workspace").arg(&repo).arg("--db").arg(&db).arg("mcp")
        .stdin(Stdio::piped()).stdout(Stdio::piped())
        .spawn().unwrap();
    writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
    let reply = child.wait_with_output().unwrap();
    assert!(stdout(&reply).contains("only run from a shell"), "{}", stdout(&reply));

    let verify = ["verify", "--spec", "greet", "--ac", "1"];
    let failed = run_ok(&repo, &db, &verify);
    assert!(failed.contains("passed=false") && failed.contains("--- stdout\nchecked"), "{failed}");
    fs::write(repo.join("src/hi.txt"), "hi").unwrap();
    commit_all(&repo);
    run_ok(&repo, &db, &verify);
    assert!(run_ok(&repo, &db, &["show", "greet"]).contains("ac 1 [passing]: exists"));
    fs::write(repo.join("src/hi.txt"), "hello").unwrap();
    assert!(run_ok(&repo, &db, &["show", "greet"]).contains("ac 1 [stale]"));
    run_ok(&repo, &db, &verify);

    // Commits made after the spec was written are still checked for scope.
    fs::write(repo.join("stray.txt"), "").unwrap();
    commit_all(&repo);
    assert!(audit_fails(&repo, &db, &["audit", "greet"]).contains("out_of_scope stray.txt"));
    fs::remove_file(repo.join("stray.txt")).unwrap();

    let closed = run_ok(&repo, &db, &["close", "greet", "--summary", "done"]);
    assert!(closed.contains("@warning unapproved") && closed.contains("2 is checked by hand"), "{closed}");
    assert!(run_ok(&repo, &db, &["find", "greeting"]).contains("[closed]"));
}

#[test]
fn worktrees_share_knowledge_but_not_evidence() {
    let temp = tempdir().unwrap();
    let repo = temp.path().join("repo");
    let worktree = temp.path().join("task");
    let state = temp.path().join("state");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "one").unwrap();
    git(&repo, &["init", "-q"]);
    commit_all(&repo);
    git(&repo, &["worktree", "add", "-q", worktree.to_str().unwrap()]);

    let run = |workspace: &Path, args: &[&str]| {
        let output = Command::new(BIN)
            .env("STACK_SPEC_STATE_DIR", &state)
            .arg("--workspace")
            .arg(workspace)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        stdout(&output)
    };
    run(
        &worktree,
        &[
            "init", "--id", "s", "--title", "t", "--goal", "g", "--status", "active",
            "--ac", "AC-1:Builds", "--ac-cmd", "AC-1:true", "--ac-watch", "AC-1:src",
        ],
    );
    run(
        &worktree,
        &[
            "dead-end", "--spec", "s", "--hypothesis", "SQL LIKE", "--signal", "Slow scan",
            "--constraint", "Use FTS5", "--glob", "src/**",
        ],
    );
    let dbs: Vec<_> = fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "sqlite"))
        .collect();
    assert_eq!(dbs.len(), 1);
    approve_as_person(&worktree, &dbs[0], "s");

    fs::write(worktree.join("src/lib.rs"), "two").unwrap();
    run(&worktree, &["verify", "--spec", "s", "--ac", "AC-1"]);

    // The main checkout sees the spec and approval, but has proven nothing.
    let main_audit = audit_fails(&repo, &dbs[0], &["audit", "s"]);
    assert!(main_audit.contains("@exception unproven AC-1"), "{main_audit}");
    assert!(!main_audit.contains("unapproved"), "{main_audit}");
    assert!(run(&repo, &["trace", "s"]).contains("@ac AC-1 [pending]"));

    // Auditing there must not make the worktree's proof stale.
    assert!(run(&worktree, &["audit", "s"]).contains("exceptions=0"));
    assert!(run(&worktree, &["trace", "s"]).contains("@ac AC-1 [passing]"));

    // The dead end outlives both the task and its worktree.
    run(&worktree, &["close", "s", "--summary", "done"]);
    git(&repo, &["worktree", "remove", "--force", worktree.to_str().unwrap()]);
    let guardrails = run(&repo, &["guardrails", "src/lib.rs"]);
    assert!(guardrails.contains("hyp=SQL LIKE"), "{guardrails}");
}

#[test]
fn skill_doc_is_within_120_tokens() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/SKILL.md");
    let content = fs::read_to_string(&path).expect("docs/SKILL.md must exist");
    let lower = content.to_lowercase();
    assert!(
        lower.contains("auto-create") && lower.contains("skip trivial"),
        "SKILL.md must explain when to auto-create specs and skip trivial edits"
    );
    assert!(lower.contains("dead-end"), "SKILL.md must mention dead-end");
    assert!(lower.contains("audit"), "SKILL.md must mention audit");
    let tokens = count_tokens(&content);
    assert!(
        tokens <= 120,
        "docs/SKILL.md is {tokens} tokens, exceeding the 120-token budget"
    );
}

#[test]
fn full_cli_lifecycle_in_git_workspace() {
    let temp = tempdir().unwrap();
    let workspace = temp.path().join("repo");
    fs::create_dir_all(workspace.join("src")).unwrap();
    let db = temp.path().join("state").join("specs.sqlite");
    let report = temp.path().join("out").join("report.html");

    git(&workspace, &["init"]);
    git(&workspace, &["config", "user.name", "Stack Spec Test"]);
    git(&workspace, &["config", "user.email", "test@example.com"]);
    fs::write(workspace.join("src/lib.rs"), "pub fn add(a: i32, b: i32) -> i32 { a + b }\n")
        .unwrap();
    git(&workspace, &["add", "src/lib.rs"]);
    git(
        &workspace,
        &[
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "-m",
            "base",
        ],
    );

    // 1. init
    let init_out = run_ok(
        &workspace,
        &db,
        &[
            "init",
            "--id",
            "spec-e2e",
            "--title",
            "Search upgrade",
            "--goal",
            "Use FTS5 for fast ranked search",
            "--status",
            "active",
            "--allow",
            "src/**",
            "--modify",
            "src/**",
            "--forbid",
            "secrets/**",
            "--kb",
            "kb://arch/spec",
            "--symbol",
            "Store::open",
            "--guard",
            "unwanted:Never hard-delete history",
            "--ac",
            "AC-1:Core check passes",
            "--ac-cmd",
            "AC-1:test -f src/lib.rs",
            "--ac-watch",
            "AC-1:src/lib.rs",
        ],
    );
    approve_as_person(&workspace, &db, "spec-e2e");
    assert!(init_out.contains("@spec spec-e2e [active]"));
    assert!(init_out.contains("@guard"));
    assert!(init_out.contains("@ac AC-1"));

    // 2. guardrails
    let guard_out = run_ok(&workspace, &db, &["guardrails", "src/lib.rs"]);
    assert!(guard_out.contains("@spec spec-e2e"));
    assert!(guard_out.contains("@guard"));
    assert!(guard_out.contains("Never hard-delete history"));

    // 3. baseline verification
    let baseline = run_cli(
        &workspace,
        &db,
        &[
            "verify",
            "--spec",
            "spec-e2e",
            "--ac",
            "AC-1",
            "--phase",
            "baseline",
            "--watch",
            "src/lib.rs",
            "--cmd",
            "test -f src/lib.rs",
        ],
    );
    assert!(baseline.status.success(), "baseline verify failed: {}", stderr(&baseline));
    assert!(stdout(&baseline).contains("phase=baseline"));

    // 4. dead-end
    let dead_out = run_ok(
        &workspace,
        &db,
        &[
            "dead-end",
            "--spec",
            "spec-e2e",
            "--hypothesis",
            "SQL LIKE search",
            "--signal",
            "Slow scan",
            "--constraint",
            "Use FTS5",
            "--glob",
            "src/**",
        ],
    );
    assert!(dead_out.starts_with("@dead "));

    // 5. decisions + supersession
    let old_decision = run_ok(
        &workspace,
        &db,
        &[
            "--json",
            "decide",
            "--spec",
            "spec-e2e",
            "--title",
            "Use SQLite FTS5",
            "--rationale",
            "Fast bundled ranking",
            "--reject",
            "SQL LIKE",
            "--kb",
            "kb://sqlite",
        ],
    );
    let old_value: Value = serde_json::from_str(&old_decision).unwrap();
    let old_id = old_value["id"].as_str().unwrap().to_string();

    let new_decision = run_ok(
        &workspace,
        &db,
        &[
            "decide",
            "--spec",
            "spec-e2e",
            "--title",
            "Use SQLite FTS5 porter stemmer",
            "--rationale",
            "Fast bundled ranking with stemming",
            "--reject",
            "SQL LIKE",
            "--kb",
            "kb://sqlite",
            "--supersedes",
            &old_id,
        ],
    );
    assert!(new_decision.contains("porter"));

    // 6. edit then after verification
    fs::write(
        workspace.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n// fts5\n",
    )
    .unwrap();
    let after = run_cli(
        &workspace,
        &db,
        &[
            "verify",
            "--spec",
            "spec-e2e",
            "--ac",
            "AC-1",
            "--phase",
            "after",
            "--watch",
            "src/lib.rs",
            "--cmd",
            "test -f src/lib.rs",
        ],
    );
    assert!(after.status.success(), "after verify failed: {}", stderr(&after));
    assert!(stdout(&after).contains("passed=true"));
    assert!(
        stdout(&after).contains("regression=still_passing"),
        "expected still_passing regression, got: {}",
        stdout(&after)
    );

    // 7. mutate watched file -> stale, then re-verify -> clean audit
    fs::write(
        workspace.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n// fts5 + cache\n",
    )
    .unwrap();
    let stale_audit = audit_fails(&workspace, &db, &["audit", "spec-e2e"]);
    assert!(
        stale_audit.contains("@exception stale") && stale_audit.contains("stale"),
        "expected stale exception, got: {stale_audit}"
    );

    let reverify = run_cli(
        &workspace,
        &db,
        &[
            "verify",
            "--spec",
            "spec-e2e",
            "--ac",
            "AC-1",
            "--phase",
            "after",
            "--watch",
            "src/lib.rs",
            "--cmd",
            "test -f src/lib.rs",
        ],
    );
    assert!(reverify.status.success(), "reverify failed: {}", stderr(&reverify));
    assert!(stdout(&reverify).contains("passed=true"));

    let audit_text = run_ok(&workspace, &db, &["audit", "spec-e2e"]);
    assert!(
        audit_text.contains("exceptions=0"),
        "expected clean audit, got: {audit_text}"
    );
    assert!(audit_text.contains("pass_rate=100.00"), "{audit_text}");
    assert!(audit_text.contains("ac_coverage=100.00"), "{audit_text}");
    assert!(
        audit_text.contains("scope_adherence=100.00"),
        "{audit_text}"
    );

    let audit_json = run_ok(&workspace, &db, &["--json", "audit", "spec-e2e"]);
    let audit_value: Value = serde_json::from_str(&audit_json).unwrap();
    assert_eq!(audit_value["verdict"], "PASS");
    assert_eq!(audit_value["ac_coverage_pct"], 100.0);
    assert_eq!(audit_value["scope_adherence_pct"], 100.0);

    // 8. render HTML to file
    let out_arg = report.to_str().unwrap();
    let render_out = run_ok(
        &workspace,
        &db,
        &["render", "spec-e2e", "--html", "--out", out_arg],
    );
    assert!(render_out.contains("spec-e2e"));
    assert!(report.exists());
    let html = fs::read_to_string(&report).unwrap();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("Audit Card"));
    assert!(html.contains("Evidence Matrix"));
    assert!(html.contains("<svg"));

    // 9. close (and reject duplicate close)
    let close_out = run_ok(
        &workspace,
        &db,
        &["close", "spec-e2e", "--summary", "MVP verified"],
    );
    assert!(close_out.contains("@close spec-e2e completed=true"));
    let dup_close = run_cli(
        &workspace,
        &db,
        &["close", "spec-e2e", "--summary", "dup"],
    );
    assert!(
        !dup_close.status.success(),
        "second close should fail, got: {}",
        stdout(&dup_close)
    );

    // 10. promote to local-kb markdown
    let promoted = run_ok(&workspace, &db, &["promote", "spec-e2e"]);
    assert!(promoted.contains("## #decision"));
    assert!(promoted.contains("## #rejected-options"));
    assert!(promoted.contains("## #invariants"));
    assert!(promoted.contains("kb://arch/spec"));
    assert!(promoted.contains("Store::open"));

    // 11. why
    let why_out = run_ok(
        &workspace,
        &db,
        &["why", "FTS5", "--spec", "spec-e2e"],
    );
    assert!(
        why_out.contains("Use SQLite FTS5"),
        "expected FTS5 decision seed, got: {why_out}"
    );

    // 12. history includes active and invalidated superseded decisions
    let history_out = run_ok(&workspace, &db, &["history", "spec-e2e"]);
    assert!(history_out.contains("[active]"), "{history_out}");
    assert!(history_out.contains("[invalidated@"), "{history_out}");
    assert!(history_out.contains("Use SQLite FTS5 porter stemmer"));
    assert!(history_out.contains(&old_id));

    let history_json = run_ok(&workspace, &db, &["--json", "history", "spec-e2e"]);
    let history_value: Value = serde_json::from_str(&history_json).unwrap();
    let decisions = history_value["decisions"].as_array().unwrap();
    let old_decision_row = decisions
        .iter()
        .find(|row| row["id"] == old_id.as_str())
        .expect("old decision should appear in history");
    assert!(
        !old_decision_row["t_invalid"].is_null(),
        "old decision must be invalidated: {old_decision_row}"
    );
    let new_decision_row = decisions
        .iter()
        .find(|row| row["title"] == "Use SQLite FTS5 porter stemmer")
        .expect("new decision should appear in history");
    assert!(
        new_decision_row["t_invalid"].is_null(),
        "new decision must remain active: {new_decision_row}"
    );

    // 13. bench
    let bench_out = run_ok(&workspace, &db, &["bench"]);
    assert!(bench_out.contains("savings:"), "{bench_out}");
}

#[test]
fn mcp_stdio_subprocess_round_trip() {
    let temp = tempdir().unwrap();
    let db = temp.path().join("mcp.sqlite");

    let mut child = Command::new(BIN)
        .arg("--db")
        .arg(&db)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn stack-spec mcp");

    let requests = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "spec_init",
                "arguments": {
                    "title": "Search",
                    "goal": "Find things",
                    "id": "spec-mcp",
                    "status": "active",
                    "allow": ["src/**"],
                    "modify": ["src/**"],
                    "forbid": ["secrets/**"],
                    "kb_refs": ["kb://arch/spec"],
                    "symbol_refs": ["Store::open"],
                    "guards": ["unwanted:Never hard-delete history"],
                    "acs": ["AC-1:Core check passes"]
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "spec_guardrails",
                "arguments": {"spec_id": "spec-mcp", "paths": ["src/lib.rs"]}
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "spec_record_decision",
                "arguments": {
                    "spec_id": "spec-mcp",
                    "title": "Use SQLite FTS5",
                    "rationale": "Fast bundled ranking",
                    "alternatives_rejected": ["SQL LIKE"],
                    "kb_refs": ["kb://sqlite"]
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "spec_record_dead_end",
                "arguments": {
                    "spec_id": "spec-mcp",
                    "hypothesis": "SQL LIKE search",
                    "failure_signal": "Slow scan",
                    "constraint_discovered": "Use FTS5",
                    "scope_globs": ["src/**"]
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "spec_trace",
                "arguments": {"spec_id": "spec-mcp"}
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "spec_why",
                "arguments": {"query": "FTS5", "spec_id": "spec-mcp"}
            }
        }),
    ];

    let mut stdin = child.stdin.take().expect("stdin piped");
    let stdout = child.stdout.take().expect("stdout piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");
    let mut reader = BufReader::new(stdout);

    let read_response = |reader: &mut BufReader<std::process::ChildStdout>| -> Value {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .expect("failed to read mcp response");
        assert!(read > 0, "mcp closed stdout before responding");
        serde_json::from_str(line.trim()).expect("response must be JSON")
    };

    // Read the initialize response live, before stdin is closed, proving the
    // server flushes responses instead of buffering until EOF.
    writeln!(stdin, "{}", requests[0]).unwrap();
    stdin.flush().unwrap();
    let init_response = read_response(&mut reader);
    assert_eq!(init_response["id"], json!(1));
    assert_eq!(init_response["result"]["serverInfo"]["name"], "stack-spec");

    // Send the notification, tools/list, and the first tools/call, then read
    // the tools/list and tools/call responses live as well.
    for request in &requests[1..4] {
        writeln!(stdin, "{request}").unwrap();
    }
    stdin.flush().unwrap();
    let list_response = read_response(&mut reader);
    assert_eq!(list_response["id"], json!(2));
    let first_call_response = read_response(&mut reader);
    assert_eq!(first_call_response["id"], json!(10));
    assert_eq!(first_call_response["result"]["isError"], json!(false));

    let mut responses = vec![init_response, list_response, first_call_response];

    for request in &requests[4..] {
        writeln!(stdin, "{request}").unwrap();
    }
    stdin.flush().unwrap();
    drop(stdin);

    let mut response_text = String::new();
    reader
        .read_to_string(&mut response_text)
        .expect("failed to read remaining mcp responses");
    let status = child.wait().expect("failed to wait for mcp");
    let mut stderr_text = String::new();
    stderr_pipe
        .read_to_string(&mut stderr_text)
        .expect("failed to read mcp stderr");
    assert!(
        status.success(),
        "mcp exited with {status:?}: {stderr_text}"
    );

    responses.extend(
        response_text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("response must be JSON")),
    );

    // The notification must not produce a response.
    assert_eq!(responses.len(), 8, "unexpected responses: {responses:?}");

    let ids: Vec<i64> = responses
        .iter()
        .map(|response| response["id"].as_i64().expect("numeric id"))
        .collect();
    assert_eq!(ids, vec![1, 2, 10, 11, 12, 13, 14, 15]);

    let init_result = &responses[0]["result"];
    assert_eq!(init_result["serverInfo"]["name"], "stack-spec");

    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "spec_find",
            "spec_put",
            "spec_show",
            "spec_init",
            "spec_guardrails",
            "spec_record_decision",
            "spec_record_dead_end",
            "spec_trace",
            "spec_why",
            "spec_verify",
            "spec_audit",
            "spec_close"
        ]
    );

    for (index, response) in responses[2..].iter().enumerate() {
        assert_eq!(response["id"], json!(10 + index as i64));
        assert_eq!(
            response["result"]["isError"],
            json!(false),
            "tool call failed: {response}"
        );
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(!text.is_empty());
    }
    let guard_text = responses[3]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(guard_text.contains("Never hard-delete history"));
}
