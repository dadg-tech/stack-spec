//! Exceptions-first audit card and atomic spec close.

use crate::db::Store;
use crate::error::{Result, SpecError};
use crate::ir::sanitize;
use crate::model::{Check, CheckExecutor, CheckPhase, Completion, Spec};
use crate::task;
use crate::verify::approval::{is_approved, is_manual, is_trusted_contract};
use crate::verify::digest::refresh_staleness;
use crate::verify::git::{GitReport, inspect_git};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditExceptionKind {
    /// The task description still has gaps.
    Incomplete,
    Unapproved,
    Fail,
    Stale,
    Unproven,
    OutOfScope,
}

impl AuditExceptionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Incomplete => "incomplete",
            Self::Unapproved => "unapproved",
            Self::Fail => "fail",
            Self::Stale => "stale",
            Self::Unproven => "unproven",
            Self::OutOfScope => "out_of_scope",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditException {
    pub kind: AuditExceptionKind,
    pub ac_id: Option<String>,
    pub ac_code: Option<String>,
    pub check_id: Option<String>,
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AuditVerdict {
    Pass,
    Fail,
}

impl AuditVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditCard {
    pub spec_id: String,
    pub verdict: AuditVerdict,
    pub exceptions: Vec<AuditException>,
    /// Weak evidence worth a look; does not affect the verdict.
    pub warnings: Vec<String>,
    pub pass_rate: f64,
    pub ac_coverage_pct: f64,
    pub scope_adherence_pct: Option<f64>,
    pub git: GitReport,
    pub rendered: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CloseResult {
    pub completion: Completion,
    pub audit: AuditCard,
}

pub fn format_pct(value: f64) -> String {
    format!("{value:.2}")
}

fn is_non_baseline(check: &Check) -> bool {
    check.phase == CheckPhase::After || check.phase == CheckPhase::Review
}

fn has_valid_proof(checks: &[Check], ac_id: &str) -> bool {
    checks.iter().any(|check| {
        check.ac_id.as_deref() == Some(ac_id)
            && is_non_baseline(check)
            && check.passed
            && !check.stale
            && check.executor != CheckExecutor::AgentReported
    })
}

/// True when the criterion's check was seen failing before the work, which
/// shows that it can tell done from not done.
fn has_failing_baseline(checks: &[Check], ac_id: &str) -> bool {
    checks.iter().any(|check| {
        check.ac_id.as_deref() == Some(ac_id)
            && check.phase == CheckPhase::Baseline
            && !check.passed
            && check.executor.is_trusted()
    })
}

fn latest_for_ac<'a>(checks: &'a [Check], ac_id: &str) -> Option<&'a Check> {
    let belongs = |check: &&Check| check.ac_id.as_deref() == Some(ac_id) && is_non_baseline(check);
    checks
        .iter()
        .rev()
        .find(|check| belongs(check) && check.executor.is_trusted())
        .or_else(|| checks.iter().rev().find(belongs))
}

/// Build an exceptions-first audit card for `spec_id` against `workspace`.
pub fn audit(
    store: &mut Store,
    spec_id: &str,
    workspace: &Path,
    base_ref: Option<&str>,
) -> Result<AuditCard> {
    let spec = store.get_spec(spec_id)?;
    refresh_staleness(store, spec_id, workspace)?;

    let acs = store.list_active_acs(spec_id)?;
    let checks = store.list_checks(spec_id)?;
    let git = inspect_git(workspace, &spec, base_ref.or(spec.base_sha.as_deref()))?;

    let active_ids: Vec<&str> = acs.iter().map(|ac| ac.id.as_str()).collect();

    let mut fails: Vec<AuditException> = Vec::new();
    let mut stales: Vec<AuditException> = Vec::new();
    let mut unproven: Vec<AuditException> = Vec::new();
    let mut out_of_scope: Vec<AuditException> = Vec::new();

    let mut warnings: Vec<String> = Vec::new();
    if git.available && git.head_sha.is_some() {
        match (&spec.base_sha, base_ref) {
            (None, None) => warnings.push(
                "no base commit recorded, so committed changes were not checked for scope; pass --base"
                    .to_string(),
            ),
            (Some(recorded), Some(_)) if git.base_sha.as_ref() != Some(recorded) => {
                warnings.push(format!(
                    "scope checked against an overridden base; the spec recorded {recorded}"
                ));
            }
            _ => {}
        }
    }
    let unapproved = if is_trusted_contract(&spec, &acs)? {
        if !is_approved(&spec, &acs)? {
            warnings.push("unapproved: no person reviewed the test commands".to_string());
        }
        None
    } else {
        let message = if spec.approved_digest.is_some() {
            "contract changed after approval; a person must run `stack-spec approve` again"
        } else {
            "contract not approved; a person must run `stack-spec approve`"
        };
        Some(AuditException {
            kind: AuditExceptionKind::Unapproved,
            ac_id: None,
            ac_code: None,
            check_id: None,
            path: None,
            message: message.to_string(),
        })
    };

    let mut evaluated: Vec<Check> = Vec::new();
    let mut proven_acs = 0usize;

    for ac in &acs {
        let latest = latest_for_ac(&checks, &ac.id);
        let proven = has_valid_proof(&checks, &ac.id);
        if proven {
            proven_acs += 1;
            if !has_failing_baseline(&checks, &ac.id) {
                warnings.push(format!(
                    "{} was never seen failing, so its check may not exercise the change",
                    sanitize(&ac.code)
                ));
            }
        }
        if let Some(check) = latest {
            evaluated.push(check.clone());
            if check.stale {
                stales.push(AuditException {
                    kind: AuditExceptionKind::Stale,
                    ac_id: Some(ac.id.clone()),
                    ac_code: Some(ac.code.clone()),
                    check_id: Some(check.id.clone()),
                    path: None,
                    message: format!(
                        "{} latest check {} is stale: {}",
                        sanitize(&ac.code),
                        sanitize(&check.id),
                        sanitize(&check.command)
                    ),
                });
            } else if !check.passed {
                fails.push(AuditException {
                    kind: AuditExceptionKind::Fail,
                    ac_id: Some(ac.id.clone()),
                    ac_code: Some(ac.code.clone()),
                    check_id: Some(check.id.clone()),
                    path: None,
                    message: format!(
                        "{} check {} failed (exit {}): {}",
                        sanitize(&ac.code),
                        sanitize(&check.id),
                        check.exit_code,
                        sanitize(&check.command)
                    ),
                });
            }
        }
        // A failing or stale latest check already has its own exception; only
        // otherwise-unexplained missing proof is reported as unproven.
        let already_classified = latest
            .map(|check| check.stale || !check.passed)
            .unwrap_or(false);
        if !already_classified && !proven && is_manual(&spec, ac) {
            warnings.push(format!("{} is checked by hand and has no proof", sanitize(&ac.code)));
        } else if !already_classified && !proven {
            unproven.push(AuditException {
                kind: AuditExceptionKind::Unproven,
                ac_id: Some(ac.id.clone()),
                ac_code: Some(ac.code.clone()),
                check_id: None,
                path: None,
                message: format!(
                    "{} has no passing non-stale harness/ci check",
                    sanitize(&ac.code)
                ),
            });
        }
    }

    // Standalone checks: latest trusted non-baseline per command. Commands
    // proven only by agent-reported checks are excluded from the pass_rate
    // denominator because they are not trusted evidence.
    let mut standalone_latest: Vec<Check> = Vec::new();
    for check in checks.iter() {
        if !is_non_baseline(check) || !check.executor.is_trusted() {
            continue;
        }
        let linked_active = check
            .ac_id
            .as_deref()
            .map(|id| active_ids.contains(&id))
            .unwrap_or(false);
        if linked_active {
            continue;
        }
        if let Some(existing) = standalone_latest
            .iter_mut()
            .find(|item| item.command == check.command)
        {
            *existing = check.clone();
        } else {
            standalone_latest.push(check.clone());
        }
    }
    // Only the latest standalone check per command contributes to metrics and
    // exceptions.
    for check in &standalone_latest {
        evaluated.push(check.clone());
        if check.stale {
            stales.push(AuditException {
                kind: AuditExceptionKind::Stale,
                ac_id: None,
                ac_code: None,
                check_id: Some(check.id.clone()),
                path: None,
                message: format!(
                    "standalone check {} is stale: {}",
                    sanitize(&check.id),
                    sanitize(&check.command)
                ),
            });
        } else if !check.passed {
            fails.push(AuditException {
                kind: AuditExceptionKind::Fail,
                ac_id: None,
                ac_code: None,
                check_id: Some(check.id.clone()),
                path: None,
                message: format!(
                    "standalone check {} failed (exit {}): {}",
                    sanitize(&check.id),
                    check.exit_code,
                    sanitize(&check.command)
                ),
            });
        }
    }

    for file in &git.out_of_scope_files {
        out_of_scope.push(AuditException {
            kind: AuditExceptionKind::OutOfScope,
            ac_id: None,
            ac_code: None,
            check_id: None,
            path: Some(file.clone()),
            message: format!("changed file outside scope: {}", sanitize(file)),
        });
    }

    let mut exceptions: Vec<AuditException> = task::gaps(&spec, &acs)
        .into_iter()
        .map(|message| AuditException {
            kind: AuditExceptionKind::Incomplete,
            ac_id: None,
            ac_code: None,
            check_id: None,
            path: None,
            message,
        })
        .collect();
    exceptions.extend(unapproved);
    exceptions.extend(fails);
    exceptions.extend(stales);
    exceptions.extend(unproven);
    exceptions.extend(out_of_scope);

    let pass_rate = if evaluated.is_empty() {
        if acs.is_empty() { 100.0 } else { 0.0 }
    } else {
        let passing = evaluated
            .iter()
            .filter(|check| {
                check.passed && !check.stale && check.executor != CheckExecutor::AgentReported
            })
            .count();
        (passing as f64 / evaluated.len() as f64) * 100.0
    };

    let ac_coverage_pct = if acs.is_empty() {
        100.0
    } else {
        (proven_acs as f64 / acs.len() as f64) * 100.0
    };

    let verdict = if exceptions.is_empty() {
        AuditVerdict::Pass
    } else {
        AuditVerdict::Fail
    };
    let scope_adherence_pct = git.scope_adherence_pct;
    let rendered = render_audit_card(
        &spec,
        &exceptions,
        &warnings,
        pass_rate,
        ac_coverage_pct,
        scope_adherence_pct,
        &git,
    );

    Ok(AuditCard {
        spec_id: spec_id.to_string(),
        verdict,
        exceptions,
        warnings,
        pass_rate,
        ac_coverage_pct,
        scope_adherence_pct,
        git,
        rendered,
    })
}

fn render_audit_card(
    spec: &Spec,
    exceptions: &[AuditException],
    warnings: &[String],
    pass_rate: f64,
    ac_coverage_pct: f64,
    scope_adherence_pct: Option<f64>,
    git: &GitReport,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "@audit {} exceptions={} pass_rate={} ac_coverage={} scope_adherence={}",
        sanitize(&spec.id),
        exceptions.len(),
        format_pct(pass_rate),
        format_pct(ac_coverage_pct),
        scope_adherence_pct
            .map(format_pct)
            .unwrap_or_else(|| "n/a".to_string())
    ));
    for exception in exceptions {
        let target = if let Some(path) = &exception.path {
            sanitize(path)
        } else if let Some(code) = &exception.ac_code {
            sanitize(code)
        } else {
            "-".to_string()
        };
        lines.push(format!(
            "@exception {} {} | {}",
            exception.kind.as_str(),
            target,
            sanitize(&exception.message)
        ));
    }
    for warning in warnings {
        lines.push(format!("@warning {warning}"));
    }
    lines.push(format!(
        "@metrics pass_rate={} ac_coverage={} scope_adherence={}",
        format_pct(pass_rate),
        format_pct(ac_coverage_pct),
        scope_adherence_pct
            .map(format_pct)
            .unwrap_or_else(|| "n/a".to_string())
    ));
    if git.available {
        lines.push(format!(
            "@git available=true base={} head={} changed={} out_of_scope={} diffstat={}",
            git.base_sha.as_deref().unwrap_or("-"),
            git.head_sha.as_deref().unwrap_or("-"),
            git.changed_files.len(),
            git.out_of_scope_files.len(),
            git.diffstat.as_deref().map(sanitize).unwrap_or_else(|| "-".to_string())
        ));
    } else {
        lines.push("@git available=false".to_string());
    }
    lines.join("\n")
}

/// Compute the audit card and atomically record a completion while marking
/// the spec as `Closed` inside a single `BEGIN IMMEDIATE` transaction. A
/// failing audit blocks the close unless `force` is set, and a forced close is
/// recorded as such.
pub fn close(
    store: &mut Store,
    spec_id: &str,
    workspace: &Path,
    summary: &str,
    base_ref: Option<&str>,
    force: bool,
) -> Result<CloseResult> {
    let audit_card = audit(store, spec_id, workspace, base_ref)?;
    let failed = audit_card.verdict == AuditVerdict::Fail;
    if failed && !force {
        return Err(SpecError::InvalidInput(format!(
            "audit failed, spec {spec_id} stays open (--force records a forced close)\n{}",
            audit_card.rendered
        )));
    }
    let mut completion = Completion::new(
        spec_id,
        summary,
        audit_card.pass_rate,
        audit_card.ac_coverage_pct,
    );
    completion.forced = failed;
    completion.base_sha = audit_card.git.base_sha.clone();
    completion.head_sha = audit_card.git.head_sha.clone();
    completion.scope_adherence_pct = audit_card.scope_adherence_pct;
    store.close_spec(&completion)?;
    Ok(CloseResult {
        completion,
        audit: audit_card,
    })
}

/// Render a close result as compact text.
pub fn render_close_text(result: &CloseResult) -> String {
    format!(
        "{}\n@close {} completed=true summary=\"{}\" pass_rate={} ac_coverage={} scope_adherence={}{}",
        result.audit.rendered,
        sanitize(&result.completion.spec_id),
        sanitize(&result.completion.summary),
        format_pct(result.completion.pass_rate),
        format_pct(result.completion.ac_coverage_pct),
        result
            .completion
            .scope_adherence_pct
            .map(format_pct)
            .unwrap_or_else(|| "n/a".to_string()),
        if result.completion.forced {
            " forced=true"
        } else {
            ""
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AcStatus, AcceptanceCriterion, Check, CheckExecutor, CheckPhase, Spec, SpecStatus,
    };
    use crate::verify::approval::contract_digest;
    use std::fs;
    use std::process::Command as ProcessCommand;
    use tempfile::tempdir;

    fn add_ac(store: &mut Store, spec_id: &str, code: &str) -> AcceptanceCriterion {
        let ac = AcceptanceCriterion::new(spec_id, code, "desc", None);
        store.add_ac(&ac).unwrap();
        ac
    }

    /// Approve the spec as stored, skipping contract validation so tests can
    /// use criteria without commands.
    fn approve_as_is(store: &mut Store, spec_id: &str) {
        let spec = store.get_spec(spec_id).unwrap();
        let acs = store.list_active_acs(spec_id).unwrap();
        let digest = contract_digest(&spec, &acs).unwrap();
        store.approve_contract(spec_id, &acs, &digest, None).unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn add_check(
        store: &mut Store,
        spec_id: &str,
        ac_id: Option<&str>,
        phase: CheckPhase,
        passed: bool,
        executor: CheckExecutor,
        watched: &[&str],
        digest: &str,
    ) -> Check {
        let mut check = Check::new(spec_id, phase, "cmd", if passed { 0 } else { 1 }, passed, 1, digest);
        check.ac_id = ac_id.map(str::to_string);
        check.executor = executor;
        check.watched_paths = watched.iter().map(|p| (*p).to_string()).collect();
        store.record_check(&check).unwrap();
        check
    }

    #[test]
    fn audit_orders_exceptions_and_computes_metrics() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        // Make a real repo so out-of-scope files are reported.
        let git = |args: &[&str]| {
            let out = ProcessCommand::new("git")
                .arg("-C")
                .arg(workspace)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {:?} failed", args);
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@example.com"]);
        git(&["config", "user.name", "T"]);
        git(&["config", "commit.gpgsign", "false"]);
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::write(workspace.join("src").join("a.rs"), b"a").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        fs::write(workspace.join("watched.txt"), b"v1").unwrap();
        fs::write(workspace.join("vendor-bad.rs"), b"bad").unwrap();

        let mut store = Store::open_in_memory().unwrap();
        let mut spec = Spec::new("Audit", "Metrics");
        spec.id = "spec-audit".to_string();
        spec.status = SpecStatus::Active;
        spec.scope_allow = vec!["src/**".to_string(), "watched.txt".to_string()];
        store.create_spec(&spec).unwrap();
        let spec_id = spec.id.clone();

        let ac_fail = add_ac(&mut store, &spec_id, "AC-1");
        let ac_stale = add_ac(&mut store, &spec_id, "AC-2");
        let ac_unproven = add_ac(&mut store, &spec_id, "AC-3");
        let ac_pass = add_ac(&mut store, &spec_id, "AC-4");

        add_check(&mut store, &spec_id, Some(&ac_fail.id), CheckPhase::After, false, CheckExecutor::Harness, &[], "");
        let digest = crate::verify::compute_input_digest(workspace, &["watched.txt".to_string()]).unwrap();
        add_check(
            &mut store,
            &spec_id,
            Some(&ac_stale.id),
            CheckPhase::After,
            true,
            CheckExecutor::Harness,
            &["watched.txt"],
            &digest,
        );
        // Agent-reported only must be unproven.
        add_check(
            &mut store,
            &spec_id,
            Some(&ac_unproven.id),
            CheckPhase::After,
            true,
            CheckExecutor::AgentReported,
            &[],
            "",
        );
        add_check(
            &mut store,
            &spec_id,
            Some(&ac_pass.id),
            CheckPhase::After,
            true,
            CheckExecutor::Ci,
            &[],
            "",
        );
        store.update_ac_status(&ac_pass.id, AcStatus::Passing).unwrap();

        // Mutate watched file so AC-2 goes stale during audit refresh.
        fs::write(workspace.join("watched.txt"), b"v2").unwrap();

        approve_as_is(&mut store, &spec_id);
        let card = audit(&mut store, &spec_id, workspace, None).unwrap();
        let kinds: Vec<AuditExceptionKind> = card.exceptions.iter().map(|e| e.kind).collect();
        // Strict exceptions-first ordering: fail, stale, unproven, out_of_scope.
        assert_eq!(
            kinds,
            vec![
                AuditExceptionKind::Fail,
                AuditExceptionKind::Stale,
                AuditExceptionKind::Unproven,
                AuditExceptionKind::OutOfScope,
            ]
        );
        assert!(card.exceptions.iter().any(|e| e.ac_code.as_deref() == Some("AC-3")));
        assert_eq!(card.pass_rate, 25.0);
        assert_eq!(card.ac_coverage_pct, 25.0);
        assert_eq!(card.scope_adherence_pct, Some(50.0));

        // Rendered card puts exceptions before metrics.
        let rendered = &card.rendered;
        let fail_pos = rendered.find("@exception fail").unwrap();
        let stale_pos = rendered.find("@exception stale").unwrap();
        let unproven_pos = rendered.find("@exception unproven").unwrap();
        let scope_pos = rendered.find("@exception out_of_scope").unwrap();
        let metrics_pos = rendered.find("@metrics").unwrap();
        assert!(fail_pos < stale_pos && stale_pos < unproven_pos);
        assert!(unproven_pos < scope_pos && scope_pos < metrics_pos);
    }

    #[test]
    fn audit_reports_unapproved_spec_and_agent_reported_as_unproven() {
        let dir = tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Empty", "Nothing");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        let card = audit(&mut store, &spec_id, dir.path(), None).unwrap();
        // A spec without criteria can't be approved, so it can't pass.
        assert_eq!(card.verdict, AuditVerdict::Fail);
        assert_eq!(card.exceptions.len(), 1);
        assert_eq!(card.exceptions[0].kind, AuditExceptionKind::Unapproved);
        assert_eq!(card.scope_adherence_pct, None);

        // AC with only agent-reported pass -> unproven, 0 pass rate.
        let ac = add_ac(&mut store, &spec_id, "AC-1");
        add_check(
            &mut store,
            &spec_id,
            Some(&ac.id),
            CheckPhase::After,
            true,
            CheckExecutor::AgentReported,
            &[],
            "",
        );
        let card = audit(&mut store, &spec_id, dir.path(), None).unwrap();
        assert!(card
            .exceptions
            .iter()
            .any(|e| e.kind == AuditExceptionKind::Unproven));
        assert_eq!(card.pass_rate, 0.0);
        assert_eq!(card.ac_coverage_pct, 0.0);
    }

    #[test]
    fn standalone_agent_reported_only_cannot_produce_pass_with_zero_pass_rate() {
        let dir = tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Standalone", "Agent only");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();

        // Standalone agent-reported pass only: not trusted evidence, so it is
        // excluded from the pass_rate denominator and the card stays PASS.
        approve_as_is(&mut store, &spec_id);
        add_check(
            &mut store,
            &spec_id,
            None,
            CheckPhase::After,
            true,
            CheckExecutor::AgentReported,
            &[],
            "",
        );
        let card = audit(&mut store, &spec_id, dir.path(), None).unwrap();
        assert!(card.exceptions.is_empty());
        assert_eq!(card.verdict, AuditVerdict::Pass);
        assert_eq!(card.pass_rate, 100.0);

        // An AC proven only by agent-reported evidence is UNPROVEN: FAIL
        // verdict with a 0% pass rate.
        let ac = add_ac(&mut store, &spec_id, "AC-1");
        add_check(
            &mut store,
            &spec_id,
            Some(&ac.id),
            CheckPhase::After,
            true,
            CheckExecutor::AgentReported,
            &[],
            "",
        );
        let card = audit(&mut store, &spec_id, dir.path(), None).unwrap();
        assert!(card.exceptions.iter().any(|e| e.kind == AuditExceptionKind::Unproven));
        assert_eq!(card.verdict, AuditVerdict::Fail);
        assert_eq!(card.pass_rate, 0.0);
    }

    #[test]
    fn close_writes_completion_and_marks_spec_closed() {
        let dir = tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let mut spec = Spec::new("Close", "Finish");
        spec.id = "spec-close".to_string();
        spec.status = SpecStatus::Active;
        store.create_spec(&spec).unwrap();
        let ac = add_ac(&mut store, &spec.id, "AC-1");
        add_check(
            &mut store,
            &spec.id,
            Some(&ac.id),
            CheckPhase::After,
            true,
            CheckExecutor::Harness,
            &[],
            "",
        );

        // The gate holds until the contract is approved.
        assert!(close(&mut store, &spec.id, dir.path(), "done", None, false).is_err());
        assert_eq!(store.get_spec(&spec.id).unwrap().status, SpecStatus::Active);
        assert!(store.list_completions(&spec.id).unwrap().is_empty());
        approve_as_is(&mut store, &spec.id);

        let result = close(&mut store, &spec.id, dir.path(), "done", None, false).unwrap();
        assert!(!result.completion.forced);
        // Passing without ever failing is allowed but pointed out.
        assert_eq!(result.audit.warnings.len(), 1);
        assert_eq!(result.completion.summary, "done");
        assert_eq!(result.completion.pass_rate, 100.0);
        assert_eq!(result.completion.ac_coverage_pct, 100.0);
        assert_eq!(
            store.get_spec(&spec.id).unwrap().status,
            SpecStatus::Closed
        );
        let completions = store.list_completions(&spec.id).unwrap();
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].id, result.completion.id);

        // Closing a missing spec fails and inserts no completion.
        let ghost = Completion::new("missing-spec", "nope", 100.0, 100.0);
        assert!(store.close_spec(&ghost).is_err());
        assert!(store.list_completions("missing-spec").unwrap().is_empty());
    }

    #[test]
    fn audit_agent_reported_pass_does_not_mask_failing_harness_check() {
        let dir = tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let mut spec = Spec::new("Mask", "Trusted evidence first");
        spec.status = SpecStatus::Active;
        store.create_spec(&spec).unwrap();
        let ac = add_ac(&mut store, &spec.id, "AC-1");

        let mut failing = Check::new(&spec.id, CheckPhase::After, "cargo test", 1, false, 1, "d");
        failing.ac_id = Some(ac.id.clone());
        failing.executor = CheckExecutor::Harness;
        failing.timestamp = 100;
        store.record_check(&failing).unwrap();

        let mut agent_pass =
            Check::new(&spec.id, CheckPhase::After, "cargo test", 0, true, 1, "d");
        agent_pass.ac_id = Some(ac.id.clone());
        agent_pass.executor = CheckExecutor::AgentReported;
        agent_pass.timestamp = 200;
        store.record_check(&agent_pass).unwrap();

        // Standalone failing check also masked by a newer agent pass.
        let mut standalone_fail =
            Check::new(&spec.id, CheckPhase::After, "cargo clippy", 1, false, 1, "d");
        standalone_fail.executor = CheckExecutor::Harness;
        standalone_fail.timestamp = 100;
        store.record_check(&standalone_fail).unwrap();
        let mut standalone_agent =
            Check::new(&spec.id, CheckPhase::After, "cargo clippy", 0, true, 1, "d");
        standalone_agent.executor = CheckExecutor::AgentReported;
        standalone_agent.timestamp = 200;
        store.record_check(&standalone_agent).unwrap();

        let card = audit(&mut store, &spec.id, dir.path(), None).unwrap();
        assert_eq!(
            card.exceptions
                .iter()
                .filter(|e| e.kind == AuditExceptionKind::Fail)
                .count(),
            2
        );
        assert!(card.exceptions.iter().any(|e| e.ac_code.as_deref() == Some("AC-1")));
        assert!(!card.exceptions.iter().any(|e| e.kind == AuditExceptionKind::Unproven));
        assert_eq!(card.pass_rate, 0.0);
    }

    #[test]
    fn close_rejects_already_closed_or_archived_spec_without_duplicate_completion() {
        let dir = tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let mut spec = Spec::new("CloseGuard", "Single close");
        spec.id = "spec-close-guard".to_string();
        spec.status = SpecStatus::Active;
        store.create_spec(&spec).unwrap();

        let first = close(&mut store, &spec.id, dir.path(), "done", None, true).unwrap();
        assert!(render_close_text(&first).ends_with("forced=true"));
        assert_eq!(store.list_completions(&spec.id).unwrap().len(), 1);
        assert!(store.list_completions(&spec.id).unwrap()[0].forced);

        let second = close(&mut store, &spec.id, dir.path(), "again", None, true);
        assert!(matches!(second, Err(crate::error::SpecError::InvalidInput(_))));
        let completions = store.list_completions(&spec.id).unwrap();
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].id, first.completion.id);

        let mut archived = Spec::new("Archived", "No close");
        archived.id = "spec-archived".to_string();
        archived.status = SpecStatus::Archived;
        store.create_spec(&archived).unwrap();
        let completion = Completion::new(&archived.id, "nope", 100.0, 100.0);
        let result = store.close_spec(&completion);
        assert!(matches!(result, Err(crate::error::SpecError::InvalidInput(_))));
        assert!(store.list_completions(&archived.id).unwrap().is_empty());
    }
}
