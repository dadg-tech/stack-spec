//! Verification command runner with digests, excerpts, and regression deltas.

use crate::db::Store;
use crate::error::{Result, SpecError};
use crate::model::{
    AcStatus, AcceptanceCriterion, Check, CheckExecutor, CheckPhase, now_unix,
};
use crate::verify::approval::is_trusted_contract;
use crate::verify::process::run_command;
use crate::verify::digest::{compute_input_digest, normalize_watched_paths};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

/// Long enough for a cold build plus tests.
pub const DEFAULT_TIMEOUT_SECS: u64 = 1800;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyRequest {
    pub spec_id: String,
    pub ac_ref: Option<String>,
    pub phase: CheckPhase,
    /// Defaults to the acceptance criterion's command.
    pub command: Option<String>,
    /// Defaults to the acceptance criterion's watched paths when empty.
    pub watched_paths: Vec<String>,
    /// Defaults to `harness` for a run of the approved contract and to
    /// `agent_reported` for anything else.
    pub executor: Option<CheckExecutor>,
    /// The command is killed and recorded as failed after this long.
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegressionDelta {
    NoBaseline,
    StillPassing,
    StillFailing,
    Fixed,
    Regression,
}

impl RegressionDelta {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoBaseline => "no_baseline",
            Self::StillPassing => "still_passing",
            Self::StillFailing => "still_failing",
            Self::Fixed => "fixed",
            Self::Regression => "regression",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyOutcome {
    pub check: Check,
    pub ac_id: Option<String>,
    pub ac_code: Option<String>,
    pub baseline_passed: Option<bool>,
    pub regression: RegressionDelta,
}

/// Render a verification outcome as one compact line.
pub fn render_verify_text(outcome: &VerifyOutcome) -> String {
    format!(
        "@verify {} {} phase={} passed={} exit={} duration_ms={} regression={} executor={}",
        outcome.check.id,
        outcome.ac_code.as_deref().unwrap_or("-"),
        outcome.check.phase,
        outcome.check.passed,
        outcome.check.exit_code,
        outcome.check.duration_ms,
        outcome.regression.as_str(),
        outcome.check.executor
    )
}

fn resolve_ac(
    store: &Store,
    spec_id: &str,
    ac_ref: Option<&str>,
) -> Result<Option<AcceptanceCriterion>> {
    let Some(reference) = ac_ref else {
        return Ok(None);
    };
    let active = store.list_active_acs(spec_id)?;
    active
        .into_iter()
        .find(|ac| ac.id == reference || ac.code == reference)
        .map(Some)
        .ok_or_else(|| {
            SpecError::NotFound(format!(
                "acceptance criterion {reference} in spec {spec_id}"
            ))
        })
}

fn same_watch_set(a: &Check, b: &Check) -> bool {
    match (
        normalize_watched_paths(&a.watched_paths),
        normalize_watched_paths(&b.watched_paths),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn compute_regression_delta(checks: &[Check], check: &Check) -> (Option<bool>, RegressionDelta) {
    let current_trusted = check.executor.is_trusted();
    let baseline = checks
        .iter()
        .rev()
        .find(|candidate| {
            candidate.id != check.id
                && candidate.phase == CheckPhase::Baseline
                && candidate.spec_id == check.spec_id
                && candidate.ac_id == check.ac_id
                && candidate.command == check.command
                && (!current_trusted || candidate.executor.is_trusted())
                && same_watch_set(candidate, check)
        });
    let Some(baseline) = baseline else {
        return (None, RegressionDelta::NoBaseline);
    };
    let delta = match (baseline.passed, check.passed) {
        (true, true) => RegressionDelta::StillPassing,
        (false, false) => RegressionDelta::StillFailing,
        (false, true) => RegressionDelta::Fixed,
        (true, false) => RegressionDelta::Regression,
    };
    (Some(baseline.passed), delta)
}

/// The outcome line, followed by the command's output when it failed.
pub fn render_verify_report(outcome: &VerifyOutcome) -> String {
    let mut text = render_verify_text(outcome);
    if !outcome.check.passed {
        for (name, excerpt) in [
            ("stdout", &outcome.check.stdout_excerpt),
            ("stderr", &outcome.check.stderr_excerpt),
        ] {
            if !excerpt.trim().is_empty() {
                text.push_str(&format!("\n--- {name}\n{}", excerpt.trim_end()));
            }
        }
    }
    text
}

/// Execute a verification command, record the resulting check, update AC
/// status where appropriate, and report the regression delta against the
/// latest matching baseline.
pub fn verify(
    store: &mut Store,
    workspace: &Path,
    request: &VerifyRequest,
) -> Result<VerifyOutcome> {
    // Validate the spec and AC reference before running anything.
    let spec = store.get_spec(&request.spec_id)?;
    let ac = resolve_ac(store, &request.spec_id, request.ac_ref.as_deref())?;
    let command = request
        .command
        .clone()
        .or_else(|| ac.as_ref().and_then(|ac| ac.verification_cmd.clone()))
        .ok_or_else(|| {
            SpecError::InvalidInput(
                "no command to run: pass --cmd or an --ac that has one".to_string(),
            )
        })?;
    let watched_paths = match &ac {
        Some(ac) if request.watched_paths.is_empty() => ac.watched_paths.clone(),
        _ => normalize_watched_paths(&request.watched_paths)?,
    };

    // Trust comes from running what a person approved, never from the caller.
    let runs_contract = match &ac {
        Some(ac) => {
            ac.verification_cmd.as_ref() == Some(&command)
                && ac.watched_paths == watched_paths
                && is_trusted_contract(&spec, &store.list_active_acs(&request.spec_id)?)?
        }
        None => false,
    };
    let executor = match request.executor {
        Some(executor) if executor.is_trusted() && !runs_contract => {
            return Err(SpecError::InvalidInput(format!(
                "executor {executor} needs an approved acceptance criterion run with its approved \
                 command and watched paths; approve the spec or drop --executor"
            )));
        }
        Some(executor) => executor,
        None if runs_contract => CheckExecutor::Harness,
        None => CheckExecutor::AgentReported,
    };

    let input_digest = compute_input_digest(workspace, &watched_paths)?;
    let run = run_command(&command, workspace, request.timeout)?;
    let stale = if watched_paths.is_empty() {
        false
    } else {
        compute_input_digest(workspace, &watched_paths)? != input_digest
    };

    let mut check = Check::new(
        &request.spec_id,
        request.phase,
        &command,
        run.exit_code,
        run.exit_code == 0,
        run.duration_ms,
        input_digest,
    );
    check.ac_id = ac.as_ref().map(|criterion| criterion.id.clone());
    check.watched_paths = watched_paths;
    check.executor = executor;
    check.stdout_excerpt = run.stdout_excerpt;
    check.stderr_excerpt = run.stderr_excerpt;
    check.stale = stale;
    check.timestamp = now_unix();

    let existing_checks = store.list_checks(&request.spec_id)?;
    let (baseline_passed, regression) = compute_regression_delta(&existing_checks, &check);

    let mut ac_status = None;
    if let Some(criterion) = &ac
        && matches!(request.phase, CheckPhase::After | CheckPhase::Review)
        && executor.is_trusted()
    {
        let status = if stale {
            AcStatus::Stale
        } else if check.passed {
            AcStatus::Passing
        } else {
            AcStatus::Failing
        };
        ac_status = Some((criterion.id.clone(), status));
    }

    store.record_check_and_update_ac(
        &check,
        ac_status
            .as_ref()
            .map(|(id, status)| (id.as_str(), *status)),
    )?;

    let mut ac_id = None;
    let mut ac_code = None;
    if let Some(criterion) = ac {
        ac_id = Some(criterion.id.clone());
        ac_code = Some(criterion.code.clone());
    }

    Ok(VerifyOutcome {
        check,
        ac_id,
        ac_code,
        baseline_passed,
        regression,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AcStatus, AcceptanceCriterion, CheckPhase, Spec};
    use crate::verify::approval::approve;
    use tempfile::tempdir;

    fn request(spec_id: &str, ac_ref: Option<&str>, phase: CheckPhase, cmd: &str) -> VerifyRequest {
        VerifyRequest {
            spec_id: spec_id.to_string(),
            ac_ref: ac_ref.map(str::to_string),
            phase,
            command: Some(cmd.to_string()),
            watched_paths: vec!["flag.txt".to_string()],
            executor: None,
            timeout: Duration::from_secs(60),
        }
    }

    /// Give every criterion `cmd` watching `flag.txt` and approve the spec.
    fn approve_all(store: &mut Store, spec_id: &str, cmd: &str) {
        let spec = store.get_spec(spec_id).unwrap();
        let mut acs = store.list_active_acs(spec_id).unwrap();
        for ac in &mut acs {
            ac.verification_cmd = Some(cmd.to_string());
            ac.watched_paths = vec!["flag.txt".to_string()];
        }
        approve(store, &spec, &acs, Path::new(".")).unwrap();
    }

    #[test]
    fn only_the_approved_contract_earns_trust() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Trust", "Evidence over claims");
        store.create_spec(&spec).unwrap();
        store
            .add_ac(&AcceptanceCriterion::new(&spec.id, "AC-1", "flag", None))
            .unwrap();
        let after = |cmd| request(&spec.id, Some("AC-1"), CheckPhase::After, cmd);
        let run = |store: &mut Store, req: &VerifyRequest| {
            verify(store, workspace, req).map(|outcome| outcome.check.executor)
        };

        // Before approval nothing is trusted, and asking for trust fails.
        let mut contract = after("test -f flag.txt");
        assert_eq!(run(&mut store, &contract).unwrap(), CheckExecutor::AgentReported);
        contract.executor = Some(CheckExecutor::Harness);
        assert!(run(&mut store, &contract).is_err());

        approve_all(&mut store, &spec.id, "test -f flag.txt");
        assert_eq!(run(&mut store, &contract).unwrap(), CheckExecutor::Harness);

        // Command and watched paths default to the contract.
        let mut defaults = after("");
        defaults.command = None;
        defaults.watched_paths = Vec::new();
        assert_eq!(run(&mut store, &defaults).unwrap(), CheckExecutor::Harness);

        // Another command, other watched paths, or no criterion is a claim.
        let mut other_watch = after("test -f flag.txt");
        other_watch.watched_paths = vec!["other.txt".to_string()];
        let mut standalone = after("test -f flag.txt");
        standalone.ac_ref = None;
        for req in [after("true"), other_watch, standalone] {
            assert_eq!(run(&mut store, &req).unwrap(), CheckExecutor::AgentReported);
            let mut claimed = req;
            claimed.executor = Some(CheckExecutor::Ci);
            assert!(run(&mut store, &claimed).is_err());
        }
        // The flag never existed, so the trusted result is still a failure.
        assert_eq!(store.list_active_acs(&spec.id).unwrap()[0].status, AcStatus::Failing);
    }

    #[test]
    fn verify_tracks_baseline_fix_and_regression() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Verify", "Track regression");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        let ac_fix = AcceptanceCriterion::new(&spec_id, "AC-1", "fix", None);
        let ac_reg = AcceptanceCriterion::new(&spec_id, "AC-2", "regress", None);
        store.add_ac(&ac_fix).unwrap();
        store.add_ac(&ac_reg).unwrap();
        approve_all(&mut store, &spec_id, "test -f flag.txt");

        // Fixed: baseline fails then after passes.
        let baseline = verify(
            &mut store,
            workspace,
            &request(&spec_id, Some("AC-1"), CheckPhase::Baseline, "test -f flag.txt"),
        )
        .unwrap();
        assert_eq!(baseline.regression, RegressionDelta::NoBaseline);
        assert!(!baseline.check.passed);
        assert_eq!(baseline.ac_code.as_deref(), Some("AC-1"));
        // Baseline does not update AC status.
        let acs = store.list_active_acs(&spec_id).unwrap();
        assert_eq!(acs[0].status, AcStatus::Pending);

        std::fs::write(workspace.join("flag.txt"), b"ok").unwrap();
        let after_fix = verify(
            &mut store,
            workspace,
            &request(&spec_id, Some("AC-1"), CheckPhase::After, "test -f flag.txt"),
        )
        .unwrap();
        assert!(after_fix.check.passed);
        assert_eq!(after_fix.regression, RegressionDelta::Fixed);
        assert_eq!(after_fix.baseline_passed, Some(false));
        assert_eq!(
            store.list_active_acs(&spec_id).unwrap()[0].status,
            AcStatus::Passing
        );

        // Regression: baseline passes then after fails.
        let baseline_pass = verify(
            &mut store,
            workspace,
            &request(&spec_id, Some("AC-2"), CheckPhase::Baseline, "test -f flag.txt"),
        )
        .unwrap();
        assert!(baseline_pass.check.passed);

        std::fs::remove_file(workspace.join("flag.txt")).unwrap();
        let after_regress = verify(
            &mut store,
            workspace,
            &request(&spec_id, Some("AC-2"), CheckPhase::After, "test -f flag.txt"),
        )
        .unwrap();
        assert!(!after_regress.check.passed);
        assert_eq!(after_regress.regression, RegressionDelta::Regression);
        assert_eq!(after_regress.baseline_passed, Some(true));
        assert_eq!(
            store.list_active_acs(&spec_id).unwrap()[1].status,
            AcStatus::Failing
        );

        // StillFailing when baseline and after both fail (AC-1 baseline failed).
        let still_failing = verify(
            &mut store,
            workspace,
            &request(&spec_id, Some("AC-1"), CheckPhase::After, "test -f flag.txt"),
        )
        .unwrap();
        assert_eq!(still_failing.regression, RegressionDelta::StillFailing);
    }

    #[test]
    fn verify_agent_reported_does_not_update_ac_and_excerpts_truncate() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Verify", "Agent reported");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        let ac = AcceptanceCriterion::new(&spec_id, "AC-1", "agent", None);
        store.add_ac(&ac).unwrap();

        let mut req = request(&spec_id, Some(&ac.id), CheckPhase::After, "printf 'ok'");
        req.executor = Some(CheckExecutor::AgentReported);
        let outcome = verify(&mut store, workspace, &req).unwrap();
        assert!(outcome.check.passed);
        assert_eq!(outcome.check.stdout_excerpt, "ok");
        assert_eq!(
            store.list_active_acs(&spec_id).unwrap()[0].status,
            AcStatus::Pending
        );

        // Long multibyte output truncates cleanly at char boundary <= 2048 bytes.
        let out = verify(
            &mut store,
            workspace,
            &request(&spec_id, None, CheckPhase::After, "printf 'é%.0s' $(seq 1 3000)"),
        )
        .unwrap();
        assert!(out.check.stdout_excerpt.len() <= 2048);
        assert!(out.check.stdout_excerpt.is_char_boundary(out.check.stdout_excerpt.len()));

        // Unknown AC ref -> NotFound.
        let missing = verify(
            &mut store,
            workspace,
            &request(&spec_id, Some("AC-404"), CheckPhase::After, "true"),
        );
        assert!(matches!(missing, Err(SpecError::NotFound(_))));
    }

    #[test]
    fn verify_marks_check_and_ac_stale_when_watched_file_changes_during_run() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        std::fs::write(workspace.join("flag.txt"), b"v1").unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("TOCTOU", "Detect changes during run");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        let ac = AcceptanceCriterion::new(&spec_id, "AC-1", "watched", None);
        store.add_ac(&ac).unwrap();
        approve_all(&mut store, &spec_id, "printf v2 > flag.txt");

        let outcome = verify(
            &mut store,
            workspace,
            &request(
                &spec_id,
                Some(&ac.id),
                CheckPhase::After,
                "printf v2 > flag.txt",
            ),
        )
        .unwrap();
        assert!(outcome.check.passed);
        assert!(outcome.check.stale);
        let checks = store.list_checks(&spec_id).unwrap();
        assert!(checks[0].stale);
        assert_eq!(
            store.list_active_acs(&spec_id).unwrap()[0].status,
            AcStatus::Stale
        );
    }

    #[test]
    fn regression_ignores_untrusted_baseline_and_matches_normalized_watch_sets() {
        let dir = tempdir().unwrap();
        let workspace = dir.path();
        std::fs::write(workspace.join("flag.txt"), b"ok").unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Regression", "Trusted baselines only");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        let ac = AcceptanceCriterion::new(&spec_id, "AC-1", "baseline", None);
        store.add_ac(&ac).unwrap();
        approve_all(&mut store, &spec_id, "test -f flag.txt");

        // Trusted failing baseline recorded with non-normalized watch paths.
        let mut trusted_baseline =
            Check::new(&spec_id, CheckPhase::Baseline, "test -f flag.txt", 1, false, 1, "d0");
        trusted_baseline.ac_id = Some(ac.id.clone());
        trusted_baseline.watched_paths = vec!["./flag.txt".to_string(), "flag.txt".to_string()];
        trusted_baseline.executor = CheckExecutor::Harness;
        trusted_baseline.timestamp = 100;
        store.record_check(&trusted_baseline).unwrap();

        // Newer agent-reported passing baseline must not become the comparison.
        let mut agent_baseline =
            Check::new(&spec_id, CheckPhase::Baseline, "test -f flag.txt", 0, true, 1, "d1");
        agent_baseline.ac_id = Some(ac.id.clone());
        agent_baseline.watched_paths = vec!["flag.txt".to_string()];
        agent_baseline.executor = CheckExecutor::AgentReported;
        agent_baseline.timestamp = 200;
        store.record_check(&agent_baseline).unwrap();

        let mut req = request(&spec_id, Some(&ac.id), CheckPhase::After, "test -f flag.txt");
        req.watched_paths = vec!["flag.txt".to_string()];
        let outcome = verify(&mut store, workspace, &req).unwrap();
        assert_eq!(outcome.regression, RegressionDelta::Fixed);
        assert_eq!(outcome.baseline_passed, Some(false));
    }
}
