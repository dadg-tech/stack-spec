//! Human approval of a spec's verification contract.
//!
//! A check only counts as proof when it ran a command that a person approved
//! beforehand. Approval stores a digest of the goal, scope, and every
//! acceptance criterion's command and watched paths; any later change to those
//! rows breaks the digest and the spec becomes unapproved again.

use crate::db::Store;
use crate::error::{Result, SpecError};
use crate::model::{AcceptanceCriterion, Spec, SpecStatus};
use crate::verify::digest::normalize_watched_paths;
use crate::verify::git::head_sha;
use serde_json::json;
use std::fmt::Write as _;
use std::path::Path;

/// Digest of everything a person agrees to when approving a spec.
pub fn contract_digest(spec: &Spec, acs: &[AcceptanceCriterion]) -> Result<String> {
    let mut criteria: Vec<_> = acs.iter().collect();
    criteria.sort_by(|a, b| a.id.cmp(&b.id));
    let criteria: Vec<_> = criteria
        .iter()
        .map(|ac| {
            json!([
                ac.id,
                ac.code,
                ac.description,
                ac.verification_cmd,
                ac.watched_paths
            ])
        })
        .collect();
    let contract = json!([
        spec.id,
        spec.title,
        spec.goal,
        spec.scope_allow,
        spec.scope_modify,
        spec.scope_forbid,
        criteria
    ]);
    Ok(blake3::hash(&serde_json::to_vec(&contract)?)
        .to_hex()
        .to_string())
}

/// True when the spec's current contract is exactly the one that was approved.
pub fn is_approved(spec: &Spec, acs: &[AcceptanceCriterion]) -> Result<bool> {
    match &spec.approved_digest {
        Some(approved) => Ok(*approved == contract_digest(spec, acs)?),
        None => Ok(false),
    }
}

/// True when a run of the current contract counts as evidence. A spec that
/// doesn't require approval trusts its own commands until a person approves
/// them; after that, changes need approval again.
pub fn is_trusted_contract(spec: &Spec, acs: &[AcceptanceCriterion]) -> Result<bool> {
    if !spec.approval_required && spec.approved_digest.is_none() {
        return Ok(true);
    }
    is_approved(spec, acs)
}

/// True when the criterion is meant to be checked by hand.
pub fn is_manual(spec: &Spec, ac: &AcceptanceCriterion) -> bool {
    ac.verification_cmd.is_none()
        && spec.brief.as_ref().is_some_and(|brief| brief.manual.contains(&ac.code))
}

fn split_entry<'a>(flag: &str, raw: &'a str) -> Result<(&'a str, &'a str)> {
    raw.split_once(':')
        .map(|(code, value)| (code.trim(), value.trim()))
        .filter(|(code, value)| !code.is_empty() && !value.is_empty())
        .ok_or_else(|| {
            SpecError::InvalidInput(format!("invalid {flag} value {raw:?}; expected CODE:VALUE"))
        })
}

fn criterion<'a>(
    acs: &'a mut [AcceptanceCriterion],
    flag: &str,
    code: &str,
) -> Result<&'a mut AcceptanceCriterion> {
    acs.iter_mut().find(|ac| ac.code == code).ok_or_else(|| {
        SpecError::InvalidInput(format!("{flag} refers to unknown acceptance criterion {code:?}"))
    })
}

/// Apply `CODE:COMMAND` and `CODE:PATH` entries to matching criteria. Paths
/// given for a criterion replace the ones it had.
pub fn set_contract_entries(
    acs: &mut [AcceptanceCriterion],
    commands: &[String],
    watches: &[String],
) -> Result<()> {
    let mut seen: Vec<&str> = Vec::new();
    for raw in commands {
        let (code, command) = split_entry("ac-cmd", raw)?;
        if seen.contains(&code) {
            return Err(SpecError::InvalidInput(format!(
                "ac-cmd given more than once for {code:?}"
            )));
        }
        seen.push(code);
        criterion(acs, "ac-cmd", code)?.verification_cmd = Some(command.to_string());
    }

    let mut paths_by_code: Vec<(&str, Vec<String>)> = Vec::new();
    for raw in watches {
        let (code, path) = split_entry("ac-watch", raw)?;
        match paths_by_code.iter_mut().find(|(known, _)| *known == code) {
            Some((_, paths)) => paths.push(path.to_string()),
            None => paths_by_code.push((code, vec![path.to_string()])),
        }
    }
    for (code, paths) in paths_by_code {
        let paths = normalize_watched_paths(&paths)?;
        reject_globs(code, &paths)?;
        criterion(acs, "ac-watch", code)?.watched_paths = paths;
    }
    Ok(())
}

/// Watched paths are literal. A glob would hash as a missing file and the
/// check would never go stale.
pub(crate) fn reject_globs(code: &str, paths: &[String]) -> Result<()> {
    match paths.iter().find(|path| path.contains(['*', '?'])) {
        Some(path) => Err(SpecError::InvalidInput(format!(
            "{code}: watched path {path:?} is a glob; name a file or directory instead"
        ))),
        None => Ok(()),
    }
}

/// Reject contracts that could not produce meaningful evidence.
pub fn validate_contract(spec: &Spec, acs: &[AcceptanceCriterion]) -> Result<()> {
    if !matches!(spec.status, SpecStatus::Draft | SpecStatus::Active) {
        return Err(SpecError::InvalidInput(format!(
            "cannot approve spec {} from status {}",
            spec.id, spec.status
        )));
    }
    if acs.is_empty() {
        return Err(SpecError::InvalidInput(format!(
            "cannot approve spec {}: it has no acceptance criteria",
            spec.id
        )));
    }
    for ac in acs {
        if is_manual(spec, ac) {
            continue;
        }
        if ac
            .verification_cmd
            .as_deref()
            .is_none_or(|command| command.trim().is_empty())
        {
            return Err(SpecError::InvalidInput(format!(
                "{} has no verification command; pass --ac-cmd \"{}:COMMAND\"",
                ac.code, ac.code
            )));
        }
        if ac.watched_paths.is_empty() {
            return Err(SpecError::InvalidInput(format!(
                "{} has no watched paths; pass --ac-watch \"{}:PATH\"",
                ac.code, ac.code
            )));
        }
        reject_globs(&ac.code, &ac.watched_paths)?;
    }
    Ok(())
}

/// Record approval of exactly the contract in `spec` and `acs`, which must be
/// what the person was shown. If the stored rows differ in any other way, the
/// digest will not match and the spec stays unapproved.
///
/// Callers are responsible for making sure a person made the decision.
pub fn approve(
    store: &mut Store,
    spec: &Spec,
    acs: &[AcceptanceCriterion],
    workspace: &Path,
) -> Result<()> {
    validate_contract(spec, acs)?;
    store.approve_contract(
        &spec.id,
        acs,
        &contract_digest(spec, acs)?,
        head_sha(workspace).as_deref(),
    )
}

/// Escape control and invisible characters so stored text cannot rewrite what
/// the approver sees in a terminal.
fn visible(text: &str) -> String {
    text.chars()
        .flat_map(|ch| {
            let keep = matches!(ch, '"' | '\'' | '\\');
            let escaped: Vec<char> = if keep {
                vec![ch]
            } else {
                ch.escape_debug().collect()
            };
            escaped
        })
        .collect()
}

/// Render the contract for the person deciding whether to approve it.
pub fn render_contract(spec: &Spec, acs: &[AcceptanceCriterion], workspace: &Path) -> String {
    let list = |values: &[String]| {
        if values.is_empty() {
            "(any)".to_string()
        } else {
            values.iter().map(|v| visible(v)).collect::<Vec<_>>().join(", ")
        }
    };
    let mut out = String::new();
    let _ = writeln!(out, "Spec {}: {}", visible(&spec.id), visible(&spec.title));
    let _ = writeln!(out, "Goal: {}", visible(&spec.goal));
    let _ = writeln!(
        out,
        "Scope: allow {} | modify {} | forbid {}",
        list(&spec.scope_allow),
        list(&spec.scope_modify),
        if spec.scope_forbid.is_empty() {
            "(none)".to_string()
        } else {
            list(&spec.scope_forbid)
        }
    );
    if let Some(base) = spec.base_sha.clone().or_else(|| head_sha(workspace)) {
        let _ = writeln!(out, "Scope is audited for changes since commit {base}");
    }
    for ac in acs {
        let _ = writeln!(out, "\n{}: {}", visible(&ac.code), visible(&ac.description));
        let _ = writeln!(
            out,
            "  runs:    {}",
            visible(ac.verification_cmd.as_deref().unwrap_or("nothing (checked by hand)"))
        );
        for path in &ac.watched_paths {
            let missing = if workspace.join(path).exists() {
                ""
            } else {
                "  (does not exist yet)"
            };
            let _ = writeln!(out, "  watches: {}{missing}", visible(path));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded() -> (Store, Spec) {
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Search", "Find things");
        store.create_spec(&spec).unwrap();
        store
            .add_ac(&AcceptanceCriterion::new(&spec.id, "AC-1", "Works", None))
            .unwrap();
        (store, spec)
    }

    fn entries(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn approval_requires_criteria_commands_and_watched_paths() {
        let (mut store, spec) = seeded();
        assert!(approve(&mut store, &spec, &[], Path::new(".")).is_err());

        let mut acs = store.list_active_acs(&spec.id).unwrap();
        assert!(approve(&mut store, &spec, &acs, Path::new(".")).is_err());
        set_contract_entries(&mut acs, &entries(&["AC-1:cargo test a::b"]), &[]).unwrap();
        assert_eq!(acs[0].verification_cmd.as_deref(), Some("cargo test a::b"));
        assert!(approve(&mut store, &spec, &acs, Path::new(".")).is_err());
        set_contract_entries(&mut acs, &[], &entries(&["AC-1:./src/", "AC-1:Cargo.toml"])).unwrap();
        assert_eq!(acs[0].watched_paths, entries(&["Cargo.toml", "src"]));
        approve(&mut store, &spec, &acs, Path::new(".")).unwrap();

        let spec = store.get_spec(&spec.id).unwrap();
        assert!(spec.approved_at.is_some());
        assert!(is_approved(&spec, &store.list_active_acs(&spec.id).unwrap()).unwrap());
    }

    #[test]
    fn changing_the_contract_revokes_approval() {
        let (mut store, spec) = seeded();
        let mut acs = store.list_active_acs(&spec.id).unwrap();
        set_contract_entries(&mut acs, &entries(&["AC-1:x"]), &entries(&["AC-1:src"])).unwrap();
        approve(&mut store, &spec, &acs, Path::new(".")).unwrap();

        store
            .add_ac(&AcceptanceCriterion::new(&spec.id, "AC-2", "Extra", None))
            .unwrap();
        let spec = store.get_spec(&spec.id).unwrap();
        assert!(!is_approved(&spec, &store.list_active_acs(&spec.id).unwrap()).unwrap());
    }

    #[test]
    fn contract_entries_reject_bad_input() {
        let (store, spec) = seeded();
        let mut acs = store.list_active_acs(&spec.id).unwrap();
        for (commands, watches) in [
            (entries(&["no-colon"]), vec![]),
            (entries(&["AC-9:true"]), vec![]),
            (entries(&["AC-1:a", "AC-1:b"]), vec![]),
            (vec![], entries(&["AC-9:src"])),
            (vec![], entries(&["AC-1:src/**"])),
            (vec![], entries(&["AC-1:../outside"])),
        ] {
            assert!(
                set_contract_entries(&mut acs, &commands, &watches).is_err(),
                "{commands:?} {watches:?}"
            );
        }
    }

    #[test]
    fn rendered_contract_escapes_terminal_control_characters() {
        let (store, spec) = seeded();
        let mut acs = store.list_active_acs(&spec.id).unwrap();
        acs[0].verification_cmd = Some("true\r\u{1b}[2K\u{202e}\"ok\"".to_string());
        let text = render_contract(&spec, &acs, Path::new("."));
        assert!(!text.contains(['\r', '\u{1b}', '\u{202e}']));
        assert!(text.contains("\"ok\""));
    }
}
