//! Three surgical projections (`guardrails`, `trace`, `why`) plus the
//! bi-temporal `history` view.

use crate::db::{Store, TraversedEdge};
use crate::error::Result;
use crate::ir::{
    ac_line, dead_end_line, decision_line, fit_to_budget, guard_line, render_compact, sanitize,
    scope_line, spec_line,
};
use crate::model::{
    AcStatus, AcceptanceCriterion, Check, CheckExecutor, CheckPhase, Completion, Constraint,
    DeadEnd, Decision, Edge, EdgeKind, FtsHit, Spec, SpecStatus,
};
use crate::scope::glob_matches_paths;
use crate::verify::approval::{is_approved, validate_contract};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// guardrails
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuardrailsProjection {
    pub specs: Vec<Spec>,
    pub constraints: Vec<Constraint>,
    pub dead_ends: Vec<DeadEnd>,
    /// Active specs from other checkouts, left out of the projection.
    pub other_active: Vec<String>,
    pub rendered: String,
}

/// Specs this checkout is working on: its own active ones, or else its own
/// drafts. When it has none, for example in a fresh worktree, fall back to
/// every active or draft spec in the repository.
pub(crate) fn current_specs(all: &[Spec], local: Option<Vec<String>>) -> Vec<Spec> {
    let pick = |status: SpecStatus, local: Option<&[String]>| -> Vec<Spec> {
        all.iter()
            .filter(|spec| spec.status == status)
            .filter(|spec| local.is_none_or(|ids| ids.contains(&spec.id)))
            .cloned()
            .collect()
    };
    let mut found = Vec::new();
    for scope in [local.as_deref(), None] {
        for status in [SpecStatus::Active, SpecStatus::Draft] {
            if found.is_empty() {
                found = pick(status, scope);
            }
        }
    }
    found.sort_by(|a, b| a.id.cmp(&b.id));
    found
}

pub fn guardrails(
    store: &Store,
    spec_id: Option<&str>,
    paths: &[String],
    max_tokens: Option<usize>,
) -> Result<GuardrailsProjection> {
    let all = store.list_specs()?;
    let specs = match spec_id {
        Some(id) => vec![store.get_spec(id)?],
        None => current_specs(&all, store.local_spec_ids()?),
    };
    let is_current = |spec: &Spec| specs.iter().any(|current| current.id == spec.id);
    let other_active: Vec<String> = match spec_id {
        Some(_) => Vec::new(),
        None => all
            .iter()
            .filter(|spec| spec.status == SpecStatus::Active && !is_current(spec))
            .map(|spec| spec.id.clone())
            .collect(),
    };

    let mut constraints = Vec::new();
    let mut dead_ends = Vec::new();
    for spec in &specs {
        for constraint in store.list_active_constraints(&spec.id)? {
            if glob_matches_paths(&constraint.scope_globs, paths)? {
                constraints.push(constraint);
            }
        }
        for dead_end in store.list_active_dead_ends(&spec.id)? {
            if glob_matches_paths(&dead_end.scope_globs, paths)? {
                dead_ends.push(dead_end);
            }
        }
    }

    // What failed in other work still applies to the same files. Only dead ends
    // tied to one of the given paths carry over, so finished and parallel
    // specs don't flood this task.
    if spec_id.is_none() && !paths.is_empty() {
        for spec in &all {
            if spec.status == SpecStatus::Archived || is_current(spec) {
                continue;
            }
            for dead_end in store.list_active_dead_ends(&spec.id)? {
                if !dead_end.scope_globs.is_empty()
                    && glob_matches_paths(&dead_end.scope_globs, paths)?
                {
                    dead_ends.push(dead_end);
                }
            }
        }
    }

    let mut static_lines = Vec::new();
    for spec in &specs {
        static_lines.push(spec_line(spec));
        static_lines.push(scope_line(spec));
        for constraint in constraints
            .iter()
            .filter(|constraint| constraint.spec_id == spec.id)
        {
            static_lines.push(guard_line(constraint));
        }
    }
    if !other_active.is_empty() {
        let ids: Vec<String> = other_active.iter().map(|id| sanitize(id)).collect();
        static_lines.push(format!("@other active elsewhere: {}", ids.join(", ")));
    }
    let dynamic_lines: Vec<String> = dead_ends.iter().map(dead_end_line).collect();
    let rendered = fit_to_budget(&static_lines, &dynamic_lines, max_tokens);

    Ok(GuardrailsProjection {
        specs,
        constraints,
        dead_ends,
        other_active,
        rendered,
    })
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Approved,
    /// Ready for a person to approve.
    Waiting,
    /// Works without approval, and nobody has given it.
    Optional,
    /// Approved before, but the contract has changed since.
    Changed,
    /// A criterion lacks a command or watched paths, or there are none.
    Incomplete,
}

impl ApprovalState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Waiting => "waiting",
            Self::Optional => "optional",
            Self::Changed => "changed",
            Self::Incomplete => "incomplete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpecSummary {
    pub id: String,
    pub title: String,
    pub status: SpecStatus,
    pub approval: ApprovalState,
    /// Criteria whose latest result in this checkout passes, as last audited.
    pub passing: usize,
    pub criteria: usize,
    /// Created or checked in this checkout.
    pub here: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListProjection {
    pub specs: Vec<SpecSummary>,
    pub rendered: String,
}

/// Summarize open specs, or every spec when `all` is set.
pub fn list(store: &Store, all: bool) -> Result<ListProjection> {
    let local = store.local_spec_ids()?;
    let mut specs = Vec::new();
    for spec in store.list_specs()? {
        let open = matches!(spec.status, SpecStatus::Draft | SpecStatus::Active);
        if !open && !all {
            continue;
        }
        let acs = store.list_active_acs(&spec.id)?;
        let approval = if is_approved(&spec, &acs)? {
            ApprovalState::Approved
        } else if spec.approved_digest.is_some() {
            ApprovalState::Changed
        } else if open && validate_contract(&spec, &acs).is_ok() {
            if spec.approval_required {
                ApprovalState::Waiting
            } else {
                ApprovalState::Optional
            }
        } else {
            ApprovalState::Incomplete
        };
        specs.push(SpecSummary {
            passing: acs.iter().filter(|ac| ac.status == AcStatus::Passing).count(),
            criteria: acs.len(),
            here: local.as_ref().is_none_or(|ids| ids.contains(&spec.id)),
            id: spec.id,
            title: spec.title,
            status: spec.status,
            approval,
        });
    }
    let rendered = if specs.is_empty() {
        "no specs".to_string()
    } else {
        specs
            .iter()
            .map(|spec| {
                format!(
                    "@spec {} [{}] approval={} passing={}/{}{} \"{}\"",
                    sanitize(&spec.id),
                    spec.status,
                    spec.approval.as_str(),
                    spec.passing,
                    spec.criteria,
                    if spec.here { "" } else { " elsewhere" },
                    sanitize(&spec.title)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(ListProjection { specs, rendered })
}

// ---------------------------------------------------------------------------
// trace
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcEvidenceState {
    Passing,
    Failing,
    Stale,
    Unproven,
}

impl AcEvidenceState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passing => "passing",
            Self::Failing => "failing",
            Self::Stale => "stale",
            Self::Unproven => "unproven",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcTrace {
    pub ac: AcceptanceCriterion,
    pub state: AcEvidenceState,
    pub checks: Vec<Check>,
    pub latest_baseline: Option<Check>,
    pub latest_after: Option<Check>,
    pub agent_reported_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceProjection {
    pub spec: Spec,
    pub constraints: Vec<Constraint>,
    pub acceptance: Vec<AcTrace>,
    pub unlinked_checks: Vec<Check>,
    pub dead_ends: Vec<DeadEnd>,
    pub decisions: Vec<Decision>,
    pub rendered: String,
}

fn check_marker(check: Option<&Check>) -> &'static str {
    match check {
        None => "none",
        Some(check) if check.stale => "stale",
        Some(check) if check.passed => "ok",
        Some(_) => "fail",
    }
}

fn evidence_state(ac: &AcceptanceCriterion, latest_after: Option<&Check>) -> AcEvidenceState {
    if let Some(after) = latest_after {
        if after.stale {
            return AcEvidenceState::Stale;
        }
        if !after.passed {
            return AcEvidenceState::Failing;
        }
        if ac.status == AcStatus::Stale {
            return AcEvidenceState::Stale;
        }
        return AcEvidenceState::Passing;
    }
    match ac.status {
        AcStatus::Stale => AcEvidenceState::Stale,
        AcStatus::Failing => AcEvidenceState::Failing,
        AcStatus::Passing | AcStatus::Pending | AcStatus::Waived => AcEvidenceState::Unproven,
    }
}

pub fn trace(store: &Store, spec_id: &str, max_tokens: Option<usize>) -> Result<TraceProjection> {
    let spec = store.get_spec(spec_id)?;
    let constraints = store.list_active_constraints(spec_id)?;
    let acs = store.list_active_acs(spec_id)?;
    let checks = store.list_checks(spec_id)?;
    let dead_ends = store.list_active_dead_ends(spec_id)?;
    let decisions = store.list_active_decisions(spec_id)?;

    let mut acceptance = Vec::new();
    let mut summaries: Vec<(String, String)> = Vec::new();
    for ac in &acs {
        let ac_checks: Vec<Check> = checks
            .iter()
            .filter(|check| check.ac_id.as_deref() == Some(ac.id.as_str()))
            .cloned()
            .collect();
        // Evidence projections use trusted checks only; agent-reported checks
        // are informational and can never become baseline/after evidence.
        let latest_baseline = ac_checks
            .iter()
            .rev()
            .find(|check| check.phase == CheckPhase::Baseline && check.executor.is_trusted())
            .cloned();
        let latest_after = ac_checks
            .iter()
            .rev()
            .find(|check| {
                matches!(check.phase, CheckPhase::After | CheckPhase::Review)
                    && check.executor.is_trusted()
            })
            .cloned();
        let agent_reported_only = latest_after.is_none()
            && ac_checks.iter().any(|check| {
                matches!(check.phase, CheckPhase::After | CheckPhase::Review)
                    && check.executor == CheckExecutor::AgentReported
            });
        let state = if agent_reported_only {
            AcEvidenceState::Unproven
        } else {
            evidence_state(ac, latest_after.as_ref())
        };
        let note = if agent_reported_only {
            ", note=agent_reported_only"
        } else {
            ""
        };
        let summary = format!(
            "{} (baseline={}, after={}{}, n={})",
            state.as_str(),
            check_marker(latest_baseline.as_ref()),
            check_marker(latest_after.as_ref()),
            note,
            ac_checks.len()
        );
        summaries.push((ac.id.clone(), summary));
        acceptance.push(AcTrace {
            ac: ac.clone(),
            state,
            checks: ac_checks,
            latest_baseline,
            latest_after,
            agent_reported_only,
        });
    }

    let active_ac_ids: Vec<&str> = acs.iter().map(|ac| ac.id.as_str()).collect();
    let unlinked_checks: Vec<Check> = checks
        .into_iter()
        .filter(|check| match check.ac_id.as_deref() {
            None => true,
            Some(ac_id) => !active_ac_ids.contains(&ac_id),
        })
        .collect();

    let rendered = render_compact(
        &spec,
        &constraints,
        &acs,
        &summaries,
        &dead_ends,
        &decisions,
        max_tokens,
    );

    Ok(TraceProjection {
        spec,
        constraints,
        acceptance,
        unlinked_checks,
        dead_ends,
        decisions,
        rendered,
    })
}

// ---------------------------------------------------------------------------
// why
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhyNode {
    pub entity_type: String,
    pub entity_id: String,
    pub spec_id: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhyProjection {
    pub query: String,
    pub effective_depth: usize,
    pub seeds: Vec<FtsHit>,
    pub edges: Vec<TraversedEdge>,
    pub nodes: Vec<WhyNode>,
    pub rendered: String,
}

struct WhyTarget {
    entity_type: Option<String>,
    entity_id: String,
}

fn collect_targets(seeds: &[FtsHit], edges: &[TraversedEdge]) -> Vec<WhyTarget> {
    let mut targets: Vec<WhyTarget> = Vec::new();
    let mut push = |entity_type: Option<String>, id: &str| match &entity_type {
        Some(kind) => {
            if let Some(existing) = targets
                .iter_mut()
                .find(|target| target.entity_id == id && target.entity_type.is_none())
            {
                existing.entity_type = Some(kind.clone());
            } else if !targets
                .iter()
                .any(|target| target.entity_id == id && target.entity_type.as_deref() == Some(kind))
            {
                targets.push(WhyTarget {
                    entity_type,
                    entity_id: id.to_string(),
                });
            }
        }
        None => {
            if !targets.iter().any(|target| target.entity_id == id) {
                targets.push(WhyTarget {
                    entity_type: None,
                    entity_id: id.to_string(),
                });
            }
        }
    };
    for seed in seeds {
        push(Some(seed.entity_type.clone()), &seed.entity_id);
    }
    for traversed in edges {
        push(None, &traversed.edge.from_id);
        push(None, &traversed.edge.to_id);
    }
    targets
}

fn type_allowed(desired: Option<&str>, canonical: &str) -> bool {
    match desired {
        None => true,
        Some(kind) => kind == canonical || (canonical == "acceptance_criterion" && kind == "ac"),
    }
}

fn push_why_node(nodes: &mut Vec<WhyNode>, node: WhyNode) -> bool {
    if nodes.iter().any(|existing| {
        existing.entity_type == node.entity_type
            && existing.entity_id == node.entity_id
            && existing.spec_id == node.spec_id
    }) {
        return false;
    }
    nodes.push(node);
    true
}

pub fn why(
    store: &Store,
    query: &str,
    spec_id: Option<&str>,
    max_depth: usize,
    limit: usize,
) -> Result<WhyProjection> {
    let effective_depth = max_depth.clamp(1, 3);
    let seeds = store.search_fts(query, spec_id, limit)?;
    if seeds.is_empty() {
        return Ok(WhyProjection {
            query: query.to_string(),
            effective_depth,
            seeds,
            edges: Vec::new(),
            nodes: Vec::new(),
            rendered: String::new(),
        });
    }
    let seed_ids: Vec<String> = seeds.iter().map(|hit| hit.entity_id.clone()).collect();
    let edges = store.traverse_edges_recursive(spec_id, &seed_ids, effective_depth)?;
    let targets = collect_targets(&seeds, &edges);

    // Determine which specs are involved.
    let mut spec_ids: Vec<String> = Vec::new();
    for seed in &seeds {
        if !spec_ids.contains(&seed.spec_id) {
            spec_ids.push(seed.spec_id.clone());
        }
    }
    for traversed in &edges {
        if !spec_ids.contains(&traversed.edge.spec_id) {
            spec_ids.push(traversed.edge.spec_id.clone());
        }
    }
    spec_ids.sort();

    // Resolve connected nodes across all history (superseded nodes matter).
    let mut nodes: Vec<WhyNode> = Vec::new();
    let mut constraints: Vec<Constraint> = Vec::new();
    let mut acs: Vec<AcceptanceCriterion> = Vec::new();
    let mut checks: Vec<Check> = Vec::new();
    let mut decisions: Vec<Decision> = Vec::new();
    let mut dead_ends: Vec<DeadEnd> = Vec::new();
    let mut completions: Vec<Completion> = Vec::new();
    let mut specs: Vec<Spec> = Vec::new();

    for sid in &spec_ids {
        let spec = match store.get_spec(sid) {
            Ok(spec) => spec,
            Err(_) => continue,
        };
        let spec_constraints = store.list_all_constraints(sid)?;
        let spec_acs = store.list_all_acs(sid)?;
        let spec_checks = store.list_checks(sid)?;
        let spec_decisions = store.list_all_decisions(sid)?;
        let spec_dead_ends = store.list_all_dead_ends(sid)?;
        let spec_completions = store.list_completions(sid)?;

        for target in &targets {
            let id = &target.entity_id;
            let desired = target.entity_type.as_deref();

            if type_allowed(desired, "constraint")
                && let Some(constraint) = spec_constraints.iter().find(|item| &item.id == id)
            {
                if push_why_node(
                    &mut nodes,
                    WhyNode {
                        entity_type: "constraint".to_string(),
                        entity_id: constraint.id.clone(),
                        spec_id: constraint.spec_id.clone(),
                        title: constraint.kind.to_string(),
                        detail: sanitize(&constraint.statement),
                    },
                ) {
                    constraints.push(constraint.clone());
                }
                continue;
            }
            if type_allowed(desired, "acceptance_criterion")
                && let Some(ac) = spec_acs.iter().find(|item| &item.id == id)
            {
                if push_why_node(
                    &mut nodes,
                    WhyNode {
                        entity_type: "acceptance_criterion".to_string(),
                        entity_id: ac.id.clone(),
                        spec_id: ac.spec_id.clone(),
                        title: sanitize(&ac.code),
                        detail: sanitize(&ac.description),
                    },
                ) {
                    acs.push(ac.clone());
                }
                continue;
            }
            if type_allowed(desired, "check")
                && let Some(check) = spec_checks.iter().find(|item| &item.id == id)
            {
                if push_why_node(
                    &mut nodes,
                    WhyNode {
                        entity_type: "check".to_string(),
                        entity_id: check.id.clone(),
                        spec_id: check.spec_id.clone(),
                        title: sanitize(&check.command),
                        detail: format!(
                            "phase={} passed={} exit={}",
                            check.phase, check.passed, check.exit_code
                        ),
                    },
                ) {
                    checks.push(check.clone());
                }
                continue;
            }
            if type_allowed(desired, "decision")
                && let Some(decision) = spec_decisions.iter().find(|item| &item.id == id)
            {
                if push_why_node(
                    &mut nodes,
                    WhyNode {
                        entity_type: "decision".to_string(),
                        entity_id: decision.id.clone(),
                        spec_id: decision.spec_id.clone(),
                        title: sanitize(&decision.title),
                        detail: sanitize(&decision.rationale),
                    },
                ) {
                    decisions.push(decision.clone());
                }
                continue;
            }
            if type_allowed(desired, "dead_end")
                && let Some(dead_end) = spec_dead_ends.iter().find(|item| &item.id == id)
            {
                if push_why_node(
                    &mut nodes,
                    WhyNode {
                        entity_type: "dead_end".to_string(),
                        entity_id: dead_end.id.clone(),
                        spec_id: dead_end.spec_id.clone(),
                        title: sanitize(&dead_end.hypothesis),
                        detail: sanitize(&dead_end.failure_signal),
                    },
                ) {
                    dead_ends.push(dead_end.clone());
                }
                continue;
            }
            if type_allowed(desired, "completion")
                && let Some(completion) = spec_completions.iter().find(|item| &item.id == id)
            {
                if push_why_node(
                    &mut nodes,
                    WhyNode {
                        entity_type: "completion".to_string(),
                        entity_id: completion.id.clone(),
                        spec_id: completion.spec_id.clone(),
                        title: sanitize(&completion.summary),
                        detail: format!(
                            "pass_rate={:.2} ac_coverage={:.2}",
                            completion.pass_rate, completion.ac_coverage_pct
                        ),
                    },
                ) {
                    completions.push(completion.clone());
                }
                continue;
            }
            if type_allowed(desired, "spec") && &spec.id == id {
                push_why_node(
                    &mut nodes,
                    WhyNode {
                        entity_type: "spec".to_string(),
                        entity_id: spec.id.clone(),
                        spec_id: spec.id.clone(),
                        title: sanitize(&spec.title),
                        detail: sanitize(&spec.goal),
                    },
                );
            }
        }
        specs.push(spec);
    }
    nodes.sort_by(|a, b| {
        a.entity_type
            .cmp(&b.entity_type)
            .then_with(|| a.entity_id.cmp(&b.entity_id))
    });

    // Static prefix: spec headers/scopes and related guardrails.
    let mut static_lines = Vec::new();
    for spec in &specs {
        static_lines.push(spec_line(spec));
        static_lines.push(scope_line(spec));
        for constraint in constraints
            .iter()
            .filter(|constraint| constraint.spec_id == spec.id)
        {
            static_lines.push(guard_line(constraint));
        }
    }
    let mut dynamic_lines: Vec<String> = Vec::new();
    for ac in &acs {
        dynamic_lines.push(ac_line(ac, "-"));
    }
    for dead_end in &dead_ends {
        dynamic_lines.push(dead_end_line(dead_end));
    }
    for decision in &decisions {
        dynamic_lines.push(decision_line(decision));
    }
    for check in &checks {
        dynamic_lines.push(format!(
            "@check {} [{}] {} passed={} exit={}",
            sanitize(&check.id),
            check.phase,
            sanitize(&check.command),
            check.passed,
            check.exit_code
        ));
    }
    for completion in &completions {
        dynamic_lines.push(format!(
            "@completion {} {} pass_rate={:.2} ac_coverage={:.2}{}",
            sanitize(&completion.id),
            sanitize(&completion.summary),
            completion.pass_rate,
            completion.ac_coverage_pct,
            if completion.forced { " forced=true" } else { "" }
        ));
    }
    for traversed in &edges {
        dynamic_lines.push(format!(
            "@edge {} -{}-> {} (d={})",
            sanitize(&traversed.edge.from_id),
            traversed.edge.kind,
            sanitize(&traversed.edge.to_id),
            traversed.depth
        ));
    }
    let rendered = fit_to_budget(&static_lines, &dynamic_lines, None);

    Ok(WhyProjection {
        query: query.to_string(),
        effective_depth,
        seeds,
        edges,
        nodes,
        rendered,
    })
}

// ---------------------------------------------------------------------------
// history
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryProjection {
    pub spec: Spec,
    pub constraints: Vec<Constraint>,
    pub acceptance: Vec<AcceptanceCriterion>,
    pub decisions: Vec<Decision>,
    pub dead_ends: Vec<DeadEnd>,
    pub edges: Vec<Edge>,
    pub rendered: String,
}

fn validity_marker(t_invalid: Option<i64>) -> String {
    match t_invalid {
        None => "[active]".to_string(),
        Some(ts) => format!("[invalidated@{ts}]"),
    }
}

fn history_timestamps(t_valid: i64, t_invalid: Option<i64>, created_at: i64) -> String {
    match t_invalid {
        None => format!("t_valid={t_valid} created={created_at}"),
        Some(ts) => format!("t_valid={t_valid} created={created_at} invalidated={ts}"),
    }
}

fn history_constraint_line(constraint: &Constraint) -> String {
    format!(
        "@guard {} {} p={} {} [{}] {} | {}",
        sanitize(&constraint.id),
        validity_marker(constraint.t_invalid),
        constraint.priority,
        constraint.kind,
        constraint
            .scope_globs
            .iter()
            .map(|g| sanitize(g))
            .collect::<Vec<_>>()
            .join(", "),
        sanitize(&constraint.statement),
        history_timestamps(
            constraint.t_valid,
            constraint.t_invalid,
            constraint.created_at
        )
    )
}

fn history_ac_line(ac: &AcceptanceCriterion) -> String {
    let cmd = ac
        .verification_cmd
        .as_deref()
        .map(sanitize)
        .unwrap_or_else(|| "-".to_string());
    format!(
        "@ac {} {} {} status={} {} | cmd: {} | {}",
        sanitize(&ac.code),
        validity_marker(ac.t_invalid),
        sanitize(&ac.id),
        ac.status,
        sanitize(&ac.description),
        cmd,
        history_timestamps(ac.t_valid, ac.t_invalid, ac.created_at)
    )
}

fn history_decision_line(decision: &Decision) -> String {
    format!(
        "@dec {} {} {} | why={} | rej=[{}] | {}",
        sanitize(&decision.id),
        validity_marker(decision.t_invalid),
        sanitize(&decision.title),
        sanitize(&decision.rationale),
        decision
            .alternatives_rejected
            .iter()
            .map(|alt| sanitize(alt))
            .collect::<Vec<_>>()
            .join(", "),
        history_timestamps(
            decision.t_valid,
            decision.t_invalid,
            decision.created_at
        )
    )
}

fn history_dead_end_line(dead_end: &DeadEnd) -> String {
    format!(
        "@dead {} {} hyp={} | sig={} | rule={} | {}",
        sanitize(&dead_end.id),
        validity_marker(dead_end.t_invalid),
        sanitize(&dead_end.hypothesis),
        sanitize(&dead_end.failure_signal),
        sanitize(&dead_end.constraint_discovered),
        history_timestamps(
            dead_end.t_valid,
            dead_end.t_invalid,
            dead_end.created_at
        )
    )
}

pub fn history(store: &Store, spec_id: &str) -> Result<HistoryProjection> {
    let spec = store.get_spec(spec_id)?;
    let constraints = store.list_all_constraints(spec_id)?;
    let acceptance = store.list_all_acs(spec_id)?;
    let decisions = store.list_all_decisions(spec_id)?;
    let dead_ends = store.list_all_dead_ends(spec_id)?;
    let edges = store.list_edges_for_spec(spec_id)?;

    let mut lines = vec![spec_line(&spec), scope_line(&spec)];
    for constraint in &constraints {
        lines.push(history_constraint_line(constraint));
    }
    for ac in &acceptance {
        lines.push(history_ac_line(ac));
    }
    for decision in &decisions {
        lines.push(history_decision_line(decision));
    }
    for dead_end in &dead_ends {
        lines.push(history_dead_end_line(dead_end));
    }
    for edge in &edges {
        if edge.kind == EdgeKind::Supersedes {
            lines.push(format!(
                "@supersedes {} -> {} created={}",
                sanitize(&edge.from_id),
                sanitize(&edge.to_id),
                edge.created_at
            ));
        } else {
            lines.push(format!(
                "@edge {} -{}-> {} created={}",
                sanitize(&edge.from_id),
                edge.kind,
                sanitize(&edge.to_id),
                edge.created_at
            ));
        }
    }
    let rendered = lines.join("\n");

    Ok(HistoryProjection {
        spec,
        constraints,
        acceptance,
        decisions,
        dead_ends,
        edges,
        rendered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CheckExecutor, ConstraintKind};

    fn setup_store() -> (Store, String) {
        let mut store = Store::open_in_memory().unwrap();
        let mut spec = Spec::new("Search Feature", "Build full text search");
        spec.id = "spec-1".to_string();
        spec.status = SpecStatus::Active;
        spec.scope_allow = vec!["src/**".to_string()];
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        (store, spec_id)
    }

    fn add_constraint(store: &mut Store, spec_id: &str, id: &str, globs: &[&str], stmt: &str) {
        let mut c = Constraint::new(spec_id, ConstraintKind::Ubiquitous, stmt, 10);
        c.id = id.to_string();
        c.scope_globs = globs.iter().map(|g| (*g).to_string()).collect();
        store.add_constraint(&c).unwrap();
    }

    #[test]
    fn guardrails_filters_by_glob_and_keeps_global_rules() {
        let (mut store, spec_id) = setup_store();
        add_constraint(&mut store, &spec_id, "con-db", &["src/db/**"], "db rule");
        add_constraint(&mut store, &spec_id, "con-ui", &["src/ui/**"], "ui rule");
        add_constraint(&mut store, &spec_id, "con-global", &[], "global rule");

        let projection = guardrails(&store, None, &["src/db/store.rs".to_string()], None).unwrap();
        let ids: Vec<&str> = projection
            .constraints
            .iter()
            .map(|c| c.id.as_str())
            .collect();
        assert!(ids.contains(&"con-db"));
        assert!(ids.contains(&"con-global"));
        assert!(!ids.contains(&"con-ui"));
        assert!(projection.rendered.contains("db rule"));
        assert!(projection.rendered.contains("global rule"));
        assert!(!projection.rendered.contains("ui rule"));

        // Empty paths include everything.
        let all = guardrails(&store, Some(&spec_id), &[], None).unwrap();
        assert_eq!(all.constraints.len(), 3);

        // Normalized path matching (`./` and Windows separators).
        let normalized = guardrails(&store, Some(&spec_id), &["./src\\db\\x.rs".to_string()], None)
            .unwrap();
        let ids: Vec<&str> = normalized.constraints.iter().map(|c| c.id.as_str()).collect();
        assert!(ids.contains(&"con-db"));
        assert!(!ids.contains(&"con-ui"));
    }

    #[test]
    fn guardrails_filters_dead_ends_and_selects_active_or_draft() {
        let mut store = Store::open_in_memory().unwrap();
        let mut draft = Spec::new("Draft spec", "goal");
        draft.id = "spec-draft".to_string();
        draft.status = SpecStatus::Draft;
        store.create_spec(&draft).unwrap();
        let mut active = Spec::new("Active spec", "goal");
        active.id = "spec-active".to_string();
        active.status = SpecStatus::Active;
        store.create_spec(&active).unwrap();

        let mut de = DeadEnd::new("spec-active", "hyp", "sig", "rule");
        de.id = "de-1".to_string();
        de.scope_globs = vec!["src/db/**".to_string()];
        store.record_dead_end(&de).unwrap();
        let mut de2 = DeadEnd::new("spec-active", "hyp2", "sig2", "rule2");
        de2.id = "de-2".to_string();
        de2.scope_globs = vec!["src/ui/**".to_string()];
        store.record_dead_end(&de2).unwrap();

        // Only Active specs are inspected when any exist.
        let p = guardrails(&store, None, &["src/db/x.rs".to_string()], None).unwrap();
        assert_eq!(p.specs.len(), 1);
        assert_eq!(p.specs[0].id, "spec-active");
        assert_eq!(p.dead_ends.len(), 1);
        assert_eq!(p.dead_ends[0].id, "de-1");
        assert!(p.rendered.contains("@dead de-1"));

        // No active specs -> fall back to Draft.
        let mut store2 = Store::open_in_memory().unwrap();
        let draft_id = draft.id.clone();
        store2.create_spec(&draft).unwrap();
        let p2 = guardrails(&store2, None, &[], None).unwrap();
        assert_eq!(p2.specs.len(), 1);
        assert_eq!(p2.specs[0].id, draft_id);
    }

    #[test]
    fn guardrails_carry_over_matching_dead_ends_from_closed_specs() {
        let (mut store, spec_id) = setup_store();
        for (id, globs) in [("de-db", vec!["src/db/**".to_string()]), ("de-global", vec![])] {
            let mut dead_end = DeadEnd::new(&spec_id, "hyp", "sig", "rule");
            dead_end.id = id.to_string();
            dead_end.scope_globs = globs;
            store.record_dead_end(&dead_end).unwrap();
        }
        store.update_spec_status(&spec_id, SpecStatus::Closed).unwrap();

        let ids = |paths: &[String]| -> Vec<String> {
            let projection = guardrails(&store, None, paths, None).unwrap();
            assert!(projection.specs.is_empty());
            projection.dead_ends.into_iter().map(|item| item.id).collect()
        };
        assert_eq!(ids(&["src/db/x.rs".to_string()]), vec!["de-db"]);
        assert!(ids(&["src/ui/x.rs".to_string()]).is_empty());
        assert!(ids(&[]).is_empty());
    }

    #[test]
    fn guardrails_focus_on_specs_from_this_checkout() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("shared.sqlite");
        let open = |name: &str| {
            let checkout = dir.path().join(name);
            std::fs::create_dir_all(&checkout).unwrap();
            Store::open(&db).unwrap().with_workspace(&checkout).unwrap()
        };
        for name in ["one", "two"] {
            let mut store = open(name);
            let mut spec = Spec::new(name, "goal");
            spec.id = format!("spec-{name}");
            spec.status = SpecStatus::Active;
            store.create_spec(&spec).unwrap();
            add_constraint(&mut store, &spec.id, &format!("con-{name}"), &[], name);
            let mut dead_end = DeadEnd::new(&spec.id, name, "sig", "rule");
            dead_end.scope_globs = vec!["src/**".to_string()];
            store.record_dead_end(&dead_end).unwrap();
        }

        let paths = ["src/x.rs".to_string()];
        let one = guardrails(&open("one"), None, &paths, None).unwrap();
        assert_eq!(one.constraints.len(), 1);
        assert_eq!(one.constraints[0].id, "con-one");
        assert_eq!(one.other_active, vec!["spec-two"]);
        // Dead ends about the same files still come through, own first.
        let hypotheses: Vec<&str> =
            one.dead_ends.iter().map(|item| item.hypothesis.as_str()).collect();
        assert_eq!(hypotheses, vec!["one", "two"]);

        // A checkout without its own spec sees all of them.
        let fresh = guardrails(&open("three"), None, &paths, None).unwrap();
        assert_eq!(fresh.specs.len(), 2);
        assert!(fresh.other_active.is_empty());
    }

    fn add_ac_with_checks(
        store: &mut Store,
        spec_id: &str,
        code: &str,
        after: Option<(CheckPhase, bool, bool)>,
        baseline: Option<(CheckPhase, bool, bool)>,
    ) -> String {
        let ac = AcceptanceCriterion::new(spec_id, code, "desc", Some("cargo test".to_string()));
        let id = ac.id.clone();
        store.add_ac(&ac).unwrap();
        if let Some((phase, passed, stale)) = baseline {
            let mut check = Check::new(spec_id, phase, "cargo test", 0, passed, 1, "d0");
            check.ac_id = Some(id.clone());
            check.stale = stale;
            check.timestamp = 100;
            store.record_check(&check).unwrap();
        }
        if let Some((phase, passed, stale)) = after {
            let mut check = Check::new(spec_id, phase, "cargo test", 0, passed, 1, "d1");
            check.ac_id = Some(id.clone());
            check.stale = stale;
            check.timestamp = 200;
            store.record_check(&check).unwrap();
        }
        id
    }

    #[test]
    fn trace_maps_acs_to_checks_and_states() {
        let (mut store, spec_id) = setup_store();
        let passing_id = add_ac_with_checks(
            &mut store,
            &spec_id,
            "AC-1",
            Some((CheckPhase::After, true, false)),
            Some((CheckPhase::Baseline, true, false)),
        );
        let failing_id = add_ac_with_checks(
            &mut store,
            &spec_id,
            "AC-2",
            Some((CheckPhase::After, false, false)),
            None,
        );
        let stale_id = add_ac_with_checks(
            &mut store,
            &spec_id,
            "AC-3",
            Some((CheckPhase::After, true, true)),
            None,
        );
        let unproven_id = add_ac_with_checks(&mut store, &spec_id, "AC-4", None, None);

        let mut unlinked = Check::new(&spec_id, CheckPhase::Review, "cargo clippy", 0, true, 3, "d");
        unlinked.id = "chk-unlinked".to_string();
        unlinked.executor = CheckExecutor::Harness;
        store.record_check(&unlinked).unwrap();

        let projection = trace(&store, &spec_id, None).unwrap();
        assert_eq!(projection.acceptance.len(), 4);
        let find = |id: &str| {
            projection
                .acceptance
                .iter()
                .find(|t| t.ac.id == id)
                .unwrap()
        };
        assert_eq!(find(&passing_id).state, AcEvidenceState::Passing);
        assert!(find(&passing_id).latest_baseline.is_some());
        assert!(find(&passing_id).latest_after.is_some());
        assert_eq!(find(&failing_id).state, AcEvidenceState::Failing);
        assert_eq!(find(&stale_id).state, AcEvidenceState::Stale);
        assert_eq!(find(&unproven_id).state, AcEvidenceState::Unproven);
        assert_eq!(projection.unlinked_checks.len(), 1);
        assert_eq!(projection.unlinked_checks[0].id, "chk-unlinked");
        assert!(projection.rendered.contains("@ac AC-1 [pending]"));
        assert!(projection.rendered.contains("passing"));
        // Static prefix has no dynamic lines at the start.
        let first = projection.rendered.lines().next().unwrap();
        assert!(first.starts_with("@spec spec-1"));
    }

    #[test]
    fn trace_budget_truncates_dynamic_tail_only() {
        let (mut store, spec_id) = setup_store();
        for i in 0..20 {
            let ac = AcceptanceCriterion::new(
                &spec_id,
                format!("AC-{i:02}"),
                "long acceptance criterion description text",
                None,
            );
            store.add_ac(&ac).unwrap();
        }
        let full = trace(&store, &spec_id, None).unwrap();
        let full_tokens = crate::ir::count_tokens(&full.rendered);
        let limit = full_tokens / 2;
        let limited = trace(&store, &spec_id, Some(limit)).unwrap();
        assert!(crate::ir::count_tokens(&limited.rendered) <= limit);
        assert!(limited.rendered.starts_with("@spec spec-1"));
        assert!(limited.rendered.contains("truncated"));
    }

    #[test]
    fn why_traverses_bounded_depth_and_handles_cycles() {
        let (mut store, spec_id) = setup_store();
        // Seed entity: a decision found via FTS.
        let mut seed_decision =
            Decision::new(&spec_id, "Use SQLite FTS5", "unique seedtoken rationale");
        seed_decision.id = "dec-seed".to_string();
        store.record_decision(&seed_decision).unwrap();

        let mut d1 = Decision::new(&spec_id, "Middle decision", "layer one");
        d1.id = "dec-1".to_string();
        store.record_decision(&d1).unwrap();
        let mut d2 = Decision::new(&spec_id, "Far decision", "layer two");
        d2.id = "dec-2".to_string();
        store.record_decision(&d2).unwrap();

        // Cycle: seed -> d1 -> dec-seed.
        store
            .add_edge(&Edge::new(&spec_id, "dec-seed", "dec-1", EdgeKind::DependsOn))
            .unwrap();
        store
            .add_edge(&Edge::new(&spec_id, "dec-1", "dec-seed", EdgeKind::Blocks))
            .unwrap();
        store
            .add_edge(&Edge::new(&spec_id, "dec-1", "dec-2", EdgeKind::RelatedTo))
            .unwrap();

        // Depth 1 reaches only the first hop edges.
        let p1 = why(&store, "seedtoken", Some(&spec_id), 1, 10).unwrap();
        assert_eq!(p1.effective_depth, 1);
        assert_eq!(p1.seeds.len(), 1);
        assert!(p1.edges.iter().all(|e| e.depth == 1));
        let ids: Vec<&str> = p1.nodes.iter().map(|n| n.entity_id.as_str()).collect();
        assert!(ids.contains(&"dec-seed"));
        assert!(ids.contains(&"dec-1"));
        assert!(!ids.contains(&"dec-2"));
        assert!(p1.rendered.contains("@edge dec-seed -depends_on-> dec-1"));

        // Depth clamped to 3 even if caller asks for 99.
        let p_high = why(&store, "seedtoken", Some(&spec_id), 99, 10).unwrap();
        assert_eq!(p_high.effective_depth, 3);
        let ids: Vec<&str> = p_high.nodes.iter().map(|n| n.entity_id.as_str()).collect();
        assert!(ids.contains(&"dec-2"));

        // Depth 2 reaches dec-2.
        let p2 = why(&store, "seedtoken", Some(&spec_id), 2, 10).unwrap();
        let ids: Vec<&str> = p2.nodes.iter().map(|n| n.entity_id.as_str()).collect();
        assert!(ids.contains(&"dec-2"));
        // Deterministic ordering by depth then edge id.
        let depths: Vec<i64> = p2.edges.iter().map(|e| e.depth).collect();
        assert!(depths.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn why_no_hits_returns_empty_projection() {
        let (store, spec_id) = setup_store();
        let projection = why(&store, "nonexistenttoken", Some(&spec_id), 2, 10).unwrap();
        assert!(projection.seeds.is_empty());
        assert!(projection.nodes.is_empty());
        assert!(projection.rendered.is_empty());
    }

    #[test]
    fn why_resolves_constraints_dead_ends_and_acs() {
        let (mut store, spec_id) = setup_store();
        let mut c = Constraint::new(&spec_id, ConstraintKind::Ubiquitous, "seedtoken guard", 5);
        c.id = "con-1".to_string();
        store.add_constraint(&c).unwrap();
        let mut de = DeadEnd::new(&spec_id, "seedtoken dead", "sig", "rule");
        de.id = "de-1".to_string();
        store.record_dead_end(&de).unwrap();
        let mut ac = AcceptanceCriterion::new(&spec_id, "AC-1", "seedtoken ac", None);
        ac.id = "ac-1".to_string();
        store.add_ac(&ac).unwrap();
        store
            .add_edge(&Edge::new(&spec_id, "con-1", "de-1", EdgeKind::RelatedTo))
            .unwrap();
        store
            .add_edge(&Edge::new(&spec_id, "de-1", "ac-1", EdgeKind::DerivedFrom))
            .unwrap();

        let projection = why(&store, "seedtoken", Some(&spec_id), 2, 10).unwrap();
        let types: Vec<&str> = projection.nodes.iter().map(|n| n.entity_type.as_str()).collect();
        assert!(types.contains(&"constraint"));
        assert!(types.contains(&"dead_end"));
        assert!(types.contains(&"acceptance_criterion"));
        assert!(projection.rendered.contains("@guard con-1"));
        assert!(projection.rendered.contains("@dead de-1"));
        assert!(projection.rendered.contains("@ac AC-1"));
    }

    #[test]
    fn history_marks_invalidated_records_and_supersedes_chain() {
        let (mut store, spec_id) = setup_store();
        let old = {
            let mut d = Decision::new(&spec_id, "Old choice", "old rationale");
            d.id = "dec-old".to_string();
            d
        };
        store.record_decision(&old).unwrap();
        let new = {
            let mut d = Decision::new(&spec_id, "New choice", "new rationale");
            d.id = "dec-new".to_string();
            d
        };
        store.supersede_decision(&old.id, &new).unwrap();

        let mut c = Constraint::new(&spec_id, ConstraintKind::Ubiquitous, "keep", 1);
        c.id = "con-1".to_string();
        store.add_constraint(&c).unwrap();
        store.invalidate_constraint("con-1").unwrap();

        let projection = history(&store, &spec_id).unwrap();
        assert_eq!(projection.decisions.len(), 2);
        assert_eq!(projection.constraints.len(), 1);
        let old_row = projection
            .decisions
            .iter()
            .find(|d| d.id == "dec-old")
            .unwrap();
        let ts = old_row.t_invalid.unwrap();
        assert!(projection
            .rendered
            .contains(&format!("@dec dec-old [invalidated@{ts}]")));
        assert!(projection
            .rendered
            .contains("@dec dec-new [active]"));
        assert!(projection.rendered.contains("@supersedes dec-new -> dec-old"));
        assert!(projection.rendered.contains("@guard con-1 [invalidated@"));
        assert!(!projection.rendered.contains("@guard con-1 [active]"));
        assert!(projection.rendered.contains("t_valid="));
        assert!(projection.rendered.contains("created="));
        assert!(projection.rendered.contains(&format!("invalidated={ts}")));
        let edge = &projection.edges[0];
        assert!(
            projection
                .rendered
                .contains(&format!("@supersedes dec-new -> dec-old created={}", edge.created_at))
        );
    }

    #[test]
    fn guardrails_normalizes_stored_globs_and_validates_all_before_matching() {
        let (mut store, spec_id) = setup_store();
        add_constraint(&mut store, &spec_id, "con-dot", &["./src/**"], "dot rule");
        let matched = guardrails(&store, Some(&spec_id), &["src/db/x.rs".to_string()], None)
            .unwrap();
        assert_eq!(matched.constraints.len(), 1);
        assert_eq!(matched.constraints[0].id, "con-dot");

        let bad = crate::model::Constraint::new(
            &spec_id,
            ConstraintKind::Ubiquitous,
            "bad glob after matching glob",
            1,
        );
        let mut bad = bad;
        bad.id = "con-bad".to_string();
        bad.scope_globs = vec!["src/**".to_string(), "[".to_string()];
        store.add_constraint(&bad).unwrap();
        let result = guardrails(&store, Some(&spec_id), &["src/db/x.rs".to_string()], None);
        assert!(matches!(result, Err(crate::error::SpecError::Glob(_))));
    }

    #[test]
    fn trace_uses_latest_same_second_check_and_reports_orphaned_ac_checks() {
        let (mut store, spec_id) = setup_store();
        let ac = AcceptanceCriterion::new(&spec_id, "AC-1", "desc", Some("cargo test".to_string()));
        let ac_id = ac.id.clone();
        store.add_ac(&ac).unwrap();

        let mut passing = Check::new(&spec_id, CheckPhase::After, "cargo test", 0, true, 1, "d1");
        passing.id = "chk-pass".to_string();
        passing.ac_id = Some(ac_id.clone());
        passing.timestamp = 1000;
        store.record_check(&passing).unwrap();

        let mut failing =
            Check::new(&spec_id, CheckPhase::After, "cargo test", 1, false, 1, "d2");
        failing.id = "chk-fail".to_string();
        failing.ac_id = Some(ac_id.clone());
        failing.timestamp = 1000;
        store.record_check(&failing).unwrap();

        // A check attached to an AC that was already invalidated.
        let mut invalid_ac =
            AcceptanceCriterion::new(&spec_id, "AC-OLD", "retired", None);
        invalid_ac.id = "ac-retired".to_string();
        invalid_ac.t_invalid = Some(invalid_ac.t_valid);
        store.add_ac(&invalid_ac).unwrap();
        let mut orphan =
            Check::new(&spec_id, CheckPhase::After, "cargo test old", 0, true, 1, "d3");
        orphan.id = "chk-orphan".to_string();
        orphan.ac_id = Some(invalid_ac.id.clone());
        orphan.timestamp = 1100;
        store.record_check(&orphan).unwrap();

        let projection = trace(&store, &spec_id, None).unwrap();
        assert_eq!(projection.acceptance.len(), 1);
        let traced = &projection.acceptance[0];
        assert_eq!(traced.latest_after.as_ref().map(|c| c.id.as_str()), Some("chk-fail"));
        assert_eq!(traced.state, AcEvidenceState::Failing);
        assert!(
            projection
                .unlinked_checks
                .iter()
                .any(|check| check.id == "chk-orphan")
        );
        assert!(
            !projection
                .unlinked_checks
                .iter()
                .any(|check| check.id == "chk-pass" || check.id == "chk-fail")
        );
    }

    #[test]
    fn trace_prefers_trusted_evidence_over_agent_reported_passes() {
        let (mut store, spec_id) = setup_store();
        let ac = AcceptanceCriterion::new(&spec_id, "AC-1", "desc", Some("cargo test".to_string()));
        let ac_id = ac.id.clone();
        store.add_ac(&ac).unwrap();

        let mut failing =
            Check::new(&spec_id, CheckPhase::After, "cargo test", 1, false, 1, "d1");
        failing.id = "chk-fail".to_string();
        failing.ac_id = Some(ac_id.clone());
        failing.executor = CheckExecutor::Harness;
        failing.timestamp = 100;
        store.record_check(&failing).unwrap();

        let mut agent_pass =
            Check::new(&spec_id, CheckPhase::After, "cargo test", 0, true, 1, "d2");
        agent_pass.id = "chk-agent".to_string();
        agent_pass.ac_id = Some(ac_id.clone());
        agent_pass.executor = CheckExecutor::AgentReported;
        agent_pass.timestamp = 200;
        store.record_check(&agent_pass).unwrap();

        let projection = trace(&store, &spec_id, None).unwrap();
        let traced = &projection.acceptance[0];
        assert_eq!(traced.latest_after.as_ref().map(|c| c.id.as_str()), Some("chk-fail"));
        assert_eq!(traced.state, AcEvidenceState::Failing);
        assert!(projection.rendered.contains("failing"));
        assert!(!projection.rendered.contains("passing"));

        // Agent-only evidence renders as unproven with a note.
        let (mut store, spec_id) = setup_store();
        let ac = AcceptanceCriterion::new(&spec_id, "AC-1", "desc", None);
        let ac_id = ac.id.clone();
        store.add_ac(&ac).unwrap();
        let mut agent_only =
            Check::new(&spec_id, CheckPhase::After, "cargo test", 0, true, 1, "d3");
        agent_only.ac_id = Some(ac_id);
        agent_only.executor = CheckExecutor::AgentReported;
        store.record_check(&agent_only).unwrap();
        let projection = trace(&store, &spec_id, None).unwrap();
        assert_eq!(projection.acceptance[0].state, AcEvidenceState::Unproven);
        assert!(projection.rendered.contains("unproven"));
        assert!(projection.rendered.contains("note=agent_reported_only"));
        assert!(!projection.rendered.contains("passing"));
    }

    #[test]
    fn trace_uses_trusted_checks_only_for_baseline_and_after() {
        let (mut store, spec_id) = setup_store();
        let ac = AcceptanceCriterion::new(&spec_id, "AC-1", "desc", Some("cargo test".to_string()));
        let ac_id = ac.id.clone();
        store.add_ac(&ac).unwrap();

        let mut agent_baseline =
            Check::new(&spec_id, CheckPhase::Baseline, "cargo test", 1, false, 1, "d0");
        agent_baseline.ac_id = Some(ac_id.clone());
        agent_baseline.executor = CheckExecutor::AgentReported;
        agent_baseline.timestamp = 200;
        store.record_check(&agent_baseline).unwrap();

        let mut agent_after =
            Check::new(&spec_id, CheckPhase::After, "cargo test", 0, true, 1, "d1");
        agent_after.ac_id = Some(ac_id.clone());
        agent_after.executor = CheckExecutor::AgentReported;
        agent_after.timestamp = 200;
        store.record_check(&agent_after).unwrap();

        let projection = trace(&store, &spec_id, None).unwrap();
        let traced = &projection.acceptance[0];
        assert!(traced.latest_baseline.is_none());
        assert!(traced.latest_after.is_none());
        assert!(traced.agent_reported_only);
        assert_eq!(traced.state, AcEvidenceState::Unproven);

        // Trusted checks win over newer agent-reported checks.
        let mut trusted_baseline =
            Check::new(&spec_id, CheckPhase::Baseline, "cargo test", 1, false, 1, "d0");
        trusted_baseline.ac_id = Some(ac_id.clone());
        trusted_baseline.executor = CheckExecutor::Ci;
        trusted_baseline.timestamp = 100;
        store.record_check(&trusted_baseline).unwrap();
        let mut trusted_after =
            Check::new(&spec_id, CheckPhase::After, "cargo test", 0, true, 1, "d1");
        trusted_after.ac_id = Some(ac_id);
        trusted_after.executor = CheckExecutor::Harness;
        trusted_after.timestamp = 100;
        store.record_check(&trusted_after).unwrap();

        let projection = trace(&store, &spec_id, None).unwrap();
        let traced = &projection.acceptance[0];
        assert_eq!(
            traced.latest_baseline.as_ref().map(|c| c.executor),
            Some(CheckExecutor::Ci)
        );
        assert_eq!(
            traced.latest_after.as_ref().map(|c| c.executor),
            Some(CheckExecutor::Harness)
        );
        assert!(!traced.agent_reported_only);
        assert_eq!(traced.state, AcEvidenceState::Passing);
    }

    #[test]
    fn why_resolves_check_and_completion_nodes() {
        let (mut store, spec_id) = setup_store();
        let mut seed = Decision::new(&spec_id, "Seed decision", "unique seedword rationale");
        seed.id = "dec-seed".to_string();
        store.record_decision(&seed).unwrap();

        let mut check = Check::new(&spec_id, CheckPhase::After, "cargo test why", 0, true, 5, "d");
        check.id = "chk-1".to_string();
        store.record_check(&check).unwrap();

        let mut completion = Completion::new(&spec_id, "Completed search", 1.0, 100.0);
        completion.id = "cmp-1".to_string();
        store.record_completion(&completion).unwrap();

        store
            .add_edge(&Edge::new(&spec_id, "dec-seed", "chk-1", EdgeKind::Verifies))
            .unwrap();
        store
            .add_edge(&Edge::new(&spec_id, "dec-seed", "cmp-1", EdgeKind::RelatedTo))
            .unwrap();

        let projection = why(&store, "seedword", Some(&spec_id), 1, 10).unwrap();
        let node = |entity_type: &str, id: &str| {
            projection
                .nodes
                .iter()
                .find(|node| node.entity_type == entity_type && node.entity_id == id)
        };
        assert!(node("check", "chk-1").is_some());
        assert!(node("completion", "cmp-1").is_some());
        assert!(projection.rendered.contains("@check chk-1"));
        assert!(projection.rendered.contains("@completion cmp-1"));
    }

    #[test]
    fn history_contains_all_tables_including_acs_and_dead_ends() {
        let (mut store, spec_id) = setup_store();
        let mut ac = AcceptanceCriterion::new(&spec_id, "AC-1", "works", None);
        ac.id = "ac-1".to_string();
        store.add_ac(&ac).unwrap();
        let mut de = DeadEnd::new(&spec_id, "hyp", "sig", "rule");
        de.id = "de-1".to_string();
        store.record_dead_end(&de).unwrap();
        let projection = history(&store, &spec_id).unwrap();
        assert_eq!(projection.acceptance.len(), 1);
        assert_eq!(projection.dead_ends.len(), 1);
        assert!(projection.rendered.contains("@ac AC-1 [active]"));
        assert!(projection.rendered.contains("@dead de-1 [active]"));
    }
}
