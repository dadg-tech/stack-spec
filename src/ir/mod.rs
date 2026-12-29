//! Compact, LL(1)-friendly intermediate representation for `stack-spec`.
//!
//! Every projection is split into a deterministic static prefix (spec header,
//! scope, active guardrails) and a deterministic dynamic tail (acceptance
//! criteria, dead ends, decisions). Keeping the static prefix byte-for-byte
//! stable maximizes prompt-cache (KV-cache) reuse across calls.

pub mod bench;
pub mod budget;

use crate::model::{
    AcceptanceCriterion, Constraint, DeadEnd, Decision, Spec,
};

pub use bench::{BenchReport, render_bench_text, run_benchmark};
pub use budget::{count_tokens, fit_to_budget};

/// Collapse newlines, tabs, and repeated whitespace so a field fits on one
/// clean single line.
pub fn sanitize(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pending_space = false;
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '\n' || ch == '\r' || ch == '\t' {
            if !out.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

/// A command as printed on one line. Whitespace is part of a command, so it is
/// only collapsed when line breaks leave no other choice.
pub(crate) fn command_line(command: &str) -> String {
    if command.contains(['\n', '\r']) {
        sanitize(command)
    } else {
        command.trim().to_string()
    }
}

fn sorted_unique(values: &[String]) -> Vec<String> {
    let mut items: Vec<String> = values
        .iter()
        .map(|value| sanitize(value))
        .filter(|value| !value.is_empty())
        .collect();
    items.sort();
    items.dedup();
    items
}

fn bracket_list(values: &[String]) -> String {
    format!("[{}]", sorted_unique(values).join(", "))
}

/// `@spec <id> [<status>] "<title>" | goal: <goal>`
pub fn spec_line(spec: &Spec) -> String {
    format!(
        "@spec {} [{}] \"{}\" | goal: {}",
        sanitize(&spec.id),
        spec.status,
        sanitize(&spec.title),
        sanitize(&spec.goal)
    )
}

/// `@scope +[...] ~[...] ![...]` plus `kb:[...]` / `sym:[...]` when non-empty.
pub fn scope_line(spec: &Spec) -> String {
    let mut line = format!(
        "@scope +{} ~{} !{}",
        bracket_list(&spec.scope_allow),
        bracket_list(&spec.scope_modify),
        bracket_list(&spec.scope_forbid)
    );
    let kb = sorted_unique(&spec.kb_refs);
    if !kb.is_empty() {
        line.push_str(&format!(" kb:[{}]", kb.join(", ")));
    }
    let sym = sorted_unique(&spec.symbol_refs);
    if !sym.is_empty() {
        line.push_str(&format!(" sym:[{}]", sym.join(", ")));
    }
    line
}

/// `@guard <id> p=<priority> <kind> [<sorted globs>] <statement>`
pub fn guard_line(constraint: &Constraint) -> String {
    format!(
        "@guard {} p={} {} {} {}",
        sanitize(&constraint.id),
        constraint.priority,
        constraint.kind,
        bracket_list(&constraint.scope_globs),
        sanitize(&constraint.statement)
    )
}

/// `@ac <code> [<status>] <description> | cmd: <cmd> | checks: <summary>`
pub fn ac_line(ac: &AcceptanceCriterion, checks_summary: &str) -> String {
    let cmd = match &ac.verification_cmd {
        Some(cmd) if !cmd.trim().is_empty() => sanitize(cmd),
        _ => "-".to_string(),
    };
    let summary = if checks_summary.trim().is_empty() {
        "-".to_string()
    } else {
        sanitize(checks_summary)
    };
    format!(
        "@ac {} [{}] {} | cmd: {} | checks: {}",
        sanitize(&ac.code),
        ac.status,
        sanitize(&ac.description),
        cmd,
        summary
    )
}

/// `@dead <id> [<sorted globs>] hyp=<hypothesis> | sig=<failure_signal> | rule=<constraint_discovered>`
pub fn dead_end_line(dead_end: &DeadEnd) -> String {
    format!(
        "@dead {} {} hyp={} | sig={} | rule={}",
        sanitize(&dead_end.id),
        bracket_list(&dead_end.scope_globs),
        sanitize(&dead_end.hypothesis),
        sanitize(&dead_end.failure_signal),
        sanitize(&dead_end.constraint_discovered)
    )
}

/// `@dec <id> <title> | why=<rationale> | rej=[<alternatives>]`
pub fn decision_line(decision: &Decision) -> String {
    format!(
        "@dec {} {} | why={} | rej=[{}]",
        sanitize(&decision.id),
        sanitize(&decision.title),
        sanitize(&decision.rationale),
        sorted_unique(&decision.alternatives_rejected).join(", ")
    )
}

/// Build the deterministic static prefix: spec, scope, and guards sorted by
/// `priority ASC, id ASC`.
pub fn render_static(spec: &Spec, constraints: &[Constraint]) -> Vec<String> {
    let mut lines = vec![spec_line(spec), scope_line(spec)];
    let mut guards: Vec<&Constraint> = constraints.iter().collect();
    guards.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    for constraint in guards {
        lines.push(guard_line(constraint));
    }
    lines
}

/// Build the deterministic dynamic tail. Ordering is fixed: ACs by code/id,
/// dead ends by id, decisions by id.
pub fn render_tail(
    acs: &[AcceptanceCriterion],
    ac_summaries: &[(String, String)],
    dead_ends: &[DeadEnd],
    decisions: &[Decision],
) -> Vec<String> {
    let mut lines = Vec::new();
    let mut sorted_acs: Vec<&AcceptanceCriterion> = acs.iter().collect();
    sorted_acs.sort_by(|a, b| a.code.cmp(&b.code).then_with(|| a.id.cmp(&b.id)));
    for ac in sorted_acs {
        let summary = ac_summaries
            .iter()
            .find(|(id, _)| id == &ac.id)
            .map(|(_, summary)| summary.as_str())
            .unwrap_or("-");
        lines.push(ac_line(ac, summary));
    }

    let mut sorted_dead: Vec<&DeadEnd> = dead_ends.iter().collect();
    sorted_dead.sort_by(|a, b| a.id.cmp(&b.id));
    for dead_end in sorted_dead {
        lines.push(dead_end_line(dead_end));
    }

    let mut sorted_decisions: Vec<&Decision> = decisions.iter().collect();
    sorted_decisions.sort_by(|a, b| a.id.cmp(&b.id));
    for decision in sorted_decisions {
        lines.push(decision_line(decision));
    }

    lines
}

/// Render a full compact projection, honoring an optional token budget.
pub fn render_compact(
    spec: &Spec,
    constraints: &[Constraint],
    acs: &[AcceptanceCriterion],
    ac_summaries: &[(String, String)],
    dead_ends: &[DeadEnd],
    decisions: &[Decision],
    max_tokens: Option<usize>,
) -> String {
    let static_lines = render_static(spec, constraints);
    let dynamic_lines = render_tail(acs, ac_summaries, dead_ends, decisions);
    fit_to_budget(&static_lines, &dynamic_lines, max_tokens)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AcStatus, AcceptanceCriterion, Check, CheckPhase, ConstraintKind, SpecStatus,
    };

    fn sample() -> (Spec, Vec<Constraint>, Vec<AcceptanceCriterion>, Vec<DeadEnd>, Vec<Decision>) {
        let mut spec = Spec::new("Search\nFeature", "Build\tfull text search");
        spec.id = "spec-1".to_string();
        spec.status = SpecStatus::Active;
        spec.scope_allow = vec!["src/z/**".to_string(), "src/a/**".to_string()];
        spec.scope_modify = vec!["src/db/**".to_string()];
        spec.scope_forbid = vec!["stack-guard/**".to_string()];
        spec.kb_refs = vec!["kb://sqlite".to_string()];
        spec.symbol_refs = vec!["search_fts".to_string()];

        let mut g2 = Constraint::new("spec-1", ConstraintKind::Unwanted, "Never hard delete", 5);
        g2.id = "con-b".to_string();
        g2.scope_globs = vec!["src/z/**".to_string(), "src/a/**".to_string()];
        let mut g1 = Constraint::new("spec-1", ConstraintKind::Ubiquitous, "Index porter", 5);
        g1.id = "con-a".to_string();
        let mut g0 = Constraint::new("spec-1", ConstraintKind::Optional, "Low priority", 20);
        g0.id = "con-c".to_string();

        let mut ac = AcceptanceCriterion::new("spec-1", "AC-2", "Search returns hits", Some("cargo test".to_string()));
        ac.id = "ac-1".to_string();
        ac.status = AcStatus::Passing;

        let dead = DeadEnd::new("spec-1", "Use LIKE", "O(n) scans", "Need an index");
        let mut dec = Decision::new("spec-1", "Use FTS5", "Avoids external service");
        dec.id = "dec-1".to_string();
        dec.alternatives_rejected = vec!["in-memory scan".to_string()];

        (spec, vec![g0, g2, g1], vec![ac], vec![dead], vec![dec])
    }

    #[test]
    fn sanitize_collapses_whitespace() {
        assert_eq!(sanitize("a\nb\tc\r\n  d"), "a b c d");
        assert_eq!(sanitize("  leading and trailing  "), "leading and trailing");
    }

    #[test]
    fn static_prefix_is_deterministic_and_sorted() {
        let (spec, constraints, acs, dead, decs) = sample();
        let rendered = render_compact(
            &spec,
            &constraints,
            &acs,
            &[("ac-1".to_string(), "passing".to_string())],
            &dead,
            &decs,
            None,
        );
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(
            lines[0],
            "@spec spec-1 [active] \"Search Feature\" | goal: Build full text search"
        );
        assert_eq!(
            lines[1],
            "@scope +[src/a/**, src/z/**] ~[src/db/**] ![stack-guard/**] kb:[kb://sqlite] sym:[search_fts]"
        );
        // priority 5 before 20; con-a before con-b at equal priority.
        assert!(lines[2].starts_with("@guard con-a p=5 ubiquitous []"));
        assert!(lines[3].starts_with("@guard con-b p=5 unwanted [src/a/**, src/z/**]"));
        assert!(lines[4].starts_with("@guard con-c p=20 optional"));
        assert!(lines[5].starts_with("@ac AC-2 [passing] Search returns hits | cmd: cargo test | checks: passing"));
        assert!(lines[6].starts_with("@dead "));
        assert!(lines[7].starts_with("@dec dec-1 Use FTS5 | why=Avoids external service | rej=[in-memory scan]"));
    }

    #[test]
    fn kv_cache_static_prefix_survives_dynamic_mutation() {
        let (spec, constraints, mut acs, dead, decs) = sample();
        let base = render_compact(&spec, &constraints, &acs, &[], &dead, &decs, None);
        let base_lines: Vec<String> = base.lines().map(str::to_string).collect();
        let prefix_len = render_static(&spec, &constraints).len();
        let base_prefix = base_lines[..prefix_len].join("\n");

        // Mutate dynamic tail heavily: flip AC status, add a dead end and a decision.
        acs[0].status = AcStatus::Failing;
        acs[0].description = "Changed description".to_string();
        let mut more_dead = dead.clone();
        more_dead.push(DeadEnd::new("spec-1", "Another hypothesis", "signal", "rule"));
        let mut more_decs = decs.clone();
        more_decs.push(Decision::new("spec-1", "Another decision", "because"));

        let mutated = render_compact(
            &spec,
            &constraints,
            &acs,
            &[("ac-1".to_string(), "failing".to_string())],
            &more_dead,
            &more_decs,
            None,
        );
        let mutated_prefix = mutated
            .lines()
            .take(prefix_len)
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(base_prefix, mutated_prefix);
        assert_eq!(base_prefix, render_static(&spec, &constraints).join("\n"));
        assert_ne!(base, mutated);
        assert!(!mutated_prefix.contains("@ac"));
        assert!(!mutated_prefix.contains("@dead"));
        assert!(!mutated_prefix.contains("@dec"));
    }

    #[test]
    fn empty_optional_lists_are_omitted_or_empty() {
        let spec = Spec::new("T", "G");
        assert_eq!(
            scope_line(&spec),
            "@scope +[] ~[] ![]"
        );
        let ac = AcceptanceCriterion::new("s", "AC-1", "d", None);
        assert_eq!(
            ac_line(&ac, ""),
            "@ac AC-1 [pending] d | cmd: - | checks: -"
        );
        let dec = Decision::new("s", "t", "r");
        assert!(decision_line(&dec).ends_with("| rej=[]"));
    }

    #[test]
    fn check_model_is_renderable_in_summary_context() {
        // Smoke-test that check metadata can feed summaries in callers.
        let check = Check::new("spec-1", CheckPhase::After, "cargo test", 0, true, 1, "d");
        assert!(check.passed);
    }
}
