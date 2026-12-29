//! Token benchmark comparing compact IR against verbose Markdown/Spec Kit
//! style PRD + ADR + task documents rendered from the same fixture.

use super::{count_tokens, render_compact};
use crate::context::{DEFAULT_TOKENS, context};
use crate::db::Store;
use crate::error::Result;
use crate::model::{
    AcStatus, AcceptanceCriterion, Check, CheckPhase, Constraint, ConstraintKind, DeadEnd,
    Decision, Spec, SpecStatus,
};
use crate::task;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchReport {
    pub compact_tokens: usize,
    pub markdown_tokens: usize,
    pub savings_pct: f64,
    pub compact_rendered: String,
    pub markdown_rendered: String,
    pub retrieval: Vec<RetrievalRow>,
}

/// Cost of `context` for one file in a repository with `specs` finished tasks,
/// a tenth of which touched that file's directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetrievalRow {
    pub specs: usize,
    pub context_tokens: usize,
    /// Tokens of every spec printed in full, for comparison.
    pub all_specs_tokens: usize,
    /// Required lines that did not reach the agent.
    pub missing_required: usize,
    pub millis: f64,
}

fn measure_retrieval(specs: usize) -> Result<RetrievalRow> {
    let mut store = Store::open_in_memory()?;
    let mut all_specs_tokens = 0;
    let mut add = |store: &mut Store, text: &str, status: SpecStatus| -> Result<()> {
        let mut doc = task::parse(text)?;
        doc.spec.status = status;
        store.put_spec(&doc.spec, &doc.constraints, &doc.acceptance, None)?;
        all_specs_tokens += count_tokens(text);
        Ok(())
    };
    for index in 0..specs {
        let area = if index % 10 == 0 { "auth".to_string() } else { format!("area{index}") };
        let text = format!(
            "@spec task-{index} feature\ngoal: behavior {index} works under load\nin: src/{area}/**\n\
             must: keep the public API of module {index} stable\n\
             opt A*: approach {index} with a transaction | simplest\n\
             opt B: approach {index} with a cache | rejected: stale reads in case {index}\n\
             ac 1: case {index} passes | test: cargo test case_{index}"
        );
        add(&mut store, &text, SpecStatus::Closed)?;
    }
    let current = "@spec current feature\ngoal: concurrent refresh is safe\nin: src/auth/**\n\
        must: never store plaintext tokens\nmust@src/auth/**: rotate the token on use\n\
        must@src/ui/**: no inline styles\nopt A*: row locking | transactional\n\
        ac 1: reused token is rejected | test: cargo test reuse\n\
        ac 2: parallel refresh issues one token | test: cargo test parallel";
    add(&mut store, current, SpecStatus::Active)?;

    let paths = ["src/auth/refresh.rs".to_string()];
    let start = Instant::now();
    let found =
        context(&mut store, Path::new("."), Some("current"), &paths, DEFAULT_TOKENS)?;
    let millis = start.elapsed().as_secs_f64() * 1000.0;
    let missing = |line: &&String| !found.rendered.lines().any(|shown| shown == line.as_str());
    Ok(RetrievalRow {
        specs,
        context_tokens: count_tokens(&found.rendered),
        all_specs_tokens,
        missing_required: found.required.iter().filter(missing).count(),
        millis,
    })
}

struct Fixture {
    spec: Spec,
    constraints: Vec<Constraint>,
    acs: Vec<AcceptanceCriterion>,
    checks: Vec<Check>,
    dead_ends: Vec<DeadEnd>,
    decisions: Vec<Decision>,
}

fn sample_spec() -> Spec {
    Spec {
        id: "spec-search".to_string(),
        title: "Workspace Full-Text Search".to_string(),
        goal: "Find specs, constraints, decisions, and dead ends by keyword in under 100ms."
            .to_string(),
        status: SpecStatus::Active,
        scope_allow: vec!["src/**".to_string(), "tests/**".to_string()],
        scope_modify: vec!["src/db/**".to_string(), "src/query/**".to_string()],
        scope_forbid: vec!["stack-guard/**".to_string(), "vendor/**".to_string()],
        kb_refs: vec!["kb://sqlite-fts5".to_string()],
        symbol_refs: vec!["Store::search_fts".to_string()],
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
        approved_at: None,
        approved_digest: None,
        base_sha: None,
        approval_required: true,
        rev: 1,
        brief: None,
    }
}

fn sample_constraints(spec_id: &str) -> Vec<Constraint> {
    let mk = |id: &str, kind: ConstraintKind, statement: &str, globs: &[&str], priority: i32| {
        let mut c = Constraint::new(spec_id, kind, statement, priority);
        c.id = id.to_string();
        c.scope_globs = globs.iter().map(|g| (*g).to_string()).collect();
        c
    };
    vec![
        mk(
            "con-fts",
            ConstraintKind::Ubiquitous,
            "Search goes through Store::search_fts.",
            &["src/query/**"],
            5,
        ),
        mk(
            "con-escape",
            ConstraintKind::EventDriven,
            "Escape user terms before FTS5 MATCH.",
            &["src/db/**"],
            5,
        ),
        mk(
            "con-no-delete",
            ConstraintKind::Unwanted,
            "Never hard delete history rows.",
            &[],
            1,
        ),
    ]
}

fn sample_acs(spec_id: &str) -> Vec<AcceptanceCriterion> {
    let mk = |id: &str, code: &str, desc: &str, cmd: &str, status: AcStatus| {
        let mut ac = AcceptanceCriterion::new(spec_id, code, desc, Some(cmd.to_string()));
        ac.id = id.to_string();
        ac.status = status;
        ac
    };
    vec![
        mk(
            "ac-hit",
            "AC-1",
            "Indexed terms return ranked hits.",
            "cargo test search_hits",
            AcStatus::Passing,
        ),
        mk(
            "ac-escape",
            "AC-2",
            "Quotes never cause FTS syntax errors.",
            "cargo test fts_escape",
            AcStatus::Passing,
        ),
        mk(
            "ac-invalid",
            "AC-3",
            "Invalidated rows vanish from search.",
            "cargo test skip_invalid",
            AcStatus::Pending,
        ),
    ]
}

fn sample_checks(spec_id: &str, acs: &[AcceptanceCriterion]) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut push = |code: &str,
                    phase: CheckPhase,
                    command: &str,
                    exit_code: i32,
                    passed: bool,
                    duration_ms: i64,
                    digest: &str,
                    timestamp: i64| {
        let Some(ac) = acs.iter().find(|ac| ac.code == code) else {
            return;
        };
        let mut check = Check::new(
            spec_id,
            phase,
            command,
            exit_code,
            passed,
            duration_ms,
            digest,
        );
        check.ac_id = Some(ac.id.clone());
        check.timestamp = timestamp;
        checks.push(check);
    };
    push(
        "AC-1",
        CheckPhase::Baseline,
        "cargo test search_hits",
        101,
        false,
        240,
        "digest-hit-baseline",
        1_700_000_100,
    );
    push(
        "AC-1",
        CheckPhase::After,
        "cargo test search_hits",
        0,
        true,
        185,
        "digest-hit-after",
        1_700_000_200,
    );
    push(
        "AC-2",
        CheckPhase::Baseline,
        "cargo test fts_escape",
        1,
        false,
        120,
        "digest-escape-baseline",
        1_700_000_110,
    );
    push(
        "AC-2",
        CheckPhase::After,
        "cargo test fts_escape",
        0,
        true,
        95,
        "digest-escape-after",
        1_700_000_210,
    );
    checks
}

fn sample_dead_ends(spec_id: &str) -> Vec<DeadEnd> {
    let mut de = DeadEnd::new(
        spec_id,
        "Use SQL LIKE for substring search.",
        "Full scans on every keystroke.",
        "Need an indexed tokenizer.",
    );
    de.id = "de-like".to_string();
    de.scope_globs = vec!["src/db/**".to_string()];
    vec![de]
}

fn sample_decisions(spec_id: &str) -> Vec<Decision> {
    let mk = |id: &str, title: &str, why: &str, rej: &[&str]| {
        let mut d = Decision::new(spec_id, title, why);
        d.id = id.to_string();
        d.alternatives_rejected = rej.iter().map(|r| (*r).to_string()).collect();
        d
    };
    vec![mk(
        "dec-fts5",
        "Use SQLite FTS5.",
        "Bundled and supports ranking.",
        &["SQL LIKE", "external service"],
    )]
}

fn sample_fixture() -> Fixture {
    let spec = sample_spec();
    let constraints = sample_constraints(&spec.id);
    let acs = sample_acs(&spec.id);
    let checks = sample_checks(&spec.id, &acs);
    let dead_ends = sample_dead_ends(&spec.id);
    let decisions = sample_decisions(&spec.id);
    Fixture {
        spec,
        constraints,
        acs,
        checks,
        dead_ends,
        decisions,
    }
}

fn fixture_summaries(fixture: &Fixture) -> Vec<(String, String)> {
    let marker = |check: Option<&&Check>| match check {
        None => "none",
        Some(check) if check.stale => "stale",
        Some(check) if check.passed => "ok",
        Some(_) => "fail",
    };
    fixture
        .acs
        .iter()
        .map(|ac| {
            let ac_checks: Vec<&Check> = fixture
                .checks
                .iter()
                .filter(|check| check.ac_id.as_deref() == Some(ac.id.as_str()))
                .collect();
            let latest_baseline = ac_checks
                .iter()
                .rev()
                .find(|check| check.phase == CheckPhase::Baseline);
            let latest_after = ac_checks
                .iter()
                .rev()
                .find(|check| check.phase == CheckPhase::After);
            let state = match latest_after {
                Some(after) if after.stale => "stale",
                Some(after) if !after.passed => "failing",
                Some(_) if ac.status == AcStatus::Stale => "stale",
                Some(_) => "passing",
                None if ac.status == AcStatus::Stale => "stale",
                None if ac.status == AcStatus::Failing => "failing",
                None => "unproven",
            };
            (
                ac.id.clone(),
                format!(
                    "{} (baseline={}, after={}, n={})",
                    state,
                    marker(latest_baseline),
                    marker(latest_after),
                    ac_checks.len()
                ),
            )
        })
        .collect()
}

fn list_or_none(values: &[String]) -> String {
    if values.is_empty() {
        "none".to_string()
    } else {
        values.join(", ")
    }
}

fn render_markdown_document(fixture: &Fixture) -> String {
    let spec = &fixture.spec;
    let mut out = String::new();
    out.push_str(&format!(
        "# Product Requirements Document: {}\n\n",
        spec.title
    ));
    out.push_str("## Overview\n");
    out.push_str(&format!(
        "This document describes the requirements for \"{}\". The stated goal is: {}\n\n",
        spec.title, spec.goal
    ));
    out.push_str("## Status and Scope\n");
    out.push_str(&format!(
        "- Status: {}\n- Allowed paths: {}\n- Mutable paths: {}\n- Forbidden paths: {}\n- Knowledge base references: {}\n- Symbol references: {}\n\n",
        spec.status,
        list_or_none(&spec.scope_allow),
        list_or_none(&spec.scope_modify),
        list_or_none(&spec.scope_forbid),
        list_or_none(&spec.kb_refs),
        list_or_none(&spec.symbol_refs),
    ));

    out.push_str("## Constraints and Guardrails\n\n");
    for constraint in &fixture.constraints {
        out.push_str(&format!(
            "### {} ({}, priority {})\n- Statement: {}\n- Scope globs: {}\n\n",
            constraint.id,
            constraint.kind,
            constraint.priority,
            constraint.statement,
            list_or_none(&constraint.scope_globs),
        ));
    }

    out.push_str("## Acceptance Criteria\n\n");
    for ac in &fixture.acs {
        out.push_str(&format!(
            "### {} ({})\n- Status: {}\n- Description: {}\n- Verification command: {}\n\n",
            ac.code,
            ac.id,
            ac.status,
            ac.description,
            ac.verification_cmd.as_deref().unwrap_or("none"),
        ));
    }

    out.push_str("## Verification Evidence\n\n");
    for check in &fixture.checks {
        out.push_str(&format!(
            "- Check {} for {} during {} phase ran `{}` and exited {} (passed={}, stale={}, executor={}, duration={}ms, digest={}).\n",
            check.id,
            check.ac_id.as_deref().unwrap_or("unlinked"),
            check.phase,
            check.command,
            check.exit_code,
            check.passed,
            check.stale,
            check.executor,
            check.duration_ms,
            check.input_digest,
        ));
    }
    out.push('\n');

    out.push_str("## Rejected Approaches and Dead Ends\n\n");
    for dead_end in &fixture.dead_ends {
        out.push_str(&format!(
            "### {}\n- Hypothesis: {}\n- Failure signal: {}\n- Constraint discovered: {}\n- Scope globs: {}\n\n",
            dead_end.id,
            dead_end.hypothesis,
            dead_end.failure_signal,
            dead_end.constraint_discovered,
            list_or_none(&dead_end.scope_globs),
        ));
    }

    out.push_str("## Architecture Decisions\n\n");
    for decision in &fixture.decisions {
        out.push_str(&format!(
            "### {}\n- Decision: {}\n- Rationale: {}\n- Alternatives rejected: {}\n\n",
            decision.id,
            decision.title,
            decision.rationale,
            list_or_none(&decision.alternatives_rejected),
        ));
    }

    out.push_str("## Implementation Tasks\n\n");
    for constraint in &fixture.constraints {
        out.push_str(&format!(
            "- [ ] Enforce constraint {}: {}\n",
            constraint.id, constraint.statement
        ));
    }
    for ac in &fixture.acs {
        out.push_str(&format!(
            "- [ ] Satisfy {}: {}\n",
            ac.code, ac.description
        ));
    }
    for decision in &fixture.decisions {
        out.push_str(&format!(
            "- [ ] Follow decision {}: {}\n",
            decision.id, decision.title
        ));
    }
    out.push_str("\n## Verification Checklist\n");
    for ac in &fixture.acs {
        out.push_str(&format!(
            "- [ ] Verify {} with `{}`\n",
            ac.code,
            ac.verification_cmd.as_deref().unwrap_or("manual check")
        ));
    }
    for dead_end in &fixture.dead_ends {
        out.push_str(&format!(
            "- [ ] Avoid repeating dead end {}: {}\n",
            dead_end.id, dead_end.hypothesis
        ));
    }
    out
}

/// Run the benchmark comparing compact IR against verbose Markdown/Spec Kit
/// style documentation rendered from the same fixture data.
pub fn run_benchmark() -> Result<BenchReport> {
    let fixture = sample_fixture();
    let summaries = fixture_summaries(&fixture);
    let compact_rendered = render_compact(
        &fixture.spec,
        &fixture.constraints,
        &fixture.acs,
        &summaries,
        &fixture.dead_ends,
        &fixture.decisions,
        None,
    );
    let markdown_rendered = render_markdown_document(&fixture);

    let compact_tokens = count_tokens(&compact_rendered);
    let markdown_tokens = count_tokens(&markdown_rendered);
    let savings_pct = if markdown_tokens == 0 {
        0.0
    } else {
        (1.0 - compact_tokens as f64 / markdown_tokens as f64) * 100.0
    };

    let retrieval = [5, 50, 500].into_iter().map(measure_retrieval).collect::<Result<_>>()?;

    Ok(BenchReport {
        compact_tokens,
        markdown_tokens,
        savings_pct,
        compact_rendered,
        markdown_rendered,
        retrieval,
    })
}

/// Human-readable benchmark summary for the CLI.
pub fn render_bench_text(report: &BenchReport) -> String {
    let mut retrieval =
        "context for one file:\nspecs  tokens  all_specs  missing_required  ms".to_string();
    for row in &report.retrieval {
        retrieval.push_str(&format!(
            "\n{:>5}  {:>6}  {:>9}  {:>16}  {:.1}",
            row.specs, row.context_tokens, row.all_specs_tokens, row.missing_required, row.millis
        ));
    }
    format!(
        "compact_ir: {} tokens\nmarkdown_spec_kit: {} tokens\nsavings: {:.1}%\n\n{retrieval}\n\n{}",
        report.compact_tokens, report.markdown_tokens, report.savings_pct, report.compact_rendered
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_ir_is_much_smaller_than_markdown_and_within_range() {
        let report = run_benchmark().unwrap();
        assert!(
            (150..=350).contains(&report.compact_tokens),
            "compact tokens {} outside 150-350",
            report.compact_tokens
        );
        assert!(
            report.markdown_tokens > report.compact_tokens,
            "markdown {} should exceed compact {}",
            report.markdown_tokens,
            report.compact_tokens
        );
        assert!(
            report.savings_pct > 40.0,
            "savings {:.1}% should exceed 40%",
            report.savings_pct
        );
    }

    #[test]
    fn context_stays_small_and_complete_as_history_grows() {
        for row in run_benchmark().unwrap().retrieval {
            // The notice about omitted lines may exceed the budget slightly.
            assert!(row.context_tokens <= DEFAULT_TOKENS + 10, "{row:?}");
            assert_eq!(row.missing_required, 0, "{row:?}");
        }
    }

    #[test]
    fn report_renders_expected_sections() {
        let report = run_benchmark().unwrap();
        assert!(report.compact_rendered.contains("@spec spec-search"));
        assert!(report.compact_rendered.contains("@guard"));
        assert!(report.compact_rendered.contains("@ac AC-1"));
        assert!(report.compact_rendered.contains("@dead"));
        assert!(report.compact_rendered.contains("@dec"));
    }

    #[test]
    fn both_formats_are_rendered_from_the_same_fixture() {
        let fixture = sample_fixture();
        let markdown = render_markdown_document(&fixture);
        let summaries = fixture_summaries(&fixture);
        let compact = render_compact(
            &fixture.spec,
            &fixture.constraints,
            &fixture.acs,
            &summaries,
            &fixture.dead_ends,
            &fixture.decisions,
            None,
        );
        assert!(markdown.contains(&fixture.spec.title));
        assert!(markdown.contains(&fixture.spec.goal));
        for constraint in &fixture.constraints {
            assert!(markdown.contains(&constraint.statement));
            assert!(compact.contains(&constraint.statement));
        }
        for ac in &fixture.acs {
            assert!(markdown.contains(&ac.description));
            assert!(compact.contains(&ac.description));
        }
        for check in &fixture.checks {
            assert!(markdown.contains(&check.command));
            assert!(compact.contains(&check.command));
        }
        for dead_end in &fixture.dead_ends {
            assert!(markdown.contains(&dead_end.hypothesis));
            assert!(compact.contains(&dead_end.hypothesis));
        }
        for decision in &fixture.decisions {
            assert!(markdown.contains(&decision.title));
            assert!(compact.contains(&decision.title));
        }
    }
}
