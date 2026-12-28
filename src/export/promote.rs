//! Deterministic Markdown promotion export for `local-kb` (`kb_capture`).

use crate::db::Store;
use crate::error::Result;
use crate::model::{Constraint, DeadEnd, Decision, EdgeKind, Spec};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromoteExport {
    pub spec_id: String,
    pub title: String,
    pub status: String,
    pub markdown: String,
    pub decisions: Vec<Decision>,
    pub dead_ends: Vec<DeadEnd>,
    pub rejected_options: Vec<String>,
    pub invariants: Vec<Constraint>,
}

/// Build a clean Markdown export containing `#decision`, `#rejected-options`,
/// and `#invariants` sections for capture into `local-kb`.
pub fn promote(store: &Store, spec_id: &str) -> Result<PromoteExport> {
    let spec = store.get_spec(spec_id)?;
    let mut active_decisions = store.list_active_decisions(spec_id)?;
    active_decisions.sort_by(|a, b| a.id.cmp(&b.id));
    let all_decisions = store.list_all_decisions(spec_id)?;
    let mut active_dead_ends = store.list_active_dead_ends(spec_id)?;
    active_dead_ends.sort_by(|a, b| a.id.cmp(&b.id));
    let mut invariants = store.list_active_constraints(spec_id)?;
    invariants.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.id.cmp(&b.id))
    });
    let edges = store.list_edges_for_spec(spec_id)?;

    let decision_titles: HashMap<&str, &str> = all_decisions
        .iter()
        .map(|decision| (decision.id.as_str(), decision.title.as_str()))
        .collect();

    let mut rejected_options: Vec<String> = Vec::new();
    for decision in &active_decisions {
        for alternative in &decision.alternatives_rejected {
            rejected_options.push(alternative.clone());
        }
    }
    for dead_end in &active_dead_ends {
        rejected_options.push(dead_end.hypothesis.clone());
    }

    let markdown = render_promote_markdown(
        &spec,
        &active_decisions,
        &active_dead_ends,
        &invariants,
        &edges,
        &decision_titles,
    );

    Ok(PromoteExport {
        spec_id: spec.id,
        title: spec.title,
        status: spec.status.to_string(),
        markdown,
        decisions: active_decisions,
        dead_ends: active_dead_ends,
        rejected_options,
        invariants,
    })
}

/// Collapse all whitespace runs (including newlines) so stored text can never
/// inject a new Markdown block or heading into a single-line construct.
fn single_line(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Delimiter-aware inline code span: picks a backtick run longer than any run
/// inside the content, padding with spaces when the content starts or ends
/// with a backtick or space.
fn code_span(input: &str) -> String {
    let text = single_line(input);
    if text.is_empty() {
        return "` `".to_string();
    }
    let mut longest = 0usize;
    let mut current = 0usize;
    for ch in text.chars() {
        if ch == '`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    let delim = "`".repeat(longest + 1);
    let needs_pad = text.starts_with('`')
        || text.ends_with('`')
        || text.starts_with(' ')
        || text.ends_with(' ');
    if needs_pad {
        format!("{delim} {text} {delim}")
    } else {
        format!("{delim}{text}{delim}")
    }
}

fn format_globs(values: &[String]) -> String {
    let mut globs: Vec<String> = values.iter().map(|glob| single_line(glob)).collect();
    globs.sort();
    globs.dedup();
    globs.join(", ")
}

fn render_promote_markdown(
    spec: &Spec,
    decisions: &[Decision],
    dead_ends: &[DeadEnd],
    invariants: &[Constraint],
    edges: &[crate::model::Edge],
    decision_titles: &HashMap<&str, &str>,
) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("# {}", single_line(&spec.title)));
    lines.push(String::new());
    lines.push(format!("- Spec: {}", code_span(&spec.id)));
    lines.push(format!("- Status: {}", code_span(spec.status.as_str())));
    lines.push(format!("- Goal: {}", single_line(&spec.goal)));
    if !spec.kb_refs.is_empty() {
        let mut refs = spec.kb_refs.clone();
        refs.sort();
        refs.dedup();
        let rendered: Vec<String> = refs
            .iter()
            .map(|reference| code_span(reference))
            .collect();
        lines.push(format!("- KB refs: {}", rendered.join(", ")));
    }
    if !spec.symbol_refs.is_empty() {
        let mut symbols = spec.symbol_refs.clone();
        symbols.sort();
        symbols.dedup();
        let rendered: Vec<String> = symbols
            .iter()
            .map(|symbol| code_span(&format!("symbol_id: {symbol}")))
            .collect();
        lines.push(format!("- Symbol refs: {}", rendered.join(", ")));
    }
    lines.push(String::new());

    // #decision
    lines.push("## #decision".to_string());
    lines.push(String::new());
    if decisions.is_empty() {
        lines.push("_No active decisions._".to_string());
        lines.push(String::new());
    } else {
        for decision in decisions {
            lines.push(format!(
                "### {} ({})",
                single_line(&decision.title),
                code_span(&decision.id)
            ));
            lines.push(String::new());
            lines.push(format!("- Rationale: {}", single_line(&decision.rationale)));
            if !decision.alternatives_rejected.is_empty() {
                let alternatives: Vec<String> = decision
                    .alternatives_rejected
                    .iter()
                    .map(|alternative| single_line(alternative))
                    .collect();
                lines.push(format!(
                    "- Rejected alternatives: {}",
                    alternatives.join("; ")
                ));
            }
            if !decision.kb_refs.is_empty() {
                let refs: Vec<String> = decision
                    .kb_refs
                    .iter()
                    .map(|reference| code_span(reference))
                    .collect();
                lines.push(format!("- KB: {}", refs.join(", ")));
            }
            if !decision.symbol_refs.is_empty() {
                let symbols: Vec<String> = decision
                    .symbol_refs
                    .iter()
                    .map(|symbol| code_span(&format!("symbol_id: {symbol}")))
                    .collect();
                lines.push(format!("- Symbols: {}", symbols.join(", ")));
            }
            for edge in edges {
                if edge.kind == EdgeKind::Supersedes && edge.from_id == decision.id {
                    let title = decision_titles
                        .get(edge.to_id.as_str())
                        .copied()
                        .unwrap_or("unknown");
                    lines.push(format!(
                        "- Supersedes: {} ({})",
                        single_line(title),
                        code_span(&edge.to_id)
                    ));
                }
            }
            lines.push(String::new());
        }
    }

    // #rejected-options
    lines.push("## #rejected-options".to_string());
    lines.push(String::new());
    if decisions.iter().all(|d| d.alternatives_rejected.is_empty()) && dead_ends.is_empty() {
        lines.push("_No rejected options recorded._".to_string());
        lines.push(String::new());
    } else {
        for decision in decisions {
            for alternative in &decision.alternatives_rejected {
                lines.push(format!(
                    "- {} — rejected in {} ({})",
                    single_line(alternative),
                    code_span(&decision.id),
                    single_line(&decision.title)
                ));
            }
        }
        for dead_end in dead_ends {
            lines.push(format!(
                "- **{}** ({})",
                single_line(&dead_end.hypothesis),
                code_span(&dead_end.id)
            ));
            lines.push(format!(
                "  - Failure signal: {}",
                single_line(&dead_end.failure_signal)
            ));
            lines.push(format!(
                "  - Constraint discovered: {}",
                single_line(&dead_end.constraint_discovered)
            ));
            if !dead_end.scope_globs.is_empty() {
                lines.push(format!(
                    "  - Scope: {}",
                    format_globs(&dead_end.scope_globs)
                ));
            }
        }
        lines.push(String::new());
    }

    // #invariants
    lines.push("## #invariants".to_string());
    lines.push(String::new());
    if invariants.is_empty() {
        lines.push("_No active invariants._".to_string());
        lines.push(String::new());
    } else {
        for constraint in invariants {
            let mut line = format!(
                "- [p{}] **{}** ({}) {}",
                constraint.priority,
                constraint.kind,
                code_span(&constraint.id),
                single_line(&constraint.statement)
            );
            if !constraint.scope_globs.is_empty() {
                line.push_str(&format!(
                    " (scope: {})",
                    format_globs(&constraint.scope_globs)
                ));
            }
            lines.push(line);
        }
        lines.push(String::new());
    }

    lines.push("### Scope boundaries".to_string());
    lines.push(String::new());
    lines.push(format!(
        "- Allow (`+`): {}",
        format_list(&spec.scope_allow)
    ));
    lines.push(format!(
        "- Modify (`~`): {}",
        format_list(&spec.scope_modify)
    ));
    lines.push(format!(
        "- Forbid (`!`): {}",
        format_list(&spec.scope_forbid)
    ));
    lines.push(String::new());

    lines.join("\n")
}

fn format_list(values: &[String]) -> String {
    if values.is_empty() {
        "(none)".to_string()
    } else {
        let mut sorted: Vec<String> = values.iter().map(|value| single_line(value)).collect();
        sorted.sort();
        sorted.dedup();
        sorted.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AcceptanceCriterion, ConstraintKind, DeadEnd, Decision, Edge, EdgeKind, Spec, SpecStatus,
    };

    #[test]
    fn promote_renders_sections_pointers_and_active_records_only() {
        let mut store = Store::open_in_memory().unwrap();
        let mut spec = Spec::new("Search Feature", "Build full text search");
        spec.id = "spec-promote".to_string();
        spec.status = SpecStatus::Active;
        spec.scope_allow = vec!["src/**".to_string()];
        spec.scope_modify = vec!["src/db/**".to_string()];
        spec.scope_forbid = vec!["vendor/**".to_string()];
        spec.kb_refs = vec!["kb://search".to_string()];
        spec.symbol_refs = vec!["search_fts".to_string()];
        store.create_spec(&spec).unwrap();

        let ac = AcceptanceCriterion::new("spec-promote", "AC-1", "Search works", None);
        store.add_ac(&ac).unwrap();

        let mut old_decision =
            Decision::new("spec-promote", "Use LIKE scans", "Simple initial choice");
        old_decision.id = "dec-old".to_string();
        store.record_decision(&old_decision).unwrap();
        let mut new_decision =
            Decision::new("spec-promote", "Use FTS5", "Bundled and fast");
        new_decision.id = "dec-new".to_string();
        new_decision.alternatives_rejected = vec!["In-memory scan".to_string()];
        new_decision.kb_refs = vec!["kb://fts5".to_string()];
        new_decision.symbol_refs = vec!["search_fts".to_string()];
        store
            .supersede_decision(&old_decision.id, &new_decision)
            .unwrap();

        let mut low = Constraint::new(
            "spec-promote",
            ConstraintKind::Optional,
            "Low priority note",
            20,
        );
        low.id = "con-low".to_string();
        store.add_constraint(&low).unwrap();
        let mut high = Constraint::new(
            "spec-promote",
            ConstraintKind::Ubiquitous,
            "Index must be Porter tokenized",
            5,
        );
        high.id = "con-high".to_string();
        high.scope_globs = vec!["src/db/**".to_string()];
        store.add_constraint(&high).unwrap();
        let mut invalid = Constraint::new(
            "spec-promote",
            ConstraintKind::Unwanted,
            "Never hard delete rows",
            1,
        );
        invalid.id = "con-invalid".to_string();
        store.add_constraint(&invalid).unwrap();
        store.invalidate_constraint(&invalid.id).unwrap();

        let mut old_dead =
            DeadEnd::new("spec-promote", "Old dead hypothesis", "Old signal", "Old rule");
        old_dead.id = "de-old".to_string();
        store.record_dead_end(&old_dead).unwrap();
        let mut new_dead = DeadEnd::new(
            "spec-promote",
            "Use in-memory cache",
            "Stale reads observed",
            "Must be strongly consistent",
        );
        new_dead.id = "de-new".to_string();
        new_dead.scope_globs = vec!["src/cache/**".to_string()];
        store.supersede_dead_end(&old_dead.id, &new_dead).unwrap();

        // Extra non-supersedes edge to verify edges don't confuse supersedes titles.
        let _ = Edge::new("spec-promote", "dec-new", "con-high", EdgeKind::DependsOn);

        let export = promote(&store, "spec-promote").unwrap();
        assert_eq!(export.spec_id, "spec-promote");
        assert_eq!(export.decisions.len(), 1);
        assert_eq!(export.decisions[0].id, "dec-new");
        assert_eq!(export.dead_ends.len(), 1);
        assert_eq!(export.dead_ends[0].id, "de-new");
        assert_eq!(export.invariants.len(), 2);

        let md = &export.markdown;
        assert!(md.contains("# Search Feature"));
        assert!(md.contains("## #decision"));
        assert!(md.contains("## #rejected-options"));
        assert!(md.contains("## #invariants"));
        assert!(md.contains("kb://search"));
        assert!(md.contains("kb://fts5"));
        assert!(md.contains("symbol_id: search_fts"));
        assert!(md.contains("Use FTS5"));
        assert!(md.contains("Supersedes: Use LIKE scans"));
        assert!(md.contains("In-memory scan"));
        assert!(md.contains("Use in-memory cache"));
        assert!(md.contains("Stale reads observed"));
        assert!(md.contains("Must be strongly consistent"));
        assert!(md.contains("src/cache/**"));
        // Priority ordering: high (p5) before low (p20).
        let high_pos = md.find("Index must be Porter tokenized").unwrap();
        let low_pos = md.find("Low priority note").unwrap();
        assert!(high_pos < low_pos);
        // Scope boundaries.
        assert!(md.contains("Allow (`+`): src/**"));
        assert!(md.contains("Modify (`~`): src/db/**"));
        assert!(md.contains("Forbid (`!`): vendor/**"));

        // Invalidated records must not appear as active records.
        let decision_section = md
            .split("## #rejected-options")
            .next()
            .unwrap();
        assert!(!decision_section.contains("Simple initial choice"));
        assert!(!decision_section.contains("### Use LIKE scans"));
        // Superseded titles are still noted under the superseding decision.
        assert!(decision_section.contains("Supersedes: Use LIKE scans (`dec-old`)"));
        assert!(!md.contains("Never hard delete rows"));
        assert!(!md.contains("Old dead hypothesis"));
        assert!(!md.contains("Old signal"));
    }

    #[test]
    fn promote_neutralizes_multiline_heading_injection() {
        let mut store = Store::open_in_memory().unwrap();
        let mut spec = Spec::new("Search\n# Fake Heading", "Goal\n## Fake Sub");
        spec.id = "spec-inject".to_string();
        spec.status = SpecStatus::Active;
        spec.scope_allow = vec!["src/**\n# Fake Scope".to_string()];
        spec.kb_refs = vec!["kb://ref\n# Fake KB".to_string()];
        store.create_spec(&spec).unwrap();

        let mut decision = Decision::new(
            "spec-inject",
            "Decision\n# Fake Decision Heading",
            "Rationale\n# Fake Rationale Heading",
        );
        decision.id = "dec-inject".to_string();
        decision.alternatives_rejected = vec!["Alt\n# Fake Alt Heading".to_string()];
        store.record_decision(&decision).unwrap();

        let mut dead = DeadEnd::new(
            "spec-inject",
            "Hypothesis\n# Fake Dead Heading",
            "Signal\n# Fake Signal Heading",
            "Rule\n# Fake Constraint Heading",
        );
        dead.id = "de-inject".to_string();
        store.record_dead_end(&dead).unwrap();

        let mut constraint = Constraint::new(
            "spec-inject",
            ConstraintKind::Ubiquitous,
            "Statement\n# Fake Statement Heading",
            1,
        );
        constraint.id = "con-inject".to_string();
        store.add_constraint(&constraint).unwrap();

        let export = promote(&store, "spec-inject").unwrap();
        let md = &export.markdown;
        let injected = [
            "# Fake Heading",
            "## Fake Sub",
            "# Fake Scope",
            "# Fake KB",
            "# Fake Decision Heading",
            "# Fake Rationale Heading",
            "# Fake Alt Heading",
            "# Fake Dead Heading",
            "# Fake Signal Heading",
            "# Fake Constraint Heading",
            "# Fake Statement Heading",
        ];
        for line in md.lines() {
            for marker in injected {
                assert_ne!(line, marker, "injected heading line found: {line:?}");
            }
        }
        // Only the document title heading and known section headings remain.
        assert_eq!(md.lines().filter(|line| line.starts_with("# ")).count(), 1);
        assert!(md.contains("Search # Fake Heading"));
        assert!(!md.contains("Fake Heading\n# "));
    }

    #[test]
    fn promote_uses_delimiter_aware_code_spans_for_pointers() {
        let mut store = Store::open_in_memory().unwrap();
        let mut spec = Spec::new("Pointers", "Backtick safety");
        spec.id = "spec`id".to_string();
        spec.status = SpecStatus::Active;
        spec.kb_refs = vec!["kb://we`ird".to_string(), "`edge`".to_string()];
        spec.symbol_refs = vec!["sym`bol".to_string()];
        store.create_spec(&spec).unwrap();

        let mut decision = Decision::new("spec`id", "Title", "Rationale");
        decision.id = "dec`1".to_string();
        decision.kb_refs = vec!["kb://dec`ref".to_string()];
        decision.symbol_refs = vec!["dec`sym".to_string()];
        store.record_decision(&decision).unwrap();

        let export = promote(&store, "spec`id").unwrap();
        let md = &export.markdown;
        assert!(md.contains("- Spec: ``spec`id``"), "{md}");
        assert!(md.contains("``kb://we`ird``"), "{md}");
        assert!(md.contains("`` `edge` ``"), "{md}");
        assert!(md.contains("``symbol_id: sym`bol``"), "{md}");
        assert!(md.contains("``dec`1``"), "{md}");
        assert!(md.contains("``kb://dec`ref``"), "{md}");
        assert!(md.contains("``symbol_id: dec`sym``"), "{md}");
    }
}
