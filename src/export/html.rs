//! Self-contained single-file HTML5 report with an Audit Card, Evidence
//! Matrix, and inline SVG Decision DAG.

use crate::db::Store;
use crate::error::Result;
use crate::model::{Check, Constraint, DeadEnd, Decision, Edge, EdgeKind, Spec};
use crate::query;
use crate::verify;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;

/// Escape every HTML/SVG metacharacter so dynamic values can never inject
/// markup or script.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let mut out: String = input
        .chars()
        .take(max_chars.saturating_sub(1))
        .collect();
    out.push('…');
    out
}

fn digest_prefix(digest: &str) -> String {
    let prefix: String = digest.chars().take(12).collect();
    if prefix.is_empty() {
        "-".to_string()
    } else {
        prefix
    }
}

fn check_cell(check: Option<&Check>) -> String {
    match check {
        None => "—".to_string(),
        Some(check) => {
            let status = if check.passed { "pass" } else { "fail" };
            let stale = if check.stale { ", stale" } else { "" };
            format!("{} ({}{})", check.id, status, stale)
        }
    }
}

fn staleness_cell(check: Option<&Check>, missing: &str) -> &'static str {
    match check {
        None => {
            if missing == "unproven" {
                "unproven"
            } else {
                "—"
            }
        }
        Some(check) if check.stale => "stale",
        Some(_) => "fresh",
    }
}

/// Render a self-contained HTML5 report for `spec_id`.
pub fn render_html(
    store: &mut Store,
    spec_id: &str,
    workspace: &Path,
    base_ref: Option<&str>,
) -> Result<String> {
    // Audit refreshes staleness before the report loads evidence.
    let card = verify::audit(store, spec_id, workspace, base_ref)?;
    let spec = store.get_spec(spec_id)?;
    let trace = query::trace(store, spec_id, None)?;
    let decisions = store.list_all_decisions(spec_id)?;
    let dead_ends = store.list_all_dead_ends(spec_id)?;
    let constraints = store.list_all_constraints(spec_id)?;
    let edges = store.list_edges_for_spec(spec_id)?;

    let verdict = card.verdict.as_str();
    let verdict_class = if card.verdict == verify::AuditVerdict::Pass {
        "verdict-pass"
    } else {
        "verdict-fail"
    };

    let mut html = String::new();
    let _ = write!(
        html,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>stack-spec {} — {}</title>\n<style>\n",
        escape_html(&spec.id),
        escape_html(&spec.title)
    );
    html.push_str(CSS);
    html.push_str("</style>\n</head>\n<body>\n<main>\n");

    // Header
    let _ = write!(
        html,
        "<header class=\"report-header\">\n<h1>{}</h1>\n<p class=\"spec-meta\">Spec <code>{}</code> · Status <span class=\"status-chip\">{}</span></p>\n<p class=\"goal\">{}</p>\n</header>\n",
        escape_html(&spec.title),
        escape_html(&spec.id),
        escape_html(spec.status.as_str()),
        escape_html(&spec.goal)
    );

    render_audit_card(&mut html, &spec, &card, verdict, verdict_class);
    render_evidence_matrix(&mut html, &trace.acceptance);
    render_decision_dag(
        &mut html,
        &decisions,
        &dead_ends,
        &constraints,
        &edges,
    );

    html.push_str("</main>\n</body>\n</html>\n");
    Ok(html)
}

fn exception_label(kind: verify::AuditExceptionKind) -> &'static str {
    match kind {
        verify::AuditExceptionKind::Incomplete => "incomplete",
        verify::AuditExceptionKind::Unapproved => "unapproved",
        verify::AuditExceptionKind::Fail => "fail",
        verify::AuditExceptionKind::Stale => "stale",
        verify::AuditExceptionKind::Unproven => "unproven",
        verify::AuditExceptionKind::OutOfScope => "out-of-scope",
    }
}

fn render_audit_card(
    html: &mut String,
    spec: &Spec,
    card: &verify::AuditCard,
    verdict: &str,
    verdict_class: &str,
) {
    html.push_str("<section id=\"audit-card\" class=\"card\">\n<h2>Audit Card</h2>\n");
    let _ = writeln!(
        html,
        "<div class=\"verdict-row\"><span class=\"verdict {}\">{}</span><span class=\"exception-count\">{} exception(s)</span></div>",
        verdict_class,
        escape_html(verdict),
        card.exceptions.len()
    );

    html.push_str("<h3>Exceptions</h3>\n");
    if card.exceptions.is_empty() {
        html.push_str("<p class=\"empty\">No exceptions.</p>\n");
    } else {
        html.push_str("<ul class=\"exceptions\">\n");
        for exception in &card.exceptions {
            let label = exception_label(exception.kind);
            let target = if let Some(path) = &exception.path {
                format!("<code>{}</code> ", escape_html(path))
            } else if let Some(code) = &exception.ac_code {
                format!("<code>{}</code> ", escape_html(code))
            } else {
                String::new()
            };
            let _ = write!(
                html,
                "<li class=\"exception exception-{}\" data-kind=\"{}\"><span class=\"badge badge-{}\">{}</span> {}{}</li>",
                escape_html(label),
                escape_html(exception.kind.as_str()),
                escape_html(label),
                escape_html(label),
                target,
                escape_html(&exception.message)
            );
        }
        html.push_str("</ul>\n");
    }

    if !card.warnings.is_empty() {
        html.push_str("<h3>Warnings</h3>\n<ul class=\"warnings\">\n");
        for warning in &card.warnings {
            let _ = writeln!(html, "<li>{}</li>", escape_html(warning));
        }
        html.push_str("</ul>\n");
    }

    html.push_str("<h3>Metrics</h3>\n<div class=\"metrics\">\n");
    let scope_pct = card
        .scope_adherence_pct
        .map(|value| format!("{value:.2}%"))
        .unwrap_or_else(|| "n/a".to_string());
    let _ = write!(
        html,
        "<div class=\"metric\"><span class=\"metric-label\">pass_rate</span><span class=\"metric-value\">{:.2}%</span></div>\n<div class=\"metric\"><span class=\"metric-label\">ac_coverage_pct</span><span class=\"metric-value\">{:.2}%</span></div>\n<div class=\"metric\"><span class=\"metric-label\">scope_adherence_pct</span><span class=\"metric-value\">{}</span></div>\n",
        card.pass_rate,
        card.ac_coverage_pct,
        escape_html(&scope_pct)
    );
    html.push_str("</div>\n");

    html.push_str("<h3>Git</h3>\n<dl class=\"git-info\">\n");
    let git_available = if card.git.available { "yes" } else { "no" };
    let base_sha = card.git.base_sha.as_deref().unwrap_or("-");
    let head_sha = card.git.head_sha.as_deref().unwrap_or("-");
    let diffstat = card.git.diffstat.as_deref().unwrap_or("-");
    let _ = write!(
        html,
        "<dt>available</dt><dd>{}</dd><dt>base_sha</dt><dd><code>{}</code></dd><dt>head_sha</dt><dd><code>{}</code></dd><dt>diffstat</dt><dd><pre>{}</pre></dd>\n</dl>\n",
        escape_html(git_available),
        escape_html(base_sha),
        escape_html(head_sha),
        escape_html(diffstat)
    );
    let _ = write!(
        html,
        "<p class=\"spec-footer\">Spec <code>{}</code> — {}</p>\n</section>\n",
        escape_html(&spec.id),
        escape_html(&spec.title)
    );
}

fn render_evidence_matrix(html: &mut String, acceptance: &[query::AcTrace]) {
    html.push_str("<section id=\"evidence-matrix\" class=\"card\">\n<h2>Evidence Matrix</h2>\n");
    if acceptance.is_empty() {
        html.push_str("<p class=\"empty\">No active acceptance criteria.</p>\n</section>\n");
        return;
    }
    html.push_str("<div class=\"table-wrap\"><table>\n<thead><tr><th>AC</th><th>Verification command</th><th>Status</th><th>Latest baseline</th><th>Baseline staleness</th><th>Latest after</th><th>After staleness</th><th>Duration</th><th>Digest</th></tr></thead>\n<tbody>\n");
    for row in acceptance {
        let ac = &row.ac;
        // Render strictly from trusted checks; agent-reported checks are
        // informational only and never shown as evidence.
        let trusted_baseline = row
            .latest_baseline
            .as_ref()
            .filter(|check| check.executor.is_trusted());
        let trusted_after = row
            .latest_after
            .as_ref()
            .filter(|check| check.executor.is_trusted());
        let command = ac
            .verification_cmd
            .clone()
            .or_else(|| trusted_after.map(|check| check.command.clone()))
            .or_else(|| trusted_baseline.map(|check| check.command.clone()))
            .unwrap_or_else(|| "—".to_string());
        let latest_for_meta = trusted_after.or(trusted_baseline);
        let duration = latest_for_meta
            .map(|check| format!("{} ms", check.duration_ms))
            .unwrap_or_else(|| "—".to_string());
        let digest = latest_for_meta
            .map(|check| digest_prefix(&check.input_digest))
            .unwrap_or_else(|| "—".to_string());
        let state = if trusted_after.is_none() {
            "unproven"
        } else {
            row.state.as_str()
        };
        let baseline_staleness = staleness_cell(trusted_baseline, "—");
        let after_staleness = staleness_cell(trusted_after, "unproven");
        let _ = write!(
            html,
            "<tr>\n<td><strong>{}</strong><br><span class=\"muted\">{}</span></td>\n<td><code>{}</code></td>\n<td><span class=\"state state-{}\">{}</span></td>\n<td>{}</td>\n<td>{}</td>\n<td>{}</td>\n<td>{}</td>\n<td>{}</td>\n<td><code>{}</code></td>\n</tr>\n",
            escape_html(&ac.code),
            escape_html(&ac.description),
            escape_html(&command),
            escape_html(state),
            escape_html(state),
            escape_html(&check_cell(trusted_baseline)),
            escape_html(baseline_staleness),
            escape_html(&check_cell(trusted_after)),
            escape_html(after_staleness),
            escape_html(&duration),
            escape_html(&digest)
        );
    }
    html.push_str("</tbody>\n</table></div>\n</section>\n");
}

struct DagNode {
    id: String,
    kind: &'static str,
    label: String,
    detail: String,
    state_class: &'static str,
    x: f64,
    y: f64,
}

const NODE_WIDTH: f64 = 220.0;
const NODE_HEIGHT: f64 = 64.0;
const COLUMN_WIDTH: f64 = 360.0;
const ROW_GAP: f64 = 26.0;
const START_X: f64 = 24.0;
const START_Y: f64 = 70.0;
const RIGHT_ROUTE_MARGIN: f64 = 130.0;
const SAME_COLUMN_OFFSET: f64 = 70.0;

fn render_decision_dag(
    html: &mut String,
    decisions: &[Decision],
    dead_ends: &[DeadEnd],
    constraints: &[Constraint],
    edges: &[Edge],
) {
    html.push_str("<section id=\"decision-dag\" class=\"card\">\n<h2>Decision DAG</h2>\n");
    html.push_str("<div class=\"legend\"><span class=\"legend-item\"><span class=\"swatch swatch-active\"></span>active</span><span class=\"legend-item\"><span class=\"swatch swatch-invalidated\"></span>invalidated / superseded</span><span class=\"legend-item\"><span class=\"swatch swatch-deadend\"></span>dead end</span><span class=\"legend-item\"><span class=\"swatch swatch-constraint\"></span>invariant</span></div>\n");

    let mut nodes: Vec<DagNode> = Vec::new();
    let mut by_layer: [Vec<usize>; 3] = [Vec::new(), Vec::new(), Vec::new()];

    let mut sorted_decisions: Vec<&Decision> = decisions.iter().collect();
    sorted_decisions.sort_by(|a, b| a.id.cmp(&b.id));
    for decision in sorted_decisions {
        let state_class = if decision.t_invalid.is_none() {
            "node-decision-active"
        } else {
            "node-decision-invalidated"
        };
        let index = nodes.len();
        nodes.push(DagNode {
            id: decision.id.clone(),
            kind: "decision",
            label: decision.title.clone(),
            detail: decision.rationale.clone(),
            state_class,
            x: 0.0,
            y: 0.0,
        });
        by_layer[0].push(index);
    }

    let mut sorted_dead: Vec<&DeadEnd> = dead_ends.iter().collect();
    sorted_dead.sort_by(|a, b| a.id.cmp(&b.id));
    for dead_end in sorted_dead {
        let state_class = if dead_end.t_invalid.is_none() {
            "node-dead-end-active"
        } else {
            "node-dead-end-invalidated"
        };
        let index = nodes.len();
        nodes.push(DagNode {
            id: dead_end.id.clone(),
            kind: "dead_end",
            label: dead_end.hypothesis.clone(),
            detail: format!(
                "{} — {}",
                dead_end.failure_signal, dead_end.constraint_discovered
            ),
            state_class,
            x: 0.0,
            y: 0.0,
        });
        by_layer[1].push(index);
    }

    let mut sorted_constraints: Vec<&Constraint> = constraints.iter().collect();
    sorted_constraints.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.id.cmp(&b.id))
    });
    for constraint in sorted_constraints {
        let state_class = if constraint.t_invalid.is_none() {
            "node-constraint-active"
        } else {
            "node-constraint-invalidated"
        };
        let index = nodes.len();
        nodes.push(DagNode {
            id: constraint.id.clone(),
            kind: "constraint",
            label: constraint.statement.clone(),
            detail: format!("{} p={}", constraint.kind, constraint.priority),
            state_class,
            x: 0.0,
            y: 0.0,
        });
        by_layer[2].push(index);
    }

    let mut max_rows = 0usize;
    for (layer, layer_nodes) in by_layer.iter().enumerate() {
        max_rows = max_rows.max(layer_nodes.len());
        for (row, node_index) in layer_nodes.iter().enumerate() {
            let node = &mut nodes[*node_index];
            node.x = START_X + (layer as f64) * COLUMN_WIDTH;
            node.y = START_Y + (row as f64) * (NODE_HEIGHT + ROW_GAP);
        }
    }

    // Reserve right-side routing margin so same-column curves, self-loops, and
    // labels stay inside the viewBox and never overlap the next column.
    let width =
        START_X + 2.0 * COLUMN_WIDTH + NODE_WIDTH + RIGHT_ROUTE_MARGIN;
    let height = (START_Y + max_rows as f64 * (NODE_HEIGHT + ROW_GAP) + 40.0).max(140.0);

    if nodes.is_empty() {
        html.push_str(
            "<svg viewBox=\"0 0 640 120\" width=\"640\" height=\"120\" role=\"img\" aria-label=\"Decision DAG\">\n<rect class=\"node node-empty\" x=\"20\" y=\"30\" width=\"600\" height=\"60\" rx=\"8\"/>\n<text class=\"node-label\" x=\"320\" y=\"66\" text-anchor=\"middle\">No decisions, dead ends, or invariants recorded yet.</text>\n</svg>\n</section>\n",
        );
        return;
    }

    let positions: HashMap<&str, (f64, f64)> = nodes
        .iter()
        .map(|node| (node.id.as_str(), (node.x, node.y)))
        .collect();

    let _ = writeln!(
        html,
        "<svg viewBox=\"0 0 {:.0} {:.0}\" width=\"{:.0}\" height=\"{:.0}\" role=\"img\" aria-label=\"Decision DAG\">",
        width, height, width, height
    );
    html.push_str("<defs><marker id=\"dag-arrow\" markerWidth=\"8\" markerHeight=\"8\" refX=\"7\" refY=\"3\" orient=\"auto\" markerUnits=\"strokeWidth\"><path d=\"M0,0 L7,3 L0,6 z\" fill=\"#5f6368\"/></marker></defs>\n");

    // Edges first so nodes paint on top.
    let mut sorted_edges: Vec<&Edge> = edges.iter().collect();
    sorted_edges.sort_by(|a, b| a.id.cmp(&b.id));
    for edge in sorted_edges {
        let Some((x1, y1)) = positions.get(edge.from_id.as_str()).copied() else {
            continue;
        };
        let Some((x2, y2)) = positions.get(edge.to_id.as_str()).copied() else {
            continue;
        };
        let edge_class = if edge.kind == EdgeKind::Supersedes {
            "dag-edge dag-edge-supersedes"
        } else {
            "dag-edge"
        };

        // Self-loops use a distinct small loop on the right edge.
        if edge.from_id == edge.to_id {
            let right = x1 + NODE_WIDTH;
            let top = y1 + 16.0;
            let bottom = y1 + NODE_HEIGHT - 16.0;
            let dx = 42.0;
            let _ = writeln!(
                html,
                "<g class=\"dag-edge-group\"><path class=\"{}\" d=\"M {:.1} {:.1} C {:.1} {:.1}, {:.1} {:.1}, {:.1} {:.1}\" fill=\"none\" marker-end=\"url(#dag-arrow)\"/><text class=\"edge-label\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\">{}</text></g>",
                edge_class,
                right,
                top,
                right + dx,
                y1 - 10.0,
                right + dx,
                y1 + NODE_HEIGHT + 10.0,
                right,
                bottom,
                right + dx + 2.0,
                y1 + NODE_HEIGHT / 2.0 + 3.0,
                escape_html(edge.kind.as_str())
            );
            continue;
        }

        let has_reverse = edges.iter().any(|other| {
            other.id != edge.id
                && other.from_id == edge.to_id
                && other.to_id == edge.from_id
        });
        // Reciprocal edges bow to opposite sides so they never overlay.
        let direction_sign = if has_reverse && edge.from_id > edge.to_id {
            -1.0
        } else {
            1.0
        };

        let sx = x1 + NODE_WIDTH;
        let sy = y1 + NODE_HEIGHT / 2.0;
        let tx = if x2 > x1 { x2 } else { x2 + NODE_WIDTH };
        let ty = y2 + NODE_HEIGHT / 2.0;
        let same_column = (x1 - x2).abs() < 1.0;
        let (c1x, c1y, c2x, c2y, label_x, label_y) = if same_column {
            let offset = SAME_COLUMN_OFFSET * direction_sign;
            (
                sx + offset,
                sy,
                tx + offset,
                ty,
                sx + offset * 0.85,
                (sy + ty) / 2.0 - 6.0,
            )
        } else if x2 > x1 {
            let dy = 16.0 * direction_sign;
            let mid = (sx + tx) / 2.0;
            (
                mid,
                sy + dy,
                mid,
                ty + dy,
                mid,
                (sy + ty) / 2.0 + dy * 0.75 - 6.0,
            )
        } else {
            let dy = 16.0 * direction_sign;
            let mid_y = sy.min(ty) - 36.0 - dy;
            (sx, mid_y, tx, mid_y, (sx + tx) / 2.0, mid_y - 4.0)
        };
        let _ = writeln!(
            html,
            "<g class=\"dag-edge-group\"><path class=\"{}\" d=\"M {:.1} {:.1} C {:.1} {:.1}, {:.1} {:.1}, {:.1} {:.1}\" fill=\"none\" marker-end=\"url(#dag-arrow)\"/><text class=\"edge-label\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\">{}</text></g>",
            edge_class, sx, sy, c1x, c1y, c2x, c2y, tx, ty, label_x, label_y,
            escape_html(edge.kind.as_str())
        );
    }

    // Nodes.
    for node in &nodes {
        let label = truncate_chars(&node.label, 30);
        let id_label = truncate_chars(&node.id, 34);
        let detail = truncate_chars(&node.detail, 160);
        let _ = writeln!(
            html,
            "<g class=\"dag-node {}\" data-node-id=\"{}\" data-node-kind=\"{}\"><title>{}</title><rect x=\"{:.1}\" y=\"{:.1}\" width=\"{}\" height=\"{}\" rx=\"8\"/><text class=\"node-kind\" x=\"{:.1}\" y=\"{:.1}\">{}</text><text class=\"node-title\" x=\"{:.1}\" y=\"{:.1}\">{}</text><text class=\"node-id\" x=\"{:.1}\" y=\"{:.1}\">{}</text></g>",
            node.state_class,
            escape_html(&node.id),
            escape_html(node.kind),
            escape_html(&detail),
            node.x,
            node.y,
            NODE_WIDTH,
            NODE_HEIGHT,
            node.x + 10.0,
            node.y + 17.0,
            escape_html(node.kind),
            node.x + 10.0,
            node.y + 36.0,
            escape_html(&label),
            node.x + 10.0,
            node.y + 54.0,
            escape_html(&id_label)
        );
    }

    html.push_str("</svg>\n</section>\n");
}

const CSS: &str = r#"
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 24px; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background: #f6f8fa; color: #1f2328; line-height: 1.45; }
main { max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 20px; }
.report-header h1 { margin: 0 0 6px; font-size: 1.7rem; }
.spec-meta, .goal { margin: 4px 0; color: #57606a; }
.status-chip { background: #ddf4ff; color: #0969da; border-radius: 999px; padding: 1px 10px; font-size: 0.85rem; }
.card { background: #fff; border: 1px solid #d0d7de; border-radius: 10px; padding: 20px; }
.card h2 { margin: 0 0 14px; font-size: 1.25rem; }
.card h3 { margin: 18px 0 8px; font-size: 1rem; }
.verdict-row { display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }
.verdict { display: inline-block; padding: 4px 14px; border-radius: 6px; font-weight: 700; letter-spacing: 0.04em; }
.verdict-pass { background: #dafbe1; color: #1a7f37; border: 1px solid #4ac26b; }
.verdict-fail { background: #ffebe9; color: #cf222e; border: 1px solid #ff8182; }
.exception-count { color: #57606a; font-size: 0.9rem; }
.exceptions { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 6px; }
.exception { padding: 8px 10px; border-radius: 6px; background: #f6f8fa; border-left: 4px solid #8c959f; }
.exception-fail { border-left-color: #cf222e; }
.exception-stale { border-left-color: #bf8700; }
.exception-unproven { border-left-color: #0969da; }
.exception-out-of-scope { border-left-color: #8250df; }
.badge { display: inline-block; font-size: 0.75rem; font-weight: 600; padding: 1px 7px; border-radius: 999px; background: #eaeef2; color: #24292f; margin-right: 4px; }
.badge-incomplete, .badge-unapproved { background: #ffebe9; color: #cf222e; }
.badge-fail { background: #ffebe9; color: #cf222e; }
.badge-stale { background: #fff8c5; color: #7d4e00; }
.badge-unproven { background: #ddf4ff; color: #0969da; }
.badge-out-of-scope { background: #fbefff; color: #6639ba; }
.metrics { display: flex; flex-wrap: wrap; gap: 12px; }
.metric { display: flex; flex-direction: column; gap: 2px; padding: 10px 14px; border: 1px solid #d0d7de; border-radius: 8px; min-width: 170px; }
.metric-label { font-size: 0.78rem; color: #57606a; }
.metric-value { font-size: 1.15rem; font-weight: 600; }
.git-info { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; margin: 0; }
.git-info dt { color: #57606a; }
.git-info dd { margin: 0; }
.git-info pre { margin: 0; white-space: pre-wrap; font-size: 0.82rem; }
.spec-footer { margin-top: 12px; color: #57606a; font-size: 0.82rem; }
.empty, .muted { color: #57606a; }
.muted { font-size: 0.82rem; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #d0d7de; vertical-align: top; }
th { background: #f6f8fa; font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85em; }
.state { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }
.state-passing { background: #dafbe1; color: #1a7f37; }
.state-failing { background: #ffebe9; color: #cf222e; }
.state-stale { background: #fff8c5; color: #7d4e00; }
.state-unproven { background: #eaeef2; color: #24292f; }
.legend { display: flex; flex-wrap: wrap; gap: 16px; margin-bottom: 12px; font-size: 0.82rem; color: #57606a; }
.legend-item { display: inline-flex; align-items: center; gap: 6px; }
.swatch { display: inline-block; width: 14px; height: 14px; border-radius: 3px; border: 1px solid #57606a; }
.swatch-active { background: #dafbe1; border-color: #1a7f37; }
.swatch-invalidated { background: #f6f8fa; border-color: #8c959f; border-style: dashed; }
.swatch-deadend { background: #ffebe9; border-color: #cf222e; }
.swatch-constraint { background: #ddf4ff; border-color: #0969da; }
svg { width: 100%; height: auto; background: #fbfcfd; border: 1px solid #eaeef2; border-radius: 8px; }
.dag-node rect { stroke-width: 1.5; }
.dag-node text { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
.node-decision-active rect { fill: #dafbe1; stroke: #1a7f37; }
.node-decision-invalidated rect { fill: #f6f8fa; stroke: #8c959f; stroke-dasharray: 5 4; }
.node-dead-end-active rect { fill: #ffebe9; stroke: #cf222e; }
.node-dead-end-invalidated rect { fill: #fff5f5; stroke: #ff8182; stroke-dasharray: 5 4; }
.node-constraint-active rect { fill: #ddf4ff; stroke: #0969da; }
.node-constraint-invalidated rect { fill: #f6f8fa; stroke: #8c959f; stroke-dasharray: 5 4; }
.node-empty rect { fill: #f6f8fa; stroke: #d0d7de; }
.node-kind { font-size: 10px; fill: #57606a; text-transform: uppercase; letter-spacing: 0.05em; }
.node-title { font-size: 12.5px; font-weight: 600; fill: #1f2328; }
.node-id { font-size: 10px; fill: #57606a; }
.node-label { font-size: 13px; fill: #57606a; }
.dag-edge { stroke: #8c959f; stroke-width: 1.5; }
.dag-edge-supersedes { stroke: #8250df; stroke-width: 2; }
.edge-label { font-size: 10px; fill: #57606a; }
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AcStatus, AcceptanceCriterion, Check, CheckExecutor, CheckPhase, ConstraintKind, DeadEnd,
        Decision, Edge, EdgeKind, Spec, SpecStatus,
    };
    use tempfile::tempdir;

    fn approve_as_is(store: &mut Store, spec_id: &str) {
        let spec = store.get_spec(spec_id).unwrap();
        let acs = store.list_active_acs(spec_id).unwrap();
        let digest = verify::approval::contract_digest(&spec, &acs).unwrap();
        store.approve_contract(spec_id, &acs, &digest, None).unwrap();
    }

    fn seed_store(with_xss: bool) -> (Store, String) {
        let mut store = Store::open_in_memory().unwrap();
        let mut spec = Spec::new(
            if with_xss {
                "<script>alert(1)</script>"
            } else {
                "Search Feature"
            },
            "Build <b>full</b> text search & more",
        );
        spec.id = "spec-html".to_string();
        spec.status = SpecStatus::Active;
        spec.scope_allow = vec!["src/**".to_string()];
        store.create_spec(&spec).unwrap();

        let mut ac = AcceptanceCriterion::new(
            &spec.id,
            "AC-1",
            "Search returns hits <script>alert(1)</script>",
            Some("cargo test -- '<script>'".to_string()),
        );
        ac.id = "ac-1".to_string();
        store.add_ac(&ac).unwrap();

        let mut check = Check::new(
            &spec.id,
            CheckPhase::After,
            "cargo test -- '<script>'",
            0,
            true,
            42,
            "abcdef1234567890",
        );
        check.id = "chk-after".to_string();
        check.ac_id = Some(ac.id.clone());
        check.executor = CheckExecutor::Harness;
        store.record_check(&check).unwrap();
        store.update_ac_status(&ac.id, AcStatus::Passing).unwrap();

        let mut baseline = Check::new(
            &spec.id,
            CheckPhase::Baseline,
            "cargo test -- '<script>'",
            1,
            false,
            17,
            "0000",
        );
        baseline.id = "chk-base".to_string();
        baseline.ac_id = Some(ac.id.clone());
        baseline.executor = CheckExecutor::Harness;
        baseline.timestamp = check.timestamp.saturating_sub(10);
        store.record_check(&baseline).unwrap();

        let mut old_decision = Decision::new(
            &spec.id,
            if with_xss {
                "<script>alert(1)</script> old"
            } else {
                "Use LIKE"
            },
            "Old rationale <script>alert(1)</script>",
        );
        old_decision.id = "dec-old".to_string();
        store.record_decision(&old_decision).unwrap();

        let mut new_decision = Decision::new(
            &spec.id,
            if with_xss {
                "<script>alert(1)</script> new"
            } else {
                "Use FTS5"
            },
            "Bundled and fast \"quoted\" & safe",
        );
        new_decision.id = "dec-new".to_string();
        new_decision.alternatives_rejected = vec!["LIKE scans".to_string()];
        store
            .supersede_decision(&old_decision.id, &new_decision)
            .unwrap();

        let mut dead = DeadEnd::new(
            &spec.id,
            if with_xss {
                "<script>alert(1)</script> hypothesis"
            } else {
                "In-memory cache"
            },
            "Stale reads",
            "Strong consistency required",
        );
        dead.id = "de-1".to_string();
        store.record_dead_end(&dead).unwrap();

        let mut constraint = Constraint::new(
            &spec.id,
            ConstraintKind::Ubiquitous,
            if with_xss {
                "<script>alert(1)</script> constraint"
            } else {
                "Index must be Porter tokenized"
            },
            5,
        );
        constraint.id = "con-1".to_string();
        store.add_constraint(&constraint).unwrap();

        store
            .add_edge(&Edge::new(
                &spec.id,
                "dec-new",
                "de-1",
                EdgeKind::DerivedFrom,
            ))
            .unwrap();
        store
            .add_edge(&Edge::new(
                &spec.id,
                "con-1",
                "dec-new",
                EdgeKind::Blocks,
            ))
            .unwrap();
        approve_as_is(&mut store, &spec.id);

        (store, spec.id)
    }

    #[test]
    fn render_html_produces_self_contained_report_with_all_sections() {
        let dir = tempdir().unwrap();
        let (mut store, spec_id) = seed_store(false);
        let html = render_html(&mut store, &spec_id, dir.path(), None).unwrap();

        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("<meta charset=\"utf-8\">"));
        assert!(html.contains("<style>"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("<link"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));

        assert!(html.contains("id=\"audit-card\""));
        assert!(html.contains("Audit Card"));
        assert!(html.contains("PASS"));
        assert!(html.contains("pass_rate"));
        assert!(html.contains("ac_coverage_pct"));
        assert!(html.contains("scope_adherence_pct"));

        assert!(html.contains("id=\"evidence-matrix\""));
        assert!(html.contains("Evidence Matrix"));
        assert!(html.contains("AC-1"));
        assert!(html.contains("cargo test"));
        assert!(html.contains("chk-after"));
        assert!(html.contains("chk-base"));
        assert!(html.contains("42 ms"));
        assert!(html.contains("abcdef123456"));
        assert!(html.contains("passing"));

        assert!(html.contains("id=\"decision-dag\""));
        assert!(html.contains("<svg"));
        assert!(html.contains("</svg>"));
        assert!(html.contains("dec-new"));
        assert!(html.contains("dec-old"));
        assert!(html.contains("de-1"));
        assert!(html.contains("con-1"));
        assert!(html.contains("marker-end=\"url(#dag-arrow)\""));
        assert!(html.contains("node-decision-active"));
        assert!(html.contains("node-decision-invalidated"));
        assert!(html.contains("node-dead-end-active"));
        assert!(html.contains("node-constraint-active"));
        assert!(html.contains("supersedes"));
        assert!(html.contains("derived_from"));
    }

    #[test]
    fn evidence_matrix_hides_agent_reported_and_verdict_matches_pass_rate() {
        let dir = tempdir().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let mut spec = Spec::new("Agent Only", "No trusted evidence");
        spec.id = "spec-agent".to_string();
        spec.status = SpecStatus::Active;
        store.create_spec(&spec).unwrap();
        let ac = AcceptanceCriterion::new("spec-agent", "AC-1", "Needs trusted proof", None);
        let ac_id = ac.id.clone();
        store.add_ac(&ac).unwrap();
        let mut agent = Check::new(
            "spec-agent",
            CheckPhase::After,
            "cargo test",
            0,
            true,
            5,
            "digest-agent",
        );
        agent.id = "chk-agent".to_string();
        agent.ac_id = Some(ac_id);
        agent.executor = CheckExecutor::AgentReported;
        store.record_check(&agent).unwrap();

        let html = render_html(&mut store, "spec-agent", dir.path(), None).unwrap();
        let matrix_start = html.find("id=\"evidence-matrix\"").unwrap();
        let matrix_end = html.find("id=\"decision-dag\"").unwrap();
        let matrix = &html[matrix_start..matrix_end];
        assert!(!matrix.contains("chk-agent"), "{matrix}");
        assert!(matrix.contains("unproven"), "{matrix}");
        assert!(!matrix.contains("passing"), "{matrix}");

        // Only agent-reported evidence and one AC => FAIL with 0.00% pass rate.
        assert!(html.contains("verdict verdict-fail\">FAIL"));
        assert!(html.contains("<span class=\"metric-value\">0.00%</span>"));
        assert!(!html.contains("verdict-pass\">PASS"));

        // Standalone agent-reported-only command cannot produce PASS + 0%.
        let mut store2 = Store::open_in_memory().unwrap();
        let mut spec2 = Spec::new("Standalone", "Agent only");
        spec2.id = "spec-standalone".to_string();
        store2.create_spec(&spec2).unwrap();
        let mut standalone = Check::new(
            "spec-standalone",
            CheckPhase::After,
            "cargo clippy",
            0,
            true,
            5,
            "digest-agent",
        );
        standalone.executor = CheckExecutor::AgentReported;
        store2.record_check(&standalone).unwrap();
        approve_as_is(&mut store2, "spec-standalone");
        let html2 = render_html(&mut store2, "spec-standalone", dir.path(), None).unwrap();
        assert!(html2.contains("verdict verdict-pass\">PASS"));
        assert!(html2.contains("<span class=\"metric-value\">100.00%</span>"));
    }

    #[test]
    fn render_html_escapes_xss_payloads_everywhere() {
        let dir = tempdir().unwrap();
        let (mut store, spec_id) = seed_store(true);
        let html = render_html(&mut store, &spec_id, dir.path(), None).unwrap();

        assert!(!html.contains("<script>"));
        assert!(!html.contains("</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Build &lt;b&gt;full&lt;/b&gt; text search &amp; more"));
        assert!(html.contains("&quot;quoted&quot; &amp; safe"));
        assert!(html.contains("&#39;") || html.contains("&lt;script&gt;"));
    }
}
