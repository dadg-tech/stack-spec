//! Token counting and budget fitting backed by `tiktoken-rs` (`cl100k_base`).

use std::sync::OnceLock;
use tiktoken_rs::{CoreBPE, cl100k_base};

static TOKENIZER: OnceLock<Option<CoreBPE>> = OnceLock::new();

fn tokenizer() -> Option<&'static CoreBPE> {
    TOKENIZER.get_or_init(|| cl100k_base().ok()).as_ref()
}

/// Count tokens using the cached `cl100k_base` tokenizer. If the tokenizer
/// cannot be loaded (should not happen for the bundled vocabulary), fall back
/// to a conservative whitespace-based estimate.
pub fn count_tokens(text: &str) -> usize {
    match tokenizer() {
        Some(bpe) => bpe.encode_ordinary(text).len(),
        None => text.split_whitespace().count().max(if text.is_empty() { 0 } else { 1 }),
    }
}

fn join(lines: &[String]) -> String {
    lines.join("\n")
}

fn append_line(out: &mut String, line: &str) {
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(line);
}

fn clip_to_budget(text: &str, limit: usize) -> String {
    if limit == 0 {
        return String::new();
    }
    if count_tokens(text) <= limit {
        return text.to_string();
    }
    let mut lo = 0usize;
    let mut hi = text.chars().count();
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let candidate: String = text.chars().take(mid).collect();
        if count_tokens(&candidate) <= limit {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    text.chars().take(lo).collect()
}

/// Render required (static) and optional (dynamic) lines within a budget.
///
/// Required lines come first and in order, followed by the optional lines
/// that fit. Anything left out is reported on a last line. That notice is
/// added even when it exceeds the budget by a few tokens, because an agent
/// must know that rules are missing. `None` renders everything.
pub fn fit_to_budget(
    static_lines: &[String],
    dynamic_lines: &[String],
    max_tokens: Option<usize>,
) -> String {
    let Some(limit) = max_tokens else {
        let mut all = Vec::with_capacity(static_lines.len() + dynamic_lines.len());
        all.extend_from_slice(static_lines);
        all.extend_from_slice(dynamic_lines);
        return join(&all);
    };

    // Fit the static prefix strictly in order: stop at the first line that
    // does not fit so an overflowing `@spec` line never leaks later scope or
    // guard lines into the output.
    let mut static_kept: Vec<String> = Vec::new();
    let mut static_missing = 0usize;
    for (index, line) in static_lines.iter().enumerate() {
        let candidate = if static_kept.is_empty() {
            line.clone()
        } else {
            format!("{}\n{}", join(&static_kept), line)
        };
        if count_tokens(&candidate) <= limit {
            static_kept.push(line.clone());
        } else {
            if index == 0 {
                // The very first line alone exceeds the budget: clip it.
                let clipped = clip_to_budget(line, limit);
                if !clipped.is_empty() {
                    static_kept.push(clipped);
                }
            }
            static_missing = static_lines.len() - index;
            break;
        }
    }
    if static_missing > 0 {
        static_kept.push(format!(
            "! {static_missing} required lines omitted; the full set needs {} tokens",
            count_tokens(&join(static_lines))
        ));
        return join(&static_kept);
    }
    let static_text = join(&static_kept);

    // The entire static prefix fits. It must never be evicted from here on.
    let mut dynamic_kept: Vec<String> = Vec::new();
    for line in dynamic_lines {
        let mut candidate = static_text.clone();
        for kept in &dynamic_kept {
            append_line(&mut candidate, kept);
        }
        append_line(&mut candidate, line);
        if count_tokens(&candidate) <= limit {
            dynamic_kept.push(line.clone());
        }
    }

    if dynamic_kept.len() == dynamic_lines.len() {
        let mut out = static_text;
        for line in &dynamic_kept {
            append_line(&mut out, line);
        }
        return out;
    }

    // Append a truncation marker. If it does not fit, drop dynamic lines one
    // at a time and recount the omitted total on every iteration so the marker
    // stays exact. Static lines are never dropped.
    loop {
        let omitted = dynamic_lines.len().saturating_sub(dynamic_kept.len());
        let suffix = format!("... (+{omitted} truncated)");
        let mut candidate = static_text.clone();
        for line in &dynamic_kept {
            append_line(&mut candidate, line);
        }
        append_line(&mut candidate, &suffix);
        if count_tokens(&candidate) <= limit || dynamic_kept.pop().is_none() {
            return candidate;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(count: usize, prefix: &str) -> Vec<String> {
        (0..count)
            .map(|i| format!("@{prefix} item-{i} some descriptive text about requirement number {i}"))
            .collect()
    }

    #[test]
    fn counts_tokens_with_tiktoken() {
        assert_eq!(count_tokens(""), 0);
        assert!(count_tokens("hello world") >= 2);
        assert!(count_tokens("The quick brown fox jumps over the lazy dog") > 5);
    }

    #[test]
    fn fit_without_budget_joins_everything() {
        let s = vec!["@spec a".to_string(), "@scope +[] ~[] ![]".to_string()];
        let d = vec!["@ac AC-1 [pending] d | cmd: - | checks: -".to_string()];
        let rendered = fit_to_budget(&s, &d, None);
        assert_eq!(rendered.lines().count(), 3);
        assert_eq!(rendered, format!("{}\n{}\n{}", s[0], s[1], d[0]));
    }

    #[test]
    fn budget_preserves_static_prefix_and_bounds_tokens() {
        let s = vec!["@spec a".to_string(), "@scope +[] ~[] ![]".to_string()];
        let d = lines(40, "ac");
        let full = count_tokens(&fit_to_budget(&s, &d, None));
        let limit = full / 2;
        let rendered = fit_to_budget(&s, &d, Some(limit));
        assert!(count_tokens(&rendered) <= limit, "tokens {} > {limit}", count_tokens(&rendered));
        assert!(rendered.starts_with("@spec a\n@scope +[] ~[] ![]"));
        assert!(rendered.contains("truncated"));
    }

    #[test]
    fn tiny_budget_truncates_static() {
        let s = vec!["@spec a very long spec title that will not fit".to_string()];
        let d = vec!["@ac AC-1 [pending] d | cmd: - | checks: -".to_string()];
        let limit = 4;
        let rendered = fit_to_budget(&s, &d, Some(limit));
        let (kept, notice) = rendered.split_once('\n').unwrap();
        assert!(count_tokens(kept) <= limit && s[0].starts_with(kept));
        assert!(notice.starts_with("! 1 required lines omitted"), "{notice}");
    }

    #[test]
    fn zero_budget_still_reports_missing_lines() {
        let rendered = fit_to_budget(&["@spec a".to_string()], &[], Some(0));
        assert!(rendered.starts_with("! 1 required lines omitted"), "{rendered}");
        assert_eq!(fit_to_budget(&[], &[], Some(0)), "");
    }

    #[test]
    fn budget_exactly_fitting_has_no_truncation_suffix() {
        let s = vec!["@spec a".to_string()];
        let d = vec!["@ac AC-1 [pending] d | cmd: - | checks: -".to_string()];
        let full = fit_to_budget(&s, &d, None);
        let limit = count_tokens(&full);
        let rendered = fit_to_budget(&s, &d, Some(limit));
        assert_eq!(rendered, full);
        assert!(!rendered.contains("truncated"));
    }

    #[test]
    fn preserves_fitting_static_prefix_when_dynamic_line_is_oversized() {
        let s = vec!["@spec a [active]".to_string(), "@scope +[] ~[] ![]".to_string()];
        let static_text = s.join("\n");
        let limit = count_tokens(&static_text);
        let oversized = format!("@ac BIG [pending] {}", "x ".repeat(200));
        let rendered = fit_to_budget(&s, &[oversized], Some(limit));
        assert_eq!(rendered, format!("{static_text}\n... (+1 truncated)"));
    }

    #[test]
    fn static_prefix_stops_at_first_overflowing_line() {
        let s = vec![
            "@spec a [active]".to_string(),
            format!("@scope {} ", "src/** ".repeat(100)),
            "@guard con-1 p=1 ubiquitous [] should not appear".to_string(),
        ];
        let limit = count_tokens(&s[0]) + 2;
        let rendered = fit_to_budget(&s, &[], Some(limit));
        assert!(rendered.starts_with("@spec a [active]"));
        assert!(!rendered.contains("@guard"));
        assert!(!rendered.contains("@scope"));
        // The overflowing static line and everything after it are omitted.
        assert_eq!(rendered.lines().next(), Some(s[0].as_str()));
        assert!(rendered.contains("! 2 required lines omitted"), "{rendered}");
    }

    #[test]
    fn truncation_marker_recounts_dropped_dynamic_lines_exactly() {
        let s = vec!["@spec a [active]".to_string()];
        let d = lines(12, "ac");
        let full = fit_to_budget(&s, &d, None);
        let limit = count_tokens(&full) / 2;
        let rendered = fit_to_budget(&s, &d, Some(limit));
        assert!(count_tokens(&rendered) <= limit);
        let kept_dynamic = rendered.lines().skip(1).filter(|line| line.starts_with("@ac")).count();
        let omitted = d.len() - kept_dynamic;
        assert!(rendered.contains(&format!("... (+{omitted} truncated)")));
        assert!(rendered.starts_with("@spec a [active]"));
    }
}
