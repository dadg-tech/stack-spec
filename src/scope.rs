//! Shared path normalization and glob matching helpers used by both the
//! query projections and the verification Git adapter.

use crate::error::Result;
use globset::{Glob, GlobMatcher};

/// Normalize a path or glob pattern for comparison: backslashes become
/// forward slashes, leading `./` segments are stripped, and surrounding
/// slashes are removed.
pub fn normalize_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut trimmed = replaced.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed.trim_matches('/').to_string()
}

/// Compile a single glob pattern after normalizing it.
pub fn compile_glob(pattern: &str) -> Result<GlobMatcher> {
    Ok(Glob::new(&normalize_path(pattern))?.compile_matcher())
}

/// Compile every glob pattern in order, validating all of them before
/// returning so a malformed later pattern still surfaces `SpecError::Glob`.
pub fn compile_globs(globs: &[String]) -> Result<Vec<GlobMatcher>> {
    globs.iter().map(|glob| compile_glob(glob)).collect()
}

/// Return true when the normalized path matches any compiled matcher.
pub fn matches_any(matchers: &[GlobMatcher], path: &str) -> bool {
    let normalized = normalize_path(path);
    matchers.iter().any(|matcher| matcher.is_match(&normalized))
}

/// Shared guardrails matching semantics: no globs or no paths matches
/// everything; otherwise at least one path must match at least one glob.
pub fn glob_matches_paths(globs: &[String], paths: &[String]) -> Result<bool> {
    let matchers = compile_globs(globs)?;
    if matchers.is_empty() {
        return Ok(true);
    }
    if paths.is_empty() {
        return Ok(true);
    }
    Ok(paths.iter().any(|path| matches_any(&matchers, path)))
}
