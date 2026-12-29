use crate::error::{Result, SpecError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Current Unix timestamp in whole seconds.
pub fn now_unix() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

/// Generate a short, process-unique identifier with the given prefix.
pub fn new_id(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();

    let mut hasher = blake3::Hasher::new();
    hasher.update(&nanos.to_le_bytes());
    hasher.update(&pid.to_le_bytes());
    hasher.update(&seq.to_le_bytes());
    let hash = hasher.finalize();
    let short: String = hash.to_hex().chars().take(16).collect();
    format!("{prefix}-{short}")
}

macro_rules! string_enum {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = SpecError;

            fn from_str(input: &str) -> Result<Self> {
                match input {
                    $($text => Ok(Self::$variant),)+
                    other => Err(SpecError::InvalidInput(format!(
                        "invalid {} value: {other}",
                        stringify!($name)
                    ))),
                }
            }
        }
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecStatus {
    Draft,
    Active,
    Closed,
    Archived,
}

string_enum!(SpecStatus {
    Draft => "draft",
    Active => "active",
    Closed => "closed",
    Archived => "archived",
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConstraintKind {
    Ubiquitous,
    EventDriven,
    StateDriven,
    Unwanted,
    Optional,
}

string_enum!(ConstraintKind {
    Ubiquitous => "ubiquitous",
    EventDriven => "event_driven",
    StateDriven => "state_driven",
    Unwanted => "unwanted",
    Optional => "optional",
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcStatus {
    Pending,
    Passing,
    Failing,
    Stale,
    Waived,
}

string_enum!(AcStatus {
    Pending => "pending",
    Passing => "passing",
    Failing => "failing",
    Stale => "stale",
    Waived => "waived",
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckPhase {
    Baseline,
    After,
    Review,
}

string_enum!(CheckPhase {
    Baseline => "baseline",
    After => "after",
    Review => "review",
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckExecutor {
    Harness,
    Ci,
    AgentReported,
}

string_enum!(CheckExecutor {
    Harness => "harness",
    Ci => "ci",
    AgentReported => "agent_reported",
});

impl CheckExecutor {
    /// Trusted executors (`harness` and `ci`) produce evidence that may satisfy
    /// an acceptance criterion or hide an earlier failure. `verify` only
    /// records them for runs of an approved contract. `agent_reported`
    /// evidence is informational only.
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::Harness | Self::Ci)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Supersedes,
    DependsOn,
    Blocks,
    Verifies,
    DerivedFrom,
    RelatedTo,
}

string_enum!(EdgeKind {
    Supersedes => "supersedes",
    DependsOn => "depends_on",
    Blocks => "blocks",
    Verifies => "verifies",
    DerivedFrom => "derived_from",
    RelatedTo => "related_to",
});

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Spec {
    pub id: String,
    pub title: String,
    pub goal: String,
    pub status: SpecStatus,
    pub scope_allow: Vec<String>,
    pub scope_modify: Vec<String>,
    pub scope_forbid: Vec<String>,
    pub kb_refs: Vec<String>,
    pub symbol_refs: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
    /// When a person last approved the verification contract.
    pub approved_at: Option<i64>,
    /// Digest of the approved contract; see `verify::approval`.
    pub approved_digest: Option<String>,
    /// Commit checked out at first approval. Audits compare against it, so
    /// committing a change doesn't hide it.
    pub base_sha: Option<String>,
    /// Whether results only count once a person approved the contract.
    pub approval_required: bool,
    /// Incremented by every `put` and approval, so concurrent edits are caught.
    pub rev: i64,
    /// Present on specs written as a task document.
    pub brief: Option<Brief>,
}

/// The parts of a task that inform the work but aren't enforced.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Brief {
    pub kind: String,
    /// Where the task came from, such as an issue key or link.
    pub source: Option<String>,
    /// Facts about the current behavior.
    pub now: Vec<String>,
    pub out: Vec<String>,
    pub options: Vec<SolutionOption>,
    /// Open questions; any of them keeps the spec in draft.
    pub questions: Vec<String>,
    /// Codes of criteria that a person or agent checks by hand.
    pub manual: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SolutionOption {
    pub id: String,
    pub text: String,
    pub why: String,
    pub chosen: bool,
    pub rejected: bool,
}

/// Split a comma-separated list. Commas inside `{a,b}` belong to the glob.
pub(crate) fn split_globs(list: &str) -> Vec<String> {
    split_glob_items(list).filter(|glob| !glob.is_empty()).collect()
}

fn split_glob_items(list: &str) -> impl Iterator<Item = String> + '_ {
    let mut depth = 0usize;
    list.split(move |ch| {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        ch == ',' && depth == 0
    })
    .map(|glob| glob.trim().to_string())
}

impl Spec {
    pub fn new(title: impl Into<String>, goal: impl Into<String>) -> Self {
        let now = now_unix();
        Self {
            id: new_id("spec"),
            title: title.into(),
            goal: goal.into(),
            status: SpecStatus::Draft,
            scope_allow: Vec::new(),
            scope_modify: Vec::new(),
            scope_forbid: Vec::new(),
            kb_refs: Vec::new(),
            symbol_refs: Vec::new(),
            created_at: now,
            updated_at: now,
            approved_at: None,
            approved_digest: None,
            base_sha: None,
            approval_required: true,
            rev: 1,
            brief: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Constraint {
    pub id: String,
    pub spec_id: String,
    pub kind: ConstraintKind,
    pub statement: String,
    pub scope_globs: Vec<String>,
    pub priority: i32,
    pub t_valid: i64,
    pub t_invalid: Option<i64>,
    pub created_at: i64,
}

impl Constraint {
    pub fn new(
        spec_id: impl Into<String>,
        kind: ConstraintKind,
        statement: impl Into<String>,
        priority: i32,
    ) -> Self {
        let now = now_unix();
        Self {
            id: new_id("con"),
            spec_id: spec_id.into(),
            kind,
            statement: statement.into(),
            scope_globs: Vec::new(),
            priority,
            t_valid: now,
            t_invalid: None,
            created_at: now,
        }
    }

    /// Parse `KIND:STATEMENT` or `KIND@GLOB[,GLOB...]:STATEMENT`. Commas
    /// inside `{a,b}` belong to the glob.
    pub fn parse(spec_id: &str, raw: &str) -> Result<Self> {
        let (head, statement) = raw.split_once(':').ok_or_else(|| {
            SpecError::InvalidInput(format!(
                "invalid guard value {raw:?}; expected KIND:STATEMENT or KIND@GLOB:STATEMENT"
            ))
        })?;
        let (kind, globs) = match head.split_once('@') {
            Some((kind, globs)) => (kind, Some(globs)),
            None => (head, None),
        };
        let mut constraint = Self::new(spec_id, kind.trim().parse()?, statement.trim(), 10);
        if let Some(globs) = globs {
            constraint.scope_globs = split_glob_items(globs).collect();
            if constraint.scope_globs.iter().any(String::is_empty) {
                return Err(SpecError::InvalidInput(format!("empty glob in guard {raw:?}")));
            }
            crate::scope::compile_globs(&constraint.scope_globs)?;
        }
        Ok(constraint)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcceptanceCriterion {
    pub id: String,
    pub spec_id: String,
    pub code: String,
    pub description: String,
    pub verification_cmd: Option<String>,
    /// Files and directories whose changes make this criterion's proof stale.
    pub watched_paths: Vec<String>,
    pub status: AcStatus,
    pub t_valid: i64,
    pub t_invalid: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl AcceptanceCriterion {
    pub fn new(
        spec_id: impl Into<String>,
        code: impl Into<String>,
        description: impl Into<String>,
        verification_cmd: Option<String>,
    ) -> Self {
        let now = now_unix();
        Self {
            id: new_id("ac"),
            spec_id: spec_id.into(),
            code: code.into(),
            description: description.into(),
            verification_cmd,
            watched_paths: Vec::new(),
            status: AcStatus::Pending,
            t_valid: now,
            t_invalid: None,
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub spec_id: String,
    pub ac_id: Option<String>,
    pub phase: CheckPhase,
    pub command: String,
    pub exit_code: i32,
    pub passed: bool,
    pub duration_ms: i64,
    pub input_digest: String,
    pub watched_paths: Vec<String>,
    pub executor: CheckExecutor,
    pub stale: bool,
    pub stdout_excerpt: String,
    pub stderr_excerpt: String,
    pub timestamp: i64,
    /// Checkout the command ran in; stamped by the store.
    pub workspace: Option<String>,
}

impl Check {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        spec_id: impl Into<String>,
        phase: CheckPhase,
        command: impl Into<String>,
        exit_code: i32,
        passed: bool,
        duration_ms: i64,
        input_digest: impl Into<String>,
    ) -> Self {
        Self {
            id: new_id("chk"),
            spec_id: spec_id.into(),
            ac_id: None,
            phase,
            command: command.into(),
            exit_code,
            passed,
            duration_ms,
            input_digest: input_digest.into(),
            watched_paths: Vec::new(),
            executor: CheckExecutor::Harness,
            stale: false,
            stdout_excerpt: String::new(),
            stderr_excerpt: String::new(),
            timestamp: now_unix(),
            workspace: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub id: String,
    pub spec_id: String,
    pub title: String,
    pub rationale: String,
    pub alternatives_rejected: Vec<String>,
    pub kb_refs: Vec<String>,
    pub symbol_refs: Vec<String>,
    pub t_valid: i64,
    pub t_invalid: Option<i64>,
    pub created_at: i64,
}

impl Decision {
    pub fn new(
        spec_id: impl Into<String>,
        title: impl Into<String>,
        rationale: impl Into<String>,
    ) -> Self {
        let now = now_unix();
        Self {
            id: new_id("dec"),
            spec_id: spec_id.into(),
            title: title.into(),
            rationale: rationale.into(),
            alternatives_rejected: Vec::new(),
            kb_refs: Vec::new(),
            symbol_refs: Vec::new(),
            t_valid: now,
            t_invalid: None,
            created_at: now,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeadEnd {
    pub id: String,
    pub spec_id: String,
    pub hypothesis: String,
    pub failure_signal: String,
    pub constraint_discovered: String,
    pub scope_globs: Vec<String>,
    pub evidence_check_id: Option<String>,
    pub t_valid: i64,
    pub t_invalid: Option<i64>,
    pub created_at: i64,
}

impl DeadEnd {
    pub fn new(
        spec_id: impl Into<String>,
        hypothesis: impl Into<String>,
        failure_signal: impl Into<String>,
        constraint_discovered: impl Into<String>,
    ) -> Self {
        let now = now_unix();
        Self {
            id: new_id("de"),
            spec_id: spec_id.into(),
            hypothesis: hypothesis.into(),
            failure_signal: failure_signal.into(),
            constraint_discovered: constraint_discovered.into(),
            scope_globs: Vec::new(),
            evidence_check_id: None,
            t_valid: now,
            t_invalid: None,
            created_at: now,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub id: String,
    pub spec_id: String,
    pub from_id: String,
    pub to_id: String,
    pub kind: EdgeKind,
    pub created_at: i64,
}

impl Edge {
    pub fn new(
        spec_id: impl Into<String>,
        from_id: impl Into<String>,
        to_id: impl Into<String>,
        kind: EdgeKind,
    ) -> Self {
        Self {
            id: new_id("edge"),
            spec_id: spec_id.into(),
            from_id: from_id.into(),
            to_id: to_id.into(),
            kind,
            created_at: now_unix(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Completion {
    pub id: String,
    pub spec_id: String,
    pub summary: String,
    pub base_sha: Option<String>,
    pub head_sha: Option<String>,
    pub pass_rate: f64,
    pub ac_coverage_pct: f64,
    pub scope_adherence_pct: Option<f64>,
    pub created_at: i64,
    /// Closed with `--force` despite a failing audit.
    pub forced: bool,
}

impl Completion {
    pub fn new(
        spec_id: impl Into<String>,
        summary: impl Into<String>,
        pass_rate: f64,
        ac_coverage_pct: f64,
    ) -> Self {
        Self {
            id: new_id("cmp"),
            spec_id: spec_id.into(),
            summary: summary.into(),
            base_sha: None,
            head_sha: None,
            pass_rate,
            ac_coverage_pct,
            scope_adherence_pct: None,
            created_at: now_unix(),
            forced: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FtsHit {
    pub entity_type: String,
    pub entity_id: String,
    pub spec_id: String,
    pub title: String,
    pub snippet: String,
    pub rank: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constraint_parse_reads_optional_globs() {
        let plain = Constraint::parse("s", "unwanted: Never delete: ever").unwrap();
        assert_eq!(plain.statement, "Never delete: ever");
        assert!(plain.scope_globs.is_empty());

        let scoped = Constraint::parse("s", "unwanted@src/{a,b}/**, docs/**:No").unwrap();
        assert_eq!(scoped.kind, ConstraintKind::Unwanted);
        assert_eq!(scoped.scope_globs, vec!["src/{a,b}/**", "docs/**"]);

        for bad in ["no-colon", "nonsense:x", "unwanted@:x", "unwanted@a,:x", "unwanted@{a:x"] {
            assert!(Constraint::parse("s", bad).is_err(), "{bad}");
        }
    }
}
