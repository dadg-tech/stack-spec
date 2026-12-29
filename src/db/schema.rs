use crate::error::{Result, SpecError};
use rusqlite::{Connection, TransactionBehavior};

pub const SCHEMA_VERSION: i32 = 4;

pub fn migrate(conn: &mut Connection) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i32 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    match version {
        0..SCHEMA_VERSION => {
            let steps = [SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4];
            for step in steps.iter().skip(version as usize) {
                tx.execute_batch(step)?;
            }
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
            Ok(())
        }
        SCHEMA_VERSION => Ok(()),
        other => Err(SpecError::InvalidInput(format!(
            "unsupported schema version {other}; this binary supports version {SCHEMA_VERSION}"
        ))),
    }
}

/// Existing specs were created under mandatory approval and keep it.
const SCHEMA_V4: &str = r#"
ALTER TABLE specs ADD COLUMN approval_required INTEGER NOT NULL DEFAULT 1;
ALTER TABLE specs ADD COLUMN rev INTEGER NOT NULL DEFAULT 1;
ALTER TABLE specs ADD COLUMN brief TEXT;
"#;

const SCHEMA_V3: &str = r#"
ALTER TABLE specs ADD COLUMN base_sha TEXT;
ALTER TABLE specs ADD COLUMN workspace TEXT;
-- Set when a check went stale only because watched files changed, so the same
-- content makes it valid again.
ALTER TABLE checks ADD COLUMN recoverable INTEGER NOT NULL DEFAULT 0;
CREATE TABLE hook_shown (
    session_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    shown_at INTEGER NOT NULL,
    PRIMARY KEY (session_id, item_id)
);
"#;

/// Adds contract approval, per-checkout evidence, and forced closes. Version 1
/// let callers label their own checks as trusted, so those labels are dropped
/// and the criteria they satisfied go back to pending.
const SCHEMA_V2: &str = r#"
ALTER TABLE specs ADD COLUMN approved_at INTEGER;
ALTER TABLE specs ADD COLUMN approved_digest TEXT;
ALTER TABLE acceptance_criteria ADD COLUMN watched_paths TEXT NOT NULL DEFAULT '[]';
ALTER TABLE checks ADD COLUMN workspace TEXT;
ALTER TABLE completions ADD COLUMN forced INTEGER NOT NULL DEFAULT 0;
UPDATE checks SET executor = 'agent_reported';
UPDATE acceptance_criteria SET status = 'pending'
    WHERE status IN ('passing', 'failing', 'stale');
"#;

const SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS specs (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    goal TEXT NOT NULL,
    status TEXT NOT NULL,
    scope_allow TEXT NOT NULL,
    scope_modify TEXT NOT NULL,
    scope_forbid TEXT NOT NULL,
    kb_refs TEXT NOT NULL,
    symbol_refs TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS constraints (
    id TEXT PRIMARY KEY,
    spec_id TEXT NOT NULL REFERENCES specs(id) ON DELETE RESTRICT,
    kind TEXT NOT NULL,
    statement TEXT NOT NULL,
    scope_globs TEXT NOT NULL,
    priority INTEGER NOT NULL,
    t_valid INTEGER NOT NULL,
    t_invalid INTEGER CHECK (t_invalid IS NULL OR t_invalid >= t_valid),
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS acceptance_criteria (
    id TEXT PRIMARY KEY,
    spec_id TEXT NOT NULL REFERENCES specs(id) ON DELETE RESTRICT,
    code TEXT NOT NULL,
    description TEXT NOT NULL,
    verification_cmd TEXT,
    status TEXT NOT NULL,
    t_valid INTEGER NOT NULL,
    t_invalid INTEGER CHECK (t_invalid IS NULL OR t_invalid >= t_valid),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (spec_id, id)
);

CREATE TABLE IF NOT EXISTS checks (
    id TEXT PRIMARY KEY,
    spec_id TEXT NOT NULL REFERENCES specs(id) ON DELETE RESTRICT,
    ac_id TEXT,
    phase TEXT NOT NULL,
    command TEXT NOT NULL,
    exit_code INTEGER NOT NULL,
    passed INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    input_digest TEXT NOT NULL,
    watched_paths TEXT NOT NULL,
    executor TEXT NOT NULL,
    stale INTEGER NOT NULL,
    stdout_excerpt TEXT NOT NULL,
    stderr_excerpt TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    UNIQUE (spec_id, id),
    FOREIGN KEY (spec_id, ac_id) REFERENCES acceptance_criteria(spec_id, id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS decisions (
    id TEXT PRIMARY KEY,
    spec_id TEXT NOT NULL REFERENCES specs(id) ON DELETE RESTRICT,
    title TEXT NOT NULL,
    rationale TEXT NOT NULL,
    alternatives_rejected TEXT NOT NULL,
    kb_refs TEXT NOT NULL,
    symbol_refs TEXT NOT NULL,
    t_valid INTEGER NOT NULL,
    t_invalid INTEGER CHECK (t_invalid IS NULL OR t_invalid >= t_valid),
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS dead_ends (
    id TEXT PRIMARY KEY,
    spec_id TEXT NOT NULL REFERENCES specs(id) ON DELETE RESTRICT,
    hypothesis TEXT NOT NULL,
    failure_signal TEXT NOT NULL,
    constraint_discovered TEXT NOT NULL,
    scope_globs TEXT NOT NULL,
    evidence_check_id TEXT,
    t_valid INTEGER NOT NULL,
    t_invalid INTEGER CHECK (t_invalid IS NULL OR t_invalid >= t_valid),
    created_at INTEGER NOT NULL,
    FOREIGN KEY (spec_id, evidence_check_id) REFERENCES checks(spec_id, id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS edges (
    id TEXT PRIMARY KEY,
    spec_id TEXT NOT NULL REFERENCES specs(id) ON DELETE RESTRICT,
    from_id TEXT NOT NULL,
    to_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS completions (
    id TEXT PRIMARY KEY,
    spec_id TEXT NOT NULL REFERENCES specs(id) ON DELETE RESTRICT,
    summary TEXT NOT NULL,
    base_sha TEXT,
    head_sha TEXT,
    pass_rate REAL NOT NULL,
    ac_coverage_pct REAL NOT NULL,
    scope_adherence_pct REAL,
    created_at INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(
    entity_type UNINDEXED,
    entity_id UNINDEXED,
    spec_id UNINDEXED,
    title,
    body,
    tokenize='porter unicode61'
);

CREATE INDEX IF NOT EXISTS idx_constraints_spec_t_invalid
    ON constraints(spec_id, t_invalid);
CREATE INDEX IF NOT EXISTS idx_acceptance_criteria_spec_t_invalid
    ON acceptance_criteria(spec_id, t_invalid);
CREATE INDEX IF NOT EXISTS idx_checks_spec_phase_timestamp
    ON checks(spec_id, phase, timestamp);
CREATE INDEX IF NOT EXISTS idx_decisions_spec_t_invalid
    ON decisions(spec_id, t_invalid);
CREATE INDEX IF NOT EXISTS idx_dead_ends_spec_t_invalid
    ON dead_ends(spec_id, t_invalid);
CREATE INDEX IF NOT EXISTS idx_edges_from_id ON edges(from_id);
CREATE INDEX IF NOT EXISTS idx_edges_to_id ON edges(to_id);
CREATE INDEX IF NOT EXISTS idx_edges_spec_id ON edges(spec_id);
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrating_v1_drops_self_assigned_trust_and_keeps_history() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.execute_batch(
            "INSERT INTO specs VALUES ('s','t','g','active','[]','[]','[]','[]','[]',1,1);
             INSERT INTO acceptance_criteria VALUES ('a','s','AC-1','d',NULL,'passing',1,NULL,1,1);
             INSERT INTO checks VALUES ('c','s','a','after','true',0,1,1,'d','[]','harness',0,'','',1);
             PRAGMA user_version = 1;",
        )
        .unwrap();
        migrate(&mut conn).unwrap();
        // Opening an already migrated database is a no-op.
        migrate(&mut conn).unwrap();
        let (executor, status, unapproved): (String, String, i64) = conn
            .query_row(
                "SELECT executor, (SELECT status FROM acceptance_criteria),
                        (SELECT COUNT(*) FROM specs WHERE approved_digest IS NULL)
                 FROM checks",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(executor, "agent_reported");
        assert_eq!(status, "pending");
        assert_eq!(unapproved, 1);
    }
}
