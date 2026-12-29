use crate::db::{paths, schema};
use crate::error::{Result, SpecError};
use crate::ir::{command_line, sanitize};
use crate::model::{
    AcStatus, AcceptanceCriterion, Check, CheckPhase, Completion, Constraint,
    DeadEnd, Decision, Edge, EdgeKind, FtsHit, Spec, SpecStatus, new_id, now_unix,
};
use rusqlite::{
    Connection, ErrorCode, OptionalExtension, Row, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

const FTS_SPEC: &str = "spec";
const FTS_CONSTRAINT: &str = "constraint";
const FTS_AC: &str = "acceptance_criterion";
const FTS_DECISION: &str = "decision";
const FTS_DEAD_END: &str = "dead_end";

const SPEC_COLUMNS: &str = "id, title, goal, status, scope_allow, scope_modify, scope_forbid, kb_refs, symbol_refs, created_at, updated_at, approved_at, approved_digest, base_sha, approval_required, rev, brief";
const CONSTRAINT_COLUMNS: &str = "id, spec_id, kind, statement, scope_globs, priority, t_valid, t_invalid, created_at";
const AC_COLUMNS: &str = "id, spec_id, code, description, verification_cmd, status, t_valid, t_invalid, created_at, updated_at, watched_paths";
const CHECK_COLUMNS: &str = "id, spec_id, ac_id, phase, command, exit_code, passed, duration_ms, input_digest, watched_paths, executor, stale, stdout_excerpt, stderr_excerpt, timestamp, workspace";
const DECISION_COLUMNS: &str = "id, spec_id, title, rationale, alternatives_rejected, kb_refs, symbol_refs, t_valid, t_invalid, created_at";
const DEAD_END_COLUMNS: &str = "id, spec_id, hypothesis, failure_signal, constraint_discovered, scope_globs, evidence_check_id, t_valid, t_invalid, created_at";
const EDGE_COLUMNS: &str = "id, spec_id, from_id, to_id, kind, created_at";
const COMPLETION_COLUMNS: &str = "id, spec_id, summary, base_sha, head_sha, pass_rate, ac_coverage_pct, scope_adherence_pct, created_at, forced";

/// An edge discovered by bounded recursive traversal, tagged with its minimum
/// hop depth from the seed set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraversedEdge {
    pub edge: Edge,
    pub depth: i64,
}

pub struct Store {
    conn: Connection,
    /// Checkout this store records and reads evidence for. The database is
    /// shared by every worktree of a repository, but a check only says
    /// something about the files it ran against. `None` applies no filter.
    workspace: Option<String>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let mut conn = Connection::open(path)?;
        configure_connection(&conn, true)?;
        schema::migrate(&mut conn)?;
        Ok(Self {
            conn,
            workspace: None,
        })
    }

    pub fn open_workspace(workspace: &Path) -> Result<Self> {
        let path = paths::workspace_db_path(workspace)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        Self::open(&path)?.with_workspace(workspace)
    }

    /// Checkout this store is tied to, if any.
    pub fn workspace(&self) -> Option<&Path> {
        self.workspace.as_deref().map(Path::new)
    }

    /// Limit recorded and listed checks to one checkout.
    pub fn with_workspace(mut self, workspace: &Path) -> Result<Self> {
        self.workspace = Some(paths::canonical_workspace_str(workspace)?);
        Ok(self)
    }

    pub fn open_in_memory() -> Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        configure_connection(&conn, false)?;
        schema::migrate(&mut conn)?;
        Ok(Self {
            conn,
            workspace: None,
        })
    }

    pub fn create_spec(&mut self, spec: &Spec) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_spec(&tx, spec, self.workspace.as_deref())?;
        tx.commit()?;
        Ok(())
    }

    /// Insert a spec together with its initial constraints and acceptance
    /// criteria in a single `BEGIN IMMEDIATE` transaction, including all FTS
    /// index rows. Either every child row lands or none do.
    pub fn create_spec_with_children(
        &mut self,
        spec: &Spec,
        constraints: &[Constraint],
        acs: &[AcceptanceCriterion],
    ) -> Result<()> {
        for constraint in constraints {
            if constraint.spec_id != spec.id {
                return Err(SpecError::InvalidInput(format!(
                    "constraint {} belongs to spec {}, not {}",
                    constraint.id, constraint.spec_id, spec.id
                )));
            }
        }
        for ac in acs {
            if ac.spec_id != spec.id {
                return Err(SpecError::InvalidInput(format!(
                    "acceptance criterion {} belongs to spec {}, not {}",
                    ac.id, ac.spec_id, spec.id
                )));
            }
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_spec(&tx, spec, self.workspace.as_deref())?;
        for constraint in constraints {
            insert_constraint(&tx, constraint)?;
        }
        for ac in acs {
            insert_ac(&tx, ac)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Create a spec, or replace the one at revision `rev`, in a single
    /// transaction. Rules and criteria that didn't change keep their ids and
    /// evidence; the others are invalidated, not deleted.
    pub(crate) fn put_spec(
        &mut self,
        spec: &Spec,
        constraints: &[Constraint],
        acs: &[AcceptanceCriterion],
        rev: Option<i64>,
    ) -> Result<()> {
        let id = &spec.id;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored: Option<(i64, String)> = tx
            .query_row("SELECT rev, status FROM specs WHERE id = ?1", [id], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        match (&stored, rev) {
            (None, None) => insert_spec(&tx, spec, self.workspace.as_deref())?,
            (None, Some(_)) => return Err(SpecError::NotFound(format!("spec {id}"))),
            (Some((_, status)), _) if !matches!(status.as_str(), "draft" | "active") => {
                return Err(SpecError::InvalidInput(format!(
                    "spec {id} is {status}; use a new id"
                )));
            }
            (Some((current, _)), None) => {
                return Err(SpecError::InvalidInput(format!(
                    "spec {id} already exists; to change it, edit the output of `show {id}` (rev={current})"
                )));
            }
            (Some((current, _)), Some(rev)) if *current != rev => {
                return Err(SpecError::InvalidInput(format!(
                    "spec {id} changed since rev={rev} and is now rev={current}; run `show {id}` and reapply your edit"
                )));
            }
            (Some(_), Some(_)) => {
                // Requiring approval is a person's call, so edits can't drop it.
                tx.execute(
                    "UPDATE specs SET title = ?1, goal = ?2, status = ?3, scope_allow = ?4, scope_modify = ?5, scope_forbid = ?6, kb_refs = ?7, symbol_refs = ?8, brief = ?9, approval_required = MAX(approval_required, ?10), updated_at = ?11, rev = rev + 1 WHERE id = ?12",
                    params![
                        spec.title,
                        spec.goal,
                        spec.status.as_str(),
                        encode_strings(&spec.scope_allow)?,
                        encode_strings(&spec.scope_modify)?,
                        encode_strings(&spec.scope_forbid)?,
                        encode_strings(&spec.kb_refs)?,
                        encode_strings(&spec.symbol_refs)?,
                        encode_brief(spec)?,
                        spec.approval_required,
                        now_unix(),
                        id,
                    ],
                )?;
                index_spec(&tx, spec)?;
            }
        }

        let now = now_unix();
        let mut old_rules = load_active_constraints(&tx, id)?;
        for rule in constraints {
            let known = old_rules.iter().position(|old| {
                old.kind == rule.kind
                    && sanitize(&old.statement) == sanitize(&rule.statement)
                    && old.scope_globs == rule.scope_globs
            });
            match known {
                Some(index) => drop(old_rules.swap_remove(index)),
                None => insert_constraint(&tx, rule)?,
            }
        }
        for old in old_rules {
            tx.execute("UPDATE constraints SET t_invalid = ?1 WHERE id = ?2", params![now, old.id])?;
            delete_fts(&tx, FTS_CONSTRAINT, &old.id)?;
        }

        // `show` prints one line per field, so compare what it would print.
        let line = |command: &Option<String>| command.as_deref().map(command_line);
        let mut old_acs = load_active_acs(&tx, id)?;
        for ac in acs {
            let known = old_acs.iter().position(|old| {
                old.code == ac.code && sanitize(&old.description) == sanitize(&ac.description)
            });
            let Some(index) = known else {
                insert_ac(&tx, ac)?;
                continue;
            };
            let mut old = old_acs.swap_remove(index);
            if line(&old.verification_cmd) != line(&ac.verification_cmd)
                || old.watched_paths != ac.watched_paths
            {
                old.verification_cmd = ac.verification_cmd.clone();
                old.watched_paths = ac.watched_paths.clone();
                update_contract(&tx, &old, now)?;
            }
        }
        for old in old_acs {
            tx.execute(
                "UPDATE acceptance_criteria SET t_invalid = ?1, updated_at = ?1 WHERE id = ?2",
                params![now, old.id],
            )?;
            delete_fts(&tx, FTS_AC, &old.id)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Ids of specs whose text or records contain at least half of the words
    /// in `query`, best match first. Descriptions of one task rarely share
    /// every word.
    pub fn search_specs(&self, query: &str, limit: usize) -> Result<Vec<String>> {
        let words: Vec<&str> = query
            .split_whitespace()
            .filter(|word| word.contains(char::is_alphanumeric))
            .collect();
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT spec_id FROM search_fts WHERE search_fts MATCH ?1")?;
        let mut hits: BTreeMap<String, usize> = BTreeMap::new();
        for word in &words {
            let ids = stmt.query_map([escape_fts_query(word)], |row| row.get(0))?;
            for id in ids {
                *hits.entry(id?).or_default() += 1;
            }
        }
        let mut ranked: Vec<_> = hits
            .into_iter()
            .filter(|(_, count)| count * 2 >= words.len())
            .collect();
        ranked.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        Ok(ranked.into_iter().take(limit).map(|(id, _)| id).collect())
    }

    pub fn get_spec(&self, id: &str) -> Result<Spec> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {SPEC_COLUMNS} FROM specs WHERE id = ?1"))?;
        let mut rows = stmt.query([id])?;
        match rows.next()? {
            Some(row) => row_to_spec(row),
            None => Err(SpecError::NotFound(format!("spec {id}"))),
        }
    }

    /// Full id and spec of the record whose id is, or starts with, `prefix`.
    pub fn resolve_record(&self, prefix: &str) -> Result<(String, String)> {
        let mut stmt = self.conn.prepare(
            "SELECT id, spec_id FROM (
                 SELECT id, spec_id FROM decisions UNION ALL SELECT id, spec_id FROM dead_ends
                 UNION ALL SELECT id, spec_id FROM constraints UNION ALL SELECT id, spec_id FROM checks
                 UNION ALL SELECT id, spec_id FROM acceptance_criteria)
             WHERE substr(id, 1, length(?1)) = ?1 ORDER BY id = ?1 DESC, id LIMIT 2",
        )?;
        let mut found = stmt
            .query_map([prefix], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<(String, String)>>>()?;
        if prefix.is_empty() || found.is_empty() {
            return Err(SpecError::NotFound(format!("spec or record {prefix:?}")));
        }
        if found.len() > 1 && found[0].0 != prefix {
            return Err(SpecError::InvalidInput(format!(
                "{prefix:?} matches several records; use more of the id"
            )));
        }
        Ok(found.swap_remove(0))
    }

    pub fn list_specs(&self) -> Result<Vec<Spec>> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {SPEC_COLUMNS} FROM specs ORDER BY created_at ASC, id ASC"))?;
        let mut rows = stmt.query([])?;
        let mut specs = Vec::new();
        while let Some(row) = rows.next()? {
            specs.push(row_to_spec(row)?);
        }
        Ok(specs)
    }

    /// Ids of specs created or checked in this checkout, or `None` when the
    /// store isn't tied to one.
    pub fn local_spec_ids(&self) -> Result<Option<Vec<String>>> {
        let Some(workspace) = &self.workspace else {
            return Ok(None);
        };
        let mut stmt = self.conn.prepare(
            "SELECT id FROM specs WHERE workspace = ?1 \
             UNION SELECT spec_id FROM checks WHERE workspace = ?1",
        )?;
        let ids = stmt
            .query_map([workspace], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(Some(ids))
    }

    /// Remember that a hook showed `item_id` in a session. Returns false when
    /// it already had. Entries from sessions older than a week are dropped.
    pub fn mark_shown(&mut self, session_id: &str, item_id: &str) -> Result<bool> {
        let now = now_unix();
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO hook_shown (session_id, item_id, shown_at) VALUES (?1, ?2, ?3)",
            params![session_id, item_id, now],
        )?;
        if inserted > 0 {
            self.conn.execute(
                "DELETE FROM hook_shown WHERE shown_at < ?1",
                [now - 7 * 24 * 60 * 60],
            )?;
        }
        Ok(inserted > 0)
    }

    pub fn update_spec_status(&mut self, id: &str, status: SpecStatus) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE specs SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![status.as_str(), now_unix(), id],
        )?;
        if changed == 0 {
            return Err(SpecError::NotFound(format!("spec {id}")));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn add_constraint(&mut self, constraint: &Constraint) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_constraint(&tx, constraint)?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_active_constraints(&self, spec_id: &str) -> Result<Vec<Constraint>> {
        load_active_constraints(&self.conn, spec_id)
    }

    pub fn list_all_constraints(&self, spec_id: &str) -> Result<Vec<Constraint>> {
        self.query_constraints(
            &format!(
                "SELECT {CONSTRAINT_COLUMNS} FROM constraints WHERE spec_id = ?1 ORDER BY priority ASC, id ASC"
            ),
            spec_id,
        )
    }

    pub fn invalidate_constraint(&mut self, id: &str) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE constraints SET t_invalid = ?1 WHERE id = ?2 AND t_invalid IS NULL",
            params![now_unix(), id],
        )?;
        if changed == 0 {
            return Err(SpecError::NotFound(format!("active constraint {id}")));
        }
        delete_fts(&tx, FTS_CONSTRAINT, id)?;
        tx.commit()?;
        Ok(())
    }

    pub fn add_ac(&mut self, ac: &AcceptanceCriterion) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_ac(&tx, ac)?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_active_acs(&self, spec_id: &str) -> Result<Vec<AcceptanceCriterion>> {
        let mut acs = load_active_acs(&self.conn, spec_id)?;
        self.apply_workspace_status(spec_id, &mut acs)?;
        Ok(acs)
    }

    /// The stored status reflects whichever checkout wrote last, so derive it
    /// from this checkout's evidence instead.
    fn apply_workspace_status(
        &self,
        spec_id: &str,
        acs: &mut [AcceptanceCriterion],
    ) -> Result<()> {
        if self.workspace.is_none() {
            return Ok(());
        }
        let checks = self.list_checks(spec_id)?;
        for ac in acs.iter_mut().filter(|ac| ac.status != AcStatus::Waived) {
            ac.status =
                latest_trusted_result(&checks, &ac.id).map_or(AcStatus::Pending, result_status);
        }
        Ok(())
    }

    /// Store an approved contract: each criterion's command and watched paths
    /// plus the digest covering them. Evidence gathered under a different
    /// command or watch set becomes stale in every checkout. The base commit
    /// is only set once: approving again must not hide earlier commits.
    pub(crate) fn approve_contract(
        &mut self,
        spec_id: &str,
        acs: &[AcceptanceCriterion],
        digest: &str,
        base_sha: Option<&str>,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now_unix();
        let current = load_active_acs(&tx, spec_id)?;
        for ac in acs {
            let stored = current
                .iter()
                .find(|item| item.id == ac.id)
                .ok_or_else(|| SpecError::NotFound(format!("acceptance criterion {}", ac.id)))?;
            if stored.verification_cmd == ac.verification_cmd
                && stored.watched_paths == ac.watched_paths
            {
                continue;
            }
            update_contract(&tx, ac, now)?;
        }
        let changed = tx.execute(
            "UPDATE specs SET approved_at = ?1, approved_digest = ?2, updated_at = ?1, rev = rev + 1, base_sha = COALESCE(base_sha, ?4) WHERE id = ?3",
            params![now, digest, spec_id, base_sha],
        )?;
        if changed == 0 {
            return Err(SpecError::NotFound(format!("spec {spec_id}")));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_all_acs(&self, spec_id: &str) -> Result<Vec<AcceptanceCriterion>> {
        let mut acs = self.query_acs(
            &format!(
                "SELECT {AC_COLUMNS} FROM acceptance_criteria WHERE spec_id = ?1 ORDER BY code ASC, id ASC"
            ),
            spec_id,
        )?;
        self.apply_workspace_status(spec_id, &mut acs)?;
        Ok(acs)
    }

    pub fn update_ac_status(&mut self, id: &str, status: AcStatus) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE acceptance_criteria SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![status.as_str(), now_unix(), id],
        )?;
        if changed == 0 {
            return Err(SpecError::NotFound(format!("acceptance criterion {id}")));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn record_check(&mut self, check: &Check) -> Result<()> {
        self.record_check_and_update_ac(check, None)
    }

    /// Insert a check and optionally update an acceptance criterion status in a
    /// single `BEGIN IMMEDIATE` transaction so the ledger and AC status can
    /// never commit one without the other.
    pub fn record_check_and_update_ac(
        &mut self,
        check: &Check,
        ac_status: Option<(&str, AcStatus)>,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_check(&tx, check, self.workspace.as_deref())?;
        if let Some((ac_id, status)) = ac_status {
            let changed = tx.execute(
                "UPDATE acceptance_criteria SET status = ?1, updated_at = ?2 WHERE id = ?3",
                params![status.as_str(), now_unix(), ac_id],
            )?;
            if changed == 0 {
                return Err(SpecError::NotFound(format!(
                    "acceptance criterion {ac_id}"
                )));
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_checks(&self, spec_id: &str) -> Result<Vec<Check>> {
        load_checks(&self.conn, spec_id, self.workspace.as_deref())
    }

    pub fn mark_check_stale(&mut self, id: &str) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute("UPDATE checks SET stale = 1 WHERE id = ?1", [id])?;
        if changed == 0 {
            return Err(SpecError::NotFound(format!("check {id}")));
        }
        tx.commit()?;
        Ok(())
    }

    /// Stale checks whose only problem is that watched files changed.
    pub fn recoverable_check_ids(&self, spec_id: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM checks WHERE spec_id = ?1 AND stale = 1 AND recoverable = 1")?;
        let ids = stmt
            .query_map([spec_id], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(ids)
    }

    /// Atomically mark checks stale because their inputs changed, restore ones
    /// whose inputs are back, and bring the stored status of the criteria they
    /// belong to in line with their latest trusted check.
    pub fn update_staleness(
        &mut self,
        spec_id: &str,
        stale_ids: &[String],
        restored_ids: &[String],
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for check_id in stale_ids {
            tx.execute(
                "UPDATE checks SET stale = 1, recoverable = 1 WHERE id = ?1 AND spec_id = ?2 AND stale = 0",
                params![check_id, spec_id],
            )?;
        }
        for check_id in restored_ids {
            tx.execute(
                "UPDATE checks SET stale = 0, recoverable = 0 WHERE id = ?1 AND spec_id = ?2 AND recoverable = 1",
                params![check_id, spec_id],
            )?;
        }

        let checks = load_checks(&tx, spec_id, self.workspace.as_deref())?;
        for ac in load_active_acs(&tx, spec_id)? {
            let Some(latest) = latest_trusted_result(&checks, &ac.id) else {
                continue;
            };
            let touched = stale_ids.contains(&latest.id) || restored_ids.contains(&latest.id);
            let status = result_status(latest);
            if touched && ac.status != AcStatus::Waived && ac.status != status {
                tx.execute(
                    "UPDATE acceptance_criteria SET status = ?1, updated_at = ?2 WHERE id = ?3",
                    params![status.as_str(), now_unix(), ac.id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn record_decision(&mut self, decision: &Decision) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_decision(&tx, decision)?;
        tx.commit()?;
        Ok(())
    }

    pub fn supersede_decision(&mut self, old_id: &str, new_decision: &Decision) -> Result<()> {
        if old_id == new_decision.id {
            return Err(SpecError::InvalidInput(
                "new decision must have a different id from the superseded decision".to_string(),
            ));
        }
        if new_decision.t_invalid.is_some() {
            return Err(SpecError::InvalidInput(
                "replacement decision must be active (t_invalid must be None)".to_string(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old_row: Option<(String, i64)> = tx
            .query_row(
                "SELECT spec_id, t_valid FROM decisions WHERE id = ?1",
                [old_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (old_spec, old_t_valid) =
            old_row.ok_or_else(|| SpecError::NotFound(format!("decision {old_id}")))?;
        if old_spec != new_decision.spec_id {
            return Err(SpecError::InvalidInput(
                "replacement decision must belong to the same spec".to_string(),
            ));
        }

        let now = now_unix();
        let effective_ts = now.max(old_t_valid);
        let changed = tx.execute(
            "UPDATE decisions SET t_invalid = ?1 WHERE id = ?2 AND t_invalid IS NULL",
            params![effective_ts, old_id],
        )?;
        if changed == 0 {
            return Err(SpecError::InvalidInput(format!(
                "decision {old_id} is already invalidated"
            )));
        }
        delete_fts(&tx, FTS_DECISION, old_id)?;
        let mut replacement = new_decision.clone();
        replacement.t_valid = effective_ts;
        replacement.t_invalid = None;
        insert_decision(&tx, &replacement)?;

        let edge = Edge {
            id: new_id("edge"),
            spec_id: new_decision.spec_id.clone(),
            from_id: new_decision.id.clone(),
            to_id: old_id.to_string(),
            kind: EdgeKind::Supersedes,
            created_at: now,
        };
        insert_edge(&tx, &edge)?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_active_decisions(&self, spec_id: &str) -> Result<Vec<Decision>> {
        self.query_decisions(
            &format!(
                "SELECT {DECISION_COLUMNS} FROM decisions WHERE spec_id = ?1 AND t_invalid IS NULL ORDER BY created_at ASC, id ASC"
            ),
            spec_id,
        )
    }

    pub fn list_all_decisions(&self, spec_id: &str) -> Result<Vec<Decision>> {
        self.query_decisions(
            &format!(
                "SELECT {DECISION_COLUMNS} FROM decisions WHERE spec_id = ?1 ORDER BY created_at ASC, id ASC"
            ),
            spec_id,
        )
    }

    pub fn record_dead_end(&mut self, dead_end: &DeadEnd) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_dead_end(&tx, dead_end)?;
        tx.commit()?;
        Ok(())
    }

    pub fn supersede_dead_end(&mut self, old_id: &str, new_dead_end: &DeadEnd) -> Result<()> {
        if old_id == new_dead_end.id {
            return Err(SpecError::InvalidInput(
                "new dead end must have a different id from the superseded dead end".to_string(),
            ));
        }
        if new_dead_end.t_invalid.is_some() {
            return Err(SpecError::InvalidInput(
                "replacement dead end must be active (t_invalid must be None)".to_string(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old_row: Option<(String, i64)> = tx
            .query_row(
                "SELECT spec_id, t_valid FROM dead_ends WHERE id = ?1",
                [old_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (old_spec, old_t_valid) =
            old_row.ok_or_else(|| SpecError::NotFound(format!("dead end {old_id}")))?;
        if old_spec != new_dead_end.spec_id {
            return Err(SpecError::InvalidInput(
                "replacement dead end must belong to the same spec".to_string(),
            ));
        }

        let now = now_unix();
        let effective_ts = now.max(old_t_valid);
        let changed = tx.execute(
            "UPDATE dead_ends SET t_invalid = ?1 WHERE id = ?2 AND t_invalid IS NULL",
            params![effective_ts, old_id],
        )?;
        if changed == 0 {
            return Err(SpecError::InvalidInput(format!(
                "dead end {old_id} is already invalidated"
            )));
        }
        delete_fts(&tx, FTS_DEAD_END, old_id)?;
        let mut replacement = new_dead_end.clone();
        replacement.t_valid = effective_ts;
        replacement.t_invalid = None;
        insert_dead_end(&tx, &replacement)?;

        let edge = Edge {
            id: new_id("edge"),
            spec_id: new_dead_end.spec_id.clone(),
            from_id: new_dead_end.id.clone(),
            to_id: old_id.to_string(),
            kind: EdgeKind::Supersedes,
            created_at: now,
        };
        insert_edge(&tx, &edge)?;
        tx.commit()?;
        Ok(())
    }

    pub fn invalidate_dead_end(&mut self, id: &str) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE dead_ends SET t_invalid = ?1 WHERE id = ?2 AND t_invalid IS NULL",
            params![now_unix(), id],
        )?;
        if changed == 0 {
            return Err(SpecError::NotFound(format!("active dead end {id}")));
        }
        delete_fts(&tx, FTS_DEAD_END, id)?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_active_dead_ends(&self, spec_id: &str) -> Result<Vec<DeadEnd>> {
        self.query_dead_ends(
            &format!(
                "SELECT {DEAD_END_COLUMNS} FROM dead_ends WHERE spec_id = ?1 AND t_invalid IS NULL ORDER BY created_at ASC, id ASC"
            ),
            spec_id,
        )
    }

    pub fn list_all_dead_ends(&self, spec_id: &str) -> Result<Vec<DeadEnd>> {
        self.query_dead_ends(
            &format!(
                "SELECT {DEAD_END_COLUMNS} FROM dead_ends WHERE spec_id = ?1 ORDER BY created_at ASC, id ASC"
            ),
            spec_id,
        )
    }

    pub fn add_edge(&mut self, edge: &Edge) -> Result<()> {
        if edge.kind == EdgeKind::Supersedes {
            return Err(SpecError::InvalidInput(
                "Supersedes edges must be created via supersede_* methods".into(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_edge(&tx, edge)?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_edges_for_spec(&self, spec_id: &str) -> Result<Vec<Edge>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {EDGE_COLUMNS} FROM edges WHERE spec_id = ?1 ORDER BY created_at ASC, id ASC"
        ))?;
        let mut rows = stmt.query([spec_id])?;
        let mut edges = Vec::new();
        while let Some(row) = rows.next()? {
            edges.push(row_to_edge(row)?);
        }
        Ok(edges)
    }

    /// Traverse `edges` in both directions starting from `seed_ids`, up to
    /// `max_depth` hops, using a bounded SQLite recursive CTE with cycle
    /// prevention via a path string. Results are deterministic (`depth ASC,
    /// edge_id ASC`).
    pub fn traverse_edges_recursive(
        &self,
        spec_id: Option<&str>,
        seed_ids: &[String],
        max_depth: usize,
    ) -> Result<Vec<TraversedEdge>> {
        if seed_ids.is_empty() || max_depth == 0 {
            return Ok(Vec::new());
        }
        let mut unique_seeds: Vec<String> = Vec::new();
        for seed in seed_ids {
            if !unique_seeds.contains(seed) {
                unique_seeds.push(seed.clone());
            }
        }
        let seeds_json = serde_json::to_string(&unique_seeds)?;
        let depth_value = i64::try_from(max_depth).unwrap_or(i64::MAX);
        // Node IDs are hex-encoded inside `|` delimiters so IDs containing
        // commas, pipes, or any other punctuation can never collide in the
        // cycle-detection path. Seeds are bound as one JSON array to avoid
        // SQLite's compound SELECT limit for large seed sets.
        let sql = "WITH RECURSIVE \
             seed(id) AS (SELECT value FROM json_each(?1)), \
             walk(node_id, depth, path) AS ( \
                 SELECT id, 0, '|' || hex(id) || '|' FROM seed \
                 UNION ALL \
                 SELECT nxt.dst, w.depth + 1, w.path || hex(nxt.dst) || '|' \
                 FROM walk w \
                 JOIN ( \
                     SELECT from_id AS src, to_id AS dst, spec_id FROM edges \
                     UNION ALL \
                     SELECT to_id AS src, from_id AS dst, spec_id FROM edges \
                 ) nxt ON nxt.src = w.node_id \
                 WHERE w.depth < ?2 \
                   AND (?3 IS NULL OR nxt.spec_id = ?3) \
                   AND instr(w.path, '|' || hex(nxt.dst) || '|') = 0 \
             ) \
             SELECT e.id, e.spec_id, e.from_id, e.to_id, e.kind, e.created_at, \
                    MIN(w.depth) + 1 AS depth \
             FROM walk w \
             JOIN edges e ON (e.from_id = w.node_id OR e.to_id = w.node_id) \
             WHERE w.depth < ?2 \
               AND (?3 IS NULL OR e.spec_id = ?3) \
             GROUP BY e.id, e.spec_id, e.from_id, e.to_id, e.kind, e.created_at \
             ORDER BY depth ASC, e.id ASC";
        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = stmt.query(params![seeds_json, depth_value, spec_id])?;
        let mut traversed = Vec::new();
        while let Some(row) = rows.next()? {
            traversed.push(TraversedEdge {
                edge: Edge {
                    id: row.get(0)?,
                    spec_id: row.get(1)?,
                    from_id: row.get(2)?,
                    to_id: row.get(3)?,
                    kind: row.get::<_, String>(4)?.parse()?,
                    created_at: row.get(5)?,
                },
                depth: row.get(6)?,
            });
        }
        Ok(traversed)
    }

    pub fn record_completion(&mut self, completion: &Completion) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO completions (id, spec_id, summary, base_sha, head_sha, pass_rate, ac_coverage_pct, scope_adherence_pct, created_at, forced) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                completion.id,
                completion.spec_id,
                completion.summary,
                completion.base_sha,
                completion.head_sha,
                completion.pass_rate,
                completion.ac_coverage_pct,
                completion.scope_adherence_pct,
                completion.created_at,
                completion.forced,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically insert a completion row and mark the owning spec `Closed`
    /// inside a single `BEGIN IMMEDIATE` transaction. Closing is only allowed
    /// from `Draft` or `Active`; already `Closed`/`Archived` specs are rejected
    /// without inserting a duplicate completion.
    pub fn close_spec(&mut self, completion: &Completion) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_status: Option<String> = tx
            .query_row(
                "SELECT status FROM specs WHERE id = ?1",
                [&completion.spec_id],
                |row| row.get(0),
            )
            .optional()?;
        let status_text =
            current_status.ok_or_else(|| SpecError::NotFound(format!("spec {}", completion.spec_id)))?;
        let status: SpecStatus = status_text.parse()?;
        if !matches!(status, SpecStatus::Draft | SpecStatus::Active) {
            return Err(SpecError::InvalidInput(format!(
                "cannot close spec {} from status {status}",
                completion.spec_id
            )));
        }
        tx.execute(
            "INSERT INTO completions (id, spec_id, summary, base_sha, head_sha, pass_rate, ac_coverage_pct, scope_adherence_pct, created_at, forced) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                completion.id,
                completion.spec_id,
                completion.summary,
                completion.base_sha,
                completion.head_sha,
                completion.pass_rate,
                completion.ac_coverage_pct,
                completion.scope_adherence_pct,
                completion.created_at,
                completion.forced,
            ],
        )?;
        let changed = tx.execute(
            "UPDATE specs SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![SpecStatus::Closed.as_str(), now_unix(), completion.spec_id],
        )?;
        if changed == 0 {
            return Err(SpecError::NotFound(format!("spec {}", completion.spec_id)));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_completions(&self, spec_id: &str) -> Result<Vec<Completion>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COMPLETION_COLUMNS} FROM completions WHERE spec_id = ?1 ORDER BY created_at ASC, id ASC"
        ))?;
        let mut rows = stmt.query([spec_id])?;
        let mut completions = Vec::new();
        while let Some(row) = rows.next()? {
            completions.push(row_to_completion(row)?);
        }
        Ok(completions)
    }

    pub fn search_fts(
        &self,
        query: &str,
        spec_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<FtsHit>> {
        if query.trim().is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let safe_query = escape_fts_query(query);
        if safe_query.is_empty() {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT entity_type, entity_id, spec_id, title, \
                    snippet(search_fts, -1, '[', ']', '...', 16) AS snippet, \
                    bm25(search_fts) AS rank \
             FROM search_fts \
             WHERE search_fts MATCH ?1 \
               AND (?2 IS NULL OR spec_id = ?2) \
             ORDER BY rank ASC, entity_type ASC, entity_id ASC \
             LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![safe_query, spec_id, limit])?;
        let mut hits = Vec::new();
        while let Some(row) = rows.next()? {
            hits.push(FtsHit {
                entity_type: row.get(0)?,
                entity_id: row.get(1)?,
                spec_id: row.get(2)?,
                title: row.get(3)?,
                snippet: row.get(4)?,
                rank: row.get(5)?,
            });
        }
        Ok(hits)
    }

    fn query_constraints(&self, sql: &str, spec_id: &str) -> Result<Vec<Constraint>> {
        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = stmt.query([spec_id])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            items.push(row_to_constraint(row)?);
        }
        Ok(items)
    }

    fn query_acs(&self, sql: &str, spec_id: &str) -> Result<Vec<AcceptanceCriterion>> {
        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = stmt.query([spec_id])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            items.push(row_to_ac(row)?);
        }
        Ok(items)
    }

    fn query_decisions(&self, sql: &str, spec_id: &str) -> Result<Vec<Decision>> {
        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = stmt.query([spec_id])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            items.push(row_to_decision(row)?);
        }
        Ok(items)
    }

    fn query_dead_ends(&self, sql: &str, spec_id: &str) -> Result<Vec<DeadEnd>> {
        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = stmt.query([spec_id])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            items.push(row_to_dead_end(row)?);
        }
        Ok(items)
    }
}

/// Latest trusted After/Review check for a criterion; `checks` must be in
/// chronological order.
fn latest_trusted_result<'a>(checks: &'a [Check], ac_id: &str) -> Option<&'a Check> {
    checks.iter().rev().find(|check| {
        check.ac_id.as_deref() == Some(ac_id)
            && matches!(check.phase, CheckPhase::After | CheckPhase::Review)
            && check.executor.is_trusted()
    })
}

fn result_status(check: &Check) -> AcStatus {
    if check.stale {
        AcStatus::Stale
    } else if check.passed {
        AcStatus::Passing
    } else {
        AcStatus::Failing
    }
}

fn load_checks(conn: &Connection, spec_id: &str, workspace: Option<&str>) -> Result<Vec<Check>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {CHECK_COLUMNS} FROM checks WHERE spec_id = ?1 AND (?2 IS NULL OR workspace IS NULL OR workspace = ?2) ORDER BY timestamp ASC, rowid ASC"
    ))?;
    let mut rows = stmt.query(params![spec_id, workspace])?;
    let mut checks = Vec::new();
    while let Some(row) = rows.next()? {
        checks.push(row_to_check(row)?);
    }
    Ok(checks)
}

fn load_active_constraints(conn: &Connection, spec_id: &str) -> Result<Vec<Constraint>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {CONSTRAINT_COLUMNS} FROM constraints WHERE spec_id = ?1 AND t_invalid IS NULL ORDER BY priority ASC, id ASC"
    ))?;
    let mut rows = stmt.query([spec_id])?;
    let mut constraints = Vec::new();
    while let Some(row) = rows.next()? {
        constraints.push(row_to_constraint(row)?);
    }
    Ok(constraints)
}

fn load_active_acs(conn: &Connection, spec_id: &str) -> Result<Vec<AcceptanceCriterion>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {AC_COLUMNS} FROM acceptance_criteria WHERE spec_id = ?1 AND t_invalid IS NULL ORDER BY code ASC, id ASC"
    ))?;
    let mut rows = stmt.query([spec_id])?;
    let mut acs = Vec::new();
    while let Some(row) = rows.next()? {
        acs.push(row_to_ac(row)?);
    }
    Ok(acs)
}

fn configure_connection(conn: &Connection, file_backed: bool) -> Result<()> {
    conn.busy_timeout(Duration::from_millis(5000))?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    if file_backed {
        enable_wal(conn)?;
    }
    Ok(())
}

fn enable_wal(conn: &Connection) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut backoff = Duration::from_millis(10);
    loop {
        match conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get::<_, String>(0)) {
            Ok(mode) => {
                if !mode.eq_ignore_ascii_case("wal") {
                    return Err(SpecError::InvalidInput(format!(
                        "failed to enable WAL journal mode (got {mode})"
                    )));
                }
                return Ok(());
            }
            Err(err) if is_busy_or_locked(&err) && Instant::now() < deadline => {
                thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_millis(200));
            }
            Err(err) => return Err(err.into()),
        }
    }
}

fn is_busy_or_locked(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(e, _)
            if matches!(e.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn escape_fts_query(query: &str) -> String {
    let mut terms = Vec::new();
    for token in query.split_whitespace() {
        let escaped = token.replace('"', "\"\"");
        terms.push(format!("\"{escaped}\""));
    }
    terms.join(" ")
}

fn encode_strings(values: &[String]) -> Result<String> {
    serde_json::to_string(values).map_err(SpecError::from)
}

fn decode_strings(raw: &str) -> Result<Vec<String>> {
    serde_json::from_str(raw).map_err(SpecError::from)
}

fn replace_fts(
    tx: &Transaction<'_>,
    entity_type: &str,
    entity_id: &str,
    spec_id: &str,
    title: &str,
    body: &str,
) -> Result<()> {
    delete_fts(tx, entity_type, entity_id)?;
    tx.execute(
        "INSERT INTO search_fts (entity_type, entity_id, spec_id, title, body) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![entity_type, entity_id, spec_id, title, body],
    )?;
    Ok(())
}

fn delete_fts(tx: &Transaction<'_>, entity_type: &str, entity_id: &str) -> Result<()> {
    tx.execute(
        "DELETE FROM search_fts WHERE entity_type = ?1 AND entity_id = ?2",
        params![entity_type, entity_id],
    )?;
    Ok(())
}

fn insert_constraint(tx: &Transaction<'_>, constraint: &Constraint) -> Result<()> {
    tx.execute(
        "INSERT INTO constraints (id, spec_id, kind, statement, scope_globs, priority, t_valid, t_invalid, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            constraint.id,
            constraint.spec_id,
            constraint.kind.as_str(),
            constraint.statement,
            encode_strings(&constraint.scope_globs)?,
            constraint.priority,
            constraint.t_valid,
            constraint.t_invalid,
            constraint.created_at,
        ],
    )?;
    if constraint.t_invalid.is_none() {
        let body = format!(
            "{} {}",
            constraint.statement,
            constraint.scope_globs.join(" ")
        );
        replace_fts(
            tx,
            FTS_CONSTRAINT,
            &constraint.id,
            &constraint.spec_id,
            constraint.kind.as_str(),
            &body,
        )?;
    }
    Ok(())
}

fn insert_ac(tx: &Transaction<'_>, ac: &AcceptanceCriterion) -> Result<()> {
    tx.execute(
        "INSERT INTO acceptance_criteria (id, spec_id, code, description, verification_cmd, status, t_valid, t_invalid, created_at, updated_at, watched_paths) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            ac.id,
            ac.spec_id,
            ac.code,
            ac.description,
            ac.verification_cmd,
            ac.status.as_str(),
            ac.t_valid,
            ac.t_invalid,
            ac.created_at,
            ac.updated_at,
            encode_strings(&ac.watched_paths)?,
        ],
    )?;
    if ac.t_invalid.is_none() {
        index_ac(tx, ac)?;
    }
    Ok(())
}

fn index_ac(tx: &Transaction<'_>, ac: &AcceptanceCriterion) -> Result<()> {
    let mut body = ac.description.clone();
    if let Some(cmd) = &ac.verification_cmd {
        body.push('\n');
        body.push_str(cmd);
    }
    replace_fts(tx, FTS_AC, &ac.id, &ac.spec_id, &ac.code, &body)
}

fn insert_check(tx: &Transaction<'_>, check: &Check, workspace: Option<&str>) -> Result<()> {
    tx.execute(
        "INSERT INTO checks (id, spec_id, ac_id, phase, command, exit_code, passed, duration_ms, input_digest, watched_paths, executor, stale, stdout_excerpt, stderr_excerpt, timestamp, workspace) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            check.id,
            check.spec_id,
            check.ac_id,
            check.phase.as_str(),
            check.command,
            check.exit_code,
            check.passed,
            check.duration_ms,
            check.input_digest,
            encode_strings(&check.watched_paths)?,
            check.executor.as_str(),
            check.stale,
            check.stdout_excerpt,
            check.stderr_excerpt,
            check.timestamp,
            workspace.or(check.workspace.as_deref()),
        ],
    )?;
    Ok(())
}

fn insert_decision(tx: &Transaction<'_>, decision: &Decision) -> Result<()> {
    tx.execute(
        "INSERT INTO decisions (id, spec_id, title, rationale, alternatives_rejected, kb_refs, symbol_refs, t_valid, t_invalid, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            decision.id,
            decision.spec_id,
            decision.title,
            decision.rationale,
            encode_strings(&decision.alternatives_rejected)?,
            encode_strings(&decision.kb_refs)?,
            encode_strings(&decision.symbol_refs)?,
            decision.t_valid,
            decision.t_invalid,
            decision.created_at,
        ],
    )?;
    if decision.t_invalid.is_none() {
        let body = format!(
            "{}\n{}",
            decision.rationale,
            decision.alternatives_rejected.join("\n")
        );
        replace_fts(
            tx,
            FTS_DECISION,
            &decision.id,
            &decision.spec_id,
            &decision.title,
            &body,
        )?;
    }
    Ok(())
}

fn insert_dead_end(tx: &Transaction<'_>, dead_end: &DeadEnd) -> Result<()> {
    tx.execute(
        "INSERT INTO dead_ends (id, spec_id, hypothesis, failure_signal, constraint_discovered, scope_globs, evidence_check_id, t_valid, t_invalid, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            dead_end.id,
            dead_end.spec_id,
            dead_end.hypothesis,
            dead_end.failure_signal,
            dead_end.constraint_discovered,
            encode_strings(&dead_end.scope_globs)?,
            dead_end.evidence_check_id,
            dead_end.t_valid,
            dead_end.t_invalid,
            dead_end.created_at,
        ],
    )?;
    if dead_end.t_invalid.is_none() {
        let body = format!(
            "{}\n{}\n{}",
            dead_end.failure_signal,
            dead_end.constraint_discovered,
            dead_end.scope_globs.join(" ")
        );
        replace_fts(
            tx,
            FTS_DEAD_END,
            &dead_end.id,
            &dead_end.spec_id,
            &dead_end.hypothesis,
            &body,
        )?;
    }
    Ok(())
}

fn insert_spec(tx: &Transaction<'_>, spec: &Spec, workspace: Option<&str>) -> Result<()> {
    tx.execute(
        "INSERT INTO specs (id, title, goal, status, scope_allow, scope_modify, scope_forbid, kb_refs, symbol_refs, created_at, updated_at, workspace, base_sha, approval_required, rev, brief) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            spec.id,
            spec.title,
            spec.goal,
            spec.status.as_str(),
            encode_strings(&spec.scope_allow)?,
            encode_strings(&spec.scope_modify)?,
            encode_strings(&spec.scope_forbid)?,
            encode_strings(&spec.kb_refs)?,
            encode_strings(&spec.symbol_refs)?,
            spec.created_at,
            spec.updated_at,
            workspace,
            spec.base_sha,
            spec.approval_required,
            spec.rev,
            encode_brief(spec)?,
        ],
    )?;
    index_spec(tx, spec)
}

fn encode_brief(spec: &Spec) -> Result<Option<String>> {
    Ok(spec.brief.as_ref().map(serde_json::to_string).transpose()?)
}

fn index_spec(tx: &Transaction<'_>, spec: &Spec) -> Result<()> {
    let mut body = vec![spec.goal.as_str()];
    if let Some(brief) = &spec.brief {
        body.push(&spec.id);
        body.extend(brief.source.as_deref());
        body.extend(brief.now.iter().map(String::as_str));
        body.extend(brief.options.iter().map(|option| option.text.as_str()));
        body.extend(brief.questions.iter().map(String::as_str));
    }
    replace_fts(tx, FTS_SPEC, &spec.id, &spec.id, &spec.title, &body.join("\n"))
}

/// Store a criterion's command and watched paths. Evidence gathered under a
/// different contract becomes stale in every checkout.
fn update_contract(tx: &Transaction<'_>, ac: &AcceptanceCriterion, now: i64) -> Result<()> {
    tx.execute(
        "UPDATE acceptance_criteria SET verification_cmd = ?1, watched_paths = ?2, status = ?3, updated_at = ?4 WHERE id = ?5",
        params![
            ac.verification_cmd,
            encode_strings(&ac.watched_paths)?,
            AcStatus::Pending.as_str(),
            now,
            ac.id
        ],
    )?;
    tx.execute("UPDATE checks SET stale = 1, recoverable = 0 WHERE ac_id = ?1", [&ac.id])?;
    index_ac(tx, ac)
}

fn entity_belongs_to_spec(
    tx: &Transaction<'_>,
    spec_id: &str,
    entity_id: &str,
) -> Result<bool> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM specs WHERE id = ?2 AND id = ?1) \
          OR EXISTS(SELECT 1 FROM constraints WHERE spec_id = ?2 AND id = ?1) \
          OR EXISTS(SELECT 1 FROM acceptance_criteria WHERE spec_id = ?2 AND id = ?1) \
          OR EXISTS(SELECT 1 FROM checks WHERE spec_id = ?2 AND id = ?1) \
          OR EXISTS(SELECT 1 FROM decisions WHERE spec_id = ?2 AND id = ?1) \
          OR EXISTS(SELECT 1 FROM dead_ends WHERE spec_id = ?2 AND id = ?1) \
          OR EXISTS(SELECT 1 FROM completions WHERE spec_id = ?2 AND id = ?1)",
        params![entity_id, spec_id],
        |row| row.get(0),
    )?;
    Ok(exists)
}

fn insert_edge(tx: &Transaction<'_>, edge: &Edge) -> Result<()> {
    for (endpoint, entity_id) in [("from_id", &edge.from_id), ("to_id", &edge.to_id)] {
        if !entity_belongs_to_spec(tx, &edge.spec_id, entity_id)? {
            return Err(SpecError::InvalidInput(format!(
                "edge {endpoint} {entity_id} does not exist in spec {}",
                edge.spec_id
            )));
        }
    }
    tx.execute(
        "INSERT INTO edges (id, spec_id, from_id, to_id, kind, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            edge.id,
            edge.spec_id,
            edge.from_id,
            edge.to_id,
            edge.kind.as_str(),
            edge.created_at,
        ],
    )?;
    Ok(())
}

fn row_to_spec(row: &Row<'_>) -> Result<Spec> {
    Ok(Spec {
        id: row.get(0)?,
        title: row.get(1)?,
        goal: row.get(2)?,
        status: row.get::<_, String>(3)?.parse()?,
        scope_allow: decode_strings(&row.get::<_, String>(4)?)?,
        scope_modify: decode_strings(&row.get::<_, String>(5)?)?,
        scope_forbid: decode_strings(&row.get::<_, String>(6)?)?,
        kb_refs: decode_strings(&row.get::<_, String>(7)?)?,
        symbol_refs: decode_strings(&row.get::<_, String>(8)?)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
        approved_at: row.get(11)?,
        approved_digest: row.get(12)?,
        base_sha: row.get(13)?,
        approval_required: row.get(14)?,
        rev: row.get(15)?,
        brief: row
            .get::<_, Option<String>>(16)?
            .map(|raw| serde_json::from_str(&raw))
            .transpose()?,
    })
}

fn row_to_constraint(row: &Row<'_>) -> Result<Constraint> {
    Ok(Constraint {
        id: row.get(0)?,
        spec_id: row.get(1)?,
        kind: row.get::<_, String>(2)?.parse()?,
        statement: row.get(3)?,
        scope_globs: decode_strings(&row.get::<_, String>(4)?)?,
        priority: row.get(5)?,
        t_valid: row.get(6)?,
        t_invalid: row.get(7)?,
        created_at: row.get(8)?,
    })
}

fn row_to_ac(row: &Row<'_>) -> Result<AcceptanceCriterion> {
    Ok(AcceptanceCriterion {
        id: row.get(0)?,
        spec_id: row.get(1)?,
        code: row.get(2)?,
        description: row.get(3)?,
        verification_cmd: row.get(4)?,
        status: row.get::<_, String>(5)?.parse()?,
        t_valid: row.get(6)?,
        t_invalid: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        watched_paths: decode_strings(&row.get::<_, String>(10)?)?,
    })
}

fn row_to_check(row: &Row<'_>) -> Result<Check> {
    Ok(Check {
        id: row.get(0)?,
        spec_id: row.get(1)?,
        ac_id: row.get(2)?,
        phase: row.get::<_, String>(3)?.parse()?,
        command: row.get(4)?,
        exit_code: row.get(5)?,
        passed: row.get(6)?,
        duration_ms: row.get(7)?,
        input_digest: row.get(8)?,
        watched_paths: decode_strings(&row.get::<_, String>(9)?)?,
        executor: row.get::<_, String>(10)?.parse()?,
        stale: row.get(11)?,
        stdout_excerpt: row.get(12)?,
        stderr_excerpt: row.get(13)?,
        timestamp: row.get(14)?,
        workspace: row.get(15)?,
    })
}

fn row_to_decision(row: &Row<'_>) -> Result<Decision> {
    Ok(Decision {
        id: row.get(0)?,
        spec_id: row.get(1)?,
        title: row.get(2)?,
        rationale: row.get(3)?,
        alternatives_rejected: decode_strings(&row.get::<_, String>(4)?)?,
        kb_refs: decode_strings(&row.get::<_, String>(5)?)?,
        symbol_refs: decode_strings(&row.get::<_, String>(6)?)?,
        t_valid: row.get(7)?,
        t_invalid: row.get(8)?,
        created_at: row.get(9)?,
    })
}

fn row_to_dead_end(row: &Row<'_>) -> Result<DeadEnd> {
    Ok(DeadEnd {
        id: row.get(0)?,
        spec_id: row.get(1)?,
        hypothesis: row.get(2)?,
        failure_signal: row.get(3)?,
        constraint_discovered: row.get(4)?,
        scope_globs: decode_strings(&row.get::<_, String>(5)?)?,
        evidence_check_id: row.get(6)?,
        t_valid: row.get(7)?,
        t_invalid: row.get(8)?,
        created_at: row.get(9)?,
    })
}

fn row_to_edge(row: &Row<'_>) -> Result<Edge> {
    Ok(Edge {
        id: row.get(0)?,
        spec_id: row.get(1)?,
        from_id: row.get(2)?,
        to_id: row.get(3)?,
        kind: row.get::<_, String>(4)?.parse()?,
        created_at: row.get(5)?,
    })
}

fn row_to_completion(row: &Row<'_>) -> Result<Completion> {
    Ok(Completion {
        id: row.get(0)?,
        spec_id: row.get(1)?,
        summary: row.get(2)?,
        base_sha: row.get(3)?,
        head_sha: row.get(4)?,
        pass_rate: row.get(5)?,
        ac_coverage_pct: row.get(6)?,
        scope_adherence_pct: row.get(7)?,
        created_at: row.get(8)?,
        forced: row.get(9)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AcStatus, AcceptanceCriterion, Check, CheckPhase, Completion, Constraint, ConstraintKind,
        DeadEnd, Decision, Edge, EdgeKind, Spec, SpecStatus,
    };
    use std::sync::{Arc, Barrier};
    use std::thread;
    use tempfile::tempdir;

    #[test]
    fn schema_v1_pragmas_and_idempotent_reopen() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("schema.sqlite");

        {
            let store = Store::open(&path).unwrap();
            let version: i32 = store
                .conn
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .unwrap();
            assert_eq!(version, schema::SCHEMA_VERSION);

            let mode: String = store
                .conn
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "wal");

            let timeout: i64 = store
                .conn
                .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
                .unwrap();
            assert_eq!(timeout, 5000);

            let foreign_keys: i32 = store
                .conn
                .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
                .unwrap();
            assert_eq!(foreign_keys, 1);

            let mut stmt = store
                .conn
                .prepare("SELECT name FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name")
                .unwrap();
            let names: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(|result| result.unwrap())
                .collect();
            for expected in [
                "acceptance_criteria",
                "checks",
                "completions",
                "constraints",
                "dead_ends",
                "decisions",
                "edges",
                "search_fts",
                "specs",
            ] {
                assert!(names.iter().any(|name| name == expected), "missing table {expected}");
            }
        }

        let store = Store::open(&path).unwrap();
        let version: i32 = store
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
    }

    #[test]
    fn in_memory_store_enables_foreign_keys() {
        let store = Store::open_in_memory().unwrap();
        let foreign_keys: i32 = store
            .conn
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(foreign_keys, 1);
        let version: i32 = store
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, schema::SCHEMA_VERSION);
    }

    #[test]
    fn crud_across_all_tables_and_fts() {
        let mut store = Store::open_in_memory().unwrap();

        let mut spec = Spec::new("Search Feature", "Build full text search");
        spec.scope_allow = vec!["src/**".to_string()];
        spec.scope_modify = vec!["src/db/**".to_string()];
        spec.scope_forbid = vec!["stack-guard/**".to_string()];
        spec.kb_refs = vec!["kb://sqlite".to_string()];
        spec.symbol_refs = vec!["search_fts".to_string()];
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        assert_eq!(store.get_spec(&spec_id).unwrap(), spec);
        assert_eq!(store.list_specs().unwrap(), vec![spec.clone()]);
        assert!(matches!(
            store.get_spec("missing-spec"),
            Err(SpecError::NotFound(_))
        ));

        store.update_spec_status(&spec_id, SpecStatus::Active).unwrap();
        let updated = store.get_spec(&spec_id).unwrap();
        assert_eq!(updated.status, SpecStatus::Active);
        assert!(updated.updated_at >= spec.updated_at);

        let mut c1 = Constraint::new(
            spec_id.as_str(),
            ConstraintKind::Ubiquitous,
            "Index must use the porter tokenizer",
            10,
        );
        c1.scope_globs = vec!["src/db/**".to_string()];
        let c2 = Constraint::new(
            spec_id.as_str(),
            ConstraintKind::Unwanted,
            "Never hard delete rows",
            5,
        );
        store.add_constraint(&c1).unwrap();
        store.add_constraint(&c2).unwrap();
        assert_eq!(
            store.list_active_constraints(&spec_id).unwrap(),
            vec![c2.clone(), c1.clone()]
        );
        assert_eq!(store.list_all_constraints(&spec_id).unwrap().len(), 2);

        let orphan = Constraint::new("missing-spec", ConstraintKind::Optional, "orphan", 1);
        assert!(store.add_constraint(&orphan).is_err());

        store.invalidate_constraint(&c1.id).unwrap();
        assert_eq!(
            store.list_active_constraints(&spec_id).unwrap(),
            vec![c2.clone()]
        );
        let all_constraints = store.list_all_constraints(&spec_id).unwrap();
        assert_eq!(all_constraints.len(), 2);
        assert!(
            all_constraints
                .iter()
                .find(|item| item.id == c1.id)
                .unwrap()
                .t_invalid
                .is_some()
        );
        assert!(
            store
                .search_fts("porter", Some(&spec_id), 10)
                .unwrap()
                .is_empty()
        );
        assert!(store.invalidate_constraint(&c1.id).is_err());

        let ac1 = AcceptanceCriterion::new(
            spec_id.as_str(),
            "AC-1",
            "Schema migrates cleanly",
            None,
        );
        let ac2 = AcceptanceCriterion::new(
            spec_id.as_str(),
            "AC-2",
            "Search returns hits",
            Some("cargo test fts".to_string()),
        );
        store.add_ac(&ac2).unwrap();
        store.add_ac(&ac1).unwrap();
        assert_eq!(
            store.list_active_acs(&spec_id).unwrap(),
            vec![ac1.clone(), ac2.clone()]
        );
        store.update_ac_status(&ac1.id, AcStatus::Passing).unwrap();
        let all_acs = store.list_all_acs(&spec_id).unwrap();
        assert_eq!(all_acs[0].status, AcStatus::Passing);
        assert!(all_acs[0].updated_at >= ac1.updated_at);
        let ac_hits = store.search_fts("migrates", Some(&spec_id), 10).unwrap();
        assert!(
            ac_hits
                .iter()
                .any(|hit| hit.entity_type == FTS_AC && hit.entity_id == ac1.id)
        );

        let mut check = Check::new(
            spec_id.as_str(),
            CheckPhase::After,
            "cargo test",
            0,
            true,
            42,
            "digest-abc",
        );
        check.ac_id = Some(ac1.id.clone());
        check.watched_paths = vec!["src/db/schema.rs".to_string()];
        check.stdout_excerpt = "all tests passed".to_string();
        store.record_check(&check).unwrap();
        assert_eq!(store.list_checks(&spec_id).unwrap(), vec![check.clone()]);
        store.mark_check_stale(&check.id).unwrap();
        let checks = store.list_checks(&spec_id).unwrap();
        assert!(checks[0].stale);

        let mut decision = Decision::new(
            spec_id.as_str(),
            "Use SQLite FTS5",
            "FTS5 avoids an external search service",
        );
        decision.alternatives_rejected = vec!["in-memory scan".to_string()];
        decision.kb_refs = vec!["kb://fts5".to_string()];
        decision.symbol_refs = vec!["search_fts".to_string()];
        store.record_decision(&decision).unwrap();
        assert_eq!(
            store.list_active_decisions(&spec_id).unwrap(),
            vec![decision.clone()]
        );
        let decision_hits = store.search_fts("external", Some(&spec_id), 10).unwrap();
        assert_eq!(decision_hits.len(), 1);
        assert_eq!(decision_hits[0].entity_type, FTS_DECISION);
        assert_eq!(decision_hits[0].entity_id, decision.id);
        assert_eq!(decision_hits[0].spec_id, spec_id);
        assert!(decision_hits[0].snippet.contains("external"));
        assert!(decision_hits[0].rank.is_finite());

        let mut dead_end = DeadEnd::new(
            spec_id.as_str(),
            "Use LIKE queries",
            "O(n) full scans",
            "Need indexed search",
        );
        dead_end.scope_globs = vec!["src/db/**".to_string()];
        dead_end.evidence_check_id = Some(check.id.clone());
        store.record_dead_end(&dead_end).unwrap();
        assert_eq!(
            store.list_active_dead_ends(&spec_id).unwrap(),
            vec![dead_end.clone()]
        );
        let dead_end_hits = store.search_fts("indexed", Some(&spec_id), 10).unwrap();
        assert!(
            dead_end_hits
                .iter()
                .any(|hit| hit.entity_type == FTS_DEAD_END && hit.entity_id == dead_end.id)
        );

        let edge = Edge::new(
            spec_id.as_str(),
            decision.id.as_str(),
            dead_end.id.as_str(),
            EdgeKind::RelatedTo,
        );
        store.add_edge(&edge).unwrap();
        assert_eq!(store.list_edges_for_spec(&spec_id).unwrap(), vec![edge]);

        let mut completion = Completion::new(spec_id.as_str(), "Implemented", 1.0, 100.0);
        completion.base_sha = Some("base-sha".to_string());
        completion.head_sha = Some("head-sha".to_string());
        completion.scope_adherence_pct = Some(100.0);
        store.record_completion(&completion).unwrap();
        assert_eq!(
            store.list_completions(&spec_id).unwrap(),
            vec![completion]
        );

        let spec_hits = store.search_fts("full text search", None, 10).unwrap();
        assert!(
            spec_hits
                .iter()
                .any(|hit| hit.entity_type == FTS_SPEC && hit.entity_id == spec_id)
        );

        let limited = store.search_fts("full text search", None, 1).unwrap();
        assert_eq!(limited.len(), 1);
        assert!(store.search_fts("search OR fts5", None, 10).unwrap().is_empty());
        assert!(
            store
                .search_fts("search", Some("missing-spec"), 10)
                .unwrap()
                .is_empty()
        );
        assert!(store.search_fts("   ", None, 10).unwrap().is_empty());
        assert!(store.search_fts("search", None, 0).unwrap().is_empty());
    }

    #[test]
    fn supersede_decision_and_dead_end_preserve_history() {
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Bi-temporal", "Keep superseded rows");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();

        let old_decision =
            Decision::new(spec_id.as_str(), "Old choice", "Use JSON files for persistence");
        store.record_decision(&old_decision).unwrap();
        let new_decision =
            Decision::new(spec_id.as_str(), "New choice", "Use SQLite for persistence");
        store.supersede_decision(&old_decision.id, &new_decision).unwrap();

        assert_eq!(
            store.list_active_decisions(&spec_id).unwrap(),
            vec![new_decision.clone()]
        );
        let all_decisions = store.list_all_decisions(&spec_id).unwrap();
        assert_eq!(all_decisions.len(), 2);
        let old_row = all_decisions
            .iter()
            .find(|item| item.id == old_decision.id)
            .unwrap();
        assert!(old_row.t_invalid.is_some());
        assert_eq!(old_row.title, old_decision.title);
        assert_eq!(old_row.rationale, old_decision.rationale);
        let new_row = all_decisions
            .iter()
            .find(|item| item.id == new_decision.id)
            .unwrap();
        assert!(new_row.t_invalid.is_none());
        let old_invalid = old_row.t_invalid.unwrap();
        assert!(old_invalid >= old_row.t_valid);
        assert_eq!(new_row.t_valid, old_invalid);

        let edges = store.list_edges_for_spec(&spec_id).unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].from_id, new_decision.id);
        assert_eq!(edges[0].to_id, old_decision.id);
        assert_eq!(edges[0].kind, EdgeKind::Supersedes);

        assert!(
            store
                .search_fts("JSON files", Some(&spec_id), 10)
                .unwrap()
                .is_empty()
        );
        let hits = store
            .search_fts("SQLite persistence", Some(&spec_id), 10)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].entity_id, new_decision.id);
        assert!(
            store
                .supersede_decision(
                    &old_decision.id,
                    &Decision::new(spec_id.as_str(), "Third", "Another rationale")
                )
                .is_err()
        );

        let old_dead_end = DeadEnd::new(
            spec_id.as_str(),
            "Try JSON files",
            "Slow scans",
            "Use a database",
        );
        store.record_dead_end(&old_dead_end).unwrap();
        let new_dead_end = DeadEnd::new(
            spec_id.as_str(),
            "Try binary files",
            "Corruption risk",
            "Use a transactional database",
        );
        store.supersede_dead_end(&old_dead_end.id, &new_dead_end).unwrap();

        assert_eq!(
            store.list_active_dead_ends(&spec_id).unwrap(),
            vec![new_dead_end.clone()]
        );
        let all_dead_ends = store.list_all_dead_ends(&spec_id).unwrap();
        assert_eq!(all_dead_ends.len(), 2);
        let old_dead_row = all_dead_ends
            .iter()
            .find(|item| item.id == old_dead_end.id)
            .unwrap();
        assert!(old_dead_row.t_invalid.is_some());
        assert_eq!(old_dead_row.hypothesis, old_dead_end.hypothesis);
        let old_dead_invalid = old_dead_row.t_invalid.unwrap();
        assert!(old_dead_invalid >= old_dead_row.t_valid);
        let new_dead_row = all_dead_ends
            .iter()
            .find(|item| item.id == new_dead_end.id)
            .unwrap();
        assert!(new_dead_row.t_invalid.is_none());
        assert_eq!(new_dead_row.t_valid, old_dead_invalid);

        let edges = store.list_edges_for_spec(&spec_id).unwrap();
        assert_eq!(edges.len(), 2);
        assert!(edges.iter().any(|edge| {
            edge.kind == EdgeKind::Supersedes
                && edge.from_id == new_dead_end.id
                && edge.to_id == old_dead_end.id
        }));
        assert!(
            store
                .search_fts("Slow scans", Some(&spec_id), 10)
                .unwrap()
                .is_empty()
        );

        store.invalidate_dead_end(&new_dead_end.id).unwrap();
        assert!(store.list_active_dead_ends(&spec_id).unwrap().is_empty());
        let all_dead_ends = store.list_all_dead_ends(&spec_id).unwrap();
        assert!(
            all_dead_ends
                .iter()
                .find(|item| item.id == new_dead_end.id)
                .unwrap()
                .t_invalid
                .is_some()
        );
        assert!(store.invalidate_dead_end(&new_dead_end.id).is_err());
        assert!(
            store
                .search_fts("Corruption risk", Some(&spec_id), 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn concurrent_writers_use_immediate_transactions() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("concurrent.sqlite");
        let spec = Spec::new("Concurrent", "Parallel writers");
        let spec_id = spec.id.clone();

        let threads = 4usize;
        let per_thread = 5usize;
        let open_barrier = Arc::new(Barrier::new(threads));
        let setup_barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::new();
        for worker in 0..threads {
            let path = path.clone();
            let spec = spec.clone();
            let spec_id = spec_id.clone();
            let open_barrier = Arc::clone(&open_barrier);
            let setup_barrier = Arc::clone(&setup_barrier);
            handles.push(thread::spawn(move || -> Result<()> {
                open_barrier.wait();
                let mut store = Store::open(&path)?;
                setup_barrier.wait();
                if worker == 0 {
                    store.create_spec(&spec)?;
                }
                setup_barrier.wait();
                for i in 0..per_thread {
                    let decision = Decision::new(
                        spec_id.as_str(),
                        format!("decision {worker}-{i}"),
                        format!("rationale {worker}-{i}"),
                    );
                    store.record_decision(&decision)?;

                    let dead_end = DeadEnd::new(
                        spec_id.as_str(),
                        format!("dead end {worker}-{i}"),
                        "failed",
                        "learned",
                    );
                    store.record_dead_end(&dead_end)?;

                    let check = Check::new(
                        spec_id.as_str(),
                        CheckPhase::After,
                        format!("echo {worker}-{i}"),
                        0,
                        true,
                        1,
                        format!("digest-{worker}-{i}"),
                    );
                    store.record_check(&check)?;
                }
                Ok(())
            }));
        }

        for handle in handles {
            handle.join().unwrap().unwrap();
        }

        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.list_all_decisions(&spec_id).unwrap().len(),
            threads * per_thread
        );
        assert_eq!(
            store.list_all_dead_ends(&spec_id).unwrap().len(),
            threads * per_thread
        );
        assert_eq!(store.list_checks(&spec_id).unwrap().len(), threads * per_thread);
    }

    #[test]
    fn traverse_edges_handles_comma_ids_and_more_than_500_seeds() {
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Traversal", "Cycle safety and large seeds");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        for id in ["a,b", "b", "c"] {
            let mut decision = Decision::new(&spec_id, format!("node {id}"), "rationale");
            decision.id = id.to_string();
            store.record_decision(&decision).unwrap();
        }
        store
            .add_edge(&Edge::new(&spec_id, "a,b", "b", EdgeKind::RelatedTo))
            .unwrap();
        store
            .add_edge(&Edge::new(&spec_id, "b", "c", EdgeKind::RelatedTo))
            .unwrap();

        let traversed = store
            .traverse_edges_recursive(Some(&spec_id), &["a,b".to_string()], 3)
            .unwrap();
        assert_eq!(traversed.len(), 2);
        assert!(traversed.iter().any(|item| item.edge.from_id == "a,b" && item.edge.to_id == "b"));
        assert!(traversed.iter().any(|item| item.edge.from_id == "b" && item.edge.to_id == "c"));

        // More than SQLite's 500-term compound SELECT limit.
        let mut seeds = vec!["a,b".to_string()];
        for i in 0..520 {
            seeds.push(format!("missing-seed-{i}"));
        }
        let large = store
            .traverse_edges_recursive(Some(&spec_id), &seeds, 2)
            .unwrap();
        assert!(!large.is_empty());
    }

    #[test]
    fn add_edge_rejects_nonexistent_and_cross_spec_endpoints() {
        let mut store = Store::open_in_memory().unwrap();
        let spec_a = Spec::new("Spec A", "Owns an edge endpoint");
        let spec_b = Spec::new("Spec B", "Other spec");
        let a_id = spec_a.id.clone();
        let b_id = spec_b.id.clone();
        store.create_spec(&spec_a).unwrap();
        store.create_spec(&spec_b).unwrap();

        let mut a_decision = Decision::new(&a_id, "A decision", "rationale");
        a_decision.id = "dec-a".to_string();
        store.record_decision(&a_decision).unwrap();
        let mut b_decision = Decision::new(&b_id, "B decision", "rationale");
        b_decision.id = "dec-b".to_string();
        store.record_decision(&b_decision).unwrap();

        let missing = Edge::new(&a_id, "dec-a", "does-not-exist", EdgeKind::RelatedTo);
        assert!(matches!(store.add_edge(&missing), Err(SpecError::InvalidInput(_))));
        let cross = Edge::new(&a_id, "dec-a", "dec-b", EdgeKind::RelatedTo);
        assert!(matches!(store.add_edge(&cross), Err(SpecError::InvalidInput(_))));
        assert!(store.list_edges_for_spec(&a_id).unwrap().is_empty());
    }

    #[test]
    fn list_checks_breaks_same_timestamp_ties_by_insertion_order() {
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Checks", "Same second ordering");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        let mut first = Check::new(&spec_id, CheckPhase::After, "first", 0, true, 1, "d1");
        first.id = "chk-z-first".to_string();
        first.timestamp = 500;
        store.record_check(&first).unwrap();
        let mut second = Check::new(&spec_id, CheckPhase::After, "second", 1, false, 1, "d2");
        second.id = "chk-a-second".to_string();
        second.timestamp = 500;
        store.record_check(&second).unwrap();
        let checks = store.list_checks(&spec_id).unwrap();
        assert_eq!(checks[0].id, "chk-z-first");
        assert_eq!(checks[1].id, "chk-a-second");
    }

    #[test]
    fn add_edge_rejects_supersedes_kind() {
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Edges", "Reject manual supersedes edges");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();
        let edge = Edge::new(&spec_id, "a", "b", EdgeKind::Supersedes);
        let err = store.add_edge(&edge).unwrap_err();
        assert!(matches!(err, SpecError::InvalidInput(_)));
        assert!(store.list_edges_for_spec(&spec_id).unwrap().is_empty());
    }

    #[test]
    fn composite_foreign_keys_reject_cross_spec_evidence() {
        let mut store = Store::open_in_memory().unwrap();
        let spec_a = Spec::new("Spec A", "Owner of AC and check");
        let spec_b = Spec::new("Spec B", "Must not reference Spec A evidence");
        let a_id = spec_a.id.clone();
        let b_id = spec_b.id.clone();
        store.create_spec(&spec_a).unwrap();
        store.create_spec(&spec_b).unwrap();

        let ac = AcceptanceCriterion::new(a_id.as_str(), "AC-1", "Belongs to A", None);
        store.add_ac(&ac).unwrap();

        let mut cross_check = Check::new(
            b_id.as_str(),
            CheckPhase::After,
            "cargo test",
            0,
            true,
            1,
            "digest-b",
        );
        cross_check.ac_id = Some(ac.id.clone());
        assert!(store.record_check(&cross_check).is_err());

        let mut own_check = Check::new(
            a_id.as_str(),
            CheckPhase::After,
            "cargo test",
            0,
            true,
            1,
            "digest-a",
        );
        own_check.ac_id = Some(ac.id.clone());
        store.record_check(&own_check).unwrap();

        let mut cross_dead_end = DeadEnd::new(
            b_id.as_str(),
            "Hypothesis B",
            "Signal B",
            "Constraint B",
        );
        cross_dead_end.evidence_check_id = Some(own_check.id.clone());
        assert!(store.record_dead_end(&cross_dead_end).is_err());

        let mut own_dead_end = DeadEnd::new(
            a_id.as_str(),
            "Hypothesis A",
            "Signal A",
            "Constraint A",
        );
        own_dead_end.evidence_check_id = Some(own_check.id.clone());
        store.record_dead_end(&own_dead_end).unwrap();
    }

    #[test]
    fn search_fts_escapes_plain_text_queries_and_skips_invalidated_rows() {
        let mut store = Store::open_in_memory().unwrap();
        let spec = Spec::new("Escaping", "Safe FTS queries");
        let spec_id = spec.id.clone();
        store.create_spec(&spec).unwrap();

        let ac = AcceptanceCriterion::new(
            spec_id.as_str(),
            "AC-1",
            "Path uses src:db and wildcard * safely",
            None,
        );
        store.add_ac(&ac).unwrap();

        for query in ["AC-1", "src:db", "\"", "-", "*"] {
            assert!(
                store.search_fts(query, Some(&spec_id), 10).is_ok(),
                "query {query:?} should not cause an FTS5 syntax error"
            );
        }
        assert!(!store.search_fts("AC-1", Some(&spec_id), 10).unwrap().is_empty());

        let mut invalid_constraint = Constraint::new(
            spec_id.as_str(),
            ConstraintKind::Ubiquitous,
            "preinvalidconstrainttoken",
            1,
        );
        invalid_constraint.t_invalid = Some(invalid_constraint.t_valid);

        let mut invalid_ac = AcceptanceCriterion::new(
            spec_id.as_str(),
            "AC-2",
            "preinvalidactoken",
            None,
        );
        invalid_ac.t_invalid = Some(invalid_ac.t_valid);

        let mut invalid_decision = Decision::new(
            spec_id.as_str(),
            "preinvaliddecisiontoken",
            "preinvaliddecisiontoken",
        );
        invalid_decision.t_invalid = Some(invalid_decision.t_valid);

        let mut invalid_dead_end = DeadEnd::new(
            spec_id.as_str(),
            "preinvaliddeadendtoken",
            "preinvaliddeadendtoken",
            "preinvaliddeadendtoken",
        );
        invalid_dead_end.t_invalid = Some(invalid_dead_end.t_valid);

        store.add_constraint(&invalid_constraint).unwrap();
        store.add_ac(&invalid_ac).unwrap();
        store.record_decision(&invalid_decision).unwrap();
        store.record_dead_end(&invalid_dead_end).unwrap();

        for token in [
            "preinvalidconstrainttoken",
            "preinvalidactoken",
            "preinvaliddecisiontoken",
            "preinvaliddeadendtoken",
        ] {
            assert!(
                store.search_fts(token, Some(&spec_id), 10).unwrap().is_empty(),
                "pre-invalidated row token {token} should not be indexed"
            );
        }

        let mut inverted = Constraint::new(
            spec_id.as_str(),
            ConstraintKind::Optional,
            "inverted interval",
            1,
        );
        inverted.t_invalid = Some(inverted.t_valid - 1);
        assert!(store.add_constraint(&inverted).is_err());
    }
}
