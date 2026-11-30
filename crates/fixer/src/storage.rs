use crate::models::{
    Capability, CodexAuthLease, FindingInput, FindingRecord, InstallIdentity, OpportunityRecord,
    ParticipationState, PopularBinaryProfile, ProposalRecord, SharedOpportunity, StatusSnapshot,
    TopEntry, ValidationRecord,
};
use crate::util::now_rfc3339;
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

pub struct Store {
    conn: Connection,
}

struct WarningPruneCandidate {
    id: i64,
    summary: String,
    details: Value,
    last_seen: String,
    has_proposals: bool,
}

/// Every real kernel warning is stored with its journal prefix
/// (`... kernel: message`). A summary without one is the continuation line of a
/// multi-line message (counter table rows, task lists) that older collectors
/// stored as a finding of its own.
fn stored_kernel_warning_is_continuation_line(summary: &str) -> bool {
    !summary.contains(" kernel: ") && !summary.starts_with("kernel: ")
}

fn stored_kernel_warning_is_low_signal(summary: &str, details_json: &str) -> bool {
    stored_kernel_warning_is_continuation_line(summary)
        || summary.contains("callbacks suppressed")
        || details_json.contains("callbacks suppressed")
        || stored_kernel_warning_is_register_dump(summary)
        || stored_kernel_warning_is_trace_context(summary)
}

fn stored_kernel_warning_is_register_dump(summary: &str) -> bool {
    let message = stored_kernel_warning_message(summary).trim_start();
    [
        "RIP:", "RSP:", "RAX:", "RBX:", "RCX:", "RDX:", "RSI:", "RDI:", "RBP:", "R08:", "R09:",
        "R10:", "R11:", "R12:", "R13:", "R14:", "R15:",
    ]
    .iter()
    .any(|prefix| message.starts_with(prefix))
}

fn stored_kernel_warning_is_trace_context(summary: &str) -> bool {
    let message = stored_kernel_warning_message(summary);
    if message.starts_with("Code:")
        || message.starts_with("---[ end trace ")
        || message.trim() == "</TASK>"
    {
        return true;
    }
    let trimmed = message.trim_start();
    if trimmed.len() == message.len() {
        return false;
    }
    let frame = trimmed.strip_prefix("? ").unwrap_or(trimmed);
    let Some(symbol) = frame.split_whitespace().next() else {
        return false;
    };
    symbol.contains("+0x") && symbol.contains('/')
}

fn stored_kernel_warning_message(summary: &str) -> &str {
    summary
        .split_once(" kernel: ")
        .map(|(_, message)| message)
        .or_else(|| summary.strip_prefix("kernel: "))
        .unwrap_or(summary)
}

/// How long a writer waits for a lock held by the other Fixer process before
/// giving up. rusqlite defaults to five seconds, which a collection cycle
/// writing a few hundred findings, or a CLI command scanning the opportunity
/// table, routinely outlasts.
const BUSY_TIMEOUT: Duration = Duration::from_secs(60);

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open database {}", path.display()))?;
        // The daemon and the CLI share one database file. Without a busy
        // timeout the second writer gets SQLITE_BUSY on the first attempt, and
        // for the daemon that means exiting the collection loop.
        conn.busy_timeout(BUSY_TIMEOUT)
            .with_context(|| format!("failed to set busy timeout on {}", path.display()))?;
        let store = Self { conn };
        store.init()?;
        Ok(store)
    }

    fn init(&self) -> Result<()> {
        self.conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS capabilities (
                name TEXT PRIMARY KEY,
                binary TEXT NOT NULL,
                available INTEGER NOT NULL,
                path TEXT,
                notes TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS artifacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                path TEXT UNIQUE,
                package_name TEXT,
                repo_root TEXT,
                ecosystem TEXT,
                metadata_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                fingerprint TEXT NOT NULL UNIQUE,
                summary TEXT NOT NULL,
                details_json TEXT NOT NULL,
                artifact_id INTEGER REFERENCES artifacts(id),
                repo_root TEXT,
                ecosystem TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS opportunities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL UNIQUE REFERENCES findings(id),
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                score INTEGER NOT NULL,
                state TEXT NOT NULL,
                summary TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                repo_root TEXT,
                ecosystem TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS validation_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                opportunity_id INTEGER NOT NULL REFERENCES opportunities(id),
                command TEXT NOT NULL,
                status TEXT NOT NULL,
                output TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS proposals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                opportunity_id INTEGER NOT NULL REFERENCES opportunities(id),
                engine TEXT NOT NULL,
                state TEXT NOT NULL,
                bundle_path TEXT NOT NULL,
                output_path TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            -- Without this every `p.opportunity_id = o.id` probe (warning
            -- pruning, ready-proposal checks) scanned all of proposals once per
            -- findings row: minutes of pread64 per cycle on a 300k-finding board.
            CREATE INDEX IF NOT EXISTS idx_proposals_opportunity_id
                ON proposals(opportunity_id);

            CREATE TABLE IF NOT EXISTS synced_issue_links (
                local_opportunity_id INTEGER PRIMARY KEY REFERENCES opportunities(id),
                remote_issue_id TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS proposal_publications (
                proposal_id INTEGER PRIMARY KEY REFERENCES proposals(id),
                remote_issue_id TEXT NOT NULL,
                published_session_hash TEXT NOT NULL,
                published_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_state (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            ",
        )?;
        // validation_runs grew columns after the first release. Added in place,
        // so an older binary keeps reading and writing the same table.
        for (column, definition) in [
            ("proposal_id", "INTEGER"),
            ("started_at", "TEXT"),
            ("finished_at", "TEXT"),
            ("exit_status", "INTEGER"),
            ("reason", "TEXT"),
        ] {
            let present = self
                .conn
                .prepare("PRAGMA table_info(validation_runs)")?
                .query_map([], |row| row.get::<_, String>(1))?
                .any(|name| name.is_ok_and(|name| name == column));
            if !present {
                self.conn.execute(
                    &format!("ALTER TABLE validation_runs ADD COLUMN {column} {definition}"),
                    [],
                )?;
            }
        }
        Ok(())
    }

    pub fn sync_capabilities(&self, capabilities: &[Capability]) -> Result<()> {
        let now = now_rfc3339();
        for capability in capabilities {
            self.conn.execute(
                "
                INSERT INTO capabilities (name, binary, available, path, notes, updated_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                ON CONFLICT(name) DO UPDATE SET
                    binary = excluded.binary,
                    available = excluded.available,
                    path = excluded.path,
                    notes = excluded.notes,
                    updated_at = excluded.updated_at
                ",
                params![
                    capability.name,
                    capability.binary,
                    i64::from(capability.available),
                    capability
                        .path
                        .as_ref()
                        .map(|x| x.to_string_lossy().to_string()),
                    capability.notes,
                    now
                ],
            )?;
        }
        Ok(())
    }

    pub fn capability_available(&self, name: &str) -> Result<bool> {
        let value: Option<i64> = self
            .conn
            .query_row(
                "SELECT available FROM capabilities WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value.unwrap_or(0) != 0)
    }

    pub fn list_capabilities(&self) -> Result<Vec<Capability>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, binary, available, path, notes FROM capabilities ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Capability {
                name: row.get(0)?,
                binary: row.get(1)?,
                available: row.get::<_, i64>(2)? != 0,
                path: row.get::<_, Option<String>>(3)?.map(PathBuf::from),
                notes: row.get(4)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn prune_stackless_crash_findings(&self) -> Result<()> {
        self.conn.execute_batch(
            "
            DELETE FROM proposals
            WHERE opportunity_id IN (
                SELECT o.id
                FROM opportunities o
                JOIN findings f ON f.id = o.finding_id
                WHERE f.kind = 'crash'
                  AND (
                    f.details_json NOT LIKE '%\"primary_stack\"%'
                    OR f.details_json LIKE '%\"primary_stack\":[]%'
                    OR f.details_json NOT LIKE '%\"symbolization\"%'
                  )
            );

            DELETE FROM validation_runs
            WHERE opportunity_id IN (
                SELECT o.id
                FROM opportunities o
                JOIN findings f ON f.id = o.finding_id
                WHERE f.kind = 'crash'
                  AND (
                    f.details_json NOT LIKE '%\"primary_stack\"%'
                    OR f.details_json LIKE '%\"primary_stack\":[]%'
                    OR f.details_json NOT LIKE '%\"symbolization\"%'
                  )
            );

            DELETE FROM opportunities
            WHERE finding_id IN (
                SELECT f.id
                FROM findings f
                WHERE f.kind = 'crash'
                  AND (
                    f.details_json NOT LIKE '%\"primary_stack\"%'
                    OR f.details_json LIKE '%\"primary_stack\":[]%'
                    OR f.details_json NOT LIKE '%\"symbolization\"%'
                  )
            );

            DELETE FROM findings
            WHERE kind = 'crash'
              AND (
                details_json NOT LIKE '%\"primary_stack\"%'
                OR details_json LIKE '%\"primary_stack\":[]%'
                OR details_json NOT LIKE '%\"symbolization\"%'
              );

            DELETE FROM proposals
            WHERE opportunity_id IN (
                SELECT o.id
                FROM opportunities o
                JOIN findings f ON f.id = o.finding_id
                WHERE f.kind = 'crash'
                  AND EXISTS (
                    SELECT 1
                    FROM findings newer
                    WHERE newer.kind = 'crash'
                      AND newer.id > f.id
                      AND json_extract(newer.details_json, '$.pid') = json_extract(f.details_json, '$.pid')
                      AND COALESCE(json_extract(newer.details_json, '$.timestamp'), '') = COALESCE(json_extract(f.details_json, '$.timestamp'), '')
                      AND COALESCE(json_extract(newer.details_json, '$.executable'), '') = COALESCE(json_extract(f.details_json, '$.executable'), '')
                  )
            );

            DELETE FROM validation_runs
            WHERE opportunity_id IN (
                SELECT o.id
                FROM opportunities o
                JOIN findings f ON f.id = o.finding_id
                WHERE f.kind = 'crash'
                  AND EXISTS (
                    SELECT 1
                    FROM findings newer
                    WHERE newer.kind = 'crash'
                      AND newer.id > f.id
                      AND json_extract(newer.details_json, '$.pid') = json_extract(f.details_json, '$.pid')
                      AND COALESCE(json_extract(newer.details_json, '$.timestamp'), '') = COALESCE(json_extract(f.details_json, '$.timestamp'), '')
                      AND COALESCE(json_extract(newer.details_json, '$.executable'), '') = COALESCE(json_extract(f.details_json, '$.executable'), '')
                  )
            );

            DELETE FROM opportunities
            WHERE finding_id IN (
                SELECT f.id
                FROM findings f
                WHERE f.kind = 'crash'
                  AND EXISTS (
                    SELECT 1
                    FROM findings newer
                    WHERE newer.kind = 'crash'
                      AND newer.id > f.id
                      AND json_extract(newer.details_json, '$.pid') = json_extract(f.details_json, '$.pid')
                      AND COALESCE(json_extract(newer.details_json, '$.timestamp'), '') = COALESCE(json_extract(f.details_json, '$.timestamp'), '')
                      AND COALESCE(json_extract(newer.details_json, '$.executable'), '') = COALESCE(json_extract(f.details_json, '$.executable'), '')
                  )
            );

            DELETE FROM findings
            WHERE kind = 'crash'
              AND EXISTS (
                SELECT 1
                FROM findings newer
                WHERE newer.kind = 'crash'
                  AND newer.id > findings.id
                  AND json_extract(newer.details_json, '$.pid') = json_extract(findings.details_json, '$.pid')
                  AND COALESCE(json_extract(newer.details_json, '$.timestamp'), '') = COALESCE(json_extract(findings.details_json, '$.timestamp'), '')
                  AND COALESCE(json_extract(newer.details_json, '$.executable'), '') = COALESCE(json_extract(findings.details_json, '$.executable'), '')
              );
            ",
        )?;
        Ok(())
    }

    pub fn prune_low_signal_kernel_warning_findings(&self) -> Result<()> {
        let finding_ids = {
            let mut stmt = self.conn.prepare(
                "
                SELECT id, summary, details_json
                FROM findings
                WHERE kind = 'warning'
                  AND title = 'Kernel warning'
                ",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let mut finding_ids = Vec::new();
            for row in rows {
                let (id, summary, details_json) = row?;
                if stored_kernel_warning_is_low_signal(&summary, &details_json) {
                    finding_ids.push(id);
                }
            }
            finding_ids
        };
        for chunk in finding_ids.chunks(500) {
            self.delete_findings_cascade_bulk(chunk)?;
        }
        Ok(())
    }

    pub fn prune_duplicate_kernel_warning_findings<F>(&self, identity_for_line: F) -> Result<usize>
    where
        F: Fn(&str) -> String,
    {
        self.prune_duplicate_warning_findings("f.title = 'Kernel warning'", |candidate| {
            let line = candidate
                .details
                .get("line")
                .and_then(Value::as_str)
                .unwrap_or(&candidate.summary);
            identity_for_line(line)
        })
    }

    pub fn prune_duplicate_apparmor_warning_findings<F>(
        &self,
        identity_for_finding: F,
    ) -> Result<usize>
    where
        F: Fn(&Value, &str) -> String,
    {
        self.prune_duplicate_warning_findings(
            "json_extract(f.details_json, '$.subsystem') = 'apparmor'",
            |candidate| identity_for_finding(&candidate.details, &candidate.summary),
        )
    }

    fn prune_duplicate_warning_findings<F>(
        &self,
        where_clause: &str,
        identity_for_candidate: F,
    ) -> Result<usize>
    where
        F: Fn(&WarningPruneCandidate) -> String,
    {
        let sql = format!(
            "
            SELECT
                f.id,
                f.summary,
                f.details_json,
                f.last_seen,
                EXISTS (
                    SELECT 1
                    FROM proposals p
                    JOIN opportunities o ON o.id = p.opportunity_id
                    WHERE o.finding_id = f.id
                )
            FROM findings f
            WHERE f.kind = 'warning'
              AND {where_clause}
            "
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |row| {
            Ok(WarningPruneCandidate {
                id: row.get(0)?,
                summary: row.get(1)?,
                details: serde_json::from_str(&row.get::<_, String>(2)?)
                    .unwrap_or_else(|_| json!({})),
                last_seen: row.get(3)?,
                has_proposals: row.get::<_, bool>(4)?,
            })
        })?;
        let candidates = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);

        self.prune_duplicate_warning_candidates(candidates, identity_for_candidate)
    }

    fn prune_duplicate_warning_candidates<F>(
        &self,
        candidates: Vec<WarningPruneCandidate>,
        identity_for_candidate: F,
    ) -> Result<usize>
    where
        F: Fn(&WarningPruneCandidate) -> String,
    {
        let mut groups: HashMap<String, Vec<WarningPruneCandidate>> = HashMap::new();
        for candidate in candidates {
            let key = identity_for_candidate(&candidate);
            if key.is_empty() {
                continue;
            }
            groups.entry(key).or_default().push(candidate);
        }

        let mut pruned = 0;
        let mut delete_ids = Vec::new();
        for group in groups.values_mut() {
            if group.len() < 2 {
                continue;
            }
            group.sort_by(|a, b| {
                b.has_proposals
                    .cmp(&a.has_proposals)
                    .then_with(|| b.last_seen.cmp(&a.last_seen))
                    .then_with(|| b.id.cmp(&a.id))
            });
            let keep_id = group[0].id;
            for candidate in group.iter().skip(1) {
                if candidate.has_proposals || candidate.id == keep_id {
                    continue;
                }
                delete_ids.push(candidate.id);
            }
        }
        for chunk in delete_ids.chunks(500) {
            self.delete_findings_cascade_bulk(chunk)?;
            pruned += chunk.len();
        }
        Ok(pruned)
    }

    pub fn prune_postgres_collation_findings(
        &self,
        assessed_clusters: &[(String, String)],
        current_fingerprints: &[String],
    ) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, fingerprint
            FROM findings
            WHERE kind = 'warning'
              AND json_extract(details_json, '$.subsystem') = 'postgres-collation'
              AND CAST(COALESCE(json_extract(details_json, '$.cluster_version'), '') AS TEXT) = ?1
              AND COALESCE(json_extract(details_json, '$.cluster_name'), '') = ?2
            ",
        )?;

        for (cluster_version, cluster_name) in assessed_clusters {
            let rows = stmt.query_map(params![cluster_version, cluster_name], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?;
            let findings = rows.collect::<rusqlite::Result<Vec<_>>>()?;
            for (finding_id, fingerprint) in findings {
                if current_fingerprints.iter().any(|item| item == &fingerprint) {
                    continue;
                }
                self.delete_finding_cascade(finding_id)?;
            }
        }
        Ok(())
    }

    pub fn upsert_artifact(&self, artifact: &crate::models::ObservedArtifact) -> Result<i64> {
        let now = now_rfc3339();
        let metadata = artifact.metadata.to_string();
        let path = artifact
            .path
            .as_ref()
            .map(|x| x.to_string_lossy().to_string());
        let repo_root = artifact
            .repo_root
            .as_ref()
            .map(|x| x.to_string_lossy().to_string());

        self.conn.execute(
            "
            INSERT INTO artifacts (kind, name, path, package_name, repo_root, ecosystem, metadata_json, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(path) DO UPDATE SET
                kind = excluded.kind,
                name = excluded.name,
                package_name = excluded.package_name,
                repo_root = excluded.repo_root,
                ecosystem = excluded.ecosystem,
                metadata_json = excluded.metadata_json,
                updated_at = excluded.updated_at
            ",
            params![
                artifact.kind,
                artifact.name,
                path,
                artifact.package_name,
                repo_root,
                artifact.ecosystem,
                metadata,
                now
            ],
        )?;

        let id = if artifact.path.is_some() {
            self.conn.query_row(
                "SELECT id FROM artifacts WHERE path = ?1",
                [artifact
                    .path
                    .as_ref()
                    .map(|x| x.to_string_lossy().to_string())
                    .unwrap_or_default()],
                |row| row.get(0),
            )?
        } else {
            self.conn.execute(
                "
                INSERT INTO artifacts (kind, name, path, package_name, repo_root, ecosystem, metadata_json, updated_at)
                VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7)
                ",
                params![
                    artifact.kind,
                    artifact.name,
                    artifact.package_name,
                    repo_root,
                    artifact.ecosystem,
                    metadata,
                    now
                ],
            )?;
            self.conn.last_insert_rowid()
        };
        Ok(id)
    }

    pub fn record_finding(&self, finding: &FindingInput) -> Result<i64> {
        let now = now_rfc3339();
        let artifact_id = if let Some(artifact) = &finding.artifact {
            Some(self.upsert_artifact(artifact)?)
        } else {
            None
        };
        let repo_root = finding
            .repo_root
            .as_ref()
            .or_else(|| finding.artifact.as_ref().and_then(|x| x.repo_root.as_ref()))
            .map(|x| x.to_string_lossy().to_string());
        let ecosystem = finding
            .ecosystem
            .clone()
            .or_else(|| finding.artifact.as_ref().and_then(|x| x.ecosystem.clone()));
        let details_json = finding.details.to_string();

        let existing = self
            .conn
            .query_row(
                "SELECT id, first_seen FROM findings WHERE fingerprint = ?1",
                [finding.fingerprint.as_str()],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;

        let finding_id = if let Some((existing_id, _)) = existing {
            self.conn.execute(
                "
                UPDATE findings
                SET kind = ?1,
                    title = ?2,
                    severity = ?3,
                    summary = ?4,
                    details_json = ?5,
                    artifact_id = ?6,
                    repo_root = ?7,
                    ecosystem = ?8,
                    last_seen = ?9
                WHERE id = ?10
                ",
                params![
                    finding.kind,
                    finding.title,
                    finding.severity,
                    finding.summary,
                    details_json,
                    artifact_id,
                    repo_root,
                    ecosystem,
                    now,
                    existing_id
                ],
            )?;
            existing_id
        } else {
            self.conn.execute(
                "
                INSERT INTO findings
                    (kind, title, severity, fingerprint, summary, details_json, artifact_id, repo_root, ecosystem, first_seen, last_seen)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                ",
                params![
                    finding.kind,
                    finding.title,
                    finding.severity,
                    finding.fingerprint,
                    finding.summary,
                    details_json,
                    artifact_id,
                    repo_root,
                    ecosystem,
                    now,
                    now
                ],
            )?;
            self.conn.last_insert_rowid()
        };

        self.upsert_opportunity_from_finding(finding_id)?;
        Ok(finding_id)
    }

    fn upsert_opportunity_from_finding(&self, finding_id: i64) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "
            SELECT
                f.kind,
                f.title,
                f.severity,
                f.summary,
                f.details_json,
                f.repo_root,
                f.ecosystem,
                a.name,
                a.path,
                a.package_name
            FROM findings f
            LEFT JOIN artifacts a ON a.id = f.artifact_id
            WHERE f.id = ?1
            ",
        )?;
        let (
            kind,
            title,
            severity,
            summary,
            details_json,
            repo_root,
            ecosystem,
            artifact_name,
            artifact_path,
            package_name,
        ): (
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = stmt.query_row([finding_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
                row.get(8)?,
                row.get(9)?,
            ))
        })?;

        let parsed_details =
            serde_json::from_str::<Value>(&details_json).unwrap_or_else(|_| json!({}));
        let score = score_for(
            &kind,
            &severity,
            repo_root.is_some(),
            ecosystem.is_some(),
            &parsed_details,
        );
        let now = now_rfc3339();
        let evidence = json!({
            "details": parsed_details,
            "artifact_name": artifact_name,
            "artifact_path": artifact_path,
            "package_name": package_name,
            "severity": severity,
        });

        let existing = self
            .conn
            .query_row(
                "SELECT id, created_at FROM opportunities WHERE finding_id = ?1",
                [finding_id],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;

        if let Some((id, created_at)) = existing {
            self.conn.execute(
                "
                UPDATE opportunities
                SET kind = ?1,
                    title = ?2,
                    score = ?3,
                    summary = ?4,
                    evidence_json = ?5,
                    repo_root = ?6,
                    ecosystem = ?7,
                    updated_at = ?8
                WHERE id = ?9
                ",
                params![
                    kind,
                    title,
                    score,
                    summary,
                    evidence.to_string(),
                    repo_root,
                    ecosystem,
                    now,
                    id
                ],
            )?;
            let _ = created_at;
        } else {
            self.conn.execute(
                "
                INSERT INTO opportunities
                    (finding_id, kind, title, score, state, summary, evidence_json, repo_root, ecosystem, created_at, updated_at)
                VALUES (?1, ?2, ?3, ?4, 'open', ?5, ?6, ?7, ?8, ?9, ?10)
                ",
                params![
                    finding_id,
                    kind,
                    title,
                    score,
                    summary,
                    evidence.to_string(),
                    repo_root,
                    ecosystem,
                    now,
                    now
                ],
            )?;
        }
        Ok(())
    }

    fn delete_finding_cascade(&self, finding_id: i64) -> Result<()> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM opportunities WHERE finding_id = ?1")?;
        let opportunity_ids = stmt
            .query_map([finding_id], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        for opportunity_id in opportunity_ids {
            self.conn.execute(
                "
                DELETE FROM proposal_publications
                WHERE proposal_id IN (
                    SELECT id FROM proposals WHERE opportunity_id = ?1
                )
                ",
                [opportunity_id],
            )?;
            self.conn.execute(
                "DELETE FROM proposals WHERE opportunity_id = ?1",
                [opportunity_id],
            )?;
            self.conn.execute(
                "DELETE FROM validation_runs WHERE opportunity_id = ?1",
                [opportunity_id],
            )?;
            self.conn.execute(
                "DELETE FROM synced_issue_links WHERE local_opportunity_id = ?1",
                [opportunity_id],
            )?;
        }

        self.conn.execute(
            "DELETE FROM opportunities WHERE finding_id = ?1",
            [finding_id],
        )?;
        self.conn
            .execute("DELETE FROM findings WHERE id = ?1", [finding_id])?;
        Ok(())
    }

    fn delete_findings_cascade_bulk(&self, finding_ids: &[i64]) -> Result<()> {
        if finding_ids.is_empty() {
            return Ok(());
        }
        let placeholders = std::iter::repeat("?")
            .take(finding_ids.len())
            .collect::<Vec<_>>()
            .join(", ");

        self.conn.execute(
            &format!(
                "
                DELETE FROM proposal_publications
                WHERE proposal_id IN (
                    SELECT p.id
                    FROM proposals p
                    JOIN opportunities o ON o.id = p.opportunity_id
                    WHERE o.finding_id IN ({placeholders})
                )
                "
            ),
            params_from_iter(finding_ids.iter().copied()),
        )?;
        self.conn.execute(
            &format!(
                "
                DELETE FROM proposals
                WHERE opportunity_id IN (
                    SELECT id FROM opportunities WHERE finding_id IN ({placeholders})
                )
                "
            ),
            params_from_iter(finding_ids.iter().copied()),
        )?;
        self.conn.execute(
            &format!(
                "
                DELETE FROM validation_runs
                WHERE opportunity_id IN (
                    SELECT id FROM opportunities WHERE finding_id IN ({placeholders})
                )
                "
            ),
            params_from_iter(finding_ids.iter().copied()),
        )?;
        self.conn.execute(
            &format!(
                "
                DELETE FROM synced_issue_links
                WHERE local_opportunity_id IN (
                    SELECT id FROM opportunities WHERE finding_id IN ({placeholders})
                )
                "
            ),
            params_from_iter(finding_ids.iter().copied()),
        )?;
        self.conn.execute(
            &format!("DELETE FROM opportunities WHERE finding_id IN ({placeholders})"),
            params_from_iter(finding_ids.iter().copied()),
        )?;
        self.conn.execute(
            &format!("DELETE FROM findings WHERE id IN ({placeholders})"),
            params_from_iter(finding_ids.iter().copied()),
        )?;
        Ok(())
    }

    pub fn status(&self) -> Result<StatusSnapshot> {
        Ok(StatusSnapshot {
            capabilities: self.count("capabilities")?,
            artifacts: self.count("artifacts")?,
            findings: self.count("findings")?,
            opportunities: self.count("opportunities")?,
            proposals: self.count("proposals")?,
        })
    }

    pub fn list_findings(&self, kind: &str) -> Result<Vec<FindingRecord>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT
                f.id,
                f.kind,
                f.title,
                f.severity,
                f.fingerprint,
                f.summary,
                f.details_json,
                a.name,
                a.path,
                a.package_name,
                COALESCE(f.repo_root, a.repo_root),
                COALESCE(f.ecosystem, a.ecosystem),
                f.first_seen,
                f.last_seen
            FROM findings f
            LEFT JOIN artifacts a ON a.id = f.artifact_id
            WHERE f.kind = ?1
            ORDER BY f.last_seen DESC
            ",
        )?;
        let rows = stmt.query_map([kind], |row| {
            Ok(FindingRecord {
                id: row.get(0)?,
                kind: row.get(1)?,
                title: row.get(2)?,
                severity: row.get(3)?,
                fingerprint: row.get(4)?,
                summary: row.get(5)?,
                details: serde_json::from_str(&row.get::<_, String>(6)?)
                    .unwrap_or_else(|_| json!({})),
                artifact_name: row.get(7)?,
                artifact_path: row.get::<_, Option<String>>(8)?.map(PathBuf::from),
                package_name: row.get(9)?,
                repo_root: row.get::<_, Option<String>>(10)?.map(PathBuf::from),
                ecosystem: row.get(11)?,
                first_seen: row.get(12)?,
                last_seen: row.get(13)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn count_opportunities(&self, state: Option<&str>) -> Result<i64> {
        if let Some(state) = state {
            self.conn
                .query_row(
                    "SELECT COUNT(*) FROM opportunities WHERE state = ?1",
                    [state],
                    |row| row.get(0),
                )
                .map_err(Into::into)
        } else {
            self.conn
                .query_row("SELECT COUNT(*) FROM opportunities", [], |row| row.get(0))
                .map_err(Into::into)
        }
    }

    pub fn list_opportunities(&self, state: Option<&str>) -> Result<Vec<OpportunityRecord>> {
        self.list_opportunities_limited(state, None)
    }

    pub fn list_opportunities_limited(
        &self,
        state: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<OpportunityRecord>> {
        let limit = limit.map(|limit| i64::try_from(limit).unwrap_or(i64::MAX));
        match (state, limit) {
            (Some(state), Some(limit)) => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, finding_id, kind, title, score, state, summary, evidence_json, repo_root, ecosystem, created_at, updated_at
                     FROM opportunities WHERE state = ?1 ORDER BY score DESC, updated_at DESC LIMIT ?2",
                )?;
                stmt.query_map(params![state, limit], map_opportunity_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(Into::into)
            }
            (Some(state), None) => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, finding_id, kind, title, score, state, summary, evidence_json, repo_root, ecosystem, created_at, updated_at
                     FROM opportunities WHERE state = ?1 ORDER BY score DESC, updated_at DESC",
                )?;
                stmt.query_map([state], map_opportunity_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(Into::into)
            }
            (None, Some(limit)) => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, finding_id, kind, title, score, state, summary, evidence_json, repo_root, ecosystem, created_at, updated_at
                     FROM opportunities ORDER BY score DESC, updated_at DESC LIMIT ?1",
                )?;
                stmt.query_map([limit], map_opportunity_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(Into::into)
            }
            (None, None) => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, finding_id, kind, title, score, state, summary, evidence_json, repo_root, ecosystem, created_at, updated_at
                     FROM opportunities ORDER BY score DESC, updated_at DESC",
                )?;
                stmt.query_map([], map_opportunity_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map_err(Into::into)
            }
        }
    }

    pub fn get_opportunity(&self, id: i64) -> Result<OpportunityRecord> {
        self.conn.query_row(
            "SELECT id, finding_id, kind, title, score, state, summary, evidence_json, repo_root, ecosystem, created_at, updated_at
             FROM opportunities WHERE id = ?1",
            [id],
            |row| {
                Ok(OpportunityRecord {
                    id: row.get(0)?,
                    finding_id: row.get(1)?,
                    kind: row.get(2)?,
                    title: row.get(3)?,
                    score: row.get(4)?,
                    state: row.get(5)?,
                    summary: row.get(6)?,
                    evidence: serde_json::from_str(&row.get::<_, String>(7)?).unwrap_or_else(|_| json!({})),
                    repo_root: row.get::<_, Option<String>>(8)?.map(PathBuf::from),
                    ecosystem: row.get(9)?,
                    created_at: row.get(10)?,
                    updated_at: row.get(11)?,
                })
            },
        ).map_err(Into::into)
    }

    pub fn get_opportunity_by_finding(&self, finding_id: i64) -> Result<OpportunityRecord> {
        self.conn
            .query_row(
                "SELECT id, finding_id, kind, title, score, state, summary, evidence_json, repo_root, ecosystem, created_at, updated_at
                 FROM opportunities WHERE finding_id = ?1",
                [finding_id],
                |row| {
                    Ok(OpportunityRecord {
                        id: row.get(0)?,
                        finding_id: row.get(1)?,
                        kind: row.get(2)?,
                        title: row.get(3)?,
                        score: row.get(4)?,
                        state: row.get(5)?,
                        summary: row.get(6)?,
                        evidence: serde_json::from_str(&row.get::<_, String>(7)?)
                            .unwrap_or_else(|_| json!({})),
                        repo_root: row.get::<_, Option<String>>(8)?.map(PathBuf::from),
                        ecosystem: row.get(9)?,
                        created_at: row.get(10)?,
                        updated_at: row.get(11)?,
                    })
                },
            )
            .map_err(Into::into)
    }

    pub fn set_opportunity_state(&self, id: i64, state: &str) -> Result<()> {
        self.conn.execute(
            "
            UPDATE opportunities
            SET state = ?2,
                updated_at = ?3
            WHERE id = ?1
            ",
            params![id, state, now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn list_top(&self, kind: &str) -> Result<Vec<TopEntry>> {
        let sql = match kind {
            "package" => {
                "SELECT COALESCE(package_name, '(unknown)'), COUNT(*) FROM artifacts GROUP BY COALESCE(package_name, '(unknown)') ORDER BY COUNT(*) DESC, 1 ASC LIMIT 20"
            }
            "repo" => {
                "SELECT COALESCE(repo_root, '(none)'), COUNT(*) FROM artifacts GROUP BY COALESCE(repo_root, '(none)') ORDER BY COUNT(*) DESC, 1 ASC LIMIT 20"
            }
            _ => {
                "SELECT name, COUNT(*) FROM artifacts WHERE kind = 'binary' GROUP BY name ORDER BY COUNT(*) DESC, 1 ASC LIMIT 20"
            }
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            Ok(TopEntry {
                group: row.get(0)?,
                count: row.get(1)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn list_popular_binary_profiles(&self, limit: usize) -> Result<Vec<PopularBinaryProfile>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT
                name,
                path,
                package_name,
                CAST(COALESCE(json_extract(metadata_json, '$.process_count'), 0) AS INTEGER) AS process_count,
                CAST(COALESCE(json_extract(metadata_json, '$.total_cpu_percent'), 0) AS REAL) AS total_cpu_percent,
                CAST(COALESCE(json_extract(metadata_json, '$.max_cpu_percent'), 0) AS REAL) AS max_cpu_percent
            FROM artifacts
            WHERE kind = 'binary'
              AND path IS NOT NULL
              AND COALESCE(json_extract(metadata_json, '$.source'), '') = 'proc'
            ORDER BY max_cpu_percent DESC, total_cpu_percent DESC, process_count DESC, updated_at DESC, name ASC
            LIMIT ?1
            ",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            Ok(PopularBinaryProfile {
                name: row.get(0)?,
                path: PathBuf::from(row.get::<_, String>(1)?),
                package_name: row.get(2)?,
                process_count: row.get(3)?,
                total_cpu_percent: row.get(4)?,
                max_cpu_percent: row.get(5)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn prune_proc_binary_artifacts(&self, current_paths: &[PathBuf]) -> Result<()> {
        let current_paths = current_paths
            .iter()
            .map(|path| path.to_string_lossy().to_string())
            .collect::<HashSet<_>>();
        let mut stmt = self.conn.prepare(
            "
            SELECT id, path
            FROM artifacts
            WHERE kind = 'binary'
              AND path IS NOT NULL
              AND COALESCE(json_extract(metadata_json, '$.source'), '') = 'proc'
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        let stale_ids = rows
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter_map(|(id, path)| (!current_paths.contains(&path)).then_some(id))
            .collect::<Vec<_>>();
        for id in stale_ids {
            let referenced = self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM findings WHERE artifact_id = ?1)",
                params![id],
                |row| row.get::<_, i64>(0),
            )?;
            if referenced == 0 {
                self.conn
                    .execute("DELETE FROM artifacts WHERE id = ?1", params![id])?;
            }
        }
        Ok(())
    }

    pub fn list_repo_owners(&self) -> Result<Vec<(String, String, String)>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT name, COALESCE(repo_root, ''), metadata_json
            FROM artifacts
            WHERE kind = 'repo'
            ORDER BY updated_at DESC
            ",
        )?;
        let rows = stmt.query_map([], |row| {
            let metadata_json: String = row.get(2)?;
            let metadata: Value =
                serde_json::from_str(&metadata_json).unwrap_or_else(|_| json!({}));
            let owners = metadata
                .get("owners")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            Ok((row.get(0)?, row.get(1)?, owners))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn record_validation(
        &self,
        opportunity_id: i64,
        command: &str,
        status: &str,
        output: &str,
    ) -> Result<i64> {
        let created_at = now_rfc3339();
        self.conn.execute(
            "
            INSERT INTO validation_runs (opportunity_id, command, status, output, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ",
            params![opportunity_id, command, status, output, created_at],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_validation_run(
        &self,
        opportunity_id: i64,
        proposal_id: Option<i64>,
        command: &str,
        status: &str,
        reason: Option<&str>,
        exit_status: Option<i32>,
        started_at: &str,
        finished_at: &str,
        excerpt: &str,
    ) -> Result<i64> {
        self.conn.execute(
            "
            INSERT INTO validation_runs
                (opportunity_id, command, status, output, created_at,
                 proposal_id, started_at, finished_at, exit_status, reason)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?5, ?8, ?9)
            ",
            params![
                opportunity_id,
                command,
                status,
                excerpt,
                finished_at,
                proposal_id,
                started_at,
                exit_status,
                reason
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// The most recent failed validation of an opportunity: what the next
    /// propose attempt should know about why the last diff did not work.
    pub fn latest_failed_validation(
        &self,
        opportunity_id: i64,
    ) -> Result<Option<(String, Option<String>, String)>> {
        self.conn
            .query_row(
                "
                SELECT command, reason, output FROM validation_runs
                WHERE id = (
                    SELECT MAX(id) FROM validation_runs
                    WHERE opportunity_id = ?1 AND status IN ('passed', 'failed')
                ) AND status = 'failed'
                ",
                [opportunity_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(Into::into)
    }

    /// The newest validation run recorded for one proposal. This is the only
    /// source of the verdict that is published: it is written by the daemon,
    /// never read back from the proposal bundle, which the lease user owns.
    pub fn latest_validation_for_proposal(
        &self,
        proposal_id: i64,
    ) -> Result<Option<ValidationRecord>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, opportunity_id, command, status, output, created_at,
                   proposal_id, started_at, finished_at, exit_status, reason
            FROM validation_runs
            WHERE proposal_id = ?1
            ORDER BY id DESC LIMIT 1
            ",
        )?;
        let mut rows = stmt.query_map([proposal_id], |row| {
            Ok(ValidationRecord {
                id: row.get(0)?,
                opportunity_id: row.get(1)?,
                command: row.get(2)?,
                status: row.get(3)?,
                output: row.get(4)?,
                created_at: row.get(5)?,
                proposal_id: row.get(6)?,
                started_at: row.get(7)?,
                finished_at: row.get(8)?,
                exit_status: row.get(9)?,
                reason: row.get(10)?,
            })
        })?;
        rows.next().transpose().map_err(Into::into)
    }

    /// Proposals of an opportunity that were interrupted while being validated.
    pub fn list_pending_validation_proposals(
        &self,
        opportunity_id: i64,
    ) -> Result<Vec<ProposalRecord>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, opportunity_id, engine, state, bundle_path, output_path, created_at, updated_at
            FROM proposals
            WHERE opportunity_id = ?1 AND engine = 'codex' AND state = 'validation_pending'
            ORDER BY created_at ASC
            ",
        )?;
        let rows = stmt.query_map([opportunity_id], |row| {
            Ok(ProposalRecord {
                id: row.get(0)?,
                opportunity_id: row.get(1)?,
                engine: row.get(2)?,
                state: row.get(3)?,
                bundle_path: PathBuf::from(row.get::<_, String>(4)?),
                output_path: row.get::<_, Option<String>>(5)?.map(PathBuf::from),
                created_at: row.get(6)?,
                updated_at: row.get(7)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// The newest proposal row that owns a bundle directory.
    pub fn proposal_for_bundle(&self, bundle_path: &Path) -> Result<Option<ProposalRecord>> {
        self.conn
            .query_row(
                "
                SELECT id, opportunity_id, engine, state, bundle_path, output_path, created_at, updated_at
                FROM proposals WHERE bundle_path = ?1 ORDER BY id DESC LIMIT 1
                ",
                [bundle_path.to_string_lossy().to_string()],
                |row| {
                    Ok(ProposalRecord {
                        id: row.get(0)?,
                        opportunity_id: row.get(1)?,
                        engine: row.get(2)?,
                        state: row.get(3)?,
                        bundle_path: PathBuf::from(row.get::<_, String>(4)?),
                        output_path: row.get::<_, Option<String>>(5)?.map(PathBuf::from),
                        created_at: row.get(6)?,
                        updated_at: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_validations(&self, opportunity_id: i64) -> Result<Vec<ValidationRecord>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, opportunity_id, command, status, output, created_at,
                   proposal_id, started_at, finished_at, exit_status, reason
            FROM validation_runs
            WHERE opportunity_id = ?1
            ORDER BY created_at DESC, id DESC
            ",
        )?;
        let rows = stmt.query_map([opportunity_id], |row| {
            Ok(ValidationRecord {
                id: row.get(0)?,
                opportunity_id: row.get(1)?,
                command: row.get(2)?,
                status: row.get(3)?,
                output: row.get(4)?,
                created_at: row.get(5)?,
                proposal_id: row.get(6)?,
                started_at: row.get(7)?,
                finished_at: row.get(8)?,
                exit_status: row.get(9)?,
                reason: row.get(10)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn create_proposal(
        &self,
        opportunity_id: i64,
        engine: &str,
        state: &str,
        bundle_path: &Path,
        output_path: Option<&Path>,
    ) -> Result<ProposalRecord> {
        let now = now_rfc3339();
        self.conn.execute(
            "
            INSERT INTO proposals (opportunity_id, engine, state, bundle_path, output_path, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ",
            params![
                opportunity_id,
                engine,
                state,
                bundle_path.to_string_lossy().to_string(),
                output_path.map(|x| x.to_string_lossy().to_string()),
                now,
                now
            ],
        )?;
        Ok(ProposalRecord {
            id: self.conn.last_insert_rowid(),
            opportunity_id,
            engine: engine.to_string(),
            state: state.to_string(),
            bundle_path: bundle_path.to_path_buf(),
            output_path: output_path.map(PathBuf::from),
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn update_proposal_state(
        &self,
        proposal_id: i64,
        state: &str,
        output_path: Option<&Path>,
    ) -> Result<ProposalRecord> {
        let now = now_rfc3339();
        self.conn.execute(
            "
            UPDATE proposals
            SET state = ?1, output_path = ?2, updated_at = ?3
            WHERE id = ?4
            ",
            params![
                state,
                output_path.map(|x| x.to_string_lossy().to_string()),
                now,
                proposal_id
            ],
        )?;
        self.get_proposal(proposal_id)
    }

    /// Every proposal for an opportunity, newest first, for telling an operator
    /// who passed the wrong id which ids actually exist.
    pub fn list_proposals_for_opportunity(
        &self,
        opportunity_id: i64,
    ) -> Result<Vec<ProposalRecord>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, opportunity_id, engine, state, bundle_path, output_path, created_at, updated_at
            FROM proposals
            WHERE opportunity_id = ?1
            ORDER BY id DESC
            ",
        )?;
        let rows = stmt.query_map([opportunity_id], |row| {
            Ok(ProposalRecord {
                id: row.get(0)?,
                opportunity_id: row.get(1)?,
                engine: row.get(2)?,
                state: row.get(3)?,
                bundle_path: PathBuf::from(row.get::<_, String>(4)?),
                output_path: row.get::<_, Option<String>>(5)?.map(PathBuf::from),
                created_at: row.get(6)?,
                updated_at: row.get(7)?,
            })
        })?;
        let mut proposals = Vec::new();
        for row in rows {
            proposals.push(row?);
        }
        Ok(proposals)
    }

    pub fn list_running_codex_proposals_for_opportunity(
        &self,
        opportunity_id: i64,
    ) -> Result<Vec<ProposalRecord>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, opportunity_id, engine, state, bundle_path, output_path, created_at, updated_at
            FROM proposals
            WHERE opportunity_id = ?1
              AND engine = 'codex'
              AND state = 'running'
            ORDER BY created_at ASC
            ",
        )?;
        let rows = stmt.query_map([opportunity_id], |row| {
            Ok(ProposalRecord {
                id: row.get(0)?,
                opportunity_id: row.get(1)?,
                engine: row.get(2)?,
                state: row.get(3)?,
                bundle_path: PathBuf::from(row.get::<_, String>(4)?),
                output_path: row.get::<_, Option<String>>(5)?.map(PathBuf::from),
                created_at: row.get(6)?,
                updated_at: row.get(7)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn get_proposal(&self, id: i64) -> Result<ProposalRecord> {
        self.conn.query_row(
            "
            SELECT id, opportunity_id, engine, state, bundle_path, output_path, created_at, updated_at
            FROM proposals WHERE id = ?1
            ",
            [id],
            |row| {
                Ok(ProposalRecord {
                    id: row.get(0)?,
                    opportunity_id: row.get(1)?,
                    engine: row.get(2)?,
                    state: row.get(3)?,
                    bundle_path: PathBuf::from(row.get::<_, String>(4)?),
                    output_path: row.get::<_, Option<String>>(5)?.map(PathBuf::from),
                    created_at: row.get(6)?,
                    updated_at: row.get(7)?,
                })
            },
        ).map_err(Into::into)
    }

    pub fn list_unpublished_ready_proposal_bundle_paths(&self) -> Result<Vec<PathBuf>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT p.bundle_path
            FROM proposals p
            LEFT JOIN proposal_publications pp ON pp.proposal_id = p.id
            WHERE p.engine = 'codex'
              AND p.state IN ('ready', 'diagnosis')
              AND pp.proposal_id IS NULL
            ORDER BY p.id
            ",
        )?;
        let rows = stmt.query_map([], |row| Ok(PathBuf::from(row.get::<_, String>(0)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// Perf capture files that live work still points at: findings whose
    /// opportunity has a running proposal or a ready one that is not yet
    /// published, plus profiles held in local state (investigation checkpoints).
    pub fn list_live_perf_data_paths(&self) -> Result<Vec<PathBuf>> {
        let mut raw_documents = Vec::new();
        let mut stmt = self.conn.prepare(
            "
            SELECT f.details_json
            FROM findings f
            JOIN opportunities o ON o.finding_id = f.id
            JOIN proposals p ON p.opportunity_id = o.id
            LEFT JOIN proposal_publications pp ON pp.proposal_id = p.id
            WHERE f.details_json LIKE '%perf_data%'
              AND (p.state = 'running' OR (p.state IN ('ready', 'diagnosis') AND pp.proposal_id IS NULL))
            ",
        )?;
        for row in stmt.query_map([], |row| row.get::<_, String>(0))? {
            raw_documents.push(row?);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT value_json FROM local_state WHERE value_json LIKE '%perf_data%'")?;
        for row in stmt.query_map([], |row| row.get::<_, String>(0))? {
            raw_documents.push(row?);
        }
        let mut paths = Vec::new();
        for raw in raw_documents {
            if let Ok(value) = serde_json::from_str::<Value>(&raw) {
                collect_perf_data_values(&value, &mut paths);
            }
        }
        paths.sort();
        paths.dedup();
        Ok(paths)
    }

    pub fn list_latest_ready_codex_proposals(
        &self,
        limit: usize,
        unpublished_only: bool,
    ) -> Result<Vec<(ProposalRecord, OpportunityRecord, Option<String>)>> {
        let publication_filter = if unpublished_only {
            "AND pp.proposal_id IS NULL"
        } else {
            ""
        };
        let mut stmt = self.conn.prepare(&format!(
            "
            SELECT
                p.id,
                p.opportunity_id,
                p.engine,
                p.state,
                p.bundle_path,
                p.output_path,
                p.created_at,
                p.updated_at,
                o.id,
                o.finding_id,
                o.kind,
                o.title,
                o.score,
                o.state,
                o.summary,
                o.evidence_json,
                o.repo_root,
                o.ecosystem,
                o.created_at,
                o.updated_at,
                pp.remote_issue_id
            FROM proposals p
            JOIN opportunities o ON o.id = p.opportunity_id
            LEFT JOIN proposal_publications pp ON pp.proposal_id = p.id
            WHERE p.engine = 'codex'
              AND p.state IN ('ready', 'diagnosis')
              {publication_filter}
              AND NOT EXISTS (
                    SELECT 1
                    FROM proposals newer
                    WHERE newer.opportunity_id = p.opportunity_id
                      AND newer.engine = 'codex'
                      AND newer.state IN ('ready', 'diagnosis')
                      AND (
                            newer.updated_at > p.updated_at
                            OR (newer.updated_at = p.updated_at AND newer.id > p.id)
                      )
                )
            ORDER BY p.updated_at DESC, p.id DESC
            LIMIT ?1
            ",
        ))?;
        let rows = stmt.query_map([limit as i64], |row| {
            Ok((
                ProposalRecord {
                    id: row.get(0)?,
                    opportunity_id: row.get(1)?,
                    engine: row.get(2)?,
                    state: row.get(3)?,
                    bundle_path: PathBuf::from(row.get::<_, String>(4)?),
                    output_path: row.get::<_, Option<String>>(5)?.map(PathBuf::from),
                    created_at: row.get(6)?,
                    updated_at: row.get(7)?,
                },
                OpportunityRecord {
                    id: row.get(8)?,
                    finding_id: row.get(9)?,
                    kind: row.get(10)?,
                    title: row.get(11)?,
                    score: row.get(12)?,
                    state: row.get(13)?,
                    summary: row.get(14)?,
                    evidence: serde_json::from_str(&row.get::<_, String>(15)?)
                        .unwrap_or(Value::Null),
                    repo_root: row.get::<_, Option<String>>(16)?.map(PathBuf::from),
                    ecosystem: row.get(17)?,
                    created_at: row.get(18)?,
                    updated_at: row.get(19)?,
                },
                row.get(20)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn latest_ready_codex_proposal_for_opportunity(
        &self,
        opportunity_id: i64,
    ) -> Result<Option<ProposalRecord>> {
        self.conn
            .query_row(
                "
                SELECT id, opportunity_id, engine, state, bundle_path, output_path, created_at, updated_at
                FROM proposals
                WHERE opportunity_id = ?1
                  AND engine = 'codex'
                  AND state IN ('ready', 'diagnosis')
                ORDER BY updated_at DESC, id DESC
                LIMIT 1
                ",
                [opportunity_id],
                |row| {
                    Ok(ProposalRecord {
                        id: row.get(0)?,
                        opportunity_id: row.get(1)?,
                        engine: row.get(2)?,
                        state: row.get(3)?,
                        bundle_path: PathBuf::from(row.get::<_, String>(4)?),
                        output_path: row.get::<_, Option<String>>(5)?.map(PathBuf::from),
                        created_at: row.get(6)?,
                        updated_at: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn latest_ready_process_report_proposal_for_opportunity(
        &self,
        opportunity_id: i64,
    ) -> Result<Option<ProposalRecord>> {
        self.conn
            .query_row(
                "
                SELECT id, opportunity_id, engine, state, bundle_path, output_path, created_at, updated_at
                FROM proposals
                WHERE opportunity_id = ?1
                  AND engine = 'deterministic'
                  AND state = 'ready'
                ORDER BY updated_at DESC, id DESC
                LIMIT 1
                ",
                [opportunity_id],
                |row| {
                    Ok(ProposalRecord {
                        id: row.get(0)?,
                        opportunity_id: row.get(1)?,
                        engine: row.get(2)?,
                        state: row.get(3)?,
                        bundle_path: PathBuf::from(row.get::<_, String>(4)?),
                        output_path: row.get::<_, Option<String>>(5)?.map(PathBuf::from),
                        created_at: row.get(6)?,
                        updated_at: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_latest_ready_codex_proposals_with_issue_links(
        &self,
        limit: usize,
    ) -> Result<Vec<(ProposalRecord, String)>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT
                p.id,
                p.opportunity_id,
                p.engine,
                p.state,
                p.bundle_path,
                p.output_path,
                p.created_at,
                p.updated_at,
                sil.remote_issue_id
            FROM proposals p
            JOIN synced_issue_links sil ON sil.local_opportunity_id = p.opportunity_id
            WHERE p.engine = 'codex'
              AND p.state IN ('ready', 'diagnosis')
              AND NOT EXISTS (
                    SELECT 1
                    FROM proposals newer
                    WHERE newer.opportunity_id = p.opportunity_id
                      AND newer.engine = 'codex'
                      AND newer.state IN ('ready', 'diagnosis')
                      AND (
                            newer.updated_at > p.updated_at
                            OR (newer.updated_at = p.updated_at AND newer.id > p.id)
                      )
                )
            ORDER BY p.updated_at DESC, p.id DESC
            LIMIT ?1
            ",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            Ok((
                ProposalRecord {
                    id: row.get(0)?,
                    opportunity_id: row.get(1)?,
                    engine: row.get(2)?,
                    state: row.get(3)?,
                    bundle_path: PathBuf::from(row.get::<_, String>(4)?),
                    output_path: row.get::<_, Option<String>>(5)?.map(PathBuf::from),
                    created_at: row.get(6)?,
                    updated_at: row.get(7)?,
                },
                row.get(8)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn list_latest_ready_process_report_proposals_with_issue_links(
        &self,
        limit: usize,
    ) -> Result<Vec<(ProposalRecord, String)>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT
                p.id,
                p.opportunity_id,
                p.engine,
                p.state,
                p.bundle_path,
                p.output_path,
                p.created_at,
                p.updated_at,
                sil.remote_issue_id
            FROM proposals p
            JOIN synced_issue_links sil ON sil.local_opportunity_id = p.opportunity_id
            WHERE p.engine = 'deterministic'
              AND p.state = 'ready'
              AND NOT EXISTS (
                    SELECT 1
                    FROM proposals newer
                    WHERE newer.opportunity_id = p.opportunity_id
                      AND newer.engine = 'deterministic'
                      AND newer.state = 'ready'
                      AND (
                            newer.updated_at > p.updated_at
                            OR (newer.updated_at = p.updated_at AND newer.id > p.id)
                      )
                )
            ORDER BY p.updated_at DESC, p.id DESC
            LIMIT ?1
            ",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            Ok((
                ProposalRecord {
                    id: row.get(0)?,
                    opportunity_id: row.get(1)?,
                    engine: row.get(2)?,
                    state: row.get(3)?,
                    bundle_path: PathBuf::from(row.get::<_, String>(4)?),
                    output_path: row.get::<_, Option<String>>(5)?.map(PathBuf::from),
                    created_at: row.get(6)?,
                    updated_at: row.get(7)?,
                },
                row.get(8)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn save_synced_issue_link(
        &self,
        local_opportunity_id: i64,
        remote_issue_id: &str,
    ) -> Result<()> {
        let now = now_rfc3339();
        self.conn.execute(
            "
            INSERT INTO synced_issue_links (local_opportunity_id, remote_issue_id, updated_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(local_opportunity_id) DO UPDATE SET
                remote_issue_id = excluded.remote_issue_id,
                updated_at = excluded.updated_at
            ",
            params![local_opportunity_id, remote_issue_id, now],
        )?;
        Ok(())
    }

    pub fn synced_issue_link(&self, local_opportunity_id: i64) -> Result<Option<String>> {
        self.conn
            .query_row(
                "
                SELECT remote_issue_id
                FROM synced_issue_links
                WHERE local_opportunity_id = ?1
                ",
                [local_opportunity_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn proposal_publication_marker(
        &self,
        proposal_id: i64,
    ) -> Result<Option<(String, String)>> {
        self.conn
            .query_row(
                "
                SELECT remote_issue_id, published_session_hash
                FROM proposal_publications
                WHERE proposal_id = ?1
                ",
                [proposal_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn mark_proposal_published(
        &self,
        proposal_id: i64,
        remote_issue_id: &str,
        published_session_hash: &str,
    ) -> Result<()> {
        let now = now_rfc3339();
        self.conn.execute(
            "
            INSERT INTO proposal_publications
                (proposal_id, remote_issue_id, published_session_hash, published_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(proposal_id) DO UPDATE SET
                remote_issue_id = excluded.remote_issue_id,
                published_session_hash = excluded.published_session_hash,
                updated_at = excluded.updated_at
            ",
            params![
                proposal_id,
                remote_issue_id,
                published_session_hash,
                now,
                now
            ],
        )?;
        Ok(())
    }

    pub fn set_local_state<T: serde::Serialize>(&self, key: &str, value: &T) -> Result<()> {
        let updated_at = now_rfc3339();
        let value_json = serde_json::to_string(value)?;
        self.conn.execute(
            "
            INSERT INTO local_state (key, value_json, updated_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(key) DO UPDATE SET
                value_json = excluded.value_json,
                updated_at = excluded.updated_at
            ",
            params![key, value_json, updated_at],
        )?;
        Ok(())
    }

    pub fn get_local_state<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let raw = self
            .conn
            .query_row(
                "SELECT value_json FROM local_state WHERE key = ?1",
                [key],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        raw.map(|value| serde_json::from_str(&value).map_err(Into::into))
            .transpose()
    }

    pub fn clear_local_state(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM local_state WHERE key = ?1", [key])?;
        Ok(())
    }

    pub fn ensure_install_identity(&self) -> Result<InstallIdentity> {
        if let Some(existing) = self.get_local_state::<InstallIdentity>("install_identity")? {
            return Ok(existing);
        }
        let identity = InstallIdentity {
            install_id: Uuid::now_v7().to_string(),
            created_at: now_rfc3339(),
        };
        self.set_local_state("install_identity", &identity)?;
        Ok(identity)
    }

    pub fn load_participation_state(&self) -> Result<Option<ParticipationState>> {
        self.get_local_state("participation_state")
    }

    pub fn save_participation_state(&self, state: &ParticipationState) -> Result<()> {
        self.set_local_state("participation_state", state)
    }

    pub fn load_codex_auth_lease(&self) -> Result<Option<CodexAuthLease>> {
        self.get_local_state("codex_auth_lease")
    }

    pub fn save_codex_auth_lease(&self, lease: &CodexAuthLease) -> Result<()> {
        self.set_local_state("codex_auth_lease", lease)
    }

    pub fn clear_codex_auth_lease(&self) -> Result<()> {
        self.conn
            .execute("DELETE FROM local_state WHERE key = 'codex_auth_lease'", [])?;
        Ok(())
    }

    pub fn list_submission_candidates(&self, limit: usize) -> Result<Vec<SharedOpportunity>> {
        let mut stmt = self.conn.prepare(
            "
            SELECT
                o.id,
                o.finding_id,
                o.kind,
                o.title,
                o.score,
                o.state,
                o.summary,
                o.evidence_json,
                o.repo_root,
                o.ecosystem,
                o.created_at,
                o.updated_at,
                f.kind,
                f.title,
                f.severity,
                f.fingerprint,
                f.summary,
                f.details_json,
                a.name,
                a.path,
                a.package_name,
                COALESCE(f.repo_root, a.repo_root),
                COALESCE(f.ecosystem, a.ecosystem),
                f.first_seen,
                f.last_seen
            FROM opportunities o
            JOIN findings f ON f.id = o.finding_id
            LEFT JOIN artifacts a ON a.id = f.artifact_id
            WHERE o.state IN ('open', 'validated', 'proposed')
            ORDER BY
                EXISTS (
                    SELECT 1
                    FROM proposals p
                    WHERE p.opportunity_id = o.id
                      AND p.engine IN ('codex', 'deterministic')
                      AND p.state = 'ready'
                      AND NOT EXISTS (
                            SELECT 1
                            FROM proposals newer
                            WHERE newer.opportunity_id = p.opportunity_id
                              AND newer.engine = p.engine
                              AND newer.state = 'ready'
                              AND (
                                    newer.updated_at > p.updated_at
                                    OR (newer.updated_at = p.updated_at AND newer.id > p.id)
                              )
                        )
                ) DESC,
                (
                    SELECT p.updated_at
                    FROM proposals p
                    WHERE p.opportunity_id = o.id
                      AND p.engine IN ('codex', 'deterministic')
                      AND p.state = 'ready'
                      AND NOT EXISTS (
                            SELECT 1
                            FROM proposals newer
                            WHERE newer.opportunity_id = p.opportunity_id
                              AND newer.engine = p.engine
                              AND newer.state = 'ready'
                              AND (
                                    newer.updated_at > p.updated_at
                                    OR (newer.updated_at = p.updated_at AND newer.id > p.id)
                              )
                        )
                    ORDER BY p.updated_at DESC, p.id DESC
                    LIMIT 1
                ) DESC,
                o.score DESC,
                o.updated_at DESC
            LIMIT ?1
            ",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            Ok(SharedOpportunity {
                local_opportunity_id: row.get(0)?,
                opportunity: OpportunityRecord {
                    id: row.get(0)?,
                    finding_id: row.get(1)?,
                    kind: row.get(2)?,
                    title: row.get(3)?,
                    score: row.get(4)?,
                    state: row.get(5)?,
                    summary: row.get(6)?,
                    evidence: serde_json::from_str(&row.get::<_, String>(7)?)
                        .unwrap_or_else(|_| json!({})),
                    repo_root: row.get::<_, Option<String>>(8)?.map(PathBuf::from),
                    ecosystem: row.get(9)?,
                    created_at: row.get(10)?,
                    updated_at: row.get(11)?,
                },
                finding: FindingRecord {
                    id: row.get(1)?,
                    kind: row.get(12)?,
                    title: row.get(13)?,
                    severity: row.get(14)?,
                    fingerprint: row.get(15)?,
                    summary: row.get(16)?,
                    details: serde_json::from_str(&row.get::<_, String>(17)?)
                        .unwrap_or_else(|_| json!({})),
                    artifact_name: row.get(18)?,
                    artifact_path: row.get::<_, Option<String>>(19)?.map(PathBuf::from),
                    package_name: row.get(20)?,
                    repo_root: row.get::<_, Option<String>>(21)?.map(PathBuf::from),
                    ecosystem: row.get(22)?,
                    first_seen: row.get(23)?,
                    last_seen: row.get(24)?,
                },
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    fn count(&self, table: &str) -> Result<i64> {
        self.conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .map_err(Into::into)
    }

    pub fn prune_perf_hotspot_findings(
        &self,
        assessed_targets: &[String],
        current_fingerprints: &[String],
    ) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, fingerprint
            FROM findings
            WHERE kind = 'hotspot'
              AND json_extract(details_json, '$.subsystem') = 'perf-hotspot'
              AND COALESCE(json_extract(details_json, '$.profile_target.path'), '') = ?1
            ",
        )?;

        for target_path in assessed_targets {
            let rows = stmt.query_map([target_path], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?;
            let findings = rows.collect::<rusqlite::Result<Vec<_>>>()?;
            for (finding_id, fingerprint) in findings {
                if current_fingerprints.iter().any(|item| item == &fingerprint) {
                    continue;
                }
                if self.finding_has_proposals(finding_id)? {
                    continue;
                }
                self.delete_finding_cascade(finding_id)?;
            }
        }
        Ok(())
    }

    fn finding_has_proposals(&self, finding_id: i64) -> Result<bool> {
        self.conn
            .query_row(
                "
                SELECT EXISTS(
                    SELECT 1
                    FROM opportunities o
                    JOIN proposals p ON p.opportunity_id = o.id
                    WHERE o.finding_id = ?1
                )
                ",
                [finding_id],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    pub fn prune_runaway_investigation_findings(
        &self,
        assessed_source_fingerprints: &[String],
        current_fingerprints: &[String],
    ) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, fingerprint
            FROM findings
            WHERE kind = 'investigation'
              AND json_extract(details_json, '$.subsystem') = 'runaway-process'
              AND COALESCE(json_extract(details_json, '$.shared_opportunity'), 0) != 1
              AND COALESCE(
                    json_extract(details_json, '$.source_profile_fingerprint'),
                    json_extract(details_json, '$.source_hotspot_fingerprint'),
                    ''
                  ) = ?1
            ",
        )?;

        for source_fingerprint in assessed_source_fingerprints {
            let rows = stmt.query_map([source_fingerprint], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?;
            let findings = rows.collect::<rusqlite::Result<Vec<_>>>()?;
            for (finding_id, fingerprint) in findings {
                if current_fingerprints.iter().any(|item| item == &fingerprint) {
                    continue;
                }
                self.delete_finding_cascade(finding_id)?;
            }
        }
        Ok(())
    }

    /// Drop dbus-wedge findings (live or journal-only) that this cycle did not
    /// re-observe AND that were last seen before `not_seen_since`. A wedge that
    /// has cleared (the client was restarted) is the incident the finding
    /// exists to report, so it must outlive the wedge by a retention window.
    pub fn prune_dbus_wedge_findings(
        &self,
        current_fingerprints: &[String],
        not_seen_since: &str,
    ) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, fingerprint
            FROM findings
            WHERE kind = 'investigation'
              AND json_extract(details_json, '$.subsystem') = 'dbus-wedge'
              AND last_seen < ?1
            ",
        )?;
        let rows = stmt.query_map([not_seen_since], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        let findings = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        for (finding_id, fingerprint) in findings {
            if current_fingerprints.iter().any(|item| item == &fingerprint) {
                continue;
            }
            self.delete_finding_cascade(finding_id)?;
        }
        Ok(())
    }

    pub fn finding_exists_by_fingerprint(&self, fingerprint: &str) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM findings WHERE fingerprint = ?1",
                [fingerprint],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub fn prune_stuck_process_investigation_findings(
        &self,
        assessed_source_fingerprints: &[String],
        current_fingerprints: &[String],
    ) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "
            SELECT id, fingerprint
            FROM findings
            WHERE kind = 'investigation'
              AND json_extract(details_json, '$.subsystem') = 'stuck-process'
              AND COALESCE(json_extract(details_json, '$.source_process_fingerprint'), '') = ?1
            ",
        )?;

        for source_fingerprint in assessed_source_fingerprints {
            let rows = stmt.query_map([source_fingerprint], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?;
            let findings = rows.collect::<rusqlite::Result<Vec<_>>>()?;
            for (finding_id, fingerprint) in findings {
                if current_fingerprints.iter().any(|item| item == &fingerprint) {
                    continue;
                }
                self.delete_finding_cascade(finding_id)?;
            }
        }
        Ok(())
    }
}

fn score_for(
    kind: &str,
    severity: &str,
    has_repo: bool,
    has_ecosystem: bool,
    details: &Value,
) -> i64 {
    let base = match kind {
        "crash" => 90,
        "investigation" => 82,
        "hotspot" => 75,
        "warning" => 60,
        "complaint" => 50,
        "repo" => 35,
        _ => 25,
    };
    let severity_boost = match severity {
        "critical" => 10,
        "high" => 8,
        "medium" => 4,
        "low" => 1,
        _ => 0,
    };
    let detail_boost = match kind {
        "investigation" => match details.get("subsystem").and_then(Value::as_str) {
            Some("stuck-process") => 20,
            Some("desktop-graphics-session") => 20,
            Some("desktop-resume") => 19,
            Some("oom-kill") => 18,
            Some("runaway-process") => 16,
            _ => 12,
        },
        _ => 0,
    };
    base + severity_boost + detail_boost + i64::from(has_repo) * 5 + i64::from(has_ecosystem) * 3
}

fn map_opportunity_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OpportunityRecord> {
    Ok(OpportunityRecord {
        id: row.get(0)?,
        finding_id: row.get(1)?,
        kind: row.get(2)?,
        title: row.get(3)?,
        score: row.get(4)?,
        state: row.get(5)?,
        summary: row.get(6)?,
        evidence: serde_json::from_str(&row.get::<_, String>(7)?).unwrap_or_else(|_| json!({})),
        repo_root: row.get::<_, Option<String>>(8)?.map(PathBuf::from),
        ecosystem: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

fn collect_perf_data_values(value: &Value, out: &mut Vec<PathBuf>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                match (key.as_str(), child) {
                    ("perf_data", Value::String(path)) => out.push(PathBuf::from(path)),
                    _ => collect_perf_data_values(child, out),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_perf_data_values(item, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{BUSY_TIMEOUT, Connection, Duration, Store};
    use crate::models::{FindingInput, ObservedArtifact};
    use serde_json::json;
    use std::path::{Path, PathBuf};
    use tempfile::tempdir;

    #[test]
    fn a_write_waits_for_the_other_process_instead_of_failing() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("fixer.sqlite");
        let store = Store::open(&path).unwrap();

        // rusqlite would leave five seconds here. That is shorter than a
        // collection cycle, and the daemon treated the resulting SQLITE_BUSY
        // as fatal, so the CLI writing at the wrong moment took the service
        // down twenty-three times in one day.
        let configured: i64 = store
            .conn
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();
        assert_eq!(configured, BUSY_TIMEOUT.as_millis() as i64);

        // And the wait really is a wait: a write issued while the other
        // process holds the lock lands once that process lets go.
        let blocker = Connection::open(&path).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            blocker.execute_batch("COMMIT").unwrap();
        });

        store
            .record_finding(&FindingInput {
                kind: "warning".to_string(),
                title: "Written while the other process held the lock".to_string(),
                severity: "low".to_string(),
                fingerprint: "contended".to_string(),
                summary: "contended write".to_string(),
                details: json!({}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();

        release.join().unwrap();
        assert_eq!(store.status().unwrap().findings, 1);
    }

    #[test]
    fn records_findings_and_opportunities() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        store
            .record_finding(&FindingInput {
                kind: "warning".to_string(),
                title: "Example warning".to_string(),
                severity: "medium".to_string(),
                fingerprint: "abc".to_string(),
                summary: "warning summary".to_string(),
                details: json!({"line": "warning: test"}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let status = store.status().unwrap();
        assert_eq!(status.findings, 1);
        assert_eq!(status.opportunities, 1);
    }

    #[test]
    fn live_perf_paths_follow_unfinished_proposals_and_local_state() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let mut opportunity_for = |tag: &str, perf: &str| {
            let finding_id = store
                .record_finding(&FindingInput {
                    kind: "hotspot".to_string(),
                    title: format!("hotspot {tag}"),
                    severity: "medium".to_string(),
                    fingerprint: format!("fp-{tag}"),
                    summary: "summary".to_string(),
                    details: json!({"perf_data": perf}),
                    artifact: None,
                    repo_root: None,
                    ecosystem: None,
                })
                .unwrap();
            store.get_opportunity_by_finding(finding_id).unwrap().id
        };
        let running = opportunity_for("running", "/p/running.data");
        let ready = opportunity_for("ready", "/p/ready.data");
        let failed = opportunity_for("failed", "/p/failed.data");
        let _unrelated = opportunity_for("none", "/p/none.data");
        store
            .create_proposal(running, "codex", "running", Path::new("/b/1"), None)
            .unwrap();
        store
            .create_proposal(ready, "codex", "ready", Path::new("/b/2"), None)
            .unwrap();
        store
            .create_proposal(failed, "codex", "failed", Path::new("/b/3"), None)
            .unwrap();
        store
            .set_local_state(
                "checkpoint",
                &json!({"profile": {"perf_data": "/p/ckpt.data"}}),
            )
            .unwrap();

        let live = store.list_live_perf_data_paths().unwrap();

        assert_eq!(
            live,
            vec![
                PathBuf::from("/p/ckpt.data"),
                PathBuf::from("/p/ready.data"),
                PathBuf::from("/p/running.data"),
            ]
        );
    }

    #[test]
    fn delete_finding_cascade_removes_synced_links_and_publications() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "hotspot".to_string(),
                title: "Example hotspot".to_string(),
                severity: "medium".to_string(),
                fingerprint: "hotspot-1".to_string(),
                summary: "hotspot summary".to_string(),
                details: json!({"subsystem": "perf-hotspot"}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();
        let now = "2026-04-30T00:00:00Z";
        store
            .conn
            .execute(
                "
                INSERT INTO proposals
                    (opportunity_id, engine, state, bundle_path, output_path, created_at, updated_at)
                VALUES (?1, 'codex', 'ready', '/tmp/bundle', NULL, ?2, ?2)
                ",
                rusqlite::params![opportunity.id, now],
            )
            .unwrap();
        let proposal_id = store.conn.last_insert_rowid();
        store
            .conn
            .execute(
                "
                INSERT INTO proposal_publications
                    (proposal_id, remote_issue_id, published_session_hash, published_at, updated_at)
                VALUES (?1, 'remote-issue', 'hash', ?2, ?2)
                ",
                rusqlite::params![proposal_id, now],
            )
            .unwrap();
        store
            .conn
            .execute(
                "
                INSERT INTO synced_issue_links
                    (local_opportunity_id, remote_issue_id, updated_at)
                VALUES (?1, 'remote-issue', ?2)
                ",
                rusqlite::params![opportunity.id, now],
            )
            .unwrap();

        store.delete_finding_cascade(finding_id).unwrap();

        assert_eq!(store.count("proposal_publications").unwrap(), 0);
        assert_eq!(store.count("proposals").unwrap(), 0);
        assert_eq!(store.count("synced_issue_links").unwrap(), 0);
        assert_eq!(store.count("opportunities").unwrap(), 0);
        assert_eq!(store.count("findings").unwrap(), 0);
    }

    #[test]
    fn perf_hotspot_prune_preserves_findings_with_running_proposals() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let target_path = "/tmp/profiled-worker";
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "hotspot".to_string(),
                title: "Example hotspot".to_string(),
                severity: "medium".to_string(),
                fingerprint: "stale-hotspot".to_string(),
                summary: "hotspot summary".to_string(),
                details: json!({
                    "subsystem": "perf-hotspot",
                    "profile_target": {
                        "path": target_path
                    }
                }),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();
        store
            .create_proposal(
                opportunity.id,
                "codex",
                "running",
                &PathBuf::from("/tmp/running-proposal"),
                None,
            )
            .unwrap();

        store
            .prune_perf_hotspot_findings(&[target_path.to_string()], &[])
            .unwrap();

        assert_eq!(store.count("findings").unwrap(), 1);
        assert_eq!(store.count("opportunities").unwrap(), 1);
        assert_eq!(store.count("proposals").unwrap(), 1);
    }

    #[test]
    fn update_proposal_state_preserves_existing_row() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "hotspot".to_string(),
                title: "Example hotspot".to_string(),
                severity: "medium".to_string(),
                fingerprint: "hotspot-update-proposal".to_string(),
                summary: "hotspot summary".to_string(),
                details: json!({"subsystem": "perf-hotspot"}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();
        let proposal = store
            .create_proposal(
                opportunity.id,
                "codex",
                "running",
                &PathBuf::from("/tmp/proposal-bundle"),
                None,
            )
            .unwrap();

        let updated = store
            .update_proposal_state(
                proposal.id,
                "failed",
                Some(&PathBuf::from("/tmp/proposal-bundle/codex-output.txt")),
            )
            .unwrap();

        assert_eq!(updated.id, proposal.id);
        assert_eq!(updated.state, "failed");
        assert_eq!(store.count("proposals").unwrap(), 1);
        assert_eq!(
            updated.output_path.as_deref(),
            Some(Path::new("/tmp/proposal-bundle/codex-output.txt"))
        );
    }

    #[test]
    fn unpublished_ready_proposal_bundle_paths_skip_published_bundles() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "hotspot".to_string(),
                title: "Example hotspot".to_string(),
                severity: "medium".to_string(),
                fingerprint: "hotspot-2".to_string(),
                summary: "hotspot summary".to_string(),
                details: json!({"subsystem": "perf-hotspot"}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();
        let unpublished = store
            .create_proposal(
                opportunity.id,
                "codex",
                "ready",
                &PathBuf::from("/tmp/unpublished"),
                None,
            )
            .unwrap();
        let published = store
            .create_proposal(
                opportunity.id,
                "codex",
                "ready",
                &PathBuf::from("/tmp/published"),
                None,
            )
            .unwrap();
        store
            .mark_proposal_published(published.id, "remote-issue", "hash")
            .unwrap();

        let paths = store
            .list_unpublished_ready_proposal_bundle_paths()
            .unwrap();

        assert_eq!(paths, vec![unpublished.bundle_path]);
    }

    #[test]
    fn latest_unpublished_ready_codex_proposals_skip_stale_and_published_rows() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let first_finding_id = store
            .record_finding(&FindingInput {
                kind: "hotspot".to_string(),
                title: "First hotspot".to_string(),
                severity: "medium".to_string(),
                fingerprint: "harvest-hotspot-1".to_string(),
                summary: "first hotspot summary".to_string(),
                details: json!({"subsystem": "perf-hotspot"}),
                artifact: None,
                repo_root: Some(PathBuf::from("/repo/one")),
                ecosystem: Some("c".to_string()),
            })
            .unwrap();
        let second_finding_id = store
            .record_finding(&FindingInput {
                kind: "crash".to_string(),
                title: "Second crash".to_string(),
                severity: "high".to_string(),
                fingerprint: "harvest-crash-2".to_string(),
                summary: "second crash summary".to_string(),
                details: json!({"subsystem": "crash"}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let first = store.get_opportunity_by_finding(first_finding_id).unwrap();
        let second = store.get_opportunity_by_finding(second_finding_id).unwrap();
        store
            .create_proposal(
                first.id,
                "codex",
                "ready",
                &PathBuf::from("/tmp/stale-ready"),
                None,
            )
            .unwrap();
        let latest = store
            .create_proposal(
                first.id,
                "codex",
                "ready",
                &PathBuf::from("/tmp/latest-ready"),
                None,
            )
            .unwrap();
        let published = store
            .create_proposal(
                second.id,
                "codex",
                "ready",
                &PathBuf::from("/tmp/published-ready"),
                None,
            )
            .unwrap();
        store
            .create_proposal(
                second.id,
                "deterministic",
                "ready",
                &PathBuf::from("/tmp/process-report"),
                None,
            )
            .unwrap();
        store
            .mark_proposal_published(published.id, "remote-issue", "hash")
            .unwrap();

        let proposals = store.list_latest_ready_codex_proposals(10, true).unwrap();

        assert_eq!(proposals.len(), 1);
        assert_eq!(proposals[0].0.id, latest.id);
        assert_eq!(proposals[0].1.id, first.id);
        assert_eq!(proposals[0].2, None);
        assert_eq!(
            proposals[0].1.repo_root.as_deref(),
            Some(Path::new("/repo/one"))
        );
        assert_eq!(proposals[0].1.ecosystem.as_deref(), Some("c"));

        let proposals = store.list_latest_ready_codex_proposals(10, false).unwrap();

        assert_eq!(proposals.len(), 2);
        assert_eq!(proposals[0].0.id, published.id);
        assert_eq!(proposals[0].2.as_deref(), Some("remote-issue"));
        assert_eq!(proposals[1].0.id, latest.id);
    }

    #[test]
    fn can_update_opportunity_state() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let finding_id = store
            .record_finding(&FindingInput {
                kind: "complaint".to_string(),
                title: "User complaint".to_string(),
                severity: "medium".to_string(),
                fingerprint: "complaint-1".to_string(),
                summary: "App feels broken".to_string(),
                details: json!({"subsystem": "user-complaint"}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let opportunity = store.get_opportunity_by_finding(finding_id).unwrap();
        store
            .set_opportunity_state(opportunity.id, "local-only")
            .unwrap();
        let updated = store.get_opportunity(opportunity.id).unwrap();
        assert_eq!(updated.state, "local-only");
    }

    #[test]
    fn lists_opportunities_with_limit_and_state_count() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let mut local_only_id = None;
        for index in 0..3 {
            let finding_id = store
                .record_finding(&FindingInput {
                    kind: "warning".to_string(),
                    title: format!("Warning {index}"),
                    severity: "medium".to_string(),
                    fingerprint: format!("warning-{index}"),
                    summary: "warning summary".to_string(),
                    details: json!({"line": format!("warning: test {index}")}),
                    artifact: None,
                    repo_root: None,
                    ecosystem: None,
                })
                .unwrap();
            if index == 2 {
                local_only_id = Some(store.get_opportunity_by_finding(finding_id).unwrap().id);
            }
        }
        store
            .set_opportunity_state(local_only_id.unwrap(), "local-only")
            .unwrap();

        assert_eq!(store.count_opportunities(None).unwrap(), 3);
        assert_eq!(
            store
                .list_opportunities_limited(None, Some(2))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(store.count_opportunities(Some("local-only")).unwrap(), 1);

        let local_only = store
            .list_opportunities_limited(Some("local-only"), Some(10))
            .unwrap();
        assert_eq!(local_only.len(), 1);
        assert_eq!(local_only[0].state, "local-only");
    }

    #[test]
    fn prunes_duplicate_kernel_warning_findings_by_stable_identity() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        for (index, timestamp) in ["03:31:13", "03:31:40", "03:31:49"].iter().enumerate() {
            store
                .record_finding(&FindingInput {
                    kind: "warning".to_string(),
                    title: "Kernel warning".to_string(),
                    severity: "medium".to_string(),
                    fingerprint: format!("old-kernel-warning-{index}"),
                    summary: format!("May 01 {timestamp} nucat kernel: VFS: Mount too revealing"),
                    details: json!({
                        "line": format!(
                            "May 01 {timestamp} nucat kernel: VFS: Mount too revealing"
                        ),
                    }),
                    artifact: None,
                    repo_root: None,
                    ecosystem: None,
                })
                .unwrap();
        }

        let pruned = store
            .prune_duplicate_kernel_warning_findings(|line| {
                line.split_once(" kernel: ")
                    .map(|(_, message)| message)
                    .unwrap_or(line)
                    .to_string()
            })
            .unwrap();

        assert_eq!(pruned, 2);
        assert_eq!(store.count("findings").unwrap(), 1);
        assert_eq!(store.count("opportunities").unwrap(), 1);
    }

    #[test]
    fn prunes_low_signal_kernel_register_dump_findings() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        for (fingerprint, summary) in [
            (
                "register-rip",
                "сак 29 23:54:45 nucat kernel: RIP: 0033:0x7fbe387eee62",
            ),
            (
                "trace-code",
                "кра 05 22:52:25 nucat kernel: Code: 88 4c 8b 45 80 <0f> 85 ce fe ff ff",
            ),
            (
                "trace-frame",
                "кра 05 22:35:35 nucat kernel:  ? do_syscall_64+0xbe/0x600",
            ),
            (
                "callbacks-suppressed",
                "кра 23 05:42:11 nucat kernel: set_capacity_and_notify: 33 callbacks suppressed",
            ),
            (
                "kernel-real",
                "May 01 03:36:28 nucat kernel: VFS: Mount too revealing",
            ),
        ] {
            store
                .record_finding(&FindingInput {
                    kind: "warning".to_string(),
                    title: "Kernel warning".to_string(),
                    severity: "medium".to_string(),
                    fingerprint: fingerprint.to_string(),
                    summary: summary.to_string(),
                    details: json!({"line": summary}),
                    artifact: None,
                    repo_root: None,
                    ecosystem: None,
                })
                .unwrap();
        }

        store.prune_low_signal_kernel_warning_findings().unwrap();

        assert_eq!(store.count("findings").unwrap(), 1);
        assert_eq!(store.count("opportunities").unwrap(), 1);
        let remaining = store
            .list_opportunities_limited(None, Some(10))
            .unwrap()
            .remove(0);
        assert_eq!(
            remaining.summary,
            "May 01 03:36:28 nucat kernel: VFS: Mount too revealing"
        );
    }

    #[test]
    fn prunes_duplicate_apparmor_warning_findings_by_stable_identity() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        for (index, pid) in ["4232", "213534", "1485986"].iter().enumerate() {
            store
                .record_finding(&FindingInput {
                    kind: "warning".to_string(),
                    title: "AppArmor denial in snap.telegram-desktop.telegram-desktop".to_string(),
                    severity: "medium".to_string(),
                    fingerprint: format!("old-apparmor-warning-{index}"),
                    summary: format!(
                        "AppArmor denied snap.telegram-desktop.telegram-desktop via snapctl: open /proc/{pid}/mountinfo"
                    ),
                    details: json!({
                        "subsystem": "apparmor",
                        "profile": "snap.telegram-desktop.telegram-desktop",
                        "comm": "snapctl",
                        "operation": "open",
                        "class": "file",
                        "name": format!("/proc/{pid}/mountinfo"),
                        "requested": "r",
                        "denied": "r",
                    }),
                    artifact: None,
                    repo_root: None,
                    ecosystem: None,
                })
                .unwrap();
        }

        let pruned = store
            .prune_duplicate_apparmor_warning_findings(|details, summary| {
                let stable_name = details
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .map(|name| {
                        if name.starts_with("/proc/") && name.ends_with("/mountinfo") {
                            "/proc/<pid>/mountinfo"
                        } else {
                            name
                        }
                    })
                    .unwrap_or(summary);
                format!(
                    "{}:{}:{}",
                    details
                        .get("profile")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default(),
                    details
                        .get("comm")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default(),
                    stable_name
                )
            })
            .unwrap();

        assert_eq!(pruned, 2);
        assert_eq!(store.count("findings").unwrap(), 1);
        assert_eq!(store.count("opportunities").unwrap(), 1);
    }

    #[test]
    fn lists_popular_binary_profiles_from_artifacts() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        store
            .upsert_artifact(&ObservedArtifact {
                kind: "binary".to_string(),
                name: "firefox".to_string(),
                path: Some(PathBuf::from("/usr/bin/firefox")),
                package_name: Some("firefox".to_string()),
                repo_root: None,
                ecosystem: None,
                metadata: json!({
                    "source": "proc",
                    "process_count": 9,
                    "total_cpu_percent": 4.0,
                    "max_cpu_percent": 4.0,
                }),
            })
            .unwrap();
        store
            .upsert_artifact(&ObservedArtifact {
                kind: "binary".to_string(),
                name: "bash".to_string(),
                path: Some(PathBuf::from("/usr/bin/bash")),
                package_name: Some("bash".to_string()),
                repo_root: None,
                ecosystem: None,
                metadata: json!({
                    "source": "proc",
                    "process_count": 2,
                    "total_cpu_percent": 12.5,
                    "max_cpu_percent": 11.0,
                }),
            })
            .unwrap();

        let profiles = store.list_popular_binary_profiles(1).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "bash");
        assert_eq!(profiles[0].package_name.as_deref(), Some("bash"));
        assert_eq!(profiles[0].process_count, 2);
        assert_eq!(profiles[0].total_cpu_percent, 12.5);
    }

    #[test]
    fn popular_binary_profiles_ignore_perf_artifacts() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        store
            .upsert_artifact(&ObservedArtifact {
                kind: "binary".to_string(),
                name: "libc.so.6".to_string(),
                path: Some(PathBuf::from("/usr/lib/x86_64-linux-gnu/libc.so.6")),
                package_name: Some("libc6".to_string()),
                repo_root: None,
                ecosystem: None,
                metadata: json!({
                    "source": "perf",
                    "process_count": 40,
                    "total_cpu_percent": 150.0,
                    "max_cpu_percent": 120.0,
                }),
            })
            .unwrap();
        store
            .upsert_artifact(&ObservedArtifact {
                kind: "binary".to_string(),
                name: "kdeconnectd".to_string(),
                path: Some(PathBuf::from("/usr/bin/kdeconnectd")),
                package_name: Some("kdeconnect".to_string()),
                repo_root: None,
                ecosystem: None,
                metadata: json!({
                    "source": "proc",
                    "process_count": 1,
                    "total_cpu_percent": 18.5,
                    "max_cpu_percent": 18.5,
                }),
            })
            .unwrap();

        let profiles = store.list_popular_binary_profiles(5).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "kdeconnectd");
    }

    #[test]
    fn prunes_proc_binary_artifacts_that_are_no_longer_current() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let live_path = PathBuf::from("/usr/bin/kdeconnectd");
        let stale_path = PathBuf::from("/usr/bin/old-hot-process");
        for path in [live_path.clone(), stale_path.clone()] {
            store
                .upsert_artifact(&ObservedArtifact {
                    kind: "binary".to_string(),
                    name: path
                        .file_name()
                        .and_then(|value| value.to_str())
                        .unwrap()
                        .to_string(),
                    path: Some(path),
                    package_name: None,
                    repo_root: None,
                    ecosystem: None,
                    metadata: json!({
                        "source": "proc",
                        "process_count": 1,
                        "total_cpu_percent": 10.0,
                        "max_cpu_percent": 10.0,
                    }),
                })
                .unwrap();
        }

        store
            .prune_proc_binary_artifacts(std::slice::from_ref(&live_path))
            .unwrap();

        let profiles = store.list_popular_binary_profiles(10).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].path, live_path);
    }

    #[test]
    fn keeps_referenced_stale_proc_artifacts() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite3")).unwrap();
        let stale_path = PathBuf::from("/usr/bin/old-hot-process");
        store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "OOM kill investigation for old-hot-process".to_string(),
                severity: "high".to_string(),
                fingerprint: "oom-old-hot-process".to_string(),
                summary: "old-hot-process was killed by the kernel OOM killer".to_string(),
                details: json!({"subsystem": "oom-kill"}),
                artifact: Some(ObservedArtifact {
                    kind: "binary".to_string(),
                    name: "old-hot-process".to_string(),
                    path: Some(stale_path.clone()),
                    package_name: None,
                    repo_root: None,
                    ecosystem: None,
                    metadata: json!({
                        "source": "proc",
                        "process_count": 1,
                        "total_cpu_percent": 10.0,
                        "max_cpu_percent": 10.0,
                    }),
                }),
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();

        store.prune_proc_binary_artifacts(&[]).unwrap();

        let artifact_count = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM artifacts WHERE path = ?1",
                [stale_path.to_string_lossy().to_string()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        assert_eq!(artifact_count, 1);
    }

    #[test]
    fn investigations_score_above_plain_crashes() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let crash_finding = store
            .record_finding(&FindingInput {
                kind: "crash".to_string(),
                title: "Crash".to_string(),
                severity: "high".to_string(),
                fingerprint: "crash-score".to_string(),
                summary: "crash summary".to_string(),
                details: json!({"signal": "SEGV"}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();
        let investigation_finding = store
            .record_finding(&FindingInput {
                kind: "investigation".to_string(),
                title: "Investigation".to_string(),
                severity: "high".to_string(),
                fingerprint: "investigation-score".to_string(),
                summary: "investigation summary".to_string(),
                details: json!({"subsystem": "runaway-process"}),
                artifact: None,
                repo_root: None,
                ecosystem: None,
            })
            .unwrap();

        let crash = store.get_opportunity_by_finding(crash_finding).unwrap();
        let investigation = store
            .get_opportunity_by_finding(investigation_finding)
            .unwrap();
        assert!(investigation.score > crash.score);
    }

    #[test]
    fn persists_install_identity_and_participation_state() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        let identity = store.ensure_install_identity().unwrap();
        let again = store.ensure_install_identity().unwrap();
        assert_eq!(identity.install_id, again.install_id);

        let state = crate::models::ParticipationState {
            mode: crate::models::ParticipationMode::SubmitterWorker,
            consented_at: Some("2026-03-28T00:00:00Z".to_string()),
            consent_policy_version: Some("2026-03-28".to_string()),
            consent_policy_digest: Some("digest".to_string()),
            opt_out_at: None,
            richer_evidence_allowed: true,
        };
        store.save_participation_state(&state).unwrap();
        let loaded = store.load_participation_state().unwrap().unwrap();
        assert_eq!(
            loaded.mode,
            crate::models::ParticipationMode::SubmitterWorker
        );
        assert!(loaded.richer_evidence_allowed);
    }

    #[test]
    fn prunes_resolved_postgres_collation_findings_for_assessed_clusters() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();

        store
            .record_finding(&FindingInput {
                kind: "warning".to_string(),
                title: "PostgreSQL collation mismatch in app on 18/main".to_string(),
                severity: "high".to_string(),
                fingerprint: "keep-me".to_string(),
                summary: "app mismatch".to_string(),
                details: json!({
                    "subsystem": "postgres-collation",
                    "cluster_version": "18",
                    "cluster_name": "main",
                    "database_name": "app",
                }),
                artifact: None,
                repo_root: None,
                ecosystem: Some("postgres".to_string()),
            })
            .unwrap();

        store
            .record_finding(&FindingInput {
                kind: "warning".to_string(),
                title: "PostgreSQL collation mismatch in olddb on 18/main".to_string(),
                severity: "high".to_string(),
                fingerprint: "drop-me".to_string(),
                summary: "olddb mismatch".to_string(),
                details: json!({
                    "subsystem": "postgres-collation",
                    "cluster_version": "18",
                    "cluster_name": "main",
                    "database_name": "olddb",
                }),
                artifact: None,
                repo_root: None,
                ecosystem: Some("postgres".to_string()),
            })
            .unwrap();

        store
            .prune_postgres_collation_findings(
                &[("18".to_string(), "main".to_string())],
                &["keep-me".to_string()],
            )
            .unwrap();

        let findings = store.list_findings("warning").unwrap();
        let fingerprints = findings
            .iter()
            .map(|finding| finding.fingerprint.as_str())
            .collect::<Vec<_>>();
        assert_eq!(fingerprints, vec!["keep-me"]);
        assert_eq!(store.status().unwrap().opportunities, 1);
    }

    #[test]
    fn prunes_stored_continuation_lines_of_multiline_kernel_messages() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("fixer.sqlite")).unwrap();
        // Shapes of real rows: counter-table rows and task lists stored with no
        // journal prefix, next to the prefixed header that really was a warning.
        for (fingerprint, summary) in [
            ("row-a", "accounting_key_to_wb_slowpath:        0        0        4        24"),
            ("row-b", "data_read:        201424        86360        51840"),
            ("row-c", "ffff8f14005ae820 bch2_btree_key_cache_journal_flush [bcachefs]"),
            (
                "header",
                "Nov 29 22:53:39 host kernel: INFO: task kworker/21:0:1788682 blocked for more than 120 seconds.",
            ),
        ] {
            store
                .record_finding(&FindingInput {
                    kind: "warning".to_string(),
                    title: "Kernel warning".to_string(),
                    severity: "medium".to_string(),
                    fingerprint: fingerprint.to_string(),
                    summary: summary.to_string(),
                    details: json!({"line": summary}),
                    artifact: None,
                    repo_root: None,
                    ecosystem: None,
                })
                .unwrap();
        }
        store.prune_low_signal_kernel_warning_findings().unwrap();
        assert_eq!(store.count("findings").unwrap(), 1);
    }
}
