//! SQLite WAL 7-day behavioral baseline, Learning Mode, and retention pruning.
//!
//! Tables: `baseline_binaries`, `baseline_domains`, `alerts`, `quarantine_vault`,
//! `containment_actions`. Learning Mode lasts [`LEARNING_MODE_DAYS`] and logs
//! anomalies without aggressive auto-blocking, except the ransomware fast-path.

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Duration, Utc};
use common::{
    AlertRecord, ContainmentAction, ContainmentLedgerRecord, ContainmentLedgerStatus,
    QuarantineRecord, LEARNING_MODE_DAYS,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The same alert about the same process is stored once in this time.
const REPEAT_ALERT_MINUTES: i64 = 10;
const META_LEARNING_STARTED: &str = "learning_mode_started_utc";

/// Observed signed/unsigned binary recorded during baseline collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineBinary {
    pub sha256: String,
    pub image_path: String,
    pub image_name: String,
    pub is_signed: bool,
    pub signer_name: Option<String>,
}

/// Fields persisted for one reversible containment action.
#[derive(Debug, Clone)]
pub struct NewContainmentAction<'a> {
    pub action_id: &'a str,
    pub alert_id: Option<i64>,
    pub event_id: &'a str,
    pub action_kind: ContainmentAction,
    pub target_pid: Option<u32>,
    pub target_ip: Option<&'a str>,
    pub target_path: Option<&'a str>,
    pub vault_id: Option<&'a str>,
    pub firewall_rule: Option<&'a str>,
    pub timestamp: DateTime<Utc>,
    pub rollback_handle: &'a str,
}

/// Fields persisted for one guardrail or baseline alert.
#[derive(Debug, Clone)]
pub struct NewAlert<'a> {
    pub event_id: &'a str,
    pub timestamp: DateTime<Utc>,
    pub rule_id: &'a str,
    pub severity: &'a str,
    pub pid: Option<u32>,
    pub image_name: Option<&'a str>,
    pub summary: &'a str,
    pub action_taken: ContainmentAction,
    pub learning_mode: bool,
    pub fast_path_override: bool,
}

/// Result of `PRAGMA wal_checkpoint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalCheckpointReport {
    pub busy: i32,
    pub log_frames: i32,
    pub checkpointed_frames: i32,
}

/// Structured counts from a 7-day baseline retention pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BaselinePruneReport {
    pub binaries_removed: usize,
    pub domains_removed: usize,
}

impl BaselinePruneReport {
    /// Total expired rows deleted across baseline tables.
    pub fn total_removed(self) -> usize {
        self.binaries_removed + self.domains_removed
    }
}

/// SQLite WAL checkpoint modes used by `403Service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalCheckpointMode {
    /// Non-blocking checkpoint that never waits on concurrent readers.
    Passive,
    /// Shutdown checkpoint that also truncates the `-wal` file.
    Truncate,
}

impl WalCheckpointMode {
    fn pragma(self) -> &'static str {
        match self {
            Self::Passive => "PRAGMA wal_checkpoint(PASSIVE)",
            Self::Truncate => "PRAGMA wal_checkpoint(TRUNCATE)",
        }
    }
}

/// Thread-safe SQLite store for the 7-day baseline and alert log.
pub struct BaselineStore {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl BaselineStore {
    /// Opens (or creates) a file-backed database and enables WAL mode.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create baseline directory {}", parent.display())
                })?;
            }
        }
        let conn = Connection::open(&path)
            .with_context(|| format!("failed to open baseline database {}", path.display()))?;
        let store = Self {
            path,
            conn: Mutex::new(conn),
        };
        store.initialize()?;
        Ok(store)
    }

    /// In-memory store for unit tests that do not need WAL persistence.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("failed to open in-memory baseline")?;
        let store = Self {
            path: PathBuf::from(":memory:"),
            conn: Mutex::new(conn),
        };
        store.initialize()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn initialize(&self) -> Result<()> {
        let conn = self.lock()?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .context("failed to enable SQLite WAL mode")?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .context("failed to set SQLite synchronous=NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .context("failed to enable SQLite foreign keys")?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS baseline_binaries (
                sha256 TEXT PRIMARY KEY,
                image_path TEXT NOT NULL,
                image_name TEXT NOT NULL,
                is_signed INTEGER NOT NULL,
                signer_name TEXT,
                first_seen_utc TEXT NOT NULL,
                last_seen_utc TEXT NOT NULL,
                seen_count INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS baseline_domains (
                domain TEXT PRIMARY KEY,
                first_seen_utc TEXT NOT NULL,
                last_seen_utc TEXT NOT NULL,
                seen_count INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                pid INTEGER,
                image_name TEXT,
                summary TEXT NOT NULL,
                action_taken TEXT NOT NULL,
                learning_mode INTEGER NOT NULL,
                fast_path_override INTEGER NOT NULL DEFAULT 0,
                tier1_json TEXT
            );
            CREATE TABLE IF NOT EXISTS quarantine_vault (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL,
                vault_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                quarantined_at_utc TEXT NOT NULL,
                restored INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS containment_actions (
                action_id TEXT PRIMARY KEY,
                alert_id INTEGER,
                event_id TEXT NOT NULL,
                action_kind TEXT NOT NULL,
                target_pid INTEGER,
                target_ip TEXT,
                target_path TEXT,
                vault_id TEXT,
                firewall_rule TEXT,
                timestamp_utc TEXT NOT NULL,
                status TEXT NOT NULL,
                rollback_at_utc TEXT,
                rollback_error TEXT,
                rollback_handle TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_baseline_binaries_last_seen
                ON baseline_binaries(last_seen_utc);
            CREATE INDEX IF NOT EXISTS idx_baseline_domains_last_seen
                ON baseline_domains(last_seen_utc);
            CREATE INDEX IF NOT EXISTS idx_alerts_repeat
                ON alerts(pid, rule_id, timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
                ON alerts(timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_containment_actions_timestamp
                ON containment_actions(timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_containment_actions_status
                ON containment_actions(status);
            "#,
        )
        .context("failed to create baseline schema")?;
        // Keep pre-upgrade evidence intact. Legacy alerts have no recorded score.
        if !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('alerts') WHERE name='tier1_json')",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            conn.execute("ALTER TABLE alerts ADD COLUMN tier1_json TEXT", [])?;
        }
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow!("baseline database lock poisoned"))
    }

    /// Returns the active SQLite journal mode (`wal` for file-backed stores).
    pub fn journal_mode(&self) -> Result<String> {
        let conn = self.lock()?;
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .context("failed to read PRAGMA journal_mode")?;
        Ok(mode)
    }

    /// Confirms WAL mode. In-memory databases report `memory` and skip this check.
    pub fn verify_wal_mode(&self) -> Result<()> {
        if self.path.as_os_str() == ":memory:" {
            return Ok(());
        }
        let mode = self.journal_mode()?;
        if mode.eq_ignore_ascii_case("wal") {
            Ok(())
        } else {
            Err(anyhow!("expected SQLite WAL mode, found {mode}"))
        }
    }

    /// Starts Learning Mode at `now` if it has not already been recorded.
    pub fn ensure_learning_mode_started(&self, now: DateTime<Utc>) -> Result<DateTime<Utc>> {
        if let Some(started) = self.learning_mode_started_at()? {
            return Ok(started);
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO meta(key, value) VALUES (?1, ?2)",
            params![META_LEARNING_STARTED, now.to_rfc3339()],
        )
        .context("failed to persist Learning Mode start")?;
        Ok(now)
    }

    pub fn learning_mode_started_at(&self) -> Result<Option<DateTime<Utc>>> {
        let conn = self.lock()?;
        let value: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![META_LEARNING_STARTED],
                |row| row.get(0),
            )
            .optional()
            .context("failed to read Learning Mode start")?;
        match value {
            Some(raw) => Ok(Some(parse_utc(&raw)?)),
            None => Ok(None),
        }
    }

    /// True while Learning Mode is active at `now`.
    pub fn is_learning_mode(&self, now: DateTime<Utc>) -> Result<bool> {
        Ok(self.learning_remaining_secs(now)? > 0)
    }

    /// Seconds remaining in Learning Mode, or 0 when enforcement is active.
    pub fn learning_remaining_secs(&self, now: DateTime<Utc>) -> Result<u64> {
        let Some(started) = self.learning_mode_started_at()? else {
            return Ok(Duration::days(LEARNING_MODE_DAYS).num_seconds() as u64);
        };
        let ends = started + Duration::days(LEARNING_MODE_DAYS);
        if now >= ends {
            Ok(0)
        } else {
            Ok((ends - now).num_seconds().max(0) as u64)
        }
    }

    pub fn observe_binary(&self, binary: &BaselineBinary, now: DateTime<Utc>) -> Result<()> {
        let conn = self.lock()?;
        let ts = now.to_rfc3339();
        conn.execute(
            r#"
            INSERT INTO baseline_binaries(
                sha256, image_path, image_name, is_signed, signer_name,
                first_seen_utc, last_seen_utc, seen_count
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 1)
            ON CONFLICT(sha256) DO UPDATE SET
                image_path = excluded.image_path,
                image_name = excluded.image_name,
                is_signed = excluded.is_signed,
                signer_name = excluded.signer_name,
                last_seen_utc = excluded.last_seen_utc,
                seen_count = seen_count + 1
            "#,
            params![
                binary.sha256,
                binary.image_path,
                binary.image_name,
                binary.is_signed as i64,
                binary.signer_name,
                ts,
            ],
        )
        .context("failed to upsert baseline binary")?;
        Ok(())
    }

    pub fn observe_domain(&self, domain: &str, now: DateTime<Utc>) -> Result<()> {
        let normalized = domain.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Ok(());
        }
        let conn = self.lock()?;
        let ts = now.to_rfc3339();
        conn.execute(
            r#"
            INSERT INTO baseline_domains(domain, first_seen_utc, last_seen_utc, seen_count)
            VALUES (?1, ?2, ?2, 1)
            ON CONFLICT(domain) DO UPDATE SET
                last_seen_utc = excluded.last_seen_utc,
                seen_count = seen_count + 1
            "#,
            params![normalized, ts],
        )
        .context("failed to upsert baseline domain")?;
        Ok(())
    }

    pub fn binary_seen(&self, sha256: &str) -> Result<bool> {
        let conn = self.lock()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM baseline_binaries WHERE sha256 = ?1",
                params![sha256],
                |row| row.get(0),
            )
            .optional()
            .context("failed to query baseline binary")?;
        Ok(found.is_some())
    }

    /// When this file was first seen on this PC.
    pub(crate) fn binary_first_seen(&self, sha256: &str) -> Result<Option<String>> {
        self.lock()?
            .query_row(
                "SELECT first_seen_utc FROM baseline_binaries WHERE sha256 = ?1",
                params![sha256],
                |row| row.get(0),
            )
            .optional()
            .context("failed to look up a program file")
    }

    pub(crate) fn domain_first_seen(&self, domain: &str) -> Result<Option<DateTime<Utc>>> {
        let first: Option<String> = self
            .lock()?
            .query_row(
                "SELECT first_seen_utc FROM baseline_domains WHERE domain = ?1",
                params![domain.trim().to_ascii_lowercase()],
                |row| row.get(0),
            )
            .optional()
            .context("failed to look up a web address")?;
        first.as_deref().map(parse_utc).transpose()
    }

    /// Rule ids of the latest alerts about programs with this file name.
    pub(crate) fn alerts_about(&self, image_name: &str, limit: u32) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let mut query = conn.prepare(
            "SELECT rule_id FROM alerts WHERE image_name = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = query.query_map(params![image_name, limit], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn domain_seen(&self, domain: &str) -> Result<bool> {
        let conn = self.lock()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM baseline_domains WHERE domain = ?1",
                params![domain.trim().to_ascii_lowercase()],
                |row| row.get(0),
            )
            .optional()
            .context("failed to query baseline domain")?;
        Ok(found.is_some())
    }

    pub fn insert_alert(&self, alert: NewAlert<'_>) -> Result<i64> {
        self.insert_scored_alert(alert, None)
    }

    pub(crate) fn insert_scored_alert(
        &self,
        alert: NewAlert<'_>,
        score: Option<common::ipc::AlertScore>,
    ) -> Result<i64> {
        let tier1 = score
            .map(|value| serde_json::to_string(&value))
            .transpose()?;
        let conn = self.lock()?;
        conn.execute(
            r#"
            INSERT INTO alerts(
                event_id, timestamp_utc, rule_id, severity, pid, image_name,
                summary, action_taken, learning_mode, fast_path_override, tier1_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
            params![
                alert.event_id,
                alert.timestamp.to_rfc3339(),
                alert.rule_id,
                alert.severity,
                alert.pid.map(|value| value as i64),
                alert.image_name,
                alert.summary,
                action_to_sql(alert.action_taken),
                alert.learning_mode as i64,
                alert.fast_path_override as i64,
                tier1,
            ],
        )
        .context("failed to insert alert")?;
        Ok(conn.last_insert_rowid())
    }

    /// True when this process already has the same alert from the last few
    /// minutes. Rules run again on every file and network event of a program.
    pub(crate) fn already_alerted(
        &self,
        event: &common::TelemetryEvent,
        rule_id: &str,
        summary: &str,
    ) -> Result<bool> {
        // A start is a new process, even when it reuses a PID.
        if event.event_type == common::EventType::ProcessStart {
            return Ok(false);
        }
        let since = event.timestamp_utc - Duration::minutes(REPEAT_ALERT_MINUTES);
        self.lock()?
            .query_row(
                r#"
                SELECT EXISTS(
                    SELECT 1 FROM alerts
                    WHERE pid = ?1 AND rule_id = ?2 AND image_name = ?3 AND summary = ?4
                      AND timestamp_utc BETWEEN ?5 AND ?6
                )
                "#,
                params![
                    event.process.pid as i64,
                    rule_id,
                    event.process.image_name,
                    summary,
                    since.to_rfc3339(),
                    event.timestamp_utc.to_rfc3339(),
                ],
                |row| row.get(0),
            )
            .context("failed to look up earlier alert")
    }

    pub fn list_alerts(&self, limit: u32) -> Result<Vec<AlertRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, event_id, timestamp_utc, rule_id, severity, pid, image_name,
                       summary, action_taken, learning_mode, fast_path_override, tier1_json
                FROM alerts
                ORDER BY id DESC
                LIMIT ?1
                "#,
            )
            .context("failed to prepare alert query")?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, i64>(10)?,
                    row.get::<_, Option<String>>(11)?,
                ))
            })
            .context("failed to query alerts")?;
        let mut alerts = Vec::new();
        for row in rows {
            let (
                id,
                event_id,
                timestamp_utc,
                rule_id,
                severity,
                pid,
                image_name,
                summary,
                action_taken,
                learning_mode,
                fast_path_override,
                tier1,
            ) = row.context("failed to decode alert row")?;
            alerts.push(AlertRecord {
                advisory: None,
                lineage: Vec::new(),
                tier1: tier1
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<common::ipc::AlertScore>(raw).ok())
                    .filter(|score| (0.0..=1.0).contains(&score.value)),
                id,
                event_id,
                timestamp_utc,
                rule_id,
                severity,
                pid: pid.map(|value| value as u32),
                image_name,
                summary,
                action_taken: action_from_sql(&action_taken)?,
                learning_mode: learning_mode != 0,
                fast_path_override: fast_path_override != 0,
            });
        }
        Ok(alerts)
    }

    pub fn alert_count(&self) -> Result<u64> {
        let conn = self.lock()?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM alerts", [], |row| row.get(0))
            .context("failed to count alerts")?;
        Ok(count as u64)
    }

    pub fn insert_quarantine(
        &self,
        original_path: &str,
        vault_path: &str,
        sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<i64> {
        let conn = self.lock()?;
        conn.execute(
            r#"
            INSERT INTO quarantine_vault(
                original_path, vault_path, sha256, quarantined_at_utc, restored
            ) VALUES (?1, ?2, ?3, ?4, 0)
            "#,
            params![original_path, vault_path, sha256, now.to_rfc3339()],
        )
        .context("failed to insert quarantine metadata")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_quarantine(&self) -> Result<Vec<QuarantineRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, original_path, vault_path, sha256, quarantined_at_utc, restored
                FROM quarantine_vault
                ORDER BY id DESC
                "#,
            )
            .context("failed to prepare quarantine query")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(QuarantineRecord {
                    id: row.get(0)?,
                    original_path: row.get(1)?,
                    vault_path: row.get(2)?,
                    sha256: row.get(3)?,
                    quarantined_at_utc: row.get(4)?,
                    restored: row.get::<_, i64>(5)? != 0,
                })
            })
            .context("failed to query quarantine vault")?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row.context("failed to decode quarantine row")?);
        }
        Ok(entries)
    }

    pub fn insert_containment_action(
        &self,
        action: NewContainmentAction<'_>,
    ) -> Result<ContainmentLedgerRecord> {
        let conn = self.lock()?;
        conn.execute(
            r#"
            INSERT INTO containment_actions(
                action_id, alert_id, event_id, action_kind, target_pid, target_ip,
                target_path, vault_id, firewall_rule, timestamp_utc, status,
                rollback_at_utc, rollback_error, rollback_handle
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, NULL, ?12)
            "#,
            params![
                action.action_id,
                action.alert_id,
                action.event_id,
                action_to_sql(action.action_kind),
                action.target_pid.map(|value| value as i64),
                action.target_ip,
                action.target_path,
                action.vault_id,
                action.firewall_rule,
                action.timestamp.to_rfc3339(),
                status_to_sql(ContainmentLedgerStatus::Active),
                action.rollback_handle,
            ],
        )
        .context("failed to insert containment action")?;
        drop(conn);
        self.get_containment_action(action.action_id)?
            .ok_or_else(|| {
                anyhow!(
                    "containment action {} missing after insert",
                    action.action_id
                )
            })
    }

    pub fn get_containment_action(
        &self,
        action_id: &str,
    ) -> Result<Option<ContainmentLedgerRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT action_id, alert_id, event_id, action_kind, target_pid, target_ip,
                       target_path, vault_id, firewall_rule, timestamp_utc, status,
                       rollback_at_utc, rollback_error, rollback_handle
                FROM containment_actions
                WHERE action_id = ?1
                "#,
            )
            .context("failed to prepare containment action lookup")?;
        let mut rows = stmt
            .query(params![action_id])
            .context("failed to query containment action")?;
        match rows.next().context("failed to read containment action")? {
            Some(row) => Ok(Some(decode_containment_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn list_containment_actions(&self, limit: u32) -> Result<Vec<ContainmentLedgerRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT action_id, alert_id, event_id, action_kind, target_pid, target_ip,
                       target_path, vault_id, firewall_rule, timestamp_utc, status,
                       rollback_at_utc, rollback_error, rollback_handle
                FROM containment_actions
                ORDER BY timestamp_utc DESC, action_id DESC
                LIMIT ?1
                "#,
            )
            .context("failed to prepare containment action query")?;
        let mut rows = stmt
            .query(params![limit as i64])
            .context("failed to query containment actions")?;
        let mut actions = Vec::new();
        while let Some(row) = rows.next().context("failed to read containment action")? {
            actions.push(decode_containment_row(row)?);
        }
        Ok(actions)
    }

    pub fn list_active_containment_actions(&self) -> Result<Vec<ContainmentLedgerRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT action_id, alert_id, event_id, action_kind, target_pid, target_ip,
                       target_path, vault_id, firewall_rule, timestamp_utc, status,
                       rollback_at_utc, rollback_error, rollback_handle
                FROM containment_actions
                WHERE status = 'active'
                ORDER BY timestamp_utc ASC, action_id ASC
                "#,
            )
            .context("failed to prepare active containment query")?;
        let mut rows = stmt
            .query([])
            .context("failed to query active containment actions")?;
        let mut actions = Vec::new();
        while let Some(row) = rows.next().context("failed to read containment action")? {
            actions.push(decode_containment_row(row)?);
        }
        Ok(actions)
    }

    pub fn mark_containment_rolled_back(
        &self,
        action_id: &str,
        rolled_back_at: DateTime<Utc>,
    ) -> Result<ContainmentLedgerRecord> {
        let conn = self.lock()?;
        let updated = conn
            .execute(
                r#"
                UPDATE containment_actions
                SET status = ?1, rollback_at_utc = ?2, rollback_error = NULL
                WHERE action_id = ?3 AND status = ?4
                "#,
                params![
                    status_to_sql(ContainmentLedgerStatus::RolledBack),
                    rolled_back_at.to_rfc3339(),
                    action_id,
                    status_to_sql(ContainmentLedgerStatus::Active),
                ],
            )
            .context("failed to mark containment action rolled back")?;
        drop(conn);
        if updated == 0 {
            return Err(anyhow!(
                "containment action {action_id} was not active for rollback"
            ));
        }
        self.get_containment_action(action_id)?
            .ok_or_else(|| anyhow!("containment action {action_id} missing after rollback"))
    }

    pub fn mark_containment_rollback_error(&self, action_id: &str, error: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE containment_actions SET rollback_error = ?1 WHERE action_id = ?2",
            params![error, action_id],
        )
        .context("failed to persist containment rollback error")?;
        Ok(())
    }

    pub fn mark_quarantine_restored(&self, vault_path: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE quarantine_vault SET restored = 1 WHERE vault_path = ?1",
            params![vault_path],
        )
        .context("failed to mark quarantine row restored")?;
        Ok(())
    }

    /// Flushes the SQLite WAL into the main database file.
    ///
    /// Uses `PRAGMA wal_checkpoint(TRUNCATE)` so `sc stop 403Service` and OS
    /// shutdown persist the 7-day baseline before `403d.exe` exits. In-memory
    /// stores return a zero report.
    pub fn checkpoint_wal(&self) -> Result<WalCheckpointReport> {
        self.checkpoint_wal_mode(WalCheckpointMode::Truncate)
    }

    /// Non-blocking WAL checkpoint for periodic maintenance.
    ///
    /// Uses `PRAGMA wal_checkpoint(PASSIVE)` so the `-wal` file stays bounded
    /// without waiting on concurrent IPC readers from `403.exe`. In-memory
    /// stores return a zero report.
    pub fn checkpoint_wal_passive(&self) -> Result<WalCheckpointReport> {
        self.checkpoint_wal_mode(WalCheckpointMode::Passive)
    }

    fn checkpoint_wal_mode(&self, mode: WalCheckpointMode) -> Result<WalCheckpointReport> {
        if self.path.as_os_str() == ":memory:" {
            return Ok(WalCheckpointReport {
                busy: 0,
                log_frames: 0,
                checkpointed_frames: 0,
            });
        }
        let conn = self.lock()?;
        let (busy, log_frames, checkpointed_frames) = conn
            .query_row(mode.pragma(), [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .with_context(|| format!("failed to checkpoint SQLite WAL ({})", mode.pragma()))?;
        Ok(WalCheckpointReport {
            busy,
            log_frames,
            checkpointed_frames,
        })
    }

    /// Clean shutdown helper: checkpoint the WAL and keep the connection usable.
    pub fn clean_shutdown(&self) -> Result<WalCheckpointReport> {
        self.checkpoint_wal()
    }

    /// Deletes baseline binary/domain rows whose last sighting is older than 7 days.
    ///
    /// Returns the total number of removed rows so existing callers stay
    /// source-compatible. Use [`Self::prune_expired_baseline_report`] for
    /// per-table counts.
    pub fn prune_expired_baseline(&self, now: DateTime<Utc>) -> Result<usize> {
        Ok(self.prune_expired_baseline_report(now)?.total_removed())
    }

    /// Same retention pass as [`Self::prune_expired_baseline`], with per-table counts.
    pub fn prune_expired_baseline_report(&self, now: DateTime<Utc>) -> Result<BaselinePruneReport> {
        let cutoff = (now - Duration::days(LEARNING_MODE_DAYS)).to_rfc3339();
        let conn = self.lock()?;
        let binaries_removed = conn
            .execute(
                "DELETE FROM baseline_binaries WHERE last_seen_utc < ?1",
                params![cutoff],
            )
            .context("failed to prune baseline binaries")?;
        let domains_removed = conn
            .execute(
                "DELETE FROM baseline_domains WHERE last_seen_utc < ?1",
                params![cutoff],
            )
            .context("failed to prune baseline domains")?;
        Ok(BaselinePruneReport {
            binaries_removed,
            domains_removed,
        })
    }
}

fn parse_utc(raw: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .with_context(|| format!("invalid RFC3339 timestamp {raw}"))
}

fn action_to_sql(action: ContainmentAction) -> &'static str {
    match action {
        ContainmentAction::LogOnly => "log_only",
        ContainmentAction::PromptUser => "prompt_user",
        ContainmentAction::SuspendProcessTree => "suspend_process_tree",
        ContainmentAction::BlockOutboundIp => "block_outbound_ip",
        ContainmentAction::QuarantineFile => "quarantine_file",
    }
}

fn action_from_sql(raw: &str) -> Result<ContainmentAction> {
    match raw {
        "log_only" => Ok(ContainmentAction::LogOnly),
        "prompt_user" => Ok(ContainmentAction::PromptUser),
        "suspend_process_tree" => Ok(ContainmentAction::SuspendProcessTree),
        "block_outbound_ip" => Ok(ContainmentAction::BlockOutboundIp),
        "quarantine_file" => Ok(ContainmentAction::QuarantineFile),
        other => Err(anyhow!("unknown containment action {other}")),
    }
}

fn status_to_sql(status: ContainmentLedgerStatus) -> &'static str {
    match status {
        ContainmentLedgerStatus::Active => "active",
        ContainmentLedgerStatus::RolledBack => "rolled_back",
    }
}

fn status_from_sql(raw: &str) -> Result<ContainmentLedgerStatus> {
    match raw {
        "active" => Ok(ContainmentLedgerStatus::Active),
        "rolled_back" => Ok(ContainmentLedgerStatus::RolledBack),
        other => Err(anyhow!("unknown containment ledger status {other}")),
    }
}

fn decode_containment_row(row: &rusqlite::Row<'_>) -> Result<ContainmentLedgerRecord> {
    let action_kind: String = row.get(3).context("failed to decode action_kind")?;
    let status: String = row.get(10).context("failed to decode containment status")?;
    Ok(ContainmentLedgerRecord {
        action_id: row.get(0).context("failed to decode action_id")?,
        alert_id: row.get(1).context("failed to decode alert_id")?,
        event_id: row.get(2).context("failed to decode event_id")?,
        action_kind: action_from_sql(&action_kind)?,
        target_pid: row
            .get::<_, Option<i64>>(4)
            .context("failed to decode target_pid")?
            .map(|value| value as u32),
        target_ip: row.get(5).context("failed to decode target_ip")?,
        target_path: row.get(6).context("failed to decode target_path")?,
        vault_id: row.get(7).context("failed to decode vault_id")?,
        firewall_rule: row.get(8).context("failed to decode firewall_rule")?,
        timestamp_utc: row.get(9).context("failed to decode timestamp_utc")?,
        status: status_from_sql(&status)?,
        rollback_at_utc: row.get(11).context("failed to decode rollback_at_utc")?,
        rollback_error: row.get(12).context("failed to decode rollback_error")?,
        rollback_handle: row.get(13).context("failed to decode rollback_handle")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use uuid::Uuid;

    fn t0() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 19, 4, 0, 0).unwrap()
    }

    fn temp_db_path() -> PathBuf {
        std::env::temp_dir().join(format!("403-baseline-{}.sqlite", Uuid::new_v4()))
    }

    fn sample_binary() -> BaselineBinary {
        BaselineBinary {
            sha256: "a".repeat(64),
            image_path: r"C:\Windows\System32\notepad.exe".to_string(),
            image_name: "notepad.exe".to_string(),
            is_signed: true,
            signer_name: Some("Microsoft Windows".to_string()),
        }
    }

    #[test]
    fn file_backed_store_enables_and_verifies_wal() {
        let path = temp_db_path();
        let store = BaselineStore::open(&path).unwrap();
        store.verify_wal_mode().unwrap();
        assert_eq!(store.journal_mode().unwrap().to_ascii_lowercase(), "wal");
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn schema_contains_required_tables() {
        let store = BaselineStore::open_in_memory().unwrap();
        let conn = store.lock().unwrap();
        for table in [
            "baseline_binaries",
            "baseline_domains",
            "alerts",
            "quarantine_vault",
            "containment_actions",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing table {table}");
        }
    }

    #[test]
    fn learning_mode_lasts_seven_days() {
        let store = BaselineStore::open_in_memory().unwrap();
        let start = t0();
        store.ensure_learning_mode_started(start).unwrap();
        assert!(store.is_learning_mode(start).unwrap());
        assert!(store.is_learning_mode(start + Duration::days(6)).unwrap());
        assert!(!store.is_learning_mode(start + Duration::days(7)).unwrap());
        assert_eq!(
            store
                .learning_remaining_secs(start + Duration::days(7))
                .unwrap(),
            0
        );
    }

    #[test]
    fn observes_binaries_and_domains() {
        let store = BaselineStore::open_in_memory().unwrap();
        let now = t0();
        store.observe_binary(&sample_binary(), now).unwrap();
        store.observe_domain("Example.TEST", now).unwrap();
        assert!(store.binary_seen(&"a".repeat(64)).unwrap());
        assert!(store.domain_seen("example.test").unwrap());
        assert!(!store.domain_seen("missing.test").unwrap());
    }

    #[test]
    fn prune_removes_baseline_rows_older_than_seven_days() {
        let store = BaselineStore::open_in_memory().unwrap();
        let now = t0();
        store
            .observe_binary(&sample_binary(), now - Duration::days(8))
            .unwrap();
        store
            .observe_domain("stale.test", now - Duration::days(8))
            .unwrap();
        store
            .observe_domain("fresh.test", now - Duration::days(1))
            .unwrap();

        let removed = store.prune_expired_baseline(now).unwrap();
        assert_eq!(removed, 2);
        assert!(!store.binary_seen(&"a".repeat(64)).unwrap());
        assert!(!store.domain_seen("stale.test").unwrap());
        assert!(store.domain_seen("fresh.test").unwrap());
    }

    #[test]
    fn prune_report_counts_binaries_and_domains_separately() {
        let store = BaselineStore::open_in_memory().unwrap();
        let now = t0();
        store
            .observe_binary(&sample_binary(), now - Duration::days(8))
            .unwrap();
        store
            .observe_domain("stale.test", now - Duration::days(8))
            .unwrap();
        store
            .observe_domain("fresh.test", now - Duration::days(1))
            .unwrap();

        let report = store.prune_expired_baseline_report(now).unwrap();
        assert_eq!(
            report,
            BaselinePruneReport {
                binaries_removed: 1,
                domains_removed: 1,
            }
        );
        assert_eq!(report.total_removed(), 2);
        assert!(store.domain_seen("fresh.test").unwrap());
    }

    #[test]
    fn upgrade_preserves_legacy_alerts_without_inventing_scores() {
        let store = BaselineStore::open_in_memory().unwrap();
        store.lock().unwrap().execute_batch(
            "ALTER TABLE alerts DROP COLUMN tier1_json;
             INSERT INTO alerts(event_id, timestamp_utc, rule_id, severity, summary, action_taken, learning_mode)
             VALUES ('legacy', '2026-12-19T00:00:00Z', 'legacy_rule', 'high', 'original evidence', 'log_only', 1);"
        ).unwrap();
        store.initialize().unwrap();
        store.initialize().unwrap();
        let rows = store.list_alerts(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].summary, "original evidence");
        assert!(rows[0].tier1.is_none());
        for invalid in ["corrupt", r#"{"value":2.0,"source":"onnx"}"#] {
            store
                .lock()
                .unwrap()
                .execute("UPDATE alerts SET tier1_json=?1", [invalid])
                .unwrap();
            assert_eq!(store.list_alerts(10).unwrap(), rows);
        }
    }

    #[test]
    fn alerts_and_quarantine_roundtrip() {
        let store = BaselineStore::open_in_memory().unwrap();
        let now = t0();
        let alert_id = store
            .insert_alert(NewAlert {
                event_id: "550e8400-e29b-41d4-a716-446655440000",
                timestamp: now,
                rule_id: "ransomware_fast_path",
                severity: "critical",
                pid: Some(4242),
                image_name: Some("locker.exe"),
                summary: "High-entropy write burst",
                action_taken: ContainmentAction::SuspendProcessTree,
                learning_mode: true,
                fast_path_override: true,
            })
            .unwrap();
        assert_eq!(alert_id, 1);
        let alerts = store.list_alerts(10).unwrap();
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].fast_path_override);
        assert_eq!(
            alerts[0].action_taken,
            ContainmentAction::SuspendProcessTree
        );

        store
            .insert_quarantine(
                r"C:\Users\Public\dropper.exe",
                r"C:\ProgramData\403\Vault\dropper.bin",
                &"b".repeat(64),
                now,
            )
            .unwrap();
        let vault = store.list_quarantine().unwrap();
        assert_eq!(vault.len(), 1);
        assert!(!vault[0].restored);
    }

    #[test]
    fn containment_ledger_roundtrip_and_idempotent_reopen() {
        let path = temp_db_path();
        let store = BaselineStore::open(&path).unwrap();
        let now = t0();
        let inserted = store
            .insert_containment_action(NewContainmentAction {
                action_id: "act-ledger-1",
                alert_id: Some(1),
                event_id: "550e8400-e29b-41d4-a716-446655440000",
                action_kind: ContainmentAction::SuspendProcessTree,
                target_pid: Some(4242),
                target_ip: None,
                target_path: Some(r"C:\Users\Public\locker.exe"),
                vault_id: None,
                firewall_rule: None,
                timestamp: now,
                rollback_handle: r#"{"kind":"suspended","pids":[4242],"root_pid":4242}"#,
            })
            .unwrap();
        assert_eq!(inserted.status, ContainmentLedgerStatus::Active);
        assert_eq!(inserted.target_pid, Some(4242));
        drop(store);

        let reopened = BaselineStore::open(&path).unwrap();
        let listed = reopened.list_containment_actions(10).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].action_id, "act-ledger-1");
        let rolled = reopened
            .mark_containment_rolled_back("act-ledger-1", now + Duration::seconds(5))
            .unwrap();
        assert_eq!(rolled.status, ContainmentLedgerStatus::RolledBack);
        assert!(rolled.rollback_at_utc.is_some());
        assert!(reopened
            .mark_containment_rolled_back("act-ledger-1", now)
            .is_err());

        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn wal_checkpoint_truncate_persists_baseline_across_reopen() {
        let path = temp_db_path();
        let store = BaselineStore::open(&path).unwrap();
        store.verify_wal_mode().unwrap();
        store.observe_binary(&sample_binary(), t0()).unwrap();
        store.observe_domain("wal.test", t0()).unwrap();
        let report = store.clean_shutdown().unwrap();
        assert_eq!(report.busy, 0);
        drop(store);

        let reopened = BaselineStore::open(&path).unwrap();
        assert!(reopened.binary_seen(&"a".repeat(64)).unwrap());
        assert!(reopened.domain_seen("wal.test").unwrap());
        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn in_memory_checkpoint_is_a_zero_report() {
        let store = BaselineStore::open_in_memory().unwrap();
        let zero = WalCheckpointReport {
            busy: 0,
            log_frames: 0,
            checkpointed_frames: 0,
        };
        assert_eq!(store.checkpoint_wal().unwrap(), zero);
        assert_eq!(store.checkpoint_wal_passive().unwrap(), zero);
    }

    #[test]
    fn passive_wal_checkpoint_returns_a_valid_report() {
        let path = temp_db_path();
        let store = BaselineStore::open(&path).unwrap();
        store.verify_wal_mode().unwrap();
        store.observe_binary(&sample_binary(), t0()).unwrap();
        store.observe_domain("passive.test", t0()).unwrap();
        let report = store.checkpoint_wal_passive().unwrap();
        assert!(report.busy == 0 || report.busy == 1);
        assert!(report.log_frames >= 0);
        assert!(report.checkpointed_frames >= 0);
        assert!(store.binary_seen(&"a".repeat(64)).unwrap());
        assert!(store.domain_seen("passive.test").unwrap());
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }
}
