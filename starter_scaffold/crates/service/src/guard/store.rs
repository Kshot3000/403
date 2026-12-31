//! What the AI guard remembers: its settings, cases, learned rules and the
//! program starts that new rules are tested on.
//!
//! Commands can hold private text, so on Windows this file sits in a folder
//! that only the service account can read. It never leaves this PC.

use super::cases::Case;
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use common::guard::{GuardSettings, LearnedRule};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

/// Starts older than this are forgotten, like the rest of the baseline.
const KEEP_STARTS_DAYS: i64 = common::LEARNING_MODE_DAYS;
const KEEP_CLEARED_DAYS: i64 = 30;
const MAX_STARTS: i64 = 20_000;
const MAX_CASES: i64 = 200;

/// One kind of program start seen on this PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Start {
    pub path: String,
    pub parent: String,
    pub command: String,
    pub count: u64,
}

pub(crate) struct GuardStore {
    conn: Connection,
}

impl GuardStore {
    /// Opens the guard's own database in `folder`.
    pub(crate) fn open(folder: &Path) -> Result<Self> {
        std::fs::create_dir_all(folder)
            .with_context(|| format!("failed to create {}", folder.display()))?;
        containment::restrict_to_system(folder)
            .map_err(|err| anyhow::anyhow!("failed to protect {}: {err}", folder.display()))?;
        let conn = Connection::open(folder.join("guard.sqlite"))
            .context("failed to open the guard database")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Self::prepare(conn)
    }

    pub(crate) fn in_memory() -> Result<Self> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK (id = 1), json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS cases (id INTEGER PRIMARY KEY AUTOINCREMENT, json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS rules (id INTEGER PRIMARY KEY AUTOINCREMENT, json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS cleared (fingerprint TEXT PRIMARY KEY, at_utc TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS starts (
                path TEXT NOT NULL,
                parent TEXT NOT NULL,
                command TEXT NOT NULL,
                last_seen_utc TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (path, parent, command)
            );
            CREATE INDEX IF NOT EXISTS idx_starts_last_seen ON starts(last_seen_utc);
            "#,
        )
        .context("failed to create the guard tables")?;
        Ok(Self { conn })
    }

    pub(crate) fn settings(&self) -> Result<GuardSettings> {
        let json: Option<String> = self
            .conn
            .query_row("SELECT json FROM settings WHERE id = 1", [], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(json
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default())
    }

    pub(crate) fn save_settings(&self, settings: GuardSettings) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (id, json) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET json = excluded.json",
            [serde_json::to_string(&settings)?],
        )?;
        Ok(())
    }

    /// Reserves the id of a new case. `save_case` fills it in.
    pub(crate) fn new_case_id(&self) -> Result<u64> {
        self.conn
            .execute("INSERT INTO cases (json) VALUES ('')", [])?;
        Ok(self.conn.last_insert_rowid() as u64)
    }

    pub(crate) fn save_case(&self, case: &Case) -> Result<()> {
        self.conn.execute(
            "UPDATE cases SET json = ?2 WHERE id = ?1",
            params![case.record.id as i64, serde_json::to_string(case)?],
        )?;
        Ok(())
    }

    /// Oldest first. Rows that this version can't read are skipped.
    pub(crate) fn cases(&self) -> Result<Vec<Case>> {
        self.conn.execute(
            "DELETE FROM cases WHERE id <= (SELECT MAX(id) FROM cases) - ?1",
            [MAX_CASES],
        )?;
        let mut query = self.conn.prepare("SELECT json FROM cases ORDER BY id")?;
        let rows = query.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows
            .filter_map(|json| serde_json::from_str(&json.ok()?).ok())
            .collect())
    }

    pub(crate) fn add_rule(&self, mut rule: LearnedRule) -> Result<LearnedRule> {
        self.conn
            .execute("INSERT INTO rules (json) VALUES ('')", [])?;
        rule.id = self.conn.last_insert_rowid() as u64;
        self.save_rule(&rule)?;
        Ok(rule)
    }

    pub(crate) fn save_rule(&self, rule: &LearnedRule) -> Result<()> {
        self.conn.execute(
            "UPDATE rules SET json = ?2 WHERE id = ?1",
            params![rule.id as i64, serde_json::to_string(rule)?],
        )?;
        Ok(())
    }

    pub(crate) fn remove_rule(&self, id: u64) -> Result<()> {
        self.conn
            .execute("DELETE FROM rules WHERE id = ?1", [id as i64])?;
        Ok(())
    }

    pub(crate) fn rules(&self) -> Result<Vec<LearnedRule>> {
        let mut query = self.conn.prepare("SELECT json FROM rules ORDER BY id")?;
        let rows = query.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows
            .filter_map(|json| serde_json::from_str(&json.ok()?).ok())
            .collect())
    }

    /// Remembers that this program or command was found to be harmless.
    pub(crate) fn clear(&self, fingerprint: &str, now: DateTime<Utc>) -> Result<()> {
        self.conn.execute(
            "INSERT INTO cleared (fingerprint, at_utc) VALUES (?1, ?2)
             ON CONFLICT(fingerprint) DO UPDATE SET at_utc = excluded.at_utc",
            params![fingerprint, now.to_rfc3339()],
        )?;
        Ok(())
    }

    pub(crate) fn unclear(&self, fingerprint: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM cleared WHERE fingerprint = ?1", [fingerprint])?;
        Ok(())
    }

    pub(crate) fn is_cleared(&self, fingerprint: &str, now: DateTime<Utc>) -> Result<bool> {
        let since = (now - Duration::days(KEEP_CLEARED_DAYS)).to_rfc3339();
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM cleared WHERE fingerprint = ?1 AND at_utc >= ?2)",
            params![fingerprint, since],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn record_start(
        &self,
        path: &str,
        parent: &str,
        command: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        self.conn
            .prepare_cached(
                "INSERT INTO starts (path, parent, command, last_seen_utc) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(path, parent, command)
                 DO UPDATE SET last_seen_utc = excluded.last_seen_utc, count = count + 1",
            )?
            .execute(params![path, parent, command, now.to_rfc3339()])?;
        Ok(())
    }

    pub(crate) fn starts(&self) -> Result<Vec<Start>> {
        let mut query = self
            .conn
            .prepare("SELECT path, parent, command, count FROM starts")?;
        let rows = query.query_map([], |row| {
            Ok(Start {
                path: row.get(0)?,
                parent: row.get(1)?,
                command: row.get(2)?,
                count: row.get::<_, i64>(3)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn start_count(&self) -> Result<u64> {
        let count: i64 =
            self.conn
                .query_row("SELECT COALESCE(SUM(count), 0) FROM starts", [], |row| {
                    row.get(0)
                })?;
        Ok(count as u64)
    }

    pub(crate) fn prune(&self, now: DateTime<Utc>) -> Result<()> {
        let old = |days| (now - Duration::days(days)).to_rfc3339();
        self.conn.execute(
            "DELETE FROM starts WHERE last_seen_utc < ?1",
            [old(KEEP_STARTS_DAYS)],
        )?;
        self.conn.execute(
            "DELETE FROM starts WHERE rowid IN
             (SELECT rowid FROM starts ORDER BY last_seen_utc DESC LIMIT -1 OFFSET ?1)",
            [MAX_STARTS],
        )?;
        self.conn.execute(
            "DELETE FROM cleared WHERE at_utc < ?1",
            [old(KEEP_CLEARED_DAYS)],
        )?;
        Ok(())
    }

    /// Deletes the recorded commands, when the person turns the guard off.
    pub(crate) fn forget_starts(&self) -> Result<()> {
        self.conn.execute("DELETE FROM starts", [])?;
        Ok(())
    }
}
