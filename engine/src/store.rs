//! SQLite decision audit store and local review copies of denied hook commands.

use crate::classifier_usage::{empty_counts, UsageBackend, UsageMap, BACKENDS, COUNTERS};
use crate::fs_util::private_directory;
use crate::models::{policies, PolicyStatus, Record};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const NOT_RETAINED: &str = "[not retained]";
pub const SCHEMA_VERSION: i32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stats {
    pub total: i64,
    pub allow: i64,
    pub warn: i64,
    pub block: i64,
    pub average_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventsPage {
    pub items: Vec<Value>,
    pub total: i64,
}

#[derive(Debug, Clone)]
pub struct Store {
    pub path: PathBuf,
    pub timeout_secs: f64,
}

impl Store {
    pub fn open(path: impl AsRef<Path>, timeout_secs: f64) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                private_directory(parent).map_err(|e| e.to_string())?;
            }
        }
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "Invalid database path".to_string())?;
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        unsafe {
            libc::fchmod(fd, 0o600);
            libc::close(fd);
        }

        let store = Self { path, timeout_secs };
        let conn = store.connect(None)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| e.to_string())?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| e.to_string())?;
        let init_res = (|| -> Result<(), rusqlite::Error> {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    action TEXT NOT NULL,
                    record TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS command_reviews (
                    event_id TEXT PRIMARY KEY,
                    command TEXT NOT NULL,
                    fingerprint TEXT,
                    approved_until INTEGER,
                    consumed INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS approved_commands
                    ON command_reviews(fingerprint)
                    WHERE consumed=0 AND approved_until IS NOT NULL;
                CREATE INDEX IF NOT EXISTS events_filter
                    ON events(decision, sequence);
                CREATE TABLE IF NOT EXISTS policies (
                    id TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
                );
                CREATE TABLE IF NOT EXISTS classifier_usage (
                    backend TEXT NOT NULL,
                    counter TEXT NOT NULL,
                    count INTEGER NOT NULL CHECK(typeof(count) = 'integer' AND count >= 0),
                    PRIMARY KEY(backend, counter)
                );",
            )?;
            let mut stmt =
                conn.prepare("INSERT OR IGNORE INTO policies(id, enabled) VALUES (?1, 1)")?;
            for p in policies() {
                stmt.execute(params![p.id])?;
            }
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            conn.execute_batch("COMMIT")?;
            Ok(())
        })();
        if let Err(err) = init_res {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(err.to_string());
        }
        Ok(store)
    }

    pub fn connect(&self, timeout_override: Option<f64>) -> Result<Connection, String> {
        let conn = Connection::open(&self.path).map_err(|e| e.to_string())?;
        let secs = timeout_override.unwrap_or(self.timeout_secs).max(0.0);
        conn.busy_timeout(Duration::from_secs_f64(secs))
            .map_err(|e| e.to_string())?;
        conn.pragma_update(None, "secure_delete", "ON")
            .map_err(|e| e.to_string())?;
        Ok(conn)
    }

    pub fn classifier_usage(&self) -> Result<UsageMap, String> {
        let mut counts = empty_counts();
        let conn = self.connect(Some(0.1))?;
        let mut stmt = conn
            .prepare("SELECT backend, counter, count FROM classifier_usage")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let backend: String = row.get(0)?;
                let counter: String = row.get(1)?;
                let count: i64 = row.get(2)?;
                Ok((backend, counter, count))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (backend, counter, count) = row.map_err(|e| e.to_string())?;
            if !BACKENDS.contains(&backend.as_str())
                || !COUNTERS.contains(&counter.as_str())
                || count < 0
            {
                return Err("Invalid classifier usage totals".into());
            }
            counts.entry(backend).or_default().insert(counter, count);
        }
        for row in counts.values() {
            let attempts = *row.get("attempts").unwrap_or(&0);
            let outcomes: i64 = COUNTERS
                .iter()
                .filter(|&&name| name != "attempts")
                .map(|&name| *row.get(name).unwrap_or(&0))
                .sum();
            if outcomes > attempts {
                return Err("Classifier outcomes exceed attempts".into());
            }
        }
        Ok(counts)
    }

    pub fn record_classifier_usage(&self, backend: &str, counter: &str) -> Result<(), String> {
        if !BACKENDS.contains(&backend) || !COUNTERS.contains(&counter) {
            return Err("Invalid classifier usage counter".into());
        }
        let conn = self.connect(Some(0.1))?;
        conn.execute(
            "INSERT INTO classifier_usage(backend, counter, count) VALUES (?1, ?2, 1)
             ON CONFLICT(backend, counter) DO UPDATE SET count=count+1",
            params![backend, counter],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn save(
        &self,
        record: &mut Record,
        command: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Result<(), String> {
        if record.event.content != NOT_RETAINED {
            return Err("Content must be removed before persistence".into());
        }
        let conn = self.connect(None)?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| e.to_string())?;
        let res = (|| -> Result<(), String> {
            if let Some(cmd) = command {
                let approval: Option<String> = if let Some(fp) = fingerprint {
                    conn.query_row(
                        "SELECT event_id FROM command_reviews WHERE fingerprint=?1
                         AND approved_until >= unixepoch() AND consumed=0 LIMIT 1",
                        params![fp],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?
                } else {
                    None
                };
                if let Some(approved_id) = approval {
                    conn.execute(
                        "UPDATE command_reviews SET consumed=1 WHERE event_id=?1",
                        params![approved_id],
                    )
                    .map_err(|e| e.to_string())?;
                    record.decision.action = "allow".to_string();
                    record.decision.summary =
                        "User approved this command for one retry.".to_string();
                    record.decision.reasons = vec![record.decision.summary.clone()];
                } else {
                    conn.execute(
                        "INSERT INTO command_reviews(event_id, command, fingerprint) VALUES (?1, ?2, ?3)",
                        params![record.id, cmd, fingerprint],
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            let serialized = serde_json::to_string(record).map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO events(id, created_at, decision, latency_ms, action, record)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    record.id,
                    record.created_at,
                    record.decision.action,
                    record.decision.latency_ms,
                    record.event.action,
                    serialized
                ],
            )
            .map_err(|e| e.to_string())?;
            conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
            Ok(())
        })();
        if res.is_err() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        res
    }

    pub fn approve_command(&self, event_id: &str) -> Result<bool, String> {
        let conn = self.connect(None)?;
        let changed = conn
            .execute(
                "UPDATE command_reviews SET approved_until=unixepoch()+300
                 WHERE event_id=?1 AND fingerprint IS NOT NULL AND consumed=0
                 AND (approved_until IS NULL OR approved_until < unixepoch())",
                params![event_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(changed == 1)
    }

    pub fn get_event(&self, event_id: &str) -> Result<Option<Value>, String> {
        let conn = self.connect(None)?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT record FROM events WHERE id=?1",
                params![event_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        match raw {
            Some(s) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| e.to_string()),
            None => Ok(None),
        }
    }

    pub fn list_events(
        &self,
        limit: i64,
        offset: i64,
        decision: &str,
    ) -> Result<EventsPage, String> {
        if !(1..=500).contains(&limit) || !(0..=1_000_000).contains(&offset) {
            return Err("Pagination out of bounds".into());
        }
        if !matches!(decision, "all" | "allow" | "warn" | "block" | "denied") {
            return Err("Invalid event filter".into());
        }
        let conn = self.connect(None)?;
        conn.execute_batch("BEGIN").map_err(|e| e.to_string())?;
        let res = (|| -> Result<EventsPage, String> {
            let total: i64 = match decision {
                "all" => conn
                    .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
                    .map_err(|e| e.to_string())?,
                "denied" => conn
                    .query_row(
                        "SELECT COUNT(*) FROM events WHERE decision IN ('warn','block')",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|e| e.to_string())?,
                other => conn
                    .query_row(
                        "SELECT COUNT(*) FROM events WHERE decision=?1",
                        params![other],
                        |r| r.get(0),
                    )
                    .map_err(|e| e.to_string())?,
            };

            let sql = match decision {
                "all" => {
                    "SELECT record, command, fingerprint, approved_until, consumed, unixepoch()
                          FROM events LEFT JOIN command_reviews ON event_id=id
                          ORDER BY sequence DESC LIMIT ?1 OFFSET ?2"
                }
                "denied" => {
                    "SELECT record, command, fingerprint, approved_until, consumed, unixepoch()
                             FROM events LEFT JOIN command_reviews ON event_id=id
                             WHERE decision IN ('warn','block')
                             ORDER BY sequence DESC LIMIT ?1 OFFSET ?2"
                }
                _ => {
                    "SELECT record, command, fingerprint, approved_until, consumed, unixepoch()
                      FROM events LEFT JOIN command_reviews ON event_id=id
                      WHERE decision=?1
                      ORDER BY sequence DESC LIMIT ?2 OFFSET ?3"
                }
            };
            let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
            type EventRow = (
                String,
                Option<String>,
                Option<String>,
                Option<i64>,
                Option<i64>,
                i64,
            );
            let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<EventRow> {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            };
            let mut items = Vec::new();
            let raw_rows: Vec<_> = match decision {
                "all" | "denied" => stmt
                    .query_map(params![limit, offset], map_row)
                    .map_err(|e| e.to_string())?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?,
                other => stmt
                    .query_map(params![other, limit, offset], map_row)
                    .map_err(|e| e.to_string())?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?,
            };
            for (record_str, command, fingerprint, approved_until, consumed, now_epoch) in raw_rows
            {
                let mut item: Value =
                    serde_json::from_str(&record_str).map_err(|e| e.to_string())?;
                if let Some(cmd) = command {
                    let state: Option<&str> = if consumed.unwrap_or(0) != 0 {
                        Some("The approved retry was used.")
                    } else if approved_until.unwrap_or(0) >= now_epoch {
                        Some("Approved for one retry in the original agent session and directory.")
                    } else if fingerprint.as_deref().map(|s| s.is_empty()).unwrap_or(true) {
                        Some(
                            "Approval requires a download-and-execute rule as the only concern, a fully visible command and a reported session and working directory.",
                        )
                    } else {
                        None
                    };
                    if let Some(obj) = item.as_object_mut() {
                        obj.insert(
                            "command_review".to_string(),
                            json!({
                                "command": cmd,
                                "can_approve": state.is_none(),
                                "retry_note": state,
                            }),
                        );
                    }
                }
                items.push(item);
            }
            let _ = conn.execute_batch("COMMIT");
            Ok(EventsPage { items, total })
        })();
        if res.is_err() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        res
    }

    pub fn stats(&self) -> Result<Stats, String> {
        let conn = self.connect(None)?;
        conn.query_row(
            "SELECT COUNT(*) AS total,
                    COALESCE(SUM(decision='allow'),0) AS allow,
                    COALESCE(SUM(decision='warn'),0) AS warn,
                    COALESCE(SUM(decision='block'),0) AS block,
                    COALESCE(AVG(latency_ms),0.0) AS average_latency_ms
             FROM events",
            [],
            |row| {
                Ok(Stats {
                    total: row.get(0)?,
                    allow: row.get(1)?,
                    warn: row.get(2)?,
                    block: row.get(3)?,
                    average_latency_ms: row.get(4)?,
                })
            },
        )
        .map_err(|e| e.to_string())
    }

    pub fn policies(&self) -> Result<Vec<PolicyStatus>, String> {
        let conn = self.connect(None)?;
        let mut stmt = conn
            .prepare("SELECT id, enabled FROM policies")
            .map_err(|e| e.to_string())?;
        let mut enabled_map = HashMap::new();
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let (id, en) = row.map_err(|e| e.to_string())?;
            enabled_map.insert(id, en);
        }
        Ok(policies()
            .into_iter()
            .map(|p| {
                let enabled = *enabled_map.get(&p.id).unwrap_or(&true);
                PolicyStatus {
                    id: p.id,
                    name: p.name,
                    description: p.description,
                    action: p.action,
                    enabled,
                }
            })
            .collect())
    }

    pub fn set_policy(
        &self,
        policy_id: &str,
        enabled: bool,
    ) -> Result<Option<PolicyStatus>, String> {
        let known = policies().into_iter().any(|p| p.id == policy_id);
        if !known {
            return Ok(None);
        }
        let conn = self.connect(None)?;
        conn.execute(
            "UPDATE policies SET enabled=?1 WHERE id=?2",
            params![i64::from(enabled), policy_id],
        )
        .map_err(|e| e.to_string())?;
        let all = self.policies()?;
        Ok(all.into_iter().find(|p| p.id == policy_id))
    }
}

impl UsageBackend for Store {
    fn load_classifier_usage(&self) -> Result<UsageMap, String> {
        self.classifier_usage()
    }

    fn record_classifier_usage(&self, backend: &str, counter: &str) -> Result<(), String> {
        self.record_classifier_usage(backend, counter)
    }
}
