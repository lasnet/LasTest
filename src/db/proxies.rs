//! SQLite persistence for uploaded SOCKS proxy lists and health-check runs.

use super::{insert_audit, Db};
use crate::domain::{new_id, now_rfc3339};
use crate::net::socks::SocksProtocol;
use anyhow::Result;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyCandidate {
    pub id: String,
    #[serde(rename = "type")]
    pub proxy_type: SocksProtocol,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvalidProxyEntry {
    pub id: String,
    pub source_line: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredProxyList {
    pub id: String,
    pub filename: String,
    pub uploaded_by: String,
    pub uploaded_at: String,
    pub total_lines: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub entries: Vec<ProxyCandidate>,
    pub invalid_entries: Vec<InvalidProxyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProxyCheckConfig {
    pub target_host: String,
    pub target_port: u16,
    pub timeout_seconds: u64,
    pub negative_check_enabled: bool,
    pub closed_target_host: String,
    pub closed_target_port: u16,
}

impl Default for ProxyCheckConfig {
    fn default() -> Self {
        Self {
            target_host: "1.1.1.1".to_string(),
            target_port: 443,
            timeout_seconds: 3,
            negative_check_enabled: true,
            closed_target_host: "1.1.1.1".to_string(),
            closed_target_port: 65535,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliveProxyResult {
    pub id: String,
    #[serde(rename = "type")]
    pub proxy_type: SocksProtocol,
    pub host: String,
    pub port: u16,
    pub latency_ms: u64,
    pub negative_check_enabled: bool,
    pub negative_check_note: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailedProxyResult {
    pub id: String,
    #[serde(rename = "type")]
    pub proxy_type: SocksProtocol,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_line: Option<String>,
    pub error: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCheckRun {
    pub id: String,
    pub list_id: String,
    pub status: String,
    pub started_by: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub updated_at: String,
    pub config: ProxyCheckConfig,
    pub total: usize,
    pub checked: usize,
    pub alive_count: usize,
    pub failed_count: usize,
    pub error: Option<String>,
    pub alive: Vec<AliveProxyResult>,
    pub failed: Vec<FailedProxyResult>,
}

pub enum SaveProxyListError {
    CheckRunning,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for SaveProxyListError {
    fn from(value: anyhow::Error) -> Self {
        Self::Other(value)
    }
}

impl From<rusqlite::Error> for SaveProxyListError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Other(value.into())
    }
}

impl From<serde_json::Error> for SaveProxyListError {
    fn from(value: serde_json::Error) -> Self {
        Self::Other(value.into())
    }
}

pub enum StartProxyCheckError {
    NoList,
    EmptyList,
    AlreadyRunning,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for StartProxyCheckError {
    fn from(value: anyhow::Error) -> Self {
        Self::Other(value)
    }
}

impl From<rusqlite::Error> for StartProxyCheckError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Other(value.into())
    }
}

impl From<serde_json::Error> for StartProxyCheckError {
    fn from(value: serde_json::Error) -> Self {
        Self::Other(value.into())
    }
}

fn map_proxy_check(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProxyCheckRun> {
    let config_raw: String = row.get(7)?;
    let alive_raw: String = row.get(13)?;
    let failed_raw: String = row.get(14)?;
    Ok(ProxyCheckRun {
        id: row.get(0)?,
        list_id: row.get(1)?,
        status: row.get(2)?,
        started_by: row.get(3)?,
        started_at: row.get(4)?,
        finished_at: row.get(5)?,
        updated_at: row.get(6)?,
        config: serde_json::from_str(&config_raw).unwrap_or_default(),
        total: row.get::<_, i64>(8)?.max(0) as usize,
        checked: row.get::<_, i64>(9)?.max(0) as usize,
        alive_count: row.get::<_, i64>(10)?.max(0) as usize,
        failed_count: row.get::<_, i64>(11)?.max(0) as usize,
        error: row.get(12)?,
        alive: serde_json::from_str(&alive_raw).unwrap_or_default(),
        failed: serde_json::from_str(&failed_raw).unwrap_or_default(),
    })
}

const CHECK_COLUMNS: &str = "id, list_id, status, started_by, started_at, finished_at, updated_at,
    config, total, checked, alive_count, failed_count, error, alive, failed";

impl Db {
    pub fn save_proxy_list(
        &self,
        actor: &str,
        filename: &str,
        entries: &[ProxyCandidate],
        invalid_entries: &[InvalidProxyEntry],
    ) -> std::result::Result<StoredProxyList, SaveProxyListError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let running: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM socks_proxy_checks WHERE status = 'running' LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if running.is_some() {
            return Err(SaveProxyListError::CheckRunning);
        }
        let now = now_rfc3339();
        let list = StoredProxyList {
            id: new_id("pxl"),
            filename: filename.to_string(),
            uploaded_by: actor.to_string(),
            uploaded_at: now.clone(),
            total_lines: entries.len() + invalid_entries.len(),
            valid_count: entries.len(),
            invalid_count: invalid_entries.len(),
            entries: entries.to_vec(),
            invalid_entries: invalid_entries.to_vec(),
        };
        tx.execute(
            "INSERT INTO socks_proxy_list(
                id, list_id, filename, uploaded_by, uploaded_at,
                total_lines, valid_count, invalid_count, entries, invalid_entries
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                list_id = excluded.list_id,
                filename = excluded.filename,
                uploaded_by = excluded.uploaded_by,
                uploaded_at = excluded.uploaded_at,
                total_lines = excluded.total_lines,
                valid_count = excluded.valid_count,
                invalid_count = excluded.invalid_count,
                entries = excluded.entries,
                invalid_entries = excluded.invalid_entries",
            params![
                list.id,
                list.filename,
                list.uploaded_by,
                list.uploaded_at,
                list.total_lines as i64,
                list.valid_count as i64,
                list.invalid_count as i64,
                serde_json::to_string(&list.entries)?,
                serde_json::to_string(&list.invalid_entries)?,
            ],
        )?;
        insert_audit(
            &tx,
            actor,
            "proxy_list.upload",
            "proxy_list",
            Some(&list.id),
            &json!({
                "filename": list.filename,
                "valid_count": list.valid_count,
                "invalid_count": list.invalid_count,
            }),
        )?;
        tx.commit()?;
        Ok(list)
    }

    pub fn get_proxy_list(&self) -> Result<Option<StoredProxyList>> {
        let conn = self.connect()?;
        let row = conn
            .query_row(
                "SELECT list_id, filename, uploaded_by, uploaded_at, total_lines,
                        valid_count, invalid_count, entries, invalid_entries
                 FROM socks_proxy_list WHERE id = 1",
                [],
                |row| {
                    let entries_raw: String = row.get(7)?;
                    let invalid_raw: String = row.get(8)?;
                    Ok(StoredProxyList {
                        id: row.get(0)?,
                        filename: row.get(1)?,
                        uploaded_by: row.get(2)?,
                        uploaded_at: row.get(3)?,
                        total_lines: row.get::<_, i64>(4)?.max(0) as usize,
                        valid_count: row.get::<_, i64>(5)?.max(0) as usize,
                        invalid_count: row.get::<_, i64>(6)?.max(0) as usize,
                        entries: serde_json::from_str(&entries_raw).unwrap_or_default(),
                        invalid_entries: serde_json::from_str(&invalid_raw).unwrap_or_default(),
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn start_proxy_check(
        &self,
        actor: &str,
        config: &ProxyCheckConfig,
    ) -> std::result::Result<(StoredProxyList, ProxyCheckRun), StartProxyCheckError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let list = tx
            .query_row(
                "SELECT list_id, filename, uploaded_by, uploaded_at, total_lines,
                        valid_count, invalid_count, entries, invalid_entries
                 FROM socks_proxy_list WHERE id = 1",
                [],
                |row| {
                    let entries_raw: String = row.get(7)?;
                    let invalid_raw: String = row.get(8)?;
                    Ok(StoredProxyList {
                        id: row.get(0)?,
                        filename: row.get(1)?,
                        uploaded_by: row.get(2)?,
                        uploaded_at: row.get(3)?,
                        total_lines: row.get::<_, i64>(4)?.max(0) as usize,
                        valid_count: row.get::<_, i64>(5)?.max(0) as usize,
                        invalid_count: row.get::<_, i64>(6)?.max(0) as usize,
                        entries: serde_json::from_str(&entries_raw).unwrap_or_default(),
                        invalid_entries: serde_json::from_str(&invalid_raw).unwrap_or_default(),
                    })
                },
            )
            .optional()?
            .ok_or(StartProxyCheckError::NoList)?;
        if list.entries.is_empty() && list.invalid_entries.is_empty() {
            return Err(StartProxyCheckError::EmptyList);
        }
        let running: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM socks_proxy_checks WHERE status = 'running' LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if running.is_some() {
            return Err(StartProxyCheckError::AlreadyRunning);
        }
        let now = now_rfc3339();
        let initial_failed: Vec<FailedProxyResult> = list
            .invalid_entries
            .iter()
            .map(|entry| FailedProxyResult {
                id: entry.id.clone(),
                proxy_type: SocksProtocol::Socks5,
                host: String::new(),
                port: 0,
                source_line: Some(entry.source_line.clone()),
                error: entry.error.clone(),
                checked_at: now.clone(),
            })
            .collect();
        let total = list.entries.len() + initial_failed.len();
        let checked = initial_failed.len();
        let failed_count = initial_failed.len();
        let run = ProxyCheckRun {
            id: new_id("pxc"),
            list_id: list.id.clone(),
            status: "running".to_string(),
            started_by: actor.to_string(),
            started_at: now.clone(),
            finished_at: None,
            updated_at: now,
            config: config.clone(),
            total,
            checked,
            alive_count: 0,
            failed_count,
            error: None,
            alive: Vec::new(),
            failed: initial_failed,
        };
        tx.execute(
            "INSERT INTO socks_proxy_checks(
                id, list_id, status, started_by, started_at, finished_at, updated_at,
                config, total, checked, alive_count, failed_count, error, alive, failed
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9, ?10, ?11, NULL, '[]', ?12)",
            params![
                run.id,
                run.list_id,
                run.status,
                run.started_by,
                run.started_at,
                run.updated_at,
                serde_json::to_string(&run.config)?,
                run.total as i64,
                run.checked as i64,
                run.alive_count as i64,
                run.failed_count as i64,
                serde_json::to_string(&run.failed)?,
            ],
        )?;
        insert_audit(
            &tx,
            actor,
            "proxy_check.start",
            "proxy_check",
            Some(&run.id),
            &json!({
                "list_id": run.list_id,
                "total": run.total,
                "target": format!("{}:{}", run.config.target_host, run.config.target_port),
            }),
        )?;
        tx.commit()?;
        Ok((list, run))
    }

    pub fn update_proxy_check_progress(
        &self,
        check_id: &str,
        checked: usize,
        alive: &[AliveProxyResult],
        failed: &[FailedProxyResult],
    ) -> Result<()> {
        let conn = self.connect()?;
        conn.execute(
            "UPDATE socks_proxy_checks
             SET checked = ?1, alive_count = ?2, failed_count = ?3,
                 alive = ?4, failed = ?5, updated_at = ?6
             WHERE id = ?7 AND status = 'running'",
            params![
                checked as i64,
                alive.len() as i64,
                failed.len() as i64,
                serde_json::to_string(alive)?,
                serde_json::to_string(failed)?,
                now_rfc3339(),
                check_id,
            ],
        )?;
        Ok(())
    }

    pub fn finish_proxy_check(
        &self,
        check_id: &str,
        status: &str,
        checked: usize,
        alive: &[AliveProxyResult],
        failed: &[FailedProxyResult],
        error: Option<&str>,
    ) -> Result<()> {
        let conn = self.connect()?;
        let now = now_rfc3339();
        conn.execute(
            "UPDATE socks_proxy_checks
             SET status = ?1, finished_at = ?2, updated_at = ?2,
                 checked = ?3, alive_count = ?4, failed_count = ?5,
                 alive = ?6, failed = ?7, error = ?8
             WHERE id = ?9 AND status = 'running'",
            params![
                status,
                now,
                checked as i64,
                alive.len() as i64,
                failed.len() as i64,
                serde_json::to_string(alive)?,
                serde_json::to_string(failed)?,
                error,
                check_id,
            ],
        )?;
        Ok(())
    }

    pub fn latest_proxy_check_for_list(&self, list_id: &str) -> Result<Option<ProxyCheckRun>> {
        let conn = self.connect()?;
        let run = conn
            .query_row(
                &format!(
                    "SELECT {CHECK_COLUMNS} FROM socks_proxy_checks
                     WHERE list_id = ?1 ORDER BY started_at DESC, rowid DESC LIMIT 1"
                ),
                params![list_id],
                map_proxy_check,
            )
            .optional()?;
        Ok(run)
    }

    pub fn interrupt_orphaned_proxy_checks(&self) -> Result<usize> {
        let conn = self.connect()?;
        let now = now_rfc3339();
        let changed = conn.execute(
            "UPDATE socks_proxy_checks
                 SET status = 'interrupted', finished_at = ?1, updated_at = ?1,
                     error = 'API process restarted before the proxy check completed'
                 WHERE status = 'running'",
            params![now],
        )?;
        Ok(changed)
    }
}
