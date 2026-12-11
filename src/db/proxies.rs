//! SQLite persistence for uploaded SOCKS proxy lists and health-check runs.

use super::{insert_audit, Db};
use crate::domain::{new_id, now_rfc3339};
use crate::net::socks::SocksProtocol;
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub const MAX_PROXY_LISTS: usize = 10;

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

#[derive(Serialize)]
pub struct ProxyCheckSummary {
    pub id: String,
    pub list_id: String,
    pub status: String,
    pub total: usize,
    pub checked: usize,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct ProxyListSummary {
    pub id: String,
    pub filename: String,
    pub uploaded_at: String,
    pub total_lines: usize,
    pub invalid_count: usize,
    pub check: Option<ProxyCheckSummary>,
    pub last_checked_at: Option<String>,
    pub working_count: Option<usize>,
}

#[derive(Serialize)]
pub struct ProxyCatalog {
    pub lists: Vec<ProxyListSummary>,
    pub working_count: usize,
    pub max_lists: usize,
    pub config: ProxyCheckConfig,
}

#[derive(Debug)]
pub enum SaveProxyListError {
    CheckRunning,
    LimitReached,
    Other(anyhow::Error),
}

pub enum DeleteProxyListOutcome {
    Deleted,
    NotFound,
    CheckRunning,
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

#[derive(Debug)]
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

fn find_proxy_list(conn: &Connection, list_id: Option<&str>) -> Result<Option<StoredProxyList>> {
    let row = conn
        .query_row(
            "SELECT list_id, filename, uploaded_by, uploaded_at, total_lines,
                    valid_count, invalid_count, entries, invalid_entries
             FROM socks_proxy_lists
             WHERE ?1 IS NULL OR list_id = ?1
             ORDER BY rowid DESC LIMIT 1",
            params![list_id],
            |row| {
                let entries_raw: String = row.get(7)?;
                let invalid_raw: String = row.get(8)?;
                Ok(StoredProxyList {
                    id: row.get(0)?,
                    filename: row.get(1)?,
                    uploaded_by: row.get(2)?,
                    uploaded_at: row.get(3)?,
                    total_lines: row.get(4)?,
                    valid_count: row.get(5)?,
                    invalid_count: row.get(6)?,
                    entries: serde_json::from_str(&entries_raw).unwrap_or_default(),
                    invalid_entries: serde_json::from_str(&invalid_raw).unwrap_or_default(),
                })
            },
        )
        .optional()?;
    Ok(row)
}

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
        let list_count: usize =
            tx.query_row("SELECT COUNT(*) FROM socks_proxy_lists", [], |row| {
                row.get(0)
            })?;
        if list_count >= MAX_PROXY_LISTS {
            return Err(SaveProxyListError::LimitReached);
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
            "INSERT INTO socks_proxy_lists(
                list_id, filename, uploaded_by, uploaded_at,
                total_lines, valid_count, invalid_count, entries, invalid_entries
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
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
        find_proxy_list(&self.connect()?, None)
    }

    pub fn proxy_catalog(&self) -> Result<ProxyCatalog> {
        let mut conn = self.connect()?;
        let tx = conn.transaction()?;
        let lists = {
            let mut stmt = tx.prepare(
                "SELECT lists.list_id, lists.filename, lists.uploaded_at, lists.total_lines,
                        lists.invalid_count, latest.id, latest.status, latest.total,
                        latest.checked, latest.error, completed.finished_at, completed.alive_count
                 FROM socks_proxy_lists AS lists
                 LEFT JOIN socks_proxy_checks AS latest ON latest.rowid = (
                     SELECT rowid FROM socks_proxy_checks WHERE list_id = lists.list_id
                     ORDER BY started_at DESC, rowid DESC LIMIT 1
                 )
                 LEFT JOIN socks_proxy_checks AS completed ON completed.rowid = (
                     SELECT rowid FROM socks_proxy_checks
                     WHERE list_id = lists.list_id AND status = 'completed'
                     ORDER BY started_at DESC, rowid DESC LIMIT 1
                 )
                 ORDER BY lists.rowid DESC",
            )?;
            let rows = stmt.query_map([], |row| {
                let list_id: String = row.get(0)?;
                let check = match row.get::<_, Option<String>>(5)? {
                    Some(id) => Some(ProxyCheckSummary {
                        id,
                        list_id: list_id.clone(),
                        status: row.get(6)?,
                        total: row.get(7)?,
                        checked: row.get(8)?,
                        error: row.get(9)?,
                    }),
                    None => None,
                };
                Ok(ProxyListSummary {
                    id: list_id,
                    filename: row.get(1)?,
                    uploaded_at: row.get(2)?,
                    total_lines: row.get(3)?,
                    invalid_count: row.get(4)?,
                    check,
                    last_checked_at: row.get(10)?,
                    working_count: row.get(11)?,
                })
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let working_count = tx.query_row(
            "SELECT COUNT(*) FROM (
                 SELECT protocol, host, port FROM socks_proxy_live_entries
                 GROUP BY protocol, host, port
             )",
            [],
            |row| row.get(0),
        )?;
        let config = tx
            .query_row(
                "SELECT checks.config FROM socks_proxy_checks AS checks
                 JOIN socks_proxy_lists AS lists ON lists.list_id = checks.list_id
                 ORDER BY checks.rowid DESC LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|config| serde_json::from_str(&config))
            .transpose()?
            .unwrap_or_default();
        tx.commit()?;
        Ok(ProxyCatalog {
            lists,
            working_count,
            max_lists: MAX_PROXY_LISTS,
            config,
        })
    }

    pub fn delete_proxy_list(&self, actor: &str, list_id: &str) -> Result<DeleteProxyListOutcome> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let running = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM socks_proxy_checks
             WHERE list_id = ?1 AND status = 'running')",
            params![list_id],
            |row| row.get::<_, bool>(0),
        )?;
        if running {
            return Ok(DeleteProxyListOutcome::CheckRunning);
        }
        let deleted = tx.execute(
            "DELETE FROM socks_proxy_lists WHERE list_id = ?1",
            params![list_id],
        )?;
        if deleted == 0 {
            return Ok(DeleteProxyListOutcome::NotFound);
        }
        tx.execute(
            "DELETE FROM socks_proxy_checks WHERE list_id = ?1",
            params![list_id],
        )?;
        insert_audit(
            &tx,
            actor,
            "proxy_list.delete",
            "proxy_list",
            Some(list_id),
            &json!({}),
        )?;
        tx.commit()?;
        Ok(DeleteProxyListOutcome::Deleted)
    }

    pub fn proxy_list_by_id(&self, list_id: &str) -> Result<Option<StoredProxyList>> {
        find_proxy_list(&self.connect()?, Some(list_id))
    }

    /// Live proxies from the latest completed check of one saved list. Returns
    /// `None` when the list does not exist and an empty list when it was never
    /// checked successfully.
    pub fn proxy_results_for_list(&self, list_id: &str) -> Result<Option<Vec<AliveProxyResult>>> {
        let conn = self.connect()?;
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM socks_proxy_lists WHERE list_id = ?1)",
            params![list_id],
            |row| row.get(0),
        )?;
        if !exists {
            return Ok(None);
        }
        let completed: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM socks_proxy_checks
             WHERE list_id = ?1 AND status = 'completed')",
            params![list_id],
            |row| row.get(0),
        )?;
        if !completed {
            return Ok(Some(Vec::new()));
        }
        let mut stmt = conn.prepare(
            "SELECT result FROM socks_proxy_live_entries
             WHERE list_id = ?1
             ORDER BY result ->> 'latency_ms', host, port, protocol",
        )?;
        let rows = stmt.query_map(params![list_id], |row| row.get::<_, String>(0))?;
        let results = rows
            .map(|row| Ok(serde_json::from_str(&row?)?))
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(results))
    }

    pub fn combined_proxy_results(&self) -> Result<Option<Vec<AliveProxyResult>>> {
        let mut conn = self.connect()?;
        let tx = conn.transaction()?;
        let completed = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM socks_proxy_checks AS checks
             JOIN socks_proxy_lists AS lists ON lists.list_id = checks.list_id
             WHERE checks.status = 'completed')",
            [],
            |row| row.get::<_, bool>(0),
        )?;
        if !completed {
            return Ok(None);
        }
        let results = {
            let mut stmt = tx.prepare(
                "SELECT result FROM (
                    SELECT result, protocol, host, port, ROW_NUMBER() OVER (
                        PARTITION BY protocol, host, port ORDER BY checked_at DESC, list_id
                    ) AS rank
                    FROM socks_proxy_live_entries
                 )
                 WHERE rank = 1
                 ORDER BY result ->> 'latency_ms', host, port, protocol",
            )?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            rows.map(|row| Ok(serde_json::from_str(&row?)?))
                .collect::<Result<Vec<_>>>()?
        };
        tx.commit()?;
        Ok(Some(results))
    }

    pub fn start_proxy_check(
        &self,
        actor: &str,
        list_id: Option<&str>,
        config: &ProxyCheckConfig,
    ) -> std::result::Result<(StoredProxyList, ProxyCheckRun), StartProxyCheckError> {
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let list = find_proxy_list(&tx, list_id)?.ok_or(StartProxyCheckError::NoList)?;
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
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let alive_json = serde_json::to_string(alive)?;
        let now = now_rfc3339();
        let list_id = tx
            .query_row(
                "UPDATE socks_proxy_checks
             SET status = ?1, finished_at = ?2, updated_at = ?2,
                 checked = ?3, alive_count = ?4, failed_count = ?5,
                 alive = ?6, failed = ?7, error = ?8
             WHERE id = ?9 AND status = 'running' RETURNING list_id",
                params![
                    status,
                    now,
                    checked as i64,
                    alive.len() as i64,
                    failed.len() as i64,
                    alive_json,
                    serde_json::to_string(failed)?,
                    error,
                    check_id,
                ],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        if status == "completed" {
            if let Some(list_id) = list_id {
                tx.execute(
                    "DELETE FROM socks_proxy_live_entries WHERE list_id = ?1",
                    params![list_id],
                )?;
                tx.execute(
                    "INSERT INTO socks_proxy_live_entries(list_id, protocol, host, port, checked_at, result)
                     SELECT ?1, value ->> 'type', value ->> 'host', value ->> 'port',
                            value ->> 'checked_at', value FROM json_each(?2)",
                    params![list_id, alive_json],
                )?;
            }
        }
        tx.commit()?;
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
