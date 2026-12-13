//! Read-only TCP inventory and history from committed project observations.

use super::{json_or_empty, Db};
use anyhow::Result;
use rusqlite::params;
use serde_json::{json, Value};

// Direct Nmap stores TCP results as services. Passive provider claims are not scans.
// Keep the original state in data for diagnostics (e.g. timeout or filtered).
const SCANS: &str = "
    SELECT rowid AS seq, canonical_asset AS ip, observed_at,
           json_extract(data, '$.port') AS port,
           CASE json_extract(data, '$.state')
             WHEN 'open' THEN 'open'
             WHEN 'closed' THEN 'closed'
             ELSE 'candidate'
           END AS status
    FROM observations
    WHERE project_id = ?1 AND kind IN ('port', 'service')
      AND coalesce(json_extract(data, '$.protocol'), 'tcp') = 'tcp'
      AND json_extract(data, '$.port') BETWEEN 1 AND 65535
      AND json_extract(data, '$.state') IS NOT NULL";

impl Db {
    pub fn port_inventory(
        &self,
        project_id: &str,
        status: &str,
        limit: u32,
        offset: u32,
    ) -> Result<(Vec<Value>, i64)> {
        let conn = self.connect()?;
        // Timestamps have second precision. Break ties by insertion order, not UUID.
        // Filter only after ranking so that old open results cannot reappear.
        let mut stmt = conn.prepare(&format!(
            "WITH scans AS ({SCANS}), ranked AS (
                SELECT *, row_number() OVER history AS position,
                       count(*) OVER history AS scans,
                       sum(status = 'open') OVER history AS open_count
                FROM scans
                WINDOW history AS (PARTITION BY ip, port ORDER BY observed_at DESC, seq DESC
                                   ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)
             ), matching AS MATERIALIZED (
                SELECT * FROM ranked WHERE position = 1 AND (?2 = '' OR status = ?2)
             ), page AS (
                SELECT * FROM matching ORDER BY observed_at DESC, ip, port LIMIT ?3 OFFSET ?4
             )
             SELECT totals.total, page.ip, page.status, page.scans, page.open_count,
                    o.observed_at, o.source, o.data
             FROM (SELECT count(*) AS total FROM matching) totals
             LEFT JOIN page ON true LEFT JOIN observations o ON o.rowid = page.seq
             ORDER BY page.observed_at DESC, page.ip, page.port"
        ))?;
        let mut rows = stmt.query(params![project_id, status, limit, offset])?;
        let mut items = Vec::new();
        let mut total = 0;
        while let Some(row) = rows.next()? {
            total = row.get(0)?;
            let Some(ip) = row.get::<_, Option<String>>(1)? else {
                break;
            };
            items.push(json!({
                "ip": ip,
                "status": row.get::<_, String>(2)?,
                "scans": row.get::<_, i64>(3)?,
                "open_count": row.get::<_, i64>(4)?,
                "observed_at": row.get::<_, String>(5)?,
                "source": row.get::<_, String>(6)?,
                "data": json_or_empty(row.get(7)?),
            }));
        }
        Ok((items, total))
    }

    pub fn port_history(
        &self,
        project_id: &str,
        ip: &str,
        port: u16,
        limit: u32,
        offset: u32,
    ) -> Result<(Vec<Value>, i64, i64)> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(&format!(
            "WITH scans AS ({SCANS}), matching AS MATERIALIZED (
                SELECT * FROM scans WHERE ip = ?2 AND port = ?3
             ), page AS (
                SELECT * FROM matching ORDER BY observed_at DESC, seq DESC LIMIT ?4 OFFSET ?5
             )
             SELECT totals.total, totals.open_count, page.status, o.observed_at, o.source, o.data
             FROM (SELECT count(*) AS total, count(*) FILTER (WHERE status = 'open') AS open_count
                   FROM matching) totals
             LEFT JOIN page ON true LEFT JOIN observations o ON o.rowid = page.seq
             ORDER BY page.observed_at DESC, page.seq DESC"
        ))?;
        let mut rows = stmt.query(params![project_id, ip, port, limit, offset])?;
        let mut items = Vec::new();
        let (mut total, mut open_count) = (0, 0);
        while let Some(row) = rows.next()? {
            total = row.get(0)?;
            open_count = row.get(1)?;
            let Some(status) = row.get::<_, Option<String>>(2)? else {
                break;
            };
            items.push(json!({
                "status": status,
                "observed_at": row.get::<_, String>(3)?,
                "source": row.get::<_, String>(4)?,
                "data": json_or_empty(row.get(5)?),
            }));
        }
        Ok((items, total, open_count))
    }
}
