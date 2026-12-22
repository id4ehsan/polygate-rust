//! `activity.sqlite` compatibility (state.ts:111-183).
//!
//! Schema DDL is replayed verbatim from the original, including the
//! ALTER-TABLE column additions, the one-time rollup backfills (only when
//! the rollup table is empty) and `migrateHourly` gated on
//! `PRAGMA user_version` inside one immediate transaction (T10).

use rusqlite::{params, Connection, OpenFlags};
use std::path::Path;

pub type Result<T> = rusqlite::Result<T>;

#[derive(Debug, Clone, Default)]
pub struct LogRow {
    pub id: String,
    pub time: i64,
    pub model: String,
    pub provider: String,
    pub protocol: String,
    pub route: String,
    pub status: i64,
    pub ms: i64,
    pub input: i64,
    pub output: i64,
    pub error: String,
    pub key_id: String,
    pub fault: bool,
    pub detail: Option<String>,
    pub session: Option<String>,
    pub account_id: Option<String>,
    /// (model, route, input, output) token spend per attempt; empty = the
    /// row's own model/route/input/output (state.ts record()).
    pub spent: Vec<(String, String, i64, i64)>,
}

pub struct Activity {
    pub conn: Connection,
    last_prune_ms: i64,
    last_outcome_prune_ms: i64,
}

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    rows.collect()
}

fn is_empty(conn: &Connection, table: &str) -> Result<bool> {
    let n: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
    Ok(n == 0)
}

/// Schema + migrations, exactly as state.ts runs them at startup.
/// Returns the journal mode SQLite actually entered (T8: check, don't assume).
pub fn init_schema(conn: &Connection, now_ms: i64) -> Result<String> {
    let journal: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS models (id TEXT PRIMARY KEY, data TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY,time INTEGER,model TEXT,provider TEXT,protocol TEXT,route TEXT,status INTEGER,ms INTEGER,input INTEGER,output INTEGER,error TEXT,keyId TEXT);
         CREATE INDEX IF NOT EXISTS requests_time ON requests(time);",
    )?;
    let cols = table_columns(conn, "requests")?;
    if !cols.iter().any(|c| c == "fault") {
        conn.execute_batch(
            "ALTER TABLE requests ADD COLUMN fault INTEGER NOT NULL DEFAULT 0;
             UPDATE requests SET fault=1 WHERE status>=500 OR status=429;",
        )?;
    }
    if !cols.iter().any(|c| c == "detail") {
        conn.execute_batch("ALTER TABLE requests ADD COLUMN detail TEXT;")?;
    }
    if !cols.iter().any(|c| c == "session") {
        conn.execute_batch("ALTER TABLE requests ADD COLUMN session TEXT;")?;
    }
    if !cols.iter().any(|c| c == "accountId") {
        conn.execute_batch("ALTER TABLE requests ADD COLUMN accountId TEXT;")?;
    }
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS requests_session ON requests(session) WHERE session IS NOT NULL;
         CREATE INDEX IF NOT EXISTS requests_account ON requests(accountId) WHERE accountId IS NOT NULL;
         CREATE TABLE IF NOT EXISTS usage_daily (day INTEGER NOT NULL, model TEXT NOT NULL, route TEXT NOT NULL, requests INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0, input INTEGER NOT NULL DEFAULT 0, output INTEGER NOT NULL DEFAULT 0, ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, model, route));
         CREATE TABLE IF NOT EXISTS usage_keys_daily (day INTEGER NOT NULL, key TEXT NOT NULL, requests INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0, input INTEGER NOT NULL DEFAULT 0, output INTEGER NOT NULL DEFAULT 0, ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, key));
         CREATE TABLE IF NOT EXISTS usage_accounts_daily (day INTEGER NOT NULL, account TEXT NOT NULL, requests INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0, input INTEGER NOT NULL DEFAULT 0, output INTEGER NOT NULL DEFAULT 0, ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, account));",
    )?;
    if is_empty(conn, "usage_daily")? {
        conn.execute_batch(
            "INSERT INTO usage_daily (day,model,route,requests,errors,input,output,ms) SELECT time/86400000, COALESCE(model,''), COALESCE(route,''), COUNT(*), SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END), COALESCE(SUM(input),0), COALESCE(SUM(output),0), COALESCE(SUM(ms),0) FROM requests GROUP BY time/86400000, COALESCE(model,''), COALESCE(route,'')",
        )?;
    }
    if is_empty(conn, "usage_keys_daily")? {
        conn.execute_batch(
            "INSERT INTO usage_keys_daily (day,key,requests,errors,input,output,ms) SELECT time/86400000, COALESCE(keyId,''), COUNT(*), SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END), COALESCE(SUM(input),0), COALESCE(SUM(output),0), COALESCE(SUM(ms),0) FROM requests GROUP BY time/86400000, COALESCE(keyId,'')",
        )?;
    }
    if is_empty(conn, "usage_accounts_daily")? {
        conn.execute_batch(
            "INSERT INTO usage_accounts_daily (day,account,requests,errors,input,output,ms) SELECT time/86400000, COALESCE(accountId,''), COUNT(*), SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END), COALESCE(SUM(input),0), COALESCE(SUM(output),0), COALESCE(SUM(ms),0) FROM requests WHERE accountId IS NOT NULL AND accountId<>'' GROUP BY time/86400000, COALESCE(accountId,'')",
        )?;
    }
    migrate_hourly(conn, now_ms)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS route_outcomes (day INTEGER NOT NULL, route TEXT NOT NULL, outcome TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, route, outcome));",
    )?;
    Ok(journal)
}

/// `migrateHourly` (state.ts): gated on user_version, one immediate
/// transaction, backfill never shrinks a counter (T10).
pub fn migrate_hourly(conn: &Connection, now_ms: i64) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version >= 1 {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS usage_hourly (hour INTEGER PRIMARY KEY, requests INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0, input INTEGER NOT NULL DEFAULT 0, output INTEGER NOT NULL DEFAULT 0, ms INTEGER NOT NULL DEFAULT 0)",
    )?;
    tx.execute(
        "INSERT INTO usage_hourly (hour,requests,errors,input,output,ms)
         SELECT time/3600000, COUNT(*), SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END), COALESCE(SUM(input),0), COALESCE(SUM(output),0), COALESCE(SUM(ms),0)
         FROM requests WHERE time>=?1 GROUP BY time/3600000
         ON CONFLICT(hour) DO UPDATE SET requests=excluded.requests, errors=excluded.errors, input=excluded.input, output=excluded.output, ms=excluded.ms
         WHERE excluded.requests > usage_hourly.requests",
        params![(now_ms.div_euclid(3_600_000) - 72) * 3_600_000],
    )?;
    tx.execute_batch("PRAGMA user_version=1")?;
    tx.commit()
}

impl Activity {
    /// Read-write open (create if missing) + schema init.
    pub fn open(path: &Path, now_ms: i64) -> Result<(Activity, String)> {
        let conn = Connection::open(path)?;
        let journal = init_schema(&conn, now_ms)?;
        Ok((
            Activity {
                conn,
                last_prune_ms: 0,
                last_outcome_prune_ms: 0,
            },
            journal,
        ))
    }

    /// Read-only snapshot open (POLYGATE_READ_ONLY_STATE=1, state.ts:111-121):
    /// serialize the file (includes committed WAL pages), patch header bytes
    /// 18/19 to 1 (rollback-journal format, T9), deserialize in memory, then
    /// run the same schema init against the snapshot. Missing file = empty
    /// in-memory DB. The file on disk is never modified.
    pub fn open_read_only_snapshot(path: &Path, now_ms: i64) -> Result<Activity> {
        let conn = if path.exists() {
            let source = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let snapshot = source.serialize(rusqlite::MAIN_DB)?;
            let mut data: Vec<u8> = snapshot.to_vec();
            drop(snapshot);
            drop(source);
            // Bytes 18/19 are the file-format write/read versions
            // (sqlite.org file format); 2 = WAL, 1 = rollback journal.
            // An in-memory DB has no WAL sidecar.
            if data.len() > 19 {
                data[18] = 1;
                data[19] = 1;
            }
            let mut mem = Connection::open_in_memory()?;
            let len = data.len();
            mem.deserialize_read_exact(rusqlite::MAIN_DB, &data[..], len, false)?;
            mem
        } else {
            Connection::open_in_memory()?
        };
        init_schema(&conn, now_ms)?;
        Ok(Activity {
            conn,
            last_prune_ms: 0,
            last_outcome_prune_ms: 0,
        })
    }

    pub fn save_model(&self, id: &str, data_json: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO models VALUES (?1,?2)",
            params![id, data_json],
        )?;
        Ok(())
    }

    pub fn load_models(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("SELECT data FROM models")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    /// `record()` — request row + all rollup upserts + periodic prune.
    pub fn record(&mut self, row: &LogRow, now_ms: i64) -> Result<()> {
        let error: String = row.error.chars().take(800).collect();
        self.conn.execute(
            "INSERT INTO requests (id,time,model,provider,protocol,route,status,ms,input,output,error,keyId,fault,detail,session,accountId) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            params![
                row.id, row.time, row.model, row.provider, row.protocol, row.route,
                row.status, row.ms, row.input, row.output, error, row.key_id,
                row.fault as i64, row.detail,
                row.session.as_deref().filter(|s| !s.is_empty()),
                row.account_id.as_deref().filter(|s| !s.is_empty()),
            ],
        )?;
        let day = row.time.div_euclid(86_400_000);
        let daily = "INSERT INTO usage_daily (day,model,route,requests,errors,input,output,ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(day,model,route) DO UPDATE SET requests=requests+excluded.requests, errors=errors+excluded.errors, input=input+excluded.input, output=output+excluded.output, ms=ms+excluded.ms";
        self.conn.execute(
            daily,
            params![
                day,
                row.model,
                row.route,
                1,
                (row.status >= 400) as i64,
                0,
                0,
                row.ms
            ],
        )?;
        let spent: Vec<(String, String, i64, i64)> = if row.spent.is_empty() {
            vec![(row.model.clone(), row.route.clone(), row.input, row.output)]
        } else {
            row.spent.clone()
        };
        for (model, route, input, output) in spent {
            if input != 0 || output != 0 {
                self.conn
                    .execute(daily, params![day, model, route, 0, 0, input, output, 0])?;
            }
        }
        self.conn.execute(
            "INSERT INTO usage_hourly (hour,requests,errors,input,output,ms) VALUES (?1,1,?2,?3,?4,?5) ON CONFLICT(hour) DO UPDATE SET requests=requests+1, errors=errors+excluded.errors, input=input+excluded.input, output=output+excluded.output, ms=ms+excluded.ms",
            params![row.time.div_euclid(3_600_000), (row.status >= 400) as i64, row.input, row.output, row.ms],
        )?;
        self.conn.execute(
            "INSERT INTO usage_keys_daily (day,key,requests,errors,input,output,ms) VALUES (?1,?2,1,?3,?4,?5,?6) ON CONFLICT(day,key) DO UPDATE SET requests=requests+1, errors=errors+excluded.errors, input=input+excluded.input, output=output+excluded.output, ms=ms+excluded.ms",
            params![day, row.key_id, (row.status >= 400) as i64, row.input, row.output, row.ms],
        )?;
        if let Some(account) = row.account_id.as_deref().filter(|s| !s.is_empty()) {
            self.conn.execute(
                "INSERT INTO usage_accounts_daily (day,account,requests,errors,input,output,ms) VALUES (?1,?2,1,?3,?4,?5,?6) ON CONFLICT(day,account) DO UPDATE SET requests=requests+1, errors=errors+excluded.errors, input=input+excluded.input, output=output+excluded.output, ms=ms+excluded.ms",
                params![day, account, (row.status >= 400) as i64, row.input, row.output, row.ms],
            )?;
        }
        if now_ms - self.last_prune_ms > 60_000 {
            self.last_prune_ms = now_ms;
            self.prune(now_ms)?;
        }
        Ok(())
    }

    fn prune(&self, now_ms: i64) -> Result<()> {
        let day = now_ms.div_euclid(86_400_000);
        self.conn
            .execute("DELETE FROM usage_daily WHERE day < ?1", params![day - 400])?;
        self.conn.execute(
            "DELETE FROM usage_keys_daily WHERE day < ?1",
            params![day - 400],
        )?;
        self.conn.execute(
            "DELETE FROM usage_accounts_daily WHERE day < ?1",
            params![day - 400],
        )?;
        self.conn.execute(
            "DELETE FROM usage_hourly WHERE hour < ?1",
            params![now_ms.div_euclid(3_600_000) - 72],
        )?;
        self.conn.execute(
            "DELETE FROM requests WHERE time < ?1",
            params![now_ms - 7 * 86_400_000],
        )?;
        self.conn.execute(
            "DELETE FROM requests WHERE time <= (SELECT time FROM requests ORDER BY time DESC LIMIT 1 OFFSET 100000)",
            [],
        )?;
        self.conn.execute_batch(
            "UPDATE requests SET detail=NULL WHERE detail IS NOT NULL AND status<400 AND id NOT IN (SELECT id FROM requests WHERE detail IS NOT NULL AND status<400 ORDER BY time DESC LIMIT 50)",
        )?;
        Ok(())
    }

    /// `tallyRoute()` — a counter is never worth failing a request.
    pub fn tally_route(&mut self, route_id: &str, outcome: &str, now_ms: i64) {
        let day = now_ms.div_euclid(86_400_000);
        let _ = self.conn.execute(
            "INSERT INTO route_outcomes (day,route,outcome,n) VALUES (?1,?2,?3,1) ON CONFLICT(day,route,outcome) DO UPDATE SET n=n+1",
            params![day, route_id, outcome],
        );
        if now_ms - self.last_outcome_prune_ms > 3_600_000 {
            self.last_outcome_prune_ms = now_ms;
            let _ = self.conn.execute(
                "DELETE FROM route_outcomes WHERE day < ?1",
                params![day - 90],
            );
        }
    }
}

// --- query helpers (state.ts logs/stats/sessionUsage/detail readers) -------

use serde_json::{json, Map, Value};

/// One SQLite row as a JSON object with the selected column names, in
/// select order (bun:sqlite `.all()` shape). Integers stay integers;
/// REALs stay floats; NULL stays null.
pub fn rows_json(
    conn: &Connection,
    sql: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<Value>> {
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let mut rows = stmt.query(args)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let mut obj = Map::new();
        for (i, name) in names.iter().enumerate() {
            let v = match row.get_ref(i)? {
                rusqlite::types::ValueRef::Null => Value::Null,
                rusqlite::types::ValueRef::Integer(n) => json!(n),
                rusqlite::types::ValueRef::Real(x) => serde_json::Number::from_f64(x)
                    .map(Value::Number)
                    .unwrap_or(Value::Null),
                rusqlite::types::ValueRef::Text(t) => {
                    Value::String(String::from_utf8_lossy(t).into_owned())
                }
                rusqlite::types::ValueRef::Blob(b) => {
                    Value::String(String::from_utf8_lossy(b).into_owned())
                }
            };
            obj.insert(name.clone(), v);
        }
        out.push(Value::Object(obj));
    }
    Ok(out)
}

pub fn one_json(
    conn: &Connection,
    sql: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Option<Value>> {
    Ok(rows_json(conn, sql, args)?.into_iter().next())
}

impl Activity {
    /// `logs(limit)` — newest first, detail presence only.
    pub fn logs(&self, limit: i64) -> Result<Vec<Value>> {
        rows_json(
            &self.conn,
            "SELECT id,time,model,provider,protocol,route,status,ms,input,output,error,keyId,accountId,(detail IS NOT NULL) AS hasDetail FROM requests ORDER BY time DESC LIMIT ?1",
            params![limit],
        )
    }

    /// `stats()` — last 24 h totals (now supplied for determinism).
    pub fn stats(&self, now_ms: i64) -> Result<Value> {
        Ok(one_json(
            &self.conn,
            "SELECT COUNT(*) total, SUM(CASE WHEN status < 400 THEN 1 ELSE 0 END) success, COALESCE(AVG(ms),0) latency, COALESCE(SUM(input),0) input, COALESCE(SUM(output),0) output FROM requests WHERE time > ?1",
            params![now_ms - 86_400_000],
        )?
        .unwrap_or_else(|| json!({})))
    }

    /// `sessionUsage(session)`.
    pub fn session_usage(&self, session: &str) -> Result<Value> {
        let t = one_json(
            &self.conn,
            "SELECT COUNT(*) n, COALESCE(SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END),0) errors, COALESCE(SUM(input),0) input, COALESCE(SUM(output),0) output, MAX(time) last FROM requests WHERE session=?1",
            params![session],
        )?
        .unwrap_or_else(|| json!({}));
        let routes = rows_json(
            &self.conn,
            "SELECT route, COUNT(*) n FROM requests WHERE session=?1 GROUP BY route ORDER BY n DESC, MAX(time) DESC",
            params![session],
        )?
        .into_iter()
        .map(|r| {
            json!({
                "route": r.get("route").and_then(Value::as_str).unwrap_or(""),
                "requests": r.get("n").and_then(Value::as_i64).unwrap_or(0),
            })
        })
        .collect::<Vec<_>>();
        let num = |k: &str| t.get(k).and_then(Value::as_i64).unwrap_or(0);
        Ok(json!({
            "requests": num("n"), "errors": num("errors"),
            "input": num("input"), "output": num("output"),
            "last": num("last"), "routes": routes,
        }))
    }

    /// `requestDetail(id)` — row with parsed detail (or null).
    pub fn request_detail(&self, id: &str) -> Result<Option<Value>> {
        let Some(mut row) = one_json(
            &self.conn,
            "SELECT id,time,model,provider,protocol,route,status,ms,input,output,error,keyId,accountId,detail FROM requests WHERE id=?1",
            params![id],
        )?
        else {
            return Ok(None);
        };
        if let Some(obj) = row.as_object_mut() {
            let detail = obj.remove("detail").unwrap_or(Value::Null);
            let parsed = match detail.as_str() {
                Some(text) => serde_json::from_str(text).unwrap_or(Value::Null),
                None => Value::Null,
            };
            obj.insert("detail".into(), parsed);
        }
        Ok(Some(row))
    }

    fn detail_rows(&self, sql: &str, limit: i64) -> Result<Vec<Value>> {
        Ok(rows_json(&self.conn, sql, params![limit])?
            .into_iter()
            .map(|mut row| {
                if let Some(obj) = row.as_object_mut() {
                    let detail = obj.remove("detail").unwrap_or(Value::Null);
                    let parsed = detail
                        .as_str()
                        .and_then(|t| serde_json::from_str(t).ok())
                        .unwrap_or(Value::Null);
                    obj.insert("detail".into(), parsed);
                }
                row
            })
            .collect())
    }

    /// `recentFailureDetails(limit)`.
    pub fn recent_failure_details(&self, limit: i64) -> Result<Vec<Value>> {
        self.detail_rows(
            "SELECT id,time,model,protocol,route,status,ms,error,detail FROM requests WHERE fault=1 AND detail IS NOT NULL ORDER BY time DESC LIMIT ?1",
            limit,
        )
    }

    /// `recentBaselineDetails(limit)`.
    pub fn recent_baseline_details(&self, limit: i64) -> Result<Vec<Value>> {
        self.detail_rows(
            "SELECT id,time,model,protocol,route,status,ms,detail FROM requests WHERE status<400 AND detail IS NOT NULL ORDER BY time DESC LIMIT ?1",
            limit,
        )
    }

    /// `usagePenalties()` — model -> 0/4/8 by 7-day fault rate.
    pub fn usage_penalties(&self, now_ms: i64) -> Result<std::collections::HashMap<String, i64>> {
        let rows = rows_json(
            &self.conn,
            "SELECT model,COUNT(*) n,SUM(fault) errors FROM requests WHERE time>?1 AND (fault=1 OR status<400) GROUP BY model",
            params![now_ms - 7 * 86_400_000],
        )?;
        let mut out = std::collections::HashMap::new();
        for r in rows {
            let model = r
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let n = r.get("n").and_then(Value::as_i64).unwrap_or(0);
            let errors = r.get("errors").and_then(Value::as_i64).unwrap_or(0);
            let penalty = if n < 5 {
                0
            } else if errors as f64 / n as f64 >= 0.8 {
                8
            } else if errors as f64 / n as f64 >= 0.5 {
                4
            } else {
                0
            };
            out.insert(model, penalty);
        }
        Ok(out)
    }

    /// `removeModel(id)` / `removeModels(providerId)` (DB half; the
    /// in-memory catalog lives in the gateway state).
    pub fn remove_model(&self, id: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM models WHERE id=?1", params![id])?;
        Ok(())
    }

    pub fn clear_requests(&self) -> Result<()> {
        self.conn.execute_batch("DELETE FROM requests")?;
        Ok(())
    }
}
