#![forbid(unsafe_code)]

mod burp;
pub mod export;
mod har;

pub use export::{export_burp_xml, export_curl, export_markdown, export_raw_http};

use looper_core::{
    CookieEntry, ExchangeSummary, Finding, HeaderPair, HistoryFilter, HttpExchange, LooperError,
    MatchReplaceRule, Result, SavedFlow, ScopeRule, SessionProfile, Severity, WsDirection,
    WsMessage,
};
use rusqlite::{params, types::Value, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

const MAX_FTS_BODY_BYTES: usize = 512 * 1024;
const META_SCOPE_RULES: &str = "scope_rules";
const META_MATCH_RULES: &str = "match_rules";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreStats {
    pub exchange_count: u64,
    pub ws_count: u64,
    pub session_count: u64,
    pub finding_count: u64,
    pub unique_hosts: u64,
}

pub struct LooperStore {
    conn: Mutex<Connection>,
}

impl LooperStore {
    /// Open (or create) a SQLite-backed project store at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path).map_err(store_err)?;
        Self::from_connection(conn)
    }

    /// Open an in-memory SQLite project store.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(store_err)?;
        Self::from_connection(conn)
    }

    fn from_connection(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(store_err)?;

        conn.execute_batch(SCHEMA_SQL).map_err(store_err)?;

        // Non-destructive migration for existing project DBs: add `cookies_json` to `sessions`.
        let has_cookies_col: bool = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(sessions)")
                .map_err(store_err)?;
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(store_err)?
                .filter_map(|r| r.ok())
                .collect();
            cols.iter().any(|c| c == "cookies_json")
        };
        if !has_cookies_col {
            conn.execute(
                "ALTER TABLE sessions ADD COLUMN cookies_json TEXT NOT NULL DEFAULT '[]'",
                [],
            )
            .map_err(store_err)?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|e| LooperError::Store(format!("store mutex poisoned: {e}")))
    }

    /// Insert an HTTP exchange and index it in FTS5. Returns the assigned row id.
    pub fn insert_exchange(&self, ex: &HttpExchange) -> Result<i64> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(store_err)?;

        let req_headers_json = serde_json::to_string(&ex.req_headers)?;
        let res_headers_json = serde_json::to_string(&ex.res_headers)?;
        let tags_json = serde_json::to_string(&ex.tags)?;

        tx.execute(
            "INSERT INTO exchanges (
                timestamp_ms, scheme, host, port, method, path, query, http_version,
                req_headers, req_body, status, res_headers, res_body, duration_ms,
                content_type, tags, note, source
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                ex.timestamp_ms,
                ex.scheme,
                ex.host,
                i64::from(ex.port),
                ex.method,
                ex.path,
                ex.query,
                ex.http_version,
                req_headers_json,
                ex.req_body,
                ex.status.map(i64::from),
                res_headers_json,
                ex.res_body,
                ex.duration_ms as i64,
                ex.content_type,
                tags_json,
                ex.note,
                ex.source,
            ],
        )
        .map_err(store_err)?;

        let id = tx.last_insert_rowid();

        let req_headers_text = format_headers_for_fts(&ex.req_headers);
        let res_headers_text = format_headers_for_fts(&ex.res_headers);
        let req_body_text = body_for_fts(&ex.req_body);
        let res_body_text = body_for_fts(&ex.res_body);

        tx.execute(
            "INSERT INTO exchanges_fts (
                rowid, host, path, query, req_headers_text, req_body_text, res_headers_text, res_body_text
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                ex.host,
                ex.path,
                ex.query.as_deref().unwrap_or(""),
                req_headers_text,
                req_body_text,
                res_headers_text,
                res_body_text,
            ],
        )
        .map_err(store_err)?;

        tx.commit().map_err(store_err)?;
        Ok(id)
    }

    /// Fetch a full HTTP exchange by id.
    pub fn get_exchange(&self, id: i64) -> Result<Option<HttpExchange>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT id, timestamp_ms, scheme, host, port, method, path, query, http_version,
                        req_headers, req_body, status, res_headers, res_body, duration_ms,
                        content_type, tags, note, source
                 FROM exchanges WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, Vec<u8>>(10)?,
                        r.get::<_, Option<i64>>(11)?,
                        r.get::<_, String>(12)?,
                        r.get::<_, Vec<u8>>(13)?,
                        r.get::<_, i64>(14)?,
                        r.get::<_, Option<String>>(15)?,
                        r.get::<_, String>(16)?,
                        r.get::<_, Option<String>>(17)?,
                        r.get::<_, String>(18)?,
                    ))
                },
            )
            .optional()
            .map_err(store_err)?;

        let Some((
            id,
            timestamp_ms,
            scheme,
            host,
            port,
            method,
            path,
            query,
            http_version,
            req_headers_json,
            req_body,
            status,
            res_headers_json,
            res_body,
            duration_ms,
            content_type,
            tags_json,
            note,
            source,
        )) = row
        else {
            return Ok(None);
        };

        let req_headers: Vec<HeaderPair> = serde_json::from_str(&req_headers_json)?;
        let res_headers: Vec<HeaderPair> = serde_json::from_str(&res_headers_json)?;
        let tags: Vec<String> = serde_json::from_str(&tags_json)?;

        Ok(Some(HttpExchange {
            id,
            timestamp_ms,
            scheme,
            host,
            port: u16::try_from(port).unwrap_or(0),
            method,
            path,
            query,
            http_version,
            req_headers,
            req_body,
            status: status.and_then(|s| u16::try_from(s).ok()),
            res_headers,
            res_body,
            duration_ms: u64::try_from(duration_ms).unwrap_or(0),
            content_type,
            tags,
            note,
            source,
        }))
    }

    /// Query exchange summaries using FTS5 (when `filter.search` is set) and structured SQL filters.
    pub fn query_history(&self, filter: &HistoryFilter) -> Result<Vec<ExchangeSummary>> {
        let conn = self.lock_conn()?;
        let search = filter
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match self.run_history_query(&conn, filter, search, false) {
            Ok(rows) => Ok(rows),
            Err(e) if search.is_some() => {
                // If raw FTS5 syntax failed (e.g. paths with `/` or `-`), retry as a quoted phrase.
                self.run_history_query(&conn, filter, search, true)
                    .map_err(|_| e)
            }
            Err(e) => Err(e),
        }
    }

    fn run_history_query(
        &self,
        conn: &Connection,
        filter: &HistoryFilter,
        search: Option<&str>,
        quote_fts: bool,
    ) -> Result<Vec<ExchangeSummary>> {
        let mut sql = String::from(
            "SELECT e.id, e.timestamp_ms, e.scheme, e.host, e.port, e.method, e.path, e.query,
                    e.status, LENGTH(e.req_body), LENGTH(e.res_body), e.duration_ms,
                    e.content_type, e.tags, e.source
             FROM exchanges e",
        );
        let mut conditions: Vec<&str> = Vec::new();
        let mut values: Vec<Value> = Vec::new();

        if let Some(q) = search {
            sql.push_str(" JOIN exchanges_fts fts ON fts.rowid = e.id");
            conditions.push("exchanges_fts MATCH ?");
            let fts_query = if quote_fts {
                format!("\"{}\"", q.replace('"', "\"\""))
            } else {
                q.to_string()
            };
            values.push(Value::Text(fts_query));
        }

        if let Some(ref host) = filter.host {
            conditions.push("LOWER(e.host) = LOWER(?)");
            values.push(Value::Text(host.clone()));
        }
        if let Some(ref method) = filter.method {
            conditions.push("LOWER(e.method) = LOWER(?)");
            values.push(Value::Text(method.clone()));
        }
        if let Some(status) = filter.status {
            conditions.push("e.status = ?");
            values.push(Value::Integer(i64::from(status)));
        }
        if let Some(status_min) = filter.status_min {
            conditions.push("e.status >= ?");
            values.push(Value::Integer(i64::from(status_min)));
        }
        if let Some(status_max) = filter.status_max {
            conditions.push("e.status <= ?");
            values.push(Value::Integer(i64::from(status_max)));
        }
        if let Some(ref ct) = filter.content_type {
            conditions.push("LOWER(COALESCE(e.content_type, '')) LIKE '%' || LOWER(?) || '%'");
            values.push(Value::Text(ct.clone()));
        }
        if let Some(ref path_contains) = filter.path_contains {
            conditions.push("e.path LIKE '%' || ? || '%'");
            values.push(Value::Text(path_contains.clone()));
        }
        if let Some(ref path_prefix) = filter.path_prefix {
            conditions.push("e.path LIKE ? || '%'");
            values.push(Value::Text(path_prefix.clone()));
        }
        if let Some(ref tag) = filter.tag {
            conditions.push("EXISTS (SELECT 1 FROM json_each(e.tags) WHERE value = ?)");
            values.push(Value::Text(tag.clone()));
        }
        if let Some(ref source) = filter.source {
            conditions.push("e.source = ?");
            values.push(Value::Text(source.clone()));
        }

        // Exact header search across both req_headers and res_headers (JSON arrays of {name, value})
        let (eff_hname, eff_hval): (Option<String>, Option<String>) =
            if let Some(ref raw_h) = filter.header {
                if let Some((n, v)) = raw_h.split_once(':') {
                    let n = n.trim();
                    let v = v.trim();
                    (
                        filter.header_name.clone().or_else(|| {
                            if n.is_empty() {
                                None
                            } else {
                                Some(n.to_string())
                            }
                        }),
                        filter.header_value.clone().or_else(|| {
                            if v.is_empty() {
                                None
                            } else {
                                Some(v.to_string())
                            }
                        }),
                    )
                } else {
                    let t = raw_h.trim();
                    (
                        filter.header_name.clone(),
                        filter.header_value.clone().or_else(|| {
                            if t.is_empty() {
                                None
                            } else {
                                Some(t.to_string())
                            }
                        }),
                    )
                }
            } else {
                (filter.header_name.clone(), filter.header_value.clone())
            };

        match (eff_hname, eff_hval) {
            (Some(hn), Some(hv)) => {
                conditions.push(
                    "(EXISTS (SELECT 1 FROM json_each(e.req_headers) WHERE LOWER(json_extract(value, '$.name')) = LOWER(?) AND LOWER(json_extract(value, '$.value')) LIKE '%' || LOWER(?) || '%') \
                     OR EXISTS (SELECT 1 FROM json_each(e.res_headers) WHERE LOWER(json_extract(value, '$.name')) = LOWER(?) AND LOWER(json_extract(value, '$.value')) LIKE '%' || LOWER(?) || '%'))",
                );
                values.push(Value::Text(hn.clone()));
                values.push(Value::Text(hv.clone()));
                values.push(Value::Text(hn));
                values.push(Value::Text(hv));
            }
            (Some(hn), None) => {
                conditions.push(
                    "(EXISTS (SELECT 1 FROM json_each(e.req_headers) WHERE LOWER(json_extract(value, '$.name')) = LOWER(?)) \
                     OR EXISTS (SELECT 1 FROM json_each(e.res_headers) WHERE LOWER(json_extract(value, '$.name')) = LOWER(?)))",
                );
                values.push(Value::Text(hn.clone()));
                values.push(Value::Text(hn));
            }
            (None, Some(hv)) => {
                conditions.push(
                    "(EXISTS (SELECT 1 FROM json_each(e.req_headers) WHERE LOWER(json_extract(value, '$.value')) LIKE '%' || LOWER(?) || '%' OR LOWER(json_extract(value, '$.name')) LIKE '%' || LOWER(?) || '%') \
                     OR EXISTS (SELECT 1 FROM json_each(e.res_headers) WHERE LOWER(json_extract(value, '$.value')) LIKE '%' || LOWER(?) || '%' OR LOWER(json_extract(value, '$.name')) LIKE '%' || LOWER(?) || '%'))",
                );
                values.push(Value::Text(hv.clone()));
                values.push(Value::Text(hv.clone()));
                values.push(Value::Text(hv.clone()));
                values.push(Value::Text(hv));
            }
            (None, None) => {}
        }

        if !conditions.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conditions.join(" AND "));
        }

        sql.push_str(" ORDER BY e.id ASC");

        match (filter.limit, filter.offset) {
            (Some(limit), Some(offset)) => {
                sql.push_str(" LIMIT ? OFFSET ?");
                values.push(Value::Integer(limit as i64));
                values.push(Value::Integer(offset as i64));
            }
            (Some(limit), None) => {
                sql.push_str(" LIMIT ?");
                values.push(Value::Integer(limit as i64));
            }
            (None, Some(offset)) => {
                sql.push_str(" LIMIT -1 OFFSET ?");
                values.push(Value::Integer(offset as i64));
            }
            (None, None) => {}
        }

        let mut stmt = conn.prepare(&sql).map_err(store_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(values), |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, i64>(11)?,
                    r.get::<_, Option<String>>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, String>(14)?,
                ))
            })
            .map_err(store_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                timestamp_ms,
                scheme,
                host,
                port,
                method,
                path,
                query,
                status,
                req_len,
                res_len,
                duration_ms,
                content_type,
                tags_json,
                source,
            ) = row.map_err(store_err)?;
            let tags: Vec<String> = serde_json::from_str(&tags_json)?;
            out.push(ExchangeSummary {
                id,
                timestamp_ms,
                scheme,
                host,
                port: u16::try_from(port).unwrap_or(0),
                method,
                path,
                query,
                status: status.and_then(|s| u16::try_from(s).ok()),
                req_len: usize::try_from(req_len).unwrap_or(0),
                res_len: usize::try_from(res_len).unwrap_or(0),
                duration_ms: u64::try_from(duration_ms).unwrap_or(0),
                content_type,
                tags,
                source,
            });
        }

        Ok(out)
    }

    /// Add a tag to an exchange (idempotent if already present).
    pub fn add_tag(&self, id: i64, tag: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        let tags_json: Option<String> = conn
            .query_row(
                "SELECT tags FROM exchanges WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(store_err)?;

        let Some(tags_json) = tags_json else {
            return Err(LooperError::Store(format!("exchange {id} not found")));
        };

        let mut tags: Vec<String> = serde_json::from_str(&tags_json)?;
        if !tags.iter().any(|t| t == tag) {
            tags.push(tag.to_string());
            let updated = serde_json::to_string(&tags)?;
            conn.execute(
                "UPDATE exchanges SET tags = ?1 WHERE id = ?2",
                params![updated, id],
            )
            .map_err(store_err)?;
        }
        Ok(())
    }

    /// Set or clear the note on an exchange.
    pub fn set_note(&self, id: i64, note: Option<&str>) -> Result<()> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE exchanges SET note = ?1 WHERE id = ?2",
                params![note, id],
            )
            .map_err(store_err)?;
        if changed == 0 {
            return Err(LooperError::Store(format!("exchange {id} not found")));
        }
        Ok(())
    }

    /// Insert a WebSocket message associated with an exchange. Returns the assigned row id.
    pub fn insert_ws_message(&self, msg: &WsMessage) -> Result<i64> {
        let conn = self.lock_conn()?;
        let direction = ws_direction_to_str(msg.direction);
        conn.execute(
            "INSERT INTO ws_messages (exchange_id, timestamp_ms, direction, opcode, payload)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                msg.exchange_id,
                msg.timestamp_ms,
                direction,
                msg.opcode,
                msg.payload,
            ],
        )
        .map_err(store_err)?;
        Ok(conn.last_insert_rowid())
    }

    /// List all WebSocket messages for a given exchange in insertion order.
    pub fn list_ws_messages(&self, exchange_id: i64) -> Result<Vec<WsMessage>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, exchange_id, timestamp_ms, direction, opcode, payload
                 FROM ws_messages WHERE exchange_id = ?1 ORDER BY id ASC",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map(params![exchange_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                ))
            })
            .map_err(store_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (id, exchange_id, timestamp_ms, dir_str, opcode, payload) =
                row.map_err(store_err)?;
            let direction = ws_direction_from_str(&dir_str)?;
            out.push(WsMessage {
                id,
                exchange_id,
                timestamp_ms,
                direction,
                opcode,
                payload,
            });
        }
        Ok(out)
    }

    /// Insert or update a named session profile.
    pub fn upsert_session(&self, profile: &SessionProfile) -> Result<()> {
        let conn = self.lock_conn()?;
        let set_headers = serde_json::to_string(&profile.set_headers)?;
        let remove_headers = serde_json::to_string(&profile.remove_headers)?;
        let cookies_json = serde_json::to_string(&profile.cookies)?;
        conn.execute(
            "INSERT INTO sessions (name, description, set_headers, remove_headers, cookies_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(name) DO UPDATE SET
                 description = excluded.description,
                 set_headers = excluded.set_headers,
                 remove_headers = excluded.remove_headers,
                 cookies_json = excluded.cookies_json",
            params![
                profile.name,
                profile.description,
                set_headers,
                remove_headers,
                cookies_json,
            ],
        )
        .map_err(store_err)?;
        Ok(())
    }

    /// Fetch a named session profile.
    pub fn get_session(&self, name: &str) -> Result<Option<SessionProfile>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT name, description, set_headers, remove_headers, cookies_json
                 FROM sessions WHERE name = ?1",
                params![name],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(store_err)?;

        let Some((name, description, set_headers_json, remove_headers_json, cookies_json)) = row
        else {
            return Ok(None);
        };
        let set_headers: BTreeMap<String, String> = serde_json::from_str(&set_headers_json)?;
        let remove_headers: Vec<String> = serde_json::from_str(&remove_headers_json)?;
        let cookies: Vec<CookieEntry> = serde_json::from_str(&cookies_json).unwrap_or_default();
        Ok(Some(SessionProfile {
            name,
            description,
            set_headers,
            remove_headers,
            cookies,
        }))
    }

    /// List all session profiles sorted by name.
    pub fn list_sessions(&self) -> Result<Vec<SessionProfile>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT name, description, set_headers, remove_headers, cookies_json
                 FROM sessions ORDER BY name ASC",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(store_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (name, description, set_headers_json, remove_headers_json, cookies_json) =
                row.map_err(store_err)?;
            let set_headers: BTreeMap<String, String> = serde_json::from_str(&set_headers_json)?;
            let remove_headers: Vec<String> = serde_json::from_str(&remove_headers_json)?;
            let cookies: Vec<CookieEntry> = serde_json::from_str(&cookies_json).unwrap_or_default();
            out.push(SessionProfile {
                name,
                description,
                set_headers,
                remove_headers,
                cookies,
            });
        }
        Ok(out)
    }

    /// Delete a session profile by name. Returns true if a row was deleted.
    pub fn delete_session(&self, name: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute("DELETE FROM sessions WHERE name = ?1", params![name])
            .map_err(store_err)?;
        Ok(changed > 0)
    }

    /// Insert or update a named multi-step flow.
    pub fn upsert_flow(&self, flow: &SavedFlow) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO flows (name, description, steps_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET
                 description = excluded.description,
                 steps_json = excluded.steps_json,
                 created_at_ms = excluded.created_at_ms",
            params![flow.name, flow.description, flow.steps_json, flow.created_at_ms],
        )
        .map_err(store_err)?;
        Ok(())
    }

    /// Fetch a saved flow by name.
    pub fn get_flow(&self, name: &str) -> Result<Option<SavedFlow>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT name, description, steps_json, created_at_ms FROM flows WHERE name = ?1",
            params![name],
            |r| {
                Ok(SavedFlow {
                    name: r.get(0)?,
                    description: r.get(1)?,
                    steps_json: r.get(2)?,
                    created_at_ms: r.get(3)?,
                })
            },
        )
        .optional()
        .map_err(store_err)
    }

    /// List all saved flows sorted by name.
    pub fn list_flows(&self) -> Result<Vec<SavedFlow>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT name, description, steps_json, created_at_ms FROM flows ORDER BY name ASC")
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SavedFlow {
                    name: r.get(0)?,
                    description: r.get(1)?,
                    steps_json: r.get(2)?,
                    created_at_ms: r.get(3)?,
                })
            })
            .map_err(store_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(store_err)?);
        }
        Ok(out)
    }

    /// Delete a saved flow by name.
    pub fn delete_flow(&self, name: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute("DELETE FROM flows WHERE name = ?1", params![name])
            .map_err(store_err)?;
        Ok(changed > 0)
    }

    /// Insert a finding. Returns the assigned row id.
    pub fn insert_finding(&self, f: &Finding) -> Result<i64> {
        let conn = self.lock_conn()?;
        let severity = severity_to_str(f.severity);
        conn.execute(
            "INSERT INTO findings (timestamp_ms, exchange_id, title, category, severity, detail, host, path)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                f.timestamp_ms,
                f.exchange_id,
                f.title,
                f.category,
                severity,
                f.detail,
                f.host,
                f.path,
            ],
        )
        .map_err(store_err)?;
        Ok(conn.last_insert_rowid())
    }

    /// List all findings in insertion order.
    pub fn list_findings(&self) -> Result<Vec<Finding>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp_ms, exchange_id, title, category, severity, detail, host, path
                 FROM findings ORDER BY id ASC",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                ))
            })
            .map_err(store_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (id, timestamp_ms, exchange_id, title, category, sev_str, detail, host, path) =
                row.map_err(store_err)?;
            let severity = severity_from_str(&sev_str)?;
            out.push(Finding {
                id,
                timestamp_ms,
                exchange_id,
                title,
                category,
                severity,
                detail,
                host,
                path,
            });
        }
        Ok(out)
    }

    /// Save scope rules in the `meta` table.
    pub fn save_scope_rules(&self, rules: &[ScopeRule]) -> Result<()> {
        let json = serde_json::to_string(rules)?;
        self.set_meta(META_SCOPE_RULES, &json)
    }

    /// Load scope rules from the `meta` table (empty if not set).
    pub fn load_scope_rules(&self) -> Result<Vec<ScopeRule>> {
        match self.get_meta(META_SCOPE_RULES)? {
            Some(json) => Ok(serde_json::from_str(&json)?),
            None => Ok(Vec::new()),
        }
    }

    /// Save match-and-replace rules in the `meta` table.
    pub fn save_match_rules(&self, rules: &[MatchReplaceRule]) -> Result<()> {
        let json = serde_json::to_string(rules)?;
        self.set_meta(META_MATCH_RULES, &json)
    }

    /// Load match-and-replace rules from the `meta` table (empty if not set).
    pub fn load_match_rules(&self) -> Result<Vec<MatchReplaceRule>> {
        match self.get_meta(META_MATCH_RULES)? {
            Some(json) => Ok(serde_json::from_str(&json)?),
            None => Ok(Vec::new()),
        }
    }

    /// Set a key/value entry in the `meta` table.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map_err(store_err)?;
        Ok(())
    }

    /// Get a value from the `meta` table.
    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.lock_conn()?;
        conn.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
            r.get(0)
        })
        .optional()
        .map_err(store_err)
    }

    /// Compute aggregate statistics for the store.
    pub fn stats(&self) -> Result<StoreStats> {
        let conn = self.lock_conn()?;
        let exchange_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM exchanges", [], |r| r.get(0))
            .map_err(store_err)?;
        let ws_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM ws_messages", [], |r| r.get(0))
            .map_err(store_err)?;
        let session_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .map_err(store_err)?;
        let finding_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))
            .map_err(store_err)?;
        let unique_hosts: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT LOWER(host)) FROM exchanges",
                [],
                |r| r.get(0),
            )
            .map_err(store_err)?;

        Ok(StoreStats {
            exchange_count: u64::try_from(exchange_count).unwrap_or(0),
            ws_count: u64::try_from(ws_count).unwrap_or(0),
            session_count: u64::try_from(session_count).unwrap_or(0),
            finding_count: u64::try_from(finding_count).unwrap_or(0),
            unique_hosts: u64::try_from(unique_hosts).unwrap_or(0),
        })
    }
}

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS exchanges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    scheme TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT,
    http_version TEXT NOT NULL,
    req_headers TEXT NOT NULL,
    req_body BLOB NOT NULL,
    status INTEGER,
    res_headers TEXT NOT NULL,
    res_body BLOB NOT NULL,
    duration_ms INTEGER NOT NULL,
    content_type TEXT,
    tags TEXT NOT NULL,
    note TEXT,
    source TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_exchanges_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_exchanges_method ON exchanges(method);
CREATE INDEX IF NOT EXISTS idx_exchanges_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_exchanges_timestamp ON exchanges(timestamp_ms);
CREATE INDEX IF NOT EXISTS idx_exchanges_source ON exchanges(source);

CREATE VIRTUAL TABLE IF NOT EXISTS exchanges_fts USING fts5(
    host,
    path,
    query,
    req_headers_text,
    req_body_text,
    res_headers_text,
    res_body_text
);

CREATE TABLE IF NOT EXISTS ws_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    exchange_id INTEGER NOT NULL REFERENCES exchanges(id) ON DELETE CASCADE,
    timestamp_ms INTEGER NOT NULL,
    direction TEXT NOT NULL,
    opcode TEXT NOT NULL,
    payload BLOB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ws_messages_exchange ON ws_messages(exchange_id);

CREATE TABLE IF NOT EXISTS sessions (
    name TEXT PRIMARY KEY,
    description TEXT,
    set_headers TEXT NOT NULL,
    remove_headers TEXT NOT NULL,
    cookies_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS flows (
    name TEXT PRIMARY KEY,
    description TEXT,
    steps_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    exchange_id INTEGER REFERENCES exchanges(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    detail TEXT NOT NULL,
    host TEXT,
    path TEXT
);

CREATE INDEX IF NOT EXISTS idx_findings_exchange ON findings(exchange_id);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
";

fn store_err(e: rusqlite::Error) -> LooperError {
    LooperError::Store(e.to_string())
}

fn format_headers_for_fts(headers: &[HeaderPair]) -> String {
    let mut out = String::new();
    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&h.name);
        out.push_str(": ");
        out.push_str(&h.value);
    }
    out
}

fn body_for_fts(body: &[u8]) -> String {
    let slice = if body.len() > MAX_FTS_BODY_BYTES {
        &body[..MAX_FTS_BODY_BYTES]
    } else {
        body
    };
    String::from_utf8_lossy(slice).into_owned()
}

fn ws_direction_to_str(dir: WsDirection) -> &'static str {
    match dir {
        WsDirection::ClientToServer => "clienttoserver",
        WsDirection::ServerToClient => "servertoclient",
    }
}

fn ws_direction_from_str(s: &str) -> Result<WsDirection> {
    match s {
        "clienttoserver" => Ok(WsDirection::ClientToServer),
        "servertoclient" => Ok(WsDirection::ServerToClient),
        other => Err(LooperError::Store(format!("unknown ws direction: {other}"))),
    }
}

fn severity_to_str(sev: Severity) -> &'static str {
    match sev {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn severity_from_str(s: &str) -> Result<Severity> {
    match s {
        "info" => Ok(Severity::Info),
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(LooperError::Store(format!("unknown severity: {other}"))),
    }
}

/// Parse an absolute HTTP(S) URL into `(scheme, host, port, path, query)`.
pub(crate) fn parse_url_parts(url: &str) -> Option<(String, String, u16, String, Option<String>)> {
    let (scheme_raw, rest) = url.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port: u16 = match scheme.as_str() {
        "https" | "wss" => 443,
        _ => 80,
    };

    // Strip fragment if present.
    let rest = rest.split_once('#').map_or(rest, |(before, _)| before);

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() {
        return None;
    }

    // Strip userinfo if present.
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);

    let (host, port) = if host_port.starts_with('[') {
        // IPv6 literal: [::1]:8080 or [::1]
        let end_bracket = host_port.find(']')?;
        let h = &host_port[..=end_bracket];
        let after = &host_port[end_bracket + 1..];
        let p = if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse::<u16>().ok()?
        } else {
            default_port
        };
        (h.to_string(), p)
    } else if let Some((h, port_str)) = host_port.rsplit_once(':') {
        let p = port_str.parse::<u16>().ok()?;
        (h.to_string(), p)
    } else {
        (host_port.to_string(), default_port)
    };

    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (
            if p.is_empty() {
                "/".to_string()
            } else {
                p.to_string()
            },
            if q.is_empty() {
                None
            } else {
                Some(q.to_string())
            },
        ),
        None => (
            if path_and_query.is_empty() {
                "/".to_string()
            } else {
                path_and_query.to_string()
            },
            None,
        ),
    };

    Some((scheme, host, port, path, query))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use looper_core::MatchTarget;

    #[allow(clippy::too_many_arguments)]
    fn sample_exchange(
        host: &str,
        method: &str,
        path: &str,
        status: Option<u16>,
        req_body: &[u8],
        res_body: &[u8],
        content_type: Option<&str>,
        source: &str,
    ) -> HttpExchange {
        HttpExchange {
            id: 0,
            timestamp_ms: 1_700_000_000_000,
            scheme: "https".into(),
            host: host.into(),
            port: 443,
            method: method.into(),
            path: path.into(),
            query: Some("page=1&sort=asc".into()),
            http_version: "HTTP/1.1".into(),
            req_headers: vec![
                HeaderPair::new("Host", host),
                HeaderPair::new("Authorization", "Bearer secret-token-123"),
            ],
            req_body: req_body.to_vec(),
            status,
            res_headers: vec![HeaderPair::new(
                "Content-Type",
                content_type.unwrap_or("application/json"),
            )],
            res_body: res_body.to_vec(),
            duration_ms: 42,
            content_type: content_type.map(str::to_string),
            tags: vec!["initial".into()],
            note: Some("captured note".into()),
            source: source.into(),
        }
    }

    #[test]
    fn exchange_insert_get_tags_notes_and_stats() {
        let store = LooperStore::open_in_memory().unwrap();
        let ex = sample_exchange(
            "api.example.com",
            "POST",
            "/v1/orders",
            Some(201),
            br#"{"item":"widget"}"#,
            br#"{"order_id":"ord_99"}"#,
            Some("application/json"),
            "proxy",
        );

        let id = store.insert_exchange(&ex).unwrap();
        assert_eq!(id, 1);

        let loaded = store.get_exchange(id).unwrap().expect("exchange exists");
        assert_eq!(loaded.id, id);
        assert_eq!(loaded.host, "api.example.com");
        assert_eq!(loaded.method, "POST");
        assert_eq!(loaded.status, Some(201));
        assert_eq!(loaded.req_body, br#"{"item":"widget"}"#);
        assert_eq!(loaded.res_body, br#"{"order_id":"ord_99"}"#);
        assert_eq!(loaded.tags, vec!["initial"]);
        assert_eq!(loaded.note.as_deref(), Some("captured note"));

        store.add_tag(id, "idor").unwrap();
        store.add_tag(id, "idor").unwrap(); // idempotent
        store.set_note(id, Some("updated note")).unwrap();

        let updated = store.get_exchange(id).unwrap().unwrap();
        assert_eq!(updated.tags, vec!["initial", "idor"]);
        assert_eq!(updated.note.as_deref(), Some("updated note"));

        store.set_note(id, None).unwrap();
        assert_eq!(store.get_exchange(id).unwrap().unwrap().note, None);

        let stats = store.stats().unwrap();
        assert_eq!(stats.exchange_count, 1);
        assert_eq!(stats.unique_hosts, 1);
    }

    #[test]
    fn fts5_search_and_structured_filters() {
        let store = LooperStore::open_in_memory().unwrap();
        let id1 = store
            .insert_exchange(&sample_exchange(
                "api.example.com",
                "GET",
                "/v1/users/alice",
                Some(200),
                b"",
                br#"{"username":"alice","role":"admin"}"#,
                Some("application/json; charset=utf-8"),
                "proxy",
            ))
            .unwrap();
        let id2 = store
            .insert_exchange(&sample_exchange(
                "cdn.example.com",
                "POST",
                "/v2/upload",
                Some(403),
                br#"payload=forbidden_token"#,
                br#"<html>Access Denied</html>"#,
                Some("text/html"),
                "replay",
            ))
            .unwrap();
        store.add_tag(id2, "auth-fail").unwrap();

        // FTS5 search in response body
        let res = store
            .query_history(&HistoryFilter {
                search: Some("admin".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].id, id1);

        // FTS5 search in request body
        let res = store
            .query_history(&HistoryFilter {
                search: Some("forbidden_token".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].id, id2);

        // FTS5 search with path containing slashes (fallback phrase quoting)
        let res = store
            .query_history(&HistoryFilter {
                search: Some("/v1/users/alice".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].id, id1);

        // Structured filters: host, method, status_min/max, content_type, path_contains, tag, source
        let res = store
            .query_history(&HistoryFilter {
                host: Some("CDN.EXAMPLE.COM".into()),
                method: Some("post".into()),
                status_min: Some(400),
                status_max: Some(499),
                content_type: Some("html".into()),
                path_contains: Some("upload".into()),
                tag: Some("auth-fail".into()),
                source: Some("replay".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].id, id2);

        // Pagination: limit + offset
        let page = store
            .query_history(&HistoryFilter {
                limit: Some(1),
                offset: Some(1),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, id2);
    }

    #[test]
    fn ws_messages_sessions_findings_and_rules() {
        let store = LooperStore::open_in_memory().unwrap();
        let ex_id = store
            .insert_exchange(&sample_exchange(
                "ws.example.com",
                "GET",
                "/socket",
                Some(101),
                b"",
                b"",
                None,
                "proxy",
            ))
            .unwrap();

        let ws1 = store
            .insert_ws_message(&WsMessage {
                id: 0,
                exchange_id: ex_id,
                timestamp_ms: 100,
                direction: WsDirection::ClientToServer,
                opcode: "text".into(),
                payload: b"hello".to_vec(),
            })
            .unwrap();
        let ws2 = store
            .insert_ws_message(&WsMessage {
                id: 0,
                exchange_id: ex_id,
                timestamp_ms: 200,
                direction: WsDirection::ServerToClient,
                opcode: "binary".into(),
                payload: vec![0x01, 0x02, 0xff],
            })
            .unwrap();
        assert!(ws2 > ws1);

        let msgs = store.list_ws_messages(ex_id).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].direction, WsDirection::ClientToServer);
        assert_eq!(msgs[1].payload, vec![0x01, 0x02, 0xff]);

        // Sessions
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".into(), "Bearer admin".into());
        let profile = SessionProfile {
            name: "admin".into(),
            description: Some("Admin role".into()),
            set_headers: headers,
            remove_headers: vec!["X-Guest".into()],
            cookies: Vec::new(),
        };
        store.upsert_session(&profile).unwrap();
        let loaded = store.get_session("admin").unwrap().unwrap();
        assert_eq!(loaded.description.as_deref(), Some("Admin role"));
        assert_eq!(store.list_sessions().unwrap().len(), 1);
        assert!(store.delete_session("admin").unwrap());
        assert!(!store.delete_session("admin").unwrap());

        // Findings
        let fid = store
            .insert_finding(&Finding {
                id: 0,
                timestamp_ms: 300,
                exchange_id: Some(ex_id),
                title: "Missing HSTS".into(),
                category: "headers".into(),
                severity: Severity::Low,
                detail: "Strict-Transport-Security header not set".into(),
                host: Some("ws.example.com".into()),
                path: Some("/socket".into()),
            })
            .unwrap();
        assert_eq!(fid, 1);
        let findings = store.list_findings().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);

        // Scope & MatchReplace rules
        let scope_rules = vec![ScopeRule {
            include: true,
            host_pattern: "*.example.com".into(),
            path_prefix: Some("/api".into()),
        }];
        store.save_scope_rules(&scope_rules).unwrap();
        assert_eq!(store.load_scope_rules().unwrap().len(), 1);

        let match_rules = vec![MatchReplaceRule {
            name: "strip-etag".into(),
            enabled: true,
            target: MatchTarget::ResponseHeader,
            pattern: "^ETag:.*$".into(),
            replacement: "".into(),
        }];
        store.save_match_rules(&match_rules).unwrap();
        assert_eq!(store.load_match_rules().unwrap().len(), 1);

        let stats = store.stats().unwrap();
        assert_eq!(stats.exchange_count, 1);
        assert_eq!(stats.ws_count, 2);
        assert_eq!(stats.session_count, 0);
        assert_eq!(stats.finding_count, 1);
        assert_eq!(stats.unique_hosts, 1);
    }

    #[test]
    fn header_value_search_and_flows_crud() {
        let store = LooperStore::open_in_memory().unwrap();
        let mut hdr_ex = sample_exchange(
            "hdr.example.com",
            "GET",
            "/me",
            Some(200),
            b"",
            b"{}",
            Some("application/json"),
            "proxy",
        );
        hdr_ex
            .res_headers
            .push(HeaderPair::new("Set-Cookie", "sid=abc%2B1; Path=/"));
        store.insert_exchange(&hdr_ex).unwrap();

        let hdr_matches = store
            .query_history(&HistoryFilter {
                header_name: Some("Set-Cookie".into()),
                header_value: Some("abc%2B1".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(hdr_matches.len(), 1);
        let hdr_miss = store
            .query_history(&HistoryFilter {
                header_name: Some("Set-Cookie".into()),
                header_value: Some("nope".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(hdr_miss.is_empty());

        let flow = SavedFlow {
            name: "login-flow".into(),
            description: Some("2-step login".into()),
            steps_json: r#"[{"url":"https://api.example.com/login"}]"#.into(),
            created_at_ms: 1234,
        };
        store.upsert_flow(&flow).unwrap();
        let loaded_flow = store.get_flow("login-flow").unwrap().unwrap();
        assert_eq!(loaded_flow.description.as_deref(), Some("2-step login"));
        assert_eq!(store.list_flows().unwrap().len(), 1);
        assert!(store.delete_flow("login-flow").unwrap());
        assert!(!store.delete_flow("login-flow").unwrap());
    }

    #[test]
    fn har_round_trip() {
        let store1 = LooperStore::open_in_memory().unwrap();
        let ex_text = sample_exchange(
            "api.example.com",
            "POST",
            "/v1/items",
            Some(200),
            br#"{"name":"alpha"}"#,
            br#"{"ok":true}"#,
            Some("application/json"),
            "proxy",
        );
        let ex_bin = sample_exchange(
            "assets.example.com",
            "GET",
            "/logo.png",
            Some(200),
            b"",
            &[0x89, 0x50, 0x4E, 0x47, 0xFF, 0x00],
            Some("image/png"),
            "proxy",
        );
        store1.insert_exchange(&ex_text).unwrap();
        store1.insert_exchange(&ex_bin).unwrap();

        let har_json = store1.export_har(&HistoryFilter::default()).unwrap();

        let store2 = LooperStore::open_in_memory().unwrap();
        let imported = store2.import_har(&har_json).unwrap();
        assert_eq!(imported, 2);

        let first = store2.get_exchange(1).unwrap().unwrap();
        assert_eq!(first.host, "api.example.com");
        assert_eq!(first.method, "POST");
        assert_eq!(first.path, "/v1/items");
        assert_eq!(first.query.as_deref(), Some("page=1&sort=asc"));
        assert_eq!(first.req_body, br#"{"name":"alpha"}"#);
        assert_eq!(first.res_body, br#"{"ok":true}"#);
        assert_eq!(first.source, "import");

        let second = store2.get_exchange(2).unwrap().unwrap();
        assert_eq!(second.host, "assets.example.com");
        assert_eq!(second.res_body, vec![0x89, 0x50, 0x4E, 0x47, 0xFF, 0x00]);
    }

    #[test]
    fn burp_xml_import_base64_and_plain() {
        let raw_req = b"POST /api/login?next=/home HTTP/1.1\r\nHost: target.local\r\nContent-Type: application/json\r\n\r\n{\"u\":\"bob\"}";
        let raw_res = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=xyz\r\n\r\n{\"token\":\"abc\"}";

        let req_b64 = base64::engine::general_purpose::STANDARD.encode(raw_req);
        let res_b64 = base64::engine::general_purpose::STANDARD.encode(raw_res);

        let xml = format!(
            r#"<?xml version="1.0"?>
<items burpVersion="2024.1">
  <item>
    <time>2026-01-15T12:00:00Z</time>
    <url>https://target.local:8443/api/login?next=/home</url>
    <host>target.local</host>
    <port>8443</port>
    <protocol>https</protocol>
    <method>POST</method>
    <path>/api/login?next=/home</path>
    <request base64="true">{req_b64}</request>
    <status>200</status>
    <mimetype>JSON</mimetype>
    <response base64="true">{res_b64}</response>
    <comment>login capture</comment>
  </item>
</items>"#
        );

        let store = LooperStore::open_in_memory().unwrap();
        let imported = store.import_burp_xml(&xml).unwrap();
        assert_eq!(imported, 1);

        let ex = store.get_exchange(1).unwrap().unwrap();
        assert_eq!(ex.scheme, "https");
        assert_eq!(ex.host, "target.local");
        assert_eq!(ex.port, 8443);
        assert_eq!(ex.method, "POST");
        assert_eq!(ex.path, "/api/login");
        assert_eq!(ex.query.as_deref(), Some("next=/home"));
        assert_eq!(ex.status, Some(200));
        assert_eq!(ex.req_body, br#"{"u":"bob"}"#);
        assert_eq!(ex.res_body, br#"{"token":"abc"}"#);
        assert_eq!(ex.note.as_deref(), Some("login capture"));
        assert_eq!(ex.source, "import");
        assert_eq!(ex.res_header("set-cookie"), Some("sid=xyz"));

        // Verify FTS5 indexed the imported exchange
        let hits = store
            .query_history(&HistoryFilter {
                search: Some("token".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, 1);
    }
}
