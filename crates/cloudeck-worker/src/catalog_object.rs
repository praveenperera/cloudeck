//! Deployment-wide queue catalog Durable Object
//!
//! The `durable_object` attribute macro generates the JavaScript-facing
//! constructor and handlers, which carry no documentation of their own, so the
//! documentation lint is relaxed for this module alone.

#![allow(missing_docs)]

use cloudeck_core::WorkQueueId;
use serde::{Deserialize, Serialize};
use worker::{DurableObject, Env, Request, Response, Result, SqlStorage, State, durable_object};

use crate::{
    authority::{AUTHORITY_HEADER, GatewayAuthority},
    gateway::route_error,
    unix_seconds,
};

pub(crate) const CATALOG_NAMESPACE_BINDING: &str = "QUEUE_CATALOG";
pub(crate) const CATALOG_OBJECT_NAME: &str = "deployment";
const DEFAULT_CATALOG_PAGE_LIMIT: u16 = 50;
const MAX_CATALOG_PAGE_LIMIT: u16 = 100;
const MAX_QUEUE_LABEL_BYTES: usize = 80;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogEnsureRequest {
    pub queue_id: WorkQueueId,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogPutRequest {
    pub queue_id: WorkQueueId,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CatalogEntry {
    pub queue_id: WorkQueueId,
    pub label: Option<String>,
    pub registered_at_unix_seconds: i64,
    pub updated_at_unix_seconds: i64,
}

#[derive(Debug, Serialize)]
struct CatalogPage {
    pub queues: Vec<CatalogEntry>,
    pub next_before_queue_id: Option<WorkQueueId>,
}

#[durable_object]
/// Stores the deployment-wide list of initialized queues and their labels
pub struct QueueCatalogDurableObject {
    state: State,
}

impl DurableObject for QueueCatalogDurableObject {
    fn new(state: State, _env: Env) -> Self {
        Self { state }
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        let authority = gateway_authority(&request);
        let now = unix_seconds();
        let mut request = request;
        match request.path().as_str() {
            "/ensure" if authority == GatewayAuthority::Admin => {
                self.ensure(&mut request, now).await
            }
            "/put" if authority == GatewayAuthority::Operator => self.put(&mut request, now).await,
            "/list" if authority == GatewayAuthority::Operator => self.list(&request),
            "/ensure" | "/put" | "/list" => route_error(
                401,
                "unauthorized",
                "queue catalog needs the correct authority",
            ),
            _ => route_error(404, "not_found", "unknown queue catalog route"),
        }
    }
}

impl QueueCatalogDurableObject {
    async fn ensure(&self, request: &mut Request, now: i64) -> Result<Response> {
        let Some(request) = read_json::<CatalogEnsureRequest>(request).await else {
            return route_error(400, "invalid_request", "queue catalog body is not valid");
        };
        let sql = self.state.storage().sql();
        create_schema(&sql)?;
        sql.exec(
            "INSERT OR IGNORE INTO queues \
             (queue_id, label, registered_at, updated_at) VALUES (?, NULL, ?, ?)",
            Some(vec![
                request.queue_id.as_str().into(),
                now.into(),
                now.into(),
            ]),
        )?;
        respond_entry(&sql, &request.queue_id)
    }

    async fn put(&self, request: &mut Request, now: i64) -> Result<Response> {
        let Some(request) = read_json::<CatalogPutRequest>(request).await else {
            return route_error(400, "invalid_request", "queue catalog body is not valid");
        };
        let label = match normalize_label(request.label) {
            Ok(label) => label,
            Err(message) => return route_error(400, "invalid_request", message),
        };
        let sql = self.state.storage().sql();
        create_schema(&sql)?;
        sql.exec(
            "INSERT INTO queues (queue_id, label, registered_at, updated_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT(queue_id) DO UPDATE SET label = excluded.label, \
             updated_at = excluded.updated_at",
            Some(vec![
                request.queue_id.as_str().into(),
                label
                    .clone()
                    .map_or(worker::SqlStorageValue::Null, Into::into),
                now.into(),
                now.into(),
            ]),
        )?;
        respond_entry(&sql, &request.queue_id)
    }

    fn list(&self, request: &Request) -> Result<Response> {
        let (before, limit) = match list_query(request) {
            Ok(query) => query,
            Err(message) => return route_error(400, "invalid_request", message),
        };
        let sql = self.state.storage().sql();
        if !schema_present(&sql)? {
            return Response::from_json(&CatalogPage {
                queues: Vec::new(),
                next_before_queue_id: None,
            });
        }
        let mut bindings = Vec::new();
        let filter = if let Some(before) = before {
            bindings.push(before.as_str().into());
            "WHERE queue_id < ?"
        } else {
            ""
        };
        bindings.push(i64::from(limit + 1).into());
        let rows = sql
            .exec(
                &format!(
                    "SELECT queue_id, label, registered_at, updated_at FROM queues \
                     {filter} ORDER BY queue_id DESC LIMIT ?"
                ),
                Some(bindings),
            )?
            .to_array::<CatalogEntryDto>()?;
        let mut queues = rows
            .into_iter()
            .map(CatalogEntryDto::into_entry)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let has_more = queues.len() > usize::from(limit);
        if has_more {
            queues.pop();
        }
        let next_before_queue_id = has_more
            .then(|| queues.last().map(|entry| entry.queue_id.clone()))
            .flatten();
        Response::from_json(&CatalogPage {
            queues,
            next_before_queue_id,
        })
    }
}

fn create_schema(sql: &SqlStorage) -> Result<()> {
    sql.exec(
        "CREATE TABLE IF NOT EXISTS queues (\
         queue_id TEXT PRIMARY KEY, label TEXT, registered_at INTEGER NOT NULL, \
         updated_at INTEGER NOT NULL)",
        None,
    )?;
    Ok(())
}

fn schema_present(sql: &SqlStorage) -> Result<bool> {
    let rows = sql
        .exec(
            "SELECT COUNT(*) AS count FROM sqlite_master \
             WHERE type = 'table' AND name = 'queues'",
            None,
        )?
        .to_array::<CountDto>()?;
    Ok(rows.first().is_some_and(|row| row.count > 0))
}

fn respond_entry(sql: &SqlStorage, queue_id: &WorkQueueId) -> Result<Response> {
    let entry = sql
        .exec(
            "SELECT queue_id, label, registered_at, updated_at FROM queues WHERE queue_id = ?",
            Some(vec![queue_id.as_str().into()]),
        )?
        .to_array::<CatalogEntryDto>()?
        .into_iter()
        .next()
        .ok_or_else(|| worker::Error::RustError("queue catalog write disappeared".to_owned()))?
        .into_entry()?;
    Response::from_json(&entry)
}

async fn read_json<T: for<'de> Deserialize<'de>>(request: &mut Request) -> Option<T> {
    serde_json::from_str(&request.text().await.ok()?).ok()
}

fn list_query(request: &Request) -> std::result::Result<(Option<WorkQueueId>, u16), &'static str> {
    let url = request.url().map_err(|_| "queue catalog URL is invalid")?;
    let mut before = None;
    let mut limit = DEFAULT_CATALOG_PAGE_LIMIT;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "before_queue_id" => {
                before = Some(
                    value
                        .parse()
                        .map_err(|_| "before_queue_id must be a canonical UUIDv7")?,
                );
            }
            "limit" => {
                limit = value
                    .parse()
                    .map_err(|_| "catalog limit must be an integer from 1 to 100")?;
            }
            _ => return Err("queue catalog query contains an unknown field"),
        }
    }
    if limit == 0 || limit > MAX_CATALOG_PAGE_LIMIT {
        return Err("catalog limit must be an integer from 1 to 100");
    }
    Ok((before, limit))
}

fn normalize_label(label: Option<String>) -> std::result::Result<Option<String>, &'static str> {
    let Some(label) = label else {
        return Ok(None);
    };
    let label = label.trim().to_owned();
    if label.is_empty()
        || label.len() > MAX_QUEUE_LABEL_BYTES
        || label.chars().any(char::is_control)
    {
        return Err("queue label must contain 1 to 80 UTF-8 bytes without control characters");
    }
    Ok(Some(label))
}

fn gateway_authority(request: &Request) -> GatewayAuthority {
    request
        .headers()
        .get(AUTHORITY_HEADER)
        .ok()
        .flatten()
        .map_or(GatewayAuthority::Anonymous, |value| {
            GatewayAuthority::parse(&value)
        })
}

#[derive(Deserialize)]
struct CatalogEntryDto {
    queue_id: String,
    label: Option<String>,
    registered_at: i64,
    updated_at: i64,
}

impl CatalogEntryDto {
    fn into_entry(self) -> Result<CatalogEntry> {
        Ok(CatalogEntry {
            queue_id: self.queue_id.parse().map_err(|_| {
                worker::Error::RustError("stored catalog queue id is invalid".into())
            })?,
            label: self.label,
            registered_at_unix_seconds: self.registered_at,
            updated_at_unix_seconds: self.updated_at,
        })
    }
}

#[derive(Deserialize)]
struct CountDto {
    count: u64,
}

#[cfg(test)]
mod tests {
    use super::{MAX_QUEUE_LABEL_BYTES, normalize_label};

    #[test]
    fn queue_labels_are_trimmed_and_bounded() {
        assert_eq!(
            normalize_label(Some("  nightly scan  ".into())).unwrap(),
            Some("nightly scan".into())
        );
        assert!(normalize_label(Some(String::new())).is_err());
        assert!(normalize_label(Some("x".repeat(MAX_QUEUE_LABEL_BYTES + 1))).is_err());
        assert!(normalize_label(Some("bad\nlabel".into())).is_err());
        assert_eq!(normalize_label(None).unwrap(), None);
    }
}
