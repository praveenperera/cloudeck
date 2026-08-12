//! CloudDeck's Cloudflare Worker gateway and its SQLite-backed queue objects
//!
//! One deployment holds both halves. The [`gateway`] routes a request to the
//! Durable Object named by its queue id, and that object owns every durable
//! decision for the queue: authentication against the stored worker verifier,
//! transitions, mutation replay, the event audit, and lease-expiry alarms.
//!
//! The [`service`] module holds the transitions as synchronous functions over a
//! [`store::QueueStore`], so they run and are tested away from the Worker
//! runtime. The Worker glue stays thin on purpose.

#![deny(missing_docs)]

pub mod authority;
pub mod catalog_object;
pub mod gateway;
pub mod pool_object;
pub mod profile_object;
pub mod queue_object;
pub mod service;
pub mod store;
pub mod wire;

use worker::{Context, Date, Env, Request, Response, Result, event};

/// Serves every inbound HTTP request through the stateless gateway
#[event(fetch)]
pub async fn fetch(request: Request, env: Env, _context: Context) -> Result<Response> {
    let response = gateway::route(request, env).await?;
    // Durable Object fetch responses have immutable header guards
    let headers = response.headers().clone();
    headers.set("cache-control", "private, no-store")?;
    headers.set("vary", "authorization")?;

    Ok(response.with_headers(headers))
}

/// Returns the runtime's current time in whole Unix seconds
///
/// Time comes from the Workers runtime rather than from a domain type, so
/// nothing in [`service`] or [`cloudeck_core`] reads a clock.
#[must_use]
pub fn unix_seconds() -> i64 {
    (Date::now().as_millis() / 1_000) as i64
}
