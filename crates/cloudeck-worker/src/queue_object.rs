//! The Durable Object that owns one queue's durable state
//!
//! The `durable_object` attribute macro generates the JavaScript-facing
//! constructor and handlers, which carry no documentation of their own, so the
//! documentation lint is relaxed for this module alone.

#![allow(missing_docs)]

use cloudeck_core::{
    BootstrapSigningKey, ManagedQueueInitializationRequest, OperatorStatus, QueueDefinition,
    QueueIdentity, QueueInitializationResponse, QueueState, WORK_PROTOCOL_VERSION, WorkErrorCode,
    WorkHandshakeRequest, WorkHandshakeResponse, WorkHandshakeResult, WorkProtocolRequest,
    WorkProtocolResponse, WorkerCredential,
};
use worker::{
    DurableObject, Env, Request, Response, Result, State, console_error, durable::ScheduledTime,
    durable_object, js_sys, wasm_bindgen::JsValue,
};

use crate::{
    authority::{
        AUTHORITY_HEADER, BOOTSTRAP_SIGNING_KEY_BINDING, GatewayAuthority, QueueAuthority,
        bearer_credential,
    },
    gateway::{
        action_queue_id, handshake_error, handshake_error_with_message, protocol_error,
        protocol_error_with_message, route_error,
    },
    service::{
        QueueService, ServiceError,
        init::{QueueInitialization, QueueReservation},
    },
    store::{QueueRow, QueueStore, sqlite::SqliteQueueStore},
    unix_seconds,
    wire::{
        BootstrapExchangeRequest, BootstrapExchangeResponse, ManagedWorkerRegistrationRequest,
        ManagedWorkerRevocationRequest, ManagedWorkerStatusRequest, ManagedWorkerStatusResponse,
        QueueInitializationRequest, WorkerStatus,
    },
};

/// Delay before a retry when an alarm handler fails for a recoverable reason
///
/// Cloudflare retries a failing alarm a limited number of times, so the handler
/// schedules its own later alarm instead of relying on that budget.
const ALARM_RETRY_SECONDS: i64 = 30;

/// The durable owner of one queue's state
///
/// Cloudflare gives each object single-threaded execution, so one request runs
/// its whole read and write phase without interleaving. That is what lets the
/// transitions use plain reads and writes instead of compare-and-set, and what
/// makes the writes of one transition commit atomically.
#[durable_object(alarm)]
pub struct QueueDurableObject {
    state: State,
    env: Env,
}

impl DurableObject for QueueDurableObject {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        let mut request = request;
        let authority = gateway_authority(&request);
        let now = unix_seconds();
        match request.path().as_str() {
            "/init" => self.initialize(&mut request, authority, now).await,
            "/init-managed" => self.initialize_managed(&mut request, authority, now).await,
            "/status" => self.status(&mut request, authority, now).await,
            "/overview" => self.overview(&mut request, authority, now).await,
            "/identity" => self.identity(authority),
            "/definition" => self.definition(authority),
            "/work" => self.work(&mut request, authority, now).await,
            "/handshake" => self.handshake(&mut request, authority, now).await,
            "/managed-worker/register" => {
                self.register_managed_worker(&mut request, authority, now)
                    .await
            }
            "/managed-worker/status" => {
                self.managed_worker_status(&mut request, authority, now)
                    .await
            }
            "/managed-worker/revoke" => {
                self.revoke_managed_worker(&mut request, authority, now)
                    .await
            }
            "/bootstrap" => self.bootstrap(&mut request, now).await,
            _ => route_error(404, "not_found", "unknown durable object route"),
        }
    }

    /// Reaps every due lease, applies deadline policy, and reschedules itself
    ///
    /// Alarms are at-least-once, and reaping is driven by durable conditions
    /// rather than by the alarm itself, so a repeated delivery changes nothing.
    async fn alarm(&self) -> Result<Response> {
        let now = unix_seconds();
        let target = match self.reap(now) {
            Ok(target) => target,
            Err(error) => {
                console_error!("cloudeck: lease reaping failed: {error}");
                Some(now.saturating_add(ALARM_RETRY_SECONDS))
            }
        };
        self.reconcile_alarm(target, AlarmUpdate::Exact).await?;
        Response::empty()
    }
}

impl QueueDurableObject {
    /// Returns the queue definition digest without exposing its request
    fn identity(&self, authority: GatewayAuthority) -> Result<Response> {
        if !matches!(
            authority,
            GatewayAuthority::Admin | GatewayAuthority::Operator
        ) {
            return route_error(
                401,
                "unauthorized",
                "queue identity needs operator authority",
            );
        }
        let store = match self.open_existing() {
            Ok(store) => store,
            Err(error) => return route_failure(&error),
        };
        let queue = match store.queue() {
            Ok(Some(queue)) => queue,
            Ok(None) => return route_error(404, "queue_not_found", "queue does not exist"),
            Err(error) => return route_failure(&ServiceError::Store(error)),
        };
        Response::from_json(&QueueIdentity {
            queue_id: queue.queue_id,
            request_digest: queue.request_digest,
        })
    }

    /// Returns the exact non-secret queue request for offline evidence checks
    fn definition(&self, authority: GatewayAuthority) -> Result<Response> {
        if !matches!(
            authority,
            GatewayAuthority::Admin | GatewayAuthority::Operator
        ) {
            return route_error(
                401,
                "unauthorized",
                "queue definition needs operator authority",
            );
        }
        let store = match self.open_existing() {
            Ok(store) => store,
            Err(error) => return route_failure(&error),
        };
        let queue = match store.queue() {
            Ok(Some(queue)) => queue,
            Ok(None) => return route_error(404, "queue_not_found", "queue does not exist"),
            Err(error) => return route_failure(&ServiceError::Store(error)),
        };
        let request_digest_matches = queue
            .request
            .request_digest()
            .is_ok_and(|digest| digest == queue.request_digest);
        if queue.request.validate().is_err() || !request_digest_matches {
            return route_failure(&ServiceError::Corrupt(
                "stored queue request identity is invalid",
            ));
        }
        Response::from_json(&QueueDefinition {
            request: queue.request,
            request_digest: queue.request_digest,
        })
    }

    /// Returns durable queue facts used by the managed pool reconciler
    async fn managed_worker_status(
        &self,
        request: &mut Request,
        authority: GatewayAuthority,
        now: i64,
    ) -> Result<Response> {
        if authority != GatewayAuthority::Admin {
            return route_error(
                401,
                "unauthorized",
                "managed worker status needs internal authority",
            );
        }
        let Ok(body) = request.text().await else {
            return route_error(400, "invalid_request", "managed worker status is not valid");
        };
        let Ok(request) = serde_json::from_str::<ManagedWorkerStatusRequest>(&body) else {
            return route_error(400, "invalid_request", "managed worker status is not valid");
        };
        let mut store = match self.open_existing() {
            Ok(store) => store,
            Err(error) => return route_failure(&error),
        };
        match QueueService::new(&mut store, now)
            .managed_worker_status(&request.worker_id, &request.launch_id)
        {
            Ok(Some((authenticated, lease_finished))) => {
                Response::from_json(&ManagedWorkerStatusResponse {
                    authenticated,
                    lease_finished,
                })
            }
            Ok(None) => route_error(404, "worker_not_found", "managed worker is not registered"),
            Err(error) => route_failure(&error),
        }
    }

    /// Creates a queue whose only worker authority comes from one managed pool
    async fn initialize_managed(
        &self,
        request: &mut Request,
        authority: GatewayAuthority,
        now: i64,
    ) -> Result<Response> {
        if authority != GatewayAuthority::Admin {
            return route_error(
                401,
                "unauthorized",
                "managed queue initialization needs the admin token",
            );
        }
        let Ok(body) = request.text().await else {
            return route_error(400, "invalid_request", "managed queue body is not valid");
        };
        let Ok(request) = serde_json::from_str::<ManagedQueueInitializationRequest>(&body) else {
            return route_error(400, "invalid_request", "managed queue body is not valid");
        };
        if request.request.queue_id != request.pool.queue_id {
            return route_error(
                400,
                "invalid_request",
                "managed queue and pool identities differ",
            );
        }
        let initialization = QueueInitialization {
            request: request.request,
            units: request.units,
            worker_source: crate::store::QueueWorkerSource::Managed {
                pool_id: request.pool.pool_id,
                reuse: request.pool.reuse,
            },
        };
        let mut store = self.open();
        if let Err(error) = store.create_schema() {
            return route_failure(&ServiceError::Store(error));
        }
        let (reservation, state) = match create_queue(&mut store, &initialization, now) {
            Ok(outcome) => outcome,
            Err(error) => return route_failure(&error),
        };
        self.reconcile_alarm(
            Some(initialization.request.deadline_unix_seconds),
            AlarmUpdate::OnlyEarlier,
        )
        .await?;
        Response::from_json(&QueueInitializationResponse {
            queue_id: initialization.request.queue_id,
            created: reservation == QueueReservation::Created,
            state,
        })
    }

    /// Registers one expected managed worker before a provider launch
    async fn register_managed_worker(
        &self,
        request: &mut Request,
        authority: GatewayAuthority,
        now: i64,
    ) -> Result<Response> {
        if authority != GatewayAuthority::Admin {
            return route_error(
                401,
                "unauthorized",
                "managed worker registration needs the admin token",
            );
        }
        let Ok(body) = request.text().await else {
            return route_error(400, "invalid_request", "managed worker body is not valid");
        };
        let Ok(registration) = serde_json::from_str::<ManagedWorkerRegistrationRequest>(&body)
        else {
            return route_error(400, "invalid_request", "managed worker body is not valid");
        };
        let mut store = match self.open_existing() {
            Ok(store) => store,
            Err(error) => return route_failure(&error),
        };
        match QueueService::new(&mut store, now).register_managed_worker(&registration.claims) {
            Ok(()) => Response::empty().map(|response| response.with_status(204)),
            Err(error) => route_failure(&error),
        }
    }

    /// Revokes one managed worker only after its pool proves provider absence
    async fn revoke_managed_worker(
        &self,
        request: &mut Request,
        authority: GatewayAuthority,
        now: i64,
    ) -> Result<Response> {
        if authority != GatewayAuthority::Admin {
            return route_error(
                401,
                "unauthorized",
                "managed worker revocation needs internal authority",
            );
        }
        let Ok(body) = request.text().await else {
            return route_error(400, "invalid_request", "managed worker body is not valid");
        };
        let Ok(revocation) = serde_json::from_str::<ManagedWorkerRevocationRequest>(&body) else {
            return route_error(400, "invalid_request", "managed worker body is not valid");
        };
        let mut store = match self.open_existing() {
            Ok(store) => store,
            Err(error) => return route_failure(&error),
        };
        match QueueService::new(&mut store, now)
            .revoke_managed_worker(&revocation.worker_id, &revocation.launch_id)
        {
            Ok(()) => Response::empty().map(|response| response.with_status(204)),
            Err(error) => route_failure(&error),
        }
    }

    /// Exchanges one signed and unspent bootstrap for worker-specific authority
    async fn bootstrap(&self, request: &mut Request, now: i64) -> Result<Response> {
        let Ok(body) = request.text().await else {
            return route_error(400, "invalid_request", "bootstrap body is not valid");
        };
        let Ok(exchange) = serde_json::from_str::<BootstrapExchangeRequest>(&body) else {
            return route_error(400, "invalid_request", "bootstrap body is not valid");
        };
        let Some(token) = exchange.token() else {
            return route_error(401, "unauthorized", "bootstrap token is not valid");
        };
        let key = match self.bootstrap_signing_key() {
            Ok(key) => key,
            Err(response) => return response,
        };
        let Ok(claims) = key.verify(&token) else {
            return route_error(401, "unauthorized", "bootstrap token is not valid");
        };
        if claims.queue_id != exchange.queue_id || !claims.is_live_at(now) {
            return route_error(401, "unauthorized", "bootstrap token is not valid");
        }
        let credential = match WorkerCredential::generate() {
            Ok(credential) => credential,
            Err(_) => {
                return route_error(
                    503,
                    "state_unavailable",
                    "worker authority could not be generated",
                );
            }
        };
        let mut store = match self.open_existing() {
            Ok(store) => store,
            Err(error) => return route_failure(&error),
        };
        if let Err(error) =
            QueueService::new(&mut store, now).consume_managed_bootstrap(&claims, &credential)
        {
            return route_failure(&error);
        }
        Response::from_json(&BootstrapExchangeResponse {
            queue_id: claims.queue_id,
            worker_id: claims.worker_id,
            worker_token: credential.expose().to_owned(),
        })
    }

    fn bootstrap_signing_key(&self) -> std::result::Result<BootstrapSigningKey, Result<Response>> {
        let value = self
            .env
            .secret(BOOTSTRAP_SIGNING_KEY_BINDING)
            .map_err(|_| {
                route_error(
                    503,
                    "not_configured",
                    "managed worker bootstrap is not configured",
                )
            })?
            .to_string();
        BootstrapSigningKey::new(value).map_err(|_| {
            route_error(
                503,
                "not_configured",
                "managed worker bootstrap is not configured",
            )
        })
    }

    /// Creates the queue this object owns, or confirms an identical one exists
    async fn initialize(
        &self,
        request: &mut Request,
        authority: GatewayAuthority,
        now: i64,
    ) -> Result<Response> {
        if authority != GatewayAuthority::Admin {
            return route_error(
                401,
                "unauthorized",
                "queue initialization needs the admin token",
            );
        }
        let Some(initialization) = read_initialization(request).await else {
            return route_error(
                400,
                "invalid_request",
                "queue initialization body is not valid",
            );
        };

        let mut store = self.open();
        // this is the only path that may create durable storage, and it runs
        // after the admin check, so naming an unknown queue identity cannot
        // leave a materialized object behind
        if let Err(error) = store.create_schema() {
            return route_failure(&ServiceError::Store(error));
        }
        // the alarm is armed only after validation accepted the deadline, either
        // for this request or for the identical one that created the queue,
        // whose digest covers the deadline. A retry of a failed reconcile heals
        // through idempotent re-initialization
        let (reservation, state) = match create_queue(&mut store, &initialization, now) {
            Ok(outcome) => outcome,
            Err(error) => return route_failure(&error),
        };
        self.reconcile_alarm(
            Some(initialization.request.deadline_unix_seconds),
            AlarmUpdate::OnlyEarlier,
        )
        .await?;

        Response::from_json(&QueueInitializationResponse {
            queue_id: initialization.request.queue_id,
            created: reservation == QueueReservation::Created,
            state,
        })
    }

    /// Returns queue status in operator or worker detail
    async fn status(
        &self,
        request: &mut Request,
        authority: GatewayAuthority,
        now: i64,
    ) -> Result<Response> {
        let mut store = match self.open_existing() {
            Ok(store) => store,
            Err(error) => return route_failure(&error),
        };
        let queue_authority = match resolve_authority(&mut store, request, authority, now) {
            Ok(authority) => authority,
            Err(error) => return route_failure(&error),
        };
        let service = QueueService::new(&mut store, now);
        let summary = match service.queue_summary() {
            Ok(summary) => summary,
            Err(error) => return route_failure(&error),
        };
        if !queue_authority.is_operator() {
            return Response::from_json(&WorkerStatus::from(summary));
        }
        match service.worker_summaries() {
            Ok(workers) => Response::from_json(&OperatorStatus { summary, workers }),
            Err(error) => route_failure(&error),
        }
    }

    /// Returns the compact operator status used by the dashboard overview page
    async fn overview(
        &self,
        _request: &mut Request,
        authority: GatewayAuthority,
        now: i64,
    ) -> Result<Response> {
        if authority != GatewayAuthority::Operator {
            return route_error(
                401,
                "unauthorized",
                "queue overview needs operator authority",
            );
        }
        let mut store = match self.open_existing() {
            Ok(store) => store,
            Err(error) => return route_failure(&error),
        };
        let status = match QueueService::new(&mut store, now).queue_overview_status() {
            Ok(status) => status,
            Err(error) => return route_failure(&error),
        };
        Response::from_json(&status)
    }

    /// Serves one versioned work-protocol action
    async fn work(
        &self,
        request: &mut Request,
        authority: GatewayAuthority,
        now: i64,
    ) -> Result<Response> {
        let Ok(body) = request.text().await else {
            return protocol_error(400, WorkErrorCode::InvalidRequest, false);
        };
        let Ok(protocol_request) = serde_json::from_str::<WorkProtocolRequest>(&body) else {
            return protocol_error(400, WorkErrorCode::InvalidRequest, false);
        };

        let mut store = match self.open_existing() {
            Ok(store) => store,
            Err(error) => return protocol_failure(&error),
        };
        let queue_authority = match resolve_authority(&mut store, request, authority, now) {
            Ok(authority) => authority,
            Err(error) => return protocol_failure(&error),
        };
        let action = protocol_request.action;
        let queue = match store.queue() {
            Ok(queue) => queue,
            Err(error) => return protocol_failure(&error.into()),
        };
        // the gateway routes by the action's queue id, so a mismatch here means
        // a routing fault rather than a caller error
        let Some(queue) = queue.filter(|queue| queue.queue_id == *action_queue_id(&action)) else {
            return protocol_error(404, WorkErrorCode::QueueNotFound, false);
        };

        if action.is_mutating() {
            // the alarm is armed before the apply rather than after: a failure
            // between the durable commit and a later reconcile would leave a
            // live lease with nothing scheduled to reap it
            self.reconcile_alarm(Some(predicted_alarm(&queue, now)), AlarmUpdate::OnlyEarlier)
                .await?;
        }
        let result = match QueueService::new(&mut store, now).execute(action, queue_authority) {
            Ok(result) => result,
            Err(error) => return protocol_failure(&error),
        };
        Response::from_json(&WorkProtocolResponse::new(result))
    }

    /// Verifies a worker capability document and records durable admission
    async fn handshake(
        &self,
        request: &mut Request,
        authority: GatewayAuthority,
        now: i64,
    ) -> Result<Response> {
        let Ok(body) = request.text().await else {
            return handshake_error(400, WorkErrorCode::InvalidRequest, false);
        };
        let Ok(handshake) = serde_json::from_str::<WorkHandshakeRequest>(&body) else {
            return handshake_error(400, WorkErrorCode::InvalidRequest, false);
        };
        if handshake.version != WORK_PROTOCOL_VERSION {
            return handshake_error(400, WorkErrorCode::UnsupportedVersion, false);
        }

        let mut store = match self.open_existing() {
            Ok(store) => store,
            Err(error) => return handshake_failure(&error),
        };
        let queue_authority = match resolve_authority(&mut store, request, authority, now) {
            Ok(authority) => authority,
            Err(error) => return handshake_failure(&error),
        };
        if let Some(expected) = queue_authority.managed_worker_id()
            && expected != &handshake.worker_id
        {
            return handshake_error(401, WorkErrorCode::Unauthorized, false);
        }
        let Some(credential_hash) = queue_authority.worker_credential_hash() else {
            return handshake_error(401, WorkErrorCode::Unauthorized, false);
        };
        // every admission lives for at least 60 seconds, so this early alarm
        // cannot miss the durable expiry that the synchronous transition writes
        self.reconcile_alarm(Some(now.saturating_add(60)), AlarmUpdate::OnlyEarlier)
            .await?;
        let accepted =
            match QueueService::new(&mut store, now).handshake(&handshake, credential_hash) {
                Ok(accepted) => accepted,
                Err(error) => return handshake_failure(&error),
            };
        Response::from_json(&WorkHandshakeResponse::new(WorkHandshakeResult::Accepted(
            accepted,
        )))
    }

    /// Applies expiry and deadline policy, returning the next alarm instant
    fn reap(&self, now: i64) -> std::result::Result<Option<i64>, ServiceError> {
        let mut store = self.open_existing()?;
        // an object whose schema was never created holds no queue and no lease,
        // so the alarm has nothing to reap and nothing to reschedule
        if store.queue()?.is_none() {
            return Ok(None);
        }
        let mut service = QueueService::new(&mut store, now);
        service.reap_expired()?;
        service.alarm_target()
    }

    /// Binds this object's storage without creating anything in it
    fn open(&self) -> SqliteQueueStore {
        SqliteQueueStore::open(self.state.storage().sql())
    }

    /// Opens storage and adds current tables only when the object already owns a queue
    fn open_existing(&self) -> std::result::Result<SqliteQueueStore, ServiceError> {
        let mut store = self.open();
        store.migrate_existing_schema()?;
        Ok(store)
    }

    /// Keeps the object's single alarm aligned with the next durable deadline
    async fn reconcile_alarm(&self, target: Option<i64>, update: AlarmUpdate) -> Result<()> {
        let storage = self.state.storage();
        let current = storage.get_alarm().await?;
        let Some(target) = target else {
            if current.is_some() {
                storage.delete_alarm().await?;
            }
            return Ok(());
        };
        let target_millis = target.saturating_mul(1_000);
        let stale = match update {
            AlarmUpdate::Exact => current != Some(target_millis),
            AlarmUpdate::OnlyEarlier => current.is_none_or(|current| current > target_millis),
        };
        if stale {
            storage.set_alarm(absolute_time(target_millis)).await?;
        }
        Ok(())
    }
}

/// How an alarm update relates to the alarm already scheduled
enum AlarmUpdate {
    /// Set the alarm to exactly this instant
    Exact,
    /// Set the alarm only when it would fire earlier than the current one
    OnlyEarlier,
}

fn create_queue(
    store: &mut SqliteQueueStore,
    initialization: &QueueInitialization,
    now: i64,
) -> std::result::Result<(QueueReservation, QueueState), ServiceError> {
    let mut service = QueueService::new(store, now);
    let reservation = service.initialize(initialization)?;
    let state = service.queue_state()?;
    Ok((reservation, state))
}

/// Returns the earliest instant a mutating action can make durable state due
///
/// A claim or a renewal issues a lease expiring at
/// `min(queue deadline, now + lease duration)`, and nothing a mutation does
/// needs attention before then, so arming this ahead of the apply can only be
/// early. Firing early is harmless: the alarm handler reconciles the exact
/// target afterwards and reaping is driven by durable conditions.
fn predicted_alarm(queue: &QueueRow, now: i64) -> i64 {
    now.saturating_add(i64::from(queue.request.lease_duration_seconds.get()))
        .min(queue.request.deadline_unix_seconds)
}

/// Turns the gateway's classification into a proven queue authority
///
/// Only this object holds the queue's credential verifier, so an unproven
/// credential is checked here rather than at the gateway.
fn resolve_authority(
    store: &mut SqliteQueueStore,
    request: &Request,
    authority: GatewayAuthority,
    now: i64,
) -> std::result::Result<QueueAuthority, ServiceError> {
    match authority {
        GatewayAuthority::Admin => Ok(QueueAuthority::Admin),
        GatewayAuthority::Operator => Ok(QueueAuthority::Operator),
        GatewayAuthority::Anonymous => Err(ServiceError::Unauthorized),
        GatewayAuthority::Unproven => {
            let header = request.headers().get("authorization").ok().flatten();
            let credential =
                bearer_credential(header.as_deref()).ok_or(ServiceError::Unauthorized)?;
            let service = QueueService::new(store, now);
            if let Some((credential_hash, worker_id)) =
                service.managed_worker_for_credential(&credential)?
            {
                return Ok(QueueAuthority::ManagedWorker {
                    credential_hash,
                    worker_id,
                });
            }
            service
                .worker_credential_hash(&credential)?
                .map(QueueAuthority::Worker)
                .ok_or(ServiceError::Unauthorized)
        }
    }
}

async fn read_initialization(request: &mut Request) -> Option<QueueInitialization> {
    let body = request.text().await.ok()?;
    serde_json::from_str::<QueueInitializationRequest>(&body)
        .ok()?
        .into_initialization()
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

fn route_failure(error: &ServiceError) -> Result<Response> {
    let (status, code, _) = error.response();
    if status >= 500 {
        console_error!("cloudeck: durable route failed: {error}");
    }
    route_error(status, code.as_str(), &error.public_message())
}

fn protocol_failure(error: &ServiceError) -> Result<Response> {
    let (status, code, retryable) = error.response();
    if status >= 500 {
        console_error!("cloudeck: durable transition failed: {error}");
    }
    // the sanitized message names which bound the request broke, which the wire
    // code alone cannot: a rejected result may be too large, may not match its
    // digest, or may not be retained by this queue at all
    protocol_error_with_message(status, code, &error.public_message(), retryable)
}

fn handshake_failure(error: &ServiceError) -> Result<Response> {
    let (status, code, retryable) = error.response();
    if status >= 500 {
        console_error!("cloudeck: durable handshake failed: {error}");
    }
    handshake_error_with_message(status, code, &error.public_message(), retryable)
}

/// Builds an absolute alarm instant from epoch milliseconds
///
/// `ScheduledTime::from(i64)` is a relative offset, so an absolute instant has
/// to go through a JavaScript `Date`.
fn absolute_time(millis: i64) -> ScheduledTime {
    ScheduledTime::new(js_sys::Date::new(&JsValue::from_f64(millis as f64)))
}
