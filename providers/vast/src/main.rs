//! Standalone authenticated HTTP service for the Vast.ai provider adapter.

use std::{
    env,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    extract::{Json, Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use cloudeck_core::{
    EnsureWorkerRequest, EnsureWorkerResponse, InspectWorkerRequest, InspectWorkerResponse,
    ProveAbsenceRequest, ProveAbsenceResponse, TerminateWorkerRequest, TerminateWorkerResponse,
};
use cloudeck_vast_provider::{
    AdapterConfig, AdapterError, ApiError, EnvSecretSource, MAX_OFFER_CANDIDATES, SqliteStateStore,
    StoreError, VastHttpClient, VastProviderAdapter,
};
use serde::Serialize;
use subtle::ConstantTimeEq;

type Adapter = VastProviderAdapter<SqliteStateStore, VastHttpClient>;

/// Provider requests are small typed JSON documents.
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Vast.ai has no creation-time lifetime, so the adapter sweeps for expiry.
const REAP_INTERVAL: Duration = Duration::from_secs(60);
/// Vast.ai throttles per endpoint and identity, so candidate creations for one
/// launch are spaced rather than sent back to back.
const CANDIDATE_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Clone)]
struct AppState {
    adapter: Arc<Adapter>,
    token: Arc<[u8]>,
}

#[tokio::main]
async fn main() -> Result<(), StartupError> {
    let token = required_env("CLOUDECK_VAST_ADAPTER_TOKEN")?;
    let state_path = env::var("CLOUDECK_VAST_STATE_PATH")
        .unwrap_or_else(|_| "/var/lib/cloudeck-vast-provider/state.sqlite3".to_owned());
    let listen_addr = env::var("CLOUDECK_VAST_LISTEN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8789".to_owned())
        .parse::<SocketAddr>()
        .map_err(|_| StartupError::Configuration)?;
    let offer_candidates = env::var("CLOUDECK_VAST_OFFER_CANDIDATES")
        .unwrap_or_else(|_| "5".to_owned())
        .parse::<u8>()
        .map_err(|_| StartupError::Configuration)?;
    if offer_candidates == 0 || offer_candidates > MAX_OFFER_CANDIDATES {
        return Err(StartupError::Configuration);
    }

    let store = SqliteStateStore::open(state_path).map_err(|_| StartupError::State)?;
    let api = VastHttpClient::from_env().map_err(|_| StartupError::Credentials)?;
    let adapter = Arc::new(
        VastProviderAdapter::new(
            store,
            api,
            Box::new(EnvSecretSource),
            AdapterConfig {
                offer_candidates,
                candidate_interval: CANDIDATE_INTERVAL,
            },
        )
        .map_err(|_| StartupError::Configuration)?,
    );
    let state = AppState {
        adapter: adapter.clone(),
        token: Arc::from(token.into_bytes().into_boxed_slice()),
    };
    tokio::spawn(reap_loop(adapter));

    // the bearer check runs as a layer, so an unauthenticated caller is refused
    // before axum deserializes the request body
    let provider_routes = Router::new()
        .route("/v1/ensure_worker", post(ensure))
        .route("/v1/inspect_worker", post(inspect))
        .route("/v1/terminate_worker", post(terminate))
        .route("/v1/prove_absence", post(prove_absence))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize));
    let app = Router::new()
        .route("/healthz", get(healthz))
        .merge(provider_routes)
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .map_err(|_| StartupError::Bind)?;
    axum::serve(listener, app)
        .await
        .map_err(|_| StartupError::Serve)
}

/// Enforces `timeout_seconds` because Vast.ai accepts no lifetime at creation.
async fn reap_loop(adapter: Arc<Adapter>) {
    let mut ticker = tokio::time::interval(REAP_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let adapter = adapter.clone();
        let now = unix_now();
        let outcome = tokio::task::spawn_blocking(move || adapter.reap_expired(now)).await;
        if let Ok(Err(error)) = outcome {
            eprintln!("vast reaper pass failed: {error}");
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

async fn healthz() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn ensure(
    State(state): State<AppState>,
    Json(request): Json<EnsureWorkerRequest>,
) -> Result<Json<EnsureWorkerResponse>, ServiceError> {
    let adapter = state.adapter.clone();
    tokio::task::spawn_blocking(move || adapter.ensure_worker(&request))
        .await
        .map_err(|_| ServiceError::Internal)?
        .map(Json)
        .map_err(ServiceError::from)
}

async fn inspect(
    State(state): State<AppState>,
    Json(request): Json<InspectWorkerRequest>,
) -> Result<Json<InspectWorkerResponse>, ServiceError> {
    let adapter = state.adapter.clone();
    tokio::task::spawn_blocking(move || adapter.inspect_worker(&request))
        .await
        .map_err(|_| ServiceError::Internal)?
        .map(Json)
        .map_err(ServiceError::from)
}

async fn terminate(
    State(state): State<AppState>,
    Json(request): Json<TerminateWorkerRequest>,
) -> Result<Json<TerminateWorkerResponse>, ServiceError> {
    let adapter = state.adapter.clone();
    tokio::task::spawn_blocking(move || adapter.terminate_worker(&request))
        .await
        .map_err(|_| ServiceError::Internal)?
        .map(Json)
        .map_err(ServiceError::from)
}

async fn prove_absence(
    State(state): State<AppState>,
    Json(request): Json<ProveAbsenceRequest>,
) -> Result<Json<ProveAbsenceResponse>, ServiceError> {
    let adapter = state.adapter.clone();
    tokio::task::spawn_blocking(move || adapter.prove_absence(&request))
        .await
        .map_err(|_| ServiceError::Internal)?
        .map(Json)
        .map_err(ServiceError::from)
}

async fn authorize(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ServiceError> {
    let Some(header) = request.headers().get(AUTHORIZATION) else {
        return Err(ServiceError::Unauthorized);
    };
    let Ok(value) = header.to_str() else {
        return Err(ServiceError::Unauthorized);
    };
    let Some(candidate) = value.strip_prefix("Bearer ") else {
        return Err(ServiceError::Unauthorized);
    };
    if candidate.as_bytes().ct_eq(state.token.as_ref()).unwrap_u8() != 1 {
        return Err(ServiceError::Unauthorized);
    }
    Ok(next.run(request).await)
}

fn required_env(name: &'static str) -> Result<String, StartupError> {
    let value = env::var(name).map_err(|_| StartupError::Credentials)?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(StartupError::Credentials);
    }
    Ok(value)
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: &'static str,
}

enum ServiceError {
    Unauthorized,
    Internal,
    Adapter(AdapterError),
}

impl From<AdapterError> for ServiceError {
    fn from(error: AdapterError) -> Self {
        Self::Adapter(error)
    }
}

impl IntoResponse for ServiceError {
    fn into_response(self) -> Response {
        let (status, error) = self.status();
        (status, Json(ErrorBody { error })).into_response()
    }
}

impl ServiceError {
    fn status(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            Self::Adapter(AdapterError::InvalidConfiguration) => {
                (StatusCode::BAD_REQUEST, "invalid_request")
            }
            Self::Adapter(AdapterError::Conflict) => (StatusCode::CONFLICT, "conflict"),
            Self::Adapter(AdapterError::SubmissionUncertain) => {
                (StatusCode::TOO_EARLY, "submission_uncertain")
            }
            Self::Adapter(AdapterError::AlreadyAbsent) => {
                (StatusCode::CONFLICT, "launch_already_absent")
            }
            Self::Adapter(AdapterError::StillPresent) => {
                (StatusCode::CONFLICT, "resource_still_present")
            }
            Self::Adapter(AdapterError::CapacityUnavailable) => {
                (StatusCode::SERVICE_UNAVAILABLE, "capacity_unavailable")
            }
            Self::Adapter(AdapterError::Provider(ApiError::RateLimited)) => {
                (StatusCode::TOO_MANY_REQUESTS, "provider_rate_limited")
            }
            Self::Adapter(AdapterError::Provider(_)) => (StatusCode::BAD_GATEWAY, "provider_error"),
            // a durable conflict is the caller reusing an identity, which no
            // amount of retrying repairs, so it must not look like a 5xx
            Self::Adapter(AdapterError::Store(StoreError::Conflict)) => {
                (StatusCode::CONFLICT, "conflict")
            }
            Self::Adapter(AdapterError::Store(_)) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "state_error")
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum StartupError {
    /// The adapter token or the Vast.ai API key is missing.
    #[error("provider credentials are missing")]
    Credentials,
    /// A non-secret setting is out of range.
    #[error("adapter configuration is invalid")]
    Configuration,
    /// The durable state database could not be opened.
    #[error("durable state could not be opened")]
    State,
    /// The listen address could not be bound.
    #[error("service could not bind")]
    Bind,
    /// The HTTP server stopped.
    #[error("service stopped unexpectedly")]
    Serve,
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use cloudeck_vast_provider::{AdapterError, ApiError, StoreError};

    use super::ServiceError;

    #[test]
    fn a_durable_conflict_is_a_client_conflict_not_a_retryable_server_error() {
        assert_eq!(
            ServiceError::Adapter(AdapterError::Store(StoreError::Conflict)).status(),
            (StatusCode::CONFLICT, "conflict")
        );
        assert_eq!(
            ServiceError::Adapter(AdapterError::Store(StoreError::Missing)).status(),
            (StatusCode::INTERNAL_SERVER_ERROR, "state_error")
        );
    }

    #[test]
    fn an_incomplete_listing_is_a_retryable_provider_error() {
        assert_eq!(
            ServiceError::Adapter(AdapterError::Provider(ApiError::ListIncomplete)).status(),
            (StatusCode::BAD_GATEWAY, "provider_error")
        );
        assert_eq!(
            ServiceError::Adapter(AdapterError::Provider(ApiError::RateLimited)).status(),
            (StatusCode::TOO_MANY_REQUESTS, "provider_rate_limited")
        );
    }

    #[test]
    fn an_uncertain_submission_asks_the_caller_to_retry_the_same_launch() {
        assert_eq!(
            ServiceError::Adapter(AdapterError::SubmissionUncertain).status(),
            (StatusCode::TOO_EARLY, "submission_uncertain")
        );
    }
}
