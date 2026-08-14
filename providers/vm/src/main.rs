//! Standalone authenticated HTTP service for the VM provider adapter.

use std::{env, net::SocketAddr, sync::Arc};

use axum::{
    Router,
    extract::{Json, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use cloudeck_core::{
    EnsureWorkerRequest, EnsureWorkerResponse, InspectWorkerRequest, InspectWorkerResponse,
    ProveAbsenceRequest, ProveAbsenceResponse, TerminateWorkerRequest, TerminateWorkerResponse,
};
use cloudeck_vm_provider::{
    AdapterConfig, AdapterError, CoreVmProviderAdapter, DigitalOceanHttpClient, Ec2HttpClient,
    MAX_USER_DATA_BYTES, SqliteStateStore, TailscaleHttpClient,
};
use serde::Serialize;
use subtle::ConstantTimeEq;

type Adapter = CoreVmProviderAdapter<
    SqliteStateStore,
    Ec2HttpClient,
    DigitalOceanHttpClient,
    TailscaleHttpClient,
>;

#[derive(Clone)]
struct AppState {
    adapter: Arc<Adapter>,
    token: Arc<[u8]>,
}

#[tokio::main]
async fn main() -> Result<(), StartupError> {
    let token = required_env("CLOUDECK_VM_ADAPTER_TOKEN")?;
    let tailnet = required_env("TAILSCALE_TAILNET")?;
    let budget = env::var("CLOUDECK_VM_MAX_MANAGED_DEVICES")
        .unwrap_or_else(|_| "64".to_owned())
        .parse::<u32>()
        .map_err(|_| StartupError::Configuration)?;
    let expiry_seconds = env::var("CLOUDECK_VM_TAILSCALE_AUTH_KEY_EXPIRY_SECONDS")
        .unwrap_or_else(|_| "600".to_owned())
        .parse::<u32>()
        .map_err(|_| StartupError::Configuration)?;
    let state_path = env::var("CLOUDECK_VM_STATE_PATH")
        .unwrap_or_else(|_| "/var/lib/cloudeck-vm-provider/state.sqlite3".to_owned());
    let listen_addr = env::var("CLOUDECK_VM_LISTEN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8788".to_owned())
        .parse::<SocketAddr>()
        .map_err(|_| StartupError::Configuration)?;

    let store = SqliteStateStore::open(state_path, budget).map_err(|_| StartupError::State)?;
    let ec2 = Ec2HttpClient::from_env().map_err(|_| StartupError::Credentials)?;
    let digitalocean = DigitalOceanHttpClient::from_env().map_err(|_| StartupError::Credentials)?;
    let tailscale = TailscaleHttpClient::from_env().map_err(|_| StartupError::Credentials)?;
    let adapter = CoreVmProviderAdapter::new(
        store,
        ec2,
        digitalocean,
        tailscale,
        AdapterConfig {
            tailscale_tailnet: tailnet,
            tailscale_auth_key_expiry_seconds: expiry_seconds,
        },
    )
    .map_err(|_| StartupError::Configuration)?;
    let state = AppState {
        adapter: Arc::new(adapter),
        token: Arc::from(token.into_bytes().into_boxed_slice()),
    };
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/ensure_worker", post(ensure))
        .route("/v1/inspect_worker", post(inspect))
        .route("/v1/terminate_worker", post(terminate))
        .route("/v1/prove_absence", post(prove_absence))
        .layer(axum::extract::DefaultBodyLimit::max(
            MAX_USER_DATA_BYTES + 128 * 1024,
        ))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .map_err(|_| StartupError::Bind)?;
    axum::serve(listener, app)
        .await
        .map_err(|_| StartupError::Serve)
}

async fn healthz() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn ensure(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<EnsureWorkerRequest>,
) -> Result<Json<EnsureWorkerResponse>, ServiceError> {
    authorize(&headers, &state)?;
    let adapter = state.adapter.clone();
    tokio::task::spawn_blocking(move || adapter.ensure_worker(&request))
        .await
        .map_err(|_| ServiceError::Internal)?
        .map(Json)
        .map_err(ServiceError::from)
}

async fn inspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<InspectWorkerRequest>,
) -> Result<Json<InspectWorkerResponse>, ServiceError> {
    authorize(&headers, &state)?;
    let adapter = state.adapter.clone();
    tokio::task::spawn_blocking(move || adapter.inspect_worker(&request))
        .await
        .map_err(|_| ServiceError::Internal)?
        .map(Json)
        .map_err(ServiceError::from)
}

async fn terminate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<TerminateWorkerRequest>,
) -> Result<Json<TerminateWorkerResponse>, ServiceError> {
    authorize(&headers, &state)?;
    let adapter = state.adapter.clone();
    tokio::task::spawn_blocking(move || adapter.terminate_worker(&request))
        .await
        .map_err(|_| ServiceError::Internal)?
        .map(Json)
        .map_err(ServiceError::from)
}

async fn prove_absence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ProveAbsenceRequest>,
) -> Result<Json<ProveAbsenceResponse>, ServiceError> {
    authorize(&headers, &state)?;
    let adapter = state.adapter.clone();
    tokio::task::spawn_blocking(move || adapter.prove_absence(&request))
        .await
        .map_err(|_| ServiceError::Internal)?
        .map(Json)
        .map_err(ServiceError::from)
}

fn authorize(headers: &HeaderMap, state: &AppState) -> Result<(), ServiceError> {
    let Some(header) = headers.get(AUTHORIZATION) else {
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
    Ok(())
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
        let (status, error) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            Self::Adapter(AdapterError::Validation(_) | AdapterError::InvalidConfiguration) => {
                (StatusCode::BAD_REQUEST, "invalid_request")
            }
            Self::Adapter(AdapterError::Conflict) => (StatusCode::CONFLICT, "conflict"),
            Self::Adapter(AdapterError::BudgetExceeded { .. }) => (
                StatusCode::TOO_MANY_REQUESTS,
                "managed_device_budget_exhausted",
            ),
            Self::Adapter(AdapterError::SubmissionUncertain) => {
                (StatusCode::TOO_EARLY, "submission_uncertain")
            }
            Self::Adapter(AdapterError::AlreadyAbsent) => {
                (StatusCode::CONFLICT, "launch_already_absent")
            }
            Self::Adapter(AdapterError::StillPresent | AdapterError::TailscaleStillPresent) => {
                (StatusCode::CONFLICT, "resource_still_present")
            }
            Self::Adapter(AdapterError::AmbiguousTailscaleDevice) => {
                (StatusCode::CONFLICT, "ambiguous_tailscale_device")
            }
            Self::Adapter(AdapterError::TailscaleIdentityChanged) => {
                (StatusCode::CONFLICT, "tailscale_identity_changed")
            }
            Self::Adapter(AdapterError::Provider(
                cloudeck_vm_provider::ApiError::CapacityUnavailable,
            )) => (StatusCode::SERVICE_UNAVAILABLE, "capacity_unavailable"),
            Self::Adapter(AdapterError::Provider(_)) => (StatusCode::BAD_GATEWAY, "provider_error"),
            Self::Adapter(AdapterError::Store(_)) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "state_error")
            }
        };
        (status, Json(ErrorBody { error })).into_response()
    }
}

#[derive(Debug, thiserror::Error)]
enum StartupError {
    #[error("provider credentials are missing")]
    Credentials,
    #[error("adapter configuration is invalid")]
    Configuration,
    #[error("durable state could not be opened")]
    State,
    #[error("service could not bind")]
    Bind,
    #[error("service stopped unexpectedly")]
    Serve,
}
