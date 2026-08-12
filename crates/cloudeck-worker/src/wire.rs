//! Wire types for the routes that sit outside the versioned work protocol

use cloudeck_core::{
    BootstrapClaims, BootstrapToken, LaunchId, QueueRequest, QueueState, QueueSummary, WorkQueueId,
    WorkUnitSpec, WorkerCredential, WorkerId,
};
use serde::{Deserialize, Serialize};

use crate::service::init::QueueInitialization;
use crate::store::QueueWorkerSource;

/// One authenticated queue initialization request
///
/// This type is deliberately not `Debug`: it carries the plaintext worker
/// credential, which must never reach a log.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueInitializationRequest {
    /// Immutable queue policy
    pub request: QueueRequest,
    /// Complete explicit ordered unit manifest
    pub units: Vec<WorkUnitSpec>,
    /// Queue-scoped worker credential; only its verifier is stored
    pub worker_token: String,
}

/// Internal registration of signed claims before provider launch
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedWorkerRegistrationRequest {
    /// Exact claims the pool controller will sign
    pub claims: BootstrapClaims,
}

/// Internal query for one managed worker's durable queue facts
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedWorkerStatusRequest {
    /// Exact worker identity
    pub worker_id: WorkerId,
    /// Exact provider launch identity
    pub launch_id: LaunchId,
}

/// Internal revocation after exact provider absence is proved
pub type ManagedWorkerRevocationRequest = ManagedWorkerStatusRequest;

/// Durable queue facts used by pool reconciliation
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedWorkerStatusResponse {
    /// Whether the worker consumed its one-time bootstrap
    pub authenticated: bool,
    /// Whether the queue accepted its first lease outcome
    pub lease_finished: bool,
}

/// Public one-time bootstrap exchange
///
/// This type is deliberately not `Debug` because it carries a signed secret.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapExchangeRequest {
    /// Queue used to route this request
    pub queue_id: WorkQueueId,
    /// Signed one-time bootstrap token
    pub bootstrap_token: String,
}

impl BootstrapExchangeRequest {
    /// Parses the redacted token value
    pub fn token(&self) -> Option<BootstrapToken> {
        BootstrapToken::parse(self.bootstrap_token.clone()).ok()
    }
}

/// Worker-specific runtime authority returned by one bootstrap exchange
///
/// This type is deliberately not `Debug` because it carries plaintext authority.
#[derive(Serialize)]
pub struct BootstrapExchangeResponse {
    /// Queue the worker may use
    pub queue_id: WorkQueueId,
    /// Exact managed worker identity
    pub worker_id: WorkerId,
    /// Worker-specific runtime bearer credential
    pub worker_token: String,
}

impl QueueInitializationRequest {
    /// Converts the request into durable initialization input
    ///
    /// The plaintext credential is consumed here and never stored.
    pub fn into_initialization(self) -> Option<QueueInitialization> {
        Some(QueueInitialization {
            worker_source: QueueWorkerSource::External(
                WorkerCredential::parse(self.worker_token).ok()?.hash(),
            ),
            request: self.request,
            units: self.units,
        })
    }
}

/// Reduced queue status returned to a worker
///
/// Rates, estimates, and worker identities stay behind operator authority.
#[derive(Debug, Serialize)]
pub struct WorkerStatus {
    /// Queue identity
    pub queue_id: WorkQueueId,
    /// Current aggregate lifecycle
    pub state: QueueState,
    /// Total submitted units
    pub total_units: u64,
    /// Units eligible for claim
    pub pending_units: u64,
    /// Units with active leases
    pub leased_units: u64,
    /// Successfully completed units
    pub completed_units: u64,
    /// Terminally failed units
    pub failed_units: u64,
    /// Cancelled units
    pub cancelled_units: u64,
}

impl From<QueueSummary> for WorkerStatus {
    fn from(summary: QueueSummary) -> Self {
        Self {
            queue_id: summary.queue_id,
            state: summary.state,
            total_units: summary.total_units,
            pending_units: summary.pending_units,
            leased_units: summary.leased_units,
            completed_units: summary.completed_units,
            failed_units: summary.failed_units,
            cancelled_units: summary.cancelled_units,
        }
    }
}

/// Readiness of the deployment's own configuration
#[derive(Debug, Serialize)]
pub struct Readiness {
    /// Whether the gateway can authenticate requests
    pub ready: bool,
}

/// A failure on a route outside the versioned work protocol
#[derive(Debug, Deserialize, Serialize)]
pub struct RouteError {
    /// Stable machine-readable label
    pub error: String,
    /// Sanitized human-readable message
    pub message: String,
}

impl RouteError {
    /// Builds a sanitized route failure
    #[must_use]
    pub fn new(error: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            message: message.into(),
        }
    }
}
