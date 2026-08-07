//! Wire types for the routes that sit outside the versioned work protocol

use cloudeck_core::{
    QueueRequest, QueueState, QueueSummary, WorkQueueId, WorkUnitSpec, WorkerCredential,
    WorkerSummary,
};
use serde::{Deserialize, Serialize};

use crate::service::init::{QueueInitialization, QueueReservation};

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

impl QueueInitializationRequest {
    /// Converts the request into durable initialization input
    ///
    /// The plaintext credential is consumed here and never stored.
    pub fn into_initialization(self) -> Option<QueueInitialization> {
        Some(QueueInitialization {
            credential_hash: WorkerCredential::parse(self.worker_token).ok()?.hash(),
            request: self.request,
            units: self.units,
        })
    }
}

/// Result of an idempotent queue initialization
#[derive(Debug, Serialize)]
pub struct QueueInitializationResponse {
    /// Canonical queue identity
    pub queue_id: WorkQueueId,
    /// Whether this request created the queue
    pub created: bool,
    /// Current aggregate lifecycle
    pub state: QueueState,
}

impl QueueInitializationResponse {
    /// Builds a response from a durable reservation outcome
    #[must_use]
    pub fn new(queue_id: WorkQueueId, reservation: QueueReservation, state: QueueState) -> Self {
        Self {
            queue_id,
            created: reservation == QueueReservation::Created,
            state,
        }
    }
}

/// Full queue status returned to an operator
#[derive(Debug, Serialize)]
pub struct OperatorStatus {
    /// Aggregate queue progress
    pub summary: QueueSummary,
    /// Latest observation for every registered worker
    pub workers: Vec<WorkerSummary>,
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
#[derive(Debug, Serialize)]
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
