//! Typed control-plane requests and observations outside work protocol v1

use serde::{Deserialize, Serialize};

use crate::{
    ManagedPoolRequest, ManagedWorker, ProfileDigest, QueueRequest, QueueState, QueueSummary,
    RequestDigest, Sha256Digest, WorkQueueId, WorkUnitSpec, WorkerProfile, WorkerProfileId,
    WorkerSummary,
};

/// One atomic managed queue and worker-pool initialization request
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedQueueInitializationRequest {
    /// Immutable queue policy
    pub request: QueueRequest,
    /// Complete explicit ordered unit manifest
    pub units: Vec<WorkUnitSpec>,
    /// Exact managed pool request
    pub pool: ManagedPoolRequest,
}

/// Result of an idempotent queue initialization
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueueInitializationResponse {
    /// Canonical queue identity
    pub queue_id: WorkQueueId,
    /// Whether this request created the queue
    pub created: bool,
    /// Current aggregate lifecycle
    pub state: QueueState,
}

/// Immutable identity of one durable queue definition
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueueIdentity {
    /// Canonical queue identity
    pub queue_id: WorkQueueId,
    /// Digest of the complete immutable queue request
    pub request_digest: RequestDigest,
}

/// Full queue status returned to an operator
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorStatus {
    /// Aggregate queue progress
    pub summary: QueueSummary,
    /// Latest observation for every registered worker
    pub workers: Vec<WorkerSummary>,
}

/// Full durable status of one managed worker pool
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedPoolStatus {
    /// Immutable pool request
    pub pool: ManagedPoolRequest,
    /// Exact immutable worker profile
    pub profile: WorkerProfile,
    /// Whether the pool has entered terminal drain
    pub draining: bool,
    /// Durable state of every explicit worker slot
    pub workers: Vec<ManagedWorker>,
    /// Number of earlier worker generations retired with exact absence evidence
    pub retired_worker_count: u64,
    /// Ordered commitment to every retired worker identity and absence proof
    pub retired_absence_digest: Option<Sha256Digest>,
    /// Whether every slot has exact provider absence evidence
    pub exact_absence_proved: bool,
}

/// One immutable worker profile and its durable catalog metadata
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoredWorkerProfile {
    /// Exact immutable profile
    pub profile: WorkerProfile,
    /// Digest of the profile's canonical JSON identity
    pub profile_digest: ProfileDigest,
    /// Catalog creation time as Unix seconds
    pub created_at_unix_seconds: i64,
}

/// Bounded ordered page of immutable worker profiles
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerProfilePage {
    /// Profiles in stable profile-identity order
    pub profiles: Vec<StoredWorkerProfile>,
    /// Cursor for the next page, when more profiles exist
    pub next_after_profile_id: Option<WorkerProfileId>,
}

/// Stable failure returned by a control-plane route
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlaneError {
    /// Stable machine-readable error label
    pub error: String,
    /// Sanitized human-readable message
    pub message: String,
}
