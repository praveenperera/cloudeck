//! CloudDeck's typed leased-work queue domain and its protocol-v1 wire contract
//!
//! The [`domain`] module holds the validated queue, unit, lease, and progress
//! values that a queue service stores. The [`protocol`] module holds the
//! separately versioned wire types exchanged with workers and operators, and
//! the [`credential`] module holds the queue-scoped bearer credential
//! primitives.
//!
//! This crate owns types, validation, digests, and the protocol only. Queue
//! persistence and transition execution belong to the service that uses it.
//! Nothing here reads a clock or the environment, so a caller supplies every
//! timestamp as Unix seconds and the crate builds unchanged for
//! `wasm32-unknown-unknown`

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod credential;
pub mod domain;
pub mod protocol;
pub mod random;

mod hex;

pub use credential::{CredentialError, WorkerCredential, WorkerCredentialHash};
pub use domain::{
    DEFAULT_PAYLOAD_BYTES, DEFAULT_RESULT_BYTES, LeaseDurationSeconds, LeaseId, MAX_PAYLOAD_BYTES,
    MAX_RESULT_BYTES, MaximumActiveLeases, MutationId, PayloadSchemaId, PayloadSizeLimit,
    ProgressUnitLabel, QueueRequest, QueueState, QueueSummary, RequestDigest, ResultPolicy,
    ResultSizeLimit, RetryPolicy, WorkAssignment, WorkFailureCategory, WorkPayloadDigest,
    WorkProgress, WorkQueueId, WorkQueueValidationError, WorkRate, WorkUnitId, WorkUnitSpec,
    WorkUnitState, WorkerId, WorkerState, WorkerSummary, WorkloadRevision,
};
pub use protocol::{
    ActiveLeaseIdentity, CancelQueueRequest, ClaimOutcome, ClaimWorkRequest, CompleteLeaseRequest,
    CompletionOutcome, FailLeaseRequest, FailureOutcome, HeartbeatRequest,
    MAX_FAILURE_REASON_BYTES, MAX_REQUEUE_UNITS, MAX_UNIT_INSPECTION_EVENTS, MutationReceipt,
    QueueSummaryRequest, RegisterWorkerRequest, RenewLeaseRequest, RenewalOutcome, RequeueOutcome,
    RequeueWorkUnitsRequest, UnitInspectionRequest, WORK_PROTOCOL_VERSION, WorkAction,
    WorkErrorCode, WorkFailureReason, WorkProtocolError, WorkProtocolRequest, WorkProtocolResponse,
    WorkProtocolValueError, WorkResult, WorkResultBody, WorkUnitEvent, WorkUnitInspection,
    WorkerSummariesRequest,
};
pub use random::RandomError;
