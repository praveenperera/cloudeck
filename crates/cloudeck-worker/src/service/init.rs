//! Idempotent queue initialization

use cloudeck_core::{QueueRequest, QueueState, WorkUnitSpec, WorkUnitState, WorkerCredentialHash};

use super::{MAX_SAFE_COUNT, QueueService, ServiceError};
use crate::store::{NewUnitEvent, QueueControlRow, QueueRow, QueueStore, UnitEventKind, UnitRow};

/// Longest accepted distance between the observation time and a queue deadline
///
/// A deadline further out than this is a unit mistake, typically milliseconds
/// submitted as seconds. Accepting it would silently disable deadline
/// enforcement for the life of the queue and hand the alarm a `Date` far
/// outside the range the runtime can schedule.
const MAX_DEADLINE_HORIZON_SECONDS: i64 = 100 * 365 * 24 * 60 * 60;

/// One immutable queue definition and the verifier for its worker credential
#[derive(Debug)]
pub struct QueueInitialization {
    /// Immutable queue policy
    pub request: QueueRequest,
    /// Complete explicit ordered unit manifest
    pub units: Vec<WorkUnitSpec>,
    /// SHA-256 verifier for the queue-scoped worker credential
    ///
    /// Only the verifier reaches durable state. The plaintext credential exists
    /// solely at the caller's HTTP boundary.
    pub credential_hash: WorkerCredentialHash,
}

/// Result of an idempotent initialization request
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueReservation {
    /// This request created the queue and its units
    Created,
    /// The identical queue already exists
    Existing,
}

impl<S: QueueStore + ?Sized> QueueService<'_, S> {
    /// Creates the queue this object owns, or confirms an identical one exists
    pub fn initialize(
        &mut self,
        initialization: &QueueInitialization,
    ) -> Result<QueueReservation, ServiceError> {
        let QueueInitialization {
            request,
            units,
            credential_hash,
        } = initialization;
        // identity is settled before any validation so that a retry of an
        // accepted creation still replays once its deadline has elapsed. The
        // digest covers every field of the request, including the deadline, so a
        // request that matches an existing queue was already validated once
        let request_digest = request.request_digest()?;
        if let Some(existing) = self.store.queue()? {
            if existing.queue_id != request.queue_id
                || existing.request_digest != request_digest
                || existing.credential_hash != *credential_hash
            {
                return Err(ServiceError::QueueConflict);
            }
            return Ok(QueueReservation::Existing);
        }

        request
            .validate_units(units)
            .map_err(|_| ServiceError::InvalidRequest("queue manifest is not valid"))?;
        if request.deadline_unix_seconds <= self.now {
            return Err(ServiceError::InvalidRequest(
                "queue deadline already elapsed",
            ));
        }
        if request.deadline_unix_seconds.saturating_sub(self.now) > MAX_DEADLINE_HORIZON_SECONDS {
            return Err(ServiceError::InvalidRequest(
                "queue deadline is more than 100 years away",
            ));
        }
        if units.iter().any(|unit| {
            unit.progress_total
                .is_some_and(|total| total.get() > MAX_SAFE_COUNT)
        }) {
            return Err(ServiceError::InvalidRequest(
                "unit progress total exceeds the safe integer range",
            ));
        }

        self.store.put_queue(&QueueRow {
            queue_id: request.queue_id.clone(),
            request_digest,
            request: request.clone(),
            controls: QueueControlRow {
                max_active_leases: request.max_active_leases,
                claim_mode: cloudeck_core::QueueClaimMode::Open,
            },
            state: QueueState::Active,
            credential_hash: *credential_hash,
            created_at: self.now,
            updated_at: self.now,
        })?;
        for unit in units {
            self.store.put_unit(&UnitRow {
                unit_id: unit.unit_id.clone(),
                ordinal: unit.ordinal,
                payload: serde_json::to_string(&unit.payload)?,
                payload_digest: unit.payload_digest.clone(),
                progress_total: unit.progress_total,
                state: WorkUnitState::Pending,
                attempt_count: 0,
                active_lease_id: None,
                result_digest: None,
                result: None,
                failure_category: None,
                failure_reason: None,
                created_at: self.now,
                updated_at: self.now,
            })?;
            self.append_event(NewUnitEvent {
                unit_id: &unit.unit_id,
                lease_id: None,
                kind: UnitEventKind::Created,
                observed_at: self.now,
                detail: None,
            })?;
        }
        Ok(QueueReservation::Created)
    }

    /// Verifies a presented credential against the stored queue verifier
    ///
    /// An object that holds no queue answers exactly like a wrong credential.
    /// Reporting the missing queue instead would let an unauthenticated caller
    /// probe which queue identities exist.
    pub fn verify_worker_credential(
        &self,
        credential: &cloudeck_core::WorkerCredential,
    ) -> Result<bool, ServiceError> {
        Ok(self.worker_credential_hash(credential)?.is_some())
    }

    /// Returns the current verifier when a worker credential is valid
    ///
    /// The verifier is the credential generation bound into capability
    /// admissions; the plaintext credential does not leave this boundary
    pub fn worker_credential_hash(
        &self,
        credential: &cloudeck_core::WorkerCredential,
    ) -> Result<Option<WorkerCredentialHash>, ServiceError> {
        Ok(self.store.queue()?.and_then(|queue| {
            queue
                .credential_hash
                .verifies(credential)
                .then_some(queue.credential_hash)
        }))
    }
}
