//! Operator cancellation, requeue, and the read-only queue views

use cloudeck_core::{
    CancelQueueRequest, MutationReceipt, QueueState, QueueSummary, RequeueOutcome,
    RequeueWorkUnitsRequest, UnitInspectionRequest, WorkProgress, WorkRate, WorkResult,
    WorkUnitInspection, WorkUnitState, WorkerState, WorkerSummary,
};

use super::{
    MAX_SAFE_COUNT, MutationOperation, QueueService, ServiceError, decode_outcome,
    mutation_request_digest, queue_state_label,
};
use crate::store::{NewUnitEvent, QueueStore, UnitEventKind};

impl<S: QueueStore + ?Sized> QueueService<'_, S> {
    /// Records monotonic cancellation intent and stops new claims immediately
    ///
    /// Pending units end at once while active leases keep draining, so a worker
    /// that is mid-unit learns about cancellation from its next renewal.
    pub(super) fn cancel(
        &mut self,
        request: &CancelQueueRequest,
    ) -> Result<WorkResult, ServiceError> {
        let mut queue = self.require_queue()?;
        let digest = mutation_request_digest(MutationOperation::Cancel, &queue.queue_id)?;
        if self
            .replay(&request.mutation_id, MutationOperation::Cancel, &digest)?
            .is_some()
        {
            return Ok(cancellation_receipt(request));
        }
        if queue.state.is_terminal() {
            self.record_mutation(
                &request.mutation_id,
                MutationOperation::Cancel,
                digest,
                queue_state_label(queue.state),
            )?;
            return Ok(cancellation_receipt(request));
        }

        for mut unit in self.store.units_in_state(WorkUnitState::Pending)? {
            unit.state = WorkUnitState::Cancelled;
            unit.updated_at = self.now;
            self.store.put_unit(&unit)?;
            self.append_event(NewUnitEvent {
                unit_id: &unit.unit_id,
                lease_id: None,
                kind: UnitEventKind::Cancelled,
                observed_at: self.now,
                detail: None,
            })?;
        }
        queue.state = QueueState::Cancelling;
        queue.updated_at = self.now;
        self.store.put_queue(&queue)?;
        self.refresh_queue_state(&mut queue)?;
        self.record_mutation(
            &request.mutation_id,
            MutationOperation::Cancel,
            digest,
            queue_state_label(queue.state),
        )?;
        Ok(cancellation_receipt(request))
    }

    /// Returns selected terminal failures to pending through operator authority
    pub(super) fn requeue(
        &mut self,
        request: &RequeueWorkUnitsRequest,
    ) -> Result<WorkResult, ServiceError> {
        request.validate().map_err(|_| {
            ServiceError::InvalidRequest("requeue selection is empty, too large, or repeats a unit")
        })?;
        let mut queue = self.require_queue()?;
        // hashing stays order-sensitive in protocol v1 even though unit ids are
        // a set; changing it would break replay for existing clients
        let digest = mutation_request_digest(MutationOperation::Requeue, &request.unit_ids)?;
        if let Some(outcome) =
            self.replay(&request.mutation_id, MutationOperation::Requeue, &digest)?
        {
            return Ok(WorkResult::Requeued(RequeueOutcome {
                mutation_id: request.mutation_id.clone(),
                requeued_units: decode_outcome(&outcome, "stored requeue outcome is not a count")?,
            }));
        }
        // a cancelled queue never reopens, and reactivating one whose deadline
        // has passed only lets the next alarm fail every requeued unit again,
        // overwriting the failure reasons the operator is triaging
        if matches!(queue.state, QueueState::Cancelling | QueueState::Cancelled)
            || queue.request.deadline_unix_seconds <= self.now
        {
            return Err(ServiceError::QueueClosed);
        }

        let mut selected = Vec::with_capacity(request.unit_ids.len());
        for unit_id in &request.unit_ids {
            let unit = self.require_unit(unit_id)?;
            if !matches!(unit.state, WorkUnitState::Failed | WorkUnitState::Pending) {
                return Err(ServiceError::UnitNotRequeueable);
            }
            selected.push(unit);
        }

        let mut requeued = 0_u32;
        for mut unit in selected {
            if unit.state == WorkUnitState::Pending {
                continue;
            }
            unit.state = WorkUnitState::Pending;
            unit.failure_category = None;
            unit.failure_reason = None;
            unit.updated_at = self.now;
            self.store.put_unit(&unit)?;
            self.append_event(NewUnitEvent {
                unit_id: &unit.unit_id,
                lease_id: None,
                kind: UnitEventKind::OperatorRequeued,
                observed_at: self.now,
                detail: None,
            })?;
            requeued += 1;
        }
        if requeued > 0 && queue.state.is_terminal() {
            queue.state = QueueState::Active;
            queue.updated_at = self.now;
            self.store.put_queue(&queue)?;
        }
        self.record_mutation(
            &request.mutation_id,
            MutationOperation::Requeue,
            digest,
            requeued.to_string(),
        )?;

        Ok(WorkResult::Requeued(RequeueOutcome {
            mutation_id: request.mutation_id.clone(),
            requeued_units: requeued,
        }))
    }

    /// Returns aggregate progress, using only fresh lease rates for the estimate
    pub fn queue_summary(&self) -> Result<QueueSummary, ServiceError> {
        let queue = self.require_queue()?;
        let units = self.store.unit_stats()?;
        let workers = self.store.workers()?;
        let leases = self.store.active_leases()?;
        let freshness = Self::freshness_window(&queue.request);

        let active_workers = workers
            .iter()
            .filter(|worker| self.now.saturating_sub(worker.last_seen_at) <= freshness)
            .count();
        let rate_total: f64 = leases
            .iter()
            .filter(|lease| {
                self.now.saturating_sub(lease.last_observed_at) <= freshness
                    && lease.expires_at > self.now
            })
            .filter_map(|lease| lease.rate_per_second)
            .sum();
        // the rates are caller-supplied, so enough of them sum to infinity;
        // clamping keeps status answerable instead of failing every call
        let rate_total = if rate_total.is_finite() {
            rate_total
        } else {
            f64::MAX
        };
        let aggregate_rate = (rate_total > 0.0)
            .then(|| WorkRate::new(rate_total))
            .transpose()
            .map_err(|_| ServiceError::Corrupt("stored progress rate is not finite"))?;

        let remaining: u64 = units
            .iter()
            .map(|unit| match (unit.state, unit.progress_total) {
                (
                    WorkUnitState::Completed | WorkUnitState::Failed | WorkUnitState::Cancelled,
                    _,
                )
                | (_, None) => 0,
                (WorkUnitState::Leased, Some(total)) => {
                    let completed = leases
                        .iter()
                        .find(|lease| Some(lease.lease_id) == unit.active_lease_id)
                        .map_or(0, |lease| lease.progress_completed);
                    total.get().saturating_sub(completed)
                }
                (_, Some(total)) => total.get(),
            })
            .fold(0_u64, u64::saturating_add);
        // a clamped or very small rate can divide to something unrepresentable,
        // which is no estimate at all rather than an enormous one
        let eta_seconds = aggregate_rate
            .filter(|_| queue.request.progress_unit.is_some() && remaining > 0)
            .map(|rate| remaining as f64 / rate.units_per_second())
            .filter(|seconds| seconds.is_finite())
            .map(|seconds| seconds.ceil() as u64);

        let count = |state| units.iter().filter(|unit| unit.state == state).count() as u64;
        Ok(QueueSummary {
            queue_id: queue.queue_id.clone(),
            state: queue.state,
            total_units: units.len() as u64,
            pending_units: count(WorkUnitState::Pending),
            leased_units: count(WorkUnitState::Leased),
            completed_units: count(WorkUnitState::Completed),
            failed_units: count(WorkUnitState::Failed),
            cancelled_units: count(WorkUnitState::Cancelled),
            reschedule_count: units
                .iter()
                .map(|unit| unit.attempt_count.saturating_sub(1))
                .fold(0_u64, u64::saturating_add),
            attempt_count: units
                .iter()
                .map(|unit| unit.attempt_count)
                .fold(0_u64, u64::saturating_add),
            active_workers: u32::try_from(active_workers).unwrap_or(u32::MAX),
            stale_workers: u32::try_from(workers.len().saturating_sub(active_workers))
                .unwrap_or(u32::MAX),
            aggregate_rate,
            eta_seconds,
        })
    }

    /// Returns the latest bounded observation for each registered worker
    pub fn worker_summaries(&self) -> Result<Vec<WorkerSummary>, ServiceError> {
        let queue = self.require_queue()?;
        let freshness = Self::freshness_window(&queue.request);
        let leases = self.store.active_leases()?;
        let mut summaries = Vec::new();

        for worker in self.store.workers()? {
            // a worker can hold several leases at once, so the view names the
            // most recently issued one rather than whichever the store returned
            // first, which would make the same state render differently
            let lease = leases
                .iter()
                .filter(|lease| lease.worker_id == worker.worker_id)
                .max_by_key(|lease| (lease.issued_at, lease.lease_id));
            let unit = lease
                .map(|lease| self.require_owned_unit(&lease.unit_id))
                .transpose()?;
            let progress = match (lease, &unit) {
                (Some(lease), Some(unit)) => Some(
                    WorkProgress::new(
                        lease.progress_completed,
                        unit.progress_total,
                        lease
                            .rate_per_second
                            .map(WorkRate::new)
                            .transpose()
                            .map_err(|_| {
                                ServiceError::Corrupt("stored progress rate is not finite")
                            })?,
                    )
                    .map_err(|_| ServiceError::Corrupt("stored progress exceeds its total"))?,
                ),
                _ => None,
            };
            summaries.push(WorkerSummary {
                worker_id: worker.worker_id,
                state: if self.now.saturating_sub(worker.last_seen_at) <= freshness {
                    WorkerState::Active
                } else {
                    WorkerState::Stale
                },
                last_seen_unix_seconds: worker.last_seen_at,
                active_unit_id: unit.map(|unit| unit.unit_id),
                active_lease_id: lease.map(|lease| lease.lease_id),
                progress,
            });
        }
        summaries.sort_by(|left, right| left.worker_id.cmp(&right.worker_id));
        Ok(summaries)
    }

    /// Returns one unit, its retained result, and a bounded page of its events
    pub fn inspect_unit(
        &self,
        request: &UnitInspectionRequest,
    ) -> Result<WorkUnitInspection, ServiceError> {
        request
            .validate()
            .map_err(|_| ServiceError::InvalidRequest("event limit is outside its bounds"))?;
        // the store binds the cursor through a JavaScript number, so a larger one
        // would answer as unusable durable state instead of as a bad request
        if request.after_event_sequence > MAX_SAFE_COUNT {
            return Err(ServiceError::InvalidRequest(
                "event cursor exceeds the safe integer range",
            ));
        }
        let queue = self.require_queue()?;
        let unit = self.require_unit(&request.unit_id)?;
        let events = self.store.unit_events(
            &request.unit_id,
            request.after_event_sequence,
            request.event_limit,
        )?;
        let next_event_sequence = events
            .last()
            .map_or(request.after_event_sequence, |event| event.sequence);

        Ok(WorkUnitInspection {
            queue_id: queue.queue_id,
            unit_id: unit.unit_id,
            state: unit.state,
            attempt_count: u16::try_from(unit.attempt_count)
                .map_err(|_| ServiceError::Corrupt("unit attempt count is out of range"))?,
            result_digest: unit.result_digest,
            result: unit
                .result
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|_| ServiceError::Corrupt("retained result is not JSON"))?,
            failure_category: unit.failure_category,
            failure_reason: unit.failure_reason,
            events,
            next_event_sequence,
        })
    }

    /// Returns the stored aggregate lifecycle without recomputing it
    pub fn queue_state(&self) -> Result<QueueState, ServiceError> {
        Ok(self.require_queue()?.state)
    }
}

fn cancellation_receipt(request: &CancelQueueRequest) -> WorkResult {
    WorkResult::Cancelled(MutationReceipt {
        mutation_id: request.mutation_id.clone(),
    })
}
