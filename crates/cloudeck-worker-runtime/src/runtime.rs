//! Reusable leased-work loop for one application handler

use std::{
    future::Future,
    num::NonZeroU8,
    pin::Pin,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cloudeck_client::{WorkClient, WorkClientError, WorkEndpoint};
use cloudeck_core::{
    ActiveLeaseIdentity, ClaimWorkRequest, CompleteLeaseRequest, FailLeaseRequest,
    HeartbeatRequest, MutationId, QueueState, QueueSummaryRequest, RegisterWorkerRequest,
    RenewLeaseRequest, WorkAssignment, WorkFailureCategory, WorkFailureReason,
    WorkHandshakeRequest, WorkPayloadDigest, WorkProgress, WorkProtocolValueError, WorkQueueId,
    WorkResultBody, WorkerId, WorkerLogStream,
};
use thiserror::Error;
use tokio::time::{sleep, timeout};

use crate::{
    handler::{Cancellation, WorkloadHandler, lease_channels},
    observe::{LogSink, ObservabilitySettings, spawn_observability},
};

const DEFAULT_TELEMETRY_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_LOG_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

/// Timing and local-failure policy for one worker loop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkRuntimeConfig {
    renew_interval: Duration,
    lease_safety_margin: Duration,
    idle_poll_interval: Duration,
    max_consecutive_local_failures: NonZeroU8,
    telemetry_interval: Duration,
    log_flush_interval: Duration,
    observability: bool,
}

impl WorkRuntimeConfig {
    /// Constructs a worker-loop policy using explicit durations
    ///
    /// Observability defaults to on with a five-second telemetry cadence and a
    /// two-second log-flush cadence. Use [`Self::with_observability`] to change
    /// those or to disable the background observability task.
    pub fn new(
        renew_interval: Duration,
        lease_safety_margin: Duration,
        idle_poll_interval: Duration,
        max_consecutive_local_failures: u8,
    ) -> Result<Self, WorkRuntimeConfigError> {
        if renew_interval.is_zero() {
            return Err(WorkRuntimeConfigError::ZeroRenewInterval);
        }
        if lease_safety_margin.as_secs() == 0 {
            return Err(WorkRuntimeConfigError::ZeroSafetyMargin);
        }
        if idle_poll_interval.is_zero() {
            return Err(WorkRuntimeConfigError::ZeroIdlePollInterval);
        }
        let Some(max_consecutive_local_failures) = NonZeroU8::new(max_consecutive_local_failures)
        else {
            return Err(WorkRuntimeConfigError::ZeroLocalFailureLimit);
        };

        Ok(Self {
            renew_interval,
            lease_safety_margin,
            idle_poll_interval,
            max_consecutive_local_failures,
            telemetry_interval: DEFAULT_TELEMETRY_INTERVAL,
            log_flush_interval: DEFAULT_LOG_FLUSH_INTERVAL,
            observability: true,
        })
    }

    /// Overrides the observability cadence or disables the observability task
    pub fn with_observability(
        mut self,
        observability: bool,
        telemetry_interval: Duration,
        log_flush_interval: Duration,
    ) -> Result<Self, WorkRuntimeConfigError> {
        if telemetry_interval.is_zero() {
            return Err(WorkRuntimeConfigError::ZeroTelemetryInterval);
        }
        if log_flush_interval.is_zero() {
            return Err(WorkRuntimeConfigError::ZeroLogFlushInterval);
        }
        self.observability = observability;
        self.telemetry_interval = telemetry_interval;
        self.log_flush_interval = log_flush_interval;
        Ok(self)
    }

    /// Returns whether the background observability task runs
    #[must_use]
    pub const fn observability(self) -> bool {
        self.observability
    }

    /// Returns the interval between GPU telemetry samples
    #[must_use]
    pub const fn telemetry_interval(self) -> Duration {
        self.telemetry_interval
    }

    /// Returns the interval between log-tail flushes
    #[must_use]
    pub const fn log_flush_interval(self) -> Duration {
        self.log_flush_interval
    }

    /// Returns the interval between active-lease renewals
    #[must_use]
    pub const fn renew_interval(self) -> Duration {
        self.renew_interval
    }

    /// Returns the time reserved between handler termination and lease expiry
    #[must_use]
    pub const fn lease_safety_margin(self) -> Duration {
        self.lease_safety_margin
    }

    /// Returns the delay between idle claims
    #[must_use]
    pub const fn idle_poll_interval(self) -> Duration {
        self.idle_poll_interval
    }

    /// Returns the number of consecutive local failures that stops the loop
    #[must_use]
    pub const fn max_consecutive_local_failures(self) -> u8 {
        self.max_consecutive_local_failures.get()
    }

    /// Returns the time a cooperative handler has to stop after cancellation
    ///
    /// The runtime reserves the other half of the safety margin for serializing
    /// the outcome and delivering the final reconciliation before lease expiry.
    fn stop_grace(self) -> Duration {
        self.lease_safety_margin / 2
    }
}

impl Default for WorkRuntimeConfig {
    fn default() -> Self {
        Self {
            renew_interval: Duration::from_secs(1),
            lease_safety_margin: Duration::from_secs(2),
            idle_poll_interval: Duration::from_secs(2),
            max_consecutive_local_failures: NonZeroU8::new(5)
                .expect("default local failure limit is nonzero"),
            telemetry_interval: DEFAULT_TELEMETRY_INTERVAL,
            log_flush_interval: DEFAULT_LOG_FLUSH_INTERVAL,
            observability: true,
        }
    }
}

/// One invalid worker-loop timing or failure bound
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WorkRuntimeConfigError {
    /// Lease renewals would never run
    #[error("worker renew interval must be greater than zero")]
    ZeroRenewInterval,
    /// The handler would have no reserved completion time
    #[error("worker lease safety margin must be greater than zero")]
    ZeroSafetyMargin,
    /// An idle loop would spin without delay
    #[error("worker idle poll interval must be greater than zero")]
    ZeroIdlePollInterval,
    /// Any local failure would stop the loop
    #[error("worker local failure limit must be greater than zero")]
    ZeroLocalFailureLimit,
    /// Telemetry sampling would never run
    #[error("worker telemetry interval must be greater than zero")]
    ZeroTelemetryInterval,
    /// Log flushing would never run
    #[error("worker log flush interval must be greater than zero")]
    ZeroLogFlushInterval,
}

/// Successful application result ready for protocol completion
///
/// The runtime binds the lease, unit, queue, and mutation identity onto the
/// completion. A handler supplies only the application result and its proof, so
/// it can never complete a lease it does not own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkHandlerResult {
    pub(crate) result_digest: WorkPayloadDigest,
    pub(crate) result: Option<WorkResultBody>,
}

impl WorkHandlerResult {
    /// Constructs a digest-only application result
    #[must_use]
    pub const fn digest_only(result_digest: WorkPayloadDigest) -> Self {
        Self {
            result_digest,
            result: None,
        }
    }

    /// Constructs a retained JSON result and its exact wire digest
    pub fn retained_json(value: serde_json::Value) -> Result<Self, WorkRuntimeError> {
        let result = WorkResultBody::new(value).map_err(WorkRuntimeError::InvalidResult)?;
        let result_digest = result.digest().map_err(WorkRuntimeError::InvalidResult)?;

        Ok(Self {
            result_digest,
            result: Some(result),
        })
    }
}

/// Typed application failure ready for protocol reporting
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkHandlerFailure {
    pub(crate) category: WorkFailureCategory,
    pub(crate) reason: WorkFailureReason,
}

impl WorkHandlerFailure {
    /// Constructs a sanitized application failure
    #[must_use]
    pub const fn new(category: WorkFailureCategory, reason: WorkFailureReason) -> Self {
        Self { category, reason }
    }

    /// Builds the failure reported when a blocking handler panics
    #[must_use]
    pub(crate) fn panicked() -> Self {
        Self::new(
            WorkFailureCategory::HandlerFailed,
            WorkFailureReason::new("blocking handler panicked")
                .expect("static panic reason satisfies protocol bounds"),
        )
    }
}

/// Normal terminal condition for a worker loop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkRuntimeExit {
    /// The queue reached a terminal aggregate state
    QueueTerminal(QueueState),
    /// Renewal observed durable operator cancellation
    QueueCancelled,
    /// The worker no longer owns its most recent assignment
    LeaseLost,
}

/// Reusable leased-work loop for one application handler
///
/// The runtime loads the handler's capabilities, runs the pre-claim handshake,
/// then runs the self-check, registers, and claims one unit at a time. It renews
/// while the handler runs and, before
/// the lease safety deadline, signals cooperative cancellation and waits for the
/// handler to stop before it reports any outcome. Completion and failure
/// reconciliation always reuse the same mutation identity, so an uncertain
/// delivery never creates duplicate work.
pub struct WorkRuntime {
    client: WorkClient,
    endpoint: WorkEndpoint,
    worker_id: WorkerId,
    config: WorkRuntimeConfig,
}

/// Failure returned by the reusable worker runtime
#[derive(Debug, Error)]
pub enum WorkRuntimeError {
    /// The workload did not pass its local self-check
    #[error("worker self-check failed: {0}")]
    SelfCheck(WorkFailureReason),
    /// The application result violates protocol limits
    #[error("invalid application result: {0}")]
    InvalidResult(#[source] WorkProtocolValueError),
    /// The service call failed definitively
    #[error(transparent)]
    Client(#[from] WorkClientError),
    /// Consecutive transient local or transport failures reached the configured bound
    #[error("worker stopped after {maximum} consecutive local failures: {source}")]
    LocalFailureLimit {
        /// Configured consecutive failure bound
        maximum: u8,
        /// Last client failure
        #[source]
        source: Box<WorkClientError>,
    },
    /// System time is before the Unix epoch or cannot fit protocol seconds
    #[error("system clock cannot produce a leased-work Unix timestamp")]
    SystemClock,
    /// The lease does not leave time for the configured safety margin
    #[error("active lease is shorter than the configured handler safety margin")]
    LeaseWindowTooShort,
    /// A queue-closed error did not agree with the current queue summary
    #[error("service reported a closed queue whose summary is not terminal")]
    QueueClosedWithoutTerminalState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssignmentDisposition {
    Continue,
    Exit(WorkRuntimeExit),
}

/// The result of one idempotent claim attempt
enum ClaimStep {
    Assignment(Box<WorkAssignment>),
    Idle,
    Terminal(WorkRuntimeExit),
}

/// The terminal condition of one handler execution before reconciliation
enum HandlerPhase {
    Finished(Result<WorkHandlerResult, WorkHandlerFailure>),
    Deadline,
    QueueCancelled,
    LeaseLost,
    /// A runtime error ended the assignment before the handler returned
    ///
    /// The handler must still be stopped before the error propagates, so this
    /// carries the error rather than letting a `?` bypass cancellation.
    Aborted(WorkRuntimeError),
}

/// Cancels a lease's cooperative cancellation source when the guard drops
///
/// The runtime installs one guard per assignment so any exit from the assignment
/// path — including an early `?` return or a panic — still signals the handler to
/// stop. Explicit exits additionally bounded-join the handler to confirm the
/// blocking compute has terminated before reporting any outcome.
struct CancelOnDrop {
    cancellation: Cancellation,
}

impl CancelOnDrop {
    fn new(cancellation: Cancellation) -> Self {
        Self { cancellation }
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

struct ClaimRequestSequence {
    request: ClaimWorkRequest,
}

impl ClaimRequestSequence {
    fn new(queue_id: WorkQueueId, worker_id: WorkerId) -> Self {
        Self {
            request: ClaimWorkRequest {
                queue_id,
                worker_id,
                mutation_id: MutationId::new(),
            },
        }
    }

    fn current(&self) -> ClaimWorkRequest {
        self.request.clone()
    }

    fn advance_after_definitive_result(&mut self) {
        self.request.mutation_id = MutationId::new();
    }
}

impl WorkRuntime {
    /// Constructs a runtime for one stable queue-scoped worker identity
    #[must_use]
    pub const fn new(
        client: WorkClient,
        endpoint: WorkEndpoint,
        worker_id: WorkerId,
        config: WorkRuntimeConfig,
    ) -> Self {
        Self {
            client,
            endpoint,
            worker_id,
            config,
        }
    }

    /// Runs a typed handler until the queue is terminal, the lease is lost, or
    /// local failures reach the bound
    ///
    /// The order is: load capabilities, run the pre-claim handshake, run the
    /// self-check, register, then claim. The handshake always fails closed.
    pub async fn run_workload<H: WorkloadHandler>(
        &self,
        handler: H,
    ) -> Result<WorkRuntimeExit, WorkRuntimeError> {
        let capabilities = handler.capabilities();
        let queue_id = self.endpoint.queue_id().clone();
        self.client
            .handshake(
                &self.endpoint,
                WorkHandshakeRequest::new(queue_id.clone(), self.worker_id.clone(), capabilities),
            )
            .await?;
        handler
            .self_check()
            .await
            .map_err(WorkRuntimeError::SelfCheck)?;
        self.register().await?;

        let sink = LogSink::new();
        sink.push(WorkerLogStream::System, "worker registered");
        // the guard aborts the background task on every exit path from this scope
        let _observability = self.start_observability(&sink, queue_id.clone());

        let mut local_failures = 0;
        let mut claims = ClaimRequestSequence::new(queue_id, self.worker_id.clone());
        loop {
            let assignment = match self
                .next_assignment(&mut claims, &mut local_failures)
                .await?
            {
                ClaimStep::Assignment(assignment) => *assignment,
                ClaimStep::Terminal(exit) => return Ok(self.log_exit(&sink, exit)),
                ClaimStep::Idle => match self.idle_once(&sink, &mut local_failures).await? {
                    Some(exit) => return Ok(self.log_exit(&sink, exit)),
                    None => continue,
                },
            };
            match self
                .run_workload_assignment(&handler, &sink, assignment, &mut local_failures)
                .await?
            {
                AssignmentDisposition::Continue => {}
                AssignmentDisposition::Exit(exit) => return Ok(self.log_exit(&sink, exit)),
            }
        }
    }

    /// Spawns the background observability task when the config enables it
    fn start_observability(
        &self,
        sink: &LogSink,
        queue_id: WorkQueueId,
    ) -> Option<crate::observe::ObservabilityGuard> {
        if !self.config.observability() {
            return None;
        }
        Some(spawn_observability(
            self.client.clone(),
            self.endpoint.clone(),
            queue_id,
            self.worker_id.clone(),
            sink.clone(),
            ObservabilitySettings {
                telemetry_interval: self.config.telemetry_interval(),
                log_flush_interval: self.config.log_flush_interval(),
            },
        ))
    }

    /// Records one terminal lifecycle line and returns the exit unchanged
    fn log_exit(&self, sink: &LogSink, exit: WorkRuntimeExit) -> WorkRuntimeExit {
        let line = match exit {
            WorkRuntimeExit::QueueTerminal(state) => {
                format!("queue reached terminal state {state:?}")
            }
            WorkRuntimeExit::QueueCancelled => "queue cancelled".to_owned(),
            WorkRuntimeExit::LeaseLost => "lease lost".to_owned(),
        };
        sink.push(WorkerLogStream::System, &line);
        exit
    }

    async fn register(&self) -> Result<(), WorkRuntimeError> {
        self.client
            .register(
                &self.endpoint,
                RegisterWorkerRequest {
                    queue_id: self.endpoint.queue_id().clone(),
                    worker_id: self.worker_id.clone(),
                    mutation_id: MutationId::new(),
                },
            )
            .await?;
        Ok(())
    }

    /// Claims the next assignment, returning `None` when the queue is idle
    ///
    /// A terminal claim exit (queue closed) surfaces as an early return through
    /// the error-free exit path; transient failures back off and retry.
    async fn next_assignment(
        &self,
        claims: &mut ClaimRequestSequence,
        local_failures: &mut u8,
    ) -> Result<ClaimStep, WorkRuntimeError> {
        loop {
            match self.client.claim(&self.endpoint, claims.current()).await {
                Ok(outcome) => {
                    *local_failures = 0;
                    claims.advance_after_definitive_result();
                    return Ok(match outcome.assignment {
                        Some(assignment) => ClaimStep::Assignment(Box::new(assignment)),
                        None => ClaimStep::Idle,
                    });
                }
                Err(error) if error.is_retryable() => {
                    self.record_local_failure(local_failures, error)?;
                    sleep(self.config.idle_poll_interval).await;
                }
                Err(error) if error.is_queue_closed() => {
                    return Ok(ClaimStep::Terminal(self.queue_terminal_exit().await?));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    async fn idle_once(
        &self,
        sink: &LogSink,
        local_failures: &mut u8,
    ) -> Result<Option<WorkRuntimeExit>, WorkRuntimeError> {
        match self
            .client
            .queue_summary(
                &self.endpoint,
                QueueSummaryRequest {
                    queue_id: self.endpoint.queue_id().clone(),
                },
            )
            .await
        {
            Ok(summary) if summary.state.is_terminal() => {
                return Ok(Some(WorkRuntimeExit::QueueTerminal(summary.state)));
            }
            Ok(_) => *local_failures = 0,
            Err(error) if error.is_retryable() => {
                self.record_local_failure(local_failures, error)?;
            }
            Err(error) => return Err(error.into()),
        }

        let heartbeat = HeartbeatRequest {
            queue_id: self.endpoint.queue_id().clone(),
            worker_id: self.worker_id.clone(),
            mutation_id: MutationId::new(),
        };
        match self.client.heartbeat(&self.endpoint, heartbeat).await {
            Ok(_) => *local_failures = 0,
            Err(error) if error.is_retryable() => {
                self.record_local_failure(local_failures, error)?;
            }
            Err(error) if error.is_queue_closed() => {
                return self.queue_terminal_exit().await.map(Some);
            }
            Err(error) => return Err(error.into()),
        }
        sink.push(WorkerLogStream::System, "idle: no work available");
        sleep(self.config.idle_poll_interval).await;
        Ok(None)
    }

    async fn run_workload_assignment<H: WorkloadHandler>(
        &self,
        handler: &H,
        sink: &LogSink,
        assignment: WorkAssignment,
        local_failures: &mut u8,
    ) -> Result<AssignmentDisposition, WorkRuntimeError> {
        let lease = ActiveLeaseIdentity {
            queue_id: assignment.queue_id.clone(),
            unit_id: assignment.unit_id.clone(),
            worker_id: self.worker_id.clone(),
            lease_id: assignment.lease_id,
        };
        let unit_id = assignment.unit_id.clone();
        let attempt = assignment.attempt.get();
        sink.push(
            WorkerLogStream::System,
            &format!("claimed unit {unit_id} (attempt {attempt})"),
        );
        let mut expires_at = assignment.expires_at_unix_seconds;
        let (cancellation, context, progress) = lease_channels();
        // guarantees cooperative cancellation on every exit from this scope,
        // including a `?` early return or a panic, so a dropped handler future
        // never leaves blocking compute running
        let _cancel_on_exit = CancelOnDrop::new(cancellation.clone());
        let execution = handler.execute(assignment, context);
        tokio::pin!(execution);

        let phase = loop {
            let remaining = match self.handler_time_remaining(expires_at) {
                Ok(remaining) => remaining,
                Err(error) => break HandlerPhase::Aborted(error),
            };
            if remaining.is_zero() {
                break HandlerPhase::Deadline;
            }
            let next_renewal = remaining.min(self.config.renew_interval);

            tokio::select! {
                result = &mut execution => break HandlerPhase::Finished(result),
                () = sleep(next_renewal) => {}
            }
            if next_renewal == remaining {
                break HandlerPhase::Deadline;
            }

            match self
                .renew(&lease, progress.latest(), expires_at, local_failures)
                .await
            {
                Ok(RenewStep::Continue(next)) => expires_at = next,
                Ok(RenewStep::Deadline) => break HandlerPhase::Deadline,
                Ok(RenewStep::Exit(WorkRuntimeExit::QueueCancelled)) => {
                    break HandlerPhase::QueueCancelled;
                }
                Ok(RenewStep::Exit(WorkRuntimeExit::LeaseLost)) => break HandlerPhase::LeaseLost,
                Ok(RenewStep::Exit(exit)) => {
                    self.stop_and_fence(&cancellation, execution.as_mut(), &lease, expires_at)
                        .await;
                    return Ok(AssignmentDisposition::Exit(exit));
                }
                Err(error) => break HandlerPhase::Aborted(error),
            }
        };

        // stop the handler cooperatively before submitting anything, so blocking
        // compute is guaranteed to have stopped and we never complete a lost lease
        let handler_result = match phase {
            HandlerPhase::Finished(result) => result,
            HandlerPhase::Deadline => {
                let terminated = self.stop_handler(&cancellation, execution.as_mut()).await;
                Err(Self::deadline_outcome(terminated))
            }
            HandlerPhase::QueueCancelled => {
                self.stop_and_fence(&cancellation, execution.as_mut(), &lease, expires_at)
                    .await;
                return Ok(AssignmentDisposition::Exit(WorkRuntimeExit::QueueCancelled));
            }
            HandlerPhase::LeaseLost => {
                self.stop_and_fence(&cancellation, execution.as_mut(), &lease, expires_at)
                    .await;
                return Ok(AssignmentDisposition::Exit(WorkRuntimeExit::LeaseLost));
            }
            HandlerPhase::Aborted(error) => {
                // cancel and bounded-join before surfacing the error, and fence the
                // unit if the stop is unconfirmed, so no blocking compute outlives
                // this assignment and no worker re-claims it while it may run
                self.stop_and_fence(&cancellation, execution.as_mut(), &lease, expires_at)
                    .await;
                return Err(error);
            }
        };

        match &handler_result {
            Ok(_) => sink.push(
                WorkerLogStream::System,
                &format!("completed unit {unit_id}"),
            ),
            Err(failure) => sink.push(
                WorkerLogStream::System,
                &format!(
                    "failed unit {unit_id} ({category:?})",
                    category = failure.category
                ),
            ),
        }
        self.reconcile(lease, handler_result, expires_at, local_failures)
            .await
    }

    /// Cancels the handler and waits, bounded, for it to actually return
    ///
    /// A returned `true` confirms the handler has terminated, so a retryable
    /// outcome can no longer overlap a re-claim. A `false` means the bounded
    /// grace elapsed while the handler was still running.
    async fn stop_handler(
        &self,
        cancellation: &Cancellation,
        mut execution: Pin<
            &mut impl Future<Output = Result<WorkHandlerResult, WorkHandlerFailure>>,
        >,
    ) -> bool {
        cancellation.cancel();
        // a handler that ignores cancellation cannot be aborted; the join is
        // bounded so the runtime keeps enough of the safety margin to report an
        // outcome, and an unconfirmed stop is reported as `false`
        if timeout(self.config.stop_grace(), execution.as_mut())
            .await
            .is_ok()
        {
            return true;
        }
        // a handler that returned exactly at the grace boundary must not be
        // misclassified as still running; poll once more before reporting `false`
        std::future::poll_fn(|context| {
            std::task::Poll::Ready(execution.as_mut().poll(context).is_ready())
        })
        .await
    }

    /// Stops the handler and, if the stop is unconfirmed, fences the unit
    ///
    /// Applied on every non-deadline exit where the blocking compute may still be
    /// running — lease loss, queue cancellation, and a runtime abort — so an
    /// unconfirmed stop is never silently ignored. The deadline path fences
    /// through its own non-retryable outcome instead.
    async fn stop_and_fence(
        &self,
        cancellation: &Cancellation,
        execution: Pin<&mut impl Future<Output = Result<WorkHandlerResult, WorkHandlerFailure>>>,
        lease: &ActiveLeaseIdentity,
        expires_at: i64,
    ) {
        if !self.stop_handler(cancellation, execution).await {
            self.fence_unconfirmed_stop(lease, expires_at).await;
        }
    }

    /// Best-effort marks a unit terminally failed when its handler may still run
    ///
    /// A blocking handler that ignores cancellation can outlive the assignment.
    /// Failing the unit non-retryably keeps any worker from re-claiming it while
    /// that compute is live. The attempt is bounded by the lease deadline and is
    /// advisory: on lease loss the server rejects it, which is correct because
    /// another owner may already hold the unit.
    async fn fence_unconfirmed_stop(&self, lease: &ActiveLeaseIdentity, expires_at: i64) {
        let Ok(deadline) = self.lease_deadline_instant(expires_at) else {
            return;
        };
        let request = FailLeaseRequest {
            lease: lease.clone(),
            mutation_id: MutationId::new(),
            category: WorkFailureCategory::ApplicationRejected,
            reason: WorkFailureReason::new(
                "worker could not confirm the handler stopped before releasing the assignment",
            )
            .expect("static fence reason satisfies protocol bounds"),
        };
        let _ = self
            .client
            .fail_within(&self.endpoint, request, Some(deadline))
            .await;
    }

    async fn reconcile(
        &self,
        lease: ActiveLeaseIdentity,
        handler_result: Result<WorkHandlerResult, WorkHandlerFailure>,
        expires_at: i64,
        local_failures: &mut u8,
    ) -> Result<AssignmentDisposition, WorkRuntimeError> {
        match handler_result {
            Ok(result) => {
                let request = CompleteLeaseRequest {
                    lease,
                    mutation_id: MutationId::new(),
                    result_digest: result.result_digest,
                    result: result.result,
                };
                self.reconcile_completion(request, expires_at, local_failures)
                    .await
            }
            Err(failure) => {
                let request = FailLeaseRequest {
                    lease,
                    mutation_id: MutationId::new(),
                    category: failure.category,
                    reason: failure.reason,
                };
                self.reconcile_failure(request, expires_at, local_failures)
                    .await
            }
        }
    }

    async fn renew(
        &self,
        lease: &ActiveLeaseIdentity,
        progress: Option<WorkProgress>,
        expires_at: i64,
        local_failures: &mut u8,
    ) -> Result<RenewStep, WorkRuntimeError> {
        let request = RenewLeaseRequest {
            lease: lease.clone(),
            mutation_id: MutationId::new(),
            progress,
        };
        let renewal = timeout(
            self.handler_time_remaining(expires_at)?,
            self.client.renew(&self.endpoint, request),
        )
        .await;
        match renewal {
            Ok(Ok(outcome)) => {
                *local_failures = 0;
                if outcome.queue_cancelled {
                    return Ok(RenewStep::Exit(WorkRuntimeExit::QueueCancelled));
                }
                Ok(RenewStep::Continue(outcome.expires_at_unix_seconds))
            }
            Ok(Err(error)) if error.is_lease_loss() => {
                Ok(RenewStep::Exit(WorkRuntimeExit::LeaseLost))
            }
            Ok(Err(error)) if error.is_retryable() => {
                self.record_local_failure(local_failures, error)?;
                Ok(RenewStep::Continue(expires_at))
            }
            Ok(Err(error)) => Err(error.into()),
            Err(_) => Ok(RenewStep::Deadline),
        }
    }

    async fn reconcile_completion(
        &self,
        request: CompleteLeaseRequest,
        expires_at: i64,
        local_failures: &mut u8,
    ) -> Result<AssignmentDisposition, WorkRuntimeError> {
        loop {
            // once the lease has expired locally the server can only reject this
            // completion as a lease loss, so stop retrying at the local fence
            if self.lease_expired_locally(expires_at)? {
                return Ok(AssignmentDisposition::Exit(WorkRuntimeExit::LeaseLost));
            }
            let deadline = self.lease_deadline_instant(expires_at)?;
            match self
                .client
                .complete_within(&self.endpoint, request.clone(), Some(deadline))
                .await
            {
                Ok(_) => {
                    *local_failures = 0;
                    return Ok(AssignmentDisposition::Continue);
                }
                Err(error) if error.is_lease_loss() => {
                    return Ok(AssignmentDisposition::Exit(WorkRuntimeExit::LeaseLost));
                }
                Err(error) if error.is_retryable() => {
                    // the deadline may have arrived while the client backed off;
                    // re-check the fence before counting a local failure
                    if self.lease_expired_locally(expires_at)? {
                        return Ok(AssignmentDisposition::Exit(WorkRuntimeExit::LeaseLost));
                    }
                    self.record_local_failure(local_failures, error)?;
                    sleep(self.config.idle_poll_interval).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    async fn reconcile_failure(
        &self,
        request: FailLeaseRequest,
        expires_at: i64,
        local_failures: &mut u8,
    ) -> Result<AssignmentDisposition, WorkRuntimeError> {
        loop {
            // stop delivering the failure once the lease has expired locally; the
            // server rejects an expired lease, so further attempts only race
            if self.lease_expired_locally(expires_at)? {
                return Ok(AssignmentDisposition::Exit(WorkRuntimeExit::LeaseLost));
            }
            let deadline = self.lease_deadline_instant(expires_at)?;
            match self
                .client
                .fail_within(&self.endpoint, request.clone(), Some(deadline))
                .await
            {
                Ok(_) => {
                    *local_failures = 0;
                    return Ok(AssignmentDisposition::Continue);
                }
                Err(error) if error.is_lease_loss() => {
                    return Ok(AssignmentDisposition::Exit(WorkRuntimeExit::LeaseLost));
                }
                Err(error) if error.is_retryable() => {
                    // the deadline may have arrived while the client backed off;
                    // re-check the fence before counting a local failure
                    if self.lease_expired_locally(expires_at)? {
                        return Ok(AssignmentDisposition::Exit(WorkRuntimeExit::LeaseLost));
                    }
                    self.record_local_failure(local_failures, error)?;
                    sleep(self.config.idle_poll_interval).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    async fn queue_terminal_exit(&self) -> Result<WorkRuntimeExit, WorkRuntimeError> {
        let summary = self
            .client
            .queue_summary(
                &self.endpoint,
                QueueSummaryRequest {
                    queue_id: self.endpoint.queue_id().clone(),
                },
            )
            .await?;
        if summary.state == QueueState::Cancelling {
            return Ok(WorkRuntimeExit::QueueCancelled);
        }
        if summary.state.is_terminal() {
            return Ok(WorkRuntimeExit::QueueTerminal(summary.state));
        }
        Err(WorkRuntimeError::QueueClosedWithoutTerminalState)
    }

    /// Returns whether the current time has reached the last-known lease expiry
    fn lease_expired_locally(&self, expires_at: i64) -> Result<bool, WorkRuntimeError> {
        Ok(unix_timestamp_seconds()? >= expires_at)
    }

    /// Returns a monotonic deadline for the lease expiry to bound client retries
    ///
    /// The wall-clock lease expiry becomes a monotonic [`Instant`] so a lease-bound
    /// client call clamps its timeouts and retries to the time left, never past
    /// the lease fence.
    fn lease_deadline_instant(&self, expires_at: i64) -> Result<Instant, WorkRuntimeError> {
        let remaining = expires_at.saturating_sub(unix_timestamp_seconds()?);
        let remaining = u64::try_from(remaining).unwrap_or(0);
        Ok(Instant::now() + Duration::from_secs(remaining))
    }

    fn handler_time_remaining(&self, expires_at: i64) -> Result<Duration, WorkRuntimeError> {
        let now = unix_timestamp_seconds()?;
        let safety_seconds = i64::try_from(self.config.lease_safety_margin.as_secs())
            .map_err(|_| WorkRuntimeError::LeaseWindowTooShort)?;
        let deadline = expires_at
            .checked_sub(safety_seconds)
            .ok_or(WorkRuntimeError::LeaseWindowTooShort)?;
        let seconds = deadline.saturating_sub(now);
        Ok(Duration::from_secs(u64::try_from(seconds).unwrap_or(0)))
    }

    fn record_local_failure(
        &self,
        count: &mut u8,
        source: WorkClientError,
    ) -> Result<(), WorkRuntimeError> {
        *count = count.saturating_add(1);
        if *count >= self.config.max_consecutive_local_failures.get() {
            return Err(WorkRuntimeError::LocalFailureLimit {
                maximum: self.config.max_consecutive_local_failures.get(),
                source: Box::new(source),
            });
        }
        Ok(())
    }

    fn deadline_failure() -> WorkHandlerFailure {
        WorkHandlerFailure::new(
            WorkFailureCategory::DeadlineExceeded,
            WorkFailureReason::new("handler reached its lease safety deadline")
                .expect("static deadline reason satisfies protocol bounds"),
        )
    }

    /// Builds the failure reported when a handler hits its lease safety deadline
    ///
    /// When the runtime confirmed the handler stopped, a normal deadline failure
    /// retries per the queue policy without risking overlap. When the stop could
    /// not be confirmed, the compute may still be running, so the unit fails
    /// terminally to keep it from being re-claimed alongside the live handler.
    fn deadline_outcome(terminated: bool) -> WorkHandlerFailure {
        if terminated {
            return Self::deadline_failure();
        }
        WorkHandlerFailure::new(
            WorkFailureCategory::ApplicationRejected,
            WorkFailureReason::new(
                "worker could not confirm the handler stopped before the lease deadline",
            )
            .expect("static deadline reason satisfies protocol bounds"),
        )
    }
}

/// The outcome of one lease renewal within an assignment
enum RenewStep {
    Continue(i64),
    Deadline,
    Exit(WorkRuntimeExit),
}

fn unix_timestamp_seconds() -> Result<i64, WorkRuntimeError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| WorkRuntimeError::SystemClock)?
        .as_secs();
    i64::try_from(seconds).map_err(|_| WorkRuntimeError::SystemClock)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use cloudeck_client::{WorkClient, WorkCredential, WorkEndpoint};
    use cloudeck_core::{WorkPayloadDigest, WorkQueueId, WorkerId};

    use super::{
        ClaimRequestSequence, WorkHandlerFailure, WorkHandlerResult, WorkRuntime, WorkRuntimeConfig,
    };
    use crate::handler::lease_channels;

    fn queue_id() -> WorkQueueId {
        "01912345-6789-7abc-8def-0123456789ab".parse().unwrap()
    }

    fn test_runtime() -> WorkRuntime {
        let credential = WorkCredential::new("a".repeat(32)).unwrap();
        let endpoint = WorkEndpoint::loopback_http(
            "http://127.0.0.1:9".parse().unwrap(),
            queue_id(),
            credential,
        )
        .unwrap();
        WorkRuntime::new(
            WorkClient::new().unwrap(),
            endpoint,
            WorkerId::new("worker-0").unwrap(),
            WorkRuntimeConfig::default(),
        )
    }

    #[tokio::test]
    async fn stop_handler_reports_unconfirmed_for_an_uncooperative_handler() {
        let runtime = test_runtime();
        let (cancellation, _context, _channel) = lease_channels();
        // a future that ignores cancellation and outlasts the one-second grace
        let execution = async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok::<_, WorkHandlerFailure>(WorkHandlerResult::digest_only(WorkPayloadDigest::digest(
                b"x",
            )))
        };
        tokio::pin!(execution);
        assert!(
            !runtime
                .stop_handler(&cancellation, execution.as_mut())
                .await,
            "an uncooperative handler cannot be confirmed stopped"
        );
    }

    #[tokio::test]
    async fn stop_handler_confirms_a_cooperative_handler() {
        let runtime = test_runtime();
        let (cancellation, context, _channel) = lease_channels();
        // a future that observes cancellation returns within the grace window
        let execution = async move {
            context.cancelled().await;
            Ok::<_, WorkHandlerFailure>(WorkHandlerResult::digest_only(WorkPayloadDigest::digest(
                b"x",
            )))
        };
        tokio::pin!(execution);
        assert!(
            runtime
                .stop_handler(&cancellation, execution.as_mut())
                .await,
            "a cooperative handler is confirmed stopped"
        );
    }

    #[test]
    fn claim_identity_changes_only_after_a_definitive_result() {
        let mut claims = ClaimRequestSequence::new(queue_id(), WorkerId::new("worker-1").unwrap());
        let uncertain = claims.current().mutation_id;

        // an uncertain claim keeps its mutation identity so a retry never
        // creates a second claim
        assert_eq!(claims.current().mutation_id, uncertain);
        claims.advance_after_definitive_result();
        assert_ne!(claims.current().mutation_id, uncertain);
    }

    #[test]
    fn runtime_policy_rejects_zero_bounds() {
        assert!(
            WorkRuntimeConfig::new(
                Duration::ZERO,
                Duration::from_secs(2),
                Duration::from_secs(1),
                5,
            )
            .is_err()
        );
        assert!(
            WorkRuntimeConfig::new(
                Duration::from_secs(1),
                Duration::from_millis(500),
                Duration::from_secs(1),
                5,
            )
            .is_err()
        );
        assert!(
            WorkRuntimeConfig::new(
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(1),
                0,
            )
            .is_err()
        );
    }

    #[test]
    fn retained_handler_results_bind_the_exact_json() {
        let result = WorkHandlerResult::retained_json(serde_json::json!({"answer": 42})).unwrap();
        let expected = WorkPayloadDigest::digest(br#"{"answer":42}"#);

        assert_eq!(result.result_digest, expected);
        assert!(result.result.is_some());
    }
}
