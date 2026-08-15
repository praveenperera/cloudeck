//! Host tests for the durable transitions, claim order, replay, and alarms

use std::num::NonZeroU64;

use cloudeck_core::{
    ActiveLeaseIdentity, BootstrapClaims, BootstrapId, CancelQueueRequest, CancellationSupport,
    ClaimWorkRequest, CompleteLeaseRequest, FailLeaseRequest, HeartbeatRequest, LaunchId,
    LeaseDurationSeconds, ManagedPoolId, MaximumActiveLeases, MutationId, PayloadCapacity,
    PayloadSchemaId, PayloadSizeLimit, ProfileDigest, ProgressUnitLabel, ProtocolVersions,
    PublishWorkerObservationRequest, QueueClaimMode, QueueRequest, QueueState,
    RegisterWorkerRequest, RenewLeaseRequest, RequeueWorkUnitsRequest, RequiredCapability,
    ResultCapacity, ResultPolicy, ResultSizeLimit, ResumeSupport, RetryPolicy, SchemaVersion,
    SchemaVersions, SetMaxActiveLeasesRequest, SetQueueClaimModeRequest, Sha256Digest,
    UnitInspectionRequest, UnitResultsRequest, UnitSummariesRequest, WorkAction, WorkAssignment,
    WorkFailureCategory, WorkFailureReason, WorkHandshakeRequest, WorkPayloadDigest, WorkProgress,
    WorkQueueId, WorkRate, WorkResult, WorkResultBody, WorkUnitId, WorkUnitSpec, WorkUnitState,
    WorkUnitSummaryStatus, WorkerCredential, WorkerId, WorkerLogChunk, WorkerLogStream,
    WorkerLogsRequest, WorkerState, WorkerTelemetrySample, WorkloadCapabilities, WorkloadFamily,
    WorkloadRevision, capability_digest,
};
use serde_json::json;

use super::{
    MAX_SAFE_COUNT, MUTATION_RETENTION_SECONDS, QueueService, ServiceError,
    init::{QueueInitialization, QueueReservation},
};
use crate::store::{LeaseStatus, QueueStore, QueueWorkerSource, test_support::MemoryQueueStore};
use crate::{
    authority::{QueueAuthority, requires_operator},
    store::QueueRow,
};

const NOW: i64 = 1_700_000_000;
const QUEUE_ID: &str = "01912345-6789-7abc-8def-0123456789ab";
const LEASE_SECONDS: u32 = 60;

fn queue_id() -> WorkQueueId {
    QUEUE_ID.parse().unwrap()
}

/// Builds a distinct canonical UUIDv7 mutation identity for one test step
fn mutation(seed: u8) -> MutationId {
    format!("01912345-6789-7abc-8def-0123456789{seed:02x}")
        .parse()
        .unwrap()
}

fn worker(name: &str) -> WorkerId {
    WorkerId::new(name).unwrap()
}

fn unit_id(ordinal: usize) -> WorkUnitId {
    WorkUnitId::new(format!("unit-{ordinal}")).unwrap()
}

fn units(count: usize) -> Vec<WorkUnitSpec> {
    (0..count)
        .map(|ordinal| {
            WorkUnitSpec::new(
                unit_id(ordinal),
                ordinal as u64,
                json!({ "n": ordinal }),
                NonZeroU64::new(100),
            )
            .unwrap()
        })
        .collect()
}

/// Builds a manifest whose units declare no progress semantics
fn units_without_progress(count: usize) -> Vec<WorkUnitSpec> {
    (0..count)
        .map(|ordinal| {
            WorkUnitSpec::new(
                unit_id(ordinal),
                ordinal as u64,
                json!({ "n": ordinal }),
                None,
            )
            .unwrap()
        })
        .collect()
}

fn capabilities() -> WorkloadCapabilities {
    WorkloadCapabilities {
        protocol_versions: ProtocolVersions::new(vec![1]).unwrap(),
        workload_family: WorkloadFamily::new("test").unwrap(),
        request_schemas: SchemaVersions::new(vec![SchemaVersion::new(1).unwrap()]).unwrap(),
        result_schemas: SchemaVersions::new(vec![SchemaVersion::new(1).unwrap()]).unwrap(),
        proof_schemas: SchemaVersions::new(vec![SchemaVersion::new(1).unwrap()]).unwrap(),
        max_payload_bytes: PayloadSizeLimit::default().get().try_into().unwrap(),
        max_result_bytes: ResultSizeLimit::default().get().try_into().unwrap(),
        progress: None,
        cancellation: CancellationSupport::Cooperative,
        resume: ResumeSupport::UnitBoundary,
    }
}

fn required_capability() -> RequiredCapability {
    let capabilities = capabilities();
    RequiredCapability {
        capability_digest: capability_digest(&capabilities),
        identity: capabilities.negotiate(1).unwrap(),
    }
}

fn queue_request(units: &[WorkUnitSpec]) -> QueueRequest {
    QueueRequest {
        queue_id: queue_id(),
        workload_revision: WorkloadRevision::digest(b"workload"),
        manifest_digest: QueueRequest::manifest_digest(units).unwrap(),
        payload_schema: PayloadSchemaId::new("test.v1").unwrap(),
        max_payload_bytes: PayloadSizeLimit::default(),
        lease_duration_seconds: LeaseDurationSeconds::new(LEASE_SECONDS).unwrap(),
        retry_policy: RetryPolicy::new(3, true, true).unwrap(),
        progress_unit: Some(ProgressUnitLabel::new("items").unwrap()),
        result_policy: ResultPolicy::DigestOnly,
        deadline_unix_seconds: NOW + 3_600,
        max_active_leases: MaximumActiveLeases::new(8).unwrap(),
        required_capability: None,
    }
}

/// Initializes a fresh store from one manifest and an adjusted request
fn initialize(
    units: Vec<WorkUnitSpec>,
    adjust: impl FnOnce(&mut QueueRequest),
) -> Result<QueueReservation, ServiceError> {
    let mut request = queue_request(&units);
    adjust(&mut request);
    request.manifest_digest = QueueRequest::manifest_digest(&units).unwrap();

    let mut store = MemoryQueueStore::new();
    QueueService::new(&mut store, NOW).initialize(&QueueInitialization {
        request,
        units,
        worker_source: QueueWorkerSource::External(WorkerCredential::generate().unwrap().hash()),
    })
}

#[test]
fn managed_queue_bootstrap_is_one_time_and_binds_one_worker_identity() {
    let units = units(1);
    let request = queue_request(&units);
    let pool_id = ManagedPoolId::new();
    let credential = WorkerCredential::generate().unwrap();
    let claims = BootstrapClaims {
        queue_id: queue_id(),
        pool_id: pool_id.clone(),
        worker_id: worker("managed-0"),
        launch_id: LaunchId::new(),
        profile_digest: ProfileDigest::from_digest("1".repeat(64).parse::<Sha256Digest>().unwrap()),
        expires_at_unix_seconds: NOW + 60,
        bootstrap_id: BootstrapId::new().unwrap(),
    };
    let mut store = MemoryQueueStore::new();
    let mut service = QueueService::new(&mut store, NOW);
    service
        .initialize(&QueueInitialization {
            request,
            units,
            worker_source: QueueWorkerSource::Managed {
                pool_id,
                reuse: cloudeck_core::ManagedReusePolicy::SingleLease,
            },
        })
        .unwrap();
    service.register_managed_worker(&claims).unwrap();
    service
        .consume_managed_bootstrap(&claims, &credential)
        .unwrap();

    assert!(
        service
            .consume_managed_bootstrap(&claims, &credential)
            .is_err()
    );
    let (credential_hash, worker_id) = service
        .managed_worker_for_credential(&credential)
        .unwrap()
        .unwrap();
    let wrong_identity = WorkAction::Register(RegisterWorkerRequest {
        queue_id: queue_id(),
        worker_id: worker("managed-1"),
        mutation_id: mutation(90),
    });
    assert!(matches!(
        service.execute(
            wrong_identity,
            QueueAuthority::ManagedWorker {
                credential_hash,
                worker_id
            }
        ),
        Err(ServiceError::Unauthorized)
    ));

    service
        .mark_managed_lease_finished(&claims.worker_id)
        .unwrap();
    assert!(matches!(
        service.claim(&claims.worker_id, &mutation(91)),
        Ok(WorkResult::Claimed(cloudeck_core::ClaimOutcome {
            assignment: None,
            ..
        }))
    ));
    service
        .revoke_managed_worker(&claims.worker_id, &claims.launch_id)
        .unwrap();
    assert!(
        service
            .managed_worker_for_credential(&credential)
            .unwrap()
            .is_none()
    );
}

/// One initialized queue, its store, and the observation time under test
struct Harness {
    store: MemoryQueueStore,
    now: i64,
}

impl Harness {
    fn new(unit_count: usize) -> Self {
        Self::with_request(units(unit_count), |_| {})
    }

    fn with_request(units: Vec<WorkUnitSpec>, adjust: impl FnOnce(&mut QueueRequest)) -> Self {
        let mut request = queue_request(&units);
        adjust(&mut request);
        request.manifest_digest = QueueRequest::manifest_digest(&units).unwrap();

        let credential = WorkerCredential::generate().unwrap();
        let mut store = MemoryQueueStore::new();
        let reservation = QueueService::new(&mut store, NOW)
            .initialize(&QueueInitialization {
                request,
                units,
                worker_source: QueueWorkerSource::External(credential.hash()),
            })
            .unwrap();
        assert_eq!(reservation, QueueReservation::Created);

        Self { store, now: NOW }
    }

    fn at(&mut self, now: i64) -> &mut Self {
        self.now = now;
        self
    }

    fn service(&mut self) -> QueueService<'_, MemoryQueueStore> {
        QueueService::new(&mut self.store, self.now)
    }

    fn execute(&mut self, action: WorkAction) -> Result<WorkResult, ServiceError> {
        let authority = if requires_operator(&action) {
            QueueAuthority::Operator
        } else {
            QueueAuthority::Worker(self.queue().external_credential_hash().unwrap())
        };
        self.service().execute(action, authority)
    }

    fn queue(&self) -> QueueRow {
        self.store.queue().unwrap().unwrap()
    }

    fn claim(&mut self, name: &str, seed: u8) -> Option<WorkAssignment> {
        let result = self
            .execute(WorkAction::Claim(ClaimWorkRequest {
                queue_id: queue_id(),
                worker_id: worker(name),
                mutation_id: mutation(seed),
            }))
            .unwrap();
        assignment(result)
    }

    fn queue_state(&mut self) -> QueueState {
        self.service().queue_state().unwrap()
    }

    fn unit_state(&self, ordinal: usize) -> WorkUnitState {
        self.store.unit(&unit_id(ordinal)).unwrap().unwrap().state
    }
}

fn assignment(result: WorkResult) -> Option<WorkAssignment> {
    match result {
        WorkResult::Claimed(outcome) => outcome.assignment,
        other => panic!("expected a claim result, got {other:?}"),
    }
}

fn lease_identity(assignment: &WorkAssignment, name: &str) -> ActiveLeaseIdentity {
    ActiveLeaseIdentity {
        queue_id: queue_id(),
        unit_id: assignment.unit_id.clone(),
        worker_id: worker(name),
        lease_id: assignment.lease_id,
    }
}

fn complete(assignment: &WorkAssignment, name: &str, seed: u8, digest: &str) -> WorkAction {
    WorkAction::Complete(CompleteLeaseRequest {
        lease: lease_identity(assignment, name),
        mutation_id: mutation(seed),
        result_digest: WorkPayloadDigest::digest(digest),
        result: None,
    })
}

fn fail(
    assignment: &WorkAssignment,
    name: &str,
    seed: u8,
    category: WorkFailureCategory,
) -> WorkAction {
    WorkAction::Fail(FailLeaseRequest {
        lease: lease_identity(assignment, name),
        mutation_id: mutation(seed),
        category,
        reason: WorkFailureReason::new("handler exited").unwrap(),
    })
}

fn set_max_active_leases(seed: u8, value: u32) -> WorkAction {
    WorkAction::SetMaxActiveLeases(SetMaxActiveLeasesRequest {
        queue_id: queue_id(),
        mutation_id: mutation(seed),
        max_active_leases: MaximumActiveLeases::new(value).unwrap(),
    })
}

fn set_queue_claim_mode(seed: u8, claim_mode: QueueClaimMode) -> WorkAction {
    WorkAction::SetQueueClaimMode(SetQueueClaimModeRequest {
        queue_id: queue_id(),
        mutation_id: mutation(seed),
        claim_mode,
    })
}

#[test]
fn initialization_is_idempotent_and_binds_the_credential_verifier() {
    let units = units(2);
    let request = queue_request(&units);
    let credential = WorkerCredential::generate().unwrap();
    let mut store = MemoryQueueStore::new();
    let initialization = QueueInitialization {
        request: request.clone(),
        units: units.clone(),
        worker_source: QueueWorkerSource::External(credential.hash()),
    };

    let created = QueueService::new(&mut store, NOW)
        .initialize(&initialization)
        .unwrap();
    QueueService::new(&mut store, NOW + 1)
        .execute(set_max_active_leases(10, 4), QueueAuthority::Operator)
        .unwrap();
    let repeated = QueueService::new(&mut store, NOW)
        .initialize(&initialization)
        .unwrap();

    assert_eq!(created, QueueReservation::Created);
    assert_eq!(repeated, QueueReservation::Existing);
    assert_eq!(
        store
            .queue()
            .unwrap()
            .unwrap()
            .controls
            .max_active_leases
            .get(),
        4
    );
    assert!(
        QueueService::new(&mut store, NOW)
            .verify_worker_credential(&credential)
            .unwrap()
    );
    assert!(
        !QueueService::new(&mut store, NOW)
            .verify_worker_credential(&WorkerCredential::generate().unwrap())
            .unwrap()
    );
}

#[test]
fn initialization_rejects_a_different_definition_for_the_same_queue() {
    let units = units(2);
    let credential = WorkerCredential::generate().unwrap();
    let mut store = MemoryQueueStore::new();
    QueueService::new(&mut store, NOW)
        .initialize(&QueueInitialization {
            request: queue_request(&units),
            units: units.clone(),
            worker_source: QueueWorkerSource::External(credential.hash()),
        })
        .unwrap();

    let mut changed = queue_request(&units);
    changed.retry_policy = RetryPolicy::new(9, true, true).unwrap();
    let conflict = QueueService::new(&mut store, NOW).initialize(&QueueInitialization {
        request: changed,
        units: units.clone(),
        worker_source: QueueWorkerSource::External(credential.hash()),
    });
    let rotated = QueueService::new(&mut store, NOW).initialize(&QueueInitialization {
        request: queue_request(&units),
        units,
        worker_source: QueueWorkerSource::External(WorkerCredential::generate().unwrap().hash()),
    });

    assert!(matches!(conflict, Err(ServiceError::QueueConflict)));
    assert!(matches!(rotated, Err(ServiceError::QueueConflict)));
}

#[test]
fn an_identical_creation_replays_after_its_deadline_elapsed() {
    let manifest = units(1);
    let credential = WorkerCredential::generate().unwrap();
    let mut store = MemoryQueueStore::new();
    let initialization = QueueInitialization {
        request: queue_request(&manifest),
        units: manifest,
        worker_source: QueueWorkerSource::External(credential.hash()),
    };

    let created = QueueService::new(&mut store, NOW)
        .initialize(&initialization)
        .unwrap();
    // rejecting the retry as invalid would leave an alarm that a failed first
    // attempt never armed with no way left to heal it
    let repeated = QueueService::new(&mut store, NOW + 3_601).initialize(&initialization);
    let changed = QueueService::new(&mut store, NOW + 3_601).initialize(&QueueInitialization {
        request: queue_request(&units(1)),
        units: units(1),
        worker_source: QueueWorkerSource::External(WorkerCredential::generate().unwrap().hash()),
    });

    assert_eq!(created, QueueReservation::Created);
    assert!(matches!(repeated, Ok(QueueReservation::Existing)));
    // identity still decides the answer, so a rotated credential conflicts
    // rather than reporting the elapsed deadline
    assert!(matches!(changed, Err(ServiceError::QueueConflict)));
}

#[test]
fn initialization_rejects_a_deadline_outside_its_usable_window() {
    let elapsed = initialize(units(1), |request| {
        request.deadline_unix_seconds = NOW - 1;
    });
    // a deadline this far out is milliseconds submitted as seconds, which would
    // disable deadline enforcement for the life of the queue
    let unreachable = initialize(units(1), |request| {
        request.deadline_unix_seconds = NOW + 200 * 365 * 24 * 60 * 60;
    });

    assert!(matches!(elapsed, Err(ServiceError::InvalidRequest(_))));
    assert!(matches!(unreachable, Err(ServiceError::InvalidRequest(_))));
}

#[test]
fn a_count_beyond_the_safe_integer_range_is_a_caller_error() {
    // the store cannot round-trip either count through a JavaScript number, so
    // both have to be refused as bad requests rather than as unusable state
    let oversized = initialize(
        vec![
            WorkUnitSpec::new(
                unit_id(0),
                0,
                json!({ "n": 0 }),
                NonZeroU64::new(MAX_SAFE_COUNT + 1),
            )
            .unwrap(),
        ],
        |_| {},
    );

    let mut harness = Harness::with_request(units_without_progress(1), |request| {
        request.progress_unit = None;
    });
    let assignment = harness.claim("worker-a", 1).unwrap();
    let renewed = harness.execute(WorkAction::Renew(RenewLeaseRequest {
        lease: lease_identity(&assignment, "worker-a"),
        mutation_id: mutation(2),
        progress: Some(WorkProgress::new(MAX_SAFE_COUNT + 1, None, None).unwrap()),
    }));

    assert!(matches!(oversized, Err(ServiceError::InvalidRequest(_))));
    assert!(matches!(renewed, Err(ServiceError::InvalidRequest(_))));
}

#[test]
fn an_object_holding_no_queue_refuses_a_credential_like_any_other() {
    let mut store = MemoryQueueStore::new();

    let verified = QueueService::new(&mut store, NOW)
        .verify_worker_credential(&WorkerCredential::generate().unwrap());

    // reporting the missing queue instead would tell an unauthenticated caller
    // which queue identities exist
    assert!(matches!(verified, Ok(false)));
}

#[test]
fn a_bound_queue_requires_durable_admission_before_register_and_claim() {
    let required = required_capability();
    let mut harness = Harness::with_request(units(1), |request| {
        request.required_capability = Some(required.clone());
    });
    let register = WorkAction::Register(RegisterWorkerRequest {
        queue_id: queue_id(),
        worker_id: worker("worker-a"),
        mutation_id: mutation(1),
    });

    assert!(matches!(
        harness.execute(register.clone()),
        Err(ServiceError::Forbidden)
    ));

    let credential_hash = harness.queue().external_credential_hash().unwrap();
    let accepted = harness
        .service()
        .handshake(
            &WorkHandshakeRequest::new(queue_id(), worker("worker-a"), capabilities()),
            credential_hash,
        )
        .unwrap();
    assert!(accepted.capability_bound);
    assert_eq!(accepted.capability_digest, required.capability_digest);

    // a new service value models a Durable Object instance reconstructed after
    // eviction; admission is in the store rather than instance memory
    harness.execute(register).unwrap();
    assert!(harness.claim("worker-a", 2).is_some());
}

#[test]
fn a_failed_handshake_revokes_an_earlier_admission() {
    let required = required_capability();
    let mut harness = Harness::with_request(units(1), |request| {
        request.required_capability = Some(required);
    });
    let credential_hash = harness.queue().external_credential_hash().unwrap();
    let request = WorkHandshakeRequest::new(queue_id(), worker("worker-a"), capabilities());
    harness
        .service()
        .handshake(&request, credential_hash)
        .unwrap();

    let mut changed = capabilities();
    changed.resume = ResumeSupport::Checkpoint;
    let rejected = harness.service().handshake(
        &WorkHandshakeRequest::new(queue_id(), worker("worker-a"), changed),
        credential_hash,
    );
    assert!(matches!(rejected, Err(ServiceError::Capability(_))));

    let register = WorkAction::Register(RegisterWorkerRequest {
        queue_id: queue_id(),
        worker_id: worker("worker-a"),
        mutation_id: mutation(1),
    });
    assert!(matches!(
        harness.execute(register),
        Err(ServiceError::Forbidden)
    ));
}

#[test]
fn authenticated_activity_refreshes_a_live_admission_until_it_lapses() {
    let mut harness = Harness::with_request(units(1), |request| {
        request.required_capability = Some(required_capability());
    });
    let credential_hash = harness.queue().external_credential_hash().unwrap();
    harness
        .service()
        .handshake(
            &WorkHandshakeRequest::new(queue_id(), worker("worker-a"), capabilities()),
            credential_hash,
        )
        .unwrap();

    harness
        .at(NOW + 100)
        .execute(WorkAction::Heartbeat(HeartbeatRequest {
            queue_id: queue_id(),
            worker_id: worker("worker-a"),
            mutation_id: mutation(1),
        }))
        .unwrap();
    harness
        .at(NOW + 219)
        .execute(WorkAction::Register(RegisterWorkerRequest {
            queue_id: queue_id(),
            worker_id: worker("worker-a"),
            mutation_id: mutation(2),
        }))
        .unwrap();

    let lapsed = harness
        .at(NOW + 340)
        .execute(WorkAction::Register(RegisterWorkerRequest {
            queue_id: queue_id(),
            worker_id: worker("worker-a"),
            mutation_id: mutation(3),
        }));
    assert!(matches!(lapsed, Err(ServiceError::Forbidden)));
}

#[test]
fn credential_generation_changes_invalidate_admission() {
    let mut harness = Harness::with_request(units(1), |request| {
        request.required_capability = Some(required_capability());
    });
    let credential_hash = harness.queue().external_credential_hash().unwrap();
    harness
        .service()
        .handshake(
            &WorkHandshakeRequest::new(queue_id(), worker("worker-a"), capabilities()),
            credential_hash,
        )
        .unwrap();

    let changed_hash = WorkerCredential::generate().unwrap().hash();
    let register = WorkAction::Register(RegisterWorkerRequest {
        queue_id: queue_id(),
        worker_id: worker("worker-a"),
        mutation_id: mutation(1),
    });
    let rejected = harness
        .service()
        .execute(register.clone(), QueueAuthority::Worker(changed_hash));
    assert!(matches!(rejected, Err(ServiceError::Forbidden)));

    let revoked = harness
        .service()
        .execute(register, QueueAuthority::Worker(credential_hash));
    assert!(matches!(revoked, Err(ServiceError::Forbidden)));
}

#[test]
fn admission_expiry_participates_in_alarm_reaping() {
    let mut harness = Harness::with_request(units(1), |request| {
        request.required_capability = Some(required_capability());
    });
    let credential_hash = harness.queue().external_credential_hash().unwrap();
    harness
        .service()
        .handshake(
            &WorkHandshakeRequest::new(queue_id(), worker("worker-a"), capabilities()),
            credential_hash,
        )
        .unwrap();

    assert_eq!(harness.service().alarm_target().unwrap(), Some(NOW + 120));
    harness.at(NOW + 121).service().reap_expired().unwrap();
    assert!(
        harness
            .store
            .worker_admission(&worker("worker-a"))
            .unwrap()
            .is_none()
    );
    assert_eq!(harness.service().alarm_target().unwrap(), Some(NOW + 3_600));
}

#[test]
fn an_unbound_queue_negotiates_without_creating_admission() {
    let mut harness = Harness::new(1);
    let credential_hash = harness.queue().external_credential_hash().unwrap();
    let accepted = harness
        .service()
        .handshake(
            &WorkHandshakeRequest::new(queue_id(), worker("worker-a"), capabilities()),
            credential_hash,
        )
        .unwrap();

    assert!(!accepted.capability_bound);
    assert!(
        harness
            .store
            .worker_admission(&worker("worker-a"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn handshake_checks_queue_capacities() {
    let mut harness = Harness::new(1);
    let credential_hash = harness.queue().external_credential_hash().unwrap();
    let mut too_small = capabilities();
    too_small.max_payload_bytes = PayloadCapacity::new(1).unwrap();

    let rejected = harness.service().handshake(
        &WorkHandshakeRequest::new(queue_id(), worker("worker-a"), too_small),
        credential_hash,
    );
    assert!(matches!(rejected, Err(ServiceError::Capability(_))));

    let mut retaining = Harness::with_request(units(1), |request| {
        request.result_policy = ResultPolicy::RetainJson {
            max_bytes: ResultSizeLimit::new(64 * 1024).unwrap(),
        };
    });
    let credential_hash = retaining.queue().external_credential_hash().unwrap();
    let mut too_small = capabilities();
    too_small.max_result_bytes = ResultCapacity::new(1).unwrap();

    let rejected = retaining.service().handshake(
        &WorkHandshakeRequest::new(queue_id(), worker("worker-a"), too_small),
        credential_hash,
    );
    assert!(matches!(rejected, Err(ServiceError::Capability(_))));
}

#[test]
fn claims_follow_manifest_order_until_a_unit_is_retried() {
    let mut harness = Harness::new(3);

    let first = harness.claim("worker-a", 1).unwrap();
    let second = harness.claim("worker-b", 2).unwrap();
    assert_eq!(first.unit_id, unit_id(0));
    assert_eq!(second.unit_id, unit_id(1));

    // returning the first unit to pending gives it a higher attempt count, so it
    // is retried before the untried third unit
    harness
        .execute(fail(
            &first,
            "worker-a",
            3,
            WorkFailureCategory::HandlerFailed,
        ))
        .unwrap();
    let retried = harness.claim("worker-a", 4).unwrap();

    assert_eq!(retried.unit_id, unit_id(0));
    assert_eq!(retried.attempt.get(), 2);
    assert_eq!(harness.claim("worker-c", 5).unwrap().unit_id, unit_id(2));
}

#[test]
fn repeating_a_claim_mutation_returns_the_same_active_lease() {
    let mut harness = Harness::new(2);

    let first = harness.claim("worker-a", 1).unwrap();
    let repeated = harness.claim("worker-a", 1).unwrap();

    assert_eq!(first.lease_id, repeated.lease_id);
    assert_eq!(first.unit_id, repeated.unit_id);

    // once the lease is reaped the same claim identity can no longer recover it
    let expired = harness
        .at(NOW + i64::from(LEASE_SECONDS) + 1)
        .execute(WorkAction::Claim(ClaimWorkRequest {
            queue_id: queue_id(),
            worker_id: worker("worker-a"),
            mutation_id: mutation(1),
        }));

    assert!(matches!(expired, Err(ServiceError::LeaseExpired)));
}

#[test]
fn a_claim_mutation_whose_lease_ended_reports_the_lost_lease() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(complete(&assignment, "worker-a", 2, "{}"))
        .unwrap();

    let outcome = harness.execute(WorkAction::Claim(ClaimWorkRequest {
        queue_id: queue_id(),
        worker_id: worker("worker-a"),
        mutation_id: mutation(1),
    }));

    assert!(matches!(outcome, Err(ServiceError::LeaseExpired)));
}

#[test]
fn claims_stop_at_the_active_lease_ceiling_and_when_the_queue_ends() {
    let mut harness = Harness::with_request(units(3), |request| {
        request.max_active_leases = MaximumActiveLeases::new(1).unwrap();
    });

    assert!(harness.claim("worker-a", 1).is_some());
    assert!(harness.claim("worker-b", 2).is_none());

    let assignment = harness.store.active_leases().unwrap();
    assert_eq!(assignment.len(), 1);
}

#[test]
fn active_lease_limit_scales_up_and_drains_down_without_revocation() {
    let mut harness = Harness::with_request(units(5), |request| {
        request.max_active_leases = MaximumActiveLeases::new(2).unwrap();
    });
    let first = harness.claim("worker-a", 1).unwrap();
    let second = harness.claim("worker-b", 2).unwrap();
    assert!(harness.claim("worker-c", 3).is_none());

    let raised = harness.execute(set_max_active_leases(10, 3)).unwrap();
    assert!(matches!(
        raised,
        WorkResult::MaxActiveLeasesSet(outcome) if outcome.max_active_leases.get() == 3
    ));
    let third = harness.claim("worker-c", 4).unwrap();

    harness.execute(set_max_active_leases(11, 1)).unwrap();
    assert_eq!(harness.store.active_lease_count().unwrap(), 3);
    assert!(harness.claim("worker-d", 5).is_none());

    harness
        .execute(complete(&first, "worker-a", 12, "first"))
        .unwrap();
    harness
        .execute(complete(&second, "worker-b", 13, "second"))
        .unwrap();
    assert!(harness.claim("worker-d", 6).is_none());

    harness
        .execute(complete(&third, "worker-c", 14, "third"))
        .unwrap();
    assert!(harness.claim("worker-d", 7).is_some());
}

#[test]
fn pause_stops_new_claims_without_revoking_active_leases() {
    let mut harness = Harness::new(2);
    let first = harness.claim("worker-a", 1).unwrap();

    let paused = harness
        .execute(set_queue_claim_mode(10, QueueClaimMode::Paused))
        .unwrap();
    assert!(matches!(
        paused,
        WorkResult::QueueClaimModeSet(outcome)
            if outcome.claim_mode == QueueClaimMode::Paused
    ));
    assert!(harness.claim("worker-b", 2).is_none());

    harness
        .execute(complete(&first, "worker-a", 3, "done"))
        .unwrap();
    assert_eq!(harness.unit_state(0), WorkUnitState::Completed);
    assert!(harness.claim("worker-b", 4).is_none());

    harness
        .execute(set_queue_claim_mode(11, QueueClaimMode::Open))
        .unwrap();
    assert!(harness.claim("worker-b", 5).is_some());
}

#[test]
fn pause_keeps_active_claim_replay_and_mutation_history() {
    let mut harness = Harness::new(2);
    let first = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(set_queue_claim_mode(10, QueueClaimMode::Paused))
        .unwrap();

    let replayed = harness.claim("worker-a", 1).unwrap();
    assert_eq!(replayed.lease_id, first.lease_id);

    harness
        .execute(set_queue_claim_mode(11, QueueClaimMode::Open))
        .unwrap();
    let replay = harness
        .execute(set_queue_claim_mode(10, QueueClaimMode::Paused))
        .unwrap();
    assert!(matches!(
        replay,
        WorkResult::QueueClaimModeSet(outcome)
            if outcome.claim_mode == QueueClaimMode::Paused
    ));
    assert_eq!(
        harness.service().queue_claim_control().unwrap().claim_mode,
        QueueClaimMode::Open
    );
    assert!(matches!(
        harness.execute(set_queue_claim_mode(10, QueueClaimMode::Open)),
        Err(ServiceError::MutationConflict)
    ));
}

#[test]
fn lease_limit_updates_replay_without_overwriting_a_later_value() {
    let mut harness = Harness::new(2);
    harness.execute(set_max_active_leases(10, 4)).unwrap();
    harness.execute(set_max_active_leases(11, 5)).unwrap();

    let replay = harness.execute(set_max_active_leases(10, 4)).unwrap();
    assert!(matches!(
        replay,
        WorkResult::MaxActiveLeasesSet(outcome) if outcome.max_active_leases.get() == 4
    ));
    assert_eq!(
        harness
            .service()
            .queue_controls()
            .unwrap()
            .max_active_leases
            .get(),
        5
    );
    assert!(matches!(
        harness.execute(set_max_active_leases(10, 6)),
        Err(ServiceError::MutationConflict)
    ));
}

#[test]
fn lease_limit_updates_accept_failed_queues_and_reject_closed_queues() {
    let mut failed = Harness::with_request(units(1), |request| {
        request.retry_policy = RetryPolicy::new(1, true, true).unwrap();
    });
    let assignment = failed.claim("worker-a", 1).unwrap();
    failed
        .execute(fail(
            &assignment,
            "worker-a",
            2,
            WorkFailureCategory::HandlerFailed,
        ))
        .unwrap();
    assert_eq!(failed.queue_state(), QueueState::Failed);
    assert!(failed.execute(set_max_active_leases(10, 4)).is_ok());

    let mut completed = Harness::new(1);
    completed.execute(set_max_active_leases(20, 4)).unwrap();
    let assignment = completed.claim("worker-a", 21).unwrap();
    completed
        .execute(complete(&assignment, "worker-a", 22, "done"))
        .unwrap();
    assert_eq!(completed.queue_state(), QueueState::Completed);
    assert!(matches!(
        completed.execute(set_max_active_leases(23, 5)),
        Err(ServiceError::QueueClosed)
    ));
    assert!(completed.execute(set_max_active_leases(20, 4)).is_ok());
}

#[test]
fn a_failed_queue_keeps_its_pause_control_when_work_is_requeued() {
    let mut harness = Harness::with_request(units(1), |request| {
        request.retry_policy = RetryPolicy::new(1, true, true).unwrap();
    });
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(fail(
            &assignment,
            "worker-a",
            2,
            WorkFailureCategory::HandlerFailed,
        ))
        .unwrap();
    harness
        .execute(set_queue_claim_mode(10, QueueClaimMode::Paused))
        .unwrap();
    harness
        .execute(WorkAction::Requeue(RequeueWorkUnitsRequest {
            queue_id: queue_id(),
            mutation_id: mutation(11),
            unit_ids: vec![unit_id(0)],
        }))
        .unwrap();

    assert_eq!(harness.queue_state(), QueueState::Active);
    assert!(harness.claim("worker-b", 3).is_none());
    assert_eq!(
        harness.service().queue_claim_control().unwrap().claim_mode,
        QueueClaimMode::Paused
    );
}

#[test]
fn an_empty_and_a_terminal_queue_both_answer_with_no_assignment() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(complete(&assignment, "worker-a", 2, "{}"))
        .unwrap();

    assert_eq!(harness.queue_state(), QueueState::Completed);
    assert!(harness.claim("worker-b", 3).is_none());
}

#[test]
fn renewal_extends_the_lease_and_keeps_progress_monotonic() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();
    let progress = |completed| {
        WorkProgress::new(
            completed,
            NonZeroU64::new(100),
            Some(WorkRate::new(2.0).unwrap()),
        )
        .unwrap()
    };

    let renewed = harness
        .at(NOW + 10)
        .execute(WorkAction::Renew(RenewLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(2),
            progress: Some(progress(30)),
        }));
    let backwards = harness.execute(WorkAction::Renew(RenewLeaseRequest {
        lease: lease_identity(&assignment, "worker-a"),
        mutation_id: mutation(3),
        progress: Some(progress(20)),
    }));

    assert!(matches!(
        renewed,
        Ok(WorkResult::Renewed(outcome))
            if outcome.expires_at_unix_seconds == NOW + 10 + i64::from(LEASE_SECONDS)
                && !outcome.queue_cancelled
    ));
    assert!(matches!(backwards, Err(ServiceError::ProgressConflict)));
}

#[test]
fn a_replayed_renewal_returns_its_first_expiry_and_conflicts_on_new_content() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();
    let renew = |progress| {
        WorkAction::Renew(RenewLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(2),
            progress,
        })
    };

    let first = harness.at(NOW + 10).execute(renew(None)).unwrap();
    let replayed = harness.at(NOW + 20).execute(renew(None)).unwrap();
    let conflict = harness.execute(renew(Some(
        WorkProgress::new(5, NonZeroU64::new(100), None).unwrap(),
    )));

    assert_eq!(first, replayed);
    assert!(matches!(conflict, Err(ServiceError::MutationConflict)));
}

#[test]
fn a_mutation_identity_cannot_be_reused_for_another_operation() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(WorkAction::Renew(RenewLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(2),
            progress: None,
        }))
        .unwrap();

    let reused = harness.execute(complete(&assignment, "worker-a", 2, "{}"));

    assert!(matches!(reused, Err(ServiceError::MutationConflict)));
}

#[test]
fn lease_mutations_are_fenced_by_worker_unit_and_lease_identity() {
    let mut harness = Harness::new(2);
    let assignment = harness.claim("worker-a", 1).unwrap();

    let other_worker = harness.execute(complete(&assignment, "worker-b", 2, "{}"));
    let mut wrong_unit = assignment.clone();
    wrong_unit.unit_id = unit_id(1);
    let other_unit = harness.execute(complete(&wrong_unit, "worker-a", 3, "{}"));
    let mut wrong_lease = assignment.clone();
    wrong_lease.lease_id = cloudeck_core::LeaseId::from_bytes([9; 16]);
    let other_lease = harness.execute(complete(&wrong_lease, "worker-a", 4, "{}"));

    assert!(matches!(other_worker, Err(ServiceError::LeaseMismatch)));
    assert!(matches!(other_unit, Err(ServiceError::LeaseMismatch)));
    assert!(matches!(other_lease, Err(ServiceError::LeaseMismatch)));
}

#[test]
fn completion_is_immutable_and_repeats_as_already_accepted() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();

    let first = harness
        .execute(complete(&assignment, "worker-a", 2, "{}"))
        .unwrap();
    let repeated = harness
        .execute(complete(&assignment, "worker-a", 2, "{}"))
        .unwrap();
    let redelivered = harness
        .execute(complete(&assignment, "worker-a", 3, "{}"))
        .unwrap();
    let conflicting = harness.execute(complete(&assignment, "worker-a", 4, "{\"other\":1}"));

    assert!(matches!(first, WorkResult::Completed(outcome) if !outcome.already_accepted));
    assert!(matches!(repeated, WorkResult::Completed(outcome) if outcome.already_accepted));
    assert!(matches!(redelivered, WorkResult::Completed(outcome) if outcome.already_accepted));
    assert!(matches!(conflicting, Err(ServiceError::ResultConflict)));
    assert_eq!(harness.unit_state(0), WorkUnitState::Completed);
}

#[test]
fn a_retained_result_keeps_the_exact_bytes_the_worker_sent() {
    // whitespace and key order are part of the accepted digest identity
    let body = r#"{"z":1,  "a":[ 2 ]}"#;
    let result: WorkResultBody = serde_json::from_str(body).unwrap();
    let mut harness = Harness::with_request(units(1), |request| {
        request.result_policy = ResultPolicy::RetainJson {
            max_bytes: ResultSizeLimit::new(1024).unwrap(),
        };
    });
    let assignment = harness.claim("worker-a", 1).unwrap();

    harness
        .execute(WorkAction::Complete(CompleteLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(2),
            result_digest: result.digest().unwrap(),
            result: Some(result.clone()),
        }))
        .unwrap();

    let stored = harness.store.unit(&unit_id(0)).unwrap().unwrap();
    assert_eq!(stored.result.as_deref(), Some(body));
    assert_eq!(stored.result_digest, Some(result.digest().unwrap()));
}

#[test]
fn a_result_body_is_rejected_unless_the_policy_retains_it_and_it_matches() {
    let result: WorkResultBody = serde_json::from_str(r#"{"ok":true}"#).unwrap();
    let mut digest_only = Harness::new(1);
    let assignment = digest_only.claim("worker-a", 1).unwrap();

    let refused = digest_only.execute(WorkAction::Complete(CompleteLeaseRequest {
        lease: lease_identity(&assignment, "worker-a"),
        mutation_id: mutation(2),
        result_digest: result.digest().unwrap(),
        result: Some(result.clone()),
    }));

    let mut retaining = Harness::with_request(units(1), |request| {
        request.result_policy = ResultPolicy::RetainJson {
            max_bytes: ResultSizeLimit::new(1024).unwrap(),
        };
    });
    let assignment = retaining.claim("worker-a", 1).unwrap();
    let mismatched = retaining.execute(WorkAction::Complete(CompleteLeaseRequest {
        lease: lease_identity(&assignment, "worker-a"),
        mutation_id: mutation(2),
        result_digest: WorkPayloadDigest::digest("{}"),
        result: Some(result),
    }));

    assert!(matches!(refused, Err(ServiceError::ResultRejected(_))));
    assert!(matches!(mismatched, Err(ServiceError::ResultRejected(_))));
}

#[test]
fn failure_applies_the_retry_policy_by_category_and_attempt_budget() {
    let mut retryable = Harness::new(1);
    let assignment = retryable.claim("worker-a", 1).unwrap();
    let outcome = retryable
        .execute(fail(
            &assignment,
            "worker-a",
            2,
            WorkFailureCategory::HandlerFailed,
        ))
        .unwrap();
    assert!(
        matches!(outcome, WorkResult::Failed(outcome) if outcome.unit_state == WorkUnitState::Pending)
    );

    let mut terminal = Harness::new(1);
    let assignment = terminal.claim("worker-a", 1).unwrap();
    let outcome = terminal
        .execute(fail(
            &assignment,
            "worker-a",
            2,
            WorkFailureCategory::ApplicationRejected,
        ))
        .unwrap();

    assert!(
        matches!(outcome, WorkResult::Failed(outcome) if outcome.unit_state == WorkUnitState::Failed)
    );
    assert_eq!(terminal.queue_state(), QueueState::Failed);
}

#[test]
fn the_last_permitted_attempt_ends_the_unit() {
    let mut harness = Harness::with_request(units(1), |request| {
        request.retry_policy = RetryPolicy::new(1, true, true).unwrap();
    });
    let assignment = harness.claim("worker-a", 1).unwrap();

    let outcome = harness
        .execute(fail(
            &assignment,
            "worker-a",
            2,
            WorkFailureCategory::HandlerFailed,
        ))
        .unwrap();

    assert!(
        matches!(outcome, WorkResult::Failed(outcome) if outcome.unit_state == WorkUnitState::Failed)
    );
    assert_eq!(harness.queue_state(), QueueState::Failed);
}

#[test]
fn an_expired_lease_returns_its_unit_to_pending_within_the_attempt_budget() {
    // default queue policy is max_attempts = 3, so the first expiry requeues
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();

    let reaped = harness
        .at(NOW + i64::from(LEASE_SECONDS) + 1)
        .service()
        .reap_expired()
        .unwrap();

    assert_eq!(reaped, 1);
    assert_eq!(harness.unit_state(0), WorkUnitState::Pending);
    assert_eq!(
        harness
            .store
            .event_kinds(&assignment.unit_id)
            .last()
            .unwrap(),
        "lease_expired_requeued"
    );

    // reaping is driven by durable conditions, so a repeated alarm changes nothing
    assert_eq!(harness.service().reap_expired().unwrap(), 0);
}

#[test]
fn an_expired_lease_ends_its_unit_once_the_attempt_budget_is_spent() {
    let mut harness = Harness::with_request(units(1), |request| {
        request.retry_policy = RetryPolicy::new(1, true, true).unwrap();
    });
    harness.claim("worker-a", 1).unwrap();

    harness
        .at(NOW + i64::from(LEASE_SECONDS) + 1)
        .service()
        .reap_expired()
        .unwrap();

    assert_eq!(harness.unit_state(0), WorkUnitState::Failed);
    assert_eq!(harness.queue_state(), QueueState::Failed);
    assert_eq!(
        harness.store.event_kinds(&unit_id(0)).last().unwrap(),
        "lease_expired_terminal"
    );
}

#[test]
fn the_queue_deadline_ends_every_remaining_unit() {
    let mut harness = Harness::new(3);
    harness.claim("worker-a", 1).unwrap();

    harness.at(NOW + 3_601).service().reap_expired().unwrap();

    assert_eq!(harness.queue_state(), QueueState::DeadlineExceeded);
    for ordinal in 0..3 {
        assert_eq!(harness.unit_state(ordinal), WorkUnitState::Failed);
    }
    assert_eq!(harness.service().alarm_target().unwrap(), None);
}

#[test]
fn a_completed_queue_remains_completed_after_its_deadline() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(complete(&assignment, "worker-a", 2, "{}"))
        .unwrap();
    assert_eq!(harness.queue_state(), QueueState::Completed);

    let reaped = harness.at(NOW + 3_601).service().reap_expired().unwrap();

    assert_eq!(reaped, 0);
    assert_eq!(harness.queue_state(), QueueState::Completed);
    assert_eq!(harness.unit_state(0), WorkUnitState::Completed);
}

#[test]
fn the_alarm_targets_the_earlier_of_lease_expiry_and_queue_deadline() {
    let mut harness = Harness::new(2);
    assert_eq!(
        harness.service().alarm_target().unwrap(),
        Some(NOW + 3_600),
        "with no lease the deadline is the only scheduled change"
    );

    harness.claim("worker-a", 1).unwrap();
    assert_eq!(
        harness.service().alarm_target().unwrap(),
        Some(NOW + i64::from(LEASE_SECONDS))
    );

    let assignment = harness.claim("worker-b", 2).unwrap();
    harness
        .execute(complete(&assignment, "worker-b", 3, "{}"))
        .unwrap();
    assert_eq!(
        harness.service().alarm_target().unwrap(),
        Some(NOW + i64::from(LEASE_SECONDS)),
        "the remaining lease still needs reaping"
    );
}

#[test]
fn a_short_deadline_clamps_the_lease_window() {
    let mut harness = Harness::with_request(units(1), |request| {
        request.deadline_unix_seconds = NOW + 10;
    });

    let assignment = harness.claim("worker-a", 1).unwrap();

    assert_eq!(assignment.expires_at_unix_seconds, NOW + 10);
}

#[test]
fn cancellation_ends_pending_work_and_drains_active_leases() {
    let mut harness = Harness::new(2);
    let assignment = harness.claim("worker-a", 1).unwrap();

    harness
        .execute(WorkAction::Cancel(CancelQueueRequest {
            queue_id: queue_id(),
            mutation_id: mutation(2),
        }))
        .unwrap();

    assert_eq!(harness.queue_state(), QueueState::Cancelling);
    assert_eq!(harness.unit_state(1), WorkUnitState::Cancelled);
    assert_eq!(harness.unit_state(0), WorkUnitState::Leased);

    let renewed = harness
        .execute(WorkAction::Renew(RenewLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(3),
            progress: None,
        }))
        .unwrap();

    assert!(matches!(renewed, WorkResult::Renewed(outcome) if outcome.queue_cancelled));
    assert_eq!(harness.unit_state(0), WorkUnitState::Cancelled);
    assert_eq!(harness.queue_state(), QueueState::Cancelled);
    assert_eq!(harness.service().alarm_target().unwrap(), None);
}

#[test]
fn cancellation_is_monotonic_and_replays_without_further_change() {
    let mut harness = Harness::new(1);
    let cancel = WorkAction::Cancel(CancelQueueRequest {
        queue_id: queue_id(),
        mutation_id: mutation(2),
    });

    harness.execute(cancel.clone()).unwrap();
    let replayed = harness.execute(cancel);

    assert!(replayed.is_ok());
    assert_eq!(harness.queue_state(), QueueState::Cancelled);
}

#[test]
fn requeue_returns_terminal_failures_and_reopens_the_queue() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(fail(
            &assignment,
            "worker-a",
            2,
            WorkFailureCategory::ApplicationRejected,
        ))
        .unwrap();
    assert_eq!(harness.queue_state(), QueueState::Failed);

    let requeue = WorkAction::Requeue(RequeueWorkUnitsRequest {
        queue_id: queue_id(),
        mutation_id: mutation(3),
        unit_ids: vec![unit_id(0)],
    });
    let first = harness.execute(requeue.clone()).unwrap();
    let replayed = harness.execute(requeue).unwrap();

    assert!(matches!(&first, WorkResult::Requeued(outcome) if outcome.requeued_units == 1));
    assert_eq!(first, replayed);
    assert_eq!(harness.unit_state(0), WorkUnitState::Pending);
    assert_eq!(harness.queue_state(), QueueState::Active);
}

#[test]
fn requeue_refuses_units_that_are_not_terminal_failures() {
    let mut harness = Harness::new(2);
    harness.claim("worker-a", 1).unwrap();

    let leased = harness.execute(WorkAction::Requeue(RequeueWorkUnitsRequest {
        queue_id: queue_id(),
        mutation_id: mutation(2),
        unit_ids: vec![unit_id(0)],
    }));
    let unknown = harness.execute(WorkAction::Requeue(RequeueWorkUnitsRequest {
        queue_id: queue_id(),
        mutation_id: mutation(3),
        unit_ids: vec![WorkUnitId::new("absent").unwrap()],
    }));
    let repeated = harness.execute(WorkAction::Requeue(RequeueWorkUnitsRequest {
        queue_id: queue_id(),
        mutation_id: mutation(4),
        unit_ids: vec![unit_id(1), unit_id(1)],
    }));

    assert!(matches!(leased, Err(ServiceError::UnitNotRequeueable)));
    assert!(matches!(unknown, Err(ServiceError::UnknownUnit)));
    assert!(matches!(repeated, Err(ServiceError::InvalidRequest(_))));
}

#[test]
fn unit_inspection_pages_the_append_only_event_history() {
    let mut harness = Harness::new(2);
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(complete(&assignment, "worker-a", 2, "{}"))
        .unwrap();

    let inspect = |harness: &mut Harness, after, limit| {
        harness
            .service()
            .inspect_unit(&UnitInspectionRequest {
                queue_id: queue_id(),
                unit_id: unit_id(0),
                after_event_sequence: after,
                event_limit: limit,
            })
            .unwrap()
    };

    let first = inspect(&mut harness, 0, 2);
    let next = inspect(&mut harness, first.next_event_sequence, 10);

    assert_eq!(
        first
            .events
            .iter()
            .map(|event| event.kind.as_str())
            .collect::<Vec<_>>(),
        ["created", "assigned"]
    );
    assert_eq!(
        next.events
            .iter()
            .map(|event| event.kind.as_str())
            .collect::<Vec<_>>(),
        ["completed"]
    );
    assert!(
        first.events[0].sequence < first.events[1].sequence,
        "sequences increase across the whole queue"
    );
    assert_eq!(next.state, WorkUnitState::Completed);
    assert!(next.result_digest.is_some());
}

#[test]
fn unit_inspection_preserves_the_exact_retained_result_bytes() {
    let body = r#"{ "z": 1, "a": [ true, false ] }"#;
    let mut harness = Harness::with_request(units(1), |request| {
        request.result_policy = ResultPolicy::RetainJson {
            max_bytes: ResultSizeLimit::new(1024).unwrap(),
        };
    });
    let assignment = harness.claim("worker-a", 1).unwrap();
    let retained: WorkResultBody = serde_json::from_str(body).unwrap();
    harness
        .execute(WorkAction::Complete(CompleteLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(2),
            result_digest: retained.digest().unwrap(),
            result: Some(retained),
        }))
        .unwrap();

    let inspection = harness
        .service()
        .inspect_unit(&UnitInspectionRequest {
            queue_id: queue_id(),
            unit_id: unit_id(0),
            after_event_sequence: 0,
            event_limit: 10,
        })
        .unwrap();
    let result = inspection.result.as_ref().expect("result is retained");

    assert_eq!(result.raw_json(), body);
    assert_eq!(Some(result.digest().unwrap()), inspection.result_digest);

    let encoded = serde_json::to_string(&inspection).unwrap();
    assert!(encoded.contains(r#""result":{ "z": 1, "a": [ true, false ] }"#));
}

#[test]
fn completed_results_page_preserves_bodies_and_reports_digest_only_gaps() {
    let mut harness = Harness::with_request(units(3), |request| {
        request.result_policy = ResultPolicy::RetainJson {
            max_bytes: ResultSizeLimit::new(1024).unwrap(),
        };
    });
    let bodies = [Some(r#"{ "finding": 1 }"#), None, Some(r#"[ 3, 2, 1 ]"#)];
    for (ordinal, body) in bodies.into_iter().enumerate() {
        let assignment = harness
            .claim(&format!("worker-{ordinal}"), ordinal as u8 + 1)
            .unwrap();
        let result = body.map(|body| serde_json::from_str::<WorkResultBody>(body).unwrap());
        let digest = result.as_ref().map_or_else(
            || WorkPayloadDigest::digest("not-retained"),
            |body| body.digest().unwrap(),
        );
        harness
            .execute(WorkAction::Complete(CompleteLeaseRequest {
                lease: lease_identity(&assignment, &format!("worker-{ordinal}")),
                mutation_id: mutation(ordinal as u8 + 10),
                result_digest: digest,
                result,
            }))
            .unwrap();
    }

    let first = harness
        .service()
        .unit_results(&UnitResultsRequest {
            queue_id: queue_id(),
            after_ordinal: None,
            limit: 2,
        })
        .unwrap();
    assert_eq!(first.units.len(), 2);
    assert_eq!(first.next_after_ordinal, Some(1));
    assert_eq!(
        first.units[0].result.as_ref().unwrap().raw_json(),
        r#"{ "finding": 1 }"#
    );
    assert!(first.units[1].result.is_none());

    let next = harness
        .service()
        .unit_results(&UnitResultsRequest {
            queue_id: queue_id(),
            after_ordinal: first.next_after_ordinal,
            limit: 2,
        })
        .unwrap();
    assert_eq!(next.units.len(), 1);
    assert_eq!(next.next_after_ordinal, None);
    assert_eq!(
        next.units[0].result.as_ref().unwrap().raw_json(),
        r#"[ 3, 2, 1 ]"#
    );
}

#[test]
fn unit_inspection_rejects_an_out_of_range_event_page() {
    let mut harness = Harness::new(1);
    let inspect = |harness: &mut Harness, after, limit| {
        harness.service().inspect_unit(&UnitInspectionRequest {
            queue_id: queue_id(),
            unit_id: unit_id(0),
            after_event_sequence: after,
            event_limit: limit,
        })
    };

    let empty_page = inspect(&mut harness, 0, 0);
    // the store cannot bind this cursor through a JavaScript number, so without
    // the check it would answer as unusable state and retry forever
    let unsafe_cursor = inspect(&mut harness, MAX_SAFE_COUNT + 1, 10);

    assert!(matches!(empty_page, Err(ServiceError::InvalidRequest(_))));
    assert!(matches!(
        unsafe_cursor,
        Err(ServiceError::InvalidRequest(_))
    ));
}

#[test]
fn the_queue_summary_counts_states_and_estimates_from_fresh_rates_only() {
    let mut harness = Harness::new(3);
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(WorkAction::Renew(RenewLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(2),
            progress: Some(
                WorkProgress::new(10, NonZeroU64::new(100), Some(WorkRate::new(2.0).unwrap()))
                    .unwrap(),
            ),
        }))
        .unwrap();

    let summary = harness.service().queue_summary().unwrap();

    assert_eq!(summary.total_units, 3);
    assert_eq!(summary.leased_units, 1);
    assert_eq!(summary.pending_units, 2);
    assert_eq!(summary.attempt_count, 1);
    assert_eq!(summary.active_workers, 1);
    assert_eq!(
        summary.aggregate_rate.map(WorkRate::units_per_second),
        Some(2.0)
    );
    // 90 remaining in the leased unit plus 100 in each pending unit, at 2 per second
    assert_eq!(summary.eta_seconds, Some(145));

    let stale = harness
        .at(NOW + i64::from(LEASE_SECONDS) * 2 + 1)
        .service()
        .queue_summary()
        .unwrap();

    assert_eq!(stale.active_workers, 0);
    assert_eq!(stale.stale_workers, 1);
    assert_eq!(stale.aggregate_rate, None);
    assert_eq!(stale.eta_seconds, None);
}

#[test]
fn queue_overview_status_combines_summary_and_controls() {
    let mut harness = Harness::new(2);
    harness.execute(set_max_active_leases(1, 4)).unwrap();
    harness
        .execute(set_queue_claim_mode(2, QueueClaimMode::Paused))
        .unwrap();

    let status = harness.service().queue_overview_status().unwrap();

    assert_eq!(status.summary.queue_id, queue_id());
    assert_eq!(status.summary.total_units, 2);
    assert_eq!(status.max_active_leases.get(), 4);
    assert_eq!(status.claim_mode, QueueClaimMode::Paused);
}

#[test]
fn worker_summaries_report_freshness_and_the_lease_each_worker_holds() {
    let mut harness = Harness::new(2);
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(WorkAction::Heartbeat(HeartbeatRequest {
            queue_id: queue_id(),
            worker_id: worker("worker-b"),
            mutation_id: mutation(2),
        }))
        .unwrap();

    let summaries = harness.service().worker_summaries().unwrap();

    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].worker_id, worker("worker-a"));
    assert_eq!(summaries[0].state, WorkerState::Active);
    assert_eq!(summaries[0].active_lease_id, Some(assignment.lease_id));
    assert_eq!(summaries[1].worker_id, worker("worker-b"));
    assert_eq!(summaries[1].active_lease_id, None);
}

#[test]
fn unit_summaries_filter_and_page_state_specific_rows() {
    let mut harness = Harness::with_request(units(3), |request| {
        request.retry_policy = RetryPolicy::new(1, true, true).unwrap();
    });
    let failed = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(WorkAction::Fail(FailLeaseRequest {
            lease: lease_identity(&failed, "worker-a"),
            mutation_id: mutation(2),
            category: WorkFailureCategory::HandlerFailed,
            reason: WorkFailureReason::new("handler exited").unwrap(),
        }))
        .unwrap();
    let leased = harness.claim("worker-a", 3).unwrap();
    let first = harness
        .service()
        .unit_summaries(&UnitSummariesRequest {
            queue_id: queue_id(),
            states: Some(vec![WorkUnitState::Failed, WorkUnitState::Pending]),
            after_ordinal: None,
            limit: 1,
        })
        .unwrap();

    assert_eq!(first.units.len(), 1);
    assert_eq!(first.units[0].unit_id, failed.unit_id);
    assert!(matches!(
        &first.units[0].status,
        WorkUnitSummaryStatus::Failed { failure }
            if failure.category == WorkFailureCategory::HandlerFailed
    ));
    assert_eq!(first.next_after_ordinal, Some(0));

    let leased_page = harness
        .service()
        .unit_summaries(&UnitSummariesRequest {
            queue_id: queue_id(),
            states: Some(vec![WorkUnitState::Leased]),
            after_ordinal: None,
            limit: 10,
        })
        .unwrap();
    assert!(matches!(
        &leased_page.units[0].status,
        WorkUnitSummaryStatus::Leased { lease_id, .. } if *lease_id == leased.lease_id
    ));
}

#[test]
fn unit_summaries_reject_invalid_limits_filters_and_cursors() {
    let mut harness = Harness::new(1);
    let summarize = |harness: &mut Harness, states, after_ordinal, limit| {
        harness.service().unit_summaries(&UnitSummariesRequest {
            queue_id: queue_id(),
            states,
            after_ordinal,
            limit,
        })
    };

    assert!(summarize(&mut harness, None, None, 0).is_err());
    assert!(summarize(&mut harness, Some(Vec::new()), None, 10).is_err());
    assert!(
        summarize(
            &mut harness,
            Some(vec![WorkUnitState::Pending, WorkUnitState::Pending]),
            None,
            10
        )
        .is_err()
    );
    assert!(summarize(&mut harness, None, Some(MAX_SAFE_COUNT + 1), 10).is_err());
}

#[test]
fn registration_records_a_worker_before_it_holds_any_lease() {
    let mut harness = Harness::new(1);

    let registered = harness
        .execute(WorkAction::Register(RegisterWorkerRequest {
            queue_id: queue_id(),
            worker_id: worker("worker-a"),
            mutation_id: mutation(1),
        }))
        .unwrap();

    assert!(matches!(registered, WorkResult::Registered(_)));
    assert_eq!(harness.service().worker_summaries().unwrap().len(), 1);
}

#[test]
fn replay_records_are_pruned_once_no_caller_could_still_retry() {
    let mut harness = Harness::with_request(units(1), |request| {
        request.deadline_unix_seconds = NOW + MUTATION_RETENTION_SECONDS * 4;
    });
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(WorkAction::Renew(RenewLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(2),
            progress: None,
        }))
        .unwrap();
    assert_eq!(harness.store.mutation_count(), 1);

    harness
        .at(NOW + MUTATION_RETENTION_SECONDS + 1)
        .service()
        .reap_expired()
        .unwrap();

    assert_eq!(harness.store.mutation_count(), 0);
}

#[test]
fn pruning_keeps_the_operator_replay_records_it_cannot_re_execute() {
    let mut harness = Harness::with_request(units(1), |request| {
        request.deadline_unix_seconds = NOW + MUTATION_RETENTION_SECONDS * 4;
    });
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(WorkAction::Renew(RenewLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(2),
            progress: None,
        }))
        .unwrap();
    harness
        .execute(fail(
            &assignment,
            "worker-a",
            3,
            WorkFailureCategory::ApplicationRejected,
        ))
        .unwrap();
    let requeue = WorkAction::Requeue(RequeueWorkUnitsRequest {
        queue_id: queue_id(),
        mutation_id: mutation(4),
        unit_ids: vec![unit_id(0)],
    });
    harness.execute(requeue.clone()).unwrap();

    harness
        .at(NOW + MUTATION_RETENTION_SECONDS + 1)
        .service()
        .reap_expired()
        .unwrap();

    assert!(harness.store.mutation(&mutation(2)).unwrap().is_none());
    assert!(harness.store.mutation(&mutation(3)).unwrap().is_some());
    assert!(harness.store.mutation(&mutation(4)).unwrap().is_some());
    // an operator requeue is bounded by operator action rather than by queue
    // life, so its record is kept forever: a delayed duplicate delivery has to
    // replay the count it returned instead of running against the manifest again
    let replayed = harness.execute(requeue).unwrap();

    assert!(matches!(replayed, WorkResult::Requeued(outcome) if outcome.requeued_units == 1));
}

#[test]
fn actions_against_an_uninitialized_object_report_a_missing_queue() {
    let mut store = MemoryQueueStore::new();

    let credential_hash = WorkerCredential::generate().unwrap().hash();
    let outcome = QueueService::new(&mut store, NOW).execute(
        WorkAction::Claim(ClaimWorkRequest {
            queue_id: queue_id(),
            worker_id: worker("worker-a"),
            mutation_id: mutation(1),
        }),
        QueueAuthority::Worker(credential_hash),
    );

    assert!(matches!(outcome, Err(ServiceError::QueueNotFound)));
    assert_eq!(
        QueueService::new(&mut store, NOW).alarm_target().unwrap(),
        None
    );
    assert!(matches!(
        QueueService::new(&mut store, NOW).queue_summary(),
        Err(ServiceError::QueueNotFound)
    ));
    assert!(matches!(
        QueueService::new(&mut store, NOW).worker_summaries(),
        Err(ServiceError::QueueNotFound)
    ));
}

#[test]
fn every_read_of_an_uninitialized_object_answers_as_empty_state() {
    // the SQLite store creates its schema only on the admin-authenticated init
    // path, so each of these has to answer without touching durable storage
    let store = MemoryQueueStore::new();

    assert!(store.queue().unwrap().is_none());
    assert!(store.unit(&unit_id(0)).unwrap().is_none());
    assert!(store.units().unwrap().is_empty());
    assert!(store.unit_stats().unwrap().is_empty());
    assert!(
        store
            .units_in_state(WorkUnitState::Pending)
            .unwrap()
            .is_empty()
    );
    assert!(store.next_claimable_unit().unwrap().is_none());
    assert!(
        store
            .lease(cloudeck_core::LeaseId::from_bytes([0; 16]))
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .lease_by_claim(&worker("worker-a"), &mutation(1))
            .unwrap()
            .is_none()
    );
    assert!(store.active_leases().unwrap().is_empty());
    assert_eq!(store.active_lease_count().unwrap(), 0);
    assert!(store.expired_active_leases(NOW).unwrap().is_empty());
    assert!(store.earliest_active_lease_expiry().unwrap().is_none());
    assert!(store.mutation(&mutation(1)).unwrap().is_none());
    assert!(store.worker(&worker("worker-a")).unwrap().is_none());
    assert!(store.workers().unwrap().is_empty());
    assert!(store.unit_events(&unit_id(0), 0, 10).unwrap().is_empty());
}

#[test]
fn a_late_renewal_after_completion_keeps_the_accepted_result() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(complete(&assignment, "worker-a", 2, "{}"))
        .unwrap();

    // the queue is closed by now, so the renewal tells the worker to stop
    let renewed = harness
        .execute(WorkAction::Renew(RenewLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(3),
            progress: None,
        }))
        .unwrap();
    let redelivered = harness
        .execute(complete(&assignment, "worker-a", 4, "{}"))
        .unwrap();

    assert!(matches!(renewed, WorkResult::Renewed(outcome) if outcome.queue_cancelled));
    assert!(matches!(redelivered, WorkResult::Completed(outcome) if outcome.already_accepted));
    assert_eq!(harness.unit_state(0), WorkUnitState::Completed);
    assert_eq!(harness.queue_state(), QueueState::Completed);
}

#[test]
fn replay_retention_covers_a_lease_longer_than_the_retention_floor() {
    let lease_seconds = i64::from(LeaseDurationSeconds::MAX);
    let mut harness = Harness::with_request(units(1), |request| {
        request.lease_duration_seconds =
            LeaseDurationSeconds::new(LeaseDurationSeconds::MAX).unwrap();
        request.deadline_unix_seconds = NOW + lease_seconds * 8;
    });
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(WorkAction::Renew(RenewLeaseRequest {
            lease: lease_identity(&assignment, "worker-a"),
            mutation_id: mutation(2),
            progress: None,
        }))
        .unwrap();

    harness
        .at(NOW + MUTATION_RETENTION_SECONDS + 1)
        .service()
        .reap_expired()
        .unwrap();

    // the lease this renewal belongs to still has most of a day to run, so the
    // flat floor would drop the record while the worker can still replay it
    assert_eq!(harness.store.mutation_count(), 1);

    harness
        .at(NOW + lease_seconds * 2 + 1)
        .service()
        .reap_expired()
        .unwrap();

    assert_eq!(harness.store.mutation_count(), 0);
}

#[test]
fn requeue_refuses_a_queue_whose_deadline_has_passed() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();
    harness
        .execute(fail(
            &assignment,
            "worker-a",
            2,
            WorkFailureCategory::ApplicationRejected,
        ))
        .unwrap();

    let outcome = harness
        .at(NOW + 3_601)
        .execute(WorkAction::Requeue(RequeueWorkUnitsRequest {
            queue_id: queue_id(),
            mutation_id: mutation(3),
            unit_ids: vec![unit_id(0)],
        }));

    assert!(matches!(outcome, Err(ServiceError::QueueClosed)));
    // reactivating the queue would let the next alarm fail the unit again and
    // overwrite the reason an operator is triaging
    let unit = harness.store.unit(&unit_id(0)).unwrap().unwrap();
    assert_eq!(unit.state, WorkUnitState::Failed);
    assert_eq!(
        unit.failure_category,
        Some(WorkFailureCategory::ApplicationRejected)
    );
}

#[test]
fn a_summary_survives_rates_that_overflow_or_divide_to_nothing() {
    let renew = |assignment: &WorkAssignment, name: &str, seed, rate| {
        WorkAction::Renew(RenewLeaseRequest {
            lease: lease_identity(assignment, name),
            mutation_id: mutation(seed),
            progress: Some(
                WorkProgress::new(0, NonZeroU64::new(100), Some(WorkRate::new(rate).unwrap()))
                    .unwrap(),
            ),
        })
    };

    let mut harness = Harness::new(2);
    let first = harness.claim("worker-a", 1).unwrap();
    let second = harness.claim("worker-b", 2).unwrap();
    harness
        .execute(renew(&first, "worker-a", 3, f64::MAX))
        .unwrap();
    harness
        .execute(renew(&second, "worker-b", 4, f64::MAX))
        .unwrap();

    let summary = harness.service().queue_summary().unwrap();

    assert_eq!(
        summary.aggregate_rate.map(WorkRate::units_per_second),
        Some(f64::MAX),
        "a sum that reaches infinity clamps instead of failing every status call"
    );

    // the smallest rate a caller can send divides the remaining work into an
    // estimate no f64 can hold, which is no estimate rather than a wrong one
    let mut tiny = Harness::new(1);
    let assignment = tiny.claim("worker-a", 1).unwrap();
    tiny.execute(renew(&assignment, "worker-a", 2, f64::from_bits(1)))
        .unwrap();

    assert_eq!(tiny.service().queue_summary().unwrap().eta_seconds, None);
}

#[test]
fn reaping_closes_an_active_lease_its_unit_no_longer_points_at() {
    let mut harness = Harness::new(1);
    let assignment = harness.claim("worker-a", 1).unwrap();

    // durable state should never hold this, but an active row no unit refers to
    // would otherwise stay active forever, inflating the claim ceiling
    let mut unit = harness.store.unit(&unit_id(0)).unwrap().unwrap();
    unit.state = WorkUnitState::Completed;
    unit.active_lease_id = None;
    harness.store.put_unit(&unit).unwrap();

    let reaped_at = NOW + i64::from(LEASE_SECONDS) + 1;
    harness.at(reaped_at).service().reap_expired().unwrap();

    let lease = harness.store.lease(assignment.lease_id).unwrap().unwrap();
    assert_eq!(lease.status, LeaseStatus::Expired);
    assert_eq!(lease.finished_at, Some(reaped_at));
    assert_eq!(harness.store.active_lease_count().unwrap(), 0);
    assert_eq!(
        harness.unit_state(0),
        WorkUnitState::Completed,
        "the unit already moved on and must not be touched"
    );
}

#[test]
fn the_lean_queries_answer_exactly_what_the_full_rows_would() {
    let mut harness = Harness::new(3);
    let first = harness.claim("worker-a", 1).unwrap();
    let second = harness.claim("worker-b", 2).unwrap();
    harness
        .execute(complete(&first, "worker-a", 3, "{}"))
        .unwrap();
    harness
        .execute(fail(
            &second,
            "worker-b",
            4,
            WorkFailureCategory::ApplicationRejected,
        ))
        .unwrap();
    harness.claim("worker-c", 5).unwrap();

    let rows = harness.store.units().unwrap();
    let stats = harness.store.unit_stats().unwrap();

    assert_eq!(stats.len(), rows.len());
    for (row, stats) in rows.iter().zip(&stats) {
        assert_eq!(stats.state, row.state);
        assert_eq!(stats.attempt_count, row.attempt_count);
        assert_eq!(stats.progress_total, row.progress_total);
        assert_eq!(stats.active_lease_id, row.active_lease_id);
    }
    assert_eq!(
        harness.store.active_lease_count().unwrap(),
        harness.store.active_leases().unwrap().len() as u64
    );
}

#[test]
fn a_worker_holding_several_leases_reports_the_latest_one() {
    let mut harness = Harness::new(2);
    let first = harness.claim("worker-a", 1).unwrap();
    let second = harness.at(NOW + 5).claim("worker-a", 2).unwrap();
    assert_ne!(first.lease_id, second.lease_id);

    let summaries = harness.service().worker_summaries().unwrap();

    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].active_lease_id, Some(second.lease_id));
    assert_eq!(summaries[0].active_unit_id, Some(unit_id(1)));
}

fn telemetry_sample(observed_at: i64) -> WorkerTelemetrySample {
    WorkerTelemetrySample {
        gpu_name: Some("NVIDIA GeForce RTX 4090".to_owned()),
        gpu_utilization_percent: Some(97),
        gpu_temperature_celsius: Some(69),
        gpu_memory_used_mib: Some(21_800),
        gpu_memory_total_mib: Some(24_564),
        provider_instance_id: Some("12345".to_owned()),
        observed_at_unix_seconds: observed_at,
    }
}

fn log_chunk(sequence: u64, text: &str) -> WorkerLogChunk {
    WorkerLogChunk {
        sequence,
        stream: WorkerLogStream::Stdout,
        observed_at_unix_seconds: NOW,
        text: text.to_owned(),
    }
}

fn observation(
    name: &str,
    seed: u8,
    telemetry: Option<WorkerTelemetrySample>,
    logs: Vec<WorkerLogChunk>,
) -> WorkAction {
    WorkAction::PublishWorkerObservation(PublishWorkerObservationRequest {
        queue_id: queue_id(),
        worker_id: worker(name),
        mutation_id: mutation(seed),
        telemetry,
        logs,
    })
}

fn worker_summary(harness: &mut Harness, name: &str) -> cloudeck_core::WorkerSummary {
    harness
        .service()
        .worker_summaries()
        .unwrap()
        .into_iter()
        .find(|summary| summary.worker_id == worker(name))
        .expect("worker summary exists")
}

#[test]
fn a_worker_observation_surfaces_telemetry_with_zeroed_failure_counts() {
    let mut harness = Harness::new(2);
    harness
        .execute(observation(
            "gpu-1",
            0x10,
            Some(telemetry_sample(NOW)),
            vec![log_chunk(1, "unit 8841 ok")],
        ))
        .unwrap();

    let summary = worker_summary(&mut harness, "gpu-1");
    let telemetry = summary.telemetry.expect("telemetry present");
    assert_eq!(telemetry.gpu_utilization_percent, Some(97));
    assert_eq!(telemetry.gpu_temperature_celsius, Some(69));
    assert_eq!(summary.failed_attempts, 0);
    assert_eq!(summary.retryable_failed_attempts, 0);
    assert_eq!(summary.expired_attempts, 0);
}

#[test]
fn a_future_dated_telemetry_sample_is_clamped_to_the_service_clock() {
    let mut harness = Harness::new(1);
    harness
        .execute(observation(
            "gpu-1",
            0x11,
            Some(telemetry_sample(NOW + 10_000)),
            Vec::new(),
        ))
        .unwrap();

    let summary = worker_summary(&mut harness, "gpu-1");
    assert_eq!(
        summary.telemetry.unwrap().observed_at_unix_seconds,
        harness.now
    );
}

#[test]
fn per_worker_counts_attribute_a_terminal_failure_to_its_worker() {
    let mut harness = Harness::with_request(units(1), |request| {
        request.retry_policy = RetryPolicy::new(1, false, false).unwrap();
    });
    let assignment = harness.claim("gpu-1", 0x20).unwrap();
    harness
        .execute(fail(
            &assignment,
            "gpu-1",
            0x21,
            WorkFailureCategory::HandlerFailed,
        ))
        .unwrap();

    let summary = worker_summary(&mut harness, "gpu-1");
    assert_eq!(summary.failed_attempts, 1);
    assert_eq!(summary.retryable_failed_attempts, 0);
}

#[test]
fn worker_log_lines_page_by_cursor_and_ignore_replayed_sequences() {
    let mut harness = Harness::new(1);
    harness
        .execute(observation(
            "gpu-1",
            0x30,
            None,
            vec![log_chunk(1, "first"), log_chunk(2, "second")],
        ))
        .unwrap();
    // a resend of sequence 2 plus a new line 3 must not duplicate line 2
    harness
        .execute(observation(
            "gpu-1",
            0x31,
            None,
            vec![log_chunk(2, "second"), log_chunk(3, "third")],
        ))
        .unwrap();

    let page = match harness
        .execute(WorkAction::WorkerLogs(WorkerLogsRequest {
            queue_id: queue_id(),
            worker_id: worker("gpu-1"),
            after_sequence: 0,
            limit: 2,
        }))
        .unwrap()
    {
        WorkResult::WorkerLogs(page) => page,
        other => panic!("expected worker logs, got {other:?}"),
    };
    assert_eq!(page.lines.len(), 2);
    assert_eq!(page.lines[0].sequence, 1);
    assert_eq!(page.lines[1].sequence, 2);
    assert_eq!(page.next_after_sequence, Some(2));

    let rest = match harness
        .execute(WorkAction::WorkerLogs(WorkerLogsRequest {
            queue_id: queue_id(),
            worker_id: worker("gpu-1"),
            after_sequence: 2,
            limit: 2,
        }))
        .unwrap()
    {
        WorkResult::WorkerLogs(page) => page,
        other => panic!("expected worker logs, got {other:?}"),
    };
    assert_eq!(rest.lines.len(), 1);
    assert_eq!(rest.lines[0].sequence, 3);
    assert_eq!(rest.lines[0].text, "third");
    assert_eq!(rest.next_after_sequence, None);
}

#[test]
fn a_worker_cannot_read_worker_logs_and_an_operator_cannot_publish() {
    let mut harness = Harness::new(1);
    let credential_hash = harness.queue().external_credential_hash().unwrap();

    let worker_reads_logs = harness.service().execute(
        WorkAction::WorkerLogs(WorkerLogsRequest {
            queue_id: queue_id(),
            worker_id: worker("gpu-1"),
            after_sequence: 0,
            limit: 16,
        }),
        QueueAuthority::Worker(credential_hash),
    );
    assert!(matches!(worker_reads_logs, Err(ServiceError::Unauthorized)));

    let operator_publishes = harness.service().execute(
        observation("gpu-1", 0x40, Some(telemetry_sample(NOW)), Vec::new()),
        QueueAuthority::Operator,
    );
    assert!(matches!(
        operator_publishes,
        Err(ServiceError::Unauthorized)
    ));
}

#[test]
fn an_out_of_range_telemetry_sample_is_rejected() {
    let mut harness = Harness::new(1);
    let credential_hash = harness.queue().external_credential_hash().unwrap();
    let mut sample = telemetry_sample(NOW);
    sample.gpu_utilization_percent = Some(150);
    let rejected = harness.service().execute(
        observation("gpu-1", 0x50, Some(sample), Vec::new()),
        QueueAuthority::Worker(credential_hash),
    );
    assert!(matches!(rejected, Err(ServiceError::InvalidRequest(_))));
}
