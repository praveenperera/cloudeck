//! CloudDeck managed Vast.ai provider adapter.
//!
//! The service implements the `cloudeck-core` provider contract for Vast.ai
//! on-demand GPU instances through [`VastProviderAdapter`]. Its provider and
//! durable-state traits stay public so a deployment can supply fakes in tests
//! or an audited implementation in a binary.
//!
//! The crate carries no second worker protocol: it consumes the `cloudeck-core`
//! wire types directly.

#![forbid(unsafe_code)]

mod adapter;
mod api;
mod http;
mod secrets;
mod store;

pub use adapter::{AdapterConfig, AdapterError, VastProviderAdapter, launch_label};
pub use api::{
    ApiError, CreateInstanceRequest, InstanceId, InstanceObservation, MAX_OFFER_CANDIDATES,
    OfferId, OfferQuery, VastApi, VastStatus, create_instance_body, cuda_filter_value,
    offer_query_body,
};
pub use http::{
    HttpConfigError, VastHttpClient, parse_created_instance, parse_destroy, parse_instance_list,
    parse_offers, parse_show_instance,
};
pub use secrets::{EnvSecretSource, SecretSource};
pub use store::{
    ExpiredLaunch, LaunchRecord, LaunchState, Reservation, SqliteStateStore, StateStore, StoreError,
};

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet, VecDeque},
        str::FromStr as _,
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use cloudeck_core::{
        BootstrapClaims, BootstrapId, CapabilityDigest, ContainerImage, CpuMillis, CudaVersion,
        EnsureWorkerRequest, InspectWorkerRequest, LaunchId, ManagedPoolId, ManagedPoolRequest,
        ManagedProvider, ManagedReadiness, ManagedReusePolicy, ManagedService,
        ManagedServiceProtocol, MemoryMib, NetworkPolicy, PoolCapacity, ProveAbsenceRequest,
        ProviderResourceId, ProviderWorkerState, ProviderWorkerTarget, SecretBindingName,
        ServicePort, Sha256Digest, TerminateWorkerRequest, VastAiProviderProfile, WorkQueueId,
        WorkerId, WorkerProfile, WorkerProfileId, WorkerTimeoutSeconds,
    };

    use super::{
        AdapterConfig, AdapterError, ApiError, CreateInstanceRequest, InstanceId,
        InstanceObservation, LaunchState, OfferId, OfferQuery, SecretSource, SqliteStateStore,
        StateStore, VastApi, VastProviderAdapter, VastStatus, launch_label,
    };

    const LAUNCH: &str = "01912345-6789-7abc-8def-0123456789ab";
    const POOL: &str = "01912345-6789-7abc-8def-0123456789ac";
    const QUEUE: &str = "01912345-6789-7abc-8def-0123456789ad";
    const OTHER_LAUNCH: &str = "01912345-6789-7abc-8def-0123456789ae";
    const IMAGE_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    /// Secret source the tests inject in place of the process environment.
    struct MapSecrets(BTreeMap<String, String>);

    impl SecretSource for MapSecrets {
        fn secret(&self, environment_name: &str) -> Option<String> {
            self.0.get(environment_name).cloned()
        }
    }

    fn test_secrets() -> Box<dyn SecretSource> {
        Box::new(MapSecrets(BTreeMap::from([
            (
                "CLOUDECK_SECRET_GHCR_TOKEN".to_owned(),
                "user:pass".to_owned(),
            ),
            (
                "CLOUDECK_SECRET_HF_TOKEN".to_owned(),
                "hf-secret-value".to_owned(),
            ),
            (
                "CLOUDECK_SECRET_UNSAFE_TOKEN".to_owned(),
                "user:pa$$ w0rd".to_owned(),
            ),
        ])))
    }

    #[derive(Default)]
    struct FakeVast {
        offers: Mutex<Vec<OfferId>>,
        instances: Mutex<BTreeMap<u64, InstanceObservation>>,
        create_calls: Mutex<Vec<(OfferId, CreateInstanceRequest)>>,
        create_errors: Mutex<VecDeque<ApiError>>,
        destroy_calls: Mutex<Vec<InstanceId>>,
        destroy_errors: Mutex<BTreeMap<u64, ApiError>>,
        delayed_destroy: Mutex<BTreeSet<u64>>,
        search_queries: Mutex<Vec<OfferQuery>>,
        /// Rows the listing returns whatever label was asked for.
        unfiltered_rows: Mutex<Vec<InstanceObservation>>,
        next_id: Mutex<u64>,
    }

    impl FakeVast {
        fn with_offers(offers: &[u64]) -> Arc<Self> {
            let fake = Arc::new(Self::default());
            *fake.offers.lock().unwrap() = offers.iter().copied().map(OfferId::new).collect();
            *fake.next_id.lock().unwrap() = 1_000;
            fake
        }

        fn queue_create_errors(&self, errors: &[ApiError]) {
            *self.create_errors.lock().unwrap() = errors.iter().cloned().collect();
        }

        /// Makes the listing answer with a row that does not carry the label.
        fn leak_unfiltered_row(&self, id: u64, label: Option<&str>) {
            self.unfiltered_rows
                .lock()
                .unwrap()
                .push(InstanceObservation {
                    id: InstanceId::new(id),
                    status: VastStatus::Running,
                    label: label.map(str::to_owned),
                });
        }

        fn fail_destroy(&self, id: u64, error: ApiError) {
            self.destroy_errors.lock().unwrap().insert(id, error);
        }

        fn delay_destroy(&self, id: u64) {
            self.delayed_destroy.lock().unwrap().insert(id);
        }

        fn release_destroy(&self, id: u64) {
            self.delayed_destroy.lock().unwrap().remove(&id);
        }

        /// Inserts an instance the adapter did not observe being created.
        fn insert(&self, id: u64, status: VastStatus, label: Option<&str>) {
            self.instances.lock().unwrap().insert(
                id,
                InstanceObservation {
                    id: InstanceId::new(id),
                    status,
                    label: label.map(str::to_owned),
                },
            );
        }

        fn create_count(&self) -> usize {
            self.create_calls.lock().unwrap().len()
        }

        fn search_count(&self) -> u32 {
            u32::try_from(self.search_queries.lock().unwrap().len()).unwrap()
        }

        fn last_query(&self) -> OfferQuery {
            self.search_queries.lock().unwrap().last().unwrap().clone()
        }

        fn destroyed(&self) -> Vec<u64> {
            self.destroy_calls
                .lock()
                .unwrap()
                .iter()
                .map(|id| id.get())
                .collect()
        }

        fn last_create(&self) -> CreateInstanceRequest {
            self.create_calls.lock().unwrap().last().unwrap().1.clone()
        }
    }

    impl VastApi for Arc<FakeVast> {
        fn search_offers(&self, query: &OfferQuery) -> Result<Vec<OfferId>, ApiError> {
            self.search_queries.lock().unwrap().push(query.clone());
            Ok(self.offers.lock().unwrap().clone())
        }

        fn create_instance(
            &self,
            ask_id: OfferId,
            request: &CreateInstanceRequest,
        ) -> Result<InstanceId, ApiError> {
            self.create_calls
                .lock()
                .unwrap()
                .push((ask_id, request.clone()));
            if let Some(error) = self.create_errors.lock().unwrap().pop_front() {
                return Err(error);
            }
            let mut next_id = self.next_id.lock().unwrap();
            *next_id += 1;
            let id = *next_id;
            drop(next_id);
            self.insert(id, VastStatus::Provisioning, Some(&request.label));
            Ok(InstanceId::new(id))
        }

        fn show_instance(&self, id: InstanceId) -> Result<Option<InstanceObservation>, ApiError> {
            Ok(self.instances.lock().unwrap().get(&id.get()).cloned())
        }

        fn find_by_label(&self, label: &str) -> Result<Vec<InstanceObservation>, ApiError> {
            let mut found = self
                .instances
                .lock()
                .unwrap()
                .values()
                .filter(|observation| observation.label.as_deref() == Some(label))
                .cloned()
                .collect::<Vec<_>>();
            found.extend(self.unfiltered_rows.lock().unwrap().iter().cloned());
            Ok(found)
        }

        fn destroy_instance(&self, id: InstanceId) -> Result<(), ApiError> {
            self.destroy_calls.lock().unwrap().push(id);
            if let Some(error) = self.destroy_errors.lock().unwrap().get(&id.get()) {
                return Err(error.clone());
            }
            if self.delayed_destroy.lock().unwrap().contains(&id.get()) {
                return Ok(());
            }
            if self.instances.lock().unwrap().remove(&id.get()).is_some() {
                Ok(())
            } else {
                Err(ApiError::NotFound)
            }
        }
    }

    fn profile(with_secrets: bool) -> WorkerProfile {
        let (registry_auth_secret, allowed_secrets) = if with_secrets {
            (
                Some(SecretBindingName::new("GHCR_TOKEN").unwrap()),
                BTreeSet::from([SecretBindingName::new("HF_TOKEN").unwrap()]),
            )
        } else {
            (None, BTreeSet::new())
        };
        WorkerProfile {
            profile_id: WorkerProfileId::new("vast-gpu").unwrap(),
            provider: ManagedProvider::VastAi(VastAiProviderProfile {
                gpu_name: "RTX_4090".to_owned(),
                num_gpus: 1.try_into().unwrap(),
                min_reliability_percent: 95,
                max_hourly_price_cents: 50.try_into().unwrap(),
                disk_gb: 40.try_into().unwrap(),
                min_cuda: Some(CudaVersion::from_str("12.8").unwrap()),
                geolocations: BTreeSet::from(["US".to_owned()]),
                verified_only: true,
            }),
            image: ContainerImage::new(
                "ghcr.io/acme/worker",
                IMAGE_DIGEST.parse::<Sha256Digest>().unwrap(),
            )
            .unwrap(),
            command: vec!["run".to_owned()],
            cpu_millis: CpuMillis::new(1_500).unwrap(),
            memory_mib: MemoryMib::new(16_000).unwrap(),
            timeout_seconds: WorkerTimeoutSeconds::new(3_600).unwrap(),
            network: NetworkPolicy::Egress,
            registry_auth_secret,
            allowed_secrets,
            capacity_limit: PoolCapacity::new(4).unwrap(),
            capability_digest: CapabilityDigest::from_sha256([7; 32]),
        }
    }

    fn ensure_request(profile: WorkerProfile, bootstrap_token: &str) -> EnsureWorkerRequest {
        let profile_digest = profile.validate().unwrap();
        EnsureWorkerRequest {
            pool: ManagedPoolRequest {
                pool_id: ManagedPoolId::from_str(POOL).unwrap(),
                queue_id: WorkQueueId::from_str(QUEUE).unwrap(),
                profile_id: profile.profile_id.clone(),
                profile_digest: profile_digest.clone(),
                capacity: PoolCapacity::new(1).unwrap(),
                reuse: ManagedReusePolicy::SingleLease,
                service: None,
            },
            bootstrap_claims: BootstrapClaims {
                queue_id: WorkQueueId::from_str(QUEUE).unwrap(),
                pool_id: ManagedPoolId::from_str(POOL).unwrap(),
                worker_id: WorkerId::new("worker-1").unwrap(),
                launch_id: LaunchId::from_str(LAUNCH).unwrap(),
                profile_digest,
                expires_at_unix_seconds: 2_000_000_000,
                bootstrap_id: BootstrapId::from_digest(&Sha256Digest::from_bytes([3; 32])),
            },
            profile,
            bootstrap_token: bootstrap_token.to_owned(),
            bootstrap_url: "https://cloud.example/bootstrap".to_owned(),
        }
    }

    type Adapter = VastProviderAdapter<SqliteStateStore, Arc<FakeVast>>;

    fn adapter(api: &Arc<FakeVast>) -> Adapter {
        adapter_with_interval(api, Duration::ZERO)
    }

    fn adapter_with_interval(api: &Arc<FakeVast>, candidate_interval: Duration) -> Adapter {
        VastProviderAdapter::new(
            SqliteStateStore::in_memory().unwrap(),
            api.clone(),
            test_secrets(),
            AdapterConfig {
                offer_candidates: 5,
                candidate_interval,
            },
        )
        .unwrap()
    }

    fn deadline_of(adapter: &Adapter) -> i64 {
        adapter
            .store()
            .get(&launch_id())
            .unwrap()
            .unwrap()
            .deadline_at
    }

    fn launch_id() -> LaunchId {
        LaunchId::from_str(LAUNCH).unwrap()
    }

    fn target(provider_resource_id: Option<&str>) -> ProviderWorkerTarget {
        ProviderWorkerTarget {
            launch_id: launch_id(),
            provider_resource_id: provider_resource_id
                .map(|value| ProviderResourceId::new(value).unwrap()),
        }
    }

    #[test]
    fn a_replayed_ensure_returns_the_same_instance_without_a_second_create() {
        let api = FakeVast::with_offers(&[11, 12]);
        let adapter = adapter(&api);
        let request = ensure_request(profile(false), "token-1");

        let first = adapter.ensure_worker(&request).unwrap();
        let second = adapter.ensure_worker(&request).unwrap();

        assert!(first.created);
        assert!(!second.created);
        assert_eq!(first.provider_resource_id, second.provider_resource_id);
        assert_eq!(api.create_count(), 1);
        assert_eq!(api.search_count(), 1);
    }

    #[test]
    fn replaying_a_launch_identity_with_different_content_conflicts() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);

        adapter
            .ensure_worker(&ensure_request(profile(false), "token-1"))
            .unwrap();
        let replayed = adapter.ensure_worker(&ensure_request(profile(false), "token-2"));

        assert!(matches!(
            replayed,
            Err(AdapterError::Store(super::StoreError::Conflict))
        ));
        assert_eq!(api.create_count(), 1);
    }

    #[test]
    fn an_uncertain_create_is_never_resubmitted_and_is_adopted_by_its_label() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let request = ensure_request(profile(false), "token-1");
        api.queue_create_errors(&[ApiError::Uncertain]);

        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::SubmissionUncertain)
        ));
        assert_eq!(api.create_count(), 1);

        // the contract had in fact been accepted before the transport failed
        api.insert(
            4_242,
            VastStatus::Running,
            Some(&launch_label(&launch_id())),
        );
        let adopted = adapter.ensure_worker(&request).unwrap();

        assert!(!adopted.created);
        assert_eq!(adopted.provider_resource_id.as_str(), "4242");
        assert_eq!(api.create_count(), 1);
        assert_eq!(
            adapter.store().get(&launch_id()).unwrap().unwrap().state,
            LaunchState::Accepted
        );
    }

    #[test]
    fn an_uncertain_create_with_no_labelled_instance_stays_uncertain() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let request = ensure_request(profile(false), "token-1");
        api.queue_create_errors(&[ApiError::Uncertain]);

        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::SubmissionUncertain)
        ));
        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::SubmissionUncertain)
        ));
        assert_eq!(api.create_count(), 1);
    }

    #[test]
    fn an_uncertain_create_with_two_labelled_instances_conflicts() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let request = ensure_request(profile(false), "token-1");
        api.queue_create_errors(&[ApiError::Uncertain]);

        assert!(adapter.ensure_worker(&request).is_err());
        let label = launch_label(&launch_id());
        api.insert(1, VastStatus::Running, Some(&label));
        api.insert(2, VastStatus::Running, Some(&label));

        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::Conflict)
        ));
        assert_eq!(api.create_count(), 1);
    }

    #[test]
    fn a_taken_offer_falls_through_to_the_next_candidate() {
        let api = FakeVast::with_offers(&[11, 12]);
        let adapter = adapter(&api);
        api.queue_create_errors(&[ApiError::OfferUnavailable]);

        let response = adapter
            .ensure_worker(&ensure_request(profile(false), "token-1"))
            .unwrap();

        assert!(response.created);
        assert_eq!(api.create_count(), 2);
        assert_eq!(api.instances.lock().unwrap().len(), 1);
    }

    #[test]
    fn every_offer_taken_reports_capacity_and_leaves_the_launch_retryable() {
        let api = FakeVast::with_offers(&[11, 12]);
        let adapter = adapter(&api);
        let request = ensure_request(profile(false), "token-1");
        api.queue_create_errors(&[ApiError::OfferUnavailable, ApiError::OfferUnavailable]);

        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::CapacityUnavailable)
        ));
        assert_eq!(
            adapter.store().get(&launch_id()).unwrap().unwrap().state,
            LaunchState::Reserved
        );

        let retried = adapter.ensure_worker(&request).unwrap();

        assert!(retried.created);
        assert_eq!(api.search_count(), 2);
        assert_eq!(api.create_count(), 3);
    }

    #[test]
    fn an_empty_offer_search_reports_capacity_without_a_create() {
        let api = FakeVast::with_offers(&[]);
        let adapter = adapter(&api);

        assert!(matches!(
            adapter.ensure_worker(&ensure_request(profile(false), "token-1")),
            Err(AdapterError::CapacityUnavailable)
        ));
        assert_eq!(api.create_count(), 0);
        assert_eq!(
            adapter.store().get(&launch_id()).unwrap().unwrap().state,
            LaunchState::Reserved
        );
    }

    #[test]
    fn a_non_vast_or_non_egress_profile_is_rejected_before_any_call() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        // the pool binding stays valid; only the launch network policy changes
        let mut request = ensure_request(profile(false), "token-1");
        request.profile.network = NetworkPolicy::EgressPrivateOverlay;

        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::InvalidConfiguration)
        ));
        assert_eq!(api.search_count(), 0);
    }

    #[test]
    fn a_created_instance_carries_the_registry_login_bootstrap_and_secret_bindings() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);

        adapter
            .ensure_worker(&ensure_request(profile(true), "token-1"))
            .unwrap();
        let create = api.last_create();

        assert_eq!(
            create.image_login.as_deref(),
            Some("-u user -p pass ghcr.io")
        );
        assert_eq!(
            create.image,
            format!("ghcr.io/acme/worker@sha256:{IMAGE_DIGEST}")
        );
        assert_eq!(create.args, vec!["run".to_owned()]);
        assert_eq!(create.disk_gb, 40);
        assert_eq!(create.label, launch_label(&launch_id()));
        assert_eq!(
            create.env.get("CLOUDECK_BOOTSTRAP_URL").map(String::as_str),
            Some("https://cloud.example/bootstrap")
        );
        assert_eq!(
            create
                .env
                .get("CLOUDECK_BOOTSTRAP_TOKEN")
                .map(String::as_str),
            Some("token-1")
        );
        assert_eq!(
            create.env.get("CLOUDECK_WORK_QUEUE_ID").map(String::as_str),
            Some(QUEUE)
        );
        assert_eq!(
            create.env.get("CLOUDECK_WORKER_ID").map(String::as_str),
            Some("worker-1")
        );
        assert_eq!(
            create.env.get("HF_TOKEN").map(String::as_str),
            Some("hf-secret-value")
        );
        // the registry credential authenticates the pull only
        assert!(!create.env.values().any(|value| value.contains("pass")));
        assert!(!create.env.contains_key("GHCR_TOKEN"));

        let body = super::create_instance_body(&create);
        assert_eq!(body.get("runtype").unwrap(), "args");
        assert_eq!(body.get("cancel_unavail").unwrap(), true);
    }

    #[test]
    fn the_debug_of_a_create_request_hides_the_registry_password() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);

        adapter
            .ensure_worker(&ensure_request(profile(true), "token-1"))
            .unwrap();
        let rendered = format!("{:?}", api.last_create());

        assert!(!rendered.contains("pass"));
        assert!(!rendered.contains("hf-secret-value"));
        assert!(!rendered.contains("token-1"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn a_missing_secret_binding_rejects_the_launch_before_any_call() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let mut profile = profile(false);
        profile.allowed_secrets = BTreeSet::from([SecretBindingName::new("ABSENT").unwrap()]);

        assert!(matches!(
            adapter.ensure_worker(&ensure_request(profile, "token-1")),
            Err(AdapterError::InvalidConfiguration)
        ));
        assert_eq!(api.search_count(), 0);
        assert!(adapter.store().get(&launch_id()).unwrap().is_none());
    }

    #[test]
    fn inspect_maps_the_provider_status_of_an_exact_instance() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        api.insert(7, VastStatus::Provisioning, Some("cloudeck-other"));

        let response = adapter
            .inspect_worker(&InspectWorkerRequest {
                target: target(Some("7")),
                profile: profile(false),
                service: None,
            })
            .unwrap();

        assert_eq!(response.state, ProviderWorkerState::Active);
        assert_eq!(response.provider_resource_id.unwrap().as_str(), "7");
        assert_eq!(response.exit_code, None);
        assert_eq!(response.service_endpoint, None);
        assert_eq!(response.interruption, None);
    }

    #[test]
    fn inspect_maps_terminal_states_to_exited_and_a_null_instance_to_absent() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        api.insert(7, VastStatus::Exited, None);
        api.insert(8, VastStatus::Offline, None);

        let inspect = |id: &str| {
            adapter
                .inspect_worker(&InspectWorkerRequest {
                    target: target(Some(id)),
                    profile: profile(false),
                    service: None,
                })
                .unwrap()
        };

        assert_eq!(inspect("7").state, ProviderWorkerState::Exited);
        assert_eq!(inspect("8").state, ProviderWorkerState::Exited);
        let absent = inspect("9");
        assert_eq!(absent.state, ProviderWorkerState::Absent);
        assert_eq!(absent.provider_resource_id.unwrap().as_str(), "9");
    }

    #[test]
    fn inspect_without_an_id_falls_back_to_the_label_and_reports_absence() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let request = InspectWorkerRequest {
            target: target(None),
            profile: profile(false),
            service: None,
        };

        let absent = adapter.inspect_worker(&request).unwrap();
        assert_eq!(absent.state, ProviderWorkerState::Absent);
        assert_eq!(absent.provider_resource_id, None);

        api.insert(5, VastStatus::Running, Some(&launch_label(&launch_id())));
        let found = adapter.inspect_worker(&request).unwrap();
        assert_eq!(found.state, ProviderWorkerState::Active);
        assert_eq!(found.provider_resource_id.unwrap().as_str(), "5");
    }

    #[test]
    fn inspect_rejects_a_service_readiness_contract() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let service = ManagedService {
            protocol: ManagedServiceProtocol::Tcp,
            port: ServicePort::new(8080).unwrap(),
            readiness: ManagedReadiness::Tcp {
                deadline_seconds: 60,
            },
        };

        assert!(matches!(
            adapter.inspect_worker(&InspectWorkerRequest {
                target: target(Some("7")),
                profile: profile(false),
                service: Some(service),
            }),
            Err(AdapterError::InvalidConfiguration)
        ));
    }

    #[test]
    fn terminating_an_absent_instance_is_acknowledged() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        api.insert(7, VastStatus::Running, None);

        let present = adapter
            .terminate_worker(&TerminateWorkerRequest {
                provider_resource_id: ProviderResourceId::new("7").unwrap(),
            })
            .unwrap();
        let absent = adapter
            .terminate_worker(&TerminateWorkerRequest {
                provider_resource_id: ProviderResourceId::new("7").unwrap(),
            })
            .unwrap();

        assert!(present.acknowledged);
        assert!(absent.acknowledged);
        assert_eq!(absent.provider_resource_id.as_str(), "7");
    }

    #[test]
    fn prove_absence_refuses_while_the_instance_is_present() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        adapter
            .ensure_worker(&ensure_request(profile(false), "token-1"))
            .unwrap();

        assert!(matches!(
            adapter.prove_absence(&ProveAbsenceRequest {
                target: target(None),
                profile: profile(false),
            }),
            Err(AdapterError::StillPresent)
        ));
    }

    #[test]
    fn prove_absence_records_evidence_and_commits_absence() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let created = adapter
            .ensure_worker(&ensure_request(profile(false), "token-1"))
            .unwrap();
        adapter
            .terminate_worker(&TerminateWorkerRequest {
                provider_resource_id: created.provider_resource_id.clone(),
            })
            .unwrap();

        let proof = adapter
            .prove_absence(&ProveAbsenceRequest {
                target: target(None),
                profile: profile(false),
            })
            .unwrap()
            .proof;

        assert_eq!(proof.launch_id, launch_id());
        assert_eq!(
            proof.provider_resource_id,
            Some(created.provider_resource_id)
        );
        assert_eq!(proof.evidence_digest.as_str().len(), 64);
        assert!(proof.observed_at_unix_seconds > 0);
        assert_eq!(
            adapter.store().get(&launch_id()).unwrap().unwrap().state,
            LaunchState::Absent
        );
        assert!(matches!(
            adapter.ensure_worker(&ensure_request(profile(false), "token-1")),
            Err(AdapterError::AlreadyAbsent)
        ));
    }

    #[test]
    fn prove_absence_without_a_known_id_uses_the_label() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);

        let proof = adapter
            .prove_absence(&ProveAbsenceRequest {
                target: target(None),
                profile: profile(false),
            })
            .unwrap()
            .proof;

        assert_eq!(proof.provider_resource_id, None);
        // no local record exists, so nothing is committed
        assert!(adapter.store().get(&launch_id()).unwrap().is_none());
    }

    #[test]
    fn the_reaper_destroys_only_expired_accepted_launches_and_only_once() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let created = adapter
            .ensure_worker(&ensure_request(profile(false), "token-1"))
            .unwrap();
        let deadline = deadline_of(&adapter);

        assert_eq!(adapter.reap_expired(deadline - 1).unwrap(), 0);
        assert!(api.destroy_calls.lock().unwrap().is_empty());

        assert_eq!(adapter.reap_expired(deadline).unwrap(), 1);
        assert_eq!(adapter.reap_expired(deadline + 600).unwrap(), 0);
        assert_eq!(
            *api.destroy_calls.lock().unwrap(),
            vec![InstanceId::new(
                created.provider_resource_id.as_str().parse().unwrap()
            )]
        );
        // the reaper never commits absence; only `prove_absence` may
        assert_eq!(
            adapter.store().get(&launch_id()).unwrap().unwrap().state,
            LaunchState::Accepted
        );
    }

    #[test]
    fn the_reaper_does_not_commit_a_delayed_destroy_acknowledgement() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let created = adapter
            .ensure_worker(&ensure_request(profile(false), "token-1"))
            .unwrap();
        let instance_id = created
            .provider_resource_id
            .as_str()
            .parse::<u64>()
            .unwrap();
        api.delay_destroy(instance_id);
        let deadline = deadline_of(&adapter);

        assert!(matches!(
            adapter.reap_expired(deadline),
            Err(AdapterError::StillPresent)
        ));
        assert_eq!(
            adapter
                .store()
                .get(&launch_id())
                .unwrap()
                .unwrap()
                .reaped_at,
            None
        );

        api.release_destroy(instance_id);
        assert_eq!(adapter.reap_expired(deadline + 1).unwrap(), 1);
        assert_eq!(api.destroyed(), vec![instance_id, instance_id]);
    }

    #[test]
    fn absence_is_refused_while_a_fenced_creation_may_still_be_invisible() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let request = ensure_request(profile(false), "token-1");
        api.queue_create_errors(&[ApiError::Uncertain]);
        assert!(adapter.ensure_worker(&request).is_err());

        // the contract may exist and simply not be listed yet; proving absence
        // now would be terminal and nothing would ever destroy it
        assert!(matches!(
            adapter.prove_absence(&ProveAbsenceRequest {
                target: target(None),
                profile: profile(false),
            }),
            Err(AdapterError::SubmissionUncertain)
        ));
        assert_eq!(
            adapter.store().get(&launch_id()).unwrap().unwrap().state,
            LaunchState::Submitted
        );
    }

    #[test]
    fn a_listing_row_without_the_exact_label_is_never_adopted() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let request = ensure_request(profile(false), "token-1");
        api.queue_create_errors(&[ApiError::Uncertain]);
        assert!(adapter.ensure_worker(&request).is_err());

        // a listing that ignored `select_filters` must not hand this launch a
        // foreign instance to adopt, terminate, or reap
        api.leak_unfiltered_row(9_001, Some("cloudeck-someone-else"));
        api.leak_unfiltered_row(9_002, None);

        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::SubmissionUncertain)
        ));
        assert!(api.destroyed().is_empty());
    }

    #[test]
    fn a_foreign_listing_row_does_not_block_an_absence_proof() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        api.leak_unfiltered_row(9_001, Some("cloudeck-someone-else"));

        let proof = adapter
            .prove_absence(&ProveAbsenceRequest {
                target: target(None),
                profile: profile(false),
            })
            .unwrap()
            .proof;

        assert_eq!(proof.provider_resource_id, None);
    }

    #[test]
    fn the_reaper_destroys_a_fenced_launch_that_never_recorded_an_instance() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let request = ensure_request(profile(false), "token-1");
        api.queue_create_errors(&[ApiError::Uncertain]);
        assert!(adapter.ensure_worker(&request).is_err());
        // the uncertain creation did produce a contract, discovered by label
        api.insert(
            4_242,
            VastStatus::Running,
            Some(&launch_label(&launch_id())),
        );

        let deadline = deadline_of(&adapter);

        assert_eq!(adapter.reap_expired(deadline - 1).unwrap(), 0);
        assert_eq!(adapter.reap_expired(deadline).unwrap(), 1);
        assert_eq!(api.destroyed(), vec![4_242]);
        assert_eq!(adapter.reap_expired(deadline + 600).unwrap(), 0);
    }

    #[test]
    fn a_reserved_launch_that_never_created_anything_still_expires() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let request = ensure_request(profile(false), "token-1");
        api.queue_create_errors(&[ApiError::Uncertain]);
        assert!(adapter.ensure_worker(&request).is_err());

        // nothing exists under the label, so the pass is a no-op that still
        // closes the launch out
        assert_eq!(adapter.reap_expired(deadline_of(&adapter)).unwrap(), 1);
        assert!(api.destroyed().is_empty());
    }

    #[test]
    fn inspect_by_label_records_the_identity_of_a_fenced_launch() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let request = ensure_request(profile(false), "token-1");
        api.queue_create_errors(&[ApiError::Uncertain]);
        assert!(adapter.ensure_worker(&request).is_err());
        api.insert(
            4_242,
            VastStatus::Running,
            Some(&launch_label(&launch_id())),
        );

        let response = adapter
            .inspect_worker(&InspectWorkerRequest {
                target: target(None),
                profile: profile(false),
                service: None,
            })
            .unwrap();

        assert_eq!(response.state, ProviderWorkerState::Active);
        let record = adapter.store().get(&launch_id()).unwrap().unwrap();
        assert_eq!(record.instance_id, Some(InstanceId::new(4_242)));
        assert_eq!(record.state, LaunchState::Accepted);
        // inspect still mutates nothing on the provider side
        assert!(api.destroyed().is_empty());
        assert_eq!(api.create_count(), 1);
    }

    #[test]
    fn a_target_identity_that_disagrees_with_durable_state_conflicts() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        adapter
            .ensure_worker(&ensure_request(profile(false), "token-1"))
            .unwrap();

        assert!(matches!(
            adapter.inspect_worker(&InspectWorkerRequest {
                target: target(Some("999999")),
                profile: profile(false),
                service: None,
            }),
            Err(AdapterError::Conflict)
        ));
        assert!(matches!(
            adapter.prove_absence(&ProveAbsenceRequest {
                target: target(Some("999999")),
                profile: profile(false),
            }),
            Err(AdapterError::Conflict)
        ));
    }

    #[test]
    fn the_reaper_continues_past_a_launch_it_cannot_destroy() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let created = adapter
            .ensure_worker(&ensure_request(profile(false), "token-1"))
            .unwrap();
        let blocked = created
            .provider_resource_id
            .as_str()
            .parse::<u64>()
            .unwrap();
        api.fail_destroy(blocked, ApiError::RateLimited);
        // a second launch shares the store and must not be held back by the first
        let other = LaunchId::from_str(OTHER_LAUNCH).unwrap();
        adapter
            .store()
            .reserve(
                &other,
                &Sha256Digest::from_bytes([9; 32]),
                "cloudeck-other",
                0,
                1,
            )
            .unwrap();
        adapter.store().mark_submitted(&other, 0).unwrap();

        let deadline = deadline_of(&adapter);
        assert!(matches!(
            adapter.reap_expired(deadline),
            Err(AdapterError::Provider(ApiError::RateLimited))
        ));

        assert_eq!(
            adapter.store().get(&other).unwrap().unwrap().reaped_at,
            Some(deadline)
        );
        assert_eq!(
            adapter
                .store()
                .get(&launch_id())
                .unwrap()
                .unwrap()
                .reaped_at,
            None
        );
        // the failed launch is retried on the next pass
        api.destroy_errors.lock().unwrap().clear();
        assert_eq!(adapter.reap_expired(deadline + 1).unwrap(), 1);
    }

    #[test]
    fn the_offer_query_asks_for_decimal_megabytes_and_whole_cores() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        adapter
            .ensure_worker(&ensure_request(profile(false), "token-1"))
            .unwrap();
        let query = api.last_query();

        // 16000 MiB is 16778 MB, and 1500 millicores rounds up to 2 cores
        assert_eq!(query.min_cpu_ram_mb, 16_778);
        assert_eq!(query.min_cpu_cores, 2);
        assert_eq!(query.limit, 5);
    }

    #[test]
    fn a_registry_credential_that_argv_would_mangle_is_refused() {
        let api = FakeVast::with_offers(&[11]);
        let adapter = adapter(&api);
        let mut profile = profile(false);
        profile.registry_auth_secret = Some(SecretBindingName::new("UNSAFE_TOKEN").unwrap());

        assert!(matches!(
            adapter.ensure_worker(&ensure_request(profile, "token-1")),
            Err(AdapterError::InvalidConfiguration)
        ));
        assert_eq!(api.search_count(), 0);
    }

    #[test]
    fn candidate_creations_are_spaced_for_the_provider_rate_limit() {
        let api = FakeVast::with_offers(&[11, 12]);
        let adapter = adapter_with_interval(&api, Duration::from_millis(30));
        api.queue_create_errors(&[ApiError::OfferUnavailable]);

        let started = Instant::now();
        adapter
            .ensure_worker(&ensure_request(profile(false), "token-1"))
            .unwrap();

        assert_eq!(api.create_count(), 2);
        assert!(started.elapsed() >= Duration::from_millis(30));
    }
}
