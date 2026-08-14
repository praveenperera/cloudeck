//! CloudDeck managed VM provider adapter.
//!
//! The service accepts the existing `cloudeck-core` provider wire contract through
//! [`CoreVmProviderAdapter`]. Its provider and durable-state traits remain public so deployments
//! can supply fakes in tests or audited implementations in a binary.

#![forbid(unsafe_code)]

mod adapter;
mod api;
mod core_adapter;
mod domain;
mod http;
mod store;

pub use adapter::{AdapterConfig, AdapterError};
pub use api::{
    ApiError, DigitalOceanApi, DigitalOceanLaunchRequest, Ec2Api, Ec2LaunchAcceptance,
    Ec2LaunchRequest, Ec2Market, TailscaleApi,
};
pub use core_adapter::CoreVmProviderAdapter;
pub use domain::{
    ApiValidationError, AuthKeyRequest, ComputeObservation, ComputeState, ComputeStateReason,
    EphemeralAuthKey, LaunchId, MANAGED_PROVIDER_TAG, MANAGED_TAILSCALE_TAG, MAX_USER_DATA_BYTES,
    ProviderResourceId, RequestDigest, SpotConfig, SpotFallback, TAILSCALE_AUTH_KEY_MARKER,
    TailscaleDevice, ValidationError, VmProvider, VmProviderProfile, WorkerInterruption,
    provider_launch_tag, provider_name,
};
pub use http::{DigitalOceanHttpClient, Ec2HttpClient, HttpConfigError, TailscaleHttpClient};
pub use store::{LaunchRecord, LaunchState, Reservation, SqliteStateStore, StateStore, StoreError};

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, VecDeque},
        sync::{Arc, Mutex},
    };

    use super::{
        AdapterConfig, AdapterError, ApiError, AuthKeyRequest, ComputeObservation, ComputeState,
        ComputeStateReason, DigitalOceanApi, DigitalOceanLaunchRequest, Ec2Api,
        Ec2LaunchAcceptance, Ec2LaunchRequest, Ec2Market, EphemeralAuthKey, LaunchId,
        MANAGED_TAILSCALE_TAG, ProviderResourceId, SpotConfig, SpotFallback, SqliteStateStore,
        TAILSCALE_AUTH_KEY_MARKER, TailscaleApi, TailscaleDevice, VmProvider, VmProviderProfile,
        WorkerInterruption,
    };
    use crate::{
        adapter::VmProviderAdapter,
        domain::{
            EnsureWorkerRequest, InspectWorkerRequest, ProveAbsenceRequest, TerminateWorkerRequest,
            WorkerLaunchRequest, WorkerState, WorkerTarget, provider_name,
        },
        store::{LaunchState, StateStore},
    };

    const LAUNCH: &str = "01912345-6789-7abc-8def-0123456789ab";

    #[derive(Default)]
    struct FakeEc2 {
        resources: Mutex<BTreeMap<String, ComputeObservation>>,
        create_calls: Mutex<Vec<Ec2LaunchRequest>>,
        describe_calls: Mutex<u32>,
        terminate_calls: Mutex<Vec<String>>,
        create_errors: Mutex<VecDeque<ApiError>>,
    }

    impl Ec2Api for Arc<FakeEc2> {
        fn describe_by_client_token(
            &self,
            _region: &str,
            client_token: &str,
        ) -> Result<Option<ComputeObservation>, ApiError> {
            Ok(self.resources.lock().unwrap().get(client_token).cloned())
        }

        fn run_instance(
            &self,
            request: &Ec2LaunchRequest,
        ) -> Result<Ec2LaunchAcceptance, ApiError> {
            self.create_calls.lock().unwrap().push(request.clone());
            if let Some(error) = self.create_errors.lock().unwrap().pop_front() {
                return Err(error);
            }
            let id =
                ProviderResourceId::new(format!("i-{}", self.create_calls.lock().unwrap().len()))
                    .unwrap();
            let observation = ComputeObservation {
                provider_resource_id: id.clone(),
                state: ComputeState::Active,
                exit_code: None,
                state_reason: None,
            };
            self.resources
                .lock()
                .unwrap()
                .insert(request.client_token.clone(), observation.clone());
            Ok(Ec2LaunchAcceptance {
                observation,
                spot_instance_request_id: matches!(request.market, Ec2Market::Spot)
                    .then(|| format!("sir-{}", self.create_calls.lock().unwrap().len())),
            })
        }

        fn describe_instance(
            &self,
            _region: &str,
            provider_resource_id: &ProviderResourceId,
        ) -> Result<ComputeObservation, ApiError> {
            *self.describe_calls.lock().unwrap() += 1;
            self.resources
                .lock()
                .unwrap()
                .values()
                .find(|observation| observation.provider_resource_id == *provider_resource_id)
                .cloned()
                .ok_or(ApiError::NotFound)
        }

        fn terminate_instance(
            &self,
            _region: &str,
            provider_resource_id: &ProviderResourceId,
        ) -> Result<(), ApiError> {
            self.terminate_calls
                .lock()
                .unwrap()
                .push(provider_resource_id.as_str().to_owned());
            self.resources
                .lock()
                .unwrap()
                .retain(|_, observation| observation.provider_resource_id != *provider_resource_id);
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeDigitalOcean {
        resources: Mutex<BTreeMap<String, ComputeObservation>>,
        create_calls: Mutex<Vec<DigitalOceanLaunchRequest>>,
        create_error: Mutex<Option<ApiError>>,
        delete_calls: Mutex<Vec<String>>,
    }

    impl DigitalOceanApi for Arc<FakeDigitalOcean> {
        fn find_droplet(
            &self,
            _region: &str,
            _name: &str,
            _tags: &[String],
        ) -> Result<Option<ComputeObservation>, ApiError> {
            Ok(None)
        }

        fn create_droplet(
            &self,
            request: &DigitalOceanLaunchRequest,
        ) -> Result<ComputeObservation, ApiError> {
            self.create_calls.lock().unwrap().push(request.clone());
            if let Some(error) = self.create_error.lock().unwrap().take() {
                return Err(error);
            }
            let id =
                ProviderResourceId::new(format!("{}", self.create_calls.lock().unwrap().len()))
                    .unwrap();
            let observation = ComputeObservation {
                provider_resource_id: id.clone(),
                state: ComputeState::Active,
                exit_code: None,
                state_reason: None,
            };
            self.resources
                .lock()
                .unwrap()
                .insert(id.as_str().to_owned(), observation.clone());
            Ok(observation)
        }

        fn ensure_firewall(
            &self,
            _firewall_id: &str,
            _provider_resource_id: &ProviderResourceId,
        ) -> Result<(), ApiError> {
            Ok(())
        }

        fn describe_droplet(
            &self,
            provider_resource_id: &ProviderResourceId,
        ) -> Result<ComputeObservation, ApiError> {
            self.resources
                .lock()
                .unwrap()
                .get(provider_resource_id.as_str())
                .cloned()
                .ok_or(ApiError::NotFound)
        }

        fn delete_droplet(
            &self,
            provider_resource_id: &ProviderResourceId,
        ) -> Result<(), ApiError> {
            self.delete_calls
                .lock()
                .unwrap()
                .push(provider_resource_id.as_str().to_owned());
            self.resources
                .lock()
                .unwrap()
                .remove(provider_resource_id.as_str());
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeTailscale {
        auth_key_calls: Mutex<Vec<AuthKeyRequest>>,
        device_count: Mutex<u32>,
        devices: Mutex<Vec<TailscaleDevice>>,
        deleted_devices: Mutex<Vec<String>>,
    }

    impl TailscaleApi for Arc<FakeTailscale> {
        fn count_managed_devices(&self, _tailnet: &str, _tag: &str) -> Result<u32, ApiError> {
            Ok(*self.device_count.lock().unwrap())
        }

        fn create_auth_key(&self, request: &AuthKeyRequest) -> Result<EphemeralAuthKey, ApiError> {
            self.auth_key_calls.lock().unwrap().push(request.clone());
            EphemeralAuthKey::from_provider("tskey-test").map_err(ApiError::InvalidData)
        }

        fn find_device(
            &self,
            _tailnet: &str,
            hostname: &str,
            tag: &str,
        ) -> Result<Vec<TailscaleDevice>, ApiError> {
            Ok(self
                .devices
                .lock()
                .unwrap()
                .iter()
                .filter(|device| {
                    device.hostname == hostname
                        && device.tags.iter().any(|candidate| candidate == tag)
                })
                .cloned()
                .collect())
        }

        fn get_device(&self, device_id: &str) -> Result<Option<TailscaleDevice>, ApiError> {
            Ok(self
                .devices
                .lock()
                .unwrap()
                .iter()
                .find(|device| device.id == device_id)
                .cloned())
        }

        fn delete_device(&self, device_id: &str) -> Result<(), ApiError> {
            self.deleted_devices
                .lock()
                .unwrap()
                .push(device_id.to_owned());
            self.devices
                .lock()
                .unwrap()
                .retain(|device| device.id != device_id);
            Ok(())
        }
    }

    fn launch(provider: VmProviderProfile) -> EnsureWorkerRequest {
        EnsureWorkerRequest {
            launch: WorkerLaunchRequest {
                launch_id: LaunchId::new(LAUNCH).unwrap(),
                provider,
                user_data: format!("tailscale up --auth-key={TAILSCALE_AUTH_KEY_MARKER}"),
                ssh_keys: Vec::new(),
                tags: BTreeMap::new(),
            },
        }
    }

    fn ec2_profile() -> VmProviderProfile {
        VmProviderProfile::AwsEc2 {
            region: "us-east-1".to_owned(),
            subnet: "subnet-1".to_owned(),
            security_groups: vec!["sg-1".to_owned()],
            instance_type: "t3.small".to_owned(),
            ami: "ami-1".to_owned(),
            instance_profile: "worker-profile".to_owned(),
            spot: None,
        }
    }

    fn spot_profile(fallback: SpotFallback, additional: &[&str]) -> VmProviderProfile {
        let mut profile = ec2_profile();
        let VmProviderProfile::AwsEc2 { spot, .. } = &mut profile else {
            unreachable!("helper always creates an EC2 profile");
        };
        *spot = Some(SpotConfig {
            additional_instance_types: additional
                .iter()
                .map(|instance_type| (*instance_type).to_owned())
                .collect(),
            fallback,
        });
        profile
    }

    fn digitalocean_profile() -> VmProviderProfile {
        VmProviderProfile::DigitalOcean {
            region: "nyc3".to_owned(),
            vpc: "vpc-1".to_owned(),
            firewall: "fw-1".to_owned(),
            size: "s-1vcpu-1gb".to_owned(),
            image: "ubuntu-24-04-x64".to_owned(),
        }
    }

    fn adapter(budget: u32) -> TestAdapterParts {
        let ec2 = Arc::new(FakeEc2::default());
        let digitalocean = Arc::new(FakeDigitalOcean::default());
        let tailscale = Arc::new(FakeTailscale::default());
        let store = SqliteStateStore::in_memory(budget).unwrap();
        let adapter = VmProviderAdapter::new(
            store,
            ec2.clone(),
            digitalocean.clone(),
            tailscale.clone(),
            AdapterConfig {
                tailscale_tailnet: "example.ts.net".to_owned(),
                tailscale_auth_key_expiry_seconds: 600,
            },
        )
        .unwrap();
        TestAdapterParts {
            adapter,
            ec2,
            digitalocean,
            tailscale,
        }
    }

    type TestAdapter = VmProviderAdapter<
        SqliteStateStore,
        Arc<FakeEc2>,
        Arc<FakeDigitalOcean>,
        Arc<FakeTailscale>,
    >;

    struct TestAdapterParts {
        adapter: TestAdapter,
        ec2: Arc<FakeEc2>,
        digitalocean: Arc<FakeDigitalOcean>,
        tailscale: Arc<FakeTailscale>,
    }

    #[test]
    fn ensure_is_idempotent_and_uses_launch_uuid_as_ec2_client_token() {
        let TestAdapterParts {
            adapter,
            ec2,
            tailscale,
            ..
        } = adapter(4);
        let request = launch(ec2_profile());
        let first = adapter.ensure_worker(&request).unwrap();
        let second = adapter.ensure_worker(&request).unwrap();
        assert!(first.created);
        assert!(!second.created);
        assert_eq!(ec2.create_calls.lock().unwrap().len(), 1);
        assert_eq!(tailscale.auth_key_calls.lock().unwrap().len(), 1);
        assert_eq!(ec2.create_calls.lock().unwrap()[0].client_token, LAUNCH);
    }

    #[test]
    fn digest_conflict_is_rejected_before_a_provider_call() {
        let TestAdapterParts { adapter, ec2, .. } = adapter(4);
        let request = launch(ec2_profile());
        adapter.ensure_worker(&request).unwrap();
        let mut changed = request.clone();
        changed.launch.user_data.push_str(" changed");
        assert!(matches!(
            adapter.ensure_worker(&changed),
            Err(AdapterError::Conflict)
        ));
        assert_eq!(ec2.create_calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn digitalocean_ambiguous_submission_is_recovered_without_a_second_create() {
        let TestAdapterParts {
            adapter,
            digitalocean,
            ..
        } = adapter(4);
        *digitalocean.create_error.lock().unwrap() = Some(ApiError::Ambiguous);
        let request = launch(digitalocean_profile());
        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::SubmissionUncertain)
        ));
        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::SubmissionUncertain)
        ));
        assert_eq!(digitalocean.create_calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn budget_is_enforced_before_key_and_compute_submission() {
        let TestAdapterParts {
            adapter,
            ec2,
            tailscale,
            ..
        } = adapter(1);
        adapter.ensure_worker(&launch(ec2_profile())).unwrap();
        let mut second = launch(ec2_profile());
        second.launch.launch_id = LaunchId::new("01912345-6789-7abc-8def-0123456789ac").unwrap();
        assert!(matches!(
            adapter.ensure_worker(&second),
            Err(AdapterError::BudgetExceeded { .. })
        ));
        assert_eq!(ec2.create_calls.lock().unwrap().len(), 1);
        assert_eq!(tailscale.auth_key_calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn inspect_records_exact_tailscale_device_and_cleanup_never_deletes_unrelated_devices() {
        let TestAdapterParts {
            adapter, tailscale, ..
        } = adapter(4);
        let request = launch(digitalocean_profile());
        let ensured = adapter.ensure_worker(&request).unwrap();
        tailscale.devices.lock().unwrap().push(
            TailscaleDevice::new(
                "device-exact",
                provider_name(&request.launch.launch_id),
                vec![MANAGED_TAILSCALE_TAG.to_owned()],
            )
            .unwrap(),
        );
        tailscale.devices.lock().unwrap().push(
            TailscaleDevice::new(
                "device-unrelated",
                "other-worker",
                vec![MANAGED_TAILSCALE_TAG.to_owned()],
            )
            .unwrap(),
        );
        let target = WorkerTarget {
            launch_id: request.launch.launch_id.clone(),
            provider: VmProvider::DigitalOcean,
            region: "nyc3".to_owned(),
            provider_resource_id: Some(ensured.provider_resource_id.clone()),
        };
        let inspected = adapter
            .inspect_worker_with_service(
                &InspectWorkerRequest {
                    target: target.clone(),
                },
                None,
            )
            .unwrap();
        assert_eq!(
            inspected.tailscale_device_id.as_deref(),
            Some("device-exact")
        );
        adapter
            .terminate_worker(&TerminateWorkerRequest {
                provider: VmProvider::DigitalOcean,
                region: "nyc3".to_owned(),
                provider_resource_id: ensured.provider_resource_id,
            })
            .unwrap();
        assert_eq!(
            *tailscale.deleted_devices.lock().unwrap(),
            vec!["device-exact".to_owned()]
        );
        assert!(
            tailscale
                .devices
                .lock()
                .unwrap()
                .iter()
                .any(|device| device.id == "device-unrelated")
        );
    }

    #[test]
    fn termination_discovers_and_deletes_the_exact_device_without_prior_inspection() {
        let TestAdapterParts {
            adapter, tailscale, ..
        } = adapter(4);
        let request = launch(ec2_profile());
        let ensured = adapter.ensure_worker(&request).unwrap();
        tailscale.devices.lock().unwrap().extend([
            TailscaleDevice::new(
                "device-exact",
                provider_name(&request.launch.launch_id),
                vec![MANAGED_TAILSCALE_TAG.to_owned()],
            )
            .unwrap(),
            TailscaleDevice::new(
                "device-unrelated",
                "other-worker",
                vec![MANAGED_TAILSCALE_TAG.to_owned()],
            )
            .unwrap(),
        ]);

        adapter
            .terminate_worker(&TerminateWorkerRequest {
                provider: VmProvider::AwsEc2,
                region: "us-east-1".to_owned(),
                provider_resource_id: ensured.provider_resource_id,
            })
            .unwrap();

        assert_eq!(
            *tailscale.deleted_devices.lock().unwrap(),
            vec!["device-exact".to_owned()]
        );
        assert!(
            tailscale
                .devices
                .lock()
                .unwrap()
                .iter()
                .any(|device| device.id == "device-unrelated")
        );
    }

    #[test]
    fn termination_rejects_ambiguous_devices_without_deleting_either() {
        let TestAdapterParts {
            adapter, tailscale, ..
        } = adapter(4);
        let request = launch(ec2_profile());
        let ensured = adapter.ensure_worker(&request).unwrap();
        for device_id in ["device-first", "device-second"] {
            tailscale.devices.lock().unwrap().push(
                TailscaleDevice::new(
                    device_id,
                    provider_name(&request.launch.launch_id),
                    vec![MANAGED_TAILSCALE_TAG.to_owned()],
                )
                .unwrap(),
            );
        }

        assert!(matches!(
            adapter.terminate_worker(&TerminateWorkerRequest {
                provider: VmProvider::AwsEc2,
                region: "us-east-1".to_owned(),
                provider_resource_id: ensured.provider_resource_id,
            }),
            Err(AdapterError::AmbiguousTailscaleDevice)
        ));
        assert!(tailscale.deleted_devices.lock().unwrap().is_empty());
    }

    #[test]
    fn absence_requires_compute_and_tailscale_absence() {
        let TestAdapterParts {
            adapter, tailscale, ..
        } = adapter(4);
        let request = launch(digitalocean_profile());
        let ensured = adapter.ensure_worker(&request).unwrap();
        let target = WorkerTarget {
            launch_id: request.launch.launch_id.clone(),
            provider: VmProvider::DigitalOcean,
            region: "nyc3".to_owned(),
            provider_resource_id: Some(ensured.provider_resource_id.clone()),
        };
        tailscale.devices.lock().unwrap().push(
            TailscaleDevice::new(
                "device-exact",
                provider_name(&request.launch.launch_id),
                vec![MANAGED_TAILSCALE_TAG.to_owned()],
            )
            .unwrap(),
        );
        adapter
            .inspect_worker_with_service(
                &InspectWorkerRequest {
                    target: target.clone(),
                },
                None,
            )
            .unwrap();
        assert!(matches!(
            adapter.prove_absence(&ProveAbsenceRequest {
                target: target.clone()
            }),
            Err(AdapterError::StillPresent) | Err(AdapterError::TailscaleStillPresent)
        ));
        adapter
            .terminate_worker(&TerminateWorkerRequest {
                provider: VmProvider::DigitalOcean,
                region: "nyc3".to_owned(),
                provider_resource_id: ensured.provider_resource_id,
            })
            .unwrap();
        let proof = adapter
            .prove_absence(&ProveAbsenceRequest { target })
            .unwrap();
        assert!(proof.proof.evidence_digest.as_str().len() == 64);
    }

    #[test]
    fn spot_launch_sends_one_time_market_params_and_records_the_request() {
        let TestAdapterParts { adapter, ec2, .. } = adapter(4);
        let request = launch(spot_profile(SpotFallback::SpotOnly, &[]));
        adapter.ensure_worker(&request).unwrap();
        let create = &ec2.create_calls.lock().unwrap()[0];
        assert_eq!(create.market, Ec2Market::Spot);
        assert_eq!(create.instance_type, "t3.small");
        assert_eq!(create.client_token, LAUNCH);
        let record = adapter
            .store()
            .get(&request.launch.launch_id)
            .unwrap()
            .unwrap();
        assert_eq!(record.spot_instance_request_id.as_deref(), Some("sir-1"));
    }

    #[test]
    fn capacity_failure_advances_to_the_next_candidate_with_the_same_token() {
        let TestAdapterParts {
            adapter,
            ec2,
            tailscale,
            ..
        } = adapter(4);
        ec2.create_errors
            .lock()
            .unwrap()
            .push_back(ApiError::CapacityUnavailable);
        let request = launch(spot_profile(SpotFallback::SpotOnly, &["c7g.xlarge"]));
        adapter.ensure_worker(&request).unwrap();
        let creates = ec2.create_calls.lock().unwrap();
        assert_eq!(creates.len(), 2);
        assert!(creates.iter().all(|call| call.client_token == LAUNCH));
        assert_eq!(creates[0].instance_type, "t3.small");
        assert_eq!(creates[0].market, Ec2Market::Spot);
        assert_eq!(creates[1].instance_type, "c7g.xlarge");
        assert_eq!(creates[1].market, Ec2Market::Spot);
        assert_eq!(tailscale.auth_key_calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn spot_only_exhaustion_resets_submission_so_a_later_ensure_can_create() {
        let TestAdapterParts { adapter, ec2, .. } = adapter(4);
        ec2.create_errors
            .lock()
            .unwrap()
            .push_back(ApiError::CapacityUnavailable);
        let request = launch(spot_profile(SpotFallback::SpotOnly, &[]));
        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::Provider(ApiError::CapacityUnavailable))
        ));
        assert_eq!(
            adapter
                .store()
                .get(&request.launch.launch_id)
                .unwrap()
                .unwrap()
                .state,
            LaunchState::Reserved
        );
        adapter.ensure_worker(&request).unwrap();
        assert_eq!(ec2.create_calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn on_demand_fallback_launches_the_primary_type_after_spot_exhaustion() {
        let TestAdapterParts { adapter, ec2, .. } = adapter(4);
        ec2.create_errors
            .lock()
            .unwrap()
            .push_back(ApiError::CapacityUnavailable);
        let request = launch(spot_profile(SpotFallback::OnDemand, &[]));
        adapter.ensure_worker(&request).unwrap();
        let creates = ec2.create_calls.lock().unwrap();
        assert_eq!(creates.len(), 2);
        assert_eq!(creates[0].market, Ec2Market::Spot);
        assert_eq!(creates[1].market, Ec2Market::OnDemand);
        assert_eq!(creates[1].instance_type, "t3.small");
        assert!(creates[1].client_token == LAUNCH);
    }

    #[test]
    fn uncertain_mid_sequence_keeps_the_fence_and_recovers_by_shared_token() {
        let TestAdapterParts { adapter, ec2, .. } = adapter(4);
        ec2.create_errors
            .lock()
            .unwrap()
            .extend([ApiError::CapacityUnavailable, ApiError::Ambiguous]);
        let request = launch(spot_profile(SpotFallback::OnDemand, &[]));
        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::SubmissionUncertain)
        ));
        assert_eq!(
            adapter
                .store()
                .get(&request.launch.launch_id)
                .unwrap()
                .unwrap()
                .state,
            LaunchState::Submitted
        );
        let planted = ComputeObservation {
            provider_resource_id: ProviderResourceId::new("i-recovered").unwrap(),
            state: ComputeState::Active,
            exit_code: None,
            state_reason: None,
        };
        ec2.resources
            .lock()
            .unwrap()
            .insert(LAUNCH.to_owned(), planted);
        let recovered = adapter.ensure_worker(&request).unwrap();
        assert!(!recovered.created);
        assert_eq!(recovered.provider_resource_id.as_str(), "i-recovered");
        assert_eq!(ec2.create_calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn definite_non_capacity_error_aborts_without_advancing() {
        let TestAdapterParts { adapter, ec2, .. } = adapter(4);
        ec2.create_errors
            .lock()
            .unwrap()
            .push_back(ApiError::Rejected);
        let request = launch(spot_profile(SpotFallback::OnDemand, &["c7g.xlarge"]));
        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::Provider(ApiError::Rejected))
        ));
        assert_eq!(ec2.create_calls.lock().unwrap().len(), 1);
        assert_eq!(
            ec2.create_calls.lock().unwrap()[0].instance_type,
            "t3.small"
        );
    }

    #[test]
    fn inspect_surfaces_interruption_on_an_absent_spot_instance() {
        let TestAdapterParts { adapter, ec2, .. } = adapter(4);
        let request = launch(spot_profile(SpotFallback::SpotOnly, &[]));
        let ensured = adapter.ensure_worker(&request).unwrap();
        {
            let mut resources = ec2.resources.lock().unwrap();
            let observation = resources.get_mut(LAUNCH).unwrap();
            observation.state = ComputeState::Absent;
            observation.state_reason = Some(ComputeStateReason::SpotInterruption);
        }
        let inspected = adapter
            .inspect_worker_with_service(
                &InspectWorkerRequest {
                    target: WorkerTarget {
                        launch_id: request.launch.launch_id,
                        provider: VmProvider::AwsEc2,
                        region: "us-east-1".to_owned(),
                        provider_resource_id: Some(ensured.provider_resource_id),
                    },
                },
                None,
            )
            .unwrap();
        assert_eq!(inspected.state, WorkerState::Absent);
        assert_eq!(
            inspected.interruption,
            Some(WorkerInterruption::CapacityReclaimed)
        );
    }

    #[test]
    fn store_migrates_spot_request_column_and_records_idempotently() {
        let store = SqliteStateStore::in_memory(4).unwrap();
        let launch_id = LaunchId::new(LAUNCH).unwrap();
        store
            .reserve(
                &launch_id,
                VmProvider::AwsEc2,
                "us-east-1",
                &crate::RequestDigest::from_bytes(b"digest"),
            )
            .unwrap();
        store
            .record_spot_instance_request(&launch_id, "sir-1")
            .unwrap();
        store
            .record_spot_instance_request(&launch_id, "sir-1")
            .unwrap();
        assert!(matches!(
            store.record_spot_instance_request(&launch_id, "sir-2"),
            Err(crate::StoreError::Conflict)
        ));
        assert_eq!(
            store
                .get(&launch_id)
                .unwrap()
                .unwrap()
                .spot_instance_request_id
                .as_deref(),
            Some("sir-1")
        );
    }
}
