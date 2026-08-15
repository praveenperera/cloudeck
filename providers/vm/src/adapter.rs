//! Idempotent lifecycle orchestration for EC2, DigitalOcean, and Tailscale.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use thiserror::Error;

use crate::{
    api::{
        ApiError, DigitalOceanApi, DigitalOceanLaunchRequest, Ec2Api, Ec2LaunchRequest, Ec2Market,
        TailscaleApi,
    },
    domain::{
        AbsenceProof, AuthKeyRequest, ComputeObservation, ComputeState, ComputeStateReason,
        EnsureWorkerRequest, EnsureWorkerResponse, InspectWorkerRequest, InspectWorkerResponse,
        LaunchId, MANAGED_PROVIDER_TAG, MANAGED_TAILSCALE_TAG, ProveAbsenceRequest,
        ProveAbsenceResponse, ProviderResourceId, ServiceEndpoint, ServiceProtocol, ServiceSpec,
        SpotFallback, TailscaleDevice, TerminateWorkerRequest, TerminateWorkerResponse,
        ValidationError, VmProvider, WorkerInterruption, WorkerLaunchRequest, WorkerState,
        WorkerTarget, evidence_digest, provider_launch_tag, provider_name, render_user_data,
        tailscale_hostname,
    },
    store::{LaunchRecord, LaunchState, Reservation, StateStore, StoreError},
};

/// Runtime configuration that contains no provider credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterConfig {
    /// Tailscale tailnet used for managed worker devices.
    pub tailscale_tailnet: String,
    /// Maximum lifetime in seconds for generated one-use auth keys.
    pub tailscale_auth_key_expiry_seconds: u32,
}

impl AdapterConfig {
    /// Validates non-secret adapter settings.
    pub fn validate(&self) -> Result<(), AdapterError> {
        if self.tailscale_tailnet.is_empty()
            || self.tailscale_tailnet.len() > 256
            || self.tailscale_tailnet.chars().any(char::is_control)
        {
            return Err(AdapterError::InvalidConfiguration);
        }
        if !(60..=86_400).contains(&self.tailscale_auth_key_expiry_seconds) {
            return Err(AdapterError::InvalidConfiguration);
        }
        Ok(())
    }
}

/// Provider lifecycle adapter with one durable state owner.
pub struct VmProviderAdapter<S, E, D, T> {
    store: S,
    ec2: E,
    digitalocean: D,
    tailscale: T,
    config: AdapterConfig,
    operation_lock: Mutex<()>,
}

impl<S, E, D, T> VmProviderAdapter<S, E, D, T>
where
    S: StateStore,
    E: Ec2Api,
    D: DigitalOceanApi,
    T: TailscaleApi,
{
    /// Binds the durable store and provider API implementations.
    pub fn new(
        store: S,
        ec2: E,
        digitalocean: D,
        tailscale: T,
        config: AdapterConfig,
    ) -> Result<Self, AdapterError> {
        config.validate()?;
        if store.managed_device_budget() == 0 {
            return Err(AdapterError::InvalidConfiguration);
        }
        Ok(Self {
            store,
            ec2,
            digitalocean,
            tailscale,
            config,
            operation_lock: Mutex::new(()),
        })
    }

    #[cfg(test)]
    pub(crate) fn store(&self) -> &S {
        &self.store
    }

    /// Ensures one exact worker, fencing the request before any provider call.
    pub fn ensure_worker(
        &self,
        request: &EnsureWorkerRequest,
    ) -> Result<EnsureWorkerResponse, AdapterError> {
        let _operation_guard = self
            .operation_lock
            .lock()
            .map_err(|_| AdapterError::Store(StoreError::Poisoned))?;
        let launch = &request.launch;
        let digest = launch.request_digest()?;
        let provider = launch.provider.provider();
        let region = launch.provider.region();
        let reservation = self
            .store
            .reserve(&launch.launch_id, provider, region, &digest)?;
        let record = match reservation {
            Reservation::Existing(record) => {
                if let Some(provider_resource_id) = record.provider_resource_id.clone() {
                    self.ensure_provider_policy(
                        &launch.launch_id,
                        &launch.provider,
                        &record,
                        &provider_resource_id,
                    )?;
                    return Ok(EnsureWorkerResponse {
                        provider_resource_id,
                        created: false,
                    });
                }
                if matches!(record.state, LaunchState::Submitted) {
                    return self.recover_submitted(launch, &record);
                }
                if matches!(record.state, LaunchState::Absent) {
                    return Err(AdapterError::AlreadyAbsent);
                }
                if matches!(record.state, LaunchState::Accepted) {
                    return Err(AdapterError::Store(StoreError::Corrupt));
                }
                record
            }
            Reservation::New(record) => record,
        };
        let can_release = matches!(record.state, LaunchState::Reserved);

        // This observation is performed before key creation and before the compute submission
        // so the configured managed-device budget also covers devices unknown to local state
        let managed_count = match self
            .tailscale
            .count_managed_devices(&self.config.tailscale_tailnet, MANAGED_TAILSCALE_TAG)
        {
            Ok(count) => count,
            Err(error) => {
                self.release_pre_submit(&launch.launch_id, can_release)?;
                return Err(AdapterError::Provider(error));
            }
        };
        if managed_count >= self.store.managed_device_budget() {
            self.release_pre_submit(&launch.launch_id, can_release)?;
            return Err(AdapterError::BudgetExceeded {
                budget: self.store.managed_device_budget(),
            });
        }

        let hostname = tailscale_hostname(&launch.launch_id);
        let auth_key = match self.tailscale.create_auth_key(&AuthKeyRequest {
            tailnet: self.config.tailscale_tailnet.clone(),
            hostname: hostname.clone(),
            tag: MANAGED_TAILSCALE_TAG.to_owned(),
            expiry_seconds: self.config.tailscale_auth_key_expiry_seconds,
        }) {
            Ok(auth_key) => auth_key,
            Err(error) => {
                self.release_pre_submit(&launch.launch_id, can_release)?;
                return Err(AdapterError::Provider(error));
            }
        };
        let user_data = match render_user_data(&launch.user_data, &auth_key) {
            Ok(user_data) => user_data,
            Err(error) => {
                self.release_pre_submit(&launch.launch_id, can_release)?;
                return Err(AdapterError::Validation(error));
            }
        };
        self.store.mark_submitted(&launch.launch_id)?;

        let observation = match &launch.provider {
            crate::domain::VmProviderProfile::AwsEc2 { .. } => {
                self.run_ec2_candidates(launch, user_data)?
            }
            crate::domain::VmProviderProfile::DigitalOcean {
                region,
                vpc,
                firewall,
                size,
                image,
            } => match self
                .digitalocean
                .create_droplet(&DigitalOceanLaunchRequest {
                    region: region.clone(),
                    vpc: vpc.clone(),
                    firewall: firewall.clone(),
                    image: image.clone(),
                    size: size.clone(),
                    name: provider_name(&launch.launch_id),
                    user_data,
                    ssh_keys: launch.ssh_keys.clone(),
                    tags: provider_tag_list(launch),
                }) {
                Ok(observation) => observation,
                Err(error) if error.is_uncertain() => {
                    return Err(AdapterError::SubmissionUncertain);
                }
                Err(error) => {
                    self.store.reset_submission(&launch.launch_id)?;
                    return Err(AdapterError::Provider(error));
                }
            },
        };
        if matches!(observation.state, ComputeState::Absent) {
            self.store.reset_submission(&launch.launch_id)?;
            return Err(AdapterError::Provider(ApiError::Rejected));
        }
        let response = self.record_provider_observation(&launch.launch_id, observation)?;
        let stored = self
            .store
            .get(&launch.launch_id)?
            .ok_or(AdapterError::Store(StoreError::Missing))?;
        self.ensure_provider_policy(
            &launch.launch_id,
            &launch.provider,
            &stored,
            &response.provider_resource_id,
        )?;
        Ok(response)
    }

    fn ensure_provider_policy(
        &self,
        launch_id: &LaunchId,
        provider: &crate::domain::VmProviderProfile,
        record: &LaunchRecord,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<(), AdapterError> {
        let Some(firewall_id) = digitalocean_firewall(provider) else {
            return Ok(());
        };
        if record.policy_applied {
            return Ok(());
        }
        self.digitalocean
            .ensure_firewall(firewall_id, provider_resource_id)
            .map_err(|error| {
                if error.is_uncertain() {
                    AdapterError::SubmissionUncertain
                } else {
                    AdapterError::Provider(error)
                }
            })?;
        if !record.policy_applied {
            self.store.mark_policy_applied(launch_id)?;
        }
        Ok(())
    }

    pub(crate) fn ensure_policy_for_target(
        &self,
        launch_id: &LaunchId,
        provider: &crate::domain::VmProviderProfile,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<(), AdapterError> {
        let _operation_guard = self
            .operation_lock
            .lock()
            .map_err(|_| AdapterError::Store(StoreError::Poisoned))?;
        let record = self
            .store
            .get(launch_id)?
            .ok_or(AdapterError::Store(StoreError::Missing))?;
        if record.provider != provider.provider() {
            return Err(AdapterError::Conflict);
        }
        self.ensure_provider_policy(launch_id, provider, &record, provider_resource_id)
    }

    fn run_ec2_candidates(
        &self,
        launch: &WorkerLaunchRequest,
        user_data: String,
    ) -> Result<ComputeObservation, AdapterError> {
        let crate::domain::VmProviderProfile::AwsEc2 {
            region,
            subnet,
            security_groups,
            instance_type,
            ami,
            instance_profile,
            spot,
        } = &launch.provider
        else {
            return Err(AdapterError::InvalidConfiguration);
        };
        // A failed RunInstances does not consume ClientToken. Sharing the launch
        // UUID keeps recover_submitted attempt-agnostic across the candidate loop
        let tags = provider_tags(launch);
        let mut last_capacity = None;
        for (market, candidate_type) in ec2_launch_candidates(instance_type, spot.as_ref()) {
            let acceptance = match self.ec2.run_instance(&Ec2LaunchRequest {
                region: region.clone(),
                image_id: ami.clone(),
                instance_type: candidate_type,
                subnet: subnet.clone(),
                security_groups: security_groups.clone(),
                instance_profile: instance_profile.clone(),
                client_token: launch.launch_id.as_str().to_owned(),
                name: provider_name(&launch.launch_id),
                user_data: user_data.clone(),
                tags: tags.clone(),
                market,
            }) {
                Ok(acceptance) => acceptance,
                Err(error) if error.is_uncertain() => {
                    return Err(AdapterError::SubmissionUncertain);
                }
                Err(ApiError::CapacityUnavailable) => {
                    last_capacity = Some(ApiError::CapacityUnavailable);
                    continue;
                }
                Err(error) => {
                    self.store.reset_submission(&launch.launch_id)?;
                    return Err(AdapterError::Provider(error));
                }
            };
            if matches!(acceptance.observation.state, ComputeState::Absent) {
                self.store.reset_submission(&launch.launch_id)?;
                return Err(AdapterError::Provider(ApiError::Rejected));
            }
            if let Some(spot_instance_request_id) = &acceptance.spot_instance_request_id {
                self.store
                    .record_spot_instance_request(&launch.launch_id, spot_instance_request_id)?;
            }
            return Ok(acceptance.observation);
        }
        self.store.reset_submission(&launch.launch_id)?;
        Err(AdapterError::Provider(
            last_capacity.unwrap_or(ApiError::CapacityUnavailable),
        ))
    }

    fn release_pre_submit(
        &self,
        launch_id: &LaunchId,
        can_release: bool,
    ) -> Result<(), AdapterError> {
        if can_release {
            self.store.release_reservation(launch_id)?;
        }
        Ok(())
    }

    /// Performs one exact observation and one bounded semantic service probe.
    pub(crate) fn inspect_worker_with_service(
        &self,
        request: &InspectWorkerRequest,
        service: Option<&ServiceSpec>,
    ) -> Result<InspectWorkerResponse, AdapterError> {
        let _operation_guard = self
            .operation_lock
            .lock()
            .map_err(|_| AdapterError::Store(StoreError::Poisoned))?;
        request.target.validate()?;
        let record = self.store.get(&request.target.launch_id)?;
        validate_target_record(&request.target, record.as_ref())?;
        let (observation, resolved_id) = self.observe_target(&request.target, record.as_ref())?;
        if let Some(observation) = observation {
            let provider_resource_id = observation.provider_resource_id.clone();
            self.store
                .record_provider_resource(&request.target.launch_id, &provider_resource_id)?;
            let device =
                self.observe_tailscale_device(&request.target.launch_id, record.as_ref())?;
            let service_endpoint = device
                .as_ref()
                .and_then(|device| self.probe_service(&request.target.launch_id, device, service));
            let state = map_worker_state(observation.state);
            return Ok(InspectWorkerResponse {
                provider_resource_id: Some(provider_resource_id),
                state,
                exit_code: observation.exit_code,
                tailscale_device_id: device.map(|device| device.id),
                service_endpoint,
                interruption: interruption_from_observation(state, observation.state_reason),
            });
        }
        Ok(InspectWorkerResponse {
            provider_resource_id: resolved_id,
            state: WorkerState::Absent,
            exit_code: None,
            tailscale_device_id: record.and_then(|record| record.tailscale_device_id),
            service_endpoint: None,
            interruption: None,
        })
    }

    /// Requests deletion of one exact compute resource and one recorded Tailscale device.
    pub fn terminate_worker(
        &self,
        request: &TerminateWorkerRequest,
    ) -> Result<TerminateWorkerResponse, AdapterError> {
        let _operation_guard = self
            .operation_lock
            .lock()
            .map_err(|_| AdapterError::Store(StoreError::Poisoned))?;
        if request.region.is_empty() {
            return Err(AdapterError::InvalidConfiguration);
        }
        let record = self
            .store
            .get_by_provider_resource(request.provider, &request.provider_resource_id)?;
        if let Some(record) = &record
            && record.region != request.region
        {
            return Err(AdapterError::Conflict);
        }
        let tailscale_device_id = match &record {
            Some(record) => self.resolve_tailscale_for_record(record)?,
            None => None,
        };
        match request.provider {
            VmProvider::AwsEc2 => match self
                .ec2
                .terminate_instance(&request.region, &request.provider_resource_id)
            {
                Ok(()) | Err(ApiError::NotFound) => {}
                Err(error) => return Err(AdapterError::Provider(error)),
            },
            VmProvider::DigitalOcean => match self
                .digitalocean
                .delete_droplet(&request.provider_resource_id)
            {
                Ok(()) | Err(ApiError::NotFound) => {}
                Err(error) => return Err(AdapterError::Provider(error)),
            },
        }
        if let Some(device_id) = tailscale_device_id {
            match self.tailscale.delete_device(&device_id) {
                Ok(()) | Err(ApiError::NotFound) => {}
                Err(error) => return Err(AdapterError::Provider(error)),
            }
        }
        Ok(TerminateWorkerResponse {
            provider_resource_id: request.provider_resource_id.clone(),
            acknowledged: true,
        })
    }

    pub(crate) fn terminate_worker_by_resource(
        &self,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<TerminateWorkerResponse, AdapterError> {
        let record = self
            .store
            .get_by_provider_resource(VmProvider::AwsEc2, provider_resource_id)?
            .or(self
                .store
                .get_by_provider_resource(VmProvider::DigitalOcean, provider_resource_id)?);
        let Some(record) = record else {
            return Err(AdapterError::Store(StoreError::Missing));
        };
        self.terminate_worker(&TerminateWorkerRequest {
            provider: record.provider,
            region: record.region,
            provider_resource_id: provider_resource_id.clone(),
        })
    }

    /// Proves exact compute and exact Tailscale absence without polling.
    pub fn prove_absence(
        &self,
        request: &ProveAbsenceRequest,
    ) -> Result<ProveAbsenceResponse, AdapterError> {
        let _operation_guard = self
            .operation_lock
            .lock()
            .map_err(|_| AdapterError::Store(StoreError::Poisoned))?;
        request.target.validate()?;
        let record = self.store.get(&request.target.launch_id)?;
        validate_target_record(&request.target, record.as_ref())?;
        let (observation, resolved_id) = self.observe_target(&request.target, record.as_ref())?;
        if let Some(observation) = observation
            && !matches!(observation.state, ComputeState::Absent)
        {
            return Err(AdapterError::StillPresent);
        }

        let tailscale_device_id = self.prove_tailscale_absence(&request.target, record.as_ref())?;
        let provider_resource_id = request
            .target
            .provider_resource_id
            .clone()
            .or_else(|| {
                record
                    .as_ref()
                    .and_then(|record| record.provider_resource_id.clone())
            })
            .or(resolved_id);
        let evidence = AbsenceEvidence {
            launch_id: request.target.launch_id.as_str(),
            provider: request.target.provider.as_str(),
            provider_resource_id: provider_resource_id
                .as_ref()
                .map(ProviderResourceId::as_str),
            tailscale_device_id: tailscale_device_id.as_deref(),
            compute_absent: true,
            tailscale_absent: true,
        };
        let proof = AbsenceProof {
            launch_id: request.target.launch_id.clone(),
            provider_resource_id: provider_resource_id.clone(),
            tailscale_device_id: tailscale_device_id.clone(),
            observed_at_unix_seconds: unix_now(),
            evidence_digest: evidence_digest(&evidence)?,
        };
        if self.store.get(&request.target.launch_id)?.is_some() {
            self.store.mark_absent(&request.target.launch_id)?;
        }
        Ok(ProveAbsenceResponse { proof })
    }

    fn recover_submitted(
        &self,
        launch: &WorkerLaunchRequest,
        _record: &LaunchRecord,
    ) -> Result<EnsureWorkerResponse, AdapterError> {
        // A submitted request has no durable auth key. Recovery is intentionally observation-only
        // so an uncertain call can never create a second worker with a different bootstrap key
        let observation = match launch.provider.provider() {
            VmProvider::AwsEc2 => self
                .ec2
                .describe_by_client_token(launch.provider.region(), launch.launch_id.as_str())?,
            VmProvider::DigitalOcean => self.digitalocean.find_droplet(
                launch.provider.region(),
                &provider_name(&launch.launch_id),
                &provider_tag_list(launch),
            )?,
        };
        let Some(observation) = observation else {
            return Err(AdapterError::SubmissionUncertain);
        };
        if matches!(observation.state, ComputeState::Absent) {
            self.store.reset_submission(&launch.launch_id)?;
            return Err(AdapterError::Provider(ApiError::Rejected));
        }
        let response = self.record_provider_observation(&launch.launch_id, observation)?;
        let stored = self
            .store
            .get(&launch.launch_id)?
            .ok_or(AdapterError::Store(StoreError::Missing))?;
        self.ensure_provider_policy(
            &launch.launch_id,
            &launch.provider,
            &stored,
            &response.provider_resource_id,
        )?;
        Ok(EnsureWorkerResponse {
            provider_resource_id: response.provider_resource_id,
            created: false,
        })
    }

    fn record_provider_observation(
        &self,
        launch_id: &LaunchId,
        observation: ComputeObservation,
    ) -> Result<EnsureWorkerResponse, AdapterError> {
        if matches!(observation.state, ComputeState::Absent) {
            return Err(AdapterError::Provider(ApiError::InvalidResponse));
        }
        self.store
            .record_provider_resource(launch_id, &observation.provider_resource_id)?;
        Ok(EnsureWorkerResponse {
            provider_resource_id: observation.provider_resource_id,
            created: true,
        })
    }

    fn observe_target(
        &self,
        target: &WorkerTarget,
        record: Option<&LaunchRecord>,
    ) -> Result<(Option<ComputeObservation>, Option<ProviderResourceId>), AdapterError> {
        let exact_id = target
            .provider_resource_id
            .clone()
            .or_else(|| record.and_then(|record| record.provider_resource_id.clone()));
        let observation = match (target.provider, exact_id.as_ref()) {
            (VmProvider::AwsEc2, Some(provider_resource_id)) => {
                match self
                    .ec2
                    .describe_instance(&target.region, provider_resource_id)
                {
                    Ok(observation) => Some(observation),
                    Err(ApiError::NotFound) => Some(ComputeObservation {
                        provider_resource_id: provider_resource_id.clone(),
                        state: ComputeState::Absent,
                        exit_code: None,
                        state_reason: None,
                    }),
                    Err(error) => return Err(AdapterError::Provider(error)),
                }
            }
            (VmProvider::DigitalOcean, Some(provider_resource_id)) => {
                match self.digitalocean.describe_droplet(provider_resource_id) {
                    Ok(observation) => Some(observation),
                    Err(ApiError::NotFound) => Some(ComputeObservation {
                        provider_resource_id: provider_resource_id.clone(),
                        state: ComputeState::Absent,
                        exit_code: None,
                        state_reason: None,
                    }),
                    Err(error) => return Err(AdapterError::Provider(error)),
                }
            }
            (VmProvider::AwsEc2, None) => self
                .ec2
                .describe_by_client_token(&target.region, target.launch_id.as_str())
                .map_err(AdapterError::Provider)?,
            (VmProvider::DigitalOcean, None) => self
                .digitalocean
                .find_droplet(
                    &target.region,
                    &provider_name(&target.launch_id),
                    &[
                        MANAGED_PROVIDER_TAG.to_owned(),
                        provider_launch_tag(&target.launch_id),
                    ],
                )
                .map_err(AdapterError::Provider)?,
        };
        let resolved_id = observation
            .as_ref()
            .map(|observation| observation.provider_resource_id.clone());
        Ok((observation, resolved_id))
    }

    fn observe_tailscale_device(
        &self,
        launch_id: &LaunchId,
        record: Option<&LaunchRecord>,
    ) -> Result<Option<TailscaleDevice>, AdapterError> {
        if let Some(device_id) = record.and_then(|record| record.tailscale_device_id.as_deref()) {
            match self.tailscale.get_device(device_id)? {
                Some(device) if is_exact_tailscale_device(&device, launch_id, device_id) => {
                    return Ok(Some(device));
                }
                Some(_) => return Err(AdapterError::TailscaleIdentityChanged),
                None => {}
            }
            let devices = self.tailscale.find_device(
                &self.config.tailscale_tailnet,
                &tailscale_hostname(launch_id),
                MANAGED_TAILSCALE_TAG,
            )?;
            return match unique_device(devices)? {
                None => Ok(None),
                Some(device) if device.id == device_id => Ok(Some(device)),
                Some(_) => Err(AdapterError::TailscaleIdentityChanged),
            };
        }
        let devices = self.tailscale.find_device(
            &self.config.tailscale_tailnet,
            &tailscale_hostname(launch_id),
            MANAGED_TAILSCALE_TAG,
        )?;
        let Some(device) = unique_device(devices)? else {
            return Ok(None);
        };
        self.store.record_tailscale_device(launch_id, &device.id)?;
        Ok(Some(device))
    }

    fn probe_service(
        &self,
        launch_id: &LaunchId,
        device: &TailscaleDevice,
        service: Option<&ServiceSpec>,
    ) -> Option<ServiceEndpoint> {
        let service = service?;
        let host = preferred_tailnet_address(&device.addresses)?.to_owned();
        let probe_timeout = match service {
            ServiceSpec::Tcp {
                deadline_seconds, ..
            }
            | ServiceSpec::Http {
                deadline_seconds, ..
            } => std::time::Duration::from_secs(u64::from((*deadline_seconds).min(30))),
        };
        let ready = match service {
            ServiceSpec::Tcp { port, .. } => {
                let address = format_socket_address(&host, *port)
                    .parse::<SocketAddr>()
                    .ok()?;
                std::net::TcpStream::connect_timeout(&address, probe_timeout).is_ok()
            }
            ServiceSpec::Http {
                port,
                path,
                expected_status,
                ..
            } => {
                let url = format_http_url(&host, *port, path);
                reqwest::blocking::Client::builder()
                    .timeout(probe_timeout)
                    .build()
                    .ok()
                    .and_then(|client| client.get(url).send().ok())
                    .is_some_and(|response| response.status().as_u16() == *expected_status)
            }
        };
        if !ready {
            return None;
        }
        let (protocol, port) = match service {
            ServiceSpec::Tcp { port, .. } => (ServiceProtocol::Tcp, *port),
            ServiceSpec::Http { port, .. } => (ServiceProtocol::Http, *port),
        };
        Some(ServiceEndpoint {
            protocol,
            host,
            port,
            overlay_device_id: device.id.clone(),
            launch_id: launch_id.clone(),
            ready_at_unix_seconds: unix_now(),
        })
    }

    fn prove_tailscale_absence(
        &self,
        target: &WorkerTarget,
        record: Option<&LaunchRecord>,
    ) -> Result<Option<String>, AdapterError> {
        let launch_id = LaunchId::new(target.launch_id.as_str())?;
        let recorded_id = record.and_then(|record| record.tailscale_device_id.clone());
        if let Some(device_id) = recorded_id.as_deref()
            && let Some(device) = self.tailscale.get_device(device_id)?
        {
            if !is_exact_tailscale_device(&device, &launch_id, device_id) {
                return Err(AdapterError::TailscaleIdentityChanged);
            }
            return Err(AdapterError::TailscaleStillPresent);
        }
        let devices = self.tailscale.find_device(
            &self.config.tailscale_tailnet,
            &tailscale_hostname(&launch_id),
            MANAGED_TAILSCALE_TAG,
        )?;
        let device = unique_device(devices)?;
        match (recorded_id, device) {
            (Some(recorded_id), None) => Ok(Some(recorded_id)),
            (Some(_), Some(_)) => Err(AdapterError::TailscaleStillPresent),
            (None, None) => Ok(None),
            (None, Some(device)) => {
                if record.is_some() {
                    self.store
                        .record_tailscale_device(&target.launch_id, &device.id)?;
                }
                Err(AdapterError::TailscaleStillPresent)
            }
        }
    }

    fn resolve_tailscale_for_record(
        &self,
        record: &LaunchRecord,
    ) -> Result<Option<String>, AdapterError> {
        let launch_id = LaunchId::new(record.launch_id.clone())?;
        if let Some(device_id) = &record.tailscale_device_id {
            return match self.tailscale.get_device(device_id)? {
                Some(device) if is_exact_tailscale_device(&device, &launch_id, device_id) => {
                    Ok(Some(device_id.clone()))
                }
                Some(_) => Err(AdapterError::TailscaleIdentityChanged),
                None => Ok(Some(device_id.clone())),
            };
        }
        let devices = self.tailscale.find_device(
            &self.config.tailscale_tailnet,
            &tailscale_hostname(&launch_id),
            MANAGED_TAILSCALE_TAG,
        )?;
        let Some(device) = unique_device(devices)? else {
            return Ok(None);
        };
        self.store.record_tailscale_device(&launch_id, &device.id)?;
        Ok(Some(device.id))
    }
}

fn unique_device(devices: Vec<TailscaleDevice>) -> Result<Option<TailscaleDevice>, AdapterError> {
    match devices.as_slice() {
        [] => Ok(None),
        [device] => Ok(Some(device.clone())),
        _ => Err(AdapterError::AmbiguousTailscaleDevice),
    }
}

fn is_exact_tailscale_device(
    device: &TailscaleDevice,
    launch_id: &LaunchId,
    expected_id: &str,
) -> bool {
    device.id == expected_id
        && device.hostname == tailscale_hostname(launch_id)
        && device.tags.iter().any(|tag| tag == MANAGED_TAILSCALE_TAG)
}

fn format_socket_address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn format_http_url(host: &str, port: u16, path: &str) -> String {
    if host.contains(':') {
        format!("http://[{host}]:{port}{path}")
    } else {
        format!("http://{host}:{port}{path}")
    }
}

fn is_tailnet_address(address: &std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(address) => {
            let octets = address.octets();
            (octets[0] == 100) && (64..=127).contains(&octets[1])
        }
        std::net::IpAddr::V6(address) => {
            let segments = address.segments();
            segments[0] == 0xfd7a && segments[1] == 0x115c && segments[2] == 0xa1e0
        }
    }
}

fn preferred_tailnet_address(addresses: &[String]) -> Option<&str> {
    addresses
        .iter()
        .filter_map(|address| {
            address
                .parse::<std::net::IpAddr>()
                .ok()
                .filter(is_tailnet_address)
                .map(|parsed| (address.as_str(), parsed))
        })
        .min_by_key(|(_, address)| u8::from(address.is_ipv4()))
        .map(|(address, _)| address)
}

fn validate_target_record(
    target: &WorkerTarget,
    record: Option<&LaunchRecord>,
) -> Result<(), AdapterError> {
    if let Some(record) = record {
        if record.provider != target.provider || record.region != target.region {
            return Err(AdapterError::Conflict);
        }
        if let (Some(expected), Some(actual)) = (
            record.provider_resource_id.as_ref(),
            target.provider_resource_id.as_ref(),
        ) && expected != actual
        {
            return Err(AdapterError::Conflict);
        }
    }
    Ok(())
}

fn provider_tags(launch: &WorkerLaunchRequest) -> BTreeMap<String, String> {
    let mut tags = launch.tags.clone();
    tags.insert(MANAGED_PROVIDER_TAG.to_owned(), "true".to_owned());
    tags.insert(
        "cloudeck-launch-id".to_owned(),
        launch.launch_id.as_str().to_owned(),
    );
    tags.insert(
        "cloudeck-launch-tag".to_owned(),
        provider_launch_tag(&launch.launch_id),
    );
    tags.insert("Name".to_owned(), provider_name(&launch.launch_id));
    tags
}

fn provider_tag_list(launch: &WorkerLaunchRequest) -> Vec<String> {
    let mut tags = vec![
        MANAGED_PROVIDER_TAG.to_owned(),
        provider_launch_tag(&launch.launch_id),
    ];
    tags.extend(
        launch
            .tags
            .iter()
            .map(|(key, value)| format!("{key}:{value}")),
    );
    tags.sort();
    tags.dedup();
    tags
}

fn digitalocean_firewall(provider: &crate::domain::VmProviderProfile) -> Option<&str> {
    match provider {
        crate::domain::VmProviderProfile::DigitalOcean { firewall, .. } => Some(firewall),
        crate::domain::VmProviderProfile::AwsEc2 { .. } => None,
    }
}

fn ec2_launch_candidates(
    instance_type: &str,
    spot: Option<&crate::domain::SpotConfig>,
) -> Vec<(Ec2Market, String)> {
    let Some(spot) = spot else {
        return vec![(Ec2Market::OnDemand, instance_type.to_owned())];
    };
    let mut candidates = vec![(Ec2Market::Spot, instance_type.to_owned())];
    candidates.extend(
        spot.additional_instance_types
            .iter()
            .cloned()
            .map(|candidate| (Ec2Market::Spot, candidate)),
    );
    if matches!(spot.fallback, SpotFallback::OnDemand) {
        candidates.push((Ec2Market::OnDemand, instance_type.to_owned()));
    }
    candidates
}

fn interruption_from_observation(
    state: WorkerState,
    state_reason: Option<ComputeStateReason>,
) -> Option<WorkerInterruption> {
    matches!(
        (state, state_reason),
        (
            WorkerState::Absent,
            Some(ComputeStateReason::SpotInterruption)
        )
    )
    .then_some(WorkerInterruption::CapacityReclaimed)
}

fn map_worker_state(state: ComputeState) -> WorkerState {
    match state {
        ComputeState::Active => WorkerState::Active,
        ComputeState::Exited => WorkerState::Exited,
        ComputeState::Absent => WorkerState::Absent,
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs().min(i64::MAX as u64) as i64)
}

#[derive(Serialize)]
struct AbsenceEvidence<'a> {
    launch_id: &'a str,
    provider: &'a str,
    provider_resource_id: Option<&'a str>,
    tailscale_device_id: Option<&'a str>,
    compute_absent: bool,
    tailscale_absent: bool,
}

/// Adapter errors with categories suitable for the CloudDeck lifecycle owner.
#[derive(Debug, Error)]
pub enum AdapterError {
    /// The request or adapter settings are invalid.
    #[error("adapter configuration or request is invalid")]
    InvalidConfiguration,
    /// The request violates a typed domain invariant.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// The same launch UUID was used with different immutable content.
    #[error("launch identity conflicts with durable state")]
    Conflict,
    /// The configured managed-device budget is exhausted.
    #[error("managed-device budget of {budget} is exhausted")]
    BudgetExceeded {
        /// Configured budget.
        budget: u32,
    },
    /// A provider create may have crossed acceptance and cannot be safely repeated.
    #[error("provider submission is uncertain; reconcile the exact launch identity")]
    SubmissionUncertain,
    /// The exact launch identity was already proved absent.
    #[error("launch identity is already absent")]
    AlreadyAbsent,
    /// An exact compute resource is still present.
    #[error("exact compute resource is still present")]
    StillPresent,
    /// An exact Tailscale device is still present.
    #[error("exact Tailscale device is still present")]
    TailscaleStillPresent,
    /// A recorded Tailscale identity no longer matches its launch binding.
    #[error("recorded Tailscale identity changed")]
    TailscaleIdentityChanged,
    /// More than one managed device matched an exact deterministic identity.
    #[error("more than one Tailscale device matched the exact launch identity")]
    AmbiguousTailscaleDevice,
    /// A provider boundary returned a categorized error.
    #[error(transparent)]
    Provider(#[from] ApiError),
    /// Durable state could not be read or written.
    #[error(transparent)]
    Store(StoreError),
}

impl From<StoreError> for AdapterError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Conflict => Self::Conflict,
            StoreError::BudgetExceeded { budget } => Self::BudgetExceeded { budget },
            other => Self::Store(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, VecDeque},
        sync::{Arc, Mutex},
    };

    use super::{AdapterConfig, AdapterError, VmProviderAdapter, preferred_tailnet_address};
    use crate::{
        api::{
            ApiError, DigitalOceanApi, DigitalOceanLaunchRequest, Ec2Api, Ec2LaunchAcceptance,
            Ec2LaunchRequest, Ec2Market, TailscaleApi,
        },
        domain::{
            AuthKeyRequest, ComputeObservation, ComputeState, ComputeStateReason,
            EnsureWorkerRequest, EphemeralAuthKey, InspectWorkerRequest, LaunchId,
            MANAGED_TAILSCALE_TAG, ProveAbsenceRequest, ProviderResourceId, SpotConfig,
            SpotFallback, TAILSCALE_AUTH_KEY_MARKER, TailscaleDevice, VmProvider,
            VmProviderProfile, WorkerInterruption, WorkerLaunchRequest, WorkerState, WorkerTarget,
            tailscale_hostname,
        },
        store::{LaunchState, SqliteStateStore, StateStore},
    };

    const LAUNCH: &str = "01912345-6789-7abc-8def-0123456789ab";
    const REGION: &str = "us-east-1";

    #[derive(Default)]
    struct FakeEc2 {
        /// Accepted instances keyed by the client token that created them.
        resources: Mutex<BTreeMap<String, ComputeObservation>>,
        run_calls: Mutex<Vec<Ec2LaunchRequest>>,
        run_errors: Mutex<VecDeque<ApiError>>,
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
            let attempt = {
                let mut calls = self.run_calls.lock().unwrap();
                calls.push(request.clone());
                calls.len()
            };
            if let Some(error) = self.run_errors.lock().unwrap().pop_front() {
                return Err(error);
            }
            let observation = ComputeObservation {
                provider_resource_id: ProviderResourceId::new(format!("i-{attempt}")).unwrap(),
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
                    .then(|| format!("sir-{attempt}")),
            })
        }

        fn describe_instance(
            &self,
            _region: &str,
            provider_resource_id: &ProviderResourceId,
        ) -> Result<ComputeObservation, ApiError> {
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
            self.resources
                .lock()
                .unwrap()
                .retain(|_, observation| observation.provider_resource_id != *provider_resource_id);
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeTailscale {
        auth_key_calls: Mutex<u32>,
        devices: Mutex<Vec<TailscaleDevice>>,
    }

    impl TailscaleApi for Arc<FakeTailscale> {
        fn count_managed_devices(&self, _tailnet: &str, tag: &str) -> Result<u32, ApiError> {
            let managed = self
                .devices
                .lock()
                .unwrap()
                .iter()
                .filter(|device| device.tags.iter().any(|candidate| candidate == tag))
                .count();
            Ok(u32::try_from(managed).unwrap_or(u32::MAX))
        }

        fn create_auth_key(&self, _request: &AuthKeyRequest) -> Result<EphemeralAuthKey, ApiError> {
            *self.auth_key_calls.lock().unwrap() += 1;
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
            self.devices
                .lock()
                .unwrap()
                .retain(|device| device.id != device_id);
            Ok(())
        }
    }

    /// The EC2 path never crosses the DigitalOcean boundary, so any call is a defect
    struct UnusedDigitalOcean;

    impl DigitalOceanApi for UnusedDigitalOcean {
        fn find_droplet(
            &self,
            _region: &str,
            _name: &str,
            _tags: &[String],
        ) -> Result<Option<ComputeObservation>, ApiError> {
            unreachable!("these tests never take the DigitalOcean path")
        }

        fn create_droplet(
            &self,
            _request: &DigitalOceanLaunchRequest,
        ) -> Result<ComputeObservation, ApiError> {
            unreachable!("these tests never take the DigitalOcean path")
        }

        fn ensure_firewall(
            &self,
            _firewall_id: &str,
            _provider_resource_id: &ProviderResourceId,
        ) -> Result<(), ApiError> {
            unreachable!("these tests never take the DigitalOcean path")
        }

        fn describe_droplet(
            &self,
            _provider_resource_id: &ProviderResourceId,
        ) -> Result<ComputeObservation, ApiError> {
            unreachable!("these tests never take the DigitalOcean path")
        }

        fn delete_droplet(
            &self,
            _provider_resource_id: &ProviderResourceId,
        ) -> Result<(), ApiError> {
            unreachable!("these tests never take the DigitalOcean path")
        }
    }

    struct TestAdapter {
        adapter: VmProviderAdapter<
            SqliteStateStore,
            Arc<FakeEc2>,
            UnusedDigitalOcean,
            Arc<FakeTailscale>,
        >,
        ec2: Arc<FakeEc2>,
        tailscale: Arc<FakeTailscale>,
    }

    fn test_adapter() -> TestAdapter {
        let ec2 = Arc::new(FakeEc2::default());
        let tailscale = Arc::new(FakeTailscale::default());
        let adapter = VmProviderAdapter::new(
            SqliteStateStore::in_memory(4).unwrap(),
            ec2.clone(),
            UnusedDigitalOcean,
            tailscale.clone(),
            AdapterConfig {
                tailscale_tailnet: "example.ts.net".to_owned(),
                tailscale_auth_key_expiry_seconds: 600,
            },
        )
        .unwrap();
        TestAdapter {
            adapter,
            ec2,
            tailscale,
        }
    }

    fn ec2_profile(spot: Option<SpotConfig>) -> VmProviderProfile {
        VmProviderProfile::AwsEc2 {
            region: REGION.to_owned(),
            subnet: "subnet-1".to_owned(),
            security_groups: vec!["sg-1".to_owned()],
            instance_type: "t3.small".to_owned(),
            ami: "ami-1".to_owned(),
            instance_profile: "worker-profile".to_owned(),
            spot,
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

    fn target(provider_resource_id: &ProviderResourceId) -> WorkerTarget {
        WorkerTarget {
            launch_id: LaunchId::new(LAUNCH).unwrap(),
            provider: VmProvider::AwsEc2,
            region: REGION.to_owned(),
            provider_resource_id: Some(provider_resource_id.clone()),
        }
    }

    fn managed_device(id: &str) -> TailscaleDevice {
        TailscaleDevice::new(
            id,
            tailscale_hostname(&LaunchId::new(LAUNCH).unwrap()),
            vec![MANAGED_TAILSCALE_TAG.to_owned()],
        )
        .unwrap()
    }

    #[test]
    fn service_probe_prefers_tailscale_ipv6_for_portable_workloads() {
        let addresses = vec!["100.64.0.8".to_owned(), "fd7a:115c:a1e0::8".to_owned()];

        assert_eq!(
            preferred_tailnet_address(&addresses),
            Some("fd7a:115c:a1e0::8")
        );
    }

    #[test]
    fn replayed_ensure_returns_the_same_worker_without_another_launch() {
        let TestAdapter {
            adapter,
            ec2,
            tailscale,
        } = test_adapter();
        let request = launch(ec2_profile(None));

        let first = adapter.ensure_worker(&request).unwrap();
        let second = adapter.ensure_worker(&request).unwrap();

        assert!(first.created);
        assert!(!second.created);
        assert_eq!(first.provider_resource_id, second.provider_resource_id);
        assert_eq!(ec2.run_calls.lock().unwrap().len(), 1);
        assert_eq!(*tailscale.auth_key_calls.lock().unwrap(), 1);
    }

    #[test]
    fn recovery_adopts_an_uncertain_submission_instead_of_launching_a_second_worker() {
        let TestAdapter {
            adapter,
            ec2,
            tailscale,
        } = test_adapter();
        ec2.run_errors
            .lock()
            .unwrap()
            .push_back(ApiError::Ambiguous);
        let request = launch(ec2_profile(None));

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

        // while the outcome stays unknown the fence holds, so no second instance is created
        assert!(matches!(
            adapter.ensure_worker(&request),
            Err(AdapterError::SubmissionUncertain)
        ));
        assert_eq!(ec2.run_calls.lock().unwrap().len(), 1);

        // the uncertain call had in fact crossed the create boundary
        ec2.resources.lock().unwrap().insert(
            LAUNCH.to_owned(),
            ComputeObservation {
                provider_resource_id: ProviderResourceId::new("i-submitted").unwrap(),
                state: ComputeState::Active,
                exit_code: None,
                state_reason: None,
            },
        );
        let recovered = adapter.ensure_worker(&request).unwrap();

        assert!(!recovered.created);
        assert_eq!(recovered.provider_resource_id.as_str(), "i-submitted");
        assert_eq!(ec2.run_calls.lock().unwrap().len(), 1);
        assert_eq!(*tailscale.auth_key_calls.lock().unwrap(), 1);
    }

    #[test]
    fn absence_needs_compute_and_tailscale_confirmation_and_rejects_duplicate_devices() {
        let TestAdapter {
            adapter,
            ec2,
            tailscale,
        } = test_adapter();
        let request = launch(ec2_profile(None));
        let ensured = adapter.ensure_worker(&request).unwrap();
        let target = target(&ensured.provider_resource_id);
        tailscale
            .devices
            .lock()
            .unwrap()
            .push(managed_device("device-exact"));

        assert!(matches!(
            adapter.prove_absence(&ProveAbsenceRequest {
                target: target.clone()
            }),
            Err(AdapterError::StillPresent)
        ));

        ec2.resources.lock().unwrap().clear();
        tailscale
            .devices
            .lock()
            .unwrap()
            .push(managed_device("device-duplicate"));
        assert!(matches!(
            adapter.prove_absence(&ProveAbsenceRequest {
                target: target.clone()
            }),
            Err(AdapterError::AmbiguousTailscaleDevice)
        ));

        tailscale
            .devices
            .lock()
            .unwrap()
            .retain(|device| device.id == "device-exact");
        assert!(matches!(
            adapter.prove_absence(&ProveAbsenceRequest {
                target: target.clone()
            }),
            Err(AdapterError::TailscaleStillPresent)
        ));

        tailscale.devices.lock().unwrap().clear();
        let proof = adapter
            .prove_absence(&ProveAbsenceRequest { target })
            .unwrap()
            .proof;

        assert_eq!(proof.launch_id.as_str(), LAUNCH);
        assert_eq!(proof.tailscale_device_id.as_deref(), Some("device-exact"));
        assert_eq!(
            adapter
                .store()
                .get(&request.launch.launch_id)
                .unwrap()
                .unwrap()
                .state,
            LaunchState::Absent
        );
    }

    #[test]
    fn a_reclaimed_spot_instance_inspects_as_absent_with_a_capacity_interruption() {
        let TestAdapter { adapter, ec2, .. } = test_adapter();
        let request = launch(ec2_profile(Some(SpotConfig {
            additional_instance_types: Vec::new(),
            fallback: SpotFallback::SpotOnly,
        })));
        let ensured = adapter.ensure_worker(&request).unwrap();
        let inspect = InspectWorkerRequest {
            target: target(&ensured.provider_resource_id),
        };
        set_observation(
            &ec2,
            ComputeState::Absent,
            Some(ComputeStateReason::SpotInterruption),
        );

        let reclaimed = adapter.inspect_worker_with_service(&inspect, None).unwrap();

        assert_eq!(reclaimed.state, WorkerState::Absent);
        assert_eq!(
            reclaimed.interruption,
            Some(WorkerInterruption::CapacityReclaimed)
        );

        // an absence without a spot reason is an ordinary disappearance
        set_observation(&ec2, ComputeState::Absent, None);
        let vanished = adapter.inspect_worker_with_service(&inspect, None).unwrap();

        assert_eq!(vanished.state, WorkerState::Absent);
        assert_eq!(vanished.interruption, None);
    }

    fn set_observation(ec2: &FakeEc2, state: ComputeState, reason: Option<ComputeStateReason>) {
        let mut resources = ec2.resources.lock().unwrap();
        let observation = resources.get_mut(LAUNCH).unwrap();
        observation.state = state;
        observation.state_reason = reason;
    }
}
