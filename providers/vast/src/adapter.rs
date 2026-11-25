//! Idempotent Vast.ai worker lifecycle with a durable submission fence.

use std::{
    collections::BTreeMap,
    sync::Mutex,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cloudeck_core::{
    AbsenceProof, EnsureWorkerRequest, EnsureWorkerResponse, InspectWorkerRequest,
    InspectWorkerResponse, LaunchId, ManagedProvider, NetworkPolicy, ProveAbsenceRequest,
    ProveAbsenceResponse, ProviderResourceId, ProviderWorkerState, SecretBindingName, Sha256Digest,
    TerminateWorkerRequest, TerminateWorkerResponse, VastAiProviderProfile, WorkerProfile,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::{
    api::{
        ApiError, CreateInstanceRequest, InstanceId, InstanceObservation, MAX_OFFER_CANDIDATES,
        OfferQuery, VastApi,
    },
    secrets::SecretSource,
    store::{ExpiredLaunch, LaunchRecord, LaunchState, Reservation, StateStore, StoreError},
};

/// Environment variables the adapter owns; a secret binding cannot take them.
const RESERVED_ENVIRONMENT_NAMES: [&str; 4] = [
    "CLOUDECK_BOOTSTRAP_URL",
    "CLOUDECK_BOOTSTRAP_TOKEN",
    "CLOUDECK_WORK_QUEUE_ID",
    "CLOUDECK_WORKER_ID",
];

/// How long a fenced creation may stay invisible to the label listing.
///
/// A `PUT` whose result was uncertain can have produced a contract that the
/// listing index has not caught up with. Proving absence inside that window
/// would commit a terminal state for an instance that is about to appear, and
/// nothing would ever destroy it, so absence waits out the window instead.
const SUBMISSION_VISIBILITY_GRACE_SECONDS: i64 = 120;

/// Maximum launches one reaper pass handles, so a backlog cannot hold the
/// operation lock against live requests.
const REAP_BATCH: u32 = 16;

/// Non-secret adapter settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterConfig {
    /// Offers one search returns, and ask ids one launch may try.
    pub offer_candidates: u8,
    /// Spacing between candidate creations for one launch.
    pub candidate_interval: Duration,
}

/// Vast.ai lifecycle adapter with one durable state owner.
pub struct VastProviderAdapter<S, A> {
    store: S,
    api: A,
    secrets: Box<dyn SecretSource>,
    config: AdapterConfig,
    operation_lock: Mutex<()>,
}

impl<S, A> VastProviderAdapter<S, A>
where
    S: StateStore,
    A: VastApi,
{
    /// Binds the durable store, the Vast.ai boundary, and the secret source.
    ///
    /// `config.offer_candidates` bounds one offer search and the number of ask
    /// ids the adapter may try for one launch. `config.candidate_interval`
    /// spaces those creation calls, because Vast.ai throttles per endpoint and
    /// identity.
    pub fn new(
        store: S,
        api: A,
        secrets: Box<dyn SecretSource>,
        config: AdapterConfig,
    ) -> Result<Self, AdapterError> {
        if config.offer_candidates == 0 || config.offer_candidates > MAX_OFFER_CANDIDATES {
            return Err(AdapterError::InvalidConfiguration);
        }
        Ok(Self {
            store,
            api,
            secrets,
            config,
            operation_lock: Mutex::new(()),
        })
    }

    /// Ensures one exact worker, fencing the request before any Vast.ai call.
    pub fn ensure_worker(
        &self,
        request: &EnsureWorkerRequest,
    ) -> Result<EnsureWorkerResponse, AdapterError> {
        let _operation_guard = self.lock()?;
        let profile = vast_profile(&request.profile)?;
        let launch_id = &request.bootstrap_claims.launch_id;
        let label = launch_label(launch_id);
        // secrets resolve before the reservation so a missing binding can never
        // consume a launch identity or reach Vast.ai
        let create = create_request(request, profile, &label, self.secrets.as_ref())?;
        let digest = request_digest(request)?;
        let now = unix_now();

        match self.store.reserve(
            launch_id,
            &digest,
            &label,
            now,
            request.profile.timeout_seconds.get(),
        )? {
            // proved absence is terminal, so it is answered before the
            // recorded instance identity of the launch that is now gone
            Reservation::Existing(record) if record.state == LaunchState::Absent => {
                return Err(AdapterError::AlreadyAbsent);
            }
            Reservation::Existing(record) => {
                if let Some(instance_id) = record.instance_id {
                    return Ok(EnsureWorkerResponse {
                        provider_resource_id: resource_id(instance_id)?,
                        created: false,
                    });
                }
                match record.state {
                    LaunchState::Submitted => {
                        return self.recover_submitted(launch_id, &label);
                    }
                    LaunchState::Accepted | LaunchState::Absent => {
                        return Err(AdapterError::Store(StoreError::Corrupt));
                    }
                    LaunchState::Reserved => {}
                }
            }
            Reservation::New(_) => {}
        }

        let offers = self
            .api
            .search_offers(&offer_query(
                &request.profile,
                profile,
                self.config.offer_candidates,
            )?)
            .map_err(AdapterError::Provider)?;
        if offers.is_empty() {
            self.store.reset_submission(launch_id)?;
            return Err(AdapterError::CapacityUnavailable);
        }

        self.store.mark_submitted(launch_id, now)?;
        for (attempt, offer) in offers.into_iter().enumerate() {
            if attempt > 0 && !self.config.candidate_interval.is_zero() {
                thread::sleep(self.config.candidate_interval);
            }
            match self.api.create_instance(offer, &create) {
                Ok(instance_id) => {
                    self.store
                        .record_instance(launch_id, instance_id, unix_now())?;
                    return Ok(EnsureWorkerResponse {
                        provider_resource_id: resource_id(instance_id)?,
                        created: true,
                    });
                }
                // the ask was taken between the search and the creation, so the
                // fence stays raised and the next candidate is tried
                Err(ApiError::OfferUnavailable) => {}
                // the contract may exist; a second creation would produce a
                // second worker for the same bootstrap token
                Err(error) if error.is_uncertain() => {
                    return Err(AdapterError::SubmissionUncertain);
                }
                Err(error) => {
                    self.store.reset_submission(launch_id)?;
                    return Err(AdapterError::Provider(error));
                }
            }
        }
        self.store.reset_submission(launch_id)?;
        Err(AdapterError::CapacityUnavailable)
    }

    /// Makes one non-blocking observation and never mutates Vast.ai.
    pub fn inspect_worker(
        &self,
        request: &InspectWorkerRequest,
    ) -> Result<InspectWorkerResponse, AdapterError> {
        let _operation_guard = self.lock()?;
        vast_profile(&request.profile)?;
        // Vast.ai instances expose no provider-private service endpoint
        if request.service.is_some() {
            return Err(AdapterError::InvalidConfiguration);
        }
        let record = self.store.get(&request.target.launch_id)?;
        let target_id = target_instance_id(&request.target.provider_resource_id, record.as_ref())?;

        if let Some(instance_id) = target_id {
            let observation = self
                .api
                .show_instance(instance_id)
                .map_err(AdapterError::Provider)?;
            let state = observation.map_or(ProviderWorkerState::Absent, |observation| {
                worker_state(&observation)
            });
            return Ok(inspect_response(Some(resource_id(instance_id)?), state));
        }

        let label = launch_label(&request.target.launch_id);
        match self.find_one(&label)? {
            LabelMatch::None => Ok(inspect_response(None, ProviderWorkerState::Absent)),
            LabelMatch::One(observation) => {
                // adopting the identity here is a local write only: it lets the
                // reaper destroy an instance whose creation result was uncertain
                if record.is_some_and(|record| record.state == LaunchState::Submitted) {
                    self.store.record_instance(
                        &request.target.launch_id,
                        observation.id,
                        unix_now(),
                    )?;
                }
                Ok(inspect_response(
                    Some(resource_id(observation.id)?),
                    worker_state(&observation),
                ))
            }
            LabelMatch::Many => Err(AdapterError::Conflict),
        }
    }

    /// Requests destruction of one exact instance.
    pub fn terminate_worker(
        &self,
        request: &TerminateWorkerRequest,
    ) -> Result<TerminateWorkerResponse, AdapterError> {
        let _operation_guard = self.lock()?;
        let instance_id = instance_id(&request.provider_resource_id)?;
        self.destroy(instance_id).map_err(AdapterError::Provider)?;
        Ok(TerminateWorkerResponse {
            provider_resource_id: request.provider_resource_id.clone(),
            acknowledged: true,
        })
    }

    /// Proves that the exact launch owns no Vast.ai instance.
    pub fn prove_absence(
        &self,
        request: &ProveAbsenceRequest,
    ) -> Result<ProveAbsenceResponse, AdapterError> {
        let _operation_guard = self.lock()?;
        vast_profile(&request.profile)?;
        let launch_id = &request.target.launch_id;
        let label = launch_label(launch_id);
        let now = unix_now();
        let record = self.store.get(launch_id)?;
        let observed_id =
            target_instance_id(&request.target.provider_resource_id, record.as_ref())?;

        match observed_id {
            Some(observed_id) => {
                if self
                    .api
                    .show_instance(observed_id)
                    .map_err(AdapterError::Provider)?
                    .is_some()
                {
                    return Err(AdapterError::StillPresent);
                }
            }
            None => {
                if !matches!(self.find_one(&label)?, LabelMatch::None) {
                    return Err(AdapterError::StillPresent);
                }
                if within_submission_grace(record.as_ref(), now) {
                    return Err(AdapterError::SubmissionUncertain);
                }
            }
        }

        let evidence = AbsenceEvidence {
            launch_id: launch_id.as_str(),
            instance_id: observed_id.map(InstanceId::get),
            label: &label,
            observed: "absent",
        };
        let proof = AbsenceProof {
            launch_id: launch_id.clone(),
            provider_resource_id: observed_id.map(resource_id).transpose()?,
            observed_at_unix_seconds: now,
            evidence_digest: canonical_digest(&evidence)?,
        };
        if record.is_some() {
            self.store.mark_absent(launch_id)?;
        }
        Ok(ProveAbsenceResponse { proof })
    }

    /// Destroys launches that outlived the profile timeout.
    ///
    /// Vast.ai has no creation-time lifetime field, so this pass is the only
    /// enforcement of `timeout_seconds`. It covers a launch whose creation was
    /// uncertain as well as an accepted one, and it never commits absence: only
    /// `prove_absence` may do that.
    pub fn reap_expired(&self, now: i64) -> Result<u32, AdapterError> {
        let _operation_guard = self.lock()?;
        let expired = self.store.expired(now, REAP_BATCH)?;
        let mut reaped = 0;
        let mut first_error = None;
        for launch in expired {
            // one failing launch never stops the pass; it stays unreaped and the
            // next pass retries it
            let outcome = self.destroy_launch(&launch).and_then(|()| {
                self.store
                    .mark_reaped(&launch.launch_id, now)
                    .map_err(Into::into)
            });
            match outcome {
                Ok(()) => reaped += 1,
                Err(error) => first_error = first_error.or(Some(error)),
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(reaped),
        }
    }

    /// Returns the durable store, for tests and embedding.
    pub fn store(&self) -> &S {
        &self.store
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, ()>, AdapterError> {
        self.operation_lock
            .lock()
            .map_err(|_| AdapterError::Store(StoreError::Poisoned))
    }

    /// Adopts an instance created by a submission whose result was uncertain.
    ///
    /// Recovery is observation-only: the exact label is the sole identity, and
    /// no second instance is ever submitted while the first result is unknown.
    fn recover_submitted(
        &self,
        launch_id: &LaunchId,
        label: &str,
    ) -> Result<EnsureWorkerResponse, AdapterError> {
        match self.find_one(label)? {
            LabelMatch::None => Err(AdapterError::SubmissionUncertain),
            LabelMatch::One(observation) => {
                self.store
                    .record_instance(launch_id, observation.id, unix_now())?;
                Ok(EnsureWorkerResponse {
                    provider_resource_id: resource_id(observation.id)?,
                    created: false,
                })
            }
            LabelMatch::Many => Err(AdapterError::Conflict),
        }
    }

    /// Destroys everything one expired launch may own and proves it is gone
    fn destroy_launch(&self, launch: &ExpiredLaunch) -> Result<(), AdapterError> {
        if let Some(instance_id) = launch.instance_id {
            self.destroy(instance_id).map_err(AdapterError::Provider)?;
            if self
                .api
                .show_instance(instance_id)
                .map_err(AdapterError::Provider)?
                .is_some()
            {
                return Err(AdapterError::StillPresent);
            }
            return Ok(());
        }
        // the launch was fenced but never recorded an identity, so the label is
        // the only handle on whatever the uncertain creation left behind
        for observation in self.labelled(&launch.label)? {
            self.destroy(observation.id)
                .map_err(AdapterError::Provider)?;
        }
        if self.labelled(&launch.label)?.is_empty() {
            Ok(())
        } else {
            Err(AdapterError::StillPresent)
        }
    }

    /// Destroys one instance, treating an already absent one as done.
    fn destroy(&self, instance_id: InstanceId) -> Result<(), ApiError> {
        match self.api.destroy_instance(instance_id) {
            Ok(()) | Err(ApiError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Lists the instances that carry exactly the requested label.
    ///
    /// The filter is reapplied locally: a listing that silently ignored or
    /// widened `select_filters` must never make a foreign instance look like
    /// this launch, because the adapter would then adopt, terminate, or reap it.
    fn labelled(&self, label: &str) -> Result<Vec<InstanceObservation>, AdapterError> {
        let found = self
            .api
            .find_by_label(label)
            .map_err(AdapterError::Provider)?;
        Ok(found
            .into_iter()
            .filter(|observation| observation.label.as_deref() == Some(label))
            .collect())
    }

    fn find_one(&self, label: &str) -> Result<LabelMatch, AdapterError> {
        let mut found = self.labelled(label)?;
        match found.len() {
            0 => Ok(LabelMatch::None),
            1 => Ok(LabelMatch::One(found.remove(0))),
            _ => Ok(LabelMatch::Many),
        }
    }
}

enum LabelMatch {
    None,
    One(InstanceObservation),
    Many,
}

#[derive(Serialize)]
struct AbsenceEvidence<'a> {
    launch_id: &'a str,
    instance_id: Option<u64>,
    label: &'a str,
    observed: &'a str,
}

/// Builds the deterministic Vast.ai label for one launch identity.
#[must_use]
pub fn launch_label(launch_id: &LaunchId) -> String {
    format!("cloudeck-{launch_id}")
}

/// Resolves the instance identity a request targets.
///
/// A caller-supplied identity that disagrees with the durable one means the
/// caller is describing a different launch, which no provider call can repair.
fn target_instance_id(
    provider_resource_id: &Option<ProviderResourceId>,
    record: Option<&LaunchRecord>,
) -> Result<Option<InstanceId>, AdapterError> {
    let stored = record.and_then(|record| record.instance_id);
    let Some(provider_resource_id) = provider_resource_id else {
        return Ok(stored);
    };
    let requested = instance_id(provider_resource_id)?;
    if stored.is_some_and(|stored| stored != requested) {
        return Err(AdapterError::Conflict);
    }
    Ok(Some(requested))
}

/// Returns whether a fenced creation may still be invisible to the listing.
fn within_submission_grace(record: Option<&LaunchRecord>, now: i64) -> bool {
    record.is_some_and(|record| {
        record.state == LaunchState::Submitted
            && record
                .submitted_at
                .is_none_or(|at| now.saturating_sub(at) < SUBMISSION_VISIBILITY_GRACE_SECONDS)
    })
}

fn inspect_response(
    provider_resource_id: Option<ProviderResourceId>,
    state: ProviderWorkerState,
) -> InspectWorkerResponse {
    InspectWorkerResponse {
        provider_resource_id,
        state,
        // Vast.ai reports no entrypoint exit code, no private endpoint, and
        // never attributes an on-demand instance loss to reclaimed capacity
        exit_code: None,
        service_endpoint: None,
        interruption: None,
    }
}

fn worker_state(observation: &InstanceObservation) -> ProviderWorkerState {
    if observation.status.is_live() {
        ProviderWorkerState::Active
    } else {
        ProviderWorkerState::Exited
    }
}

fn vast_profile(profile: &WorkerProfile) -> Result<&VastAiProviderProfile, AdapterError> {
    let ManagedProvider::VastAi(vast) = &profile.provider else {
        return Err(AdapterError::InvalidConfiguration);
    };
    // a Vast.ai instance has public egress and no private network
    if profile.network != NetworkPolicy::Egress {
        return Err(AdapterError::InvalidConfiguration);
    }
    profile
        .validate()
        .map_err(|_| AdapterError::InvalidConfiguration)?;
    Ok(vast)
}

fn offer_query(
    profile: &WorkerProfile,
    vast: &VastAiProviderProfile,
    limit: u8,
) -> Result<OfferQuery, AdapterError> {
    let cpu_cores = profile.cpu_millis.get().div_ceil(1_000).max(1);
    Ok(OfferQuery {
        gpu_name: vast.gpu_name.clone(),
        num_gpus: vast.num_gpus.get(),
        min_reliability: f64::from(vast.min_reliability_percent) / 100.0,
        max_dph_total: f64::from(vast.max_hourly_price_cents.get()) / 100.0,
        min_cuda: vast.min_cuda,
        disk_gb: vast.disk_gb.get(),
        min_cpu_ram_mb: mib_to_mb(profile.memory_mib.get()),
        min_cpu_cores: cpu_cores,
        geolocations: vast.geolocations.clone(),
        verified_only: vast.verified_only,
        limit,
    })
}

/// Converts binary megabytes to the decimal megabytes Vast.ai filters on.
///
/// `cpu_ram` is MB and `memory_mib` is MiB, so asking for the raw number would
/// silently accept a host with about five percent less memory than requested.
fn mib_to_mb(memory_mib: u32) -> u32 {
    let bytes = u64::from(memory_mib) * 1_048_576;
    u32::try_from(bytes.div_ceil(1_000_000)).unwrap_or(u32::MAX)
}

fn create_request(
    request: &EnsureWorkerRequest,
    vast: &VastAiProviderProfile,
    label: &str,
    secrets: &dyn SecretSource,
) -> Result<CreateInstanceRequest, AdapterError> {
    let profile = &request.profile;
    let image_login = profile
        .registry_auth_secret
        .as_ref()
        .map(|binding| image_login(binding, &profile.image.repository, secrets))
        .transpose()?;
    let mut env = BTreeMap::new();
    for binding in &profile.allowed_secrets {
        let name = worker_environment_name(binding)?;
        if RESERVED_ENVIRONMENT_NAMES.contains(&name.as_str()) {
            return Err(AdapterError::InvalidConfiguration);
        }
        env.insert(name, resolve_secret(binding, secrets)?);
    }
    env.insert(
        "CLOUDECK_BOOTSTRAP_URL".to_owned(),
        request.bootstrap_url.clone(),
    );
    env.insert(
        "CLOUDECK_BOOTSTRAP_TOKEN".to_owned(),
        request.bootstrap_token.clone(),
    );
    env.insert(
        "CLOUDECK_WORK_QUEUE_ID".to_owned(),
        request.bootstrap_claims.queue_id.as_str().to_owned(),
    );
    env.insert(
        "CLOUDECK_WORKER_ID".to_owned(),
        request.bootstrap_claims.worker_id.as_str().to_owned(),
    );
    Ok(CreateInstanceRequest {
        image: format!(
            "{}@sha256:{}",
            profile.image.repository, profile.image.digest
        ),
        image_login,
        disk_gb: vast.disk_gb.get(),
        label: label.to_owned(),
        args: profile.command.clone(),
        env,
    })
}

/// Renders Vast.ai's create-time registry login for one private repository.
///
/// The exact accepted form is `-u USER -p PASSWORD REGISTRY_HOST`.
fn image_login(
    binding: &SecretBindingName,
    repository: &str,
    secrets: &dyn SecretSource,
) -> Result<String, AdapterError> {
    let value = resolve_secret(binding, secrets)?;
    let (username, password) = value
        .split_once(':')
        .ok_or(AdapterError::InvalidConfiguration)?;
    if !is_argv_safe(username) || !is_argv_safe(password) {
        return Err(AdapterError::InvalidConfiguration);
    }
    Ok(format!(
        "-u {username} -p {password} {}",
        registry_host(repository)
    ))
}

/// Returns whether a credential half survives argv parsing on the Vast.ai host.
///
/// `image_login` is one space-separated string that the host splits and passes
/// to `docker login`, so whitespace and shell metacharacters would change the
/// command rather than the credential.
fn is_argv_safe(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_graphic() && !matches!(byte, b'\'' | b'"' | b'`' | b'\\' | b'$')
        })
}

fn resolve_secret(
    binding: &SecretBindingName,
    secrets: &dyn SecretSource,
) -> Result<String, AdapterError> {
    let lookup = format!("CLOUDECK_SECRET_{}", worker_environment_name(binding)?);
    let value = secrets
        .secret(&lookup)
        .ok_or(AdapterError::InvalidConfiguration)?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(AdapterError::InvalidConfiguration);
    }
    Ok(value)
}

fn worker_environment_name(binding: &SecretBindingName) -> Result<String, AdapterError> {
    let name = binding.as_str();
    if !name
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        || name
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'_'))
    {
        return Err(AdapterError::InvalidConfiguration);
    }
    Ok(name.to_owned())
}

fn registry_host(repository: &str) -> String {
    let first = repository.split('/').next().unwrap_or(repository);
    if first.contains('.') || first.contains(':') || first == "localhost" {
        first.to_owned()
    } else {
        "docker.io".to_owned()
    }
}

/// Digests the exact ensure request, including its one-time bootstrap token.
///
/// Replaying a launch identity with different content is therefore a conflict,
/// while the digest itself discloses nothing.
fn request_digest(request: &EnsureWorkerRequest) -> Result<Sha256Digest, AdapterError> {
    canonical_digest(request)
}

fn canonical_digest<T: Serialize>(value: &T) -> Result<Sha256Digest, AdapterError> {
    let bytes = serde_json::to_vec(value).map_err(|_| AdapterError::InvalidConfiguration)?;
    Ok(Sha256Digest::from_bytes(Sha256::digest(&bytes).into()))
}

fn resource_id(instance_id: InstanceId) -> Result<ProviderResourceId, AdapterError> {
    ProviderResourceId::new(instance_id.to_string())
        .map_err(|_| AdapterError::Store(StoreError::Corrupt))
}

fn instance_id(provider_resource_id: &ProviderResourceId) -> Result<InstanceId, AdapterError> {
    provider_resource_id
        .as_str()
        .parse::<u64>()
        .map(InstanceId::new)
        .map_err(|_| AdapterError::InvalidConfiguration)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Adapter failures that stay distinct from provider and store failures.
#[derive(Debug, Error)]
pub enum AdapterError {
    /// The request does not describe a launchable Vast.ai worker.
    #[error("request is not a valid vast.ai worker configuration")]
    InvalidConfiguration,
    /// One launch identity resolves to more than one Vast.ai instance, or the
    /// caller named an identity the durable state does not agree with.
    #[error("launch identity conflicts with observed provider state")]
    Conflict,
    /// A creation may have been accepted; the caller must retry the same launch.
    #[error("provider creation result is uncertain")]
    SubmissionUncertain,
    /// The exact launch was already proved absent.
    #[error("launch identity was already proved absent")]
    AlreadyAbsent,
    /// The provider still reports the exact resource.
    #[error("provider resource is still present")]
    StillPresent,
    /// No offer matched the profile, or every candidate offer was taken.
    #[error("provider capacity is unavailable")]
    CapacityUnavailable,
    /// The provider call failed.
    #[error("provider call failed")]
    Provider(#[source] ApiError),
    /// Durable state could not be read or written.
    #[error("durable state operation failed")]
    Store(#[from] StoreError),
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        LaunchRecord, LaunchState, SUBMISSION_VISIBILITY_GRACE_SECONDS, SecretSource, is_argv_safe,
        mib_to_mb, registry_host, resolve_secret, within_submission_grace, worker_environment_name,
    };
    use cloudeck_core::SecretBindingName;

    struct MapSecrets(BTreeMap<String, String>);

    impl SecretSource for MapSecrets {
        fn secret(&self, environment_name: &str) -> Option<String> {
            self.0.get(environment_name).cloned()
        }
    }

    fn record(state: LaunchState, submitted_at: Option<i64>) -> LaunchRecord {
        LaunchRecord {
            launch_id: "01912345-6789-7abc-8def-0123456789ab".to_owned(),
            request_digest: "0".repeat(64),
            state,
            instance_id: None,
            label: "cloudeck-a".to_owned(),
            submitted_at,
            accepted_at: None,
            deadline_at: 10_000,
            reaped_at: None,
        }
    }

    #[test]
    fn the_submission_grace_covers_only_a_recently_fenced_launch() {
        let grace = SUBMISSION_VISIBILITY_GRACE_SECONDS;
        let submitted = record(LaunchState::Submitted, Some(1_000));

        assert!(within_submission_grace(Some(&submitted), 1_000));
        assert!(within_submission_grace(Some(&submitted), 1_000 + grace - 1));
        // once the listing has had time to catch up, absence can be proved
        assert!(!within_submission_grace(Some(&submitted), 1_000 + grace));
        // a launch that never crossed the fence owns nothing to wait for
        assert!(!within_submission_grace(
            Some(&record(LaunchState::Reserved, None)),
            1_000_000
        ));
        assert!(!within_submission_grace(None, 1_000_000));
        // a fenced launch with no recorded time is treated as still uncertain
        assert!(within_submission_grace(
            Some(&record(LaunchState::Submitted, None)),
            1_000_000
        ));
    }

    #[test]
    fn registry_host_uses_the_first_path_segment_only_when_it_names_a_host() {
        assert_eq!(registry_host("ghcr.io/acme/worker"), "ghcr.io");
        assert_eq!(registry_host("localhost:5000/worker"), "localhost:5000");
        assert_eq!(registry_host("library/worker"), "docker.io");
        assert_eq!(registry_host("worker"), "docker.io");
    }

    #[test]
    fn a_secret_resolves_by_the_full_lookup_name_and_must_be_usable() {
        let secrets = MapSecrets(BTreeMap::from([
            ("CLOUDECK_SECRET_HF_TOKEN".to_owned(), "value".to_owned()),
            ("CLOUDECK_SECRET_EMPTY".to_owned(), String::new()),
            ("CLOUDECK_SECRET_CONTROL".to_owned(), "a\nb".to_owned()),
        ]));
        let resolve = |name: &str| resolve_secret(&SecretBindingName::new(name).unwrap(), &secrets);

        assert_eq!(resolve("HF_TOKEN").unwrap(), "value");
        assert!(resolve("MISSING").is_err());
        assert!(resolve("EMPTY").is_err());
        assert!(resolve("CONTROL").is_err());
    }

    #[test]
    fn a_secret_binding_must_be_a_valid_environment_name() {
        assert_eq!(
            worker_environment_name(&SecretBindingName::new("HF_TOKEN").unwrap()).unwrap(),
            "HF_TOKEN"
        );
        assert!(worker_environment_name(&SecretBindingName::new("9lives").unwrap()).is_err());
        assert!(worker_environment_name(&SecretBindingName::new("has-dash").unwrap()).is_err());
    }

    #[test]
    fn a_registry_credential_must_survive_argv_parsing() {
        assert!(is_argv_safe("ghp_abcDEF123-_.~"));
        assert!(!is_argv_safe(""));
        assert!(!is_argv_safe("has space"));
        for mangled in ["a'b", "a\"b", "a`b", "a\\b", "a$b", "a\tb", "café"] {
            assert!(!is_argv_safe(mangled), "{mangled} must be refused");
        }
    }

    #[test]
    fn binary_megabytes_convert_up_to_decimal_megabytes() {
        // 16000 MiB is 16_777_216_000 bytes, which rounds up to 16778 MB
        assert_eq!(mib_to_mb(16_000), 16_778);
        assert_eq!(mib_to_mb(1), 2);
        assert_eq!(mib_to_mb(1_024), 1_074);
    }
}
