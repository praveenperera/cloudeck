//! Direct adapter for the `cloudeck-core` provider wire contract.

use std::{env, fmt::Write as _};

use cloudeck_core::{
    AbsenceProof as CoreAbsenceProof, EnsureWorkerRequest as CoreEnsureWorkerRequest,
    EnsureWorkerResponse as CoreEnsureWorkerResponse,
    InspectWorkerRequest as CoreInspectWorkerRequest,
    InspectWorkerResponse as CoreInspectWorkerResponse, ManagedProvider, ManagedReadiness,
    ManagedService, ManagedServiceEndpoint, ManagedServiceProtocol, NetworkPolicy,
    ProveAbsenceRequest as CoreProveAbsenceRequest,
    ProveAbsenceResponse as CoreProveAbsenceResponse, ProviderResourceId as CoreProviderResourceId,
    ProviderWorkerState, ProviderWorkerTarget, SecretBindingName, Sha256Digest,
    TerminateWorkerRequest as CoreTerminateWorkerRequest,
    TerminateWorkerResponse as CoreTerminateWorkerResponse,
};

use crate::{
    AdapterConfig, AdapterError,
    adapter::VmProviderAdapter,
    api::{DigitalOceanApi, Ec2Api, TailscaleApi},
    domain::{
        AbsenceProof, EnsureWorkerRequest, InspectWorkerRequest, InspectWorkerResponse, LaunchId,
        ProveAbsenceRequest, ProviderResourceId, ServiceProtocol, ServiceSpec,
        TAILSCALE_AUTH_KEY_MARKER, VmProviderProfile, WorkerLaunchRequest, WorkerState,
        WorkerTarget, provider_name,
    },
    store::StateStore,
};

/// Adapter facade that accepts exactly the existing CloudDeck provider wire values.
pub struct CoreVmProviderAdapter<S, E, D, T> {
    inner: VmProviderAdapter<S, E, D, T>,
}

impl<S, E, D, T> CoreVmProviderAdapter<S, E, D, T>
where
    S: StateStore,
    E: Ec2Api,
    D: DigitalOceanApi,
    T: TailscaleApi,
{
    /// Binds one durable store and the three authenticated API boundaries.
    pub fn new(
        store: S,
        ec2: E,
        digitalocean: D,
        tailscale: T,
        config: AdapterConfig,
    ) -> Result<Self, AdapterError> {
        Ok(Self {
            inner: VmProviderAdapter::new(store, ec2, digitalocean, tailscale, config)?,
        })
    }

    /// Implements `POST /v1/ensure_worker`.
    pub fn ensure_worker(
        &self,
        request: &CoreEnsureWorkerRequest,
    ) -> Result<CoreEnsureWorkerResponse, AdapterError> {
        let launch = launch_request(request)?;
        let response = self.inner.ensure_worker(&EnsureWorkerRequest { launch })?;
        Ok(CoreEnsureWorkerResponse {
            provider_resource_id: core_resource_id(response.provider_resource_id)?,
            created: response.created,
        })
    }

    /// Implements `POST /v1/inspect_worker`.
    pub fn inspect_worker(
        &self,
        request: &CoreInspectWorkerRequest,
    ) -> Result<CoreInspectWorkerResponse, AdapterError> {
        let provider = provider_profile(&request.profile.provider)?;
        require_overlay_profile(&request.profile)?;
        request
            .profile
            .validate()
            .map_err(|_| AdapterError::InvalidConfiguration)?;
        let target = target_from_core(&request.target, &request.profile)?;
        let service = request
            .service
            .as_ref()
            .map(|service| {
                service
                    .validate()
                    .map_err(|_| AdapterError::InvalidConfiguration)
                    .and_then(|_| service_spec(service))
            })
            .transpose()?;
        let response = self
            .inner
            .inspect_worker_with_service(&InspectWorkerRequest { target }, service.as_ref())?;
        if !matches!(response.state, WorkerState::Absent)
            && let Some(provider_resource_id) = response.provider_resource_id.as_ref()
        {
            self.inner.ensure_policy_for_target(
                &LaunchId::new(request.target.launch_id.as_str())?,
                &provider,
                provider_resource_id,
            )?;
        }
        inspect_response(
            response,
            request.service.as_ref(),
            &request.target.launch_id,
        )
    }

    /// Implements `POST /v1/terminate_worker`.
    pub fn terminate_worker(
        &self,
        request: &CoreTerminateWorkerRequest,
    ) -> Result<CoreTerminateWorkerResponse, AdapterError> {
        let resource_id = internal_resource_id(&request.provider_resource_id)?;
        let response = self.inner.terminate_worker_by_resource(&resource_id)?;
        Ok(CoreTerminateWorkerResponse {
            provider_resource_id: request.provider_resource_id.clone(),
            acknowledged: response.acknowledged,
        })
    }

    /// Implements `POST /v1/prove_absence`.
    pub fn prove_absence(
        &self,
        request: &CoreProveAbsenceRequest,
    ) -> Result<CoreProveAbsenceResponse, AdapterError> {
        require_overlay_profile(&request.profile)?;
        request
            .profile
            .validate()
            .map_err(|_| AdapterError::InvalidConfiguration)?;
        let target = target_from_core(&request.target, &request.profile)?;
        let response = self.inner.prove_absence(&ProveAbsenceRequest { target })?;
        Ok(CoreProveAbsenceResponse {
            proof: core_absence_proof(response.proof)?,
        })
    }
}

fn launch_request(request: &CoreEnsureWorkerRequest) -> Result<WorkerLaunchRequest, AdapterError> {
    let provider = provider_profile(&request.profile.provider)?;
    request
        .pool
        .validate_for(&request.profile)
        .map_err(|_| AdapterError::InvalidConfiguration)?;
    require_overlay_profile(&request.profile)?;
    let launch_id = LaunchId::new(request.bootstrap_claims.launch_id.as_str())?;
    let profile_digest = request
        .profile
        .validate()
        .map_err(|_| AdapterError::InvalidConfiguration)?;
    if request.bootstrap_claims.profile_digest != profile_digest
        || request.bootstrap_claims.pool_id != request.pool.pool_id
        || request.bootstrap_claims.queue_id != request.pool.queue_id
    {
        return Err(AdapterError::Conflict);
    }
    let user_data = render_bootstrap(
        &request.profile,
        &request.bootstrap_claims,
        &request.bootstrap_token,
        &request.bootstrap_url,
    )?;
    let launch = WorkerLaunchRequest {
        launch_id,
        provider,
        user_data,
        ssh_keys: Vec::new(),
        tags: Default::default(),
    };
    launch.request_digest()?;
    Ok(launch)
}

fn provider_profile(provider: &ManagedProvider) -> Result<VmProviderProfile, AdapterError> {
    match provider {
        ManagedProvider::AwsEc2(profile) => Ok(VmProviderProfile::AwsEc2 {
            region: profile.region.as_str().to_owned(),
            subnet: profile.subnet.as_str().to_owned(),
            security_groups: profile
                .security_groups
                .iter()
                .map(|group| group.as_str().to_owned())
                .collect(),
            instance_type: profile.instance_type.clone(),
            ami: profile.ami.clone(),
            instance_profile: profile.instance_profile.as_str().to_owned(),
            spot: profile.spot.as_ref().map(|spot| crate::domain::SpotConfig {
                additional_instance_types: spot.additional_instance_types.clone(),
                fallback: match spot.fallback {
                    cloudeck_core::SpotFallback::SpotOnly => crate::domain::SpotFallback::SpotOnly,
                    cloudeck_core::SpotFallback::OnDemand => crate::domain::SpotFallback::OnDemand,
                },
            }),
        }),
        ManagedProvider::DigitalOceanDroplet(profile) => Ok(VmProviderProfile::DigitalOcean {
            region: profile.region.as_str().to_owned(),
            vpc: profile.vpc.as_str().to_owned(),
            firewall: profile.firewall.as_str().to_owned(),
            size: profile.size.clone(),
            image: profile.image.clone(),
        }),
        ManagedProvider::Modal(_) | ManagedProvider::VastAi(_) => {
            Err(AdapterError::InvalidConfiguration)
        }
    }
}

fn require_overlay_profile(profile: &cloudeck_core::WorkerProfile) -> Result<(), AdapterError> {
    if profile.network == NetworkPolicy::EgressPrivateOverlay {
        Ok(())
    } else {
        Err(AdapterError::InvalidConfiguration)
    }
}

fn target_from_core(
    target: &ProviderWorkerTarget,
    profile: &cloudeck_core::WorkerProfile,
) -> Result<WorkerTarget, AdapterError> {
    let provider = provider_profile(&profile.provider)?;
    let provider_resource_id = target
        .provider_resource_id
        .as_ref()
        .map(internal_resource_id)
        .transpose()?;
    Ok(WorkerTarget {
        launch_id: LaunchId::new(target.launch_id.as_str())?,
        provider: provider.provider(),
        region: provider.region().to_owned(),
        provider_resource_id,
    })
}

fn service_spec(service: &ManagedService) -> Result<ServiceSpec, AdapterError> {
    match (&service.protocol, &service.readiness) {
        (
            ManagedServiceProtocol::Http,
            ManagedReadiness::Http {
                path,
                expected_status,
                deadline_seconds,
            },
        ) => Ok(ServiceSpec::Http {
            port: service.port.get(),
            path: path.clone(),
            expected_status: *expected_status,
            deadline_seconds: *deadline_seconds,
        }),
        (ManagedServiceProtocol::Tcp, ManagedReadiness::Tcp { deadline_seconds }) => {
            Ok(ServiceSpec::Tcp {
                port: service.port.get(),
                deadline_seconds: *deadline_seconds,
            })
        }
        _ => Err(AdapterError::InvalidConfiguration),
    }
}

fn inspect_response(
    response: InspectWorkerResponse,
    service: Option<&ManagedService>,
    launch_id: &cloudeck_core::LaunchId,
) -> Result<CoreInspectWorkerResponse, AdapterError> {
    let provider_resource_id = response
        .provider_resource_id
        .map(core_resource_id)
        .transpose()?;
    let state = match response.state {
        crate::domain::WorkerState::Active => ProviderWorkerState::Active,
        crate::domain::WorkerState::Exited => ProviderWorkerState::Exited,
        crate::domain::WorkerState::Absent => ProviderWorkerState::Absent,
    };
    let service_endpoint = match (response.service_endpoint, service) {
        (Some(endpoint), Some(_service)) => {
            let protocol = match endpoint.protocol {
                ServiceProtocol::Http => ManagedServiceProtocol::Http,
                ServiceProtocol::Tcp => ManagedServiceProtocol::Tcp,
            };
            let port = cloudeck_core::ServicePort::new(endpoint.port)
                .map_err(|_| AdapterError::InvalidConfiguration)?;
            let overlay = cloudeck_core::OverlayDeviceId::new(endpoint.overlay_device_id)
                .map_err(|_| AdapterError::InvalidConfiguration)?;
            Some(
                ManagedServiceEndpoint::with_overlay_binding(
                    protocol,
                    endpoint.host,
                    port,
                    endpoint.ready_at_unix_seconds,
                    overlay,
                    launch_id.clone(),
                )
                .map_err(|_| AdapterError::InvalidConfiguration)?,
            )
        }
        _ => None,
    };
    Ok(CoreInspectWorkerResponse {
        provider_resource_id,
        state,
        exit_code: response.exit_code,
        service_endpoint,
        interruption: response
            .interruption
            .map(|interruption| match interruption {
                crate::domain::WorkerInterruption::CapacityReclaimed => {
                    cloudeck_core::WorkerInterruption::CapacityReclaimed
                }
            }),
    })
}

fn core_resource_id(
    resource_id: ProviderResourceId,
) -> Result<CoreProviderResourceId, AdapterError> {
    resource_id
        .as_str()
        .parse()
        .map_err(|_| AdapterError::InvalidConfiguration)
}

fn internal_resource_id(
    resource_id: &CoreProviderResourceId,
) -> Result<ProviderResourceId, AdapterError> {
    ProviderResourceId::new(resource_id.as_str()).map_err(AdapterError::Validation)
}

fn core_absence_proof(proof: AbsenceProof) -> Result<CoreAbsenceProof, AdapterError> {
    Ok(CoreAbsenceProof {
        launch_id: proof
            .launch_id
            .as_str()
            .parse()
            .map_err(|_| AdapterError::InvalidConfiguration)?,
        provider_resource_id: proof
            .provider_resource_id
            .map(core_resource_id)
            .transpose()?,
        observed_at_unix_seconds: proof.observed_at_unix_seconds,
        evidence_digest: proof
            .evidence_digest
            .as_str()
            .parse::<Sha256Digest>()
            .map_err(|_| AdapterError::InvalidConfiguration)?,
    })
}

fn render_bootstrap(
    profile: &cloudeck_core::WorkerProfile,
    claims: &cloudeck_core::BootstrapClaims,
    bootstrap_token: &str,
    bootstrap_url: &str,
) -> Result<String, AdapterError> {
    let image = format!(
        "{}@sha256:{}",
        profile.image.repository, profile.image.digest
    );
    let command = profile
        .command
        .iter()
        .map(|argument| shell_quote(argument))
        .collect::<Vec<_>>()
        .join(" ");
    let image = shell_quote(&image);
    let cpu_limit = format_cpu_limit(profile.cpu_millis.get())?;
    let worker_env = render_worker_env(&profile.allowed_secrets)?;
    let registry_env = profile
        .registry_auth_secret
        .as_ref()
        .map(render_registry_env)
        .transpose()?;
    let mut script = String::new();
    writeln!(script, "#cloud-config").map_err(|_| AdapterError::InvalidConfiguration)?;
    let mut has_write_files = false;
    if let Some(worker_env) = worker_env.as_deref() {
        append_write_file(
            &mut script,
            "/run/cloudeck-worker.env",
            worker_env,
            &mut has_write_files,
        )?;
    }
    if let Some(registry_env) = registry_env.as_deref() {
        append_write_file(
            &mut script,
            "/run/cloudeck-registry.env",
            registry_env,
            &mut has_write_files,
        )?;
    }
    writeln!(script, "runcmd:").map_err(|_| AdapterError::InvalidConfiguration)?;
    let registry_host = registry_env
        .as_ref()
        .map(|_| registry_host(&profile.image.repository));
    let cleanup = if registry_host.is_some() {
        "tailscale logout >/dev/null 2>&1 || true; rm -f /run/cloudeck-worker.env /run/cloudeck-registry.env; rm -rf /run/cloudeck-docker-config"
    } else {
        "tailscale logout >/dev/null 2>&1 || true; rm -f /run/cloudeck-worker.env /run/cloudeck-registry.env"
    };
    let mut bootstrap_command = format!(
        "set -eu; trap {} EXIT; tailscale up --auth-key={} --hostname={} --advertise-tags=tag:cloudeck-managed; ",
        shell_quote(cleanup),
        shell_quote(TAILSCALE_AUTH_KEY_MARKER),
        shell_quote(&provider_name(&LaunchId::new(claims.launch_id.as_str())?)),
    );
    if let Some(registry_host) = registry_host.as_deref() {
        write!(
            bootstrap_command,
            "umask 077; export DOCKER_CONFIG=/run/cloudeck-docker-config; mkdir -p \"$DOCKER_CONFIG\"; . /run/cloudeck-registry.env; printf '%s' \"$CLOUDECK_REGISTRY_PASSWORD\" | docker login {} --username \"$CLOUDECK_REGISTRY_USERNAME\" --password-stdin; rm -f /run/cloudeck-registry.env; docker pull {}; docker logout {} >/dev/null 2>&1 || true; rm -rf \"$DOCKER_CONFIG\"; ",
            shell_quote(registry_host),
            image,
            shell_quote(registry_host),
        )
        .map_err(|_| AdapterError::InvalidConfiguration)?;
    }
    if worker_env.is_some() {
        bootstrap_command.push_str(". /run/cloudeck-worker.env; ");
    }
    let secret_arguments = profile
        .allowed_secrets
        .iter()
        .map(worker_environment_name)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|name| format!("-e {name}=\"${name}\""))
        .collect::<Vec<_>>()
        .join(" ");
    write!(
        bootstrap_command,
        "timeout --foreground --signal=TERM --kill-after=30s {}s docker run --rm --pull={} --network=host --cpus={} --memory={}m -e CLOUDECK_BOOTSTRAP_URL={} -e CLOUDECK_BOOTSTRAP_TOKEN={} -e CLOUDECK_WORK_QUEUE_ID={} -e CLOUDECK_WORKER_ID={} {} {} {}",
        profile.timeout_seconds.get(),
        if registry_host.is_some() { "never" } else { "always" },
        cpu_limit,
        profile.memory_mib.get(),
        shell_quote(bootstrap_url),
        shell_quote(bootstrap_token),
        shell_quote(claims.queue_id.as_str()),
        shell_quote(claims.worker_id.as_str()),
        secret_arguments,
        image,
        command,
    )
    .map_err(|_| AdapterError::InvalidConfiguration)?;
    writeln!(
        script,
        "  - [ sh, -c, {} ]",
        shell_quote(&bootstrap_command)
    )
    .map_err(|_| AdapterError::InvalidConfiguration)?;
    Ok(script)
}

fn append_write_file(
    script: &mut String,
    path: &str,
    content: &str,
    has_write_files: &mut bool,
) -> Result<(), AdapterError> {
    if !*has_write_files {
        writeln!(script, "write_files:").map_err(|_| AdapterError::InvalidConfiguration)?;
        *has_write_files = true;
    }
    writeln!(script, "  - path: {path}").map_err(|_| AdapterError::InvalidConfiguration)?;
    writeln!(script, "    permissions: '0600'").map_err(|_| AdapterError::InvalidConfiguration)?;
    writeln!(script, "    owner: root:root").map_err(|_| AdapterError::InvalidConfiguration)?;
    writeln!(script, "    content: |").map_err(|_| AdapterError::InvalidConfiguration)?;
    for line in content.lines() {
        writeln!(script, "      {line}").map_err(|_| AdapterError::InvalidConfiguration)?;
    }
    Ok(())
}

fn render_worker_env(
    names: &std::collections::BTreeSet<SecretBindingName>,
) -> Result<Option<String>, AdapterError> {
    if names.is_empty() {
        return Ok(None);
    }
    let mut content = String::new();
    for name in names {
        let environment_name = worker_environment_name(name)?;
        let value = resolve_secret(name)?;
        writeln!(content, "{environment_name}={}", shell_quote(&value))
            .map_err(|_| AdapterError::InvalidConfiguration)?;
    }
    Ok(Some(content))
}

fn render_registry_env(name: &SecretBindingName) -> Result<String, AdapterError> {
    let value = resolve_secret(name)?;
    let (username, password) = value
        .split_once(':')
        .filter(|(username, password)| !username.is_empty() && !password.is_empty())
        .ok_or(AdapterError::InvalidConfiguration)?;
    Ok(format!(
        "CLOUDECK_REGISTRY_USERNAME={}\nCLOUDECK_REGISTRY_PASSWORD={}\n",
        shell_quote(username),
        shell_quote(password),
    ))
}

fn resolve_secret(name: &SecretBindingName) -> Result<String, AdapterError> {
    let environment_name = secret_source_environment_name(name)?;
    let value = env::var(&environment_name).map_err(|_| AdapterError::InvalidConfiguration)?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(AdapterError::InvalidConfiguration);
    }
    Ok(value)
}

fn worker_environment_name(name: &SecretBindingName) -> Result<String, AdapterError> {
    let suffix = name.as_str();
    if suffix.is_empty()
        || !suffix
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        || suffix
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'_'))
    {
        return Err(AdapterError::InvalidConfiguration);
    }
    Ok(suffix.to_owned())
}

fn secret_source_environment_name(name: &SecretBindingName) -> Result<String, AdapterError> {
    Ok(format!(
        "CLOUDECK_SECRET_{}",
        worker_environment_name(name)?
    ))
}

fn registry_host(repository: &str) -> String {
    let first = repository.split('/').next().unwrap_or(repository);
    if first.contains('.') || first.contains(':') || first == "localhost" {
        first.to_owned()
    } else {
        "docker.io".to_owned()
    }
}

fn format_cpu_limit(cpu_millis: u32) -> Result<String, AdapterError> {
    if cpu_millis == 0 {
        return Err(AdapterError::InvalidConfiguration);
    }
    let whole = cpu_millis / 1_000;
    let fraction = cpu_millis % 1_000;
    if fraction == 0 {
        return Ok(whole.to_string());
    }
    let fraction = format!("{fraction:03}");
    Ok(format!("{whole}.{}", fraction.trim_end_matches('0')))
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use cloudeck_core::{
        BootstrapClaims, BootstrapId, Sha256Digest, WorkQueueId, WorkerId, WorkerProfile,
    };
    use serde_json::json;

    use super::*;

    const LAUNCH_ID: &str = "01912345-6789-7abc-8def-0123456789ab";

    fn profile() -> WorkerProfile {
        serde_json::from_value(json!({
            "profile_id": "vm-worker",
            "provider": {
                "provider": "aws_ec2",
                "region": "us-east-1",
                "subnet": "subnet-1",
                "security_groups": ["sg-1"],
                "instance_type": "t3.small",
                "ami": "ami-1",
                "instance_profile": "worker-profile"
            },
            "image": {
                "repository": "registry.example/worker",
                "digest": "1111111111111111111111111111111111111111111111111111111111111111"
            },
            "command": ["/usr/local/bin/worker", "--serve"],
            "cpu_millis": 750,
            "memory_mib": 384,
            "timeout_seconds": 60,
            "network": "egress_private_overlay",
            "registry_auth_secret": null,
            "allowed_secrets": [],
            "capacity_limit": 1,
            "capability_digest": "2222222222222222222222222222222222222222222222222222222222222222"
        }))
        .unwrap()
    }

    #[test]
    fn bootstrap_uses_exact_hostname_image_and_resource_limits() {
        let profile = profile();
        let claims = BootstrapClaims {
            queue_id: WorkQueueId::from_str(LAUNCH_ID).unwrap(),
            pool_id: "01912345-6789-7abc-8def-0123456789ac".parse().unwrap(),
            worker_id: WorkerId::from_str("worker-1").unwrap(),
            launch_id: LAUNCH_ID.parse().unwrap(),
            profile_digest: profile.validate().unwrap(),
            expires_at_unix_seconds: 2_000_000_000,
            bootstrap_id: BootstrapId::from_digest(&Sha256Digest::from_bytes([3; 32])),
        };
        let script = render_bootstrap(
            &profile,
            &claims,
            "bootstrap-token",
            "https://cloud.example",
        )
        .unwrap();

        assert!(script.starts_with("#cloud-config\n"));
        assert_eq!(script.matches(TAILSCALE_AUTH_KEY_MARKER).count(), 1);
        assert!(script.contains("cloudeck-01912345-6789-7abc-8def-0123456789ab"));
        assert!(script.contains("--cpus=0.75 --memory=384m"));
        assert!(script.contains(
            "registry.example/worker@sha256:1111111111111111111111111111111111111111111111111111111111111111"
        ));
        assert!(script.contains("/usr/local/bin/worker"));
        assert!(script.contains("--serve"));
        assert!(script.contains("--network=host"));
        assert!(script.contains("tailscale logout"));
        assert!(!script.contains("exec timeout"));
    }

    #[test]
    fn worker_secret_names_keep_the_declared_environment_contract() {
        let name = SecretBindingName::new("AWS_ACCESS_KEY_ID").unwrap();

        assert_eq!(worker_environment_name(&name).unwrap(), "AWS_ACCESS_KEY_ID");
        assert_eq!(
            secret_source_environment_name(&name).unwrap(),
            "CLOUDECK_SECRET_AWS_ACCESS_KEY_ID"
        );
        assert!(worker_environment_name(&SecretBindingName::new("1INVALID").unwrap()).is_err());
    }
}
