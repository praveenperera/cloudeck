//! Typed wire values and invariants for the VM provider adapter.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// The maximum size accepted for a worker bootstrap payload.
pub const MAX_USER_DATA_BYTES: usize = 64 * 1024;
const MAX_AUTH_KEY_BYTES: usize = 4096;
const MAX_ADDITIONAL_INSTANCE_TYPES: usize = 7;
/// The marker that must occur exactly once in worker bootstrap data.
pub const TAILSCALE_AUTH_KEY_MARKER: &str = "{{CLOUDECK_TAILSCALE_AUTH_KEY}}";
/// The fixed Tailscale tag owned by this adapter.
pub const MANAGED_TAILSCALE_TAG: &str = "tag:cloudeck-managed";
/// The fixed Cloud provider tag used to fence managed resources.
pub const MANAGED_PROVIDER_TAG: &str = "cloudeck-managed";

/// A canonical lower-case SHA-256 digest.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestDigest(String);

impl RequestDigest {
    /// Hashes the exact serialized request bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(hex::encode(Sha256::digest(bytes)))
    }

    /// Returns the canonical digest text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RequestDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("RequestDigest")
            .field(&self.0)
            .finish()
    }
}

impl fmt::Display for RequestDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for RequestDigest {
    type Err = ValidationError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != 64 || hex::decode(value).is_err() || value != value.to_ascii_lowercase() {
            return Err(ValidationError::InvalidText("request digest"));
        }
        Ok(Self(value.to_owned()))
    }
}

/// A CloudDeck launch UUID.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LaunchId(String);

impl LaunchId {
    /// Validates a canonical RFC 9562 UUID version 7.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let value = value.into();
        let uuid = Uuid::parse_str(&value).map_err(|_| ValidationError::InvalidLaunchId)?;
        if uuid.get_version_num() != 7 || uuid.to_string() != value {
            return Err(ValidationError::InvalidLaunchId);
        }
        Ok(Self(value))
    }

    /// Returns the canonical UUID text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for LaunchId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("LaunchId").field(&self.0).finish()
    }
}

impl fmt::Display for LaunchId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for LaunchId {
    type Err = ValidationError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

/// Exact provider resource identity.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProviderResourceId(String);

impl ProviderResourceId {
    /// Validates a non-empty provider identity.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let value = value.into();
        validate_text(&value, "provider resource id", 256)?;
        Ok(Self(value))
    }

    /// Returns the provider identity.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ProviderResourceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ProviderResourceId")
            .field(&self.0)
            .finish()
    }
}

impl fmt::Display for ProviderResourceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Provider implementation selected by one worker launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmProvider {
    /// Amazon EC2.
    AwsEc2,
    /// DigitalOcean Droplets.
    DigitalOcean,
}

impl VmProvider {
    /// Returns the stable storage name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwsEc2 => "aws_ec2",
            Self::DigitalOcean => "digital_ocean",
        }
    }
}

/// Exact provider profile used by one launch request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case", deny_unknown_fields)]
pub enum VmProviderProfile {
    /// Immutable AWS EC2 settings.
    AwsEc2 {
        /// Exact AWS region.
        region: String,
        /// Exact subnet id.
        subnet: String,
        /// Exact security group ids.
        security_groups: Vec<String>,
        /// Exact EC2 instance type.
        instance_type: String,
        /// Exact AMI id.
        ami: String,
        /// Exact IAM instance profile.
        instance_profile: String,
        /// Optional one-time Spot launch settings.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spot: Option<SpotConfig>,
    },
    /// Immutable DigitalOcean Droplet settings.
    #[serde(rename = "digital_ocean")]
    DigitalOcean {
        /// Exact DigitalOcean region.
        region: String,
        /// Exact VPC id.
        vpc: String,
        /// Exact firewall id.
        firewall: String,
        /// Exact Droplet size slug.
        size: String,
        /// Exact image id or slug.
        image: String,
    },
}

impl fmt::Debug for VmProviderProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AwsEc2 {
                region,
                subnet,
                security_groups,
                instance_type,
                ami,
                instance_profile,
                spot,
            } => formatter
                .debug_struct("AwsEc2")
                .field("region", region)
                .field("subnet", subnet)
                .field("security_groups", security_groups)
                .field("instance_type", instance_type)
                .field("ami", ami)
                .field("instance_profile", instance_profile)
                .field("spot", spot)
                .finish(),
            Self::DigitalOcean {
                region,
                vpc,
                firewall,
                size,
                image,
            } => formatter
                .debug_struct("DigitalOcean")
                .field("region", region)
                .field("vpc", vpc)
                .field("firewall", firewall)
                .field("size", size)
                .field("image", image)
                .finish(),
        }
    }
}

/// One-time Spot launch settings mirrored from the CloudDeck profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpotConfig {
    /// Ordered extra instance-type candidates tried after the primary type.
    #[serde(default)]
    pub additional_instance_types: Vec<String>,
    /// Behavior after every Spot candidate fails on capacity.
    pub fallback: SpotFallback,
}

/// Behavior after every Spot candidate fails on capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpotFallback {
    /// Do not fall back to on-demand after Spot capacity is exhausted.
    SpotOnly,
    /// Launch the primary instance type on-demand after Spot capacity is exhausted.
    OnDemand,
}

impl SpotConfig {
    fn validate(&self, primary_instance_type: &str) -> Result<(), ValidationError> {
        if self.additional_instance_types.len() > MAX_ADDITIONAL_INSTANCE_TYPES {
            return Err(ValidationError::InvalidProviderProfile);
        }
        let mut seen = BTreeSet::from([primary_instance_type]);
        for instance_type in &self.additional_instance_types {
            validate_text(instance_type, "instance type", 128)?;
            if !seen.insert(instance_type) {
                return Err(ValidationError::InvalidProviderProfile);
            }
        }
        Ok(())
    }
}

impl VmProviderProfile {
    /// Returns the provider discriminator.
    #[must_use]
    pub const fn provider(&self) -> VmProvider {
        match self {
            Self::AwsEc2 { .. } => VmProvider::AwsEc2,
            Self::DigitalOcean { .. } => VmProvider::DigitalOcean,
        }
    }

    /// Returns the provider region.
    #[must_use]
    pub fn region(&self) -> &str {
        match self {
            Self::AwsEc2 { region, .. } | Self::DigitalOcean { region, .. } => region,
        }
    }

    /// Validates exact provider settings.
    pub fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::AwsEc2 {
                region,
                subnet,
                security_groups,
                instance_type,
                ami,
                instance_profile,
                spot,
            } => {
                validate_text(region, "region", 128)?;
                validate_text(subnet, "subnet", 256)?;
                validate_text(instance_type, "instance type", 128)?;
                validate_text(ami, "AMI", 256)?;
                validate_text(instance_profile, "instance profile", 256)?;
                if security_groups.is_empty() || security_groups.len() > 32 {
                    return Err(ValidationError::InvalidProviderProfile);
                }
                let mut unique = BTreeSet::new();
                for group in security_groups {
                    validate_text(group, "security group", 256)?;
                    if !unique.insert(group) {
                        return Err(ValidationError::InvalidProviderProfile);
                    }
                }
                if let Some(spot) = spot {
                    spot.validate(instance_type)?;
                }
            }
            Self::DigitalOcean {
                region,
                vpc,
                firewall,
                size,
                image,
            } => {
                validate_text(region, "region", 128)?;
                validate_text(vpc, "VPC", 256)?;
                validate_text(firewall, "firewall", 256)?;
                validate_text(size, "size", 128)?;
                validate_text(image, "image", 256)?;
            }
        }
        Ok(())
    }
}

/// Typed launch request accepted by the standalone adapter.
///
/// `user_data` must contain [`TAILSCALE_AUTH_KEY_MARKER`] exactly once. The adapter replaces the
/// marker with a newly created, one-use Tailscale auth key immediately before the provider create
/// call. The request is never written to the durable state store.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLaunchRequest {
    /// Stable launch UUID.
    pub launch_id: LaunchId,
    /// Exact provider profile selected for this launch.
    pub provider: VmProviderProfile,
    /// Bootstrap script with one Tailscale marker.
    pub user_data: String,
    /// DigitalOcean SSH key fingerprints or ids.
    #[serde(default)]
    pub ssh_keys: Vec<String>,
    /// Caller-owned provider tags. Reserved adapter tags are rejected.
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

impl WorkerLaunchRequest {
    /// Validates provider-independent and provider-specific launch invariants.
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.provider.validate()?;
        if self.user_data.len() > MAX_USER_DATA_BYTES
            || self
                .user_data
                .len()
                .saturating_sub(TAILSCALE_AUTH_KEY_MARKER.len())
                + MAX_AUTH_KEY_BYTES
                > MAX_USER_DATA_BYTES
            || self.user_data.matches(TAILSCALE_AUTH_KEY_MARKER).count() != 1
        {
            return Err(ValidationError::InvalidUserData);
        }
        if self.ssh_keys.len() > 64
            || self
                .ssh_keys
                .iter()
                .any(|key| validate_text(key, "ssh key", 256).is_err())
        {
            return Err(ValidationError::InvalidText("ssh key"));
        }
        if self.tags.len() > 64 {
            return Err(ValidationError::TooManyTags);
        }
        for (key, value) in &self.tags {
            validate_text(key, "tag key", 128)?;
            validate_text(value, "tag value", 256)?;
            if key == "Name" || key == MANAGED_PROVIDER_TAG || key.starts_with("cloudeck-") {
                return Err(ValidationError::ReservedTag);
            }
        }
        Ok(())
    }

    /// Computes the full digest used to fence all provider calls.
    pub fn request_digest(&self) -> Result<RequestDigest, ValidationError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| ValidationError::Serialization)?;
        Ok(RequestDigest::from_bytes(&bytes))
    }
}

impl fmt::Debug for WorkerLaunchRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkerLaunchRequest")
            .field("launch_id", &self.launch_id)
            .field("provider", &self.provider)
            .field("user_data", &"[REDACTED]")
            .field("ssh_keys", &self.ssh_keys)
            .field("tags", &self.tags)
            .finish()
    }
}

/// Exact target used for inspection and absence proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerTarget {
    /// Stable launch UUID.
    pub launch_id: LaunchId,
    /// Provider selected for the launch.
    pub provider: VmProvider,
    /// Provider region or data-center slug.
    pub region: String,
    /// Accepted exact provider id, when one is known.
    pub provider_resource_id: Option<ProviderResourceId>,
}

impl WorkerTarget {
    /// Validates target fields before any provider observation.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_text(&self.region, "region", 128)
    }
}

/// Input for the idempotent ensure operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnsureWorkerRequest {
    /// Exact launch specification.
    #[serde(flatten)]
    pub launch: WorkerLaunchRequest,
}

/// Result of the ensure operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnsureWorkerResponse {
    /// Exact provider resource identity.
    pub provider_resource_id: ProviderResourceId,
    /// True only when this request accepted a new provider resource.
    pub created: bool,
}

/// Input for one non-blocking provider observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectWorkerRequest {
    /// Exact target to observe.
    pub target: WorkerTarget,
}

/// Input for exact termination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminateWorkerRequest {
    /// Provider selected for the resource.
    pub provider: VmProvider,
    /// Provider region or data-center slug.
    pub region: String,
    /// Exact accepted provider id.
    pub provider_resource_id: ProviderResourceId,
}

/// Result of exact termination request submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminateWorkerResponse {
    /// Exact provider resource identity.
    pub provider_resource_id: ProviderResourceId,
    /// True when both exact delete requests were accepted or already absent.
    pub acknowledged: bool,
}

/// Input for authoritative absence proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProveAbsenceRequest {
    /// Exact target to check.
    pub target: WorkerTarget,
}

/// Stable lifecycle observation for a compute resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerState {
    /// Provider reports a live or starting compute resource.
    Active,
    /// Provider reports an existing but stopped or exited resource.
    Exited,
    /// Provider reports exact absence.
    Absent,
}

/// Result of one provider observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectWorkerResponse {
    /// Exact provider identity when one exists.
    pub provider_resource_id: Option<ProviderResourceId>,
    /// Current non-blocking provider state.
    pub state: WorkerState,
    /// Provider exit code when available.
    pub exit_code: Option<i32>,
    /// Recorded exact Tailscale device identity, when discovered.
    pub tailscale_device_id: Option<String>,
    /// Exact private endpoint after one bounded semantic readiness probe.
    pub service_endpoint: Option<ServiceEndpoint>,
    /// Provider-attributed interruption when the mapped state is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interruption: Option<WorkerInterruption>,
}

/// Provider-attributed reason the exact worker resource is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerInterruption {
    /// Provider reclaimed capacity (EC2 Spot interruption).
    CapacityReclaimed,
}

/// Provider-neutral private endpoint returned by one semantic readiness observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEndpoint {
    /// Service transport.
    pub protocol: ServiceProtocol,
    /// Exact provider-private address.
    pub host: String,
    /// Service port.
    pub port: u16,
    /// Exact Tailscale device identity.
    pub overlay_device_id: String,
    /// Launch identity bound to the endpoint.
    pub launch_id: LaunchId,
    /// Unix time at which the semantic probe succeeded.
    pub ready_at_unix_seconds: i64,
}

/// Service transport used by an internal readiness probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceProtocol {
    /// HTTP readiness probe.
    Http,
    /// TCP connect readiness probe.
    Tcp,
}

/// Readiness contract copied from the core wire request at the boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceSpec {
    /// HTTP path and expected response status.
    Http {
        /// Port to probe.
        port: u16,
        /// Absolute readiness path.
        path: String,
        /// Expected HTTP status.
        expected_status: u16,
        /// Maximum duration for this one bounded probe.
        deadline_seconds: u32,
    },
    /// TCP connect readiness.
    Tcp {
        /// Port to probe.
        port: u16,
        /// Maximum duration for this one bounded probe.
        deadline_seconds: u32,
    },
}

/// Exact provider and Tailscale absence evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbsenceProof {
    /// Stable launch UUID checked.
    pub launch_id: LaunchId,
    /// Accepted exact compute identity, when one was ever observed.
    pub provider_resource_id: Option<ProviderResourceId>,
    /// Exact Tailscale identity, when one was ever observed.
    pub tailscale_device_id: Option<String>,
    /// Unix time of this observation.
    pub observed_at_unix_seconds: i64,
    /// Digest of bounded provider and Tailscale evidence.
    pub evidence_digest: RequestDigest,
}

/// Result of absence proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProveAbsenceResponse {
    /// Exact absence evidence.
    pub proof: AbsenceProof,
}

/// A compute state returned by a provider API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComputeState {
    /// Provider reports a pending or running resource.
    Active,
    /// Provider reports an existing stopped or terminated resource.
    Exited,
    /// Provider returned no exact resource.
    Absent,
}

/// Provider-reported reason attached to one compute observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComputeStateReason {
    /// EC2 reported `Server.SpotInstanceTermination`.
    SpotInterruption,
}

/// One exact compute observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputeObservation {
    /// Exact provider resource identity.
    pub provider_resource_id: ProviderResourceId,
    /// Current provider state.
    pub state: ComputeState,
    /// Optional process exit code, if the provider exposes one.
    pub exit_code: Option<i32>,
    /// Provider state reason when one was observed.
    pub state_reason: Option<ComputeStateReason>,
}

/// Auth key request that must remain one-use and ephemeral.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthKeyRequest {
    /// Tailscale tailnet name.
    pub tailnet: String,
    /// Deterministic worker hostname.
    pub hostname: String,
    /// Fixed managed tag.
    pub tag: String,
    /// Maximum key lifetime in seconds.
    pub expiry_seconds: u32,
}

/// A generated Tailscale auth key.
pub struct EphemeralAuthKey(String);

impl EphemeralAuthKey {
    /// Constructs a generated key returned by a trusted Tailscale API implementation.
    pub fn from_provider(value: impl Into<String>) -> Result<Self, ApiValidationError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 4096
            || !value.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(ApiValidationError::InvalidSecret);
        }
        Ok(Self(value))
    }

    /// Exposes the key only to the launch request builder.
    #[must_use]
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for EphemeralAuthKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EphemeralAuthKey([REDACTED])")
    }
}

/// One exact Tailscale device returned by the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleDevice {
    /// Exact Tailscale device id.
    pub id: String,
    /// Device hostname used for deterministic recovery.
    pub hostname: String,
    /// Device tags returned by Tailscale.
    pub tags: Vec<String>,
    /// Provider-private addresses reported by Tailscale.
    pub addresses: Vec<String>,
}

impl TailscaleDevice {
    /// Validates and constructs a device observation.
    pub fn new(
        id: impl Into<String>,
        hostname: impl Into<String>,
        tags: Vec<String>,
    ) -> Result<Self, ApiValidationError> {
        let id = id.into();
        let hostname = hostname.into();
        if id.is_empty() || hostname.is_empty() || tags.iter().any(String::is_empty) {
            return Err(ApiValidationError::InvalidDevice);
        }
        Ok(Self {
            id,
            hostname,
            tags,
            addresses: Vec::new(),
        })
    }

    /// Attaches validated provider-private addresses to a device observation.
    pub fn with_addresses(mut self, addresses: Vec<String>) -> Result<Self, ApiValidationError> {
        if addresses
            .iter()
            .any(|address| address.parse::<std::net::IpAddr>().is_err())
        {
            return Err(ApiValidationError::InvalidDevice);
        }
        self.addresses = addresses;
        Ok(self)
    }
}

/// Validation failures for adapter-owned wire values.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    /// A bounded text field is malformed.
    #[error("{0} is invalid")]
    InvalidText(&'static str),
    /// The launch identity is not a canonical UUIDv7.
    #[error("launch_id must be a canonical UUIDv7")]
    InvalidLaunchId,
    /// User data must contain exactly one Tailscale marker and stay bounded.
    #[error("user_data must contain exactly one Tailscale auth-key marker and be at most 64 KiB")]
    InvalidUserData,
    /// User tags overlap adapter-owned tags.
    #[error("caller tags contain an adapter-reserved key")]
    ReservedTag,
    /// Too many caller tags were supplied.
    #[error("at most 64 caller tags are allowed")]
    TooManyTags,
    /// Provider-specific settings are incomplete or duplicated.
    #[error("provider profile is invalid")]
    InvalidProviderProfile,
    /// Serialization failed before digest fencing.
    #[error("request serialization failed")]
    Serialization,
}

/// Invalid data returned by a provider trait implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApiValidationError {
    /// A provider returned an unusable secret.
    #[error("provider returned an invalid secret")]
    InvalidSecret,
    /// A provider returned an unusable device identity.
    #[error("provider returned an invalid device")]
    InvalidDevice,
}

fn validate_text(value: &str, field: &'static str, maximum: usize) -> Result<(), ValidationError> {
    if value.is_empty() || value.len() > maximum || value.chars().any(char::is_control) {
        return Err(ValidationError::InvalidText(field));
    }
    Ok(())
}

/// Returns the deterministic Cloud provider name for one launch.
pub fn provider_name(launch_id: &LaunchId) -> String {
    format!("cloudeck-{}", launch_id.as_str())
}

/// Returns the deterministic Cloud provider launch tag for one launch.
pub fn provider_launch_tag(launch_id: &LaunchId) -> String {
    format!("cloudeck-launch-{}", launch_id.as_str())
}

/// Returns the deterministic Tailscale hostname for one launch.
pub fn tailscale_hostname(launch_id: &LaunchId) -> String {
    provider_name(launch_id)
}

/// Replaces exactly one Tailscale marker without exposing the key in diagnostics.
pub fn render_user_data(
    template: &str,
    auth_key: &EphemeralAuthKey,
) -> Result<String, ValidationError> {
    if template.matches(TAILSCALE_AUTH_KEY_MARKER).count() != 1 {
        return Err(ValidationError::InvalidUserData);
    }
    let rendered = template.replace(TAILSCALE_AUTH_KEY_MARKER, auth_key.expose());
    if rendered.len() > MAX_USER_DATA_BYTES {
        return Err(ValidationError::InvalidUserData);
    }
    Ok(rendered)
}

/// Computes a bounded evidence digest from canonical JSON.
pub fn evidence_digest<T: Serialize>(value: &T) -> Result<RequestDigest, ValidationError> {
    let bytes = serde_json::to_vec(value).map_err(|_| ValidationError::Serialization)?;
    Ok(RequestDigest::from_bytes(&bytes))
}
