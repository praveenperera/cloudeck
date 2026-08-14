//! Provider and Tailscale API boundaries.

use std::{collections::BTreeMap, fmt};

use thiserror::Error;

use crate::domain::{
    ApiValidationError, AuthKeyRequest, ComputeObservation, EphemeralAuthKey, ProviderResourceId,
    TailscaleDevice,
};

/// A provider API failure with a safe, bounded diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApiError {
    /// The provider rejected credentials or authorization.
    #[error("provider authorization was rejected")]
    Unauthorized,
    /// The exact requested resource was absent.
    #[error("provider resource was not found")]
    NotFound,
    /// The provider rejected a request as invalid or conflicting.
    #[error("provider request was rejected")]
    Rejected,
    /// The provider rate limited this request.
    #[error("provider rate limited the request")]
    RateLimited,
    /// The provider has no capacity for the requested instance type.
    #[error("provider capacity is unavailable")]
    CapacityUnavailable,
    /// The provider returned an invalid response shape.
    #[error("provider response was invalid")]
    InvalidResponse,
    /// The provider response may have crossed the create boundary.
    #[error("provider create result is uncertain")]
    Ambiguous,
    /// Transport or timeout uncertainty.
    #[error("provider transport result is uncertain")]
    Transport,
    /// A fake or local implementation returned invalid typed data.
    #[error("provider returned invalid data: {0}")]
    InvalidData(#[from] ApiValidationError),
}

impl ApiError {
    /// Returns whether retrying the same exact operation can be safe.
    #[must_use]
    pub const fn is_uncertain(&self) -> bool {
        matches!(self, Self::Ambiguous | Self::Transport)
    }

    /// Converts one HTTP status into a safe API error category.
    #[must_use]
    pub const fn from_http_status(status: u16) -> Self {
        match status {
            401 | 403 => Self::Unauthorized,
            404 => Self::NotFound,
            408 | 425 | 504 => Self::Transport,
            409 | 422 => Self::Rejected,
            429 => Self::RateLimited,
            500..=599 => Self::Transport,
            _ => Self::Rejected,
        }
    }

    /// Converts one EC2 error `<Code>` and HTTP status into a safe API error.
    #[must_use]
    pub fn from_ec2_error(status: u16, code: &str) -> Self {
        if eq_ignore_ascii_case(code, "InsufficientInstanceCapacity")
            || eq_ignore_ascii_case(code, "InsufficientCapacity")
            || eq_ignore_ascii_case(code, "UnfulfillableCapacity")
            || eq_ignore_ascii_case(code, "SpotMaxPriceTooLow")
        {
            return Self::CapacityUnavailable;
        }
        if eq_ignore_ascii_case(code, "IdempotentParameterMismatch") {
            return Self::Ambiguous;
        }
        if eq_ignore_ascii_case(code, "RequestLimitExceeded") {
            return Self::RateLimited;
        }
        if code.to_ascii_lowercase().contains("notfound") {
            return Self::NotFound;
        }
        Self::from_http_status(status)
    }
}

fn eq_ignore_ascii_case(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

/// EC2 capacity market used for one launch attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ec2Market {
    /// Standard on-demand instance.
    OnDemand,
    /// One-time Spot instance that terminates on interruption.
    Spot,
}

/// EC2 launch parameters derived from one validated CloudDeck request.
#[derive(Clone, PartialEq, Eq)]
pub struct Ec2LaunchRequest {
    /// Provider region.
    pub region: String,
    /// Immutable AMI id.
    pub image_id: String,
    /// Exact EC2 instance type.
    pub instance_type: String,
    /// Exact subnet id.
    pub subnet: String,
    /// Exact security group ids.
    pub security_groups: Vec<String>,
    /// Exact IAM instance profile.
    pub instance_profile: String,
    /// EC2 client token equal to the CloudDeck launch UUID.
    pub client_token: String,
    /// Deterministic CloudDeck instance name.
    pub name: String,
    /// User data after one-use Tailscale key injection.
    pub user_data: String,
    /// Provider tags including adapter-owned fencing tags.
    pub tags: BTreeMap<String, String>,
    /// Capacity market for this attempt.
    pub market: Ec2Market,
}

impl fmt::Debug for Ec2LaunchRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ec2LaunchRequest")
            .field("region", &self.region)
            .field("image_id", &self.image_id)
            .field("instance_type", &self.instance_type)
            .field("subnet", &self.subnet)
            .field("security_groups", &self.security_groups)
            .field("instance_profile", &self.instance_profile)
            .field("client_token", &self.client_token)
            .field("name", &self.name)
            .field("user_data", &"[REDACTED]")
            .field("tags", &self.tags)
            .field("market", &self.market)
            .finish()
    }
}

/// Accepted EC2 launch observation plus optional Spot request identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ec2LaunchAcceptance {
    /// Exact instance observation returned by RunInstances.
    pub observation: ComputeObservation,
    /// Spot instance request id when the launch used the Spot market.
    pub spot_instance_request_id: Option<String>,
}

/// DigitalOcean launch parameters derived from one validated CloudDeck request.
#[derive(Clone, PartialEq, Eq)]
pub struct DigitalOceanLaunchRequest {
    /// DigitalOcean region slug.
    pub region: String,
    /// Exact VPC id.
    pub vpc: String,
    /// Exact firewall id.
    pub firewall: String,
    /// Immutable image id or slug.
    pub image: String,
    /// Exact Droplet size slug.
    pub size: String,
    /// Deterministic Droplet name.
    pub name: String,
    /// User data after one-use Tailscale key injection.
    pub user_data: String,
    /// DigitalOcean SSH key fingerprints or ids.
    pub ssh_keys: Vec<String>,
    /// Provider tags including adapter-owned fencing tags.
    pub tags: Vec<String>,
}

impl fmt::Debug for DigitalOceanLaunchRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DigitalOceanLaunchRequest")
            .field("region", &self.region)
            .field("vpc", &self.vpc)
            .field("firewall", &self.firewall)
            .field("image", &self.image)
            .field("size", &self.size)
            .field("name", &self.name)
            .field("user_data", &"[REDACTED]")
            .field("ssh_keys", &self.ssh_keys)
            .field("tags", &self.tags)
            .finish()
    }
}

/// AWS EC2 API boundary.
pub trait Ec2Api: Send + Sync {
    /// Looks up instances using the exact EC2 client token.
    fn describe_by_client_token(
        &self,
        region: &str,
        client_token: &str,
    ) -> Result<Option<ComputeObservation>, ApiError>;

    /// Creates one EC2 instance with the exact launch UUID client token.
    fn run_instance(&self, request: &Ec2LaunchRequest) -> Result<Ec2LaunchAcceptance, ApiError>;

    /// Observes one exact EC2 instance id.
    fn describe_instance(
        &self,
        region: &str,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<ComputeObservation, ApiError>;

    /// Requests termination of one exact EC2 instance id.
    fn terminate_instance(
        &self,
        region: &str,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<(), ApiError>;
}

/// DigitalOcean Droplet API boundary.
pub trait DigitalOceanApi: Send + Sync {
    /// Looks up the exact deterministic name and managed tags.
    fn find_droplet(
        &self,
        region: &str,
        name: &str,
        tags: &[String],
    ) -> Result<Option<ComputeObservation>, ApiError>;

    /// Creates one Droplet with the exact deterministic name and tags.
    fn create_droplet(
        &self,
        request: &DigitalOceanLaunchRequest,
    ) -> Result<ComputeObservation, ApiError>;

    /// Ensures the exact configured firewall contains one exact Droplet id.
    fn ensure_firewall(
        &self,
        firewall_id: &str,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<(), ApiError>;

    /// Observes one exact Droplet id.
    fn describe_droplet(
        &self,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<ComputeObservation, ApiError>;

    /// Requests deletion of one exact Droplet id.
    fn delete_droplet(&self, provider_resource_id: &ProviderResourceId) -> Result<(), ApiError>;
}

/// Tailscale control-plane API boundary.
pub trait TailscaleApi: Send + Sync {
    /// Counts devices carrying the adapter-owned managed tag.
    fn count_managed_devices(&self, tailnet: &str, tag: &str) -> Result<u32, ApiError>;

    /// Creates an ephemeral, pre-authorized, non-reusable auth key for one hostname.
    fn create_auth_key(&self, request: &AuthKeyRequest) -> Result<EphemeralAuthKey, ApiError>;

    /// Finds devices matching an exact hostname and required managed tag.
    fn find_device(
        &self,
        tailnet: &str,
        hostname: &str,
        tag: &str,
    ) -> Result<Vec<TailscaleDevice>, ApiError>;

    /// Observes one exact Tailscale device id.
    fn get_device(&self, device_id: &str) -> Result<Option<TailscaleDevice>, ApiError>;

    /// Deletes one exact Tailscale device id.
    fn delete_device(&self, device_id: &str) -> Result<(), ApiError>;
}
