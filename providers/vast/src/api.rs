//! Vast.ai provider boundary and the pure encodings of its request bodies.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use cloudeck_core::CudaVersion;
use serde_json::{Map, Value};
use thiserror::Error;

/// Maximum number of offers one search may return, imposed by Vast.ai.
pub const MAX_OFFER_CANDIDATES: u8 = 25;

/// Exact Vast.ai instance identity, called `new_contract` at creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstanceId(u64);

impl InstanceId {
    /// Wraps one exact instance identity.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the exact instance identity.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for InstanceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Exact Vast.ai ask identity returned by an offer search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OfferId(u64);

impl OfferId {
    /// Wraps one exact ask identity.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the exact ask identity.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for OfferId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Typed offer filters derived from one validated Vast.ai provider profile.
#[derive(Debug, Clone, PartialEq)]
pub struct OfferQuery {
    /// GPU model in Vast.ai search form, such as `RTX_4090`.
    pub gpu_name: String,
    /// Exact GPU count per instance.
    pub num_gpus: u8,
    /// Minimum host reliability as a fraction of one.
    pub min_reliability: f64,
    /// Maximum total on-demand price in dollars per hour.
    pub max_dph_total: f64,
    /// Minimum CUDA version the host driver must support.
    pub min_cuda: Option<CudaVersion>,
    /// Minimum and allocated container disk in GB.
    pub disk_gb: u16,
    /// Minimum host memory in MB.
    pub min_cpu_ram_mb: u32,
    /// Minimum effective host CPU cores.
    pub min_cpu_cores: u32,
    /// Allowed host countries as ISO 3166-1 alpha-2 codes; empty means any.
    pub geolocations: BTreeSet<String>,
    /// Restrict to Vast.ai verified hosts.
    pub verified_only: bool,
    /// Maximum number of returned offers.
    pub limit: u8,
}

/// Encodes one offer search into the Vast.ai `POST /api/v0/bundles/` body.
///
/// The body is the filter object itself; it is not wrapped in a `q` field.
#[must_use]
pub fn offer_query_body(query: &OfferQuery) -> Value {
    let mut body = Map::new();
    // a `verified` filter of false would exclude verified hosts rather than
    // widen the search, so the key is present only when the profile demands it
    if query.verified_only {
        body.insert("verified".to_owned(), operator("eq", Value::Bool(true)));
    }
    body.insert("rentable".to_owned(), operator("eq", Value::Bool(true)));
    body.insert("rented".to_owned(), operator("eq", Value::Bool(false)));
    body.insert("external".to_owned(), operator("eq", Value::Bool(false)));
    body.insert(
        "gpu_name".to_owned(),
        operator("eq", Value::String(query.gpu_name.clone())),
    );
    body.insert(
        "num_gpus".to_owned(),
        operator("eq", Value::from(query.num_gpus)),
    );
    body.insert(
        "reliability".to_owned(),
        operator("gte", Value::from(query.min_reliability)),
    );
    body.insert(
        "dph_total".to_owned(),
        operator("lte", Value::from(query.max_dph_total)),
    );
    if let Some(min_cuda) = query.min_cuda {
        body.insert(
            "cuda_max_good".to_owned(),
            operator("gte", Value::from(cuda_filter_value(min_cuda))),
        );
    }
    body.insert(
        "disk_space".to_owned(),
        operator("gte", Value::from(query.disk_gb)),
    );
    body.insert(
        "cpu_ram".to_owned(),
        operator("gte", Value::from(query.min_cpu_ram_mb)),
    );
    body.insert(
        "cpu_cores_effective".to_owned(),
        operator("gte", Value::from(query.min_cpu_cores)),
    );
    if !query.geolocations.is_empty() {
        let codes = query
            .geolocations
            .iter()
            .map(|code| Value::String(code.clone()))
            .collect::<Vec<_>>();
        body.insert(
            "geolocation".to_owned(),
            operator("in", Value::Array(codes)),
        );
    }
    body.insert(
        "order".to_owned(),
        Value::Array(vec![Value::Array(vec![
            Value::String("dph_total".to_owned()),
            Value::String("asc".to_owned()),
        ])]),
    );
    body.insert("type".to_owned(), Value::String("on-demand".to_owned()));
    body.insert("limit".to_owned(), Value::from(query.limit));
    body.insert("allocated_storage".to_owned(), Value::from(query.disk_gb));
    Value::Object(body)
}

fn operator(name: &str, value: Value) -> Value {
    let mut object = Map::new();
    object.insert(name.to_owned(), value);
    Value::Object(object)
}

/// Converts one exact CUDA version into the decimal Vast.ai compares against.
///
/// Vast.ai stores `cuda_max_good` as a decimal such as `12.8`. `CudaVersion`
/// rejects a minor above nine for that reason, so the minor is always the one
/// fractional digit of the filter value.
#[must_use]
pub fn cuda_filter_value(version: CudaVersion) -> f64 {
    f64::from(version.major()) + f64::from(version.minor()) / 10.0
}

/// Parameters of one Vast.ai instance creation.
///
/// `image_login` and `env` carry resolved secret material, so this type has a
/// redacting [`fmt::Debug`] implementation.
#[derive(Clone, PartialEq, Eq)]
pub struct CreateInstanceRequest {
    /// Digest-pinned container image reference.
    pub image: String,
    /// Registry credentials in the exact `-u USER -p PASS HOST` form.
    pub image_login: Option<String>,
    /// Container disk allocation in GB.
    pub disk_gb: u16,
    /// Deterministic CloudDeck launch label.
    pub label: String,
    /// Arguments appended to the image entrypoint.
    pub args: Vec<String>,
    /// Container environment.
    pub env: BTreeMap<String, String>,
}

impl fmt::Debug for CreateInstanceRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreateInstanceRequest")
            .field("image", &self.image)
            .field(
                "image_login",
                &self.image_login.as_ref().map(|_| "[REDACTED]"),
            )
            .field("disk_gb", &self.disk_gb)
            .field("label", &self.label)
            .field("args", &self.args)
            .field("env", &"[REDACTED]")
            .finish()
    }
}

/// Encodes one creation into the Vast.ai `PUT /api/v0/asks/{ask_id}/` body.
#[must_use]
pub fn create_instance_body(request: &CreateInstanceRequest) -> Value {
    let mut body = Map::new();
    body.insert("client_id".to_owned(), Value::String("me".to_owned()));
    body.insert("image".to_owned(), Value::String(request.image.clone()));
    if let Some(image_login) = &request.image_login {
        body.insert("image_login".to_owned(), Value::String(image_login.clone()));
    }
    body.insert("disk".to_owned(), Value::from(request.disk_gb));
    body.insert("label".to_owned(), Value::String(request.label.clone()));
    // `args` keeps the image entrypoint and appends the profile command
    body.insert("runtype".to_owned(), Value::String("args".to_owned()));
    body.insert(
        "args".to_owned(),
        Value::Array(
            request
                .args
                .iter()
                .map(|argument| Value::String(argument.clone()))
                .collect(),
        ),
    );
    let env = request
        .env
        .iter()
        .map(|(name, value)| (name.clone(), Value::String(value.clone())))
        .collect::<Map<_, _>>();
    body.insert("env".to_owned(), Value::Object(env));
    // a failed placement then returns 410 instead of leaving a billed contract
    body.insert("cancel_unavail".to_owned(), Value::Bool(true));
    body.insert(
        "target_state".to_owned(),
        Value::String("running".to_owned()),
    );
    Value::Object(body)
}

/// One non-blocking Vast.ai instance observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceObservation {
    /// Exact instance identity.
    pub id: InstanceId,
    /// Instance status derived from `actual_status`.
    pub status: VastStatus,
    /// Label recorded at creation, when the provider reports one.
    pub label: Option<String>,
}

/// Vast.ai `actual_status` mapped onto the states the adapter distinguishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VastStatus {
    /// The instance is created or pulling its image and has not run yet.
    Provisioning,
    /// The entrypoint is running.
    Running,
    /// The entrypoint finished.
    Exited,
    /// The instance is stopped and not billed for compute.
    Stopped,
    /// The instance is frozen.
    Frozen,
    /// The host stopped reporting; the instance never returns to running.
    Unknown,
    /// The host was lost; the instance never returns to running.
    Offline,
    /// A status this adapter does not model.
    Other(String),
}

impl VastStatus {
    /// Maps one raw `actual_status` value, where absence means provisioning.
    #[must_use]
    pub fn from_actual_status(value: Option<&str>) -> Self {
        match value {
            None | Some("created" | "loading") => Self::Provisioning,
            Some("running") => Self::Running,
            Some("exited") => Self::Exited,
            Some("stopped") => Self::Stopped,
            Some("frozen") => Self::Frozen,
            Some("unknown") => Self::Unknown,
            Some("offline") => Self::Offline,
            Some(other) => Self::Other(other.to_owned()),
        }
    }

    /// Returns whether the instance can still start or is already running.
    #[must_use]
    pub const fn is_live(&self) -> bool {
        matches!(self, Self::Provisioning | Self::Running)
    }
}

/// A Vast.ai failure with a safe, bounded diagnostic.
///
/// No variant carries a request body, a response body, or the API key.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApiError {
    /// The offer disappeared before the instance was created.
    #[error("vast.ai offer is no longer available")]
    OfferUnavailable,
    /// The exact instance was already absent.
    #[error("vast.ai instance was not found")]
    NotFound,
    /// Vast.ai rate limited this request.
    #[error("vast.ai rate limited the request")]
    RateLimited,
    /// The call may have crossed the creation boundary.
    #[error("vast.ai create result is uncertain")]
    Uncertain,
    /// Vast.ai definitely rejected the request.
    #[error("vast.ai rejected the request")]
    Rejected,
    /// Vast.ai returned a body this adapter cannot interpret.
    #[error("vast.ai response was invalid")]
    InvalidResponse,
    /// A label listing was bounded, so it cannot prove that nothing matched.
    #[error("vast.ai instance listing was incomplete")]
    ListIncomplete,
    /// Vast.ai returned an unmapped status.
    #[error("vast.ai returned status {0}")]
    Provider(u16),
}

impl ApiError {
    /// Returns whether the operation may already have been accepted.
    #[must_use]
    pub const fn is_uncertain(&self) -> bool {
        matches!(self, Self::Uncertain)
    }
}

/// Authenticated Vast.ai boundary used by the adapter.
pub trait VastApi: Send + Sync {
    /// Returns candidate ask ids ordered by ascending total hourly price.
    fn search_offers(&self, query: &OfferQuery) -> Result<Vec<OfferId>, ApiError>;

    /// Creates one instance from one exact ask id.
    fn create_instance(
        &self,
        ask_id: OfferId,
        request: &CreateInstanceRequest,
    ) -> Result<InstanceId, ApiError>;

    /// Observes one exact instance; `None` is the provider's absence signal.
    fn show_instance(&self, id: InstanceId) -> Result<Option<InstanceObservation>, ApiError>;

    /// Lists instances carrying one exact label.
    fn find_by_label(&self, label: &str) -> Result<Vec<InstanceObservation>, ApiError>;

    /// Destroys one exact instance; an absent instance is [`ApiError::NotFound`].
    fn destroy_instance(&self, id: InstanceId) -> Result<(), ApiError>;
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        str::FromStr as _,
    };

    use cloudeck_core::CudaVersion;
    use serde_json::json;

    use super::{
        CreateInstanceRequest, OfferQuery, VastStatus, create_instance_body, cuda_filter_value,
        offer_query_body,
    };

    fn query() -> OfferQuery {
        OfferQuery {
            gpu_name: "RTX_4090".to_owned(),
            num_gpus: 1,
            min_reliability: 0.95,
            max_dph_total: 0.5,
            min_cuda: Some(CudaVersion::from_str("12.8").unwrap()),
            disk_gb: 40,
            min_cpu_ram_mb: 16_000,
            min_cpu_cores: 2,
            geolocations: ["US".to_owned(), "CA".to_owned()].into_iter().collect(),
            verified_only: true,
            limit: 5,
        }
    }

    #[test]
    fn offer_query_body_matches_the_documented_bundle_filter() {
        assert_eq!(
            offer_query_body(&query()),
            json!({
                "verified": {"eq": true},
                "rentable": {"eq": true},
                "rented": {"eq": false},
                "external": {"eq": false},
                "gpu_name": {"eq": "RTX_4090"},
                "num_gpus": {"eq": 1},
                "reliability": {"gte": 0.95},
                "dph_total": {"lte": 0.5},
                "cuda_max_good": {"gte": 12.8},
                "disk_space": {"gte": 40},
                "cpu_ram": {"gte": 16000},
                "cpu_cores_effective": {"gte": 2},
                "geolocation": {"in": ["CA", "US"]},
                "order": [["dph_total", "asc"]],
                "type": "on-demand",
                "limit": 5,
                "allocated_storage": 40
            })
        );
    }

    #[test]
    fn offer_query_body_omits_optional_filters_that_would_narrow_the_search() {
        let mut query = query();
        query.verified_only = false;
        query.geolocations = BTreeSet::new();
        query.min_cuda = None;
        let body = offer_query_body(&query);
        assert!(body.get("verified").is_none());
        assert!(body.get("geolocation").is_none());
        assert!(body.get("cuda_max_good").is_none());
    }

    #[test]
    fn cuda_filter_value_keeps_the_minor_component_as_one_decimal_digit() {
        assert!((cuda_filter_value(CudaVersion::from_str("12.8").unwrap()) - 12.8).abs() < 1e-9);
        assert!((cuda_filter_value(CudaVersion::from_str("12.0").unwrap()) - 12.0).abs() < 1e-9);
        // a two-digit minor cannot be expressed as one decimal, so core rejects it
        assert!(CudaVersion::from_str("11.12").is_err());
    }

    #[test]
    fn create_instance_body_matches_the_documented_ask_payload() {
        let request = CreateInstanceRequest {
            image: "ghcr.io/acme/worker@sha256:abc".to_owned(),
            image_login: Some("-u user -p pass ghcr.io".to_owned()),
            disk_gb: 40,
            label: "cloudeck-01912345-6789-7abc-8def-0123456789ab".to_owned(),
            args: vec!["run".to_owned()],
            env: BTreeMap::from([("KEY".to_owned(), "VALUE".to_owned())]),
        };
        assert_eq!(
            create_instance_body(&request),
            json!({
                "client_id": "me",
                "image": "ghcr.io/acme/worker@sha256:abc",
                "image_login": "-u user -p pass ghcr.io",
                "disk": 40,
                "label": "cloudeck-01912345-6789-7abc-8def-0123456789ab",
                "runtype": "args",
                "args": ["run"],
                "env": {"KEY": "VALUE"},
                "cancel_unavail": true,
                "target_state": "running"
            })
        );
    }

    #[test]
    fn create_instance_body_omits_image_login_without_registry_credentials() {
        let request = CreateInstanceRequest {
            image: "docker.io/library/worker@sha256:abc".to_owned(),
            image_login: None,
            disk_gb: 10,
            label: "cloudeck-1".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        };
        assert!(create_instance_body(&request).get("image_login").is_none());
    }

    #[test]
    fn actual_status_maps_provisioning_and_terminal_states() {
        assert_eq!(
            VastStatus::from_actual_status(None),
            VastStatus::Provisioning
        );
        assert_eq!(
            VastStatus::from_actual_status(Some("loading")),
            VastStatus::Provisioning
        );
        assert_eq!(
            VastStatus::from_actual_status(Some("running")),
            VastStatus::Running
        );
        assert_eq!(
            VastStatus::from_actual_status(Some("offline")),
            VastStatus::Offline
        );
        assert_eq!(
            VastStatus::from_actual_status(Some("weird")),
            VastStatus::Other("weird".to_owned())
        );
        assert!(!VastStatus::from_actual_status(Some("exited")).is_live());
    }
}
