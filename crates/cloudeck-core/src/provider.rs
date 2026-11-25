//! Narrow provider adapter contract for managed workers

use serde::{Deserialize, Serialize};

use crate::{
    AbsenceProof, BootstrapClaims, LaunchId, ManagedPoolRequest, ManagedService,
    ManagedServiceEndpoint, ProviderResourceId, WorkerProfile,
};

/// Exact durable launch target, with provider identity when known
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderWorkerTarget {
    /// Stable launch identity used to derive the provider-native name
    pub launch_id: LaunchId,
    /// Accepted provider resource identity after create or recovery
    pub provider_resource_id: Option<ProviderResourceId>,
}

/// Input for the idempotent `ensure_worker` provider operation
///
/// This type is not `Debug` because it carries a signed bootstrap token.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnsureWorkerRequest {
    /// Exact pool request
    pub pool: ManagedPoolRequest,
    /// Exact immutable profile content
    pub profile: WorkerProfile,
    /// Signed claims bound to this launch
    pub bootstrap_claims: BootstrapClaims,
    /// Signed one-time bootstrap token
    pub bootstrap_token: String,
    /// Public CloudDeck bootstrap endpoint
    pub bootstrap_url: String,
}

/// Result of `ensure_worker`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnsureWorkerResponse {
    /// Exact created or recovered provider resource
    pub provider_resource_id: ProviderResourceId,
    /// Whether this call created the provider resource
    pub created: bool,
}

/// Input for the exact `inspect_worker` provider operation
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectWorkerRequest {
    /// Exact launch target
    pub target: ProviderWorkerTarget,
    /// Profile that owns the provider namespace and region
    pub profile: WorkerProfile,
    /// Optional private service and readiness contract
    pub service: Option<ManagedService>,
}

/// Provider worker observation
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderWorkerState {
    /// Provider resource is running
    Active,
    /// Provider resource exists but has exited
    Exited,
    /// Provider confirms that the exact resource is absent
    Absent,
}

/// Result of `inspect_worker`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectWorkerResponse {
    /// Exact provider resource identity when one exists
    pub provider_resource_id: Option<ProviderResourceId>,
    /// Current non-blocking provider observation
    pub state: ProviderWorkerState,
    /// Entrypoint exit code when known
    pub exit_code: Option<i32>,
    /// Provider-private endpoint after semantic readiness
    pub service_endpoint: Option<ManagedServiceEndpoint>,
    /// Provider-attributed interruption cause when the exact resource is absent
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interruption: Option<WorkerInterruption>,
}

/// Provider-attributed reason the exact worker resource is absent
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerInterruption {
    /// Provider reclaimed the capacity that held the worker
    CapacityReclaimed,
}

/// Input for the idempotent `terminate_worker` provider operation
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminateWorkerRequest {
    /// Exact provider resource identity
    pub provider_resource_id: ProviderResourceId,
}

/// Result of `terminate_worker`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminateWorkerResponse {
    /// Exact provider resource identity
    pub provider_resource_id: ProviderResourceId,
    /// Provider accepted termination or already reported absence
    pub acknowledged: bool,
}

/// Input for the authoritative `prove_absence` provider operation
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProveAbsenceRequest {
    /// Exact launch target
    pub target: ProviderWorkerTarget,
    /// Profile that owns the provider namespace and region
    pub profile: WorkerProfile,
}

/// Result of `prove_absence`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProveAbsenceResponse {
    /// Exact provider absence evidence
    pub proof: AbsenceProof,
}

#[cfg(test)]
mod tests {
    use super::{InspectWorkerResponse, ProviderWorkerState};

    #[test]
    fn legacy_inspect_worker_json_decodes_without_an_interruption_field() {
        let response: InspectWorkerResponse = serde_json::from_value(serde_json::json!({
            "provider_resource_id": null,
            "state": "absent",
            "exit_code": null,
            "service_endpoint": null
        }))
        .unwrap();
        assert_eq!(response.state, ProviderWorkerState::Absent);
        assert_eq!(response.interruption, None);
        let encoded = serde_json::to_value(&response).unwrap();
        assert!(encoded.get("interruption").is_none());
    }
}
