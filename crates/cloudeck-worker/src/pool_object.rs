//! Durable owner for one optional managed worker pool
//!
//! The `durable_object` attribute macro generates JavaScript-facing items
//! without documentation, so this module relaxes the documentation lint for
//! those generated items only

#![allow(missing_docs)]

use std::collections::BTreeMap;

use cloudeck_core::{
    BootstrapClaims, BootstrapId, BootstrapSigningKey, EnsureWorkerRequest, EnsureWorkerResponse,
    InspectWorkerRequest, InspectWorkerResponse, LaunchId, MAX_MANAGED_SERVICE_LIFETIME_SECONDS,
    ManagedPoolRequest, ManagedPoolStatus, ManagedProvider, ManagedWorker, ManagedWorkerFailure,
    ManagedWorkerLifecycle, ProveAbsenceRequest, ProveAbsenceResponse, ProviderWorkerState,
    ProviderWorkerTarget, QueueClaimMode, QueueOverviewStatus, Sha256Digest,
    TerminateWorkerRequest, TerminateWorkerResponse, WorkerId, WorkerInterruption, WorkerProfile,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use worker::{
    DurableObject, Env, Fetch, Headers, Method, Request, RequestInit, Response, Result, SqlStorage,
    State, console_error, console_log, durable::ScheduledTime, durable_object, js_sys,
    wasm_bindgen::JsValue,
};

use crate::{
    authority::{AUTHORITY_HEADER, BOOTSTRAP_SIGNING_KEY_BINDING, GatewayAuthority},
    gateway::{QUEUE_NAMESPACE_BINDING, route_error},
    unix_seconds,
    wire::{
        ManagedClaimsCloseReasonWire, ManagedPoolReconcileRequest, ManagedPoolReconcileResponse,
        ManagedWorkerActivity, ManagedWorkerActivityStatus, ManagedWorkerRegistrationRequest,
        ManagedWorkerRevocationRequest,
    },
};

pub(crate) const POOL_NAMESPACE_BINDING: &str = "MANAGED_POOLS";
const MODAL_PROVIDER_URL_BINDING: &str = "CLOUDECK_MODAL_PROVIDER_URL";
const MODAL_PROVIDER_TOKEN_BINDING: &str = "CLOUDECK_MODAL_PROVIDER_TOKEN";
const VM_PROVIDER_URL_BINDING: &str = "CLOUDECK_VM_PROVIDER_URL";
const VM_PROVIDER_TOKEN_BINDING: &str = "CLOUDECK_VM_PROVIDER_TOKEN";
const VAST_PROVIDER_URL_BINDING: &str = "CLOUDECK_VAST_PROVIDER_URL";
const VAST_PROVIDER_TOKEN_BINDING: &str = "CLOUDECK_VAST_PROVIDER_TOKEN";
const INTERNAL_ORIGIN: &str = "https://cloudeck.internal";
const RECONCILE_SECONDS: i64 = 15;
const URGENT_RECONCILE_SECONDS: i64 = 3;
const BOOTSTRAP_LIFETIME_SECONDS: i64 = 10 * 60;
const IDLE_REPLACEMENT_LIMIT: u8 = 1;
const MAX_PROVIDER_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdleTimeoutDecision {
    ScaleDown,
    Replace { attempt: u8 },
    Exhausted { attempts: u8 },
}

type ReconcileResult<T> = std::result::Result<T, ReconcileError>;

enum ReconcileError {
    Infrastructure(worker::Error),
    Provider(ManagedWorkerFailure),
}

impl From<worker::Error> for ReconcileError {
    fn from(error: worker::Error) -> Self {
        Self::Infrastructure(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderAdapter {
    Modal,
    Vm,
    VastAi,
}

impl ProviderAdapter {
    fn for_profile(profile: &WorkerProfile) -> Self {
        match &profile.provider {
            ManagedProvider::Modal(_) => Self::Modal,
            ManagedProvider::AwsEc2(_) | ManagedProvider::DigitalOceanDroplet(_) => Self::Vm,
            ManagedProvider::VastAi(_) => Self::VastAi,
        }
    }

    const fn bindings(self) -> ProviderBindings {
        match self {
            Self::Modal => ProviderBindings {
                url: MODAL_PROVIDER_URL_BINDING,
                token: MODAL_PROVIDER_TOKEN_BINDING,
            },
            Self::Vm => ProviderBindings {
                url: VM_PROVIDER_URL_BINDING,
                token: VM_PROVIDER_TOKEN_BINDING,
            },
            Self::VastAi => ProviderBindings {
                url: VAST_PROVIDER_URL_BINDING,
                token: VAST_PROVIDER_TOKEN_BINDING,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProviderBindings {
    url: &'static str,
    token: &'static str,
}

struct ProviderCredentials {
    base_url: String,
    token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum ProviderBindingError {
    #[error("{0} is not configured")]
    Missing(&'static str),
    #[error("{0} is not valid HTTPS")]
    InvalidUrl(&'static str),
}

impl ProviderCredentials {
    fn from_values(
        bindings: ProviderBindings,
        base_url: Option<String>,
        token: Option<String>,
    ) -> std::result::Result<Self, ProviderBindingError> {
        let token = token.ok_or(ProviderBindingError::Missing(bindings.token))?;
        let base_url = base_url.ok_or(ProviderBindingError::Missing(bindings.url))?;
        if !base_url.starts_with("https://") || base_url.len() > 2000 {
            return Err(ProviderBindingError::InvalidUrl(bindings.url));
        }
        Ok(Self { base_url, token })
    }
}

/// Exact immutable input for one managed pool
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManagedPoolInitializationRequest {
    pub pool: ManagedPoolRequest,
    pub profile: WorkerProfile,
    pub bootstrap_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PoolRow {
    initialization: ManagedPoolInitializationRequest,
    draining: bool,
    created_at_unix_seconds: i64,
    updated_at_unix_seconds: i64,
    next_slot: u16,
    retired_worker_count: u64,
    #[serde(default)]
    interrupted_worker_count: u64,
    retired_absence_digest: Option<Sha256Digest>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PoolWorkerRow {
    worker: ManagedWorker,
    bootstrap_claims: Option<BootstrapClaims>,
    readiness_started_at_unix_seconds: Option<i64>,
    #[serde(default)]
    idle_replacement_attempts: u8,
    #[serde(default)]
    handled_claims_closed_at_unix_seconds: Option<i64>,
}

#[durable_object(alarm)]
/// Reconciles explicit managed worker capacity independently from queue leases
pub struct ManagedWorkerPoolDurableObject {
    state: State,
    env: Env,
}

impl DurableObject for ManagedWorkerPoolDurableObject {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        let authority = gateway_authority(&request);
        let mut request = request;
        match (request.path().as_str(), authority) {
            ("/init", GatewayAuthority::Admin) => self.initialize(&mut request).await,
            ("/status", GatewayAuthority::Admin | GatewayAuthority::Operator) => self.status(),
            ("/cancel", GatewayAuthority::Operator) => self.cancel().await,
            ("/init" | "/status" | "/cancel", _) => {
                route_error(401, "unauthorized", "managed pool authority is not valid")
            }
            _ => route_error(404, "not_found", "unknown managed pool route"),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        if let Err(error) = self.reconcile().await {
            console_error!("cloudeck: managed pool reconcile failed: {error}");
        }
        if let Some(delay) = self.reconcile_delay()? {
            self.schedule(unix_seconds().saturating_add(delay)).await?;
        }
        Response::empty()
    }
}

impl ManagedWorkerPoolDurableObject {
    async fn initialize(&self, request: &mut Request) -> Result<Response> {
        let Some(initialization) = read_json::<ManagedPoolInitializationRequest>(request).await
        else {
            return route_error(400, "invalid_request", "managed pool body is not valid");
        };
        if initialization
            .pool
            .validate_for(&initialization.profile)
            .is_err()
            || !valid_bootstrap_url(&initialization.bootstrap_url)
        {
            return route_error(400, "invalid_request", "managed pool body is not valid");
        }
        let sql = self.state.storage().sql();
        create_schema(&sql)?;
        if let Some(existing) = load_pool(&sql)? {
            if existing.initialization != initialization {
                return route_error(409, "pool_conflict", "managed pool identity changed");
            }
            self.schedule(unix_seconds()).await?;
            return self.status();
        }

        let now = unix_seconds();
        save_pool(
            &sql,
            &PoolRow {
                initialization: initialization.clone(),
                draining: false,
                created_at_unix_seconds: now,
                updated_at_unix_seconds: now,
                next_slot: 0,
                retired_worker_count: 0,
                interrupted_worker_count: 0,
                retired_absence_digest: None,
            },
        )?;
        for slot in 0..initialization.pool.capacity.get() {
            let worker_id = WorkerId::new(format!("managed-{slot}"))
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
            save_worker(
                &sql,
                slot,
                &PoolWorkerRow {
                    worker: ManagedWorker {
                        worker_id,
                        launch_id: LaunchId::new(),
                        lifecycle: ManagedWorkerLifecycle::Requested,
                        service_endpoint: None,
                        last_failure: None,
                    },
                    bootstrap_claims: None,
                    readiness_started_at_unix_seconds: None,
                    idle_replacement_attempts: 0,
                    handled_claims_closed_at_unix_seconds: None,
                },
            )?;
        }
        self.schedule(now).await?;
        self.status().map(|response| response.with_status(201))
    }

    fn status(&self) -> Result<Response> {
        let sql = self.state.storage().sql();
        create_schema(&sql)?;
        let Some(pool) = load_pool(&sql)? else {
            return route_error(404, "pool_not_found", "managed pool does not exist");
        };
        let workers = load_workers(&sql)?;
        let exact_absence_proved = workers
            .iter()
            .all(|(_, row)| matches!(row.worker.lifecycle, ManagedWorkerLifecycle::Absent { .. }));
        Response::from_json(&ManagedPoolStatus {
            pool: pool.initialization.pool,
            profile: pool.initialization.profile,
            draining: pool.draining,
            workers: workers.into_iter().map(|(_, row)| row.worker).collect(),
            retired_worker_count: pool.retired_worker_count,
            interrupted_worker_count: pool.interrupted_worker_count,
            retired_absence_digest: pool.retired_absence_digest,
            exact_absence_proved,
        })
    }

    async fn cancel(&self) -> Result<Response> {
        let sql = self.state.storage().sql();
        create_schema(&sql)?;
        let Some(mut pool) = load_pool(&sql)? else {
            return route_error(404, "pool_not_found", "managed pool does not exist");
        };
        pool.draining = true;
        pool.updated_at_unix_seconds = unix_seconds();
        save_pool(&sql, &pool)?;
        self.mark_all_draining(&sql)?;
        self.schedule(unix_seconds()).await?;
        self.status()
    }

    async fn reconcile(&self) -> Result<()> {
        let sql = self.state.storage().sql();
        create_schema(&sql)?;
        let Some(mut pool) = load_pool(&sql)? else {
            return Ok(());
        };
        let mut activities = BTreeMap::new();
        if !pool.draining {
            if service_lifetime_exceeds_limit(&pool) {
                pool.draining = true;
                pool.updated_at_unix_seconds = unix_seconds();
                let failure = managed_failure(
                    "service_lifetime_too_long",
                    "managed service profile exceeds the 12-hour lifetime limit",
                    false,
                );
                self.record_pool_failure(&sql, &failure)?;
                save_pool(&sql, &pool)?;
                self.mark_all_draining(&sql)?;
            } else {
                let status = self.managed_pool_queue_status(&pool).await?;
                for worker in status.workers {
                    activities.insert(worker.worker_id.clone(), worker);
                }
                if status.queue.summary.state.is_terminal() {
                    pool.draining = true;
                    pool.updated_at_unix_seconds = unix_seconds();
                    save_pool(&sql, &pool)?;
                    self.mark_all_draining(&sql)?;
                } else {
                    self.apply_worker_activities(&sql, &mut pool, &status.queue, &activities)?;
                    if pool.draining {
                        self.mark_all_draining(&sql)?;
                    } else {
                        let replacement_demand = replacement_demand(&status.queue);
                        if replacement_demand > 0 {
                            self.refill_absent_slots(&sql, &mut pool, replacement_demand)?;
                        }
                    }
                }
            }
        }
        let workers = load_workers(&sql)?;
        let Some((slot, mut row)) = select_worker(&workers, pool.next_slot) else {
            return Ok(());
        };
        pool.next_slot = if workers.is_empty() {
            0
        } else {
            (slot + 1) % u16::try_from(workers.len()).unwrap_or(u16::MAX)
        };
        pool.updated_at_unix_seconds = unix_seconds();
        save_pool(&sql, &pool)?;
        let activity = activities
            .get(&row.worker.worker_id)
            .map(|status| &status.activity);
        match self.reconcile_worker(&mut pool, &mut row, activity).await {
            Ok(()) => {
                save_pool(&sql, &pool)?;
                save_worker(&sql, slot, &row)
            }
            Err(ReconcileError::Infrastructure(error)) => Err(error),
            Err(ReconcileError::Provider(failure)) => {
                let provider_resource_id = provider_resource_id(&row.worker.lifecycle);
                row.worker.last_failure = Some(failure.clone());
                row.worker.lifecycle = if !failure.retryable
                    && let Some(provider_resource_id) = provider_resource_id
                {
                    ManagedWorkerLifecycle::Draining {
                        provider_resource_id,
                    }
                } else {
                    ManagedWorkerLifecycle::Failed {
                        failure: failure.clone(),
                        provider_resource_id,
                    }
                };
                if !failure.retryable {
                    pool.draining = true;
                    pool.updated_at_unix_seconds = unix_seconds();
                    self.mark_all_draining(&sql)?;
                }
                save_pool(&sql, &pool)?;
                save_worker(&sql, slot, &row)
            }
        }
    }

    async fn reconcile_worker(
        &self,
        pool: &mut PoolRow,
        row: &mut PoolWorkerRow,
        activity: Option<&ManagedWorkerActivity>,
    ) -> ReconcileResult<()> {
        match &row.worker.lifecycle {
            ManagedWorkerLifecycle::Requested => {
                if pool.draining {
                    self.prove_worker_absence(pool, row, None).await?;
                } else {
                    row.worker.lifecycle = ManagedWorkerLifecycle::Launching {
                        provider_resource_id: None,
                    };
                }
            }
            ManagedWorkerLifecycle::Launching {
                provider_resource_id: None,
            } if pool.draining => {
                let observation = self
                    .provider_call::<_, InspectWorkerResponse>(
                        &pool.initialization.profile,
                        "/v1/inspect_worker",
                        &InspectWorkerRequest {
                            target: ProviderWorkerTarget {
                                launch_id: row.worker.launch_id.clone(),
                                provider_resource_id: None,
                            },
                            profile: pool.initialization.profile.clone(),
                            service: pool.initialization.pool.service.clone(),
                        },
                    )
                    .await?;
                match observation.provider_resource_id {
                    Some(provider_resource_id) => {
                        row.worker.lifecycle = ManagedWorkerLifecycle::Terminating {
                            provider_resource_id,
                        };
                    }
                    None if observation.state == ProviderWorkerState::Absent => {
                        self.prove_worker_absence(pool, row, None).await?;
                    }
                    None => {
                        return Err(worker::Error::RustError(
                            "provider observation omitted an existing resource id".to_owned(),
                        )
                        .into());
                    }
                }
            }
            ManagedWorkerLifecycle::Launching {
                provider_resource_id: None,
            } => self.ensure_worker(pool, row).await?,
            ManagedWorkerLifecycle::Launching {
                provider_resource_id: Some(provider_resource_id),
            } => {
                let provider_resource_id = provider_resource_id.clone();
                if readiness_deadline_exceeded(pool, row, unix_seconds()) {
                    return Err(ReconcileError::Provider(managed_failure(
                        "service_readiness_timeout",
                        "managed service did not become ready before its deadline",
                        false,
                    )));
                }
                let observation = self
                    .provider_call::<_, InspectWorkerResponse>(
                        &pool.initialization.profile,
                        "/v1/inspect_worker",
                        &InspectWorkerRequest {
                            target: ProviderWorkerTarget {
                                launch_id: row.worker.launch_id.clone(),
                                provider_resource_id: Some(provider_resource_id.clone()),
                            },
                            profile: pool.initialization.profile.clone(),
                            service: pool.initialization.pool.service.clone(),
                        },
                    )
                    .await?;
                record_interruption(pool, row, &observation);
                if observation.state != ProviderWorkerState::Active
                    || row
                        .bootstrap_claims
                        .as_ref()
                        .is_some_and(|claims| !claims.is_live_at(unix_seconds()))
                    || matches!(activity, Some(ManagedWorkerActivity::ClaimsClosed { .. }))
                {
                    row.worker.lifecycle = ManagedWorkerLifecycle::Terminating {
                        provider_resource_id,
                    };
                } else if !matches!(
                    activity,
                    None | Some(ManagedWorkerActivity::PendingBootstrap)
                ) && accept_service_endpoint(pool, row, &observation)?
                {
                    row.worker.lifecycle = ManagedWorkerLifecycle::Active {
                        provider_resource_id,
                        authenticated_at_unix_seconds: unix_seconds(),
                    };
                }
            }
            ManagedWorkerLifecycle::Active {
                provider_resource_id,
                ..
            } => {
                let provider_resource_id = provider_resource_id.clone();
                let observation = self
                    .provider_call::<_, InspectWorkerResponse>(
                        &pool.initialization.profile,
                        "/v1/inspect_worker",
                        &InspectWorkerRequest {
                            target: ProviderWorkerTarget {
                                launch_id: row.worker.launch_id.clone(),
                                provider_resource_id: Some(provider_resource_id.clone()),
                            },
                            profile: pool.initialization.profile.clone(),
                            service: pool.initialization.pool.service.clone(),
                        },
                    )
                    .await?;
                record_interruption(pool, row, &observation);
                let service_ready = accept_service_endpoint(pool, row, &observation)?;
                if pool.draining
                    || observation.state != ProviderWorkerState::Active
                    || !service_ready
                    || matches!(activity, Some(ManagedWorkerActivity::ClaimsClosed { .. }))
                {
                    row.worker.lifecycle = ManagedWorkerLifecycle::Draining {
                        provider_resource_id,
                    };
                }
            }
            ManagedWorkerLifecycle::Draining {
                provider_resource_id,
            } => {
                row.worker.lifecycle = ManagedWorkerLifecycle::Terminating {
                    provider_resource_id: provider_resource_id.clone(),
                };
            }
            ManagedWorkerLifecycle::Terminating {
                provider_resource_id,
            } => {
                let provider_resource_id = provider_resource_id.clone();
                self.provider_call::<_, TerminateWorkerResponse>(
                    &pool.initialization.profile,
                    "/v1/terminate_worker",
                    &TerminateWorkerRequest {
                        provider_resource_id: provider_resource_id.clone(),
                    },
                )
                .await?;
                let absence = self
                    .provider_call::<_, ProveAbsenceResponse>(
                        &pool.initialization.profile,
                        "/v1/prove_absence",
                        &ProveAbsenceRequest {
                            target: ProviderWorkerTarget {
                                launch_id: row.worker.launch_id.clone(),
                                provider_resource_id: Some(provider_resource_id),
                            },
                            profile: pool.initialization.profile.clone(),
                        },
                    )
                    .await?;
                self.revoke_managed_worker(row).await?;
                row.worker.lifecycle = ManagedWorkerLifecycle::Absent {
                    proof: absence.proof,
                };
            }
            ManagedWorkerLifecycle::Failed {
                failure,
                provider_resource_id,
            } if failure.retryable => {
                row.worker.lifecycle = ManagedWorkerLifecycle::Launching {
                    provider_resource_id: provider_resource_id.clone(),
                };
            }
            ManagedWorkerLifecycle::Failed {
                provider_resource_id: Some(provider_resource_id),
                ..
            } if pool.draining => {
                row.worker.lifecycle = ManagedWorkerLifecycle::Terminating {
                    provider_resource_id: provider_resource_id.clone(),
                };
            }
            ManagedWorkerLifecycle::Failed {
                provider_resource_id: None,
                ..
            } if pool.draining => self.prove_worker_absence(pool, row, None).await?,
            ManagedWorkerLifecycle::Failed { .. } | ManagedWorkerLifecycle::Absent { .. } => {}
        }
        Ok(())
    }

    async fn ensure_worker(&self, pool: &PoolRow, row: &mut PoolWorkerRow) -> ReconcileResult<()> {
        let claims = match &row.bootstrap_claims {
            Some(claims) => claims.clone(),
            None => BootstrapClaims {
                queue_id: pool.initialization.pool.queue_id.clone(),
                pool_id: pool.initialization.pool.pool_id.clone(),
                worker_id: row.worker.worker_id.clone(),
                launch_id: row.worker.launch_id.clone(),
                profile_digest: pool.initialization.pool.profile_digest.clone(),
                expires_at_unix_seconds: unix_seconds().saturating_add(BOOTSTRAP_LIFETIME_SECONDS),
                bootstrap_id: BootstrapId::new()
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
            },
        };
        // persist claims before any remote call so every retry signs the same identity
        row.bootstrap_claims = Some(claims.clone());
        let sql = self.state.storage().sql();
        let slot = worker_slot(&sql, &row.worker.worker_id)?
            .ok_or_else(|| worker::Error::RustError("managed worker disappeared".to_owned()))?;
        save_worker(&sql, slot, row)?;
        self.register_bootstrap(&claims).await?;
        let key = self.bootstrap_signing_key()?;
        let token = key
            .sign(&claims)
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let response = self
            .provider_call::<_, EnsureWorkerResponse>(
                &pool.initialization.profile,
                "/v1/ensure_worker",
                &EnsureWorkerRequest {
                    pool: pool.initialization.pool.clone(),
                    profile: pool.initialization.profile.clone(),
                    bootstrap_claims: claims,
                    bootstrap_token: token.expose().to_owned(),
                    bootstrap_url: pool.initialization.bootstrap_url.clone(),
                },
            )
            .await?;
        row.worker.lifecycle = ManagedWorkerLifecycle::Launching {
            provider_resource_id: Some(response.provider_resource_id),
        };
        if pool.initialization.pool.service.is_some()
            && row.readiness_started_at_unix_seconds.is_none()
        {
            row.readiness_started_at_unix_seconds = Some(unix_seconds());
        }
        Ok(())
    }

    async fn prove_worker_absence(
        &self,
        pool: &PoolRow,
        row: &mut PoolWorkerRow,
        provider_resource_id: Option<cloudeck_core::ProviderResourceId>,
    ) -> ReconcileResult<()> {
        let absence = self
            .provider_call::<_, ProveAbsenceResponse>(
                &pool.initialization.profile,
                "/v1/prove_absence",
                &ProveAbsenceRequest {
                    target: ProviderWorkerTarget {
                        launch_id: row.worker.launch_id.clone(),
                        provider_resource_id,
                    },
                    profile: pool.initialization.profile.clone(),
                },
            )
            .await?;
        self.revoke_managed_worker(row).await?;
        row.worker.lifecycle = ManagedWorkerLifecycle::Absent {
            proof: absence.proof,
        };
        Ok(())
    }

    async fn register_bootstrap(&self, claims: &BootstrapClaims) -> Result<()> {
        let body = serde_json::to_string(&ManagedWorkerRegistrationRequest {
            claims: claims.clone(),
        })
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let headers = Headers::new();
        headers.set(AUTHORITY_HEADER, GatewayAuthority::Admin.as_str())?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&body)));
        let request =
            Request::new_with_init(&format!("{INTERNAL_ORIGIN}/managed-worker/register"), &init)?;
        let stub = self
            .env
            .durable_object(QUEUE_NAMESPACE_BINDING)?
            .get_by_name(claims.queue_id.as_str())?;
        let response = stub.fetch_with_request(request).await?;
        if response.status_code() >= 300 {
            return Err(worker::Error::RustError(
                "queue rejected managed worker registration".to_owned(),
            ));
        }
        Ok(())
    }

    async fn managed_pool_queue_status(
        &self,
        pool: &PoolRow,
    ) -> Result<ManagedPoolReconcileResponse> {
        let body = serde_json::to_string(&ManagedPoolReconcileRequest {
            pool_id: pool.initialization.pool.pool_id.clone(),
            close_idle_claims: pool.initialization.pool.service.is_none(),
        })
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let headers = Headers::new();
        headers.set(AUTHORITY_HEADER, GatewayAuthority::Admin.as_str())?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&body)));
        let request =
            Request::new_with_init(&format!("{INTERNAL_ORIGIN}/managed-pool/reconcile"), &init)?;
        let stub = self
            .env
            .durable_object(QUEUE_NAMESPACE_BINDING)?
            .get_by_name(pool.initialization.pool.queue_id.as_str())?;
        let mut response = stub.fetch_with_request(request).await?;
        if response.status_code() >= 300 {
            return Err(worker::Error::RustError(
                "queue rejected managed pool reconciliation".to_owned(),
            ));
        }
        response.json().await
    }

    async fn revoke_managed_worker(&self, row: &PoolWorkerRow) -> Result<()> {
        let Some(claims) = row.bootstrap_claims.as_ref() else {
            return Ok(());
        };
        let body = serde_json::to_string(&ManagedWorkerRevocationRequest {
            worker_id: row.worker.worker_id.clone(),
            launch_id: row.worker.launch_id.clone(),
        })
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let headers = Headers::new();
        headers.set(AUTHORITY_HEADER, GatewayAuthority::Admin.as_str())?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&body)));
        let request =
            Request::new_with_init(&format!("{INTERNAL_ORIGIN}/managed-worker/revoke"), &init)?;
        let stub = self
            .env
            .durable_object(QUEUE_NAMESPACE_BINDING)?
            .get_by_name(claims.queue_id.as_str())?;
        let response = stub.fetch_with_request(request).await?;
        if response.status_code() >= 300 {
            return Err(worker::Error::RustError(
                "queue rejected managed worker revocation".to_owned(),
            ));
        }
        Ok(())
    }

    async fn provider_call<T: Serialize, R: DeserializeOwned>(
        &self,
        profile: &WorkerProfile,
        path: &str,
        request: &T,
    ) -> ReconcileResult<R> {
        let body = serde_json::to_string(request)
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let bindings = ProviderAdapter::for_profile(profile).bindings();
        let token = self.env.secret(bindings.token)?.to_string();
        let base_url = self
            .env
            .var(bindings.url)
            .or_else(|_| self.env.secret(bindings.url))
            .map(|value| value.to_string())?;
        let credentials = ProviderCredentials::from_values(bindings, Some(base_url), Some(token))
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let headers = Headers::new();
        headers.set("content-type", "application/json")?;
        headers.set("authorization", &format!("Bearer {}", credentials.token))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&body)));
        let base_url = credentials.base_url.trim_end_matches('/');
        let request = Request::new_with_init(&format!("{base_url}{path}"), &init)?;
        let mut response = Fetch::Request(request).send().await.map_err(|_| {
            ReconcileError::Provider(managed_failure(
                "provider_unavailable",
                "managed provider request outcome is uncertain",
                true,
            ))
        })?;
        let status = response.status_code();
        if status >= 300 {
            return Err(ReconcileError::Provider(provider_http_failure(status)));
        }
        let body = response.text().await.map_err(|_| {
            ReconcileError::Provider(managed_failure(
                "provider_unavailable",
                "managed provider response outcome is uncertain",
                true,
            ))
        })?;
        if body.len() > MAX_PROVIDER_RESPONSE_BYTES {
            return Err(ReconcileError::Provider(managed_failure(
                "provider_contract",
                "managed provider response exceeded its bound",
                false,
            )));
        }
        serde_json::from_str(&body).map_err(|_| {
            ReconcileError::Provider(managed_failure(
                "provider_contract",
                "managed provider response is invalid",
                false,
            ))
        })
    }

    fn bootstrap_signing_key(&self) -> Result<BootstrapSigningKey> {
        let value = self.env.secret(BOOTSTRAP_SIGNING_KEY_BINDING)?.to_string();
        BootstrapSigningKey::new(value).map_err(|error| worker::Error::RustError(error.to_string()))
    }

    fn apply_worker_activities(
        &self,
        sql: &SqlStorage,
        pool: &mut PoolRow,
        queue: &QueueOverviewStatus,
        activities: &BTreeMap<WorkerId, ManagedWorkerActivityStatus>,
    ) -> Result<()> {
        let eligible_demand = replacement_demand(queue) > 0;
        for (slot, mut row) in load_workers(sql)? {
            let Some(status) = activities.get(&row.worker.worker_id) else {
                continue;
            };
            if status.launch_id != row.worker.launch_id {
                continue;
            }
            match status.activity {
                ManagedWorkerActivity::Leased => row.idle_replacement_attempts = 0,
                ManagedWorkerActivity::ClaimsClosed {
                    reason: ManagedClaimsCloseReasonWire::IdleTimeout,
                    closed_at_unix_seconds,
                    ..
                } => {
                    if row.handled_claims_closed_at_unix_seconds == Some(closed_at_unix_seconds) {
                        continue;
                    }
                    row.handled_claims_closed_at_unix_seconds = Some(closed_at_unix_seconds);
                    let decision =
                        idle_timeout_decision(eligible_demand, row.idle_replacement_attempts);
                    row.idle_replacement_attempts = match decision {
                        IdleTimeoutDecision::ScaleDown => 0,
                        IdleTimeoutDecision::Replace { attempt } => attempt,
                        IdleTimeoutDecision::Exhausted { attempts } => attempts,
                    };
                    let exhausted = matches!(decision, IdleTimeoutDecision::Exhausted { .. });
                    row.worker.last_failure = Some(managed_failure(
                        if exhausted {
                            "worker_idle_restart_exhausted"
                        } else {
                            "worker_idle_timeout"
                        },
                        if exhausted {
                            "managed worker replacement also stayed idle with eligible work"
                        } else {
                            "managed worker held no active lease for five minutes"
                        },
                        !exhausted,
                    ));
                    if let Some(provider_resource_id) = provider_resource_id(&row.worker.lifecycle)
                    {
                        row.worker.lifecycle = ManagedWorkerLifecycle::Draining {
                            provider_resource_id,
                        };
                    }
                    if exhausted {
                        pool.draining = true;
                        pool.updated_at_unix_seconds = unix_seconds();
                        console_error!(
                            "Managed pool {} stopped after {} idle worker generations",
                            pool.initialization.pool.pool_id,
                            row.idle_replacement_attempts
                        );
                    } else {
                        console_log!(
                            "Managed worker {} stopped after five idle minutes; replacement={}",
                            row.worker.worker_id,
                            eligible_demand
                        );
                    }
                }
                ManagedWorkerActivity::ClaimsClosed {
                    reason: ManagedClaimsCloseReasonWire::SingleLeaseFinished,
                    closed_at_unix_seconds,
                    ..
                } => {
                    if row.handled_claims_closed_at_unix_seconds == Some(closed_at_unix_seconds) {
                        continue;
                    }
                    row.handled_claims_closed_at_unix_seconds = Some(closed_at_unix_seconds);
                    if let Some(provider_resource_id) = provider_resource_id(&row.worker.lifecycle)
                    {
                        row.worker.lifecycle = ManagedWorkerLifecycle::Draining {
                            provider_resource_id,
                        };
                    }
                }
                ManagedWorkerActivity::PendingBootstrap | ManagedWorkerActivity::Idle { .. } => {}
            }
            save_worker(sql, slot, &row)?;
        }
        Ok(())
    }

    fn record_pool_failure(&self, sql: &SqlStorage, failure: &ManagedWorkerFailure) -> Result<()> {
        for (slot, mut row) in load_workers(sql)? {
            row.worker.last_failure = Some(failure.clone());
            save_worker(sql, slot, &row)?;
        }
        Ok(())
    }

    fn mark_all_draining(&self, sql: &SqlStorage) -> Result<()> {
        for (slot, mut row) in load_workers(sql)? {
            row.worker.lifecycle = match row.worker.lifecycle {
                ManagedWorkerLifecycle::Active {
                    provider_resource_id,
                    ..
                }
                | ManagedWorkerLifecycle::Launching {
                    provider_resource_id: Some(provider_resource_id),
                } => ManagedWorkerLifecycle::Draining {
                    provider_resource_id,
                },
                lifecycle => lifecycle,
            };
            save_worker(sql, slot, &row)?;
        }
        Ok(())
    }

    fn refill_absent_slots(
        &self,
        sql: &SqlStorage,
        pool: &mut PoolRow,
        pending_units: u64,
    ) -> Result<()> {
        let mut remaining = pending_units;
        for (slot, row) in load_workers(sql)? {
            if remaining == 0
                || !matches!(row.worker.lifecycle, ManagedWorkerLifecycle::Absent { .. })
            {
                continue;
            }
            retire_worker(pool, &row.worker)?;
            let launch_id = LaunchId::new();
            let worker_id = WorkerId::new(format!("managed-{slot}-{launch_id}"))
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
            save_worker(
                sql,
                slot,
                &PoolWorkerRow {
                    worker: ManagedWorker {
                        worker_id,
                        launch_id,
                        lifecycle: ManagedWorkerLifecycle::Requested,
                        service_endpoint: None,
                        last_failure: None,
                    },
                    bootstrap_claims: None,
                    readiness_started_at_unix_seconds: None,
                    idle_replacement_attempts: row.idle_replacement_attempts,
                    handled_claims_closed_at_unix_seconds: None,
                },
            )?;
            remaining -= 1;
        }
        save_pool(sql, pool)
    }

    fn reconcile_delay(&self) -> Result<Option<i64>> {
        let sql = self.state.storage().sql();
        create_schema(&sql)?;
        let Some(pool) = load_pool(&sql)? else {
            return Ok(None);
        };
        let workers = load_workers(&sql)?;
        if pool.draining
            && workers.iter().all(|(_, row)| {
                matches!(row.worker.lifecycle, ManagedWorkerLifecycle::Absent { .. })
            })
        {
            return Ok(None);
        }
        let urgent = workers.iter().any(|(_, row)| {
            !matches!(
                row.worker.lifecycle,
                ManagedWorkerLifecycle::Active { .. } | ManagedWorkerLifecycle::Absent { .. }
            )
        });
        Ok(Some(if urgent {
            URGENT_RECONCILE_SECONDS
        } else {
            RECONCILE_SECONDS
        }))
    }

    async fn schedule(&self, at_unix_seconds: i64) -> Result<()> {
        self.state
            .storage()
            .set_alarm(absolute_time(at_unix_seconds.saturating_mul(1_000)))
            .await
    }
}

fn accept_service_endpoint(
    pool: &PoolRow,
    row: &mut PoolWorkerRow,
    observation: &InspectWorkerResponse,
) -> Result<bool> {
    let Some(service) = &pool.initialization.pool.service else {
        if observation.service_endpoint.is_some() {
            return Err(worker::Error::RustError(
                "provider returned an unrequested managed service endpoint".to_owned(),
            ));
        }
        return Ok(true);
    };
    let Some(endpoint) = &observation.service_endpoint else {
        return Ok(false);
    };
    match &pool.initialization.profile.provider {
        ManagedProvider::Modal(_) => {
            endpoint
                .validate_for(service)
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
            if endpoint.host.parse::<std::net::Ipv6Addr>().is_err()
                || endpoint.overlay_device_id.is_some()
                || endpoint.launch_id.is_some()
            {
                return Err(worker::Error::RustError(
                    "Modal returned an invalid private IPv6 service endpoint".to_owned(),
                ));
            }
        }
        ManagedProvider::AwsEc2(_) | ManagedProvider::DigitalOceanDroplet(_) => endpoint
            .validate_for_launch(service, &row.worker.launch_id)
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
        // pool services need a private network and Vast.ai profiles are
        // egress-only, so validation never reaches this arm; it fails closed
        // rather than trusting an endpoint the pool cannot reach privately
        ManagedProvider::VastAi(_) => {
            return Err(worker::Error::RustError(
                "Vast.ai workers do not expose managed services".to_owned(),
            ));
        }
    }
    if row
        .worker
        .service_endpoint
        .as_ref()
        .is_some_and(|current| current != endpoint)
    {
        return Err(worker::Error::RustError(
            "provider changed a managed service endpoint after readiness".to_owned(),
        ));
    }
    row.worker.service_endpoint = Some(endpoint.clone());
    Ok(true)
}

fn service_lifetime_exceeds_limit(pool: &PoolRow) -> bool {
    pool.initialization.pool.service.is_some()
        && pool.initialization.profile.timeout_seconds.get() > MAX_MANAGED_SERVICE_LIFETIME_SECONDS
}

fn replacement_demand(queue: &QueueOverviewStatus) -> u64 {
    if queue.claim_mode != QueueClaimMode::Open || queue.summary.pending_units == 0 {
        return 0;
    }
    let available_leases =
        u64::from(queue.max_active_leases.get()).saturating_sub(queue.summary.leased_units);
    queue.summary.pending_units.min(available_leases)
}

const fn idle_timeout_decision(
    eligible_demand: bool,
    previous_attempts: u8,
) -> IdleTimeoutDecision {
    if !eligible_demand {
        return IdleTimeoutDecision::ScaleDown;
    }
    let attempts = previous_attempts.saturating_add(1);
    if attempts > IDLE_REPLACEMENT_LIMIT {
        IdleTimeoutDecision::Exhausted { attempts }
    } else {
        IdleTimeoutDecision::Replace { attempt: attempts }
    }
}

fn readiness_deadline_exceeded(pool: &PoolRow, row: &PoolWorkerRow, now: i64) -> bool {
    let (Some(service), Some(started_at)) = (
        pool.initialization.pool.service.as_ref(),
        row.readiness_started_at_unix_seconds,
    ) else {
        return false;
    };
    readiness_expired(started_at, service.readiness.deadline_seconds(), now)
}

const fn readiness_expired(started_at: i64, deadline_seconds: u32, now: i64) -> bool {
    now >= started_at.saturating_add(deadline_seconds as i64)
}

fn interruption_failure(observation: &InspectWorkerResponse) -> Option<ManagedWorkerFailure> {
    match observation.interruption {
        Some(WorkerInterruption::CapacityReclaimed)
            if observation.state != ProviderWorkerState::Active =>
        {
            Some(managed_failure(
                "worker_interrupted",
                "provider reclaimed worker capacity",
                true,
            ))
        }
        _ => None,
    }
}

fn record_interruption(
    pool: &mut PoolRow,
    row: &mut PoolWorkerRow,
    observation: &InspectWorkerResponse,
) {
    let Some(failure) = interruption_failure(observation) else {
        return;
    };
    let already_recorded = row
        .worker
        .last_failure
        .as_ref()
        .is_some_and(|current| current.code == "worker_interrupted");
    if !already_recorded {
        pool.interrupted_worker_count = pool.interrupted_worker_count.saturating_add(1);
    }
    row.worker.last_failure = Some(failure);
}

fn managed_failure(code: &str, message: &str, retryable: bool) -> ManagedWorkerFailure {
    ManagedWorkerFailure::new(code, message, retryable)
        .expect("static managed provider failure is valid")
}

fn provider_http_failure(status: u16) -> ManagedWorkerFailure {
    match status {
        408 | 425 | 429 | 500..=599 => managed_failure(
            "provider_unavailable",
            "managed provider operation is temporarily unavailable",
            true,
        ),
        401 | 403 => managed_failure(
            "provider_unauthorized",
            "managed provider rejected CloudDeck authority",
            false,
        ),
        409 => managed_failure(
            "provider_conflict",
            "managed provider state conflicts with the requested identity",
            false,
        ),
        _ => managed_failure(
            "provider_rejected",
            "managed provider rejected the operation",
            false,
        ),
    }
}

fn provider_resource_id(
    lifecycle: &ManagedWorkerLifecycle,
) -> Option<cloudeck_core::ProviderResourceId> {
    match lifecycle {
        ManagedWorkerLifecycle::Launching {
            provider_resource_id,
        }
        | ManagedWorkerLifecycle::Failed {
            provider_resource_id,
            ..
        } => provider_resource_id.clone(),
        ManagedWorkerLifecycle::Active {
            provider_resource_id,
            ..
        }
        | ManagedWorkerLifecycle::Draining {
            provider_resource_id,
        }
        | ManagedWorkerLifecycle::Terminating {
            provider_resource_id,
        } => Some(provider_resource_id.clone()),
        ManagedWorkerLifecycle::Requested | ManagedWorkerLifecycle::Absent { .. } => None,
    }
}

fn retire_worker(pool: &mut PoolRow, worker: &ManagedWorker) -> Result<()> {
    let ManagedWorkerLifecycle::Absent { proof } = &worker.lifecycle else {
        return Err(worker::Error::RustError(
            "managed worker retirement needs absence proof".to_owned(),
        ));
    };
    let commitment = serde_json::to_vec(&(
        pool.retired_absence_digest.as_ref(),
        &worker.worker_id,
        &worker.launch_id,
        proof,
    ))
    .map_err(|error| worker::Error::RustError(error.to_string()))?;
    pool.retired_absence_digest = Some(Sha256Digest::from_bytes(Sha256::digest(commitment).into()));
    pool.retired_worker_count = pool
        .retired_worker_count
        .checked_add(1)
        .ok_or_else(|| worker::Error::RustError("retired worker count overflowed".to_owned()))?;
    Ok(())
}

fn create_schema(sql: &SqlStorage) -> Result<()> {
    sql.exec(
        "CREATE TABLE IF NOT EXISTS pool (singleton INTEGER PRIMARY KEY CHECK (singleton = 0), \
         value TEXT NOT NULL)",
        None,
    )?;
    sql.exec(
        "CREATE TABLE IF NOT EXISTS workers (slot INTEGER PRIMARY KEY, worker_id TEXT NOT NULL \
         UNIQUE, launch_id TEXT NOT NULL UNIQUE, value TEXT NOT NULL)",
        None,
    )?;
    Ok(())
}

fn load_pool(sql: &SqlStorage) -> Result<Option<PoolRow>> {
    let value = sql
        .exec("SELECT value FROM pool WHERE singleton = 0", None)?
        .to_array::<ValueDto>()?
        .into_iter()
        .next();
    value
        .map(|value| decode(&value.value, "managed pool state"))
        .transpose()
}

fn save_pool(sql: &SqlStorage, pool: &PoolRow) -> Result<()> {
    sql.exec(
        "INSERT OR REPLACE INTO pool (singleton, value) VALUES (0, ?)",
        Some(vec![encode(pool)?.into()]),
    )?;
    Ok(())
}

fn load_workers(sql: &SqlStorage) -> Result<Vec<(u16, PoolWorkerRow)>> {
    sql.exec("SELECT slot, value FROM workers ORDER BY slot ASC", None)?
        .to_array::<WorkerValueDto>()?
        .into_iter()
        .map(|value| {
            let slot = u16::try_from(value.slot).map_err(|_| {
                worker::Error::RustError("managed worker slot is invalid".to_owned())
            })?;
            Ok((slot, decode(&value.value, "managed worker state")?))
        })
        .collect()
}

fn save_worker(sql: &SqlStorage, slot: u16, row: &PoolWorkerRow) -> Result<()> {
    sql.exec(
        "INSERT OR REPLACE INTO workers (slot, worker_id, launch_id, value) VALUES (?, ?, ?, ?)",
        Some(vec![
            i64::from(slot).into(),
            row.worker.worker_id.as_str().into(),
            row.worker.launch_id.as_str().into(),
            encode(row)?.into(),
        ]),
    )?;
    Ok(())
}

fn worker_slot(sql: &SqlStorage, worker_id: &WorkerId) -> Result<Option<u16>> {
    sql.exec(
        "SELECT slot FROM workers WHERE worker_id = ?",
        Some(vec![worker_id.as_str().into()]),
    )?
    .to_array::<SlotDto>()?
    .into_iter()
    .next()
    .map(|row| {
        u16::try_from(row.slot)
            .map_err(|_| worker::Error::RustError("managed worker slot is invalid".to_owned()))
    })
    .transpose()
}

fn select_worker(workers: &[(u16, PoolWorkerRow)], next_slot: u16) -> Option<(u16, PoolWorkerRow)> {
    let start = workers
        .iter()
        .position(|(slot, _)| *slot >= next_slot)
        .unwrap_or(0);
    for active_fallback in [false, true] {
        for offset in 0..workers.len() {
            let candidate = &workers[(start + offset) % workers.len()];
            let eligible = if active_fallback {
                matches!(
                    candidate.1.worker.lifecycle,
                    ManagedWorkerLifecycle::Active { .. }
                )
            } else {
                !matches!(
                    candidate.1.worker.lifecycle,
                    ManagedWorkerLifecycle::Active { .. } | ManagedWorkerLifecycle::Absent { .. }
                )
            };
            if eligible {
                return Some(candidate.clone());
            }
        }
    }
    None
}

fn encode(value: &impl Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|error| worker::Error::RustError(error.to_string()))
}

fn decode<T: DeserializeOwned>(value: &str, label: &str) -> Result<T> {
    serde_json::from_str(value)
        .map_err(|_| worker::Error::RustError(format!("stored {label} is invalid")))
}

fn valid_bootstrap_url(value: &str) -> bool {
    value.starts_with("https://") && value.ends_with("/v1/work/bootstrap") && value.len() <= 2048
}

async fn read_json<T: DeserializeOwned>(request: &mut Request) -> Option<T> {
    serde_json::from_str(&request.text().await.ok()?).ok()
}

fn gateway_authority(request: &Request) -> GatewayAuthority {
    request
        .headers()
        .get(AUTHORITY_HEADER)
        .ok()
        .flatten()
        .map_or(GatewayAuthority::Anonymous, |value| {
            GatewayAuthority::parse(&value)
        })
}

fn absolute_time(millis: i64) -> ScheduledTime {
    ScheduledTime::new(js_sys::Date::new(&JsValue::from_f64(millis as f64)))
}

#[derive(Deserialize)]
struct ValueDto {
    value: String,
}

#[derive(Deserialize)]
struct WorkerValueDto {
    slot: i64,
    value: String,
}

#[derive(Deserialize)]
struct SlotDto {
    slot: i64,
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        num::{NonZeroU8, NonZeroU16, NonZeroU32},
    };

    use cloudeck_core::{
        AwsEc2ProviderProfile, CapabilityDigest, ContainerImage, CpuMillis,
        DigitalOceanDropletProviderProfile, InspectWorkerResponse, LaunchId, ManagedPoolId,
        ManagedPoolRequest, ManagedProvider, ManagedReusePolicy, ManagedRuntime, ManagedWorker,
        ManagedWorkerLifecycle, MaximumActiveLeases, MemoryMib, NetworkPolicy, PoolCapacity,
        ProfileDigest, ProviderResourceId, ProviderWorkerState, QueueClaimMode,
        QueueOverviewStatus, QueueState, QueueSummary, RegionName, Sha256Digest,
        VastAiProviderProfile, WorkQueueId, WorkerId, WorkerInterruption, WorkerProfile,
        WorkerProfileId, WorkerTimeoutSeconds,
    };

    use super::{
        IdleTimeoutDecision, MODAL_PROVIDER_TOKEN_BINDING, MODAL_PROVIDER_URL_BINDING,
        ManagedPoolInitializationRequest, PoolRow, PoolWorkerRow, ProviderAdapter,
        ProviderBindingError, ProviderBindings, ProviderCredentials, VAST_PROVIDER_TOKEN_BINDING,
        VAST_PROVIDER_URL_BINDING, VM_PROVIDER_TOKEN_BINDING, VM_PROVIDER_URL_BINDING,
        idle_timeout_decision, interruption_failure, provider_http_failure, readiness_expired,
        replacement_demand, select_worker,
    };

    fn profile(provider: ManagedProvider) -> WorkerProfile {
        WorkerProfile {
            profile_id: WorkerProfileId::new("modal-cpu").unwrap(),
            provider,
            image: ContainerImage::new(
                "registry.example/worker",
                "1".repeat(64).parse::<Sha256Digest>().unwrap(),
            )
            .unwrap(),
            command: vec!["/usr/local/bin/worker".to_owned()],
            cpu_millis: CpuMillis::new(2_000).unwrap(),
            memory_mib: MemoryMib::new(4096).unwrap(),
            timeout_seconds: WorkerTimeoutSeconds::new(3600).unwrap(),
            network: NetworkPolicy::Egress,
            registry_auth_secret: None,
            allowed_secrets: BTreeSet::new(),
            capacity_limit: PoolCapacity::new(4).unwrap(),
            capability_digest: CapabilityDigest::from_sha256([7; 32]),
        }
    }

    fn modal_profile() -> WorkerProfile {
        profile(ManagedProvider::Modal(cloudeck_core::ModalWorkerProfile {
            app_name: "cloudeck-workers".to_owned(),
            runtime: ManagedRuntime::Sandbox,
            region: RegionName::new("us-east").unwrap(),
        }))
    }

    fn aws_profile() -> WorkerProfile {
        profile(ManagedProvider::aws_ec2(AwsEc2ProviderProfile {
            region: RegionName::new("us-east-1").unwrap(),
            subnet: ProviderResourceId::new("subnet-1").unwrap(),
            security_groups: BTreeSet::from([ProviderResourceId::new("sg-1").unwrap()]),
            instance_type: "t3.small".to_owned(),
            ami: "ami-1".to_owned(),
            instance_profile: ProviderResourceId::new("profile-1").unwrap(),
            spot: None,
        }))
    }

    fn digitalocean_profile() -> WorkerProfile {
        profile(ManagedProvider::digital_ocean(
            DigitalOceanDropletProviderProfile {
                region: RegionName::new("nyc1").unwrap(),
                vpc: ProviderResourceId::new("vpc-1").unwrap(),
                firewall: ProviderResourceId::new("firewall-1").unwrap(),
                size: "s-1vcpu-1gb".to_owned(),
                image: "ubuntu-24-04".to_owned(),
            },
        ))
    }

    fn vast_profile() -> WorkerProfile {
        profile(ManagedProvider::vast_ai(VastAiProviderProfile {
            gpu_name: "RTX_4090".to_owned(),
            num_gpus: NonZeroU8::new(1).unwrap(),
            min_reliability_percent: 98,
            max_hourly_price_cents: NonZeroU32::new(75).unwrap(),
            disk_gb: NonZeroU16::new(64).unwrap(),
            min_cuda: None,
            geolocations: BTreeSet::new(),
            verified_only: true,
        }))
    }

    fn worker(slot: u16, lifecycle: ManagedWorkerLifecycle) -> (u16, PoolWorkerRow) {
        (
            slot,
            PoolWorkerRow {
                worker: ManagedWorker {
                    worker_id: WorkerId::new(format!("worker-{slot}")).unwrap(),
                    launch_id: LaunchId::new(),
                    lifecycle,
                    service_endpoint: None,
                    last_failure: None,
                },
                bootstrap_claims: None,
                readiness_started_at_unix_seconds: None,
                idle_replacement_attempts: 0,
                handled_claims_closed_at_unix_seconds: None,
            },
        )
    }

    fn active(slot: u16) -> (u16, PoolWorkerRow) {
        worker(
            slot,
            ManagedWorkerLifecycle::Active {
                provider_resource_id: ProviderResourceId::new(format!("sb-{slot}")).unwrap(),
                authenticated_at_unix_seconds: 1,
            },
        )
    }

    fn queue_status(
        claim_mode: QueueClaimMode,
        pending_units: u64,
        leased_units: u64,
        max_active_leases: u32,
    ) -> QueueOverviewStatus {
        QueueOverviewStatus {
            summary: QueueSummary {
                queue_id: "01912345-6789-7abc-8def-0123456789ab".parse().unwrap(),
                state: QueueState::Active,
                total_units: pending_units + leased_units,
                pending_units,
                leased_units,
                completed_units: 0,
                failed_units: 0,
                cancelled_units: 0,
                reschedule_count: 0,
                attempt_count: leased_units,
                active_workers: 0,
                stale_workers: 0,
                aggregate_rate: None,
                eta_seconds: None,
            },
            max_active_leases: MaximumActiveLeases::new(max_active_leases).unwrap(),
            claim_mode,
        }
    }

    #[test]
    fn reconciliation_prioritizes_incomplete_workers_before_active_workers() {
        let workers = vec![active(0), worker(1, ManagedWorkerLifecycle::Requested)];

        assert_eq!(select_worker(&workers, 0).unwrap().0, 1);
    }

    #[test]
    fn active_worker_inspection_rotates_from_the_persisted_cursor() {
        let workers = vec![active(0), active(1), active(2)];

        assert_eq!(select_worker(&workers, 0).unwrap().0, 0);
        assert_eq!(select_worker(&workers, 1).unwrap().0, 1);
        assert_eq!(select_worker(&workers, 2).unwrap().0, 2);
    }

    #[test]
    fn readiness_deadline_is_inclusive_and_overflow_safe() {
        assert!(!readiness_expired(100, 30, 129));
        assert!(readiness_expired(100, 30, 130));
        assert!(readiness_expired(i64::MAX, 30, i64::MAX));
    }

    #[test]
    fn idle_replacement_needs_open_claims_pending_work_and_lease_capacity() {
        assert_eq!(
            replacement_demand(&queue_status(QueueClaimMode::Open, 3, 1, 4)),
            3
        );
        assert_eq!(
            replacement_demand(&queue_status(QueueClaimMode::Paused, 3, 1, 4)),
            0
        );
        assert_eq!(
            replacement_demand(&queue_status(QueueClaimMode::Open, 0, 1, 4)),
            0
        );
        assert_eq!(
            replacement_demand(&queue_status(QueueClaimMode::Open, 3, 4, 4)),
            0
        );
    }

    #[test]
    fn one_idle_replacement_is_allowed_before_the_pool_stops() {
        assert_eq!(
            idle_timeout_decision(false, 1),
            IdleTimeoutDecision::ScaleDown
        );
        assert_eq!(
            idle_timeout_decision(true, 0),
            IdleTimeoutDecision::Replace { attempt: 1 }
        );
        assert_eq!(
            idle_timeout_decision(true, 1),
            IdleTimeoutDecision::Exhausted { attempts: 2 }
        );
    }

    #[test]
    fn provider_status_classification_separates_retryable_uncertainty() {
        assert!(provider_http_failure(503).retryable);
        assert!(provider_http_failure(429).retryable);
        assert!(!provider_http_failure(409).retryable);
        assert!(!provider_http_failure(401).retryable);
    }

    #[test]
    fn modal_profiles_keep_the_existing_provider_bindings() {
        let adapter = ProviderAdapter::for_profile(&modal_profile());

        assert_eq!(adapter, ProviderAdapter::Modal);
        assert_eq!(
            adapter.bindings(),
            ProviderBindings {
                url: MODAL_PROVIDER_URL_BINDING,
                token: MODAL_PROVIDER_TOKEN_BINDING,
            }
        );
    }

    #[test]
    fn vm_adapter_uses_one_binding_pair_for_vm_providers() {
        assert_eq!(
            ProviderAdapter::Vm.bindings(),
            ProviderBindings {
                url: VM_PROVIDER_URL_BINDING,
                token: VM_PROVIDER_TOKEN_BINDING,
            }
        );
    }

    #[test]
    fn aws_and_digitalocean_profiles_route_to_the_shared_vm_adapter() {
        assert_eq!(
            ProviderAdapter::for_profile(&aws_profile()),
            ProviderAdapter::Vm
        );
        assert_eq!(
            ProviderAdapter::for_profile(&digitalocean_profile()),
            ProviderAdapter::Vm
        );
    }

    #[test]
    fn vast_profiles_route_to_their_own_adapter_and_bindings() {
        assert_eq!(
            ProviderAdapter::for_profile(&vast_profile()),
            ProviderAdapter::VastAi
        );

        let bindings = ProviderAdapter::VastAi.bindings();
        assert_eq!(bindings.url, VAST_PROVIDER_URL_BINDING);
        assert_eq!(bindings.token, VAST_PROVIDER_TOKEN_BINDING);
    }

    #[test]
    fn provider_credentials_require_the_selected_bindings() {
        let bindings = ProviderAdapter::Vm.bindings();

        assert!(matches!(
            ProviderCredentials::from_values(bindings, None, Some("token".to_owned())),
            Err(ProviderBindingError::Missing(binding)) if binding == bindings.url
        ));
        assert!(matches!(
            ProviderCredentials::from_values(bindings, Some("https://vm.example".to_owned()), None,),
            Err(ProviderBindingError::Missing(binding)) if binding == bindings.token
        ));
    }

    fn inspect(state: ProviderWorkerState, interrupted: bool) -> InspectWorkerResponse {
        InspectWorkerResponse {
            provider_resource_id: None,
            state,
            exit_code: None,
            service_endpoint: None,
            interruption: interrupted.then_some(WorkerInterruption::CapacityReclaimed),
        }
    }

    #[test]
    fn interruption_failure_classifies_reclaimed_absent_workers() {
        let failure = interruption_failure(&inspect(ProviderWorkerState::Absent, true)).unwrap();
        assert_eq!(failure.code, "worker_interrupted");
        assert!(failure.retryable);
        assert!(interruption_failure(&inspect(ProviderWorkerState::Active, true)).is_none());
        assert!(interruption_failure(&inspect(ProviderWorkerState::Absent, false)).is_none());
    }

    #[test]
    fn stored_pool_rows_without_the_interruption_counter_decode() {
        let profile = aws_profile();
        let row = PoolRow {
            initialization: ManagedPoolInitializationRequest {
                pool: ManagedPoolRequest {
                    pool_id: ManagedPoolId::new(),
                    queue_id: "01912345-6789-7abc-8def-0123456789ab"
                        .parse::<WorkQueueId>()
                        .unwrap(),
                    profile_id: profile.profile_id.clone(),
                    profile_digest: ProfileDigest::for_profile(&profile).unwrap(),
                    capacity: PoolCapacity::new(1).unwrap(),
                    reuse: ManagedReusePolicy::QueueLifetime,
                    service: None,
                },
                profile,
                bootstrap_url: "https://example.test/v1/work/bootstrap".to_owned(),
            },
            draining: false,
            created_at_unix_seconds: 1,
            updated_at_unix_seconds: 1,
            next_slot: 0,
            retired_worker_count: 0,
            interrupted_worker_count: 4,
            retired_absence_digest: None,
        };
        let mut value = serde_json::to_value(&row).unwrap();
        value
            .as_object_mut()
            .expect("pool row serializes as an object")
            .remove("interrupted_worker_count");
        let decoded: PoolRow = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.interrupted_worker_count, 0);
    }
}
