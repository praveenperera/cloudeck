//! The stateless Worker gateway in front of the queue Durable Objects
//!
//! The gateway owns transport concerns only: routing, request limits, and the
//! two deployment-wide authorities. Every durable decision belongs to the
//! queue's Durable Object, so the gateway forwards the exact request bytes it
//! received. That keeps a completion's retained result identical to what the
//! worker sent, including whitespace and key order.

use cloudeck_core::{
    WORK_PROTOCOL_VERSION, WorkAction, WorkErrorCode, WorkHandshakeRequest, WorkHandshakeResponse,
    WorkHandshakeResult, WorkProtocolError, WorkProtocolRequest, WorkProtocolResponse, WorkQueueId,
    WorkResult, WorkerCredential,
};
use serde::Deserialize;
use worker::{
    Env, Headers, Method, Request, RequestInit, Response, Result, Stub, console_error,
    wasm_bindgen::JsValue,
};

use crate::{
    authority::{
        ADMIN_TOKEN_BINDING, AUTHORITY_HEADER, AuthorityError, DeploymentAuthorities,
        GatewayAuthority, OPERATOR_TOKEN_BINDING, bearer_credential, requires_operator,
    },
    wire::{QueueInitializationRequest, Readiness, RouteError},
};

/// Durable Object namespace binding that holds one object for each queue
pub const QUEUE_NAMESPACE_BINDING: &str = "QUEUES";
/// Maximum bytes accepted in one HTTP request body
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
/// Maximum bytes accepted in one capability handshake body
pub const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

const AUTHORIZATION_HEADER: &str = "authorization";
/// Internal origin for requests the gateway sends to a Durable Object
const INTERNAL_ORIGIN: &str = "https://cloudeck.internal";

/// Routes one inbound request
pub async fn route(request: Request, env: Env) -> Result<Response> {
    match (request.method(), request.path().as_str()) {
        (Method::Get, "/v1/ready") => readiness(&env),
        (Method::Post, "/v1/queues") => initialize_queue(request, &env).await,
        (Method::Get, "/v1/status") => queue_status(request, &env).await,
        (Method::Post, "/v1/work") => work(request, &env).await,
        (Method::Post, "/v1/work/handshake") => handshake(request, &env).await,
        _ => route_error(404, "not_found", "unknown route"),
    }
}

/// Reports whether the deployment can authenticate requests at all
///
/// The reason stays out of the response body: a misconfiguration message would
/// tell an anonymous caller which secret is wrong.
fn readiness(env: &Env) -> Result<Response> {
    let ready = match authorities(env) {
        Ok(_) => true,
        Err(error) => {
            console_error!("cloudeck: gateway is not configured: {error}");
            false
        }
    };
    Response::from_json(&Readiness { ready })
        .map(|response| response.with_status(if ready { 200 } else { 503 }))
}

/// Creates one queue, or confirms that the identical queue already exists
async fn initialize_queue(request: Request, env: &Env) -> Result<Response> {
    let authorities = match authorities(env) {
        Ok(authorities) => authorities,
        Err(error) => return misconfigured(&error),
    };
    let mut request = request;
    let authorization = header(&request, AUTHORIZATION_HEADER);
    if authorities.classify(bearer_credential(authorization.as_deref()).as_ref())
        != GatewayAuthority::Admin
    {
        return route_error(
            401,
            "unauthorized",
            "queue initialization needs the admin token",
        );
    }
    let body = match read_body(&mut request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Ok(initialization) = serde_json::from_str::<QueueInitializationRequest>(&body) else {
        return route_error(
            400,
            "invalid_request",
            "queue initialization body is not valid",
        );
    };
    // a worker token the gateway recognizes as a deployment secret would hand
    // every worker on this queue deployment-wide admin or operator authority; a
    // token the gateway cannot parse at all is the object's rejection to make
    if WorkerCredential::parse(initialization.worker_token.as_str())
        .is_ok_and(|token| authorities.classify(Some(&token)) != GatewayAuthority::Unproven)
    {
        return route_error(
            400,
            "invalid_request",
            "worker_token must differ from the deployment admin and operator secrets",
        );
    }

    let stub = queue_stub(env, &initialization.request.queue_id)?;
    forward(&stub, "/init", GatewayAuthority::Admin, None, Some(body)).await
}

/// Returns queue status, in operator or worker detail
async fn queue_status(request: Request, env: &Env) -> Result<Response> {
    let authorities = match authorities(env) {
        Ok(authorities) => authorities,
        Err(error) => return misconfigured(&error),
    };
    let Some(queue_id) = query_queue_id(&request) else {
        return route_error(
            400,
            "invalid_request",
            "queue_id must be a canonical UUIDv7",
        );
    };
    let authorization = header(&request, AUTHORIZATION_HEADER);
    let authority = authorities.classify(bearer_credential(authorization.as_deref()).as_ref());
    // the admin secret creates queues; reading one needs operator or worker authority
    if !matches!(
        authority,
        GatewayAuthority::Operator | GatewayAuthority::Unproven
    ) {
        return route_error(
            401,
            "unauthorized",
            "status needs an operator or worker token",
        );
    }

    let stub = queue_stub(env, &queue_id)?;
    forward(
        &stub,
        "/status",
        authority,
        unproven_credential(authority, authorization),
        None,
    )
    .await
}

/// Returns the credential only when the queue object still has to verify it
///
/// A queue object resolves an unproven credential against its own verifier and
/// reads the header for nothing else, so a deployment secret never has to leave
/// the gateway.
fn unproven_credential(
    authority: GatewayAuthority,
    authorization: Option<String>,
) -> Option<String> {
    match authority {
        GatewayAuthority::Unproven => authorization,
        _ => None,
    }
}

/// The one envelope field every protocol version is guaranteed to share
///
/// Every other field is version-specific, so this ignores them.
#[derive(Deserialize)]
struct ProtocolVersion {
    version: u16,
}

/// Serves one versioned work-protocol action
async fn work(request: Request, env: &Env) -> Result<Response> {
    let authorities = match authorities(env) {
        Ok(authorities) => authorities,
        Err(error) => {
            console_error!("cloudeck: gateway is not configured: {error}");
            return protocol_error(503, WorkErrorCode::StateUnavailable, true);
        }
    };
    let mut request = request;
    let authorization = header(&request, AUTHORIZATION_HEADER);
    let body = match read_protocol_body(&mut request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    // the version is read before the envelope so that a later protocol version,
    // whose body this build cannot decode, still answers unsupported_version
    let Ok(probe) = serde_json::from_str::<ProtocolVersion>(&body) else {
        return protocol_error(400, WorkErrorCode::InvalidRequest, false);
    };
    if probe.version != WORK_PROTOCOL_VERSION {
        return protocol_error(400, WorkErrorCode::UnsupportedVersion, false);
    }
    let Ok(protocol_request) = serde_json::from_str::<WorkProtocolRequest>(&body) else {
        return protocol_error(400, WorkErrorCode::InvalidRequest, false);
    };

    let authority = authorities.classify(bearer_credential(authorization.as_deref()).as_ref());
    // an operator credential must not be able to claim or complete work, and a
    // worker credential must not be able to cancel or inspect a queue
    let allowed = if requires_operator(&protocol_request.action) {
        authority == GatewayAuthority::Operator
    } else {
        authority == GatewayAuthority::Unproven
    };
    if !allowed {
        return protocol_error(401, WorkErrorCode::Unauthorized, false);
    }

    let stub = queue_stub(env, action_queue_id(&protocol_request.action))?;
    forward(
        &stub,
        "/work",
        authority,
        unproven_credential(authority, authorization),
        Some(body),
    )
    .await
}

/// Negotiates one worker capability document before registration or claim
async fn handshake(request: Request, env: &Env) -> Result<Response> {
    let authorities = match authorities(env) {
        Ok(authorities) => authorities,
        Err(error) => {
            console_error!("cloudeck: gateway is not configured: {error}");
            return handshake_error(503, WorkErrorCode::StateUnavailable, true);
        }
    };
    let mut request = request;
    let authorization = header(&request, AUTHORIZATION_HEADER);
    let body = match read_handshake_body(&mut request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Ok(probe) = serde_json::from_str::<ProtocolVersion>(&body) else {
        return handshake_error(400, WorkErrorCode::InvalidRequest, false);
    };
    if probe.version != WORK_PROTOCOL_VERSION {
        return handshake_error(400, WorkErrorCode::UnsupportedVersion, false);
    }
    let Ok(handshake) = serde_json::from_str::<WorkHandshakeRequest>(&body) else {
        return handshake_error(400, WorkErrorCode::InvalidRequest, false);
    };
    let authority = authorities.classify(bearer_credential(authorization.as_deref()).as_ref());
    if authority != GatewayAuthority::Unproven {
        return handshake_error(401, WorkErrorCode::Unauthorized, false);
    }

    let stub = queue_stub(env, &handshake.queue_id)?;
    forward(
        &stub,
        "/handshake",
        authority,
        unproven_credential(authority, authorization),
        Some(body),
    )
    .await
}

/// Sends a request to the Durable Object that owns one queue
async fn forward(
    stub: &Stub,
    path: &str,
    authority: GatewayAuthority,
    authorization: Option<String>,
    body: Option<String>,
) -> Result<Response> {
    let headers = Headers::new();
    headers.set(AUTHORITY_HEADER, authority.as_str())?;
    if let Some(authorization) = authorization {
        headers.set(AUTHORIZATION_HEADER, &authorization)?;
    }
    let mut init = RequestInit::new();
    init.with_headers(headers);
    match body {
        Some(body) => {
            init.with_method(Method::Post)
                .with_body(Some(JsValue::from_str(&body)));
        }
        None => {
            init.with_method(Method::Get);
        }
    }
    let request = Request::new_with_init(&format!("{INTERNAL_ORIGIN}{path}"), &init)?;
    stub.fetch_with_request(request).await
}

fn queue_stub(env: &Env, queue_id: &WorkQueueId) -> Result<Stub> {
    env.durable_object(QUEUE_NAMESPACE_BINDING)?
        .get_by_name(queue_id.as_str())
}

/// Loads the two deployment authorities from their secret bindings
fn authorities(env: &Env) -> std::result::Result<DeploymentAuthorities, AuthorityError> {
    let admin = secret(env, ADMIN_TOKEN_BINDING)?;
    let operator = secret(env, OPERATOR_TOKEN_BINDING)?;
    DeploymentAuthorities::new(&admin, &operator)
}

fn secret(env: &Env, binding: &'static str) -> std::result::Result<String, AuthorityError> {
    env.secret(binding)
        .map(|secret| secret.to_string())
        .map_err(|_| AuthorityError::Missing(binding))
}

/// Answers a request the deployment cannot authenticate at all
///
/// The specific fault reaches the log, never the caller.
fn misconfigured(error: &AuthorityError) -> Result<Response> {
    console_error!("cloudeck: gateway is not configured: {error}");
    route_error(503, "not_configured", "deployment authorities are unusable")
}

fn header(request: &Request, name: &str) -> Option<String> {
    request.headers().get(name).ok().flatten()
}

fn query_queue_id(request: &Request) -> Option<WorkQueueId> {
    request
        .url()
        .ok()?
        .query_pairs()
        .find(|(key, _)| key == "queue_id")?
        .1
        .parse()
        .ok()
}

/// Reads a bounded request body, answering oversized bodies as a route failure
async fn read_body(request: &mut Request) -> std::result::Result<String, Result<Response>> {
    if declared_length(request).is_some_and(|length| length > MAX_REQUEST_BYTES) {
        return Err(route_error(
            413,
            "request_too_large",
            "request body is too large",
        ));
    }
    let body = request
        .text()
        .await
        .map_err(|_| route_error(400, "invalid_request", "request body is not UTF-8"))?;
    if body.len() > MAX_REQUEST_BYTES {
        return Err(route_error(
            413,
            "request_too_large",
            "request body is too large",
        ));
    }
    Ok(body)
}

/// Reads a bounded request body, answering with the protocol error envelope
async fn read_protocol_body(
    request: &mut Request,
) -> std::result::Result<String, Result<Response>> {
    if declared_length(request).is_some_and(|length| length > MAX_REQUEST_BYTES) {
        return Err(protocol_error(413, WorkErrorCode::RequestTooLarge, false));
    }
    let body = request
        .text()
        .await
        .map_err(|_| protocol_error(400, WorkErrorCode::InvalidRequest, false))?;
    if body.len() > MAX_REQUEST_BYTES {
        return Err(protocol_error(413, WorkErrorCode::RequestTooLarge, false));
    }
    Ok(body)
}

async fn read_handshake_body(
    request: &mut Request,
) -> std::result::Result<String, Result<Response>> {
    if declared_length(request).is_some_and(|length| length > MAX_HANDSHAKE_BYTES) {
        return Err(handshake_error(413, WorkErrorCode::RequestTooLarge, false));
    }
    let body = request
        .text()
        .await
        .map_err(|_| handshake_error(400, WorkErrorCode::InvalidRequest, false))?;
    if body.len() > MAX_HANDSHAKE_BYTES {
        return Err(handshake_error(413, WorkErrorCode::RequestTooLarge, false));
    }
    Ok(body)
}

fn declared_length(request: &Request) -> Option<usize> {
    request
        .headers()
        .get("content-length")
        .ok()
        .flatten()?
        .parse()
        .ok()
}

/// Returns the queue an action addresses
#[must_use]
pub const fn action_queue_id(action: &WorkAction) -> &WorkQueueId {
    match action {
        WorkAction::Register(request) => &request.queue_id,
        WorkAction::Claim(request) => &request.queue_id,
        WorkAction::Renew(request) => &request.lease.queue_id,
        WorkAction::Complete(request) => &request.lease.queue_id,
        WorkAction::Fail(request) => &request.lease.queue_id,
        WorkAction::Heartbeat(request) => &request.queue_id,
        WorkAction::QueueSummary(request) => &request.queue_id,
        WorkAction::WorkerSummaries(request) => &request.queue_id,
        WorkAction::UnitInspection(request) => &request.queue_id,
        WorkAction::Cancel(request) => &request.queue_id,
        WorkAction::Requeue(request) => &request.queue_id,
    }
}

/// Builds a sanitized failure for a route outside the work protocol
pub fn route_error(status: u16, error: &str, message: &str) -> Result<Response> {
    Response::from_json(&RouteError::new(error, message))
        .map(|response| response.with_status(status))
}

/// Builds a structured work-protocol failure envelope
///
/// The message restates the wire code, which is all a transport-level rejection
/// knows. A durable rejection carries a more specific reason and reports it
/// through [`protocol_error_with_message`] instead.
pub fn protocol_error(status: u16, code: WorkErrorCode, retryable: bool) -> Result<Response> {
    let message = code.as_str().replace('_', " ");
    protocol_error_with_message(status, code, &message, retryable)
}

/// Builds a work-protocol failure that carries an already sanitized message
pub fn protocol_error_with_message(
    status: u16,
    code: WorkErrorCode,
    message: &str,
    retryable: bool,
) -> Result<Response> {
    let response = WorkProtocolResponse::new(WorkResult::Error(WorkProtocolError {
        code,
        message: message.to_owned(),
        retryable,
    }));
    Response::from_json(&response).map(|response| response.with_status(status))
}

/// Builds one structured capability-handshake failure envelope
pub fn handshake_error(status: u16, code: WorkErrorCode, retryable: bool) -> Result<Response> {
    let message = code.as_str().replace('_', " ");
    handshake_error_with_message(status, code, &message, retryable)
}

/// Builds a capability-handshake failure with a sanitized message
pub fn handshake_error_with_message(
    status: u16,
    code: WorkErrorCode,
    message: &str,
    retryable: bool,
) -> Result<Response> {
    let response = WorkHandshakeResponse::new(WorkHandshakeResult::Error(WorkProtocolError {
        code,
        message: message.to_owned(),
        retryable,
    }));
    Response::from_json(&response).map(|response| response.with_status(status))
}
