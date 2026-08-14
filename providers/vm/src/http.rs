//! Authenticated HTTP clients for EC2, DigitalOcean, and Tailscale.

use std::{
    collections::BTreeMap,
    env, fmt,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hmac::{Hmac, KeyInit, Mac};
use quick_xml::{Reader, events::Event, name::QName};
use reqwest::{
    blocking::{Client, RequestBuilder, Response},
    header::{AUTHORIZATION, CONTENT_TYPE},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::{
    api::{
        ApiError, DigitalOceanApi, DigitalOceanLaunchRequest, Ec2Api, Ec2LaunchAcceptance,
        Ec2LaunchRequest, Ec2Market, TailscaleApi,
    },
    domain::{
        AuthKeyRequest, ComputeObservation, ComputeState, ComputeStateReason, EphemeralAuthKey,
        ProviderResourceId, TailscaleDevice,
    },
};

type HmacSha256 = Hmac<Sha256>;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Environment-backed authenticated EC2 client.
pub struct Ec2HttpClient {
    client: Client,
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    endpoint_override: Option<Url>,
}

impl fmt::Debug for Ec2HttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ec2HttpClient")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("endpoint_override", &self.endpoint_override)
            .finish()
    }
}

impl Ec2HttpClient {
    /// Builds a client from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and optional session
    /// credentials. No credential can be supplied through a request payload.
    pub fn from_env() -> Result<Self, HttpConfigError> {
        let client = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| HttpConfigError::Client)?;
        let endpoint_override = env::var("AWS_EC2_ENDPOINT")
            .ok()
            .map(|value| Url::parse(&value).map_err(|_| HttpConfigError::Endpoint))
            .transpose()?;
        Ok(Self {
            client,
            access_key_id: required_env("AWS_ACCESS_KEY_ID")?,
            secret_access_key: required_env("AWS_SECRET_ACCESS_KEY")?,
            session_token: env::var("AWS_SESSION_TOKEN").ok(),
            endpoint_override,
        })
    }

    fn endpoint(&self, region: &str) -> Result<Url, ApiError> {
        if let Some(endpoint) = &self.endpoint_override {
            return Ok(endpoint.clone());
        }
        Url::parse(&format!("https://ec2.{region}.amazonaws.com/"))
            .map_err(|_| ApiError::InvalidResponse)
    }

    fn call(
        &self,
        region: &str,
        action: &str,
        mut parameters: BTreeMap<String, String>,
    ) -> Result<Vec<u8>, ApiError> {
        parameters.insert("Action".to_owned(), action.to_owned());
        parameters.insert("Version".to_owned(), "2016-11-15".to_owned());
        let body = form_encode(&parameters);
        let endpoint = self.endpoint(region)?;
        let host = endpoint.host_str().ok_or(ApiError::InvalidResponse)?;
        let (date, timestamp) = amz_timestamp();
        let payload_hash = hex::encode(Sha256::digest(body.as_bytes()));
        let mut canonical_headers = format!(
            "content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:{host}\nx-amz-date:{timestamp}\n"
        );
        let mut signed_headers = "content-type;host;x-amz-date".to_owned();
        if let Some(session_token) = &self.session_token {
            canonical_headers.push_str(&format!("x-amz-security-token:{session_token}\n"));
            signed_headers.push_str(";x-amz-security-token");
        }
        let canonical_request =
            format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
        let scope = format!("{date}/{region}/ec2/aws4_request");
        let signing_key = signing_key(&self.secret_access_key, &date, region, "ec2")?;
        let signature = hex::encode(hmac_bytes(
            &signing_key,
            format!(
                "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
                hex::encode(Sha256::digest(canonical_request.as_bytes()))
            )
            .as_bytes(),
        )?);
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key_id
        );
        let mut request = self
            .client
            .post(endpoint)
            .header(
                CONTENT_TYPE,
                "application/x-www-form-urlencoded; charset=utf-8",
            )
            .header("x-amz-date", timestamp)
            .header(AUTHORIZATION, authorization)
            .body(body);
        if let Some(session_token) = &self.session_token {
            request = request.header("x-amz-security-token", session_token);
        }
        let response = request.send().map_err(|_| ApiError::Transport)?;
        read_ec2_response(response)
    }
}

impl Ec2Api for Ec2HttpClient {
    fn describe_by_client_token(
        &self,
        region: &str,
        client_token: &str,
    ) -> Result<Option<ComputeObservation>, ApiError> {
        let mut parameters = BTreeMap::new();
        parameters.insert("Filter.1.Name".to_owned(), "client-token".to_owned());
        parameters.insert("Filter.1.Value.1".to_owned(), client_token.to_owned());
        let xml = self.call(region, "DescribeInstances", parameters)?;
        parse_ec2_describe(&xml)
    }

    fn run_instance(&self, request: &Ec2LaunchRequest) -> Result<Ec2LaunchAcceptance, ApiError> {
        let xml = self.call(
            &request.region,
            "RunInstances",
            run_instance_parameters(request),
        )?;
        let provider_resource_id = first_xml_text(&xml, b"instanceId")
            .ok_or(ApiError::InvalidResponse)
            .and_then(|id| ProviderResourceId::new(id).map_err(|_| ApiError::InvalidResponse))?;
        Ok(Ec2LaunchAcceptance {
            observation: ComputeObservation {
                provider_resource_id,
                state: ComputeState::Active,
                exit_code: None,
                state_reason: None,
            },
            spot_instance_request_id: first_xml_text(&xml, b"spotInstanceRequestId"),
        })
    }

    fn describe_instance(
        &self,
        region: &str,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<ComputeObservation, ApiError> {
        let mut parameters = BTreeMap::new();
        parameters.insert(
            "InstanceId.1".to_owned(),
            provider_resource_id.as_str().to_owned(),
        );
        let xml = self.call(region, "DescribeInstances", parameters)?;
        parse_ec2_describe(&xml)?.ok_or(ApiError::NotFound)
    }

    fn terminate_instance(
        &self,
        region: &str,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<(), ApiError> {
        let mut parameters = BTreeMap::new();
        parameters.insert(
            "InstanceId.1".to_owned(),
            provider_resource_id.as_str().to_owned(),
        );
        let xml = self.call(region, "TerminateInstances", parameters)?;
        if first_xml_text(&xml, b"instanceId").is_some() {
            Ok(())
        } else {
            Err(ApiError::InvalidResponse)
        }
    }
}

/// Environment-backed authenticated DigitalOcean client.
pub struct DigitalOceanHttpClient {
    client: Client,
    token: String,
    base_url: Url,
}

impl fmt::Debug for DigitalOceanHttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DigitalOceanHttpClient")
            .field("token", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl DigitalOceanHttpClient {
    /// Builds a client from `DIGITALOCEAN_TOKEN` and optional `DIGITALOCEAN_API_URL`.
    pub fn from_env() -> Result<Self, HttpConfigError> {
        let client = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| HttpConfigError::Client)?;
        let base_url = env::var("DIGITALOCEAN_API_URL")
            .unwrap_or_else(|_| "https://api.digitalocean.com/".to_owned());
        Ok(Self {
            client,
            token: required_env("DIGITALOCEAN_TOKEN")?,
            base_url: Url::parse(&base_url).map_err(|_| HttpConfigError::Endpoint)?,
        })
    }

    fn request(&self, request: RequestBuilder) -> Result<Vec<u8>, ApiError> {
        read_response(
            request
                .bearer_auth(&self.token)
                .header(CONTENT_TYPE, "application/json")
                .send()
                .map_err(|_| ApiError::Transport)?,
        )
    }

    fn url(&self, path: &str) -> Result<Url, ApiError> {
        self.base_url
            .join(path)
            .map_err(|_| ApiError::InvalidResponse)
    }

    fn resource_url(&self, resource_id: &str) -> Result<Url, ApiError> {
        append_path_segment(self.url("v2/droplets/")?, resource_id)
    }
}

impl DigitalOceanApi for DigitalOceanHttpClient {
    fn find_droplet(
        &self,
        region: &str,
        name: &str,
        tags: &[String],
    ) -> Result<Option<ComputeObservation>, ApiError> {
        let tag_filter = tags.first().ok_or(ApiError::InvalidResponse)?;
        let url = self.url("v2/droplets")?;
        let body = self.request(self.client.get(url).query(&[
            ("name", name),
            ("tag_name", tag_filter),
            ("per_page", "200"),
        ]))?;
        let list: DropletList =
            serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)?;
        if list
            .links
            .as_ref()
            .and_then(|links| links.pages.as_ref())
            .and_then(|pages| pages.next.as_ref())
            .is_some()
        {
            return Err(ApiError::Ambiguous);
        }
        let matching = list.droplets.into_iter().filter(|droplet| {
            droplet.name == name
                && droplet
                    .region
                    .as_ref()
                    .is_some_and(|region_value| region_value.slug == region)
                && tags
                    .iter()
                    .all(|tag| droplet.tags.iter().any(|candidate| candidate == tag))
        });
        let mut matching = matching.map(compute_from_droplet);
        let Some(first) = matching.next() else {
            return Ok(None);
        };
        if matching.next().is_some() {
            return Err(ApiError::Ambiguous);
        }
        Ok(Some(first?))
    }

    fn create_droplet(
        &self,
        request: &DigitalOceanLaunchRequest,
    ) -> Result<ComputeObservation, ApiError> {
        let url = self.url("v2/droplets")?;
        let body = serde_json::to_value(DropletCreate {
            name: &request.name,
            region: &request.region,
            size: &request.size,
            image: &request.image,
            vpc_uuid: &request.vpc,
            user_data: &request.user_data,
            ssh_keys: &request.ssh_keys,
            tags: &request.tags,
        })
        .map_err(|_| ApiError::InvalidResponse)?;
        let response = self.request(self.client.post(url).json(&body))?;
        let response: DropletResponse =
            serde_json::from_slice(&response).map_err(|_| ApiError::InvalidResponse)?;
        compute_from_droplet(response.droplet)
    }

    fn ensure_firewall(
        &self,
        firewall_id: &str,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<(), ApiError> {
        let url = append_path_segment(self.url("v2/firewalls/")?, firewall_id)?;
        let url = append_path_segment(url, "droplets")?;
        let body = serde_json::json!({
            "droplet_ids": [provider_resource_id.as_str().parse::<i64>().map_err(|_| ApiError::InvalidResponse)?]
        });
        let _ = self.request(self.client.post(url).json(&body))?;
        Ok(())
    }

    fn describe_droplet(
        &self,
        provider_resource_id: &ProviderResourceId,
    ) -> Result<ComputeObservation, ApiError> {
        let url = self.resource_url(provider_resource_id.as_str())?;
        let body = self.request(self.client.get(url))?;
        let response: DropletResponse =
            serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)?;
        compute_from_droplet(response.droplet)
    }

    fn delete_droplet(&self, provider_resource_id: &ProviderResourceId) -> Result<(), ApiError> {
        let url = self.resource_url(provider_resource_id.as_str())?;
        let _ = self.request(self.client.delete(url))?;
        Ok(())
    }
}

/// Environment-backed authenticated Tailscale API client.
pub struct TailscaleHttpClient {
    client: Client,
    auth: TailscaleAuth,
    base_url: Url,
}

enum TailscaleAuth {
    ApiKey(String),
    OAuth {
        client_id: String,
        client_secret: String,
        token: Mutex<Option<CachedToken>>,
    },
}

struct CachedToken {
    value: String,
    expires_at: Instant,
}

impl fmt::Debug for TailscaleAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiKey(_) => formatter.write_str("ApiKey([REDACTED])"),
            Self::OAuth { .. } => formatter.write_str("OAuth([REDACTED])"),
        }
    }
}

impl fmt::Debug for TailscaleHttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TailscaleHttpClient")
            .field("auth", &self.auth)
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl TailscaleHttpClient {
    /// Builds a client from OAuth credentials or `TAILSCALE_API_KEY`.
    pub fn from_env() -> Result<Self, HttpConfigError> {
        let client = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| HttpConfigError::Client)?;
        let base_url = env::var("TAILSCALE_API_URL")
            .unwrap_or_else(|_| "https://api.tailscale.com/".to_owned());
        let oauth_client_id = env::var("TAILSCALE_CLIENT_ID").ok();
        let oauth_client_secret = env::var("TAILSCALE_CLIENT_SECRET").ok();
        let auth = match (oauth_client_id, oauth_client_secret) {
            (Some(client_id), Some(client_secret)) => TailscaleAuth::OAuth {
                client_id: validate_env_value("TAILSCALE_CLIENT_ID", client_id)?,
                client_secret: validate_env_value("TAILSCALE_CLIENT_SECRET", client_secret)?,
                token: Mutex::new(None),
            },
            (Some(_), None) | (None, Some(_)) => {
                return Err(HttpConfigError::MissingCredential(
                    "TAILSCALE_CLIENT_ID and TAILSCALE_CLIENT_SECRET",
                ));
            }
            (None, None) => TailscaleAuth::ApiKey(required_env("TAILSCALE_API_KEY")?),
        };
        Ok(Self {
            client,
            auth,
            base_url: Url::parse(&base_url).map_err(|_| HttpConfigError::Endpoint)?,
        })
    }

    fn request(&self, request: RequestBuilder) -> Result<Vec<u8>, ApiError> {
        let request = match self.authorization()? {
            RequestAuthorization::Basic(username) => request.basic_auth(username, Some("")),
            RequestAuthorization::Bearer(token) => request.bearer_auth(token),
        };
        read_response(
            request
                .header(CONTENT_TYPE, "application/json")
                .send()
                .map_err(|_| ApiError::Transport)?,
        )
    }

    fn url(&self, path: &str) -> Result<Url, ApiError> {
        self.base_url
            .join(path)
            .map_err(|_| ApiError::InvalidResponse)
    }

    fn authorization(&self) -> Result<RequestAuthorization, ApiError> {
        match &self.auth {
            TailscaleAuth::ApiKey(api_key) => Ok(RequestAuthorization::Basic(api_key.clone())),
            TailscaleAuth::OAuth {
                client_id,
                client_secret,
                token,
            } => {
                let mut cached = token.lock().map_err(|_| ApiError::Transport)?;
                if let Some(cached_token) = cached.as_ref()
                    && cached_token.expires_at > Instant::now()
                {
                    return Ok(RequestAuthorization::Bearer(cached_token.value.clone()));
                }
                let endpoint = self.url("api/v2/oauth/token")?;
                let response = self
                    .client
                    .post(endpoint)
                    .basic_auth(client_id, Some(client_secret))
                    .form(&[("grant_type", "client_credentials")])
                    .send()
                    .map_err(|_| ApiError::Transport)?;
                let body = read_response(response)?;
                let token_response: OAuthTokenResponse =
                    serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)?;
                if token_response.access_token.is_empty() {
                    return Err(ApiError::InvalidResponse);
                }
                let expires_in = token_response.expires_in.unwrap_or(300).max(30);
                let value = token_response.access_token;
                let authorization = RequestAuthorization::Bearer(value.clone());
                *cached = Some(CachedToken {
                    value,
                    expires_at: Instant::now()
                        .checked_add(Duration::from_secs(expires_in.saturating_sub(15)))
                        .unwrap_or_else(Instant::now),
                });
                Ok(authorization)
            }
        }
    }
}

enum RequestAuthorization {
    Basic(String),
    Bearer(String),
}

impl TailscaleApi for TailscaleHttpClient {
    fn count_managed_devices(&self, tailnet: &str, tag: &str) -> Result<u32, ApiError> {
        let devices = self.list_devices(tailnet)?;
        Ok(devices
            .into_iter()
            .filter(|device| device.tags.iter().any(|candidate| candidate == tag))
            .count() as u32)
    }

    fn create_auth_key(&self, request: &AuthKeyRequest) -> Result<EphemeralAuthKey, ApiError> {
        let url = self.tailnet_url(&request.tailnet, "keys")?;
        let body = AuthKeyCreate {
            capabilities: AuthKeyCapabilities {
                devices: AuthKeyDevices {
                    create: AuthKeyCreateOptions {
                        reusable: false,
                        ephemeral: true,
                        preauthorized: true,
                        tags: vec![request.tag.clone()],
                    },
                },
            },
            expiry_seconds: request.expiry_seconds,
        };
        let response = self.request(self.client.post(url).json(&body))?;
        let response: AuthKeyResponse =
            serde_json::from_slice(&response).map_err(|_| ApiError::InvalidResponse)?;
        EphemeralAuthKey::from_provider(response.key).map_err(ApiError::InvalidData)
    }

    fn find_device(
        &self,
        tailnet: &str,
        hostname: &str,
        tag: &str,
    ) -> Result<Vec<TailscaleDevice>, ApiError> {
        self.list_devices(tailnet)?
            .into_iter()
            .filter(|device| {
                device.hostname == hostname && device.tags.iter().any(|candidate| candidate == tag)
            })
            .map(to_tailscale_device)
            .collect::<Result<Vec<_>, _>>()
    }

    fn get_device(&self, device_id: &str) -> Result<Option<TailscaleDevice>, ApiError> {
        let url = append_path_segment(self.url("api/v2/device/")?, device_id)?;
        match self.request(self.client.get(url)) {
            Ok(body) => {
                let device: RawDevice =
                    serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)?;
                Ok(Some(to_tailscale_device(device)?))
            }
            Err(ApiError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn delete_device(&self, device_id: &str) -> Result<(), ApiError> {
        let url = append_path_segment(self.url("api/v2/device/")?, device_id)?;
        match self.request(self.client.delete(url)) {
            Ok(_) | Err(ApiError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

impl TailscaleHttpClient {
    fn list_devices(&self, tailnet: &str) -> Result<Vec<RawDevice>, ApiError> {
        let url = self.tailnet_url(tailnet, "devices")?;
        let body = self.request(self.client.get(url))?;
        let response: DeviceList =
            serde_json::from_slice(&body).map_err(|_| ApiError::InvalidResponse)?;
        if response
            .next_page_token
            .as_deref()
            .is_some_and(|token| !token.is_empty())
        {
            return Err(ApiError::InvalidResponse);
        }
        Ok(response.devices)
    }

    fn tailnet_url(&self, tailnet: &str, resource: &str) -> Result<Url, ApiError> {
        let url = append_path_segment(self.url("api/v2/tailnet/")?, tailnet)?;
        append_path_segment(url, resource)
    }
}

#[derive(Debug, Deserialize)]
struct DropletList {
    #[serde(default)]
    droplets: Vec<RawDroplet>,
    #[serde(default)]
    links: Option<DropletLinks>,
}

#[derive(Debug, Deserialize)]
struct DropletLinks {
    #[serde(default)]
    pages: Option<DropletPageLinks>,
}

#[derive(Debug, Deserialize)]
struct DropletPageLinks {
    #[serde(default)]
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DropletResponse {
    droplet: RawDroplet,
}

#[derive(Debug, Deserialize)]
struct RawDroplet {
    id: i64,
    name: String,
    status: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    region: Option<RawDropletRegion>,
}

#[derive(Debug, Deserialize)]
struct RawDropletRegion {
    slug: String,
}

#[derive(Debug, Serialize)]
struct DropletCreate<'a> {
    name: &'a str,
    region: &'a str,
    size: &'a str,
    image: &'a str,
    vpc_uuid: &'a str,
    user_data: &'a str,
    ssh_keys: &'a [String],
    tags: &'a [String],
}

fn compute_from_droplet(droplet: RawDroplet) -> Result<ComputeObservation, ApiError> {
    let provider_resource_id =
        ProviderResourceId::new(droplet.id.to_string()).map_err(|_| ApiError::InvalidResponse)?;
    let state = match droplet.status.as_str() {
        "active" | "new" => ComputeState::Active,
        "off" | "archive" | "deleting" => ComputeState::Exited,
        _ => return Err(ApiError::InvalidResponse),
    };
    Ok(ComputeObservation {
        provider_resource_id,
        state,
        exit_code: None,
        state_reason: None,
    })
}

#[derive(Debug, Deserialize)]
struct DeviceList {
    #[serde(default)]
    devices: Vec<RawDevice>,
    #[serde(rename = "nextPageToken")]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawDevice {
    #[serde(alias = "nodeId")]
    id: Option<String>,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    addresses: Vec<String>,
}

fn to_tailscale_device(device: RawDevice) -> Result<TailscaleDevice, ApiError> {
    let addresses = device.addresses.clone();
    TailscaleDevice::new(
        device.id.ok_or(ApiError::InvalidResponse)?,
        device.hostname,
        device.tags,
    )
    .and_then(|device| device.with_addresses(addresses))
    .map_err(ApiError::InvalidData)
}

#[derive(Debug, Serialize)]
struct AuthKeyCreate {
    capabilities: AuthKeyCapabilities,
    #[serde(rename = "expirySeconds")]
    expiry_seconds: u32,
}

#[derive(Debug, Serialize)]
struct AuthKeyCapabilities {
    devices: AuthKeyDevices,
}

#[derive(Debug, Serialize)]
struct AuthKeyDevices {
    create: AuthKeyCreateOptions,
}

#[derive(Debug, Serialize)]
struct AuthKeyCreateOptions {
    reusable: bool,
    ephemeral: bool,
    preauthorized: bool,
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AuthKeyResponse {
    key: String,
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    expires_in: Option<u64>,
}

fn read_response(response: Response) -> Result<Vec<u8>, ApiError> {
    let status = response.status().as_u16();
    if !response.status().is_success() {
        return Err(ApiError::from_http_status(status));
    }
    response
        .bytes()
        .map(|bytes| bytes.to_vec())
        .map_err(|_| ApiError::Transport)
}

fn read_ec2_response(response: Response) -> Result<Vec<u8>, ApiError> {
    let status = response.status().as_u16();
    let body = response
        .bytes()
        .map(|bytes| bytes.to_vec())
        .map_err(|_| ApiError::Transport)?;
    if response_status_success(status) {
        return Ok(body);
    }
    Err(classify_ec2_error(status, &body))
}

pub(crate) fn classify_ec2_error(status: u16, body: &[u8]) -> ApiError {
    match first_xml_text(body, b"Code") {
        Some(code) => ApiError::from_ec2_error(status, &code),
        None => ApiError::from_http_status(status),
    }
}

pub(crate) fn run_instance_parameters(request: &Ec2LaunchRequest) -> BTreeMap<String, String> {
    let mut parameters = BTreeMap::new();
    parameters.insert("ImageId".to_owned(), request.image_id.clone());
    parameters.insert("InstanceType".to_owned(), request.instance_type.clone());
    parameters.insert("ClientToken".to_owned(), request.client_token.clone());
    parameters.insert(
        "UserData".to_owned(),
        BASE64.encode(request.user_data.as_bytes()),
    );
    parameters.insert("SubnetId".to_owned(), request.subnet.clone());
    parameters.insert(
        "IamInstanceProfile.Name".to_owned(),
        request.instance_profile.clone(),
    );
    parameters.insert("MinCount".to_owned(), "1".to_owned());
    parameters.insert("MaxCount".to_owned(), "1".to_owned());
    for (index, security_group) in request.security_groups.iter().enumerate() {
        parameters.insert(
            format!("SecurityGroupId.{}", index + 1),
            security_group.clone(),
        );
    }
    for (index, (key, value)) in request.tags.iter().enumerate() {
        let index = index + 1;
        parameters.insert(format!("TagSpecification.1.Tag.{index}.Key"), key.clone());
        parameters.insert(
            format!("TagSpecification.1.Tag.{index}.Value"),
            value.clone(),
        );
    }
    parameters.insert(
        "TagSpecification.1.ResourceType".to_owned(),
        "instance".to_owned(),
    );
    if matches!(request.market, Ec2Market::Spot) {
        parameters.insert(
            "InstanceMarketOptions.MarketType".to_owned(),
            "spot".to_owned(),
        );
        parameters.insert(
            "InstanceMarketOptions.SpotOptions.SpotInstanceType".to_owned(),
            "one-time".to_owned(),
        );
        parameters.insert(
            "InstanceMarketOptions.SpotOptions.InstanceInterruptionBehavior".to_owned(),
            "terminate".to_owned(),
        );
        for (index, (key, value)) in request.tags.iter().enumerate() {
            let index = index + 1;
            parameters.insert(format!("TagSpecification.2.Tag.{index}.Key"), key.clone());
            parameters.insert(
                format!("TagSpecification.2.Tag.{index}.Value"),
                value.clone(),
            );
        }
        parameters.insert(
            "TagSpecification.2.ResourceType".to_owned(),
            "spot-instances-request".to_owned(),
        );
    }
    parameters
}

fn response_status_success(status: u16) -> bool {
    (200..=299).contains(&status)
}

fn append_path_segment(mut url: Url, segment: &str) -> Result<Url, ApiError> {
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|_| ApiError::InvalidResponse)?;
        path.push(segment);
    }
    Ok(url)
}

pub(crate) fn parse_ec2_describe(xml: &[u8]) -> Result<Option<ComputeObservation>, ApiError> {
    let ids = xml_text_values(xml, b"instanceId")?;
    let Some(provider_id) = ids.first() else {
        return Ok(None);
    };
    if ids.iter().any(|id| id != provider_id) || ids.len() > 1 {
        return Err(ApiError::Ambiguous);
    }
    let state_name = xml_instance_state(xml)?.unwrap_or_else(|| "unknown".to_owned());
    let state = match state_name.as_str() {
        "pending" | "running" | "stopping" | "shutting-down" => ComputeState::Active,
        "stopped" => ComputeState::Exited,
        "terminated" => ComputeState::Absent,
        _ => return Err(ApiError::InvalidResponse),
    };
    let state_reason = xml_state_reason_code(xml)?.and_then(|code| {
        (code == "Server.SpotInstanceTermination").then_some(ComputeStateReason::SpotInterruption)
    });
    Ok(Some(ComputeObservation {
        provider_resource_id: ProviderResourceId::new(provider_id.clone())
            .map_err(|_| ApiError::InvalidResponse)?,
        state,
        exit_code: None,
        state_reason,
    }))
}

fn xml_text_values(xml: &[u8], element: &[u8]) -> Result<Vec<String>, ApiError> {
    let mut reader = Reader::from_reader(xml);
    let mut buffer = Vec::new();
    let mut values = Vec::new();
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(start)) if start.name().as_ref() == element => {
                let value = reader
                    .read_text(QName(element))
                    .map_err(|_| ApiError::InvalidResponse)?;
                values.push(
                    value
                        .decode()
                        .map_err(|_| ApiError::InvalidResponse)?
                        .into_owned(),
                );
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => return Err(ApiError::InvalidResponse),
        }
        buffer.clear();
    }
    Ok(values)
}

fn first_xml_text(xml: &[u8], element: &[u8]) -> Option<String> {
    xml_text_values(xml, element).ok()?.into_iter().next()
}

fn xml_state_reason_code(xml: &[u8]) -> Result<Option<String>, ApiError> {
    let mut reader = Reader::from_reader(xml);
    let mut buffer = Vec::new();
    let mut in_state_reason = false;
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(start)) if start.name().as_ref() == b"stateReason" => {
                in_state_reason = true;
            }
            Ok(Event::Start(start)) if in_state_reason && start.name().as_ref() == b"code" => {
                let value = reader
                    .read_text(QName(b"code"))
                    .map_err(|_| ApiError::InvalidResponse)?;
                let value = value
                    .decode()
                    .map_err(|_| ApiError::InvalidResponse)?
                    .into_owned();
                return Ok(Some(value));
            }
            Ok(Event::End(end)) if end.name().as_ref() == b"stateReason" => {
                in_state_reason = false;
            }
            Ok(Event::Eof) => return Ok(None),
            Ok(_) => {}
            Err(_) => return Err(ApiError::InvalidResponse),
        }
        buffer.clear();
    }
}

fn xml_instance_state(xml: &[u8]) -> Result<Option<String>, ApiError> {
    let mut reader = Reader::from_reader(xml);
    let mut buffer = Vec::new();
    let mut in_instance_state = false;
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(start)) if start.name().as_ref() == b"instanceState" => {
                in_instance_state = true;
            }
            Ok(Event::Start(start)) if in_instance_state && start.name().as_ref() == b"name" => {
                let value = reader
                    .read_text(QName(b"name"))
                    .map_err(|_| ApiError::InvalidResponse)?;
                let value = value
                    .decode()
                    .map_err(|_| ApiError::InvalidResponse)?
                    .into_owned();
                return Ok(Some(value));
            }
            Ok(Event::End(end)) if end.name().as_ref() == b"instanceState" => {
                in_instance_state = false;
            }
            Ok(Event::Eof) => return Ok(None),
            Ok(_) => {}
            Err(_) => return Err(ApiError::InvalidResponse),
        }
        buffer.clear();
    }
}

fn form_encode(values: &BTreeMap<String, String>) -> String {
    values
        .iter()
        .map(|(key, value)| format!("{}={}", aws_uri_encode(key), aws_uri_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn aws_uri_encode(value: &str) -> String {
    value
        .bytes()
        .flat_map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                vec![byte as char]
            }
            _ => format!("%{byte:02X}").chars().collect(),
        })
        .collect()
}

fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Result<Vec<u8>, ApiError> {
    let date_key = hmac_bytes(format!("AWS4{secret}").as_bytes(), date.as_bytes())?;
    let region_key = hmac_bytes(&date_key, region.as_bytes())?;
    let service_key = hmac_bytes(&region_key, service.as_bytes())?;
    hmac_bytes(&service_key, b"aws4_request")
}

fn hmac_bytes(key: &[u8], value: &[u8]) -> Result<Vec<u8>, ApiError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| ApiError::InvalidResponse)?;
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn amz_timestamp() -> (String, String) {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let days = seconds / 86_400;
    let seconds_of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    let date = format!("{year:04}{month:02}{day:02}");
    let timestamp = format!("{date}T{hour:02}{minute:02}{second:02}Z");
    (date, timestamp)
}

// Howard Hinnant's civil calendar conversion, kept local to avoid a second time dependency
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = (if days >= 0 { days } else { days - 146_096 }) / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    let year = year + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

fn required_env(name: &'static str) -> Result<String, HttpConfigError> {
    let value = env::var(name).map_err(|_| HttpConfigError::MissingCredential(name))?;
    validate_env_value(name, value)
}

fn validate_env_value(name: &'static str, value: String) -> Result<String, HttpConfigError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(HttpConfigError::MissingCredential(name));
    }
    Ok(value)
}

/// Configuration failures before a provider client starts.
#[derive(Debug, Error)]
pub enum HttpConfigError {
    /// A required environment credential is missing or malformed.
    #[error("required provider environment credential is missing or malformed: {0}")]
    MissingCredential(&'static str),
    /// The HTTP client could not be initialized.
    #[error("HTTP client could not be initialized")]
    Client,
    /// An endpoint environment value is malformed.
    #[error("provider endpoint is malformed")]
    Endpoint,
}

#[cfg(test)]
mod tests {
    use super::{classify_ec2_error, parse_ec2_describe, run_instance_parameters};
    use crate::{
        api::{ApiError, Ec2LaunchRequest, Ec2Market},
        domain::{ComputeState, ComputeStateReason, ProviderResourceId},
    };
    use std::collections::BTreeMap;

    fn launch_request(market: Ec2Market) -> Ec2LaunchRequest {
        let mut tags = BTreeMap::new();
        tags.insert("Name".to_owned(), "cloudeck-worker".to_owned());
        Ec2LaunchRequest {
            region: "us-east-1".to_owned(),
            image_id: "ami-1".to_owned(),
            instance_type: "t3.small".to_owned(),
            subnet: "subnet-1".to_owned(),
            security_groups: vec!["sg-1".to_owned()],
            instance_profile: "profile".to_owned(),
            client_token: "token".to_owned(),
            name: "cloudeck-worker".to_owned(),
            user_data: "user-data".to_owned(),
            tags,
            market,
        }
    }

    #[test]
    fn run_instance_parameters_add_spot_market_and_request_tags_only_for_spot() {
        let on_demand = run_instance_parameters(&launch_request(Ec2Market::OnDemand));
        assert!(!on_demand.contains_key("InstanceMarketOptions.MarketType"));
        assert!(!on_demand.contains_key("TagSpecification.2.ResourceType"));

        let spot = run_instance_parameters(&launch_request(Ec2Market::Spot));
        assert_eq!(
            spot.get("InstanceMarketOptions.MarketType")
                .map(String::as_str),
            Some("spot")
        );
        assert_eq!(
            spot.get("InstanceMarketOptions.SpotOptions.SpotInstanceType")
                .map(String::as_str),
            Some("one-time")
        );
        assert_eq!(
            spot.get("InstanceMarketOptions.SpotOptions.InstanceInterruptionBehavior")
                .map(String::as_str),
            Some("terminate")
        );
        assert!(!spot.keys().any(|key| key.contains("MaxPrice")));
        assert_eq!(
            spot.get("TagSpecification.2.ResourceType")
                .map(String::as_str),
            Some("spot-instances-request")
        );
        assert_eq!(
            spot.get("TagSpecification.2.Tag.1.Key").map(String::as_str),
            Some("Name")
        );
    }

    #[test]
    fn classify_ec2_error_maps_capacity_and_defense_in_depth_codes() {
        let capacity = br#"<Response><Errors><Error><Code>InsufficientInstanceCapacity</Code></Error></Errors></Response>"#;
        assert_eq!(
            classify_ec2_error(500, capacity),
            ApiError::CapacityUnavailable
        );
        let mismatch = br#"<Response><Errors><Error><Code>IdempotentParameterMismatch</Code></Error></Errors></Response>"#;
        assert_eq!(classify_ec2_error(400, mismatch), ApiError::Ambiguous);
        let throttle = br#"<Response><Errors><Error><Code>RequestLimitExceeded</Code></Error></Errors></Response>"#;
        assert_eq!(classify_ec2_error(400, throttle), ApiError::RateLimited);
        let missing = br#"<Response><Errors><Error><Code>InvalidInstanceID.NotFound</Code></Error></Errors></Response>"#;
        assert_eq!(classify_ec2_error(400, missing), ApiError::NotFound);
        let quota = br#"<Response><Errors><Error><Code>MaxSpotInstanceCountExceeded</Code></Error></Errors></Response>"#;
        assert_eq!(classify_ec2_error(400, quota), ApiError::Rejected);
    }

    #[test]
    fn parse_ec2_describe_maps_spot_state_reason_inside_state_reason() {
        let xml = br#"
            <DescribeInstancesResponse>
              <reservationSet>
                <item>
                  <instancesSet>
                    <item>
                      <instanceId>i-abc</instanceId>
                      <instanceState><code>48</code><name>terminated</name></instanceState>
                      <stateReason><code>Server.SpotInstanceTermination</code><message>reclaimed</message></stateReason>
                    </item>
                  </instancesSet>
                </item>
              </reservationSet>
            </DescribeInstancesResponse>
        "#;
        let observation = parse_ec2_describe(xml).unwrap().unwrap();
        assert_eq!(
            observation.provider_resource_id,
            ProviderResourceId::new("i-abc").unwrap()
        );
        assert_eq!(observation.state, ComputeState::Absent);
        assert_eq!(
            observation.state_reason,
            Some(ComputeStateReason::SpotInterruption)
        );
    }
}
