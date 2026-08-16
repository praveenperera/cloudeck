//! Authenticated Vast.ai HTTP client with pure response parsers.

use std::{env, fmt, io::Read as _, time::Duration};

use reqwest::blocking::{Client, Response};
use serde_json::Value;
use thiserror::Error;
use url::Url;

use crate::api::{
    ApiError, CreateInstanceRequest, InstanceId, InstanceObservation, OfferId, OfferQuery, VastApi,
    VastStatus, create_instance_body, offer_query_body,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_API_URL: &str = "https://console.vast.ai";
/// Vast.ai caps one instance-list page at 25 rows.
const LIST_PAGE_LIMIT: u8 = 25;
/// Every documented Vast.ai response is far below this; a larger body is a bug
/// or a hostile endpoint, and buffering it would be unbounded.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Environment-backed authenticated Vast.ai client.
pub struct VastHttpClient {
    client: Client,
    base_url: Url,
    api_key: String,
}

impl fmt::Debug for VastHttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VastHttpClient")
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

impl VastHttpClient {
    /// Builds a client from `VAST_API_KEY` and the optional `VAST_API_URL`.
    ///
    /// The key is read only here. It can never arrive through a request body.
    pub fn from_env() -> Result<Self, HttpConfigError> {
        let client = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| HttpConfigError::Client)?;
        let api_key = env::var("VAST_API_KEY").map_err(|_| HttpConfigError::Credentials)?;
        if api_key.is_empty() || api_key.chars().any(char::is_control) {
            return Err(HttpConfigError::Credentials);
        }
        let base_url = env::var("VAST_API_URL").unwrap_or_else(|_| DEFAULT_API_URL.to_owned());
        let base_url = Url::parse(&base_url).map_err(|_| HttpConfigError::Endpoint)?;
        // the bearer key is sent on every call, so plaintext is never acceptable
        if base_url.scheme() != "https" {
            return Err(HttpConfigError::Endpoint);
        }
        Ok(Self {
            client,
            base_url,
            api_key,
        })
    }

    fn endpoint(&self, path: &str) -> Result<Url, ApiError> {
        self.base_url
            .join(path)
            .map_err(|_| ApiError::InvalidResponse)
    }

    /// Reads one bounded response into its status and body.
    ///
    /// Neither the API key nor the request body can reach the returned error.
    fn read(response: Result<Response, reqwest::Error>) -> Result<(u16, String), ApiError> {
        let response = response.map_err(|_| ApiError::Uncertain)?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response
            .take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|_| ApiError::Uncertain)?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(ApiError::InvalidResponse);
        }
        String::from_utf8(body)
            .map(|body| (status, body))
            .map_err(|_| ApiError::InvalidResponse)
    }
}

impl VastApi for VastHttpClient {
    fn search_offers(&self, query: &OfferQuery) -> Result<Vec<OfferId>, ApiError> {
        let url = self.endpoint("/api/v0/bundles/")?;
        let (status, body) = Self::read(
            self.client
                .post(url)
                .bearer_auth(&self.api_key)
                .json(&offer_query_body(query))
                .send(),
        )?;
        parse_offers(status, &body)
    }

    fn create_instance(
        &self,
        ask_id: OfferId,
        request: &CreateInstanceRequest,
    ) -> Result<InstanceId, ApiError> {
        let url = self.endpoint(&format!("/api/v0/asks/{ask_id}/"))?;
        // the contract may exist whatever went wrong after the request left, so
        // no failure on this call may look definite to the caller
        let (status, body) = Self::read(
            self.client
                .put(url)
                .bearer_auth(&self.api_key)
                .json(&create_instance_body(request))
                .send(),
        )
        .map_err(|_| ApiError::Uncertain)?;
        parse_created_instance(status, &body)
    }

    fn show_instance(&self, id: InstanceId) -> Result<Option<InstanceObservation>, ApiError> {
        let mut url = self.endpoint(&format!("/api/v0/instances/{id}/"))?;
        url.query_pairs_mut().append_pair("owner", "me");
        let (status, body) = Self::read(self.client.get(url).bearer_auth(&self.api_key).send())?;
        parse_show_instance(status, &body)
    }

    fn find_by_label(&self, label: &str) -> Result<Vec<InstanceObservation>, ApiError> {
        let mut url = self.endpoint("/api/v1/instances")?;
        let filters = serde_json::json!({"label": {"eq": label}});
        url.query_pairs_mut()
            .append_pair("select_filters", &filters.to_string())
            .append_pair("limit", &LIST_PAGE_LIMIT.to_string());
        let (status, body) = Self::read(self.client.get(url).bearer_auth(&self.api_key).send())?;
        parse_instance_list(status, &body)
    }

    fn destroy_instance(&self, id: InstanceId) -> Result<(), ApiError> {
        let url = self.endpoint(&format!("/api/v0/instances/{id}/"))?;
        let (status, body) = Self::read(self.client.delete(url).bearer_auth(&self.api_key).send())?;
        parse_destroy(status, &body)
    }
}

/// Maps one read or delete status that is not a documented success.
fn read_error(status: u16) -> ApiError {
    match status {
        404 => ApiError::NotFound,
        429 => ApiError::RateLimited,
        400..=499 => ApiError::Rejected,
        500..=599 => ApiError::Uncertain,
        other => ApiError::Provider(other),
    }
}

fn decode(body: &str) -> Result<Value, ApiError> {
    serde_json::from_str(body).map_err(|_| ApiError::InvalidResponse)
}

/// Parses one `POST /api/v0/bundles/` response into candidate ask ids.
pub fn parse_offers(status: u16, body: &str) -> Result<Vec<OfferId>, ApiError> {
    if status != 200 {
        return Err(read_error(status));
    }
    let value = decode(body)?;
    let offers = value
        .get("offers")
        .and_then(Value::as_array)
        .ok_or(ApiError::InvalidResponse)?;
    offers
        .iter()
        .map(|offer| {
            offer
                .get("id")
                .and_then(Value::as_u64)
                .map(OfferId::new)
                .ok_or(ApiError::InvalidResponse)
        })
        .collect()
}

/// Parses one `PUT /api/v0/asks/{ask_id}/` response into the new instance id.
///
/// A 5xx or a transport failure is uncertain because Vast.ai has no
/// idempotency key: the contract may exist even though the caller saw an error.
pub fn parse_created_instance(status: u16, body: &str) -> Result<InstanceId, ApiError> {
    match status {
        200 => {}
        404 | 410 => return Err(ApiError::OfferUnavailable),
        429 => return Err(ApiError::RateLimited),
        400..=499 => return Err(ApiError::Rejected),
        500..=599 => return Err(ApiError::Uncertain),
        other => return Err(ApiError::Provider(other)),
    }
    // at 200 the contract exists; an unreadable body hides its id rather than
    // proving that nothing was created, so it must not reset the fence
    let Ok(value) = decode(body) else {
        return Err(ApiError::Uncertain);
    };
    if value.get("success").and_then(Value::as_bool) == Some(false) {
        return Err(ApiError::Rejected);
    }
    value
        .get("new_contract")
        .and_then(Value::as_u64)
        .map(InstanceId::new)
        .ok_or(ApiError::Uncertain)
}

/// Parses one `GET /api/v0/instances/{id}/` response.
///
/// `{"instances": null}` is the provider's absence signal; Vast.ai does not
/// answer 404 for a destroyed instance.
pub fn parse_show_instance(
    status: u16,
    body: &str,
) -> Result<Option<InstanceObservation>, ApiError> {
    // a 404 is not the documented answer for a destroyed instance, but reading
    // it as absence is strictly safer than never terminating the launch
    if status == 404 {
        return Ok(None);
    }
    if status != 200 {
        return Err(read_error(status));
    }
    let value = decode(body)?;
    let instances = value.get("instances").ok_or(ApiError::InvalidResponse)?;
    if instances.is_null() {
        return Ok(None);
    }
    observation(instances).map(Some)
}

/// Parses one `GET /api/v1/instances` page into observations.
///
/// A bounded page cannot prove that nothing matched, so a page that is full or
/// carries a continuation token is [`ApiError::ListIncomplete`] rather than a
/// short answer the adapter would read as absence.
pub fn parse_instance_list(status: u16, body: &str) -> Result<Vec<InstanceObservation>, ApiError> {
    if status != 200 {
        return Err(read_error(status));
    }
    let value = decode(body)?;
    // a 200 that reports failure has listed nothing, so it must not read as
    // an empty match
    if value.get("success").and_then(Value::as_bool) == Some(false) {
        return Err(ApiError::Rejected);
    }
    let instances = value
        .get("instances")
        .and_then(Value::as_array)
        .ok_or(ApiError::InvalidResponse)?;
    let continues = value
        .get("next_token")
        .is_some_and(|token| !token.is_null());
    // `instances_found` is the provider's own match count; a page that holds
    // fewer rows than that count is not the whole answer
    let undercounted = value
        .get("instances_found")
        .and_then(Value::as_u64)
        .is_some_and(|found| found != instances.len() as u64);
    if continues || undercounted || instances.len() >= usize::from(LIST_PAGE_LIMIT) {
        return Err(ApiError::ListIncomplete);
    }
    instances.iter().map(observation).collect()
}

/// Parses one `DELETE /api/v0/instances/{id}/` response.
pub fn parse_destroy(status: u16, _body: &str) -> Result<(), ApiError> {
    match status {
        200 => Ok(()),
        _ => Err(read_error(status)),
    }
}

fn observation(value: &Value) -> Result<InstanceObservation, ApiError> {
    let id = value
        .get("id")
        .and_then(Value::as_u64)
        .map(InstanceId::new)
        .ok_or(ApiError::InvalidResponse)?;
    let status = VastStatus::from_actual_status(
        value
            .get("actual_status")
            .filter(|status| !status.is_null())
            .map(|status| status.as_str().ok_or(ApiError::InvalidResponse))
            .transpose()?,
    );
    let label = value
        .get("label")
        .filter(|label| !label.is_null())
        .map(|label| {
            label
                .as_str()
                .map(str::to_owned)
                .ok_or(ApiError::InvalidResponse)
        })
        .transpose()?;
    Ok(InstanceObservation { id, status, label })
}

/// Client construction failures that never contain credential material.
#[derive(Debug, Error)]
pub enum HttpConfigError {
    /// The HTTP client could not be built.
    #[error("http client could not be built")]
    Client,
    /// `VAST_API_KEY` is missing or malformed.
    #[error("vast.ai credentials are missing")]
    Credentials,
    /// `VAST_API_URL` is not a valid absolute URL.
    #[error("vast.ai endpoint is invalid")]
    Endpoint,
}

#[cfg(test)]
mod tests {
    use super::{
        ApiError, InstanceId, OfferId, VastStatus, parse_created_instance, parse_destroy,
        parse_instance_list, parse_offers, parse_show_instance,
    };

    #[test]
    fn offers_parse_in_response_order() {
        let offers = parse_offers(
            200,
            r#"{"offers": [{"id": 12, "dph_total": 0.2}, {"id": 34, "dph_total": 0.3}]}"#,
        )
        .unwrap();
        assert_eq!(offers, vec![OfferId::new(12), OfferId::new(34)]);
    }

    #[test]
    fn a_rate_limited_search_maps_regardless_of_body_shape() {
        assert_eq!(
            parse_offers(429, "API requests too frequent, try again later"),
            Err(ApiError::RateLimited)
        );
    }

    #[test]
    fn a_gone_ask_is_an_unavailable_offer_and_a_server_error_is_uncertain() {
        assert_eq!(
            parse_created_instance(410, r#"{"error": "no_such_ask"}"#),
            Err(ApiError::OfferUnavailable)
        );
        assert_eq!(
            parse_created_instance(404, r#"{"error": "no_such_ask"}"#),
            Err(ApiError::OfferUnavailable)
        );
        assert_eq!(
            parse_created_instance(502, "gateway"),
            Err(ApiError::Uncertain)
        );
        assert_eq!(
            parse_created_instance(400, r#"{"error": "invalid_args"}"#),
            Err(ApiError::Rejected)
        );
    }

    #[test]
    fn a_created_instance_reports_its_new_contract() {
        assert_eq!(
            parse_created_instance(200, r#"{"success": true, "new_contract": 1234568}"#).unwrap(),
            InstanceId::new(1_234_568)
        );
        assert_eq!(
            parse_created_instance(200, r#"{"success": false, "error": "invalid_args"}"#),
            Err(ApiError::Rejected)
        );
    }

    #[test]
    fn an_unreadable_create_body_at_200_is_uncertain_not_invalid() {
        // the contract exists at 200; reporting a definite failure here would
        // reset the fence and allow a second create for the same launch
        assert_eq!(
            parse_created_instance(200, "not json"),
            Err(ApiError::Uncertain)
        );
        assert_eq!(
            parse_created_instance(200, r#"{"success": true}"#),
            Err(ApiError::Uncertain)
        );
        assert_eq!(
            parse_created_instance(200, r#"{"success": true, "new_contract": "1234"}"#),
            Err(ApiError::Uncertain)
        );
    }

    #[test]
    fn a_null_instances_field_is_the_absence_signal() {
        assert_eq!(
            parse_show_instance(200, r#"{"instances": null}"#).unwrap(),
            None
        );
    }

    #[test]
    fn a_shown_instance_maps_its_actual_status_and_label() {
        let observation = parse_show_instance(
            200,
            r#"{"instances": {"id": 7, "actual_status": "loading", "label": "cloudeck-x"}}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(observation.id, InstanceId::new(7));
        assert_eq!(observation.status, VastStatus::Provisioning);
        assert_eq!(observation.label.as_deref(), Some("cloudeck-x"));
    }

    #[test]
    fn a_null_actual_status_is_provisioning_and_a_null_label_is_absent() {
        let observation = parse_show_instance(
            200,
            r#"{"instances": {"id": 7, "actual_status": null, "label": null}}"#,
        )
        .unwrap()
        .unwrap();
        assert_eq!(observation.status, VastStatus::Provisioning);
        assert_eq!(observation.label, None);
    }

    #[test]
    fn an_empty_label_page_parses_as_no_observations() {
        let observations = parse_instance_list(
            200,
            r#"{"success": true, "instances_found": 0, "total_instances": 42, "instances": [],
                "next_token": null}"#,
        )
        .unwrap();
        assert!(observations.is_empty());
    }

    #[test]
    fn a_bounded_label_page_cannot_be_read_as_absence() {
        assert_eq!(
            parse_instance_list(200, r#"{"instances": [{"id": 1}], "next_token": "abc"}"#),
            Err(ApiError::ListIncomplete)
        );
        let full = (1..=25)
            .map(|id| format!(r#"{{"id": {id}}}"#))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse_instance_list(200, &format!(r#"{{"instances": [{full}]}}"#)),
            Err(ApiError::ListIncomplete)
        );
    }

    #[test]
    fn a_list_that_reports_failure_or_a_higher_match_count_is_not_an_empty_match() {
        assert_eq!(
            parse_instance_list(200, r#"{"success": false, "instances": []}"#),
            Err(ApiError::Rejected)
        );
        assert_eq!(
            parse_instance_list(
                200,
                r#"{"instances_found": 2, "instances": [], "next_token": null}"#
            ),
            Err(ApiError::ListIncomplete)
        );
    }

    #[test]
    fn a_not_found_instance_is_read_as_absence() {
        assert_eq!(
            parse_show_instance(404, r#"{"error": "not_found"}"#).unwrap(),
            None
        );
    }

    #[test]
    fn a_destroy_of_an_absent_instance_reports_not_found() {
        assert_eq!(parse_destroy(200, r#"{"success": true}"#), Ok(()));
        assert_eq!(
            parse_destroy(404, r#"{"success": false, "error": "not_found"}"#),
            Err(ApiError::NotFound)
        );
    }

    #[test]
    fn a_malformed_body_is_an_invalid_response() {
        assert_eq!(
            parse_offers(200, "not json"),
            Err(ApiError::InvalidResponse)
        );
        assert_eq!(
            parse_show_instance(200, r#"{"other": 1}"#),
            Err(ApiError::InvalidResponse)
        );
    }
}
