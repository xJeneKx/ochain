//! Shared bounded HTTP body readers, JSON-RPC client helpers, and secret/URL validators.
use std::time::Duration;

use eyre::{Result, ensure, eyre};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use serde::de::DeserializeOwned;

/// Reads a Hyper incoming body up to `limit` bytes within `timeout_dur`, rejecting oversized
/// or malformed `Content-Length` headers upfront before allocating or reading body chunks.
pub async fn read_hyper_body_limited(
    req: Request<Incoming>,
    limit: usize,
    timeout_dur: Duration,
    label: &str,
) -> std::result::Result<Vec<u8>, (StatusCode, String)> {
    let mut cap_hint = 0usize;
    if let Some(raw_len) = req.headers().get(http::header::CONTENT_LENGTH) {
        let len_str = raw_len
            .to_str()
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid Content-Length".to_string()))?;
        let parsed = len_str
            .trim()
            .parse::<usize>()
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid Content-Length".to_string()))?;
        if parsed > limit {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("{label} exceeds {limit} bytes"),
            ));
        }
        cap_hint = parsed.min(64 * 1024);
    }

    let read_fut = async {
        let mut out = Vec::with_capacity(cap_hint);
        let mut body = req.into_body();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            if let Some(chunk) = frame.data_ref() {
                if out.len().saturating_add(chunk.len()) > limit {
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!("{label} exceeds {limit} bytes"),
                    ));
                }
                out.extend_from_slice(chunk);
            }
        }
        Ok(out)
    };

    match tokio::time::timeout(timeout_dur, read_fut).await {
        Ok(res) => res,
        Err(_) => Err((
            StatusCode::REQUEST_TIMEOUT,
            format!("{label} read timed out"),
        )),
    }
}

/// Sanitizes an outgoing `reqwest::Error` so internal upstream validator/peer URLs never leak.
pub fn sanitize_reqwest_error(err: reqwest::Error) -> String {
    if err.is_timeout() {
        "upstream request timed out".to_string()
    } else if err.is_connect() {
        "upstream connection failed".to_string()
    } else {
        err.without_url().to_string()
    }
}

/// Typed error returned by [`read_reqwest_body_limited_typed`] so callers can distinguish
/// deterministic size-cap rejections (`TooLarge`) from upstream transport/timeout failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyReadError {
    TooLarge { label: String, limit: usize },
    TimedOut { label: String },
    Transport(String),
}

impl std::fmt::Display for BodyReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { label, limit } => write!(f, "{label} exceeds {limit} bytes"),
            Self::TimedOut { label } => write!(f, "{label} body read timed out"),
            Self::Transport(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for BodyReadError {}

/// Reads an outgoing `reqwest::Response` up to `limit` bytes within `timeout_dur`, returning
/// a typed [`BodyReadError`] distinguishing size overflow from transport/timeout failures.
pub async fn read_reqwest_body_limited_typed(
    mut response: reqwest::Response,
    limit: usize,
    timeout_dur: Duration,
    label: &str,
) -> std::result::Result<Vec<u8>, BodyReadError> {
    if let Some(len) = response.content_length()
        && len > limit as u64
    {
        return Err(BodyReadError::TooLarge {
            label: label.to_string(),
            limit,
        });
    }
    let read_fut = async {
        let mut out = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| BodyReadError::Transport(sanitize_reqwest_error(e)))?
        {
            if out.len().saturating_add(chunk.len()) > limit {
                return Err(BodyReadError::TooLarge {
                    label: label.to_string(),
                    limit,
                });
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    };
    tokio::time::timeout(timeout_dur, read_fut)
        .await
        .map_err(|_| BodyReadError::TimedOut {
            label: label.to_string(),
        })?
}

/// Reads an outgoing `reqwest::Response` up to `limit` bytes within `timeout_dur`.
pub async fn read_reqwest_body_limited_with_timeout(
    response: reqwest::Response,
    limit: usize,
    timeout_dur: Duration,
    label: &str,
) -> std::result::Result<Vec<u8>, String> {
    read_reqwest_body_limited_typed(response, limit, timeout_dur, label)
        .await
        .map_err(|e| e.to_string())
}

/// Reads an outgoing `reqwest::Response` up to `limit` bytes within a bounded wall-clock
/// deadline (`10s`), checking `content_length()` upfront.
pub async fn read_reqwest_body_limited(
    response: reqwest::Response,
    limit: usize,
    label: &str,
) -> std::result::Result<Vec<u8>, String> {
    read_reqwest_body_limited_with_timeout(response, limit, Duration::from_secs(10), label).await
}

/// Typed error returned by [`rpc_post_typed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcPostError {
    Transport(String),
    TooLarge(String),
    HttpClient(u16),
    HttpServer(u16),
    JsonRpc(String),
    Decode(String),
}

impl RpcPostError {
    pub fn is_transport(&self) -> bool {
        matches!(self, Self::Transport(_) | Self::HttpServer(_))
    }
}

impl std::fmt::Display for RpcPostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(msg) | Self::TooLarge(msg) | Self::Decode(msg) => f.write_str(msg),
            Self::HttpClient(code) | Self::HttpServer(code) => {
                write!(f, "upstream HTTP status {code}")
            }
            Self::JsonRpc(msg) => write!(f, "JSON-RPC error: {msg}"),
        }
    }
}

impl std::error::Error for RpcPostError {}

fn default_none<T>() -> Option<T> {
    None
}

fn deserialize_present_result<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: DeserializeOwned,
{
    <Option<T> as serde::Deserialize>::deserialize(deserializer).map(Some)
}

#[derive(serde::Deserialize)]
struct JsonRpcEnvelope<T: DeserializeOwned> {
    #[serde(default = "default_none", deserialize_with = "deserialize_present_result")]
    result: Option<Option<T>>,
    #[serde(default)]
    error: Option<serde_json::Value>,
}

fn decode_json_rpc_result<T: DeserializeOwned>(body: &[u8]) -> std::result::Result<T, RpcPostError> {
    let env: JsonRpcEnvelope<T> = serde_json::from_slice(body)
        .map_err(|e| RpcPostError::Decode(format!("invalid JSON-RPC reply: {e}")))?;
    if let Some(err) = env.error.filter(|v| !v.is_null()) {
        return Err(RpcPostError::JsonRpc(err.to_string()));
    }
    match env.result {
        Some(Some(res)) => Ok(res),
        Some(None) => serde_json::from_value(serde_json::Value::Null)
            .map_err(|e| RpcPostError::Decode(format!("invalid JSON-RPC result: {e}"))),
        None => Err(RpcPostError::Decode("missing JSON-RPC result field".into())),
    }
}

/// Executes a bounded JSON-RPC 2.0 POST call, streaming directly into `T` without an
/// intermediate `serde_json::Value` DOM tree and returning typed errors.
pub async fn rpc_post_typed<T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    method: &str,
    params: serde_json::Value,
    timeout_dur: Duration,
    max_bytes: usize,
) -> std::result::Result<T, RpcPostError> {
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let resp = http
        .post(url)
        .timeout(timeout_dur)
        .json(&payload)
        .send()
        .await
        .map_err(|e| RpcPostError::Transport(sanitize_reqwest_error(e)))?;
    if !resp.status().is_success() {
        let code = resp.status().as_u16();
        return Err(if (400..500).contains(&code) {
            RpcPostError::HttpClient(code)
        } else {
            RpcPostError::HttpServer(code)
        });
    }
    let body = read_reqwest_body_limited_typed(resp, max_bytes, timeout_dur, "upstream RPC response")
        .await
        .map_err(|err| match err {
            BodyReadError::TooLarge { .. } => RpcPostError::TooLarge(err.to_string()),
            BodyReadError::TimedOut { .. } | BodyReadError::Transport(_) => {
                RpcPostError::Transport(err.to_string())
            }
        })?;
    decode_json_rpc_result(&body)
}

/// Executes a bounded JSON-RPC 2.0 POST call, strictly checking the JSON-RPC `error` field before
/// deserializing `result` into `T`.
pub async fn rpc_post<T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    method: &str,
    params: serde_json::Value,
    timeout_dur: Duration,
    max_bytes: usize,
) -> std::result::Result<T, String> {
    rpc_post_typed(http, url, method, params, timeout_dur, max_bytes)
        .await
        .map_err(|e| e.to_string())
}

/// Validates a 32..=512 character printable ASCII secret (no whitespace or control bytes).
pub fn validate_ascii_secret(secret: &str, name: &str) -> Result<()> {
    ensure!(
        (32..=512).contains(&secret.len()) && secret.bytes().all(|b| (33..=126).contains(&b)),
        "{name} must be a 32-512 character printable ASCII secret"
    );
    Ok(())
}

/// Validates an `http://` or `https://` URL without whitespace, control bytes, or credentials,
/// returning a normalized URL string without trailing slashes.
pub fn validate_http_url(raw: &str, name: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    ensure!(!trimmed.is_empty(), "{name} must not be empty");
    ensure!(
        !trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
        "invalid {name}: URL must not contain whitespace or control characters"
    );
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| eyre!("invalid {name} URL"))?;
    ensure!(
        (parsed.scheme() == "http" || parsed.scheme() == "https") && parsed.host_str().is_some(),
        "invalid {name}: expected http:// or https:// URL with valid host"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "invalid {name}: URL must not contain credentials"
    );
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    struct MinimalReceipt {
        #[serde(rename = "blockNumber")]
        block_number: Option<String>,
        #[serde(rename = "blockHash")]
        block_hash: Option<String>,
    }

    #[test]
    fn decode_json_rpc_result_streams_minimal_types_and_classifies_errors() {
        // Large ignored fields (e.g. logs) deserialize directly without a Value DOM tree.
        let body = br#"{"jsonrpc":"2.0","id":1,"result":{"blockNumber":"0x62","blockHash":"0xabc","logs":[{"data":"0xdeadbeef"}]}}"#;
        let parsed: Option<MinimalReceipt> = decode_json_rpc_result(body).expect("receipt");
        assert_eq!(
            parsed,
            Some(MinimalReceipt {
                block_number: Some("0x62".into()),
                block_hash: Some("0xabc".into()),
            })
        );

        // Null result deserializes to None for Option<T> and fails for non-optional T.
        let null_body = br#"{"jsonrpc":"2.0","id":1,"result":null}"#;
        let none_res: Option<MinimalReceipt> = decode_json_rpc_result(null_body).expect("null");
        assert_eq!(none_res, None);
        assert!(matches!(
            decode_json_rpc_result::<MinimalReceipt>(null_body),
            Err(RpcPostError::Decode(_))
        ));

        // Missing both `result` and `error` must fail with Decode even for Option<T>.
        let empty_body = br#"{"jsonrpc":"2.0","id":1}"#;
        assert!(matches!(
            decode_json_rpc_result::<Option<MinimalReceipt>>(empty_body),
            Err(RpcPostError::Decode(_))
        ));

        // JSON-RPC error takes precedence and is NOT a transport failure.
        let err_body = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}"#;
        let err = decode_json_rpc_result::<Option<MinimalReceipt>>(err_body).unwrap_err();
        assert!(matches!(err, RpcPostError::JsonRpc(_)));
        assert!(!err.is_transport());
        assert!(!RpcPostError::TooLarge("exceeds 8 bytes".into()).is_transport());
        assert!(!RpcPostError::HttpClient(400).is_transport());
        assert!(RpcPostError::HttpServer(502).is_transport());
        assert!(RpcPostError::Transport("timeout".into()).is_transport());
    }
}
