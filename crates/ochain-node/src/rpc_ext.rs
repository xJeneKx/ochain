use std::sync::{Arc, OnceLock};

use jsonrpsee::{
    core::{RpcResult, async_trait},
    proc_macros::rpc,
    types::ErrorObjectOwned,
};
use ochain_types::{
    FORCE_APP_TAG, ForceManifest, MAX_FORCE_RAW_TX_BYTES, decode_raw_tx_hex, validate_force_tx,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::service::SharedNodeState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainStatusRpc {
    pub role: String,
    pub chain_id: u64,
    pub epoch: u64,
    pub view: u64,
    pub soft_height: u64,
    pub soft_hash: String,
    pub finalized_height: u64,
    pub finalized_hash: String,
    pub finalized_state_root: String,
    pub last_processed_mci: i64,
    pub active_bp: String,
    pub fee_recipient: String,
    pub active_version: String,
    pub version_supported: bool,
    #[serde(default)]
    pub recovering: bool,
    #[serde(default)]
    pub unavailable_reason: Option<String>,
    pub pending_forces: usize,
    pub recovery_ms: u64,
    pub obyte_now_ts: u64,
    pub last_valid_bp_obyte_ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadInfoRpc {
    pub height: u64,
    pub hash: String,
    pub state_root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitForceResult {
    pub unit: String,
    pub tx_hash: String,
    pub sender_eth: String,
}

#[rpc(server, namespace = "ochain")]
pub trait OchainExtApi {
    #[method(name = "chainStatus")]
    async fn chain_status(&self) -> RpcResult<ChainStatusRpc>;

    #[method(name = "softHead")]
    async fn soft_head(&self) -> RpcResult<HeadInfoRpc>;

    #[method(name = "finalizedHead")]
    async fn finalized_head(&self) -> RpcResult<HeadInfoRpc>;

    #[method(name = "governance")]
    async fn governance(&self) -> RpcResult<serde_json::Value>;

    #[method(name = "forceQueue")]
    async fn force_queue(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> RpcResult<serde_json::Value>;

    #[method(name = "blockUnit")]
    async fn block_unit(&self, height: u64) -> RpcResult<Option<String>>;

    #[method(name = "submitForce")]
    async fn submit_force(
        &self,
        raw_tx_hex: String,
        submit_token: String,
    ) -> RpcResult<SubmitForceResult>;
}

pub struct OchainRpcExt {
    pub state_cell: Arc<OnceLock<Arc<SharedNodeState>>>,
}

impl OchainRpcExt {
    fn state(&self) -> RpcResult<&Arc<SharedNodeState>> {
        self.state_cell
            .get()
            .ok_or_else(|| rpc_err(-32000, "node service still initializing"))
    }
}

fn rpc_err(code: i32, msg: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(code, msg.into(), None::<()>)
}

#[derive(Debug, Clone, Serialize)]
struct ForceQueueEntrySummary {
    tx_hash: String,
    sender: String,
    nonce: u64,
    gas_limit: u64,
    max_fee_per_gas: String,
    max_priority_fee_per_gas: String,
    forced_at_mci: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    eligible_at_mci: Option<u64>,
    forced_at_obyte_ts: u64,
    raw_tx_len: usize,
}

fn authorize_force_submit_with_expected(
    expected: Option<&str>,
    provided: &str,
) -> RpcResult<()> {
    let Some(expected) = expected else {
        return Err(rpc_err(-32001, "force submission is not configured"));
    };
    crate::http_util::validate_ascii_secret(expected, "OCHAIN_FORCE_SUBMIT_TOKEN")
        .map_err(|_| rpc_err(-32001, "force submission is not configured"))?;
    if provided.len() > 512
        || crate::http_util::validate_ascii_secret(provided, "submit_token").is_err()
    {
        return Err(rpc_err(-32001, "force submission authentication required"));
    }
    let expected_hash = Sha256::digest(expected.as_bytes());
    let provided_hash = Sha256::digest(provided.as_bytes());
    if !bool::from(expected_hash.as_slice().ct_eq(provided_hash.as_slice())) {
        return Err(rpc_err(-32001, "force submission authentication required"));
    }
    Ok(())
}

fn authorize_force_submit(provided: &str) -> RpcResult<()> {
    let mut expected = std::env::var("OCHAIN_FORCE_SUBMIT_TOKEN").ok();
    let res = authorize_force_submit_with_expected(expected.as_deref(), provided);
    if let Some(ref mut s) = expected {
        s.zeroize();
    }
    res
}

fn is_url_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
}

fn is_loopback_endpoint_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.starts_with("127.0.0.1:")
        || lower.starts_with("[::1]:")
        || lower.starts_with("::1]:")
        || lower.starts_with("localhost:")
        || lower == "127.0.0.1"
        || lower == "[::1]"
        || lower == "::1"
        || lower == "localhost"
}

fn is_filesystem_path_token(token: &str) -> bool {
    // Unix absolute paths like `/var/lib/ochain/...` or `/tmp/foo`
    if let Some(rest) = token.strip_prefix('/')
        && !rest.is_empty()
        && rest.bytes().any(|b| b.is_ascii_alphanumeric())
    {
        return true;
    }
    // Relative Unix/Windows paths like `./ochain-checkpoint.json` or `../ochain-votes/...`
    if token.starts_with("./")
        || token.starts_with("../")
        || token.starts_with(".\\")
        || token.starts_with("..\\")
    {
        return true;
    }
    // Windows drive paths like `C:\...` or UNC paths `\\server\...`
    let bytes = token.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    if token.starts_with("\\\\") && token.len() > 2 {
        return true;
    }
    false
}

fn split_word_delims(word: &str) -> (&str, &str, &str) {
    let lead_trim = |c: char| matches!(c, '(' | '{' | '"' | '\'' | '`');
    let trail_trim =
        |c: char| matches!(c, ')' | '}' | '"' | '\'' | '`' | ',' | ';' | ':' | '.');
    let mut prefix_len = word.find(|c: char| !lead_trim(c)).unwrap_or(word.len());
    // Strip leading `[` only when it is not an IPv6 bracketed literal like `[::1]` / `[::1]:8651`.
    while word[prefix_len..].starts_with('[') && !word[prefix_len..].starts_with("[::") {
        prefix_len += 1;
    }
    let mut suffix_start = word[prefix_len..]
        .rfind(|c: char| !trail_trim(c))
        .map(|i| {
            prefix_len + i + word[prefix_len + i..].chars().next().map_or(0, char::len_utf8)
        })
        .unwrap_or(prefix_len);
    // Strip trailing `]` only when it does not close an IPv6 bracketed literal.
    while suffix_start > prefix_len
        && word[prefix_len..suffix_start].ends_with(']')
        && !word[prefix_len..suffix_start].starts_with("[::")
    {
        suffix_start -= 1;
    }
    (
        &word[..prefix_len],
        &word[prefix_len..suffix_start],
        &word[suffix_start..],
    )
}

fn redact_token_value(core: &str) -> Option<&'static str> {
    if is_url_token(core) {
        Some("[redacted-url]")
    } else if is_loopback_endpoint_token(core) {
        Some("[redacted-endpoint]")
    } else if is_filesystem_path_token(core) {
        Some("[redacted-path]")
    } else {
        None
    }
}

/// Sanitizes internal node error strings before returning them in `ochain_chainStatus.unavailable_reason`
/// so local filesystem paths and loopback/internal URLs are never leaked while preserving safe
/// operational diagnostics (e.g. `awaiting archive sha256=...`, `replay from genesis`).
fn sanitize_unavailable_reason(raw: &str) -> String {
    const MAX_LEN: usize = 256;
    let normalized: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut out = String::with_capacity(normalized.len().min(MAX_LEN));
    for (idx, word) in normalized.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let (prefix, core, suffix) = split_word_delims(word);
        if let Some(redacted) = redact_token_value(core) {
            out.push_str(prefix);
            out.push_str(redacted);
            out.push_str(suffix);
        } else if let Some((k, v)) = core.split_once('=') {
            let (v_pre, v_core, v_suf) = split_word_delims(v);
            if let Some(redacted) = redact_token_value(v_core) {
                out.push_str(prefix);
                out.push_str(k);
                out.push('=');
                out.push_str(v_pre);
                out.push_str(redacted);
                out.push_str(v_suf);
                out.push_str(suffix);
            } else {
                out.push_str(word);
            }
        } else {
            out.push_str(word);
        }
    }
    if out.len() > MAX_LEN {
        let mut end = MAX_LEN;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

#[async_trait]
impl OchainExtApiServer for OchainRpcExt {
    async fn chain_status(&self) -> RpcResult<ChainStatusRpc> {
        let state = self.state()?;
        let is_recovering = state.recovering.load(std::sync::atomic::Ordering::Acquire);
        let rt = state.runtime.read();
        Ok(ChainStatusRpc {
            role: state.role_str().to_string(),
            chain_id: state.cfg.chain_id,
            epoch: rt.gov.epoch,
            view: rt.view,
            soft_height: rt.soft_height,
            soft_hash: format!("{:#x}", rt.soft_hash),
            finalized_height: rt.finalized_height,
            finalized_hash: format!("{:#x}", rt.finalized_hash),
            finalized_state_root: format!("{:#x}", rt.finalized_state_root),
            last_processed_mci: rt.last_processed_mci,
            active_bp: rt.gov.active_bp.obyte_address.clone(),
            fee_recipient: format!("{:#x}", rt.gov.active_bp.fee_recipient),
            active_version: rt.gov.active_version.clone(),
            version_supported: rt.version_supported,
            recovering: is_recovering,
            unavailable_reason: rt
                .sync_issue
                .as_deref()
                .map(sanitize_unavailable_reason)
                .or_else(|| is_recovering.then(|| "recovering".into()))
                .or_else(|| {
                    rt.gov
                        .origin_mismatched
                        .then(|| "governance origin mismatch".into())
                }),
            pending_forces: rt.force_registry.len(),
            recovery_ms: rt.recovery_ms,
            obyte_now_ts: rt.obyte_now_ts,
            last_valid_bp_obyte_ts: rt.last_valid_bp_obyte_ts,
        })
    }

    async fn soft_head(&self) -> RpcResult<HeadInfoRpc> {
        let state = self.state()?;
        let rt = state.runtime.read();
        Ok(HeadInfoRpc {
            height: rt.soft_height,
            hash: format!("{:#x}", rt.soft_hash),
            state_root: format!("{:#x}", rt.soft_state_root),
        })
    }

    async fn finalized_head(&self) -> RpcResult<HeadInfoRpc> {
        let state = self.state()?;
        let rt = state.runtime.read();
        Ok(HeadInfoRpc {
            height: rt.finalized_height,
            hash: format!("{:#x}", rt.finalized_hash),
            state_root: format!("{:#x}", rt.finalized_state_root),
        })
    }

    async fn governance(&self) -> RpcResult<serde_json::Value> {
        let state = self.state()?;
        let gov = state.runtime.read().gov.clone();
        serde_json::to_value(&gov).map_err(|e| rpc_err(-32603, e.to_string()))
    }

    async fn force_queue(
        &self,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> RpcResult<serde_json::Value> {
        let state = self.state()?;
        let start = offset.unwrap_or(0);
        let cap = limit.unwrap_or(100).min(100);
        // Copy only a bounded, `raw_tx`-free summary slice and release `runtime.read()`
        // before JSON serialization.
        let items: Vec<ForceQueueEntrySummary> = {
            let rt = state.runtime.read();
            rt.force_registry
                .pending_sorted_refs()
                .into_iter()
                .skip(start)
                .take(cap)
                .map(|f| ForceQueueEntrySummary {
                    tx_hash: format!("{:#x}", f.tx_hash),
                    sender: format!("{:#x}", f.sender),
                    nonce: f.nonce,
                    gas_limit: f.gas_limit,
                    max_fee_per_gas: f.max_fee_per_gas.to_string(),
                    max_priority_fee_per_gas: f.max_priority_fee_per_gas.to_string(),
                    forced_at_mci: f.forced_at_mci,
                    eligible_at_mci: f.eligible_at_mci,
                    forced_at_obyte_ts: f.forced_at_obyte_ts,
                    raw_tx_len: f.raw_tx.len(),
                })
                .collect()
        };
        serde_json::to_value(&items).map_err(|e| rpc_err(-32603, e.to_string()))
    }

    async fn block_unit(&self, height: u64) -> RpcResult<Option<String>> {
        let state = self.state()?;
        let unit = {
            let rt = state.runtime.read();
            rt.batch_units
                .binary_search_by(|r| {
                    if r.to_height < height {
                        std::cmp::Ordering::Less
                    } else if r.from_height > height {
                        std::cmp::Ordering::Greater
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .ok()
                .map(|idx| rt.batch_units[idx].unit.clone())
        };
        Ok(unit)
    }

    async fn submit_force(
        &self,
        raw_tx_hex: String,
        submit_token: String,
    ) -> RpcResult<SubmitForceResult> {
        authorize_force_submit(&submit_token)?;
        let state = self.state()?;
        if state.recovering.load(std::sync::atomic::Ordering::Acquire) || {
            let rt = state.runtime.read();
            rt.sync_issue.is_some() || !rt.version_supported || rt.gov.origin_mismatched
        } {
            return Err(rpc_err(-32000, "node unavailable for force submissions"));
        }
        let raw_bytes = decode_raw_tx_hex(&raw_tx_hex, MAX_FORCE_RAW_TX_BYTES)
            .map_err(|e| rpc_err(-32602, e.to_string()))?;

        let (fin_hash, min_prio) = {
            let rt = state.runtime.read();
            (rt.finalized_hash, rt.force_registry.min_priority_fee_wei())
        };

        let validated = validate_force_tx(&raw_bytes, state.cfg.chain_id, min_prio)
            .map_err(|e| rpc_err(-32001, e.to_string()))?;

        let sender_info = state
            .executor
            .inspect_force_sender(fin_hash, &validated)
            .map_err(|e| rpc_err(-32603, e.to_string()))?
            .map_err(|reject| rpc_err(-32001, reject.to_string()))?;

        let required_max_fee = u128::from(sender_info.next_base_fee).saturating_add(min_prio);
        {
            let rt = state.runtime.read();
            rt.force_registry
                .can_admit_force_checked(
                    &validated,
                    sender_info.account_nonce,
                    sender_info.account_balance,
                    required_max_fee,
                    rt.obyte_now_ts,
                )
                .map_err(|msg| rpc_err(-32001, msg))?;
        }

        use base64::Engine;
        let manifest = ForceManifest {
            app: FORCE_APP_TAG.to_string(),
            chain_id: state.cfg.chain_id,
            sender_eth: format!("{:#x}", validated.sender),
            tx_hash: format!("{:#x}", validated.tx_hash),
            raw_tx_b64: base64::engine::general_purpose::STANDARD.encode(&raw_bytes),
            max_priority_fee_wei: validated.max_priority_fee_per_gas.to_string(),
        };

        let url = format!(
            "{}/force/publish",
            state.opts.bridge_url.trim_end_matches('/')
        );
        let resp = crate::bridge_client::post(&url)
            .map_err(|e| rpc_err(-32603, e.to_string()))?
            .json(&json!({ "manifest": manifest }))
            .send()
            .await
            .map_err(|e| {
                rpc_err(
                    -32603,
                    format!(
                        "bridge request failed: {}",
                        crate::http_util::sanitize_reqwest_error(e)
                    ),
                )
            })?;

        let status = resp.status();
        let body_bytes = crate::http_util::read_reqwest_body_limited(
            resp,
            1024 * 1024,
            "bridge /force/publish response",
        )
        .await
        .map_err(|e| rpc_err(-32603, format!("invalid bridge response: {e}")))?;
        let body: serde_json::Value = serde_json::from_slice(&body_bytes)
            .map_err(|e| rpc_err(-32603, format!("invalid bridge response: {e}")))?;

        if !status.is_success() || body.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let err_msg = body
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown bridge error");
            return Err(rpc_err(-32002, err_msg));
        }

        let unit = body
            .get("unit")
            .and_then(|v| v.as_str())
            .ok_or_else(|| rpc_err(-32603, "missing unit from bridge"))?
            .to_string();

        Ok(SubmitForceResult {
            unit,
            tx_hash: manifest.tx_hash,
            sender_eth: manifest.sender_eth,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{authorize_force_submit_with_expected, sanitize_unavailable_reason};

    #[test]
    fn force_submit_auth_uses_constant_time_check_and_bounds_length() {
        let valid = "a".repeat(32);
        let wrong = "b".repeat(32);
        let too_long = "a".repeat(513);

        assert!(authorize_force_submit_with_expected(Some(&valid), &valid).is_ok());
        assert!(authorize_force_submit_with_expected(Some(&valid), &wrong).is_err());
        assert!(authorize_force_submit_with_expected(Some(&valid), &too_long).is_err());
        assert!(authorize_force_submit_with_expected(Some(&valid), "short").is_err());
        assert!(authorize_force_submit_with_expected(Some("too-short"), "too-short").is_err());
        assert!(authorize_force_submit_with_expected(None, &valid).is_err());
    }

    #[test]
    fn sanitize_unavailable_reason_redacts_paths_and_urls_but_keeps_diagnostics() {
        let digest = "ab".repeat(32);
        assert_eq!(
            sanitize_unavailable_reason(&format!("awaiting archive sha256={digest}")),
            format!("awaiting archive sha256={digest}")
        );
        assert_eq!(
            sanitize_unavailable_reason(
                "legacy checkpoint lacks recovery blob for deadbeef; replay from genesis into a fresh datadir"
            ),
            "legacy checkpoint lacks recovery blob for deadbeef; replay from genesis into a fresh datadir"
        );

        let with_url = sanitize_unavailable_reason(
            "error sending request for url (http://127.0.0.1:8651/events?chain_id=424242): tcp connect error",
        );
        assert!(!with_url.contains("127.0.0.1"), "{with_url}");
        assert!(!with_url.contains("8651"), "{with_url}");
        assert!(with_url.contains("[redacted-url]"), "{with_url}");

        let with_path = sanitize_unavailable_reason(
            "failed to read /var/lib/ochain/bp0/ochain-checkpoint.json: permission denied",
        );
        assert!(!with_path.contains("/var/lib/ochain"), "{with_path}");
        assert!(with_path.contains("[redacted-path]"), "{with_path}");

        let with_loopback = sanitize_unavailable_reason("dial 127.0.0.1:9100 refused");
        assert!(!with_loopback.contains("127.0.0.1"), "{with_loopback}");
        assert!(with_loopback.contains("[redacted-endpoint]"), "{with_loopback}");

        let with_v6 = sanitize_unavailable_reason("connect [::1]:8651 failed on [::1] and ::1.");
        assert!(!with_v6.contains("::1"), "{with_v6}");
        assert!(!with_v6.contains("8651"), "{with_v6}");

        let with_quoted_kv = sanitize_unavailable_reason(
            r#"bridge err url="http://127.0.0.1:8651/events" path="/var/lib/ochain/ckpt.json" rel=./data/db"#,
        );
        assert!(!with_quoted_kv.contains("127.0.0.1"), "{with_quoted_kv}");
        assert!(!with_quoted_kv.contains("/var/lib"), "{with_quoted_kv}");
        assert!(!with_quoted_kv.contains("./data/db"), "{with_quoted_kv}");
        assert!(with_quoted_kv.contains("url=\"[redacted-url]\""), "{with_quoted_kv}");
        assert!(with_quoted_kv.contains("path=\"[redacted-path]\""), "{with_quoted_kv}");

        let with_trailing_dot = sanitize_unavailable_reason("unreachable host localhost.");
        assert!(!with_trailing_dot.contains("localhost"), "{with_trailing_dot}");
        assert!(
            with_trailing_dot.contains("[redacted-endpoint]."),
            "{with_trailing_dot}"
        );
    }
}
