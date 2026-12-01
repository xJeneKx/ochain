use std::collections::HashSet;

use alloy_primitives::{Address, B256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::quorum::{parse_ed25519_pubkey_hex, validate_ed25519_pubkey};

#[derive(Debug, Error)]
pub enum GovError {
    #[error("invalid hex pubkey in cosigners: {0}")]
    InvalidCosigner(String),
    #[error("invalid threshold {threshold} for {count} cosigners")]
    InvalidThreshold { threshold: u8, count: usize },
    #[error("missing or invalid governance field: {0}")]
    InvalidField(String),
    #[error("governance chain origin mismatch: {0}")]
    OriginMismatch(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpConfig {
    pub obyte_address: String,
    pub fee_recipient: Address,
    pub threshold: u8,
    pub cosigners: Vec<[u8; 32]>,
    pub fee_policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceSnapshot {
    pub chain_id: u64,
    pub epoch: u64,
    pub active_bp: BpConfig,
    pub active_version: String,
    pub challenge_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_hash: Option<B256>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub origin_mismatched: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_bp: Option<BpConfig>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invalid_active_bp: bool,
}

pub const MAX_COSIGNERS: usize = 32;
pub const MAX_GOV_COSIGNERS: usize = 10;
pub const MAX_CHAIN_ID: u64 = 999_999_999_999_999;
pub const MAX_FEE_POLICY_GWEI: u64 = 999_999;
pub const MAX_VERSION_LEN: usize = 32;
pub const MAX_CHALLENGE_SECONDS: u64 = 2_592_000;
pub const PROPOSAL_ACTIVATION_WINDOW_SECONDS: u64 = 604_800;

pub fn fee_policy_min_priority_wei(fp: &str) -> Result<u128, GovError> {
    if fp.len() < 10 || fp.len() > 15 {
        return Err(GovError::InvalidField("fee_policy".into()));
    }
    let Some(val) = fp.strip_prefix("min_gwei=") else {
        return Err(GovError::InvalidField("fee_policy".into()));
    };
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GovError::InvalidField("fee_policy".into()));
    }
    let parsed = val
        .parse::<u64>()
        .map_err(|_| GovError::InvalidField("fee_policy".into()))?;
    if parsed > MAX_FEE_POLICY_GWEI {
        return Err(GovError::InvalidField("fee_policy".into()));
    }
    Ok(u128::from(parsed) * 1_000_000_000u128)
}

pub fn validate_fee_policy(fp: &str) -> Result<(), GovError> {
    fee_policy_min_priority_wei(fp).map(|_| ())
}

/// Returns true if Oscript's `toNumber` (`ocore/string_utils.js`, post-AA2 `bLimitedPrecision=false`)
/// would auto-coerce `s` into a numeric scalar instead of keeping `typeof == 'string'`.
pub fn is_oscript_numeric_literal(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    let int_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == int_start {
        return false;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    let mantissa_end = i;
    let mut exp_range: Option<std::ops::Range<usize>> = None;
    if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
        exp_range = Some(exp_start..i);
    }
    if i != bytes.len() {
        return false;
    }
    let Ok(f) = s.parse::<f64>() else {
        return false;
    };
    if !f.is_finite() {
        return false;
    }
    let mantissa_nonzero = bytes[int_start..mantissa_end]
        .iter()
        .any(|&b| b.is_ascii_digit() && b != b'0');
    let exp_nonzero = exp_range
        .is_some_and(|r| bytes[r].iter().any(|&b| b.is_ascii_digit() && b != b'0'));
    !(f == 0.0 && mantissa_nonzero && exp_nonzero)
}

pub fn validate_version_str(ver: &str) -> Result<(), GovError> {
    if ver.is_empty()
        || ver.len() > MAX_VERSION_LEN
        || !ver
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        || is_oscript_numeric_literal(ver)
    {
        return Err(GovError::InvalidField("active_version".into()));
    }
    Ok(())
}

pub fn parse_cosigners_hex(csv: &str) -> Result<Vec<[u8; 32]>, GovError> {
    if csv.is_empty() {
        return Err(GovError::InvalidCosigner("empty cosigners".into()));
    }
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for raw in csv.split(',') {
        if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GovError::InvalidCosigner(raw.to_string()));
        }
        let arr = parse_ed25519_pubkey_hex(raw)
            .map_err(|_| GovError::InvalidCosigner(raw.to_string()))?;
        if !seen.insert(arr) {
            return Err(GovError::InvalidCosigner(format!(
                "duplicate cosigner {raw}"
            )));
        }
        keys.push(arr);
        if keys.len() > MAX_GOV_COSIGNERS {
            return Err(GovError::InvalidCosigner("too many cosigners".into()));
        }
    }
    Ok(keys)
}

fn parse_genesis_hash_opt(val: Option<&Value>) -> Result<Option<B256>, GovError> {
    let Some(val) = val else {
        return Ok(None);
    };
    let s = val
        .as_str()
        .ok_or_else(|| GovError::InvalidField("genesis_hash".into()))?;
    let clean = s.strip_prefix("0x").unwrap_or(s);
    if clean.len() != 64 {
        return Err(GovError::InvalidField("genesis_hash".into()));
    }
    let bytes = hex::decode(clean).map_err(|_| GovError::InvalidField("genesis_hash".into()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| GovError::InvalidField("genesis_hash".into()))?;
    Ok(Some(B256::from(arr)))
}

impl GovernanceSnapshot {
    pub fn validate(&self) -> Result<(), GovError> {
        if self.chain_id == 0 || self.chain_id > MAX_CHAIN_ID {
            return Err(GovError::InvalidField("chain_id".into()));
        }
        let cnt = self.active_bp.cosigners.len();
        if self.active_bp.threshold == 0
            || usize::from(self.active_bp.threshold) > cnt
            || cnt > MAX_GOV_COSIGNERS
        {
            return Err(GovError::InvalidThreshold {
                threshold: self.active_bp.threshold,
                count: cnt,
            });
        }
        let mut seen = HashSet::with_capacity(cnt);
        for key in &self.active_bp.cosigners {
            validate_ed25519_pubkey(key)
                .map_err(|_| GovError::InvalidCosigner(hex::encode(key)))?;
            if !seen.insert(*key) {
                return Err(GovError::InvalidCosigner(hex::encode(key)));
            }
        }
        validate_version_str(&self.active_version)?;
        if self.challenge_seconds == 0 || self.challenge_seconds > MAX_CHALLENGE_SECONDS {
            return Err(GovError::InvalidField("challenge_seconds".into()));
        }
        validate_fee_policy(&self.active_bp.fee_policy)?;
        if self.genesis_hash == Some(B256::ZERO) {
            return Err(GovError::InvalidField("genesis_hash".into()));
        }
        Ok(())
    }

    pub fn requires_chain_reset(&self, next: &Self) -> bool {
        self.epoch != next.epoch
            || self.active_version != next.active_version
            || self.invalid_active_bp != next.invalid_active_bp
            || self.active_bp.obyte_address != next.active_bp.obyte_address
            || self.active_bp.fee_recipient != next.active_bp.fee_recipient
            || self.active_bp.threshold != next.active_bp.threshold
            || self.active_bp.cosigners != next.active_bp.cosigners
    }

    pub fn is_version_supported(&self, supported_versions: &[String]) -> bool {
        supported_versions.iter().any(|v| v == &self.active_version)
    }

    fn verify_event_genesis(
        &mut self,
        event: &str,
        obj: &serde_json::Map<String, Value>,
    ) -> Result<Option<B256>, GovError> {
        let ev_gh = match parse_genesis_hash_opt(obj.get("genesis_hash")) {
            Ok(Some(gh)) if gh == B256::ZERO => {
                self.origin_mismatched = true;
                return Err(GovError::OriginMismatch(
                    "zero genesis_hash in governance event".into(),
                ));
            }
            Ok(v) => v,
            Err(_) => {
                self.origin_mismatched = true;
                return Err(GovError::OriginMismatch(
                    "invalid genesis_hash in governance event".into(),
                ));
            }
        };
        match (self.genesis_hash, ev_gh) {
            (Some(local_gh), Some(remote_gh)) => {
                if local_gh == B256::ZERO || local_gh != remote_gh {
                    self.origin_mismatched = true;
                    return Err(GovError::OriginMismatch(format!(
                        "governance genesis_hash {remote_gh} disagrees with local genesis {local_gh}"
                    )));
                }
                Ok(None)
            }
            (Some(_), None) => {
                self.origin_mismatched = true;
                Err(GovError::OriginMismatch(
                    "missing genesis_hash in governance event".into(),
                ))
            }
            (None, Some(remote_gh)) => Ok(Some(remote_gh)),
            (None, None) => {
                if matches!(
                    event,
                    "create_chain" | "activate_proposal" | "update_active_producer_profile"
                ) {
                    self.origin_mismatched = true;
                    return Err(GovError::OriginMismatch(
                        "missing genesis_hash in governance event".into(),
                    ));
                }
                Ok(None)
            }
        }
    }

    pub fn apply_aa_event(&mut self, vars: &Value) -> Result<bool, GovError> {
        let Some(obj) = vars.as_object() else {
            return Ok(false);
        };
        if obj.get("ochain_gov").and_then(Value::as_str) != Some("v1") {
            return Ok(false);
        }
        let event = obj.get("event").and_then(Value::as_str).unwrap_or("");
        match event {
            "create_chain" | "activate" | "activate_proposal" => {
                let is_create = event == "create_chain";
                let Some(cid) = obj.get("chain_id").and_then(as_u64) else {
                    return Ok(false);
                };
                if cid != self.chain_id {
                    return Ok(false);
                }
                if self.origin_mismatched {
                    return Err(GovError::OriginMismatch(
                        "governance chain origin previously mismatched".into(),
                    ));
                }
                let pending_gh = self.verify_event_genesis(event, obj)?;
                let epoch = obj
                    .get("epoch")
                    .and_then(as_u64)
                    .ok_or_else(|| GovError::InvalidField("epoch".into()))?;
                if !is_create && epoch <= self.epoch {
                    return Ok(false);
                }
                if is_create && self.epoch > 1 {
                    return Ok(false);
                }
                let active_bp = match field_alias(obj, "active_block_producer", "active_bp")
                    .and_then(|v| req_str(v, "active_bp"))
                {
                    Ok(v) => v,
                    Err(_) if is_create => {
                        self.origin_mismatched = true;
                        return Err(GovError::OriginMismatch(
                            "create_chain active_bp disagrees with local initial governance".into(),
                        ));
                    }
                    Err(_) => {
                        if let Some(gh) = pending_gh {
                            self.genesis_hash = Some(gh);
                        }
                        self.epoch = epoch;
                        self.active_bp.obyte_address.clear();
                        self.active_bp.cosigners.clear();
                        self.invalid_active_bp = true;
                        return Ok(true);
                    }
                };
                let (ch_raw, ch_alias_err) =
                    match field_alias_u64(obj, "activation_delay_seconds", "challenge_seconds") {
                        Ok(v) => (v, false),
                        Err(_) => (None, true),
                    };
                let ch = ch_raw.and_then(as_u64);
                let ch_invalid = ch_alias_err
                    || match ch_raw {
                        Some(v) if !v.is_null() => {
                            !ch.is_some_and(|c| (1..=MAX_CHALLENGE_SECONDS).contains(&c))
                        }
                        _ => false,
                    };
                let active_version_res =
                    field_alias(obj, "active_protocol_version", "active_version")
                        .and_then(|v| req_str(v, "active_version"))
                        .and_then(|v| validate_version_str(&v).map(|()| v));
                let active_version = match active_version_res {
                    Ok(v) if !ch_invalid => v,
                    _ if is_create => {
                        self.origin_mismatched = true;
                        return Err(GovError::OriginMismatch(
                            "create_chain active_version or challenge_seconds disagrees with local initial governance"
                                .into(),
                        ));
                    }
                    other => {
                        // Fail closed on finalized L1 `activate` with missing/invalid version or
                        // out-of-range challenge_seconds: bump epoch and revoke previous BP authority.
                        if let Some(gh) = pending_gh {
                            self.genesis_hash = Some(gh);
                        }
                        self.epoch = epoch;
                        if ch_invalid && other.is_ok() {
                            self.active_bp.obyte_address.clear();
                        } else {
                            self.active_bp.obyte_address = active_bp;
                        }
                        self.active_bp.cosigners.clear();
                        self.active_version = match other {
                            Ok(v) => v,
                            Err(_) => field_alias(obj, "active_protocol_version", "active_version")
                                .ok()
                                .flatten()
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                        };
                        self.invalid_active_bp = true;
                        if let Some(c) = ch.filter(|c| (1..=MAX_CHALLENGE_SECONDS).contains(c)) {
                            self.challenge_seconds = c;
                        }
                        return Ok(true);
                    }
                };
                let mut bp_meta = match parse_bp_meta(obj, &active_bp) {
                    Ok(meta) => meta,
                    Err(err) if is_create => {
                        self.origin_mismatched = true;
                        return Err(GovError::OriginMismatch(format!(
                            "create_chain metadata disagrees with local initial governance: {err}"
                        )));
                    }
                    Err(_err) => {
                        // Governance on Obyte L1 already bumped epoch and deposed the previous BP.
                        // Clear active cosigners so the deposed BP cannot keep signing in the new epoch.
                        if let Some(gh) = pending_gh {
                            self.genesis_hash = Some(gh);
                        }
                        self.epoch = epoch;
                        self.active_bp.obyte_address = active_bp;
                        self.active_bp.cosigners.clear();
                        self.active_version = active_version;
                        self.invalid_active_bp = true;
                        if let Some(c) = ch.filter(|c| (1..=MAX_CHALLENGE_SECONDS).contains(c)) {
                            self.challenge_seconds = c;
                        }
                        return Ok(true);
                    }
                };
                if is_create {
                    let has_fee_policy =
                        field_alias(obj, "min_gas_fee_policy", "fee_policy")?.is_some();
                    let expected_bp = self.origin_bp.as_ref().unwrap_or(&self.active_bp);
                    if !has_fee_policy {
                        bp_meta.fee_policy = expected_bp.fee_policy.clone();
                    }
                    let matches_origin = epoch == 1
                        && active_bp == expected_bp.obyte_address
                        && active_version == self.active_version
                        && ch.is_none_or(|c| c == self.challenge_seconds)
                        && bp_meta.fee_recipient == expected_bp.fee_recipient
                        && bp_meta.threshold == expected_bp.threshold
                        && bp_meta.cosigners == expected_bp.cosigners
                        && bp_meta.fee_policy == expected_bp.fee_policy;
                    if !matches_origin {
                        self.origin_mismatched = true;
                        return Err(GovError::OriginMismatch(format!(
                            "create_chain for chain {} disagrees with local initial governance",
                            self.chain_id
                        )));
                    }
                    self.origin_bp = None;
                }
                if let Some(gh) = pending_gh {
                    self.genesis_hash = Some(gh);
                }
                self.epoch = epoch;
                self.active_bp = bp_meta;
                self.active_version = active_version;
                self.invalid_active_bp = false;
                if let Some(c) = ch {
                    self.challenge_seconds = c;
                }
                Ok(true)
            }
            "update_bp_meta" | "update_active_block_producer" | "update_active_producer_profile" => {
                let Some(cid) = obj.get("chain_id").and_then(as_u64) else {
                    return Ok(false);
                };
                if cid != self.chain_id {
                    return Ok(false);
                }
                if self.origin_mismatched {
                    return Err(GovError::OriginMismatch(
                        "governance chain origin previously mismatched".into(),
                    ));
                }
                let pending_gh = self.verify_event_genesis(event, obj)?;
                let epoch = obj
                    .get("epoch")
                    .and_then(as_u64)
                    .ok_or_else(|| GovError::InvalidField("epoch".into()))?;
                if epoch <= self.epoch {
                    return Ok(false);
                }
                let active_bp = match field_alias(obj, "active_block_producer", "active_bp")
                    .and_then(|v| req_str(v, "active_bp"))
                {
                    Ok(v) => v,
                    Err(_) => {
                        if let Some(gh) = pending_gh {
                            self.genesis_hash = Some(gh);
                        }
                        self.epoch = epoch;
                        self.active_bp.obyte_address.clear();
                        self.active_bp.cosigners.clear();
                        self.invalid_active_bp = true;
                        return Ok(true);
                    }
                };
                if active_bp != self.active_bp.obyte_address {
                    return Err(GovError::InvalidField("active_bp".into()));
                }
                if let Some(gh) = pending_gh {
                    self.genesis_hash = Some(gh);
                }
                let snapshot_fields_valid = validate_version_str(&self.active_version).is_ok()
                    && (1..=MAX_CHALLENGE_SECONDS).contains(&self.challenge_seconds);
                match parse_bp_meta(obj, &active_bp) {
                    Ok(meta) if snapshot_fields_valid => {
                        self.epoch = epoch;
                        self.active_bp = meta;
                        self.invalid_active_bp = false;
                    }
                    _ => {
                        // `active_bp` was already authenticated against `self.active_bp.obyte_address`
                        // above, so fail closed by clearing cosigners & setting `invalid_active_bp`, while
                        // preserving `self.active_bp.obyte_address` so the active BP can self-repair.
                        self.epoch = epoch;
                        self.active_bp.cosigners.clear();
                        self.invalid_active_bp = true;
                    }
                }
                Ok(true)
            }
            // Global producer profile registration updates only the candidate
            // directory and NEVER mutates active chains without an epoch bump.
            "register_candidate" | "register_block_producer" => Ok(false),
            _ => Ok(false),
        }
    }
}

fn field_alias<'a>(
    obj: &'a serde_json::Map<String, Value>,
    primary: &str,
    legacy: &str,
) -> Result<Option<&'a Value>, GovError> {
    match (obj.get(primary), obj.get(legacy)) {
        (Some(a), Some(b)) if a != b => Err(GovError::InvalidField(primary.to_string())),
        (Some(a), _) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

fn field_alias_u64<'a>(
    obj: &'a serde_json::Map<String, Value>,
    primary: &str,
    legacy: &str,
) -> Result<Option<&'a Value>, GovError> {
    match (obj.get(primary), obj.get(legacy)) {
        (Some(a), Some(b)) => {
            if a == b || (as_u64(a).is_some() && as_u64(a) == as_u64(b)) {
                Ok(Some(a))
            } else {
                Err(GovError::InvalidField(primary.to_string()))
            }
        }
        (Some(a), None) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

fn opt_str_or_default(
    val: Option<&Value>,
    field: &str,
    default: &str,
) -> Result<String, GovError> {
    match val {
        None => Ok(default.to_string()),
        Some(v) => v
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| GovError::InvalidField(field.to_string())),
    }
}

fn parse_bp_meta(
    obj: &serde_json::Map<String, Value>,
    obyte_address: &str,
) -> Result<BpConfig, GovError> {
    let fee_recipient_str = req_str(
        field_alias(obj, "evm_fee_recipient", "fee_recipient")?,
        "fee_recipient",
    )?;
    let fee_recipient: Address = fee_recipient_str
        .parse()
        .map_err(|_| GovError::InvalidField("fee_recipient".into()))?;
    let threshold_u64 = field_alias_u64(obj, "bft_quorum_threshold", "threshold")?
        .and_then(as_u64)
        .ok_or_else(|| GovError::InvalidField("threshold".into()))?;
    let threshold =
        u8::try_from(threshold_u64).map_err(|_| GovError::InvalidField("threshold".into()))?;
    let cosigners_csv = req_str(
        field_alias(obj, "bft_cosigner_pubkeys", "cosigners")?,
        "cosigners",
    )?;
    let cosigners = parse_cosigners_hex(&cosigners_csv)?;
    if threshold == 0
        || usize::from(threshold) > cosigners.len()
        || cosigners.len() > MAX_GOV_COSIGNERS
    {
        return Err(GovError::InvalidThreshold {
            threshold,
            count: cosigners.len(),
        });
    }
    let fee_policy = opt_str_or_default(
        field_alias(obj, "min_gas_fee_policy", "fee_policy")?,
        "fee_policy",
        "min_gwei=1",
    )?;
    validate_fee_policy(&fee_policy)?;

    Ok(BpConfig {
        obyte_address: obyte_address.to_string(),
        fee_recipient,
        threshold,
        cosigners,
        fee_policy,
    })
}

fn req_str(val: Option<&Value>, field: &str) -> Result<String, GovError> {
    val.and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| GovError::InvalidField(field.to_string()))
}

fn as_u64(val: &Value) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.parse::<u64>().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quorum::BftKeypair;
    use serde_json::json;

    #[test]
    fn validates_weak_keys_fee_policy_diff_and_origin_latch() {
        let kp = BftKeypair::generate();
        let mut snap = GovernanceSnapshot {
            chain_id: 424242,
            epoch: 1,
            active_bp: BpConfig {
                obyte_address: "BPADDR".to_string(),
                fee_recipient: Address::repeat_byte(0xaa),
                threshold: 1,
                cosigners: vec![kp.pubkey_bytes()],
                fee_policy: "min_gwei=1".to_string(),
            },
            active_version: "v1.0.0".to_string(),
            challenge_seconds: 60,
            genesis_hash: Some(B256::repeat_byte(0x77)),
            origin_mismatched: false,
            origin_bp: None,
            invalid_active_bp: false,
        };
        snap.validate().unwrap();
        assert_eq!(
            fee_policy_min_priority_wei("min_gwei=5").unwrap(),
            5_000_000_000
        );

        let mut next = snap.clone();
        next.active_bp.fee_policy = "min_gwei=2".to_string();
        assert!(!snap.requires_chain_reset(&next));
        next.epoch = 2;
        assert!(snap.requires_chain_reset(&next));

        let mut weak = snap.clone();
        let mut weak_key = [0u8; 32];
        weak_key[0] = 1;
        weak.active_bp.cosigners = vec![weak_key];
        assert!(weak.validate().is_err());

        // Numeric version strings ("1.0", "2026.11") and >999_999 gwei or CSV fee_policy are rejected.
        let mut num_ver = snap.clone();
        num_ver.active_version = "1.0".to_string();
        assert!(num_ver.validate().is_err());
        num_ver.active_version = "2026.11".to_string();
        assert!(num_ver.validate().is_err());
        num_ver.active_version = "1.0.0".to_string();
        num_ver.validate().unwrap();

        let mut bad_fee = snap.clone();
        bad_fee.active_bp.fee_policy = "min_gwei=1000000".to_string();
        assert!(bad_fee.validate().is_err());
        bad_fee.active_bp.fee_policy = "min_gwei=1,extra=2".to_string();
        assert!(bad_fee.validate().is_err());
        bad_fee.active_bp.fee_policy = "bad_policy".to_string();
        assert!(bad_fee.validate().is_err());
        bad_fee.active_bp.fee_policy = "min_gwei=999999".to_string();
        bad_fee.validate().unwrap();

        let mismatch_vars = json!({
            "ochain_gov": "v1",
            "event": "create_chain",
            "chain_id": 424242,
            "epoch": 1,
            "active_bp": "HIJACKBP",
            "active_version": "v1.0.0",
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
            "threshold": 1,
            "cosigners": kp.pubkey_hex(),
        });
        assert!(matches!(
            snap.apply_aa_event(&mismatch_vars),
            Err(GovError::OriginMismatch(_))
        ));
        assert!(snap.origin_mismatched);

        let followup = json!({
            "ochain_gov": "v1",
            "event": "activate",
            "chain_id": 424242,
            "epoch": 2,
            "active_bp": "BPADDR",
            "active_version": "v1.0.0",
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
            "threshold": 1,
            "cosigners": kp.pubkey_hex(),
        });
        assert!(matches!(
            snap.apply_aa_event(&followup),
            Err(GovError::OriginMismatch(_))
        ));
    }

    #[test]
    fn register_candidate_is_ignored_and_update_bp_meta_requires_epoch_bump() {
        let orig_kp = BftKeypair::generate();
        let rotated_kp = BftKeypair::generate();
        let gh = B256::repeat_byte(0x42);
        let mut snap = GovernanceSnapshot {
            chain_id: 424242,
            epoch: 1,
            active_bp: BpConfig {
                obyte_address: "BPADDR".to_string(),
                fee_recipient: Address::repeat_byte(0xaa),
                threshold: 1,
                cosigners: vec![orig_kp.pubkey_bytes()],
                fee_policy: "min_gwei=1".to_string(),
            },
            active_version: "v1.0.0".to_string(),
            challenge_seconds: 60,
            genesis_hash: Some(gh),
            origin_mismatched: false,
            origin_bp: None,
            invalid_active_bp: false,
        };
        let pre_reg = json!({
            "ochain_gov": "v1",
            "event": "register_candidate",
            "candidate": "BPADDR",
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
            "threshold": 1,
            "cosigners": rotated_kp.pubkey_hex(),
            "fee_policy": "min_gwei=1",
        });
        // register_candidate does not mutate active chain state.
        assert!(!snap.apply_aa_event(&pre_reg).unwrap());
        assert_eq!(snap.active_bp.cosigners, vec![orig_kp.pubkey_bytes()]);

        let spoof_create = json!({
            "ochain_gov": "v1",
            "event": "create_chain",
            "chain_id": 424242,
            "epoch": 1,
            "active_bp": "BPADDR",
            "active_version": "v1.0.0",
            "genesis_hash": hex::encode(gh),
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
            "threshold": 1,
            "cosigners": rotated_kp.pubkey_hex(),
            "fee_policy": "min_gwei=1",
        });
        let mut copy = snap.clone();
        assert!(matches!(
            copy.apply_aa_event(&spoof_create),
            Err(GovError::OriginMismatch(_))
        ));

        // Wrong genesis_hash in activate or create_chain triggers OriginMismatch.
        let wrong_genesis_activate = json!({
            "ochain_gov": "v1",
            "event": "activate",
            "chain_id": 424242,
            "epoch": 2,
            "genesis_hash": hex::encode(B256::repeat_byte(0x99)),
            "active_bp": "BPADDR",
            "active_version": "v1.0.0",
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
            "threshold": 1,
            "cosigners": rotated_kp.pubkey_hex(),
        });
        let mut copy2 = snap.clone();
        assert!(matches!(
            copy2.apply_aa_event(&wrong_genesis_activate),
            Err(GovError::OriginMismatch(_))
        ));

        // Valid per-chain `update_bp_meta` rotates keys with mandatory epoch increment.
        let stale_meta = json!({
            "ochain_gov": "v1",
            "event": "update_bp_meta",
            "chain_id": 424242,
            "epoch": 1,
            "genesis_hash": hex::encode(gh),
            "active_bp": "BPADDR",
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "threshold": 1,
            "cosigners": rotated_kp.pubkey_hex(),
            "fee_policy": "min_gwei=3",
        });
        assert!(!snap.apply_aa_event(&stale_meta).unwrap());

        let valid_meta = json!({
            "ochain_gov": "v1",
            "event": "update_bp_meta",
            "chain_id": 424242,
            "epoch": 2,
            "genesis_hash": hex::encode(gh),
            "active_bp": "BPADDR",
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "threshold": 1,
            "cosigners": rotated_kp.pubkey_hex(),
            "fee_policy": "min_gwei=3",
        });
        assert!(snap.apply_aa_event(&valid_meta).unwrap());
        assert_eq!(snap.epoch, 2);
        assert_eq!(snap.active_bp.cosigners, vec![rotated_kp.pubkey_bytes()]);
        assert_eq!(snap.active_bp.fee_policy, "min_gwei=3");
    }

    #[test]
    fn invalid_activate_revokes_previous_bp_authority() {
        let kp = BftKeypair::generate();
        let mut snap = GovernanceSnapshot {
            chain_id: 424242,
            epoch: 1,
            active_bp: BpConfig {
                obyte_address: "BPADDR".to_string(),
                fee_recipient: Address::repeat_byte(0xaa),
                threshold: 1,
                cosigners: vec![kp.pubkey_bytes()],
                fee_policy: "min_gwei=1".to_string(),
            },
            active_version: "v1.0.0".to_string(),
            challenge_seconds: 60,
            genesis_hash: None,
            origin_mismatched: false,
            origin_bp: None,
            invalid_active_bp: false,
        };
        let mut weak_key = [0u8; 32];
        weak_key[0] = 1;
        let activate_bad = json!({
            "ochain_gov": "v1",
            "event": "activate",
            "chain_id": 424242,
            "epoch": 2,
            "active_bp": "NEWBP",
            "active_version": "v1.0.0",
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "threshold": 1,
            "cosigners": hex::encode(weak_key),
        });
        assert!(snap.apply_aa_event(&activate_bad).unwrap());
        assert_eq!(snap.epoch, 2);
        assert_eq!(snap.active_bp.obyte_address, "NEWBP");
        assert!(snap.active_bp.cosigners.is_empty());
        assert!(snap.invalid_active_bp);

        // Ocore `toNumber` preserves `typeof == 'string'` for overflow (`1e999`) and underflow (`1e-700`).
        assert!(!is_oscript_numeric_literal("1e999"));
        assert!(!is_oscript_numeric_literal("-1e309"));
        assert!(!is_oscript_numeric_literal("1e-700"));
        assert!(!is_oscript_numeric_literal("1.23e-400"));
        assert!(is_oscript_numeric_literal("0e-700"));
        assert!(is_oscript_numeric_literal("1e0"));
        assert!(validate_version_str("1e999").is_ok());
        assert!(validate_version_str("1e-700").is_ok());

        // Malformed `active_version` in `activate` must fail closed (bump epoch and revoke BP).
        let activate_bad_ver = json!({
            "ochain_gov": "v1",
            "event": "activate",
            "chain_id": 424242,
            "epoch": 3,
            "active_bp": "BP3",
            "active_version": "bad version with spaces",
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xcc)),
            "threshold": 1,
            "cosigners": kp.pubkey_hex(),
        });
        assert!(snap.apply_aa_event(&activate_bad_ver).unwrap());
        assert_eq!(snap.epoch, 3);
        assert_eq!(snap.active_bp.obyte_address, "BP3");
        assert!(snap.active_bp.cosigners.is_empty());
        assert!(snap.invalid_active_bp);

        // Subsequent `update_bp_meta` with valid BP metadata must NOT clear `invalid_active_bp`
        // while `active_version` is still invalid (otherwise checkpoint validation fails on restart).
        let meta_update = json!({
            "ochain_gov": "v1",
            "event": "update_bp_meta",
            "chain_id": 424242,
            "epoch": 4,
            "active_bp": "BP3",
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xcc)),
            "threshold": 1,
            "cosigners": kp.pubkey_hex(),
        });
        assert!(snap.apply_aa_event(&meta_update).unwrap());
        assert_eq!(snap.epoch, 4);
        assert!(snap.active_bp.cosigners.is_empty());
        assert!(snap.invalid_active_bp);

        // Missing/non-string `active_version` in `activate` must also fail closed and bump epoch.
        let activate_num_ver = json!({
            "ochain_gov": "v1",
            "event": "activate",
            "chain_id": 424242,
            "epoch": 5,
            "active_bp": "BP5",
            "active_version": 1.5,
            "fee_recipient": format!("{:#x}", Address::repeat_byte(0xdd)),
            "threshold": 1,
            "cosigners": kp.pubkey_hex(),
        });
        assert!(snap.apply_aa_event(&activate_num_ver).unwrap());
        assert_eq!(snap.epoch, 5);
        assert_eq!(snap.active_bp.obyte_address, "BP5");
        assert!(snap.active_bp.cosigners.is_empty());
        assert!(snap.invalid_active_bp);
    }

    #[test]
    fn supports_readable_event_schema_and_rejects_conflicting_aliases() {
        let kp1 = BftKeypair::generate();
        let kp2 = BftKeypair::generate();
        let genesis = B256::repeat_byte(0x42);
        let mut snap = GovernanceSnapshot {
            chain_id: 424242,
            epoch: 1,
            active_bp: BpConfig {
                obyte_address: "BP1ADDR".to_string(),
                fee_recipient: Address::repeat_byte(0xaa),
                threshold: 1,
                cosigners: vec![kp1.pubkey_bytes()],
                fee_policy: "min_gwei=1".to_string(),
            },
            active_version: "v1.0.0".to_string(),
            challenge_seconds: 60,
            genesis_hash: Some(genesis),
            origin_mismatched: false,
            origin_bp: None,
            invalid_active_bp: false,
        };

        // register_block_producer is global-only and never mutates active chain state.
        let reg = json!({
            "ochain_gov": "v1",
            "event": "register_block_producer",
            "block_producer": "BP1ADDR",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp2.pubkey_hex(),
            "min_gas_fee_policy": "min_gwei=9",
        });
        assert!(!snap.apply_aa_event(&reg).unwrap());
        assert_eq!(snap.epoch, 1);

        // create_chain with new readable fields and 0x-prefixed genesis_hash matches origin cleanly.
        let create = json!({
            "ochain_gov": "v1",
            "event": "create_chain",
            "chain_id": 424242,
            "epoch": 1,
            "genesis_hash": format!("{genesis:#x}"),
            "active_block_producer": "BP1ADDR",
            "active_protocol_version": "v1.0.0",
            "activation_delay_seconds": 60,
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp1.pubkey_hex(),
            "min_gas_fee_policy": "min_gwei=1",
        });
        assert!(snap.apply_aa_event(&create).unwrap());

        // update_active_producer_profile bumps epoch and updates profile.
        let update = json!({
            "ochain_gov": "v1",
            "event": "update_active_producer_profile",
            "chain_id": 424242,
            "epoch": 2,
            "genesis_hash": format!("{genesis:#x}"),
            "active_block_producer": "BP1ADDR",
            "active_protocol_version": "v1.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp2.pubkey_hex(),
            "min_gas_fee_policy": "min_gwei=3",
        });
        assert!(snap.apply_aa_event(&update).unwrap());
        assert_eq!(snap.epoch, 2);
        assert_eq!(snap.active_bp.cosigners, vec![kp2.pubkey_bytes()]);
        assert_eq!(snap.active_bp.fee_policy, "min_gwei=3");

        // Non-string min_gas_fee_policy fails closed on update_active_producer_profile instead of coercing.
        let bad_policy_type = json!({
            "ochain_gov": "v1",
            "event": "update_active_producer_profile",
            "chain_id": 424242,
            "epoch": 3,
            "genesis_hash": format!("{genesis:#x}"),
            "active_block_producer": "BP1ADDR",
            "active_protocol_version": "v1.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp2.pubkey_hex(),
            "min_gas_fee_policy": 123,
        });
        assert!(snap.apply_aa_event(&bad_policy_type).unwrap());
        assert_eq!(snap.epoch, 3);
        assert!(snap.active_bp.cosigners.is_empty());
        assert!(snap.invalid_active_bp);

        // activate_proposal switches BP + version cleanly and ignores stale epochs.
        let activate = json!({
            "ochain_gov": "v1",
            "event": "activate_proposal",
            "chain_id": 424242,
            "epoch": 4,
            "genesis_hash": format!("{genesis:#x}"),
            "active_block_producer": "BP2ADDR",
            "active_protocol_version": "v2.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xcc)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp1.pubkey_hex(),
            "min_gas_fee_policy": "min_gwei=2",
        });
        assert!(snap.apply_aa_event(&activate).unwrap());
        assert_eq!(snap.epoch, 4);
        assert_eq!(snap.active_bp.obyte_address, "BP2ADDR");
        assert_eq!(snap.active_version, "v2.0.0");
        assert!(!snap.invalid_active_bp);
        assert!(!snap.apply_aa_event(&activate).unwrap());

        // Conflicting primary + legacy alias fails closed on update_active_producer_profile too.
        let conflicting_update = json!({
            "ochain_gov": "v1",
            "event": "update_active_producer_profile",
            "chain_id": 424242,
            "epoch": 5,
            "genesis_hash": format!("{genesis:#x}"),
            "active_block_producer": "BP2ADDR",
            "active_bp": "BP3ADDR",
            "active_protocol_version": "v2.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xcc)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp1.pubkey_hex(),
        });
        assert!(snap.apply_aa_event(&conflicting_update).unwrap());
        assert_eq!(snap.epoch, 5);
        assert!(snap.active_bp.cosigners.is_empty());
        assert!(snap.invalid_active_bp);

        // Explicit JSON null on optional string field must fail closed, not coerce to defaults.
        let null_policy_activate = json!({
            "ochain_gov": "v1",
            "event": "activate_proposal",
            "chain_id": 424242,
            "epoch": 6,
            "genesis_hash": format!("{genesis:#x}"),
            "active_block_producer": "BP2ADDR",
            "active_protocol_version": "v2.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xcc)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp1.pubkey_hex(),
            "min_gas_fee_policy": serde_json::Value::Null,
        });
        assert!(snap.apply_aa_event(&null_policy_activate).unwrap());
        assert_eq!(snap.epoch, 6);
        assert!(snap.active_bp.cosigners.is_empty());
        assert!(snap.invalid_active_bp);

        // Minimal create_chain omitting fee_policy must preserve local genesis value.
        let mut minimal_snap = GovernanceSnapshot {
            chain_id: 424242,
            epoch: 1,
            active_bp: BpConfig {
                obyte_address: "BP1ADDR".to_string(),
                fee_recipient: Address::repeat_byte(0xaa),
                threshold: 1,
                cosigners: vec![kp1.pubkey_bytes()],
                fee_policy: "min_gwei=7".to_string(),
            },
            active_version: "v1.0.0".to_string(),
            challenge_seconds: 60,
            genesis_hash: Some(genesis),
            origin_mismatched: false,
            origin_bp: None,
            invalid_active_bp: false,
        };
        let minimal_create = json!({
            "ochain_gov": "v1",
            "event": "create_chain",
            "chain_id": 424242,
            "epoch": 1,
            "genesis_hash": format!("{genesis:#x}"),
            "active_block_producer": "BP1ADDR",
            "active_protocol_version": "v1.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp1.pubkey_hex(),
        });
        assert!(minimal_snap.apply_aa_event(&minimal_create).unwrap());
        assert_eq!(minimal_snap.active_bp.fee_policy, "min_gwei=7");
    }

    #[test]
    fn requires_and_enforces_genesis_hash_on_events() {
        let kp = BftKeypair::generate();
        let gh = B256::repeat_byte(0x55);
        let other_gh = B256::repeat_byte(0x66);

        let make_snap = |genesis_hash: Option<B256>| GovernanceSnapshot {
            chain_id: 424242,
            epoch: 1,
            active_bp: BpConfig {
                obyte_address: "BPADDR".to_string(),
                fee_recipient: Address::repeat_byte(0xaa),
                threshold: 1,
                cosigners: vec![kp.pubkey_bytes()],
                fee_policy: "min_gwei=1".to_string(),
            },
            active_version: "v1.0.0".to_string(),
            challenge_seconds: 60,
            genesis_hash,
            origin_mismatched: false,
            origin_bp: None,
            invalid_active_bp: false,
        };

        // Zero genesis_hash is rejected by validate().
        let zero_snap = make_snap(Some(B256::ZERO));
        assert!(zero_snap.validate().is_err());

        // Missing genesis_hash on create_chain / activate_proposal / update_active_producer_profile
        // must fail with OriginMismatch both when local genesis_hash is Some and when None.
        for local_gh in [Some(gh), None] {
            for (ev_name, epoch) in [
                ("create_chain", 1u64),
                ("activate_proposal", 2u64),
                ("update_active_producer_profile", 2u64),
            ] {
                let mut snap = make_snap(local_gh);
                let ev = json!({
                    "ochain_gov": "v1",
                    "event": ev_name,
                    "chain_id": 424242,
                    "epoch": epoch,
                    "active_block_producer": "BPADDR",
                    "active_protocol_version": "v1.0.0",
                    "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
                    "bft_quorum_threshold": 1,
                    "bft_cosigner_pubkeys": kp.pubkey_hex(),
                });
                assert!(
                    matches!(snap.apply_aa_event(&ev), Err(GovError::OriginMismatch(_))),
                    "expected OriginMismatch for {ev_name} with local_gh={local_gh:?}"
                );
                assert!(snap.origin_mismatched);
            }
        }

        // Zero genesis_hash in an event is also rejected.
        let mut snap_zero_ev = make_snap(None);
        let zero_ev = json!({
            "ochain_gov": "v1",
            "event": "activate_proposal",
            "chain_id": 424242,
            "epoch": 2,
            "genesis_hash": format!("{:#x}", B256::ZERO),
            "active_block_producer": "BPADDR",
            "active_protocol_version": "v1.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(matches!(
            snap_zero_ev.apply_aa_event(&zero_ev),
            Err(GovError::OriginMismatch(_))
        ));

        // Stale or unauthorized events when local genesis_hash is None must NOT poison genesis_hash.
        let mut snap = make_snap(None);
        let stale_ev = json!({
            "ochain_gov": "v1",
            "event": "activate_proposal",
            "chain_id": 424242,
            "epoch": 1,
            "genesis_hash": format!("{other_gh:#x}"),
            "active_block_producer": "BP2",
            "active_protocol_version": "v1.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(!snap.apply_aa_event(&stale_ev).unwrap());
        assert_eq!(snap.genesis_hash, None);

        let wrong_bp_update = json!({
            "ochain_gov": "v1",
            "event": "update_active_producer_profile",
            "chain_id": 424242,
            "epoch": 2,
            "genesis_hash": format!("{other_gh:#x}"),
            "active_block_producer": "UNAUTHORIZED_BP",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(matches!(
            snap.apply_aa_event(&wrong_bp_update),
            Err(GovError::InvalidField(_))
        ));
        assert_eq!(snap.genesis_hash, None);

        // When local genesis_hash starts as None, first valid event populates it and locks future events.
        let first_ev = json!({
            "ochain_gov": "v1",
            "event": "activate_proposal",
            "chain_id": 424242,
            "epoch": 2,
            "genesis_hash": format!("{gh:#x}"),
            "active_block_producer": "BP2",
            "active_protocol_version": "v1.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(snap.apply_aa_event(&first_ev).unwrap());
        assert_eq!(snap.genesis_hash, Some(gh));

        let conflicting_ev = json!({
            "ochain_gov": "v1",
            "event": "update_active_producer_profile",
            "chain_id": 424242,
            "epoch": 3,
            "genesis_hash": format!("{other_gh:#x}"),
            "active_block_producer": "BP2",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(matches!(
            snap.apply_aa_event(&conflicting_ev),
            Err(GovError::OriginMismatch(_))
        ));
        assert!(snap.origin_mismatched);
    }

    #[test]
    fn fail_closed_branches_clear_obyte_address_preventing_deposed_bp_recovery() {
        let kp = BftKeypair::generate();
        let gh = B256::repeat_byte(0x33);
        let mut snap = GovernanceSnapshot {
            chain_id: 424242,
            epoch: 1,
            active_bp: BpConfig {
                obyte_address: "DEPOSED_BP".to_string(),
                fee_recipient: Address::repeat_byte(0xaa),
                threshold: 1,
                cosigners: vec![kp.pubkey_bytes()],
                fee_policy: "min_gwei=1".to_string(),
            },
            active_version: "v1.0.0".to_string(),
            challenge_seconds: 60,
            genesis_hash: Some(gh),
            origin_mismatched: false,
            origin_bp: None,
            invalid_active_bp: false,
        };

        // Fail-closed activate_proposal with missing active_block_producer must clear obyte_address.
        let bad_activate = json!({
            "ochain_gov": "v1",
            "event": "activate_proposal",
            "chain_id": 424242,
            "epoch": 2,
            "genesis_hash": format!("{gh:#x}"),
            "active_protocol_version": "v1.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(snap.apply_aa_event(&bad_activate).unwrap());
        assert_eq!(snap.epoch, 2);
        assert!(snap.active_bp.obyte_address.is_empty());
        assert!(snap.active_bp.cosigners.is_empty());
        assert!(snap.invalid_active_bp);

        // Deposed BP must NOT be able to clear invalid_active_bp via update_active_producer_profile.
        let deposed_update = json!({
            "ochain_gov": "v1",
            "event": "update_active_producer_profile",
            "chain_id": 424242,
            "epoch": 3,
            "genesis_hash": format!("{gh:#x}"),
            "active_block_producer": "DEPOSED_BP",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(matches!(
            snap.apply_aa_event(&deposed_update),
            Err(GovError::InvalidField(_))
        ));
        assert!(snap.invalid_active_bp);

        // Recover via valid activate_proposal, then trigger fail-closed update_active_producer_profile
        // with invalid metadata and confirm authenticated obyte_address is preserved for self-repair
        // while unauthenticated missing-address updates still clear obyte_address.
        let valid_activate = json!({
            "ochain_gov": "v1",
            "event": "activate_proposal",
            "chain_id": 424242,
            "epoch": 4,
            "genesis_hash": format!("{gh:#x}"),
            "active_block_producer": "NEW_BP",
            "active_protocol_version": "v1.0.0",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(snap.apply_aa_event(&valid_activate).unwrap());
        assert!(!snap.invalid_active_bp);
        assert_eq!(snap.active_bp.obyte_address, "NEW_BP");

        let bad_update_meta = json!({
            "ochain_gov": "v1",
            "event": "update_active_producer_profile",
            "chain_id": 424242,
            "epoch": 5,
            "genesis_hash": format!("{gh:#x}"),
            "active_block_producer": "NEW_BP",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": "not-valid-hex",
        });
        assert!(snap.apply_aa_event(&bad_update_meta).unwrap());
        // active_bp was already authenticated as NEW_BP, so obyte_address is preserved
        // while failing closed (cosigners cleared, invalid_active_bp=true).
        assert_eq!(snap.active_bp.obyte_address, "NEW_BP");
        assert!(snap.active_bp.cosigners.is_empty());
        assert!(snap.invalid_active_bp);

        // Deposed BP still CANNOT hijack or repair while NEW_BP is fail-closed.
        let deposed_hijack = json!({
            "ochain_gov": "v1",
            "event": "update_active_producer_profile",
            "chain_id": 424242,
            "epoch": 6,
            "genesis_hash": format!("{gh:#x}"),
            "active_block_producer": "DEPOSED_BP",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(matches!(
            snap.apply_aa_event(&deposed_hijack),
            Err(GovError::InvalidField(_))
        ));
        assert!(snap.invalid_active_bp);
        assert_eq!(snap.epoch, 5);

        // Active BP (NEW_BP) CAN self-repair via a subsequent valid update_active_producer_profile.
        let self_repair = json!({
            "ochain_gov": "v1",
            "event": "update_active_producer_profile",
            "chain_id": 424242,
            "epoch": 6,
            "genesis_hash": format!("{gh:#x}"),
            "active_block_producer": "NEW_BP",
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(snap.apply_aa_event(&self_repair).unwrap());
        assert_eq!(snap.epoch, 6);
        assert_eq!(snap.active_bp.obyte_address, "NEW_BP");
        assert_eq!(snap.active_bp.cosigners, vec![kp.pubkey_bytes()]);
        assert!(!snap.invalid_active_bp);

        // Unauthenticated fail-closed update_active_producer_profile (missing active_block_producer)
        // MUST still clear obyte_address so no BP can recover via update_active_producer_profile.
        let missing_bp_update = json!({
            "ochain_gov": "v1",
            "event": "update_active_producer_profile",
            "chain_id": 424242,
            "epoch": 7,
            "genesis_hash": format!("{gh:#x}"),
            "evm_fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
            "bft_quorum_threshold": 1,
            "bft_cosigner_pubkeys": kp.pubkey_hex(),
        });
        assert!(snap.apply_aa_event(&missing_bp_update).unwrap());
        assert!(snap.active_bp.obyte_address.is_empty());
        assert!(snap.active_bp.cosigners.is_empty());
        assert!(snap.invalid_active_bp);
    }

    #[test]
    fn strict_cosigner_csv() {
        let kp1 = BftKeypair::generate();
        let kp2 = BftKeypair::generate();
        let h1 = kp1.pubkey_hex();
        let h2 = kp2.pubkey_hex();

        assert_eq!(parse_cosigners_hex(&h1).unwrap(), vec![kp1.pubkey_bytes()]);
        assert_eq!(
            parse_cosigners_hex(&format!("{h1},{h2}")).unwrap(),
            vec![kp1.pubkey_bytes(), kp2.pubkey_bytes()]
        );

        // Reject duplicates (exact and case-variant), empty segments, whitespace, 0x prefix, >MAX_GOV_COSIGNERS.
        assert!(parse_cosigners_hex(&format!("{h1},{h1}")).is_err());
        assert!(parse_cosigners_hex(&format!("{h1},{}", h1.to_uppercase())).is_err());
        assert!(parse_cosigners_hex("").is_err());
        assert!(parse_cosigners_hex(&format!(",{h1}")).is_err());
        assert!(parse_cosigners_hex(&format!("{h1},")).is_err());
        assert!(parse_cosigners_hex(&format!("{h1},,{h2}")).is_err());
        assert!(parse_cosigners_hex(&format!(" {h1}")).is_err());
        assert!(parse_cosigners_hex(&format!("{h1} ")).is_err());
        assert!(parse_cosigners_hex(&format!("{h1}, {h2}")).is_err());
        assert!(parse_cosigners_hex(&format!("0x{h1}")).is_err());

        let eleven: Vec<String> = (0..11).map(|_| BftKeypair::generate().pubkey_hex()).collect();
        assert!(parse_cosigners_hex(&eleven.join(",")).is_err());
        let ten: Vec<String> = (0..10).map(|_| BftKeypair::generate().pubkey_hex()).collect();
        assert_eq!(parse_cosigners_hex(&ten.join(",")).unwrap().len(), 10);
    }
}
