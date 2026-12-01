use alloy_primitives::{Address, B256};
use serde::{Deserialize, Serialize};

pub const BATCH_APP_TAG: &str = "ochain.batch.v1";
pub const FORCE_APP_TAG: &str = "ochain.force.v1";
pub const MAX_TXS_PER_SOFT_BLOCK: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthorKind {
    Bp,
    Peasant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftBlockWire {
    pub number: u64,
    pub hash: B256,
    pub parent_hash: B256,
    pub timestamp: u64,
    pub fee_recipient: Address,
    pub version: String,
    pub extra_data: Vec<u8>,
    #[serde(deserialize_with = "crate::bytes_serde::deserialize_bounded_raw_txs")]
    pub raw_txs: Vec<Vec<u8>>,
    pub state_root: B256,
    pub gas_used: u64,
    pub base_fee_per_gas: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPayload {
    pub chain_id: u64,
    pub epoch: u64,
    pub view: u64,
    pub author_kind: AuthorKind,
    pub version: String,
    pub blocks: Vec<SoftBlockWire>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn default_author_kind() -> AuthorKind {
    AuthorKind::Bp
}

fn is_bp_author(k: &AuthorKind) -> bool {
    *k == AuthorKind::Bp
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchManifest {
    pub app: String,
    pub chain_id: u64,
    pub epoch: u64,
    #[serde(skip_serializing_if = "is_zero_u64", default)]
    pub view: u64,
    pub from_height: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub to_height: Option<u64>,
    pub state_root: String,
    pub blob_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub temp_data_hash: Option<String>,
    #[serde(skip_serializing_if = "is_bp_author", default = "default_author_kind")]
    pub author_kind: AuthorKind,
    #[serde(skip_serializing_if = "is_zero_u32", default)]
    pub signers: u32,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub sigs: String,
}

impl BatchManifest {
    pub fn end_height(&self) -> u64 {
        self.to_height.unwrap_or(self.from_height)
    }

    pub fn compact_to_height(from_height: u64, to_height: u64) -> Option<u64> {
        (to_height != from_height).then_some(to_height)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForceManifest {
    pub app: String,
    pub chain_id: u64,
    pub sender_eth: String,
    pub tx_hash: String,
    pub raw_tx_b64: String,
    pub max_priority_fee_wei: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftSoftBlock {
    pub chain_id: u64,
    pub epoch: u64,
    pub view: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_view: Option<crate::TimeoutCertificate>,
    pub block: SoftBlockWire,
    pub signer_pubkey: [u8; 32],
    pub signature: Vec<u8>,
}

fn default_start_mci() -> i64 {
    -1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainConfig {
    pub chain_id: u64,
    pub genesis_hash: B256,
    pub genesis_timestamp: u64,
    #[serde(default = "default_start_mci")]
    pub start_mci: i64,
    pub gov_aa: String,
    pub supported_versions: Vec<String>,
    pub soft_block_ms: u64,
    pub batch_interval_ms: u64,
    pub view_timeout_ms: u64,
    pub censorship_timeout_secs: u64,
    pub min_force_priority_fee_wei: u128,
}
