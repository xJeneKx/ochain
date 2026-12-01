use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::batch::MAX_UNCOMPRESSED_BATCH_BYTES;
use crate::force::{MAX_PENDING_FORCES, MAX_RAW_TX_BYTES, MAX_RETIRED_FORCES, PendingForce};
use crate::governance::GovernanceSnapshot;

pub const MAX_CHECKPOINT_REINJECT_TXS: usize = 16_384;
pub const MAX_CHECKPOINT_REINJECT_BYTES: usize = MAX_UNCOMPRESSED_BATCH_BYTES * 8;

#[derive(Debug, Error)]
pub enum StateStoreError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("checkpoint json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchUnitRange {
    pub from_height: u64,
    pub to_height: u64,
    pub unit: String,
    #[serde(default)]
    pub blob_sha256: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainCheckpoint {
    pub chain_id: u64,
    pub finalized_height: u64,
    pub finalized_hash: B256,
    pub finalized_state_root: B256,
    pub last_processed_mci: i64,
    pub last_valid_bp_obyte_ts: u64,
    pub governance: GovernanceSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_view: Option<crate::TimeoutCertificate>,
    #[serde(default)]
    pub batch_units: Vec<BatchUnitRange>,
    #[serde(default)]
    pub pending_forces: Vec<PendingForce>,
    #[serde(default)]
    pub partial: Option<EventPosition>,
    #[serde(default)]
    pub retired_forces: Vec<B256>,
    #[serde(default, with = "crate::bytes_serde::base64_bytes_vec")]
    pub reinject: Vec<Vec<u8>>,
}

impl ChainCheckpoint {
    /// Pure structural & cryptographic validation of checkpoint invariants,
    /// executed before mutating Reth forkchoice or committing `PendingFinalization`.
    pub fn validate_for_node(
        &self,
        expected_chain_id: u64,
        genesis_hash: B256,
    ) -> Result<(), String> {
        if self.chain_id != expected_chain_id {
            return Err(format!(
                "checkpoint chain_id {} != config chain_id {}",
                self.chain_id, expected_chain_id
            ));
        }
        if self.governance.chain_id != expected_chain_id {
            return Err(format!(
                "checkpoint governance.chain_id {} != config chain_id {}",
                self.governance.chain_id, expected_chain_id
            ));
        }
        if genesis_hash != B256::ZERO {
            if self.governance.genesis_hash != Some(genesis_hash) {
                return Err(format!(
                    "checkpoint governance.genesis_hash {:?} != config genesis_hash {genesis_hash}",
                    self.governance.genesis_hash
                ));
            }
        } else if let Some(gh) = self.governance.genesis_hash
            && gh != genesis_hash
        {
            return Err(format!(
                "checkpoint governance.genesis_hash {gh} != config genesis_hash {genesis_hash}"
            ));
        }
        if !self.governance.invalid_active_bp {
            self.governance
                .validate()
                .map_err(|e| format!("invalid checkpoint governance: {e}"))?;
        }
        if let Some(ref pos) = self.partial {
            if pos.version > 1 {
                return Err(format!("unsupported partial cursor version {}", pos.version));
            }
            if pos.count == 0 || pos.mci <= self.last_processed_mci {
                return Err(format!(
                    "invalid partial cursor (mci={}, count={}) vs last_processed_mci={}",
                    pos.mci, pos.count, self.last_processed_mci
                ));
            }
        }
        let mut prev_to = 0u64;
        for r in &self.batch_units {
            if r.from_height == 0
                || r.from_height > r.to_height
                || r.from_height <= prev_to
                || r.to_height > self.finalized_height
                || r.unit.is_empty()
            {
                return Err(format!(
                    "non-monotonic or invalid batch_units range {}..={}",
                    r.from_height, r.to_height
                ));
            }
            prev_to = r.to_height;
        }
        if self.pending_forces.len() > MAX_PENDING_FORCES {
            return Err(format!(
                "checkpoint pending_forces length {} exceeds {MAX_PENDING_FORCES}",
                self.pending_forces.len()
            ));
        }
        for pf in &self.pending_forces {
            if pf.raw_tx.is_empty() || pf.raw_tx.len() > MAX_RAW_TX_BYTES || pf.gas_limit < 21_000 {
                return Err(format!("invalid pending_force {} in checkpoint", pf.tx_hash));
            }
        }
        if self.retired_forces.len() > MAX_RETIRED_FORCES {
            return Err(format!(
                "checkpoint retired_forces length {} exceeds {MAX_RETIRED_FORCES}",
                self.retired_forces.len()
            ));
        }
        if self.reinject.len() > MAX_CHECKPOINT_REINJECT_TXS {
            return Err(format!(
                "checkpoint reinject length {} exceeds {MAX_CHECKPOINT_REINJECT_TXS}",
                self.reinject.len()
            ));
        }
        let mut reinject_bytes = 0usize;
        for raw in &self.reinject {
            if raw.is_empty() || raw.len() > MAX_RAW_TX_BYTES {
                return Err("invalid reinject tx size in checkpoint".into());
            }
            reinject_bytes = reinject_bytes.saturating_add(raw.len());
            if reinject_bytes > MAX_CHECKPOINT_REINJECT_BYTES {
                return Err("checkpoint reinject byte budget exceeded".into());
            }
        }
        if let Some(ref cert) = self.certified_view {
            let expected_timeout_genesis =
                (genesis_hash != B256::ZERO).then_some(genesis_hash);
            if cert.chain_id != expected_chain_id
                || cert.epoch != self.governance.epoch
                || cert.next_view == 0
                || cert.genesis_hash != expected_timeout_genesis
            {
                return Err("checkpoint certified_view metadata mismatch".into());
            }
            if !self.governance.invalid_active_bp {
                cert.verify(
                    self.governance.active_bp.threshold,
                    &self.governance.active_bp.cosigners,
                )
                .map_err(|e| format!("invalid checkpoint certified_view: {e}"))?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPosition {
    #[serde(default)]
    pub version: u8,
    pub mci: i64,
    pub count: usize,
    pub prefix_hash: B256,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingFinalization {
    pub target: ChainCheckpoint,
    pub blob_sha256: [u8; 32],
}

#[derive(Debug, Serialize)]
pub struct CheckpointRecord {
    #[serde(flatten)]
    pub committed: ChainCheckpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition: Option<PendingFinalization>,
}

#[derive(Debug, Clone)]
pub struct CheckpointStore {
    path: PathBuf,
}

impl CheckpointStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Option<ChainCheckpoint>, StateStoreError> {
        Ok(self.load_record()?.map(|r| r.committed))
    }

    pub fn load_record(&self) -> Result<Option<CheckpointRecord>, StateStoreError> {
        match fs::read(&self.path) {
            Ok(data) => {
                // Deserialize the legacy top-level checkpoint directly. Serde's
                // flatten intermediary cannot preserve u128 transaction fees.
                #[derive(Deserialize)]
                struct Intent {
                    transition: Option<PendingFinalization>,
                }
                Ok(Some(CheckpointRecord {
                    committed: serde_json::from_slice(&data)?,
                    transition: serde_json::from_slice::<Intent>(&data)?.transition,
                }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn prepare(
        &self,
        source: ChainCheckpoint,
        transition: PendingFinalization,
    ) -> Result<(), StateStoreError> {
        write_atomic(
            &self.path,
            &serde_json::to_vec(&CheckpointRecord {
                committed: source,
                transition: Some(transition),
            })?,
        )?;
        Ok(())
    }

    pub fn save(&self, checkpoint: &ChainCheckpoint) -> Result<(), StateStoreError> {
        write_atomic(&self.path, &serde_json::to_vec(checkpoint)?)?;
        Ok(())
    }
}

fn write_atomic_inner(path: &Path, encoded: &[u8], private: bool) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    if private {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    tmp.as_file_mut().write_all(encoded)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    fs::File::open(parent)?.sync_all()
}

pub fn write_atomic(path: &Path, encoded: &[u8]) -> std::io::Result<()> {
    write_atomic_inner(path, encoded, false)
}

pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_inner(path, bytes, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governance::BpConfig;
    use crate::quorum::BftKeypair;
    use alloy_primitives::{Address, U256};

    fn sample_checkpoint() -> ChainCheckpoint {
        let kp = BftKeypair::from_secret_hex(&hex::encode([9u8; 32])).unwrap();
        ChainCheckpoint {
            chain_id: 133701,
            finalized_height: 42,
            finalized_hash: B256::repeat_byte(0x12),
            finalized_state_root: B256::repeat_byte(0x34),
            last_processed_mci: 100,
            last_valid_bp_obyte_ts: 1_760_000_000,
            certified_view: None,
            governance: GovernanceSnapshot {
                chain_id: 133701,
                epoch: 1,
                active_bp: BpConfig {
                    obyte_address: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                    fee_recipient: Address::repeat_byte(0x55),
                    threshold: 1,
                    cosigners: vec![kp.pubkey_bytes()],
                    fee_policy: "min_gwei=1".into(),
                },
                active_version: "v1.0.0".into(),
                challenge_seconds: 60,
                genesis_hash: Some(B256::repeat_byte(0x99)),
                origin_mismatched: false,
                origin_bp: None,
                invalid_active_bp: false,
            },
            batch_units: vec![BatchUnitRange {
                from_height: 1,
                to_height: 42,
                unit: "TEST_UNIT".into(),
                blob_sha256: None,
            }],
            partial: None,
            pending_forces: vec![PendingForce {
                tx_hash: B256::repeat_byte(0x77),
                sender: Address::repeat_byte(0x88),
                raw_tx: vec![2, 1, 2],
                value: U256::ZERO,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
                gas_limit: 21_000,
                nonce: 0,
                forced_at_obyte_ts: 1_760_000_001,
                forced_at_mci: 101,
                eligible_at_mci: None,
            }],
            retired_forces: vec![],
            reinject: vec![vec![1, 2, 3]],
        }
    }

    #[test]
    fn atomic_checkpoint_roundtrip_uses_compact_raw_tx_encoding() {
        let dir = tempfile::tempdir().unwrap();
        let store = CheckpointStore::new(dir.path().join("checkpoint.json"));
        assert!(store.load().unwrap().is_none());

        let ckpt = sample_checkpoint();
        ckpt.validate_for_node(133701, B256::repeat_byte(0x99))
            .unwrap();
        store.save(&ckpt).unwrap();
        let encoded = fs::read_to_string(store.path()).unwrap();
        // Raw transactions are base64, not one JSON number per byte.
        assert!(encoded.contains("\"reinject\":[\"AQID\"]"), "{encoded}");
        assert!(encoded.contains("\"raw_tx\":\"AgEC\""), "{encoded}");
        assert!(!encoded.contains("[1,2,3]"));
        assert_eq!(store.load().unwrap(), Some(ckpt));
    }

    #[test]
    fn legacy_numeric_checkpoint_arrays_still_load() {
        let dir = tempfile::tempdir().unwrap();
        let store = CheckpointStore::new(dir.path().join("checkpoint.json"));
        store.save(&sample_checkpoint()).unwrap();

        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(store.path()).unwrap()).unwrap();
        value["reinject"] = serde_json::json!([[1, 2, 3]]);
        value["pending_forces"][0]["raw_tx"] = serde_json::json!([2, 1, 2]);
        fs::write(store.path(), serde_json::to_vec(&value).unwrap()).unwrap();

        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded.reinject, vec![vec![1, 2, 3]]);
        assert_eq!(loaded.pending_forces[0].raw_tx, vec![2, 1, 2]);
    }

    #[test]
    fn validate_for_node_requires_matching_genesis_hash_when_nonzero() {
        let genesis = B256::repeat_byte(0x99);
        let mut ckpt = sample_checkpoint();
        ckpt.validate_for_node(133701, genesis).unwrap();

        // Missing genesis_hash must be rejected when node genesis_hash != ZERO.
        ckpt.governance.genesis_hash = None;
        let err = ckpt.validate_for_node(133701, genesis).unwrap_err();
        assert!(err.contains("genesis_hash"), "{err}");

        // Mismatched genesis_hash must be rejected.
        ckpt.governance.genesis_hash = Some(B256::repeat_byte(0x88));
        assert!(ckpt.validate_for_node(133701, genesis).is_err());

        // When node genesis_hash == ZERO, None is permitted, while non-zero mismatch is rejected.
        assert!(ckpt.validate_for_node(133701, B256::ZERO).is_err());
        ckpt.governance.genesis_hash = None;
        ckpt.validate_for_node(133701, B256::ZERO).unwrap();
    }

    #[test]
    fn write_atomic_private_sets_0600_and_cleans_temp_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("secret.key");
        write_atomic_private(&file_path, b"top-secret").unwrap();
        assert_eq!(fs::read(&file_path).unwrap(), b"top-secret");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Persist failure (target is a directory) must not leave orphan temp files behind.
        let dir_target = dir.path().join("existing_dir");
        fs::create_dir(&dir_target).unwrap();
        assert!(write_atomic(&dir_target, b"data").is_err());
        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 2, "unexpected leftover temp files: {entries:?}");
    }
}
