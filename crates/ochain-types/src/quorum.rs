use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use alloy_primitives::B256;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const VOTE_DOMAIN: &[u8] = b"ochain.bft.vote.v1\0";
const TIMEOUT_DOMAIN: &[u8] = b"ochain.bft.timeout.v1\0";
const PROPOSAL_DOMAIN: &[u8] = b"ochain.bft.proposal.v1\0";
const SOFT_BLOCK_DOMAIN: &[u8] = b"ochain.bft.softblock.v1\0";
const BFT_STATUS_DOMAIN: &[u8] = b"ochain.bft.status.v1\0";
const MAX_TIMEOUT_WATERMARK_EPOCHS: usize = 4096;

#[derive(Debug, Error)]
pub enum QuorumError {
    #[error("invalid ed25519 key or signature: {0}")]
    Crypto(String),
    #[error("unauthorized cosigner")]
    Unauthorized,
    #[error("insufficient signatures: got {got}, need {need}")]
    InsufficientQuorum { got: usize, need: usize },
    #[error("duplicate signer in certificate")]
    DuplicateSigner,
    #[error("mismatched quorum certificate payload")]
    PayloadMismatch,
}

#[derive(Clone)]
pub struct BftKeypair {
    signing: SigningKey,
}

impl std::fmt::Debug for BftKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BftKeypair")
            .field("pubkey", &self.pubkey_hex())
            .finish()
    }
}

impl BftKeypair {
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self {
            signing: SigningKey::from_bytes(&bytes),
        }
    }

    pub fn from_secret_hex(hex_str: &str) -> Result<Self, QuorumError> {
        let s = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
        let raw = hex::decode(s).map_err(|e| QuorumError::Crypto(e.to_string()))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| QuorumError::Crypto("secret key must be 32 bytes".into()))?;
        Ok(Self {
            signing: SigningKey::from_bytes(&arr),
        })
    }

    pub fn secret_hex(&self) -> String {
        hex::encode(self.signing.to_bytes())
    }

    pub fn pubkey_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn pubkey_hex(&self) -> String {
        hex::encode(self.pubkey_bytes())
    }

    pub fn sign(&self, digest: &[u8; 32]) -> Vec<u8> {
        self.signing.sign(digest).to_bytes().to_vec()
    }
}

pub fn validate_ed25519_pubkey(pubkey: &[u8; 32]) -> Result<VerifyingKey, QuorumError> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|e| QuorumError::Crypto(e.to_string()))?;
    if vk.is_weak() {
        return Err(QuorumError::Crypto("weak ed25519 public key".into()));
    }
    Ok(vk)
}

pub fn parse_ed25519_pubkey_hex(hex_str: &str) -> Result<[u8; 32], QuorumError> {
    let trimmed = hex_str.trim();
    let clean = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let raw = hex::decode(clean).map_err(|e| QuorumError::Crypto(e.to_string()))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| QuorumError::Crypto("public key must be 32 bytes".into()))?;
    validate_ed25519_pubkey(&arr)?;
    Ok(arr)
}

pub fn verify_sig(
    pubkey: &[u8; 32],
    digest: &[u8; 32],
    sig_bytes: &[u8],
) -> Result<(), QuorumError> {
    let vk = validate_ed25519_pubkey(pubkey)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| QuorumError::Crypto("signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(digest, &sig)
        .map_err(|e| QuorumError::Crypto(e.to_string()))
}

pub fn leader_for_view(view: u64, cosigners: &[[u8; 32]]) -> Option<[u8; 32]> {
    if cosigners.is_empty() {
        return None;
    }
    let idx = (view as usize) % cosigners.len();
    Some(cosigners[idx])
}

pub fn soft_block_digest(
    chain_id: u64,
    epoch: u64,
    view: u64,
    number: u64,
    hash: B256,
    state_root: B256,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SOFT_BLOCK_DOMAIN);
    h.update(chain_id.to_be_bytes());
    h.update(epoch.to_be_bytes());
    h.update(view.to_be_bytes());
    h.update(number.to_be_bytes());
    h.update(hash.as_slice());
    h.update(state_root.as_slice());
    h.finalize().into()
}

#[allow(clippy::too_many_arguments)]
fn range_digest(
    domain: &[u8],
    chain_id: u64,
    epoch: u64,
    view: u64,
    from_height: u64,
    to_height: u64,
    blob_sha256: &[u8; 32],
    state_root: B256,
    temp_data_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(chain_id.to_be_bytes());
    h.update(epoch.to_be_bytes());
    h.update(view.to_be_bytes());
    h.update(from_height.to_be_bytes());
    h.update(to_height.to_be_bytes());
    h.update(blob_sha256);
    h.update(state_root.as_slice());
    h.update(temp_data_hash);
    h.finalize().into()
}

#[allow(clippy::too_many_arguments)]
pub fn batch_vote_digest(
    chain_id: u64,
    epoch: u64,
    view: u64,
    from_height: u64,
    to_height: u64,
    blob_sha256: &[u8; 32],
    state_root: B256,
    temp_data_hash: &[u8; 32],
) -> [u8; 32] {
    range_digest(
        VOTE_DOMAIN,
        chain_id,
        epoch,
        view,
        from_height,
        to_height,
        blob_sha256,
        state_root,
        temp_data_hash,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn proposal_digest(
    chain_id: u64,
    epoch: u64,
    view: u64,
    from_height: u64,
    to_height: u64,
    blob_sha256: &[u8; 32],
    state_root: B256,
    temp_data_hash: &[u8; 32],
) -> [u8; 32] {
    range_digest(
        PROPOSAL_DOMAIN,
        chain_id,
        epoch,
        view,
        from_height,
        to_height,
        blob_sha256,
        state_root,
        temp_data_hash,
    )
}

pub fn timeout_digest(chain_id: u64, epoch: u64, next_view: u64) -> [u8; 32] {
    timeout_digest_with_genesis(chain_id, epoch, next_view, None)
}

pub fn timeout_digest_with_genesis(
    chain_id: u64,
    epoch: u64,
    next_view: u64,
    genesis_hash: Option<B256>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TIMEOUT_DOMAIN);
    h.update(chain_id.to_be_bytes());
    h.update(epoch.to_be_bytes());
    h.update(next_view.to_be_bytes());
    if let Some(genesis) = genesis_hash {
        h.update(genesis.as_slice());
    }
    h.finalize().into()
}

#[allow(clippy::too_many_arguments)]
pub fn bft_status_digest(
    chain_id: u64,
    genesis_hash: B256,
    responder_origin: &str,
    challenge: &str,
    role: &str,
    epoch: u64,
    view: u64,
    timestamp: u64,
    recovering: bool,
    signing_conflict: bool,
    stale_soft_chain: bool,
    pubkey: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(BFT_STATUS_DOMAIN);
    h.update(chain_id.to_be_bytes());
    h.update(genesis_hash.as_slice());
    h.update((responder_origin.len() as u32).to_be_bytes());
    h.update(responder_origin.as_bytes());
    h.update((challenge.len() as u32).to_be_bytes());
    h.update(challenge.as_bytes());
    h.update((role.len() as u32).to_be_bytes());
    h.update(role.as_bytes());
    h.update(epoch.to_be_bytes());
    h.update(view.to_be_bytes());
    h.update(timestamp.to_be_bytes());
    h.update([
        u8::from(recovering),
        u8::from(signing_conflict),
        u8::from(stale_soft_chain),
    ]);
    h.update(pubkey);
    h.finalize().into()
}

fn verify_quorum_signatures(
    threshold: u8,
    authorized_cosigners: &[[u8; 32]],
    digest: &[u8; 32],
    signatures: &[([u8; 32], Vec<u8>)],
) -> Result<(), QuorumError> {
    if threshold == 0 || authorized_cosigners.is_empty() {
        return Err(QuorumError::InsufficientQuorum {
            got: 0,
            need: usize::from(threshold.max(1)),
        });
    }
    let allowed: HashSet<[u8; 32]> = authorized_cosigners.iter().copied().collect();
    let mut seen = HashSet::with_capacity(signatures.len());
    for (signer, sig) in signatures {
        if !allowed.contains(signer) {
            return Err(QuorumError::Unauthorized);
        }
        if !seen.insert(*signer) {
            return Err(QuorumError::DuplicateSigner);
        }
        verify_sig(signer, digest, sig)?;
    }
    if seen.len() < usize::from(threshold) {
        return Err(QuorumError::InsufficientQuorum {
            got: seen.len(),
            need: usize::from(threshold),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchProposal {
    pub chain_id: u64,
    pub epoch: u64,
    pub view: u64,
    pub from_height: u64,
    pub to_height: u64,
    pub blob_sha256: [u8; 32],
    pub temp_data_hash: [u8; 32],
    pub state_root: B256,
    #[serde(deserialize_with = "crate::bytes_serde::deserialize_bounded_compressed_blob")]
    pub compressed_blob: Vec<u8>,
    pub proposer: [u8; 32],
    pub proposer_sig: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewVote {
    pub chain_id: u64,
    pub epoch: u64,
    pub view: u64,
    pub from_height: u64,
    pub to_height: u64,
    pub blob_sha256: [u8; 32],
    pub temp_data_hash: [u8; 32],
    pub state_root: B256,
    pub signer: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewCertificate {
    pub chain_id: u64,
    pub epoch: u64,
    pub view: u64,
    pub from_height: u64,
    pub to_height: u64,
    pub blob_sha256: [u8; 32],
    pub temp_data_hash: [u8; 32],
    pub state_root: B256,
    pub signatures: Vec<([u8; 32], Vec<u8>)>,
}

impl ViewCertificate {
    pub fn from_votes(
        votes: Vec<ViewVote>,
        threshold: u8,
        authorized_cosigners: &[[u8; 32]],
    ) -> Result<Self, QuorumError> {
        let first = votes.first().ok_or(QuorumError::InsufficientQuorum {
            got: 0,
            need: usize::from(threshold),
        })?;
        let (
            chain_id,
            epoch,
            view,
            from_height,
            to_height,
            blob_sha256,
            temp_data_hash,
            state_root,
        ) = (
            first.chain_id,
            first.epoch,
            first.view,
            first.from_height,
            first.to_height,
            first.blob_sha256,
            first.temp_data_hash,
            first.state_root,
        );
        let cert = Self {
            chain_id,
            epoch,
            view,
            from_height,
            to_height,
            blob_sha256,
            temp_data_hash,
            state_root,
            signatures: votes
                .into_iter()
                .map(|v| {
                    if v.chain_id != chain_id
                        || v.epoch != epoch
                        || v.view != view
                        || v.from_height != from_height
                        || v.to_height != to_height
                        || v.blob_sha256 != blob_sha256
                        || v.temp_data_hash != temp_data_hash
                        || v.state_root != state_root
                    {
                        return Err(QuorumError::PayloadMismatch);
                    }
                    Ok((v.signer, v.signature))
                })
                .collect::<Result<Vec<_>, _>>()?,
        };
        cert.verify(threshold, authorized_cosigners)?;
        Ok(cert)
    }

    pub fn verify(
        &self,
        threshold: u8,
        authorized_cosigners: &[[u8; 32]],
    ) -> Result<(), QuorumError> {
        let digest = batch_vote_digest(
            self.chain_id,
            self.epoch,
            self.view,
            self.from_height,
            self.to_height,
            &self.blob_sha256,
            self.state_root,
            &self.temp_data_hash,
        );
        verify_quorum_signatures(threshold, authorized_cosigners, &digest, &self.signatures)
    }

    pub fn encode_compact(
        &self,
        threshold: u8,
        authorized_cosigners: &[[u8; 32]],
    ) -> Result<(u32, String), QuorumError> {
        if authorized_cosigners.is_empty()
            || authorized_cosigners.len() > crate::governance::MAX_COSIGNERS
        {
            return Err(QuorumError::Unauthorized);
        }
        if threshold == 0 {
            return Err(QuorumError::InsufficientQuorum { got: 0, need: 1 });
        }
        self.verify(threshold, authorized_cosigners)?;

        let mut indexed: Vec<(usize, &[u8])> = Vec::with_capacity(self.signatures.len());
        for (signer, sig) in &self.signatures {
            let idx = authorized_cosigners
                .iter()
                .position(|pk| pk == signer)
                .ok_or(QuorumError::Unauthorized)?;
            indexed.push((idx, sig.as_slice()));
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        indexed.truncate(usize::from(threshold));

        let mut mask: u32 = 0;
        let mut concat = Vec::with_capacity(indexed.len() * 64);
        for (idx, sig) in indexed {
            mask |= 1u32 << idx;
            concat.extend_from_slice(sig);
        }
        Ok((mask, STANDARD.encode(&concat)))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_compact(
        chain_id: u64,
        epoch: u64,
        view: u64,
        from_height: u64,
        to_height: u64,
        blob_sha256: [u8; 32],
        temp_data_hash: [u8; 32],
        state_root: B256,
        signers: u32,
        sigs_b64: &str,
        threshold: u8,
        authorized_cosigners: &[[u8; 32]],
    ) -> Result<Self, QuorumError> {
        if authorized_cosigners.is_empty()
            || authorized_cosigners.len() > crate::governance::MAX_COSIGNERS
        {
            return Err(QuorumError::Unauthorized);
        }
        if threshold == 0 {
            return Err(QuorumError::InsufficientQuorum { got: 0, need: 1 });
        }
        if signers == 0 || u64::from(signers) >= (1u64 << authorized_cosigners.len()) {
            return Err(QuorumError::Unauthorized);
        }
        let count = signers.count_ones() as usize;
        if count < usize::from(threshold) {
            return Err(QuorumError::InsufficientQuorum {
                got: count,
                need: usize::from(threshold),
            });
        }
        let raw = STANDARD
            .decode(sigs_b64.as_bytes())
            .map_err(|e| QuorumError::Crypto(e.to_string()))?;
        if raw.len() != count * 64 || STANDARD.encode(&raw) != sigs_b64 {
            return Err(QuorumError::Crypto(
                "invalid compact signature payload".into(),
            ));
        }

        let mut signatures = Vec::with_capacity(count);
        let mut chunk_idx = 0usize;
        for (idx, pubkey) in authorized_cosigners.iter().enumerate() {
            if (signers & (1u32 << idx)) != 0 {
                let start = chunk_idx * 64;
                signatures.push((*pubkey, raw[start..start + 64].to_vec()));
                chunk_idx += 1;
            }
        }

        let cert = Self {
            chain_id,
            epoch,
            view,
            from_height,
            to_height,
            blob_sha256,
            temp_data_hash,
            state_root,
            signatures,
        };
        cert.verify(threshold, authorized_cosigners)?;
        Ok(cert)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutVote {
    pub chain_id: u64,
    pub epoch: u64,
    pub next_view: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_hash: Option<B256>,
    pub reason: String,
    pub signer: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutCertificate {
    pub chain_id: u64,
    pub epoch: u64,
    pub next_view: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_hash: Option<B256>,
    pub signatures: Vec<([u8; 32], Vec<u8>)>,
}

impl TimeoutCertificate {
    pub fn verify(
        &self,
        threshold: u8,
        authorized_cosigners: &[[u8; 32]],
    ) -> Result<(), QuorumError> {
        let digest = timeout_digest_with_genesis(
            self.chain_id,
            self.epoch,
            self.next_view,
            self.genesis_hash,
        );
        verify_quorum_signatures(threshold, authorized_cosigners, &digest, &self.signatures)
    }
}

/// A complete batch signing decision. Both BP and cosigner votes use the same journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteDecision {
    pub chain_id: u64,
    pub epoch: u64,
    pub view: u64,
    pub from_height: u64,
    pub to_height: u64,
    pub blob_sha256: [u8; 32],
    pub temp_data_hash: [u8; 32],
    pub state_root: B256,
    pub blocks: Vec<(u64, B256)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SoftBlockDecision {
    epoch: u64,
    view: u64,
    height: u64,
    hash: B256,
    state_root: B256,
}

impl VoteDecision {
    fn validate(&self) -> Result<(), DurableVoteError> {
        if self.from_height == 0 || self.from_height > self.to_height {
            return Err(DurableVoteError::InvalidDecision("invalid height range"));
        }
        let count = self
            .to_height
            .checked_sub(self.from_height)
            .and_then(|delta| delta.checked_add(1))
            .and_then(|count| usize::try_from(count).ok())
            .ok_or(DurableVoteError::InvalidDecision("height range overflow"))?;
        if self.blocks.len() != count
            || self.blocks.iter().enumerate().any(|(index, (height, _))| {
                self.from_height.checked_add(index as u64) != Some(*height)
            })
        {
            return Err(DurableVoteError::InvalidDecision(
                "block hashes must cover the complete height range",
            ));
        }
        Ok(())
    }

    fn conflict_height(&self, other: &Self) -> Option<u64> {
        // A timeout discards speculative work; another view or epoch may sign
        // a different block at the same unfinalized height.
        if self.epoch != other.epoch || self.view != other.view {
            return None;
        }
        if self == other {
            return None;
        }
        if self.chain_id != other.chain_id {
            return Some(self.from_height.max(other.from_height));
        }
        let start = self.from_height.max(other.from_height);
        let end = self.to_height.min(other.to_height);
        if start > end {
            return None;
        }
        for height in start..=end {
            let left = self.blocks[(height - self.from_height) as usize].1;
            let right = other.blocks[(height - other.from_height) as usize].1;
            if left != right {
                return Some(height);
            }
        }
        // Any distinct overlapping range (h..k1) vs (h..k2) within the same (epoch, view)
        // is forbidden; only exact idempotent retries (`self == other`) or disjoint
        // sequential ranges (`start > end`) are permitted.
        Some(start)
    }
}

fn soft_conflicts_with_vote(soft: &SoftBlockDecision, vote: &VoteDecision) -> bool {
    if vote.epoch != soft.epoch
        || vote.view != soft.view
        || soft.height < vote.from_height
        || soft.height > vote.to_height
    {
        return false;
    }
    let vote_hash = vote.blocks[(soft.height - vote.from_height) as usize].1;
    vote_hash != soft.hash || (vote.to_height == soft.height && vote.state_root != soft.state_root)
}

#[derive(Debug, Error)]
pub enum DurableVoteError {
    #[error("vote journal I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("vote journal is locked by another process: {0}")]
    Lock(#[from] std::fs::TryLockError),
    #[error("vote journal decode: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("vote journal genesis or signing key mismatch")]
    IdentityMismatch,
    #[error("unsupported vote journal version")]
    UnsupportedVersion,
    #[error("invalid vote decision: {0}")]
    InvalidDecision(&'static str),
    #[error("legacy signing key blocked through epoch {0}")]
    LegacyKeyBlocked(u64),
    #[error("epoch {got} below minimum active epoch {min}")]
    EpochBelowMinimum { got: u64, min: u64 },
    #[error("view {view} in epoch {epoch} already timed out for view {min_view}")]
    ViewTimedOut {
        epoch: u64,
        view: u64,
        min_view: u64,
    },
    #[error("vote includes committed height {0}")]
    CommittedHeight(u64),
    #[error("conflicting vote at epoch={epoch} view={view} height={height}")]
    Conflict { epoch: u64, view: u64, height: u64 },
    #[error("vote journal is unusable after a write failure; reopen it")]
    Poisoned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VoteJournal {
    version: u8,
    genesis_hash: B256,
    signer_pubkey: [u8; 32],
    legacy_used_through_epoch: Option<u64>,
    #[serde(default)]
    min_epoch: u64,
    #[serde(default)]
    highest_timeout_view_by_epoch: BTreeMap<u64, u64>,
    committed_height: u64,
    decisions: Vec<VoteDecision>,
    #[serde(default)]
    soft_blocks: Vec<SoftBlockDecision>,
}

/// Persist-before-sign guard for both producer and cosigner batch votes.
/// Keep one instance and one stable path per (genesis, signing key); the lock
/// prevents another process from using that path concurrently.
pub struct DurableVoteGuard {
    path: PathBuf,
    _lock: File,
    journal: VoteJournal,
    poisoned: bool,
}

impl DurableVoteGuard {
    /// `legacy_used_through_epoch` is only applied when creating a new journal.
    /// Pass `Some(current_epoch)` if this key signed in an older datadir whose
    /// decisions cannot be recovered. That marker blocks signing until a later epoch.
    pub fn open(
        path: impl AsRef<Path>,
        genesis_hash: B256,
        signer_pubkey: [u8; 32],
        legacy_used_through_epoch: Option<u64>,
    ) -> Result<Self, DurableVoteError> {
        let path = path.as_ref().to_path_buf();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let mut lock_os = path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let mut lock_opts = OpenOptions::new();
        lock_opts.create(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            lock_opts.mode(0o600);
        }
        let lock = lock_opts.open(&lock_path)?;
        lock.try_lock()?;

        let journal = match fs::read(&path) {
            Ok(raw) => serde_json::from_slice::<VoteJournal>(&raw)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let journal = VoteJournal {
                    version: 1,
                    genesis_hash,
                    signer_pubkey,
                    legacy_used_through_epoch,
                    min_epoch: 0,
                    highest_timeout_view_by_epoch: BTreeMap::new(),
                    committed_height: 0,
                    decisions: Vec::new(),
                    soft_blocks: Vec::new(),
                };
                crate::state::write_atomic_private(&path, &serde_json::to_vec(&journal)?)?;
                journal
            }
            Err(err) => return Err(err.into()),
        };
        if journal.version != 1 {
            return Err(DurableVoteError::UnsupportedVersion);
        }
        if journal.genesis_hash != genesis_hash || journal.signer_pubkey != signer_pubkey {
            return Err(DurableVoteError::IdentityMismatch);
        }
        let mut decisions_by_ev: HashMap<(u64, u64), Vec<&VoteDecision>> = HashMap::new();
        for decision in &journal.decisions {
            decision.validate()?;
            decisions_by_ev
                .entry((decision.epoch, decision.view))
                .or_default()
                .push(decision);
        }
        for bucket in decisions_by_ev.values_mut() {
            let expected_chain_id = bucket[0].chain_id;
            if bucket.iter().any(|d| d.chain_id != expected_chain_id) {
                return Err(DurableVoteError::InvalidDecision(
                    "conflicting journal entries",
                ));
            }
            bucket.sort_unstable_by_key(|d| (d.from_height, d.to_height));
            let mut prev = bucket[0];
            for &curr in &bucket[1..] {
                if curr == prev {
                    continue;
                }
                if curr.from_height <= prev.to_height {
                    return Err(DurableVoteError::InvalidDecision(
                        "conflicting journal entries",
                    ));
                }
                prev = curr;
            }
            bucket.dedup();
        }
        let mut seen_soft: HashMap<(u64, u64, u64), (B256, B256)> = HashMap::new();
        for soft in &journal.soft_blocks {
            if soft.height == 0 {
                return Err(DurableVoteError::InvalidDecision(
                    "invalid soft block height",
                ));
            }
            if let Some((prev_hash, prev_root)) = seen_soft.insert(
                (soft.epoch, soft.view, soft.height),
                (soft.hash, soft.state_root),
            ) && (prev_hash != soft.hash || prev_root != soft.state_root)
            {
                return Err(DurableVoteError::InvalidDecision("conflicting soft blocks"));
            }
            if let Some(bucket) = decisions_by_ev.get(&(soft.epoch, soft.view)) {
                let idx = bucket.partition_point(|vote| vote.to_height < soft.height);
                if let Some(&vote) = bucket.get(idx)
                    && soft_conflicts_with_vote(soft, vote)
                {
                    return Err(DurableVoteError::InvalidDecision(
                        "soft block conflicts with vote",
                    ));
                }
            }
        }
        Ok(Self {
            path,
            _lock: lock,
            journal,
            poisoned: false,
        })
    }

    fn ensure_not_poisoned(&self) -> Result<(), DurableVoteError> {
        if self.poisoned {
            return Err(DurableVoteError::Poisoned);
        }
        Ok(())
    }

    fn ensure_signable_epoch_and_view(&self, epoch: u64, view: u64) -> Result<(), DurableVoteError> {
        if let Some(last_epoch) = self.journal.legacy_used_through_epoch
            && epoch <= last_epoch
        {
            return Err(DurableVoteError::LegacyKeyBlocked(last_epoch));
        }
        if epoch < self.journal.min_epoch {
            return Err(DurableVoteError::EpochBelowMinimum {
                got: epoch,
                min: self.journal.min_epoch,
            });
        }
        if let Some(&min_view) = self.journal.highest_timeout_view_by_epoch.get(&epoch)
            && view < min_view
        {
            return Err(DurableVoteError::ViewTimedOut {
                epoch,
                view,
                min_view,
            });
        }
        Ok(())
    }

    fn ensure_signable_range(
        &self,
        epoch: u64,
        view: u64,
        from_height: u64,
    ) -> Result<(), DurableVoteError> {
        self.ensure_not_poisoned()?;
        if from_height == 0 {
            return Err(DurableVoteError::InvalidDecision("invalid height range"));
        }
        self.ensure_signable_epoch_and_view(epoch, view)?;
        if from_height <= self.journal.committed_height {
            return Err(DurableVoteError::CommittedHeight(
                self.journal.committed_height,
            ));
        }
        Ok(())
    }

    pub fn highest_timeout_view(&self, epoch: u64) -> u64 {
        self.journal
            .highest_timeout_view_by_epoch
            .get(&epoch)
            .copied()
            .unwrap_or(0)
    }

    pub fn uncommitted_decision_for(
        &self,
        epoch: u64,
        view: u64,
        from_height: u64,
    ) -> Option<VoteDecision> {
        self.journal
            .decisions
            .iter()
            .find(|d| d.epoch == epoch && d.view == view && d.from_height == from_height)
            .cloned()
    }

    pub fn uncommitted_decisions_for_view(&self, epoch: u64, view: u64) -> Vec<VoteDecision> {
        self.journal
            .decisions
            .iter()
            .filter(|d| d.epoch == epoch && d.view == view && d.to_height > self.journal.committed_height)
            .cloned()
            .collect()
    }

    /// Monotonically raise the minimum signable epoch after an L1 governance advance,
    /// pruning decisions and soft blocks from superseded epochs (`< min_epoch`) which
    /// can never be signed again once `min_epoch` is durably persisted.
    pub fn advance_min_epoch(&mut self, min_epoch: u64) -> Result<(), DurableVoteError> {
        self.ensure_not_poisoned()?;
        if min_epoch <= self.journal.min_epoch {
            return Ok(());
        }
        let mut next = self.journal.clone();
        next.min_epoch = min_epoch;
        next.highest_timeout_view_by_epoch
            .retain(|&ep, _| ep >= min_epoch);
        next.decisions.retain(|d| d.epoch >= min_epoch);
        next.soft_blocks.retain(|s| s.epoch >= min_epoch);
        self.persist(next)
    }

    /// Persist a timeout vote watermark strictly before signing `TimeoutVote(epoch, next_view)`,
    /// blocking any subsequent signing of soft blocks or batch votes in `view < next_view`
    /// and pruning decisions/soft blocks from those timed-out views.
    pub fn record_timeout_vote(
        &mut self,
        epoch: u64,
        next_view: u64,
    ) -> Result<(), DurableVoteError> {
        self.ensure_not_poisoned()?;
        if let Some(last_epoch) = self.journal.legacy_used_through_epoch
            && epoch <= last_epoch
        {
            return Err(DurableVoteError::LegacyKeyBlocked(last_epoch));
        }
        if epoch < self.journal.min_epoch {
            return Err(DurableVoteError::EpochBelowMinimum {
                got: epoch,
                min: self.journal.min_epoch,
            });
        }
        let current = self.highest_timeout_view(epoch);
        if next_view <= current {
            return Ok(());
        }
        let mut next = self.journal.clone();
        next.highest_timeout_view_by_epoch.insert(epoch, next_view);
        next.decisions
            .retain(|d| !(d.epoch == epoch && d.view < next_view));
        next.soft_blocks
            .retain(|s| !(s.epoch == epoch && s.view < next_view));
        let mut evicted_max_epoch: Option<u64> = None;
        while next.highest_timeout_view_by_epoch.len() > MAX_TIMEOUT_WATERMARK_EPOCHS {
            if let Some((evicted_epoch, _)) = next.highest_timeout_view_by_epoch.pop_first() {
                evicted_max_epoch =
                    Some(evicted_max_epoch.map_or(evicted_epoch, |m| m.max(evicted_epoch)));
            }
        }
        if let Some(evicted) = evicted_max_epoch {
            next.min_epoch = next.min_epoch.max(evicted.saturating_add(1));
            next.highest_timeout_view_by_epoch
                .retain(|&ep, _| ep >= next.min_epoch);
            next.decisions.retain(|d| d.epoch >= next.min_epoch);
            next.soft_blocks.retain(|s| s.epoch >= next.min_epoch);
        }
        self.persist(next)
    }

    /// Check whether this guard can sign a new soft block at `(epoch, view, height)` before building it.
    pub fn can_sign_height(
        &self,
        epoch: u64,
        view: u64,
        height: u64,
    ) -> Result<(), DurableVoteError> {
        if height == 0 {
            self.ensure_not_poisoned()?;
            return Err(DurableVoteError::InvalidDecision(
                "invalid soft block height",
            ));
        }
        self.ensure_signable_range(epoch, view, height)?;
        if self
            .journal
            .soft_blocks
            .iter()
            .any(|s| s.epoch == epoch && s.view == view && s.height == height)
            || self.journal.decisions.iter().any(|d| {
                d.epoch == epoch && d.view == view && d.from_height <= height && height <= d.to_height
            })
        {
            return Err(DurableVoteError::Conflict {
                epoch,
                view,
                height,
            });
        }
        Ok(())
    }

    /// Check whether a batch voting decision is valid and conflict-free without persisting it.
    pub fn check_vote(&self, decision: &VoteDecision) -> Result<(), DurableVoteError> {
        self.ensure_not_poisoned()?;
        decision.validate()?;
        self.ensure_signable_epoch_and_view(decision.epoch, decision.view)?;
        if self.journal.decisions.contains(decision) {
            return Ok(());
        }
        if decision.from_height <= self.journal.committed_height {
            return Err(DurableVoteError::CommittedHeight(
                self.journal.committed_height,
            ));
        }
        for previous in &self.journal.decisions {
            if let Some(height) = decision.conflict_height(previous) {
                return Err(DurableVoteError::Conflict {
                    epoch: decision.epoch,
                    view: decision.view,
                    height,
                });
            }
        }
        for soft in &self.journal.soft_blocks {
            if soft_conflicts_with_vote(soft, decision) {
                return Err(DurableVoteError::Conflict {
                    epoch: decision.epoch,
                    view: decision.view,
                    height: soft.height,
                });
            }
        }
        Ok(())
    }

    /// Durably record the complete decision before calling `BftKeypair::sign`.
    /// Repeating an identical unpruned decision is safe and does not rewrite the file.
    pub fn record_vote(&mut self, decision: VoteDecision) -> Result<(), DurableVoteError> {
        self.check_vote(&decision)?;
        if self.journal.decisions.contains(&decision) {
            return Ok(());
        }
        let mut next = self.journal.clone();
        next.decisions.push(decision);
        self.persist(next)
    }

    pub fn check_soft_block(
        &self,
        epoch: u64,
        view: u64,
        height: u64,
        hash: B256,
        state_root: B256,
        require_signable: bool,
    ) -> Result<(), DurableVoteError> {
        self.ensure_not_poisoned()?;
        if height == 0 {
            return Err(DurableVoteError::InvalidDecision(
                "invalid soft block height",
            ));
        }
        if require_signable {
            self.ensure_signable_epoch_and_view(epoch, view)?;
        }
        let soft = SoftBlockDecision {
            epoch,
            view,
            height,
            hash,
            state_root,
        };
        if self.journal.soft_blocks.contains(&soft) {
            return Ok(());
        }
        if height <= self.journal.committed_height {
            return Err(DurableVoteError::CommittedHeight(
                self.journal.committed_height,
            ));
        }
        for previous in &self.journal.soft_blocks {
            if previous.epoch == epoch
                && previous.view == view
                && previous.height == height
                && (previous.hash != hash || previous.state_root != state_root)
            {
                return Err(DurableVoteError::Conflict {
                    epoch,
                    view,
                    height,
                });
            }
        }
        for vote in &self.journal.decisions {
            if soft_conflicts_with_vote(&soft, vote) {
                return Err(DurableVoteError::Conflict {
                    epoch,
                    view,
                    height,
                });
            }
        }
        Ok(())
    }

    /// Persist a BP soft block before signing its `soft_block_digest`.
    pub fn record_soft_block(
        &mut self,
        epoch: u64,
        view: u64,
        height: u64,
        hash: B256,
        state_root: B256,
    ) -> Result<(), DurableVoteError> {
        self.check_soft_block(epoch, view, height, hash, state_root, true)?;
        let soft = SoftBlockDecision {
            epoch,
            view,
            height,
            hash,
            state_root,
        };
        if self.journal.soft_blocks.contains(&soft) {
            return Ok(());
        }
        let mut next = self.journal.clone();
        next.soft_blocks.push(soft);
        self.persist(next)
    }

    /// Persist an observed leader soft block on a cosigner so it cannot later
    /// sign a conflicting `BatchProposal` at the same `(epoch, view, height)`.
    ///
    /// Soft blocks belonging to superseded epochs (`< min_epoch`) or already timed-out
    /// views (`< highest_timeout_view(epoch)`) are skipped since this key can never
    /// sign in those views.
    pub fn record_observed_soft_block(
        &mut self,
        epoch: u64,
        view: u64,
        height: u64,
        hash: B256,
        state_root: B256,
    ) -> Result<(), DurableVoteError> {
        self.ensure_not_poisoned()?;
        if height == 0 {
            return Err(DurableVoteError::InvalidDecision(
                "invalid soft block height",
            ));
        }
        if self
            .journal
            .legacy_used_through_epoch
            .is_some_and(|last| epoch <= last)
            || epoch < self.journal.min_epoch
            || view < self.highest_timeout_view(epoch)
        {
            return Ok(());
        }
        self.check_soft_block(epoch, view, height, hash, state_root, false)?;
        let soft = SoftBlockDecision {
            epoch,
            view,
            height,
            hash,
            state_root,
        };
        if self.journal.soft_blocks.contains(&soft) {
            return Ok(());
        }
        let mut next = self.journal.clone();
        next.soft_blocks.push(soft);
        self.persist(next)
    }

    /// Invoke only after the caller has committed finality, not on soft head or
    /// a merely observed candidate. A durable watermark prevents signing below it.
    pub fn prune_committed(&mut self, finalized_height: u64) -> Result<(), DurableVoteError> {
        self.ensure_not_poisoned()?;
        if finalized_height <= self.journal.committed_height {
            return Ok(());
        }
        let mut next = self.journal.clone();
        next.committed_height = finalized_height;
        next.decisions
            .retain(|vote| vote.to_height > finalized_height);
        next.soft_blocks
            .retain(|soft| soft.height > finalized_height);
        self.persist(next)
    }

    fn persist(&mut self, next: VoteJournal) -> Result<(), DurableVoteError> {
        let encoded = serde_json::to_vec(&next)?;
        if let Err(err) = crate::state::write_atomic_private(&self.path, &encoded) {
            self.poisoned = true;
            return Err(err.into());
        }
        self.journal = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(epoch: u64, view: u64, hashes: &[u8]) -> VoteDecision {
        VoteDecision {
            chain_id: 133701,
            epoch,
            view,
            from_height: 1,
            to_height: hashes.len() as u64,
            blob_sha256: [hashes.len() as u8; 32],
            temp_data_hash: [0x55u8; 32],
            state_root: B256::repeat_byte(0x44),
            blocks: hashes
                .iter()
                .enumerate()
                .map(|(index, byte)| ((index + 1) as u64, B256::repeat_byte(*byte)))
                .collect(),
        }
    }

    #[test]
    fn durable_votes_survive_restart_and_reject_overlapping_ranges_in_same_view() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("votes.json");
        let genesis = B256::repeat_byte(0xaa);
        let key = [0x11; 32];
        let first = decision(1, 2, &[1, 2]);
        {
            let mut guard = DurableVoteGuard::open(&path, genesis, key, None).unwrap();
            guard.record_vote(first.clone()).unwrap();
            assert!(matches!(
                DurableVoteGuard::open(&path, genesis, key, None),
                Err(DurableVoteError::Lock(_))
            ));
        }
        let mut guard = DurableVoteGuard::open(&path, genesis, key, None).unwrap();
        // Exact idempotent retry succeeds.
        guard.record_vote(first.clone()).unwrap();
        // Extending/overlapping range (1..2) vs (1..3) in the same (epoch, view) is rejected.
        assert!(matches!(
            guard.record_vote(decision(1, 2, &[1, 2, 3])),
            Err(DurableVoteError::Conflict { height: 1, .. })
        ));
        // Contiguous disjoint range (3..3) in the same (epoch, view) is permitted.
        let disjoint_next = VoteDecision {
            chain_id: 133701,
            epoch: 1,
            view: 2,
            from_height: 3,
            to_height: 3,
            blob_sha256: [3u8; 32],
            temp_data_hash: [0x56u8; 32],
            state_root: B256::repeat_byte(0x45),
            blocks: vec![(3, B256::repeat_byte(3))],
        };
        guard.record_vote(disjoint_next).unwrap();
        assert!(matches!(
            guard.record_vote(decision(1, 2, &[1, 9, 3])),
            Err(DurableVoteError::Conflict { height: 2, .. })
        ));
        // A higher view may sign a different branch at the same unfinalized heights.
        guard.record_vote(decision(1, 3, &[1, 9, 3])).unwrap();
        let mut same_end_changed_payload = first.clone();
        same_end_changed_payload.blob_sha256 = [0x99; 32];
        assert!(matches!(
            guard.record_vote(same_end_changed_payload),
            Err(DurableVoteError::Conflict { .. })
        ));
        guard.prune_committed(2).unwrap();
        assert!(matches!(
            guard.record_vote(decision(2, 0, &[1, 2])),
            Err(DurableVoteError::CommittedHeight(2))
        ));
        drop(guard);
        let mut guard = DurableVoteGuard::open(&path, genesis, key, None).unwrap();
        assert!(matches!(
            guard.record_vote(decision(2, 0, &[1, 2])),
            Err(DurableVoteError::CommittedHeight(2))
        ));
        let mut conflicting_tail = decision(1, 2, &[1, 2, 9]);
        conflicting_tail.from_height = 3;
        conflicting_tail.blocks = vec![(3, B256::repeat_byte(9))];
        assert!(matches!(
            guard.record_vote(conflicting_tail),
            Err(DurableVoteError::Conflict { height: 3, .. })
        ));
    }

    #[test]
    fn legacy_key_marker_survives_restart_and_identity_is_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("votes.json");
        let genesis = B256::repeat_byte(0xaa);
        let key = [0x11; 32];
        let mut guard = DurableVoteGuard::open(&path, genesis, key, Some(4)).unwrap();
        assert!(matches!(
            guard.record_vote(decision(4, 0, &[1])),
            Err(DurableVoteError::LegacyKeyBlocked(4))
        ));
        guard.record_vote(decision(5, 0, &[1])).unwrap();
        drop(guard);
        assert!(matches!(
            DurableVoteGuard::open(&path, B256::repeat_byte(0xbb), key, None),
            Err(DurableVoteError::IdentityMismatch)
        ));
        assert!(matches!(
            DurableVoteGuard::open(&path, genesis, [0x22; 32], None),
            Err(DurableVoteError::IdentityMismatch)
        ));
        let mut guard = DurableVoteGuard::open(&path, genesis, key, Some(999)).unwrap();
        guard.record_vote(decision(5, 0, &[1])).unwrap();
        assert!(matches!(
            guard.record_vote(decision(4, 1, &[1])),
            Err(DurableVoteError::LegacyKeyBlocked(4))
        ));
        // Observed soft blocks in legacy-blocked epochs are skipped without persisting.
        guard
            .record_observed_soft_block(4, 1, 2, B256::repeat_byte(8), B256::repeat_byte(0x44))
            .unwrap();
        assert!(guard.journal.soft_blocks.is_empty());
    }

    #[test]
    fn soft_block_decisions_share_height_protection_with_batch_votes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("votes.json");
        let genesis = B256::repeat_byte(0xaa);
        let key = [0x11; 32];
        let mut guard = DurableVoteGuard::open(&path, genesis, key, None).unwrap();
        let h1 = B256::repeat_byte(1);
        let root = B256::repeat_byte(0x44);
        guard.can_sign_height(1, 0, 1).unwrap();
        guard.record_soft_block(1, 0, 1, h1, root).unwrap();
        assert!(matches!(
            guard.can_sign_height(1, 0, 1),
            Err(DurableVoteError::Conflict { height: 1, .. })
        ));
        // New view is not blocked by old view's soft block.
        guard.can_sign_height(1, 1, 1).unwrap();
        drop(guard);
        let mut guard = DurableVoteGuard::open(&path, genesis, key, None).unwrap();
        guard.record_soft_block(1, 0, 1, h1, root).unwrap();
        assert!(matches!(
            guard.record_soft_block(1, 0, 1, B256::repeat_byte(9), root),
            Err(DurableVoteError::Conflict { height: 1, .. })
        ));
        guard
            .record_soft_block(1, 1, 1, B256::repeat_byte(9), root)
            .unwrap();
        guard.record_vote(decision(1, 0, &[1])).unwrap();
        assert!(matches!(
            guard.record_soft_block(1, 0, 1, h1, B256::repeat_byte(9)),
            Err(DurableVoteError::Conflict { height: 1, .. })
        ));
        guard.prune_committed(1).unwrap();
        assert!(matches!(
            guard.record_soft_block(2, 0, 1, B256::repeat_byte(9), root),
            Err(DurableVoteError::CommittedHeight(1))
        ));
    }

    #[test]
    fn failed_persist_poison_and_corrupt_journal_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("votes.json");
        let genesis = B256::repeat_byte(0xaa);
        let key = [0x11; 32];
        let mut guard = DurableVoteGuard::open(&path, genesis, key, None).unwrap();
        let saved = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            guard.record_vote(decision(1, 0, &[1])),
            Err(DurableVoteError::Io(_))
        ));
        fs::remove_dir(&path).unwrap();
        fs::write(&path, &saved).unwrap();
        assert!(matches!(
            guard.record_vote(decision(1, 0, &[1])),
            Err(DurableVoteError::Poisoned)
        ));
        drop(guard);
        let mut guard = DurableVoteGuard::open(&path, genesis, key, None).unwrap();
        guard.record_vote(decision(1, 0, &[1])).unwrap();
        drop(guard);
        fs::write(&path, b"{broken").unwrap();
        assert!(matches!(
            DurableVoteGuard::open(&path, genesis, key, None),
            Err(DurableVoteError::Decode(_))
        ));
    }

    #[test]
    fn durable_crash_child() {
        let Ok(path) = std::env::var("OCHAIN_DURABLE_CRASH_TEST_PATH") else {
            return;
        };
        let mut guard =
            DurableVoteGuard::open(path, B256::repeat_byte(0xaa), [0x11; 32], None).unwrap();
        guard.record_vote(decision(1, 0, &[1, 2])).unwrap();
        std::process::exit(23);
    }

    #[test]
    fn recorded_vote_survives_abrupt_process_exit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("votes.json");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "quorum::tests::durable_crash_child"])
            .env("OCHAIN_DURABLE_CRASH_TEST_PATH", &path)
            .status()
            .unwrap();
        assert_eq!(child.code(), Some(23));
        let mut guard =
            DurableVoteGuard::open(&path, B256::repeat_byte(0xaa), [0x11; 32], None).unwrap();
        guard.record_vote(decision(1, 0, &[1, 2])).unwrap();
        assert!(matches!(
            guard.record_vote(decision(1, 0, &[1, 9])),
            Err(DurableVoteError::Conflict { height: 2, .. })
        ));
    }

    #[test]
    fn three_of_five_quorum_binds_mandatory_temp_data_hash() {
        let keys: Vec<BftKeypair> = (0..5).map(|_| BftKeypair::generate()).collect();
        let pubkeys: Vec<[u8; 32]> = keys.iter().map(BftKeypair::pubkey_bytes).collect();
        assert_eq!(leader_for_view(0, &pubkeys), Some(pubkeys[0]));
        assert_eq!(leader_for_view(6, &pubkeys), Some(pubkeys[1]));

        let sha = [7u8; 32];
        let tdh = [0x55u8; 32];
        let root = B256::repeat_byte(0xaa);
        let d = batch_vote_digest(133701, 1, 2, 1, 5, &sha, root, &tdh);
        let votes: Vec<ViewVote> = keys[1..4]
            .iter()
            .map(|k| ViewVote {
                chain_id: 133701,
                epoch: 1,
                view: 2,
                from_height: 1,
                to_height: 5,
                blob_sha256: sha,
                temp_data_hash: tdh,
                state_root: root,
                signer: k.pubkey_bytes(),
                signature: k.sign(&d),
            })
            .collect();
        let cert = ViewCertificate::from_votes(votes, 3, &pubkeys).expect("3-of-5 quorum");
        assert!(cert.verify(4, &pubkeys).is_err());

        let unordered_votes: Vec<ViewVote> = [4usize, 0, 2, 1]
            .into_iter()
            .map(|i| ViewVote {
                chain_id: 133701,
                epoch: 1,
                view: 2,
                from_height: 1,
                to_height: 5,
                blob_sha256: sha,
                temp_data_hash: tdh,
                state_root: root,
                signer: keys[i].pubkey_bytes(),
                signature: keys[i].sign(&d),
            })
            .collect();
        let cert4 = ViewCertificate::from_votes(unordered_votes, 3, &pubkeys).unwrap();
        let (mask, sigs_b64) = cert4.encode_compact(3, &pubkeys).unwrap();
        assert_eq!(mask, 0b00111);
        assert_eq!(STANDARD.decode(sigs_b64.as_bytes()).unwrap().len(), 3 * 64);

        let decoded_cert = ViewCertificate::from_compact(
            133701, 1, 2, 1, 5, sha, tdh, root, mask, &sigs_b64, 3, &pubkeys,
        )
        .expect("compact decode");
        assert_eq!(decoded_cert.signatures.len(), 3);
        assert_eq!(decoded_cert.temp_data_hash, tdh);

        // Mismatched temp_data_hash fails signature verification.
        assert!(
            ViewCertificate::from_compact(
                133701,
                1,
                2,
                1,
                5,
                sha,
                [0x66u8; 32],
                root,
                mask,
                &sigs_b64,
                3,
                &pubkeys,
            )
            .is_err()
        );

        // Serde rejects legacy BP structs missing `temp_data_hash`.
        let mut vote_json = serde_json::to_value(&cert4).unwrap();
        vote_json.as_object_mut().unwrap().remove("temp_data_hash");
        assert!(serde_json::from_value::<ViewCertificate>(vote_json).is_err());

        assert!(matches!(
            ViewCertificate::from_compact(
                133701,
                1,
                2,
                1,
                5,
                sha,
                tdh,
                root,
                1u32 << 5,
                &STANDARD.encode([0u8; 64]),
                1,
                &pubkeys,
            ),
            Err(QuorumError::Unauthorized)
        ));

        assert!(matches!(
            ViewCertificate::from_compact(
                133701,
                1,
                2,
                1,
                5,
                sha,
                tdh,
                root,
                mask,
                &STANDARD.encode([0u8; 128]),
                3,
                &pubkeys,
            ),
            Err(QuorumError::Crypto(_))
        ));

        let mut weak_key = [0u8; 32];
        weak_key[0] = 1;
        assert!(matches!(
            verify_sig(&weak_key, &[0u8; 32], &[0u8; 64]),
            Err(QuorumError::Crypto(_))
        ));

        let signer = BftKeypair::generate();
        let g1 = B256::repeat_byte(0xaa);
        let g2 = B256::repeat_byte(0xbb);
        let dig = timeout_digest_with_genesis(424242, 1, 3, Some(g1));
        let mut cert = TimeoutCertificate {
            chain_id: 424242,
            epoch: 1,
            next_view: 3,
            genesis_hash: Some(g1),
            signatures: vec![(signer.pubkey_bytes(), signer.sign(&dig))],
        };
        cert.verify(1, &[signer.pubkey_bytes()]).unwrap();
        cert.genesis_hash = Some(g2);
        assert!(matches!(
            cert.verify(1, &[signer.pubkey_bytes()]),
            Err(QuorumError::Crypto(_))
        ));

        let empty_view_cert = ViewCertificate {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 1,
            to_height: 1,
            blob_sha256: [1u8; 32],
            temp_data_hash: tdh,
            state_root: B256::ZERO,
            signatures: Vec::new(),
        };
        assert!(matches!(
            empty_view_cert.verify(0, &[signer.pubkey_bytes()]),
            Err(QuorumError::InsufficientQuorum { .. })
        ));
        let empty_timeout = TimeoutCertificate {
            chain_id: 424242,
            epoch: 1,
            next_view: 1,
            genesis_hash: Some(g1),
            signatures: Vec::new(),
        };
        assert!(matches!(
            empty_timeout.verify(0, &[signer.pubkey_bytes()]),
            Err(QuorumError::InsufficientQuorum { .. })
        ));
    }

    #[test]
    fn watermarks_prune_superseded_epochs_timed_out_views_and_skip_stale_observed_soft_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("votes.lock");
        let genesis = B256::repeat_byte(0xaa);
        let mut guard = DurableVoteGuard::open(&path, genesis, [0x11; 32], None).unwrap();

        // Lock file uses appended `.lock` suffix (`votes.lock.lock`), never colliding with target.
        assert!(dir.path().join("votes.lock.lock").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let first = decision(1, 0, &[1]);
        let alt = decision(1, 0, &[9]);
        guard.check_vote(&first).unwrap();
        guard.check_vote(&alt).unwrap();
        guard.record_vote(first).unwrap();
        guard
            .record_observed_soft_block(1, 0, 2, B256::repeat_byte(2), B256::repeat_byte(0x44))
            .unwrap();
        guard
            .record_observed_soft_block(1, 1, 2, B256::repeat_byte(3), B256::repeat_byte(0x45))
            .unwrap();
        assert!(matches!(
            guard.check_vote(&alt),
            Err(DurableVoteError::Conflict { .. })
        ));

        // Timeout for view=2 blocks view < 2 AND prunes view < 2 entries.
        guard.record_timeout_vote(1, 2).unwrap();
        assert!(guard.uncommitted_decisions_for_view(1, 0).is_empty());
        assert!(guard.journal.decisions.is_empty());
        assert!(guard.journal.soft_blocks.is_empty());
        assert!(matches!(
            guard.check_vote(&decision(1, 1, &[9])),
            Err(DurableVoteError::ViewTimedOut {
                epoch: 1,
                view: 1,
                min_view: 2
            })
        ));

        // Observed soft blocks for timed-out view < 2 are skipped without persisting.
        guard
            .record_observed_soft_block(1, 1, 5, B256::repeat_byte(5), B256::repeat_byte(0x55))
            .unwrap();
        assert!(guard.journal.soft_blocks.is_empty());

        // Current view=2 entries are persisted normally.
        guard.record_vote(decision(1, 2, &[9])).unwrap();
        guard
            .record_observed_soft_block(1, 2, 2, B256::repeat_byte(6), B256::repeat_byte(0x66))
            .unwrap();
        assert_eq!(guard.journal.decisions.len(), 1);
        assert_eq!(guard.journal.soft_blocks.len(), 1);

        // Advancing min_epoch=2 prunes epoch < 2 entries and skips stale observed soft blocks.
        guard.advance_min_epoch(2).unwrap();
        assert!(guard.journal.decisions.is_empty());
        assert!(guard.journal.soft_blocks.is_empty());
        guard
            .record_observed_soft_block(1, 5, 10, B256::repeat_byte(7), B256::repeat_byte(0x77))
            .unwrap();
        assert!(guard.journal.soft_blocks.is_empty());

        drop(guard);
        let mut guard = DurableVoteGuard::open(&path, genesis, [0x11; 32], None).unwrap();
        assert!(matches!(
            guard.record_vote(decision(1, 3, &[9])),
            Err(DurableVoteError::EpochBelowMinimum { got: 1, min: 2 })
        ));
        guard.record_vote(decision(2, 0, &[9])).unwrap();
    }

    #[test]
    fn startup_validation_detects_conflicts_via_epoch_view_index() {
        let dir = tempfile::tempdir().unwrap();
        let genesis = B256::repeat_byte(0xaa);
        let key = [0x11; 32];

        let write_journal = |name: &str, decisions: Vec<VoteDecision>, soft_blocks: Vec<SoftBlockDecision>| {
            let p = dir.path().join(name);
            let j = VoteJournal {
                version: 1,
                genesis_hash: genesis,
                signer_pubkey: key,
                legacy_used_through_epoch: None,
                min_epoch: 0,
                highest_timeout_view_by_epoch: BTreeMap::new(),
                committed_height: 0,
                decisions,
                soft_blocks,
            };
            fs::write(&p, serde_json::to_vec(&j).unwrap()).unwrap();
            p
        };

        // 1. Overlapping decisions in same (epoch, view) rejected.
        let p1 = write_journal(
            "overlap.json",
            vec![decision(1, 0, &[1, 2]), decision(1, 0, &[1, 2, 3])],
            vec![],
        );
        assert!(matches!(
            DurableVoteGuard::open(&p1, genesis, key, None),
            Err(DurableVoteError::InvalidDecision("conflicting journal entries"))
        ));

        // 2. Disjoint ranges with different chain_id in same (epoch, view) rejected.
        let mut diff_chain = decision(1, 0, &[3]);
        diff_chain.chain_id = 999_999;
        diff_chain.from_height = 3;
        diff_chain.to_height = 3;
        diff_chain.blocks = vec![(3, B256::repeat_byte(3))];
        let p2 = write_journal(
            "diff_chain.json",
            vec![decision(1, 0, &[1, 2]), diff_chain],
            vec![],
        );
        assert!(matches!(
            DurableVoteGuard::open(&p2, genesis, key, None),
            Err(DurableVoteError::InvalidDecision("conflicting journal entries"))
        ));

        // 3. Soft block conflicting with a vote in the same (epoch, view) rejected.
        let p3 = write_journal(
            "soft_vote_conflict.json",
            vec![decision(1, 0, &[1, 2])],
            vec![SoftBlockDecision {
                epoch: 1,
                view: 0,
                height: 2,
                hash: B256::repeat_byte(0xff),
                state_root: B256::repeat_byte(0x44),
            }],
        );
        assert!(matches!(
            DurableVoteGuard::open(&p3, genesis, key, None),
            Err(DurableVoteError::InvalidDecision("soft block conflicts with vote"))
        ));

        // 4. Disjoint sequential decisions + exact duplicate + matching soft block accepted.
        let mut next_range = decision(1, 0, &[3]);
        next_range.from_height = 3;
        next_range.to_height = 3;
        next_range.blocks = vec![(3, B256::repeat_byte(3))];
        let p4 = write_journal(
            "valid_indexed.json",
            vec![next_range.clone(), decision(1, 0, &[1, 2]), decision(1, 0, &[1, 2])],
            vec![SoftBlockDecision {
                epoch: 1,
                view: 0,
                height: 3,
                hash: B256::repeat_byte(3),
                state_root: B256::repeat_byte(0x44),
            }],
        );
        DurableVoteGuard::open(&p4, genesis, key, None).unwrap();
    }
}
