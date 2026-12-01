mod batch_validation;
mod bft_handlers;
mod blobs;
mod dag;
mod finalization;
mod gossip;
mod producer;
mod view_change;

#[cfg(test)]
mod tests;

use batch_validation::verify_manifest_quorum;
use blobs::BlobOutcome;
use dag::{BatchApplyOutcome, BridgeBatchEvent};
use gossip::gossip_pool_txs_once;
use producer::{bp_batch_seal_tick, bp_produce_tick, peasant_escape_tick};
#[cfg(test)]
use producer::{collect_vote, seal_and_publish_batch};
use view_change::{bp_view_change_tick, refresh_peer_pubkeys};

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alloy_consensus::Transaction as _;
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B256};
use base64::Engine;
use futures::{StreamExt, future::BoxFuture};
use ochain_types::quorum::{DurableVoteError, DurableVoteGuard, VoteDecision};
use ochain_types::state::{EventPosition, PendingFinalization};
use ochain_types::{
    AuthorKind, BATCH_APP_TAG, BatchCodecError, BatchManifest, BatchPayload, BatchProposal,
    BatchUnitRange, BftKeypair, BftSoftBlock, ChainCheckpoint, ChainConfig, CheckpointStore,
    FORCE_APP_TAG, ForceManifest, ForceRegistry, GovernanceSnapshot, MAX_RAW_TX_BYTES,
    PendingForce, SoftBlockWire, TimeoutCertificate, TimeoutVote, ValidatedForceTx,
    ViewCertificate, ViewVote, decode_batch, encode_b64_32, encode_batch, leader_for_view,
    soft_block_digest, timeout_digest_with_genesis, verify_sig,
};
use parking_lot::RwLock;
use reth_ethereum::{
    TransactionSigned,
    pool::{BestTransactionsAttributes, PoolTransaction, TransactionPool},
    provider::{
        BlockHashReader, BlockNumReader, DatabaseProviderFactory, HeaderProvider,
        StateProviderFactory,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify, watch};

use crate::archive_db::ArchiveDb;
use crate::executor::{ForceSenderInfo, ForceSenderReject, OchainExecutor};
use crate::p2p_http::{BftStatusResponse, TimeoutWire};

pub trait ChainExecutor: Send + Sync + 'static {
    fn next_base_fee(&self, at_hash: B256) -> eyre::Result<u64>;

    fn executable_forced_hashes(
        &self,
        at_hash: B256,
        pending: &[PendingForce],
        candidate: Option<&SoftBlockWire>,
        obyte_eval_ts: u64,
        mandatory_bp_filter: Option<(u64, u128)>,
    ) -> eyre::Result<(HashSet<B256>, Vec<B256>)>;

    fn has_pool_tx(&self, hash: B256) -> bool;

    fn submit_raw_tx<'a>(&'a self, raw_tx: &'a [u8]) -> BoxFuture<'a, eyre::Result<B256>>;

    fn submit_decoded_tx<'a>(
        &'a self,
        raw_tx: &'a [u8],
        signed: TransactionSigned,
        sender: Address,
    ) -> BoxFuture<'a, eyre::Result<B256>> {
        let _ = (signed, sender);
        self.submit_raw_tx(raw_tx)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_next_soft_block<'a>(
        &'a self,
        parent_hash: B256,
        fee_recipient: Address,
        version: &'a str,
        forced_pending: &'a [PendingForce],
        min_priority_fee_wei: u128,
        reinjected_raw_txs: &'a [Vec<u8>],
        censor_sender: Option<Address>,
        include_mempool: bool,
        max_raw_tx_bytes: usize,
    ) -> BoxFuture<'a, eyre::Result<Option<SoftBlockWire>>>;

    fn update_forkchoice<'a>(
        &'a self,
        head: B256,
        finalized: B256,
    ) -> BoxFuture<'a, eyre::Result<()>>;

    fn finalized_hash(&self) -> eyre::Result<Option<B256>>;
    fn is_ancestor(&self, older: B256, newer: B256) -> eyre::Result<bool>;
    fn import_batch<'a>(&'a self, blocks: &'a [SoftBlockWire]) -> BoxFuture<'a, eyre::Result<()>>;

    fn has_header(&self, hash: B256) -> eyre::Result<bool>;
    fn verify_checkpoint_header(&self, checkpoint: &ChainCheckpoint) -> eyre::Result<()>;
    fn prune_speculative_headers(&self, _max_number: u64, _keep_hash: B256) {}

    fn pending_pool_raw_txs(&self, censor_sender: Option<Address>) -> Vec<(B256, Vec<u8>)>;

    fn has_executable_pool_txs(
        &self,
        at_hash: B256,
        censor_sender: Option<Address>,
        exclude: &HashSet<B256>,
    ) -> bool;

    fn inspect_force_sender(
        &self,
        at_hash: B256,
        tx: &ValidatedForceTx,
    ) -> eyre::Result<Result<ForceSenderInfo, ForceSenderReject>>;
}

impl<Provider, Pool> ChainExecutor for OchainExecutor<Provider, Pool>
where
    Provider: StateProviderFactory
        + DatabaseProviderFactory
        + HeaderProvider<Header = alloy_consensus::Header>
        + BlockNumReader
        + BlockHashReader
        + Clone
        + Send
        + Sync
        + 'static,
    <Provider as DatabaseProviderFactory>::Provider: BlockHashReader,
    Pool: TransactionPool<Transaction: PoolTransaction<Consensus = TransactionSigned>>
        + Clone
        + Send
        + Sync
        + 'static,
{
    fn next_base_fee(&self, at_hash: B256) -> eyre::Result<u64> {
        OchainExecutor::next_base_fee(self, at_hash)
    }

    fn executable_forced_hashes(
        &self,
        at_hash: B256,
        pending: &[PendingForce],
        candidate: Option<&SoftBlockWire>,
        obyte_eval_ts: u64,
        mandatory_bp_filter: Option<(u64, u128)>,
    ) -> eyre::Result<(HashSet<B256>, Vec<B256>)> {
        OchainExecutor::executable_forced_hashes(
            self,
            at_hash,
            pending,
            candidate,
            obyte_eval_ts,
            mandatory_bp_filter,
        )
    }

    fn has_pool_tx(&self, hash: B256) -> bool {
        self.pool.get(&hash).is_some()
    }

    fn submit_raw_tx<'a>(&'a self, raw_tx: &'a [u8]) -> BoxFuture<'a, eyre::Result<B256>> {
        Box::pin(OchainExecutor::submit_raw_tx_to_pool(self, raw_tx))
    }

    fn submit_decoded_tx<'a>(
        &'a self,
        _raw_tx: &'a [u8],
        signed: TransactionSigned,
        sender: Address,
    ) -> BoxFuture<'a, eyre::Result<B256>> {
        let recovered = reth_ethereum::primitives::Recovered::new_unchecked(signed, sender);
        Box::pin(OchainExecutor::submit_recovered_tx_to_pool(self, recovered))
    }

    fn build_next_soft_block<'a>(
        &'a self,
        parent_hash: B256,
        fee_recipient: Address,
        version: &'a str,
        forced_pending: &'a [PendingForce],
        min_priority_fee_wei: u128,
        reinjected_raw_txs: &'a [Vec<u8>],
        censor_sender: Option<Address>,
        include_mempool: bool,
        max_raw_tx_bytes: usize,
    ) -> BoxFuture<'a, eyre::Result<Option<SoftBlockWire>>> {
        Box::pin(OchainExecutor::build_next_soft_block(
            self,
            parent_hash,
            fee_recipient,
            version,
            forced_pending,
            min_priority_fee_wei,
            reinjected_raw_txs,
            censor_sender,
            include_mempool,
            max_raw_tx_bytes,
        ))
    }

    fn update_forkchoice<'a>(
        &'a self,
        head: B256,
        finalized: B256,
    ) -> BoxFuture<'a, eyre::Result<()>> {
        Box::pin(OchainExecutor::update_forkchoice(self, head, finalized))
    }

    fn is_ancestor(&self, older: B256, mut newer: B256) -> eyre::Result<bool> {
        let Some(old) = self.persisted_header_by_hash(older)? else {
            return Ok(false);
        };
        while newer != older {
            let Some(h) = self.persisted_header_by_hash(newer)? else {
                return Ok(false);
            };
            if h.number <= old.number {
                return Ok(false);
            }
            if self.provider.block_hash(h.number)? == Some(newer)
                && self.provider.block_hash(old.number)? == Some(older)
            {
                return Ok(true);
            }
            newer = h.parent_hash;
        }
        Ok(true)
    }

    fn finalized_hash(&self) -> eyre::Result<Option<B256>> {
        Ok(self.provider.finalized_block_hash()?)
    }

    fn import_batch<'a>(&'a self, blocks: &'a [SoftBlockWire]) -> BoxFuture<'a, eyre::Result<()>> {
        Box::pin(OchainExecutor::import_batch(self, blocks))
    }

    fn has_header(&self, hash: B256) -> eyre::Result<bool> {
        Ok(self.persisted_header_by_hash(hash)?.is_some())
    }

    fn verify_checkpoint_header(&self, checkpoint: &ChainCheckpoint) -> eyre::Result<()> {
        let header = self
            .persisted_header_by_hash(checkpoint.finalized_hash)?
            .ok_or_else(|| {
                eyre::eyre!("missing finalized header {}", checkpoint.finalized_hash)
            })?;
        eyre::ensure!(
            header.number == checkpoint.finalized_height
                && header.state_root == checkpoint.finalized_state_root
                && self.provider.block_hash(checkpoint.finalized_height)?
                    == Some(checkpoint.finalized_hash),
            "checkpoint height, canonical hash, or state root disagrees with Reth"
        );
        Ok(())
    }

    fn prune_speculative_headers(&self, max_number: u64, keep_hash: B256) {
        self.prune_imported_headers_above(max_number, keep_hash);
    }

    fn pending_pool_raw_txs(&self, censor_sender: Option<Address>) -> Vec<(B256, Vec<u8>)> {
        let mut out = Vec::new();
        for ptx in self.pool.pooled_transactions() {
            let consensus = ptx.to_consensus();
            if Some(consensus.signer()) == censor_sender || consensus.inner().is_eip4844() {
                continue;
            }
            let encoded = consensus.inner().encoded_2718();
            if encoded.len() <= MAX_RAW_TX_BYTES {
                out.push((*consensus.tx_hash(), encoded));
            }
        }
        out
    }

    fn has_executable_pool_txs(
        &self,
        at_hash: B256,
        censor_sender: Option<Address>,
        exclude: &HashSet<B256>,
    ) -> bool {
        let expected_base_fee = self.next_base_fee(at_hash).unwrap_or(1_000_000_000);
        let best = self
            .pool
            .best_transactions_with_attributes(BestTransactionsAttributes::new(
                expected_base_fee,
                Some(1),
            ));
        for pool_tx in best {
            let recovered = pool_tx.to_consensus();
            if exclude.contains(recovered.tx_hash())
                || Some(recovered.signer()) == censor_sender
                || recovered.inner().is_eip4844()
            {
                continue;
            }
            if recovered.inner().encoded_2718().len() <= MAX_RAW_TX_BYTES {
                return true;
            }
        }
        false
    }

    fn inspect_force_sender(
        &self,
        at_hash: B256,
        tx: &ValidatedForceTx,
    ) -> eyre::Result<Result<ForceSenderInfo, ForceSenderReject>> {
        OchainExecutor::inspect_force_sender(self, at_hash, tx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRole {
    Bp,
    Validator,
}

#[derive(Debug, Clone)]
pub struct NodeServiceOptions {
    pub role: NodeRole,
    pub bridge_url: String,
    pub bft_keypair: BftKeypair,
    pub bft_peers: Vec<String>,
    pub follower_peers: Vec<String>,
    pub archive_peers: Vec<String>,
    pub self_p2p_url: String,
    pub local_p2p_url: String,
    pub enable_peasant: bool,
    pub peasant_fee_recipient: Address,
    pub censor_sender: Option<Address>,
}

#[derive(Default)]
pub struct TxGossipDelivery {
    delivered: bool,
    delivered_at: Option<Instant>,
    failures: u8,
    retry_at: Option<Instant>,
}

#[derive(Default, Debug, Clone)]
pub struct PeerGossipBackoff {
    pub(super) failures: u8,
    pub(super) cooldown_until: Option<Instant>,
}

const TX_GOSSIP_CONCURRENCY: usize = 8;
const TX_GOSSIP_ROUND_LIMIT: usize = 64;
const GOSSIP_RETRY_AFTER_ACK_SECS: u64 = 30;

pub struct RuntimeState {
    pub gov: GovernanceSnapshot,
    pub view: u64,
    pub certified_view: Option<TimeoutCertificate>,
    pub soft_height: u64,
    pub soft_hash: B256,
    pub soft_state_root: B256,
    pub finalized_height: u64,
    pub finalized_hash: B256,
    pub finalized_state_root: B256,
    pub last_processed_mci: i64,
    pub partial: Option<EventPosition>,
    pub last_valid_bp_obyte_ts: u64,
    pub obyte_now_ts: u64,
    pub version_supported: bool,
    pub sync_issue: Option<String>,
    pub recovery_ms: u64,
    pub force_registry: ForceRegistry,
    pub inflight_batch_blocks: Vec<SoftBlockWire>,
    pub inflight_since_ms: Option<u64>,
    pub unbatched_soft_blocks: Vec<SoftBlockWire>,
    pub unbatched_since_ms: Option<u64>,
    pub publishing_quorum_since_ms: Option<u64>,
    pub reinjected_txs: Vec<(B256, Vec<u8>)>,
    pub timeout_votes: BTreeMap<(u64, u64), HashMap<[u8; 32], TimeoutVote>>,
    pub last_view_activity_ms: u64,
    pub signing_conflict: bool,
    pub stale_soft_chain: bool,
    pub pending_work_since_ms: Option<u64>,
    pub last_timeout_sent_for: Option<(u64, u64, u64)>,
    pub last_peasant_attempt: Option<(u64, u64)>,
    pub batch_units: VecDeque<BatchUnitRange>,
}

pub struct SharedNodeState {
    pub cfg: ChainConfig,
    pub opts: NodeServiceOptions,
    pub checkpoint_store: CheckpointStore,
    pub votes: Option<Arc<parking_lot::Mutex<DurableVoteGuard>>>,
    pub archive_db: ArchiveDb,
    pub executor: Arc<dyn ChainExecutor>,
    pub http: reqwest::Client,
    pub exec_lock: Mutex<()>,
    pub recovering: AtomicBool,
    pub peer_pubkeys: RwLock<HashMap<String, [u8; 32]>>,
    pub gossipped_txs: parking_lot::Mutex<HashMap<(String, B256), TxGossipDelivery>>,
    pub gossip_peer_health: parking_lot::Mutex<HashMap<String, PeerGossipBackoff>>,
    pub batch_lock: Mutex<()>,
    pub sync_lock: Mutex<()>,
    pub last_saved_checkpoint: Mutex<Option<ChainCheckpoint>>,
    pub produce_notify: Notify,
    pub runtime: RwLock<RuntimeState>,
}

const MAX_BATCH_UNITS: usize = 4096;
const MAX_REINJECTED_TXS: usize = 16_384;
const MAX_UNBATCHED_SOFT_BLOCKS: usize = 512;
const MAX_TIMEOUT_VOTE_REASON_BYTES: usize = 256;
const MAX_FUTURE_TIMEOUT_VIEWS: u64 = 16;
const MAX_SOFT_BLOCK_FUTURE_DRIFT_SECS: u64 = 30;
const MAX_BLOCK_FUTURE_DRIFT_SECS: u64 = 120;

pub(crate) fn sanitize_peer_url(raw: &str) -> Option<String> {
    let url = reqwest::Url::parse(raw.trim()).ok()?;
    if (url.scheme() != "http" && url.scheme() != "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !(url.path().is_empty() || url.path() == "/")
    {
        return None;
    }
    let origin = url.origin().ascii_serialization();
    (origin != "null").then_some(origin)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl SharedNodeState {
    pub fn role_str(&self) -> &'static str {
        match self.opts.role {
            NodeRole::Bp => "bp",
            NodeRole::Validator => "validator",
        }
    }

    pub(super) fn push_reinjected_txs(
        buf: &mut Vec<(B256, Vec<u8>)>,
        raw_txs: impl IntoIterator<Item = Vec<u8>>,
    ) {
        let mut present: HashSet<_> = buf.iter().map(|(hash, _)| *hash).collect();
        let mut total_bytes: usize = buf.iter().map(|(_, r)| r.len()).sum();
        for raw in raw_txs {
            if buf.len() >= MAX_REINJECTED_TXS.min(ochain_types::MAX_CHECKPOINT_REINJECT_TXS) {
                break;
            }
            if raw.is_empty() || raw.len() > ochain_types::MAX_RAW_TX_BYTES {
                continue;
            }
            if total_bytes.saturating_add(raw.len()) > ochain_types::MAX_CHECKPOINT_REINJECT_BYTES {
                continue;
            }
            let hash = alloy_primitives::keccak256(&raw);
            if present.insert(hash) {
                total_bytes = total_bytes.saturating_add(raw.len());
                buf.push((hash, raw));
            }
        }
    }

    pub(super) fn expected_timeout_genesis(&self) -> Option<B256> {
        (self.cfg.genesis_hash != B256::ZERO).then_some(self.cfg.genesis_hash)
    }

    pub(super) fn is_self_peer_url(&self, peer: &str) -> bool {
        let Some(norm) = sanitize_peer_url(peer) else {
            return false;
        };
        sanitize_peer_url(&self.opts.self_p2p_url).as_ref() == Some(&norm)
            || sanitize_peer_url(&self.opts.local_p2p_url).as_ref() == Some(&norm)
    }

    pub(super) fn mark_inflight_stale_if_rejected(
        &self,
        epoch: u64,
        view: u64,
        from_height: u64,
        to_height: u64,
    ) {
        let mut rt = self.runtime.write();
        if rt.gov.epoch == epoch
            && rt.view == view
            && rt
                .inflight_batch_blocks
                .iter()
                .any(|b| b.number >= from_height && b.number <= to_height)
        {
            rt.stale_soft_chain = true;
        }
    }

    pub(super) fn reset_soft_tail_keeping_view(rt: &mut RuntimeState) -> Vec<Vec<u8>> {
        rt.signing_conflict = false;
        rt.stale_soft_chain = false;
        rt.publishing_quorum_since_ms = None;
        rt.last_view_activity_ms = now_ms();
        rt.pending_work_since_ms = None;
        let dropped = Self::drain_unfinalized_blocks(rt);
        rt.soft_height = rt.finalized_height;
        rt.soft_hash = rt.finalized_hash;
        rt.soft_state_root = rt.finalized_state_root;
        let txs: Vec<Vec<u8>> = dropped.into_iter().flat_map(|b| b.raw_txs).collect();
        Self::push_reinjected_txs(&mut rt.reinjected_txs, txs.iter().cloned());
        txs
    }

    pub(super) fn remove_soft_inclusions(rt: &mut RuntimeState, raws: &[Vec<u8>]) {
        let included: HashSet<_> = raws.iter().map(alloy_primitives::keccak256).collect();
        rt.reinjected_txs.retain(|(hash, _)| !included.contains(hash));
    }

    pub(super) fn prune_reinjected_txs(buf: &mut Vec<(B256, Vec<u8>)>, raw_txs: &[Vec<u8>]) {
        let mut done_hashes = HashSet::new();
        let mut max_nonce: HashMap<Address, u64> = HashMap::new();
        for raw in raw_txs {
            done_hashes.insert(alloy_primitives::keccak256(raw));
            if let Ok((tx, signer)) = ochain_types::decode_supported_tx_2718(raw, MAX_RAW_TX_BYTES)
            {
                let nonce = tx.nonce();
                max_nonce
                    .entry(signer)
                    .and_modify(|m| *m = (*m).max(nonce))
                    .or_insert(nonce);
            }
        }
        buf.retain(|(h, raw)| {
            if done_hashes.contains(h) {
                return false;
            }
            if let Ok((tx, signer)) = ochain_types::decode_supported_tx_2718(raw, MAX_RAW_TX_BYTES)
            {
                let nonce = tx.nonce();
                if max_nonce.get(&signer).is_some_and(|m| nonce <= *m) {
                    return false;
                }
            }
            true
        });
    }

    pub(super) fn park_inflight_blocks(rt: &mut RuntimeState, to_height: u64) {
        let finalized_height = rt.finalized_height;
        let mut inflight_nums: HashSet<u64> =
            rt.inflight_batch_blocks.iter().map(|b| b.number).collect();
        let mut remaining = Vec::with_capacity(rt.unbatched_soft_blocks.len());
        for blk in rt.unbatched_soft_blocks.drain(..) {
            if blk.number <= to_height {
                if blk.number > finalized_height && inflight_nums.insert(blk.number) {
                    rt.inflight_batch_blocks.push(blk);
                }
            } else {
                remaining.push(blk);
            }
        }
        rt.unbatched_soft_blocks = remaining;
        rt.inflight_batch_blocks.sort_by_key(|b| b.number);
        if !rt.inflight_batch_blocks.is_empty() {
            rt.inflight_since_ms.get_or_insert_with(now_ms);
        }
    }

    pub(super) fn drain_unfinalized_blocks(rt: &mut RuntimeState) -> Vec<SoftBlockWire> {
        let mut all = std::mem::take(&mut rt.inflight_batch_blocks);
        rt.inflight_since_ms = None;
        all.extend(std::mem::take(&mut rt.unbatched_soft_blocks));
        rt.unbatched_since_ms = None;
        all.sort_by_key(|b| b.number);
        let mut hashes = HashSet::new();
        all.retain(|b| hashes.insert(b.hash));
        all.retain(|b| b.number > rt.finalized_height);
        all
    }

    #[cfg(test)]
    pub fn bft_status(&self) -> BftStatusResponse {
        self.bft_status_for_challenge(None)
    }

    pub fn bft_status_for_challenge(&self, challenge: Option<&str>) -> BftStatusResponse {
        let is_recovering = self.recovering.load(Ordering::Acquire);
        let (
            certified_view,
            epoch,
            view,
            soft_height,
            finalized_height,
            signing_conflict,
            stale_soft_chain,
        ) = {
            let rt = self.runtime.read();
            (
                rt.certified_view.clone(),
                rt.gov.epoch,
                rt.view,
                rt.soft_height,
                rt.finalized_height,
                rt.signing_conflict,
                rt.stale_soft_chain,
            )
        };
        let role = self.role_str().to_string();
        let pubkey_bytes = self.opts.bft_keypair.pubkey_bytes();
        let pubkey = self.opts.bft_keypair.pubkey_hex();
        let timestamp = crate::executor::now_unix_secs();
        let responder_origin = if !self.opts.self_p2p_url.trim().is_empty() {
            sanitize_peer_url(&self.opts.self_p2p_url)
        } else {
            sanitize_peer_url(&self.opts.local_p2p_url).filter(|origin| {
                reqwest::Url::parse(origin)
                    .ok()
                    .and_then(|u| {
                        u.host_str()
                            .and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                    })
                    .is_none_or(|ip| !ip.is_unspecified())
            })
        };
        let ch = challenge.unwrap_or("");
        let origin_str = responder_origin.as_deref().unwrap_or("");
        let dig = ochain_types::bft_status_digest(
            self.cfg.chain_id,
            self.cfg.genesis_hash,
            origin_str,
            ch,
            &role,
            epoch,
            view,
            timestamp,
            is_recovering,
            signing_conflict,
            stale_soft_chain,
            &pubkey_bytes,
        );
        let sig_hex = hex::encode(self.opts.bft_keypair.sign(&dig));
        let challenge_out = challenge.map(str::to_string);
        BftStatusResponse {
            ok: true,
            certified_view,
            role,
            chain_id: self.cfg.chain_id,
            epoch,
            view,
            pubkey,
            soft_height,
            finalized_height,
            signing_conflict,
            stale_soft_chain,
            recovering: is_recovering,
            timestamp,
            responder_origin,
            challenge: challenge_out,
            signature: Some(sig_hex),
        }
    }

    pub(super) fn with_vote_guard(
        &self,
        f: impl FnOnce(&mut DurableVoteGuard) -> Result<(), DurableVoteError>,
    ) -> eyre::Result<()> {
        let result = f(&mut self
            .votes
            .as_ref()
            .ok_or_else(|| eyre::eyre!("BP vote journal unavailable"))?
            .lock());
        if matches!(
            result,
            Err(DurableVoteError::Conflict { .. } | DurableVoteError::ViewTimedOut { .. })
        ) {
            self.runtime.write().signing_conflict = true;
        }
        Ok(result?)
    }

    pub(super) async fn with_vote_guard_blocking(
        &self,
        f: impl FnOnce(&mut DurableVoteGuard) -> Result<(), DurableVoteError> + Send + 'static,
    ) -> eyre::Result<()> {
        let votes = Arc::clone(
            self.votes
                .as_ref()
                .ok_or_else(|| eyre::eyre!("BP vote journal unavailable"))?,
        );
        let result = tokio::task::spawn_blocking(move || f(&mut votes.lock())).await?;
        if matches!(
            result,
            Err(DurableVoteError::Conflict { .. } | DurableVoteError::ViewTimedOut { .. })
        ) {
            self.runtime.write().signing_conflict = true;
        }
        Ok(result?)
    }

    pub(super) async fn record_vote_blocking(&self, decision: VoteDecision) -> eyre::Result<()> {
        self.with_vote_guard_blocking(move |guard| guard.record_vote(decision))
            .await
    }

    pub(super) fn prune_votes(&self, height: u64) {
        if let Some(votes) = &self.votes
            && let Err(err) = votes.lock().prune_committed(height)
        {
            tracing::error!(height, %err, "vote journal pruning failed");
        }
    }

    pub(super) async fn prune_votes_blocking(&self, height: u64) {
        if let Some(votes) = self.votes.as_ref().cloned() {
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(err) = votes.lock().prune_committed(height) {
                    tracing::error!(height, %err, "vote journal pruning failed");
                }
            })
            .await;
        }
    }

    pub(super) async fn save_checkpoint_blocking(&self, ckpt: ChainCheckpoint) -> eyre::Result<()> {
        let store = self.checkpoint_store.clone();
        tokio::task::spawn_blocking(move || store.save(&ckpt)).await??;
        Ok(())
    }

    pub(super) async fn prepare_checkpoint_blocking(
        &self,
        source: ChainCheckpoint,
        pending: PendingFinalization,
    ) -> eyre::Result<()> {
        let store = self.checkpoint_store.clone();
        tokio::task::spawn_blocking(move || store.prepare(source, pending)).await??;
        Ok(())
    }

    pub(super) async fn put_archive_blocking(
        &self,
        digest: [u8; 32],
        bytes: Vec<u8>,
    ) -> eyre::Result<()> {
        let db = self.archive_db.clone();
        tokio::task::spawn_blocking(move || db.put(&digest, &bytes)).await??;
        Ok(())
    }

    pub(super) async fn put_rejected_archive_blocking(
        &self,
        digest: [u8; 32],
        bytes: Vec<u8>,
    ) -> eyre::Result<()> {
        let db = self.archive_db.clone();
        tokio::task::spawn_blocking(move || db.put_rejected(&digest, &bytes)).await??;
        Ok(())
    }

    pub(super) async fn put_temp_data_archive_blocking(
        &self,
        digest: [u8; 32],
        bytes: Vec<u8>,
    ) -> eyre::Result<()> {
        let db = self.archive_db.clone();
        tokio::task::spawn_blocking(move || db.put_temp_data(&digest, &bytes)).await??;
        Ok(())
    }

    pub(super) fn verify_timeout_cert_for_epoch(
        &self,
        cert: &TimeoutCertificate,
        expected_epoch: u64,
        expected_next_view: Option<u64>,
        threshold: u8,
        cosigners: &[[u8; 32]],
    ) -> eyre::Result<()> {
        eyre::ensure!(
            cert.chain_id == self.cfg.chain_id
                && cert.epoch == expected_epoch
                && cert.next_view < u64::MAX
                && expected_next_view.is_none_or(|v| cert.next_view == v)
                && cert.genesis_hash == self.expected_timeout_genesis(),
            "timeout certificate header mismatch"
        );
        cert.verify(threshold, cosigners)?;
        Ok(())
    }

    pub(super) async fn execution_guard(&self) -> eyre::Result<tokio::sync::MutexGuard<'_, ()>> {
        let guard = self.exec_lock.lock().await;
        eyre::ensure!(
            !self.recovering.load(Ordering::Acquire),
            "finalization recovery in progress"
        );
        Ok(guard)
    }

    pub(super) async fn set_soft_head(&self, head: B256, finalized: B256) -> eyre::Result<()> {
        let result = self.executor.update_forkchoice(head, finalized).await;
        if result.is_err() {
            self.recovering.store(true, Ordering::Release);
        } else if head == finalized {
            let fin_height = self.runtime.read().finalized_height;
            self.executor
                .prune_speculative_headers(fin_height, finalized);
        }
        result
    }
}

fn sanitize_sync_issue(err: &eyre::Report) -> String {
    let lower = err.to_string().to_ascii_lowercase();
    if lower.contains("origin") || lower.contains("genesis_hash") {
        "governance origin mismatch".to_string()
    } else if lower.contains("awaiting archive") {
        "awaiting batch archive".to_string()
    } else if lower.contains("omitted peasant blob") {
        "awaiting local bridge peasant blob".to_string()
    } else if lower.contains("timed out") {
        "bridge sync timed out".to_string()
    } else if lower.contains("connection failed") || lower.contains("connect") {
        "bridge connection failed".to_string()
    } else if lower.contains("bridge /events") {
        "bridge events sync error".to_string()
    } else {
        "bridge sync failed".to_string()
    }
}

pub fn spawn_background_services(
    state: Arc<SharedNodeState>,
    shutdown: watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();
    {
        let st = Arc::clone(&state);
        let mut rx = shutdown.clone();
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(250));
            loop {
                if *rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        if let Err(err) = st.sync_from_bridge_once().await {
                            tracing::warn!(?err, "bridge sync tick warning");
                            let mut rt = st.runtime.write();
                            if rt.gov.origin_mismatched {
                                rt.sync_issue = Some("governance origin mismatch".to_string());
                            } else {
                                rt.sync_issue = Some(sanitize_sync_issue(&err));
                            }
                        } else {
                            let mut rt = st.runtime.write();
                            if !rt.gov.origin_mismatched {
                                rt.sync_issue = None;
                            }
                        }
                    }
                }
            }
        }));
    }

    if state.opts.role == NodeRole::Validator || !state.opts.bft_peers.is_empty() {
        let st = Arc::clone(&state);
        let mut rx = shutdown.clone();
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(200));
            let mut last_retry = Instant::now();
            loop {
                if *rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        let raw_txs = st.executor.pending_pool_raw_txs(st.opts.censor_sender);
                        if last_retry.elapsed() >= Duration::from_secs(2) {
                            last_retry = Instant::now();
                            let pool: HashSet<_> = raw_txs.iter().map(|(hash, _)| *hash).collect();
                            let retry: Vec<_> = st.runtime.read().reinjected_txs.iter()
                                .filter(|(hash, _)| !pool.contains(hash)).map(|(_, raw)| raw.clone()).collect();
                            for raw in retry {
                                let _ = st.executor.submit_raw_tx(&raw).await;
                            }
                        }
                        gossip_pool_txs_once(&st, raw_txs).await;
                    }
                }
            }
        }));
    }

    if state.opts.role == NodeRole::Bp {
        {
            let st = Arc::clone(&state);
            let mut rx = shutdown.clone();
            handles.push(tokio::spawn(async move {
                let interval_ms = st.cfg.soft_block_ms.max(50);
                let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() { break; }
                        }
                        _ = st.produce_notify.notified() => {
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            if *rx.borrow() { break; }
                            if let Err(err) = bp_produce_tick(&st).await {
                                tracing::warn!(?err, "BP produce tick warning");
                            }
                        }
                        _ = ticker.tick() => {
                            if let Err(err) = bp_produce_tick(&st).await {
                                tracing::warn!(?err, "BP produce tick warning");
                            }
                        }
                    }
                }
            }));
        }

        {
            let st = Arc::clone(&state);
            let mut rx = shutdown.clone();
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(250));
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() { break; }
                        }
                        _ = ticker.tick() => {
                            if let Err(err) = bp_batch_seal_tick(&st).await {
                                tracing::warn!(?err, "BP batch seal tick warning");
                            }
                        }
                    }
                }
            }));
        }

        {
            let st = Arc::clone(&state);
            let mut rx = shutdown.clone();
            handles.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(300));
                let mut discovery_ticks = 0u32;
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() { break; }
                        }
                        _ = ticker.tick() => {
                            if let Err(err) = refresh_peer_pubkeys(&st, discovery_ticks.is_multiple_of(16)).await {
                                tracing::debug!(?err, "peer pubkey discovery warning");
                            }
                            discovery_ticks = discovery_ticks.wrapping_add(1);
                            if *rx.borrow() { break; }
                            if let Err(err) = bp_view_change_tick(&st).await {
                                tracing::warn!(?err, "BP view-change tick warning");
                            }
                        }
                    }
                }
            }));
        }
    }

    if state.opts.enable_peasant {
        let st = Arc::clone(&state);
        let mut rx = shutdown;
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(500));
            loop {
                if *rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        if let Err(err) = peasant_escape_tick(&st).await {
                            tracing::warn!(?err, "peasant tick warning");
                        }
                    }
                }
            }
        }));
    }
    handles
}
