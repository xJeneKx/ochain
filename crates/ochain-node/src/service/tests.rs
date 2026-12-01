mod gossip;
mod recovery;
use super::*;
use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_primitives::{TxKind, U256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use ochain_types::{
    BpConfig, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI, batch_vote_digest, timeout_digest,
};
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_raw_tx_from(seed: u8, nonce: u64) -> Vec<u8> {
    let signer = PrivateKeySigner::from_slice(&[seed; 32]).expect("signer");
    let tx = TxEip1559 {
        chain_id: 424242,
        nonce,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 2_000_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(Address::repeat_byte(0x22)),
        value: U256::from(1u64),
        ..Default::default()
    };
    let sig = signer.sign_hash_sync(&tx.signature_hash()).expect("sign");
    alloy_consensus::TxEnvelope::Eip1559(tx.into_signed(sig)).encoded_2718()
}

fn sample_raw_tx(nonce: u64) -> Vec<u8> {
    sample_raw_tx_from(0x11, nonce)
}

fn sample_filler_tx(nonce: u64) -> Vec<u8> {
    sample_raw_tx_from(0x22, nonce)
}

fn sample_block(number: u64, parent_hash: B256, raw_txs: Vec<Vec<u8>>) -> SoftBlockWire {
    SoftBlockWire {
        number,
        hash: B256::repeat_byte(number as u8),
        parent_hash,
        timestamp: 1_794_848_000 + number,
        fee_recipient: Address::repeat_byte(0xaa),
        version: "v1.0.0".to_string(),
        extra_data: b"v1.0.0".to_vec(),
        raw_txs,
        state_root: B256::repeat_byte((number + 100) as u8),
        gas_used: 21_000,
        base_fee_per_gas: 1_000_000_000,
    }
}

fn make_runtime(cosigners: Vec<[u8; 32]>, threshold: u8) -> RuntimeState {
    RuntimeState {
        certified_view: None,
        gov: GovernanceSnapshot {
            chain_id: 424242,
            epoch: 1,
            active_bp: BpConfig {
                obyte_address: "TESTBP".to_string(),
                fee_recipient: Address::repeat_byte(0xaa),
                threshold,
                cosigners,
                fee_policy: "min_gwei=1".to_string(),
            },
            active_version: "v1.0.0".to_string(),
            challenge_seconds: 60,
            genesis_hash: None,
            origin_mismatched: false,
            origin_bp: None,
            invalid_active_bp: false,
        },
        view: 0,
        soft_height: 8,
        soft_hash: B256::repeat_byte(8),
        soft_state_root: B256::repeat_byte(108),
        finalized_height: 8,
        finalized_hash: B256::repeat_byte(8),
        finalized_state_root: B256::repeat_byte(108),
        last_processed_mci: 100,
        partial: None,
        last_valid_bp_obyte_ts: 0,
        obyte_now_ts: 1_794_848_000,
        version_supported: true,
        sync_issue: None,
        recovery_ms: 0,
        force_registry: ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI),
        inflight_batch_blocks: Vec::new(),
        inflight_since_ms: None,
        unbatched_soft_blocks: Vec::new(),
        unbatched_since_ms: None,
        publishing_quorum_since_ms: None,
        reinjected_txs: Vec::new(),
        timeout_votes: BTreeMap::new(),
        signing_conflict: false,
        stale_soft_chain: false,
        last_view_activity_ms: now_ms(),
        pending_work_since_ms: None,
        last_timeout_sent_for: None,
        last_peasant_attempt: None,
        batch_units: VecDeque::new(),
    }
}

#[test]
fn park_inflight_blocks_and_view_advance_preserve_inflight_txs() {
    let mut rt = make_runtime(vec![[1u8; 32]], 1);
    let tx_n6 = sample_raw_tx(6);
    let tx_n7 = sample_raw_tx(7);
    let blk9 = sample_block(9, B256::repeat_byte(8), vec![tx_n6.clone()]);
    let blk10 = sample_block(10, blk9.hash, vec![tx_n7.clone()]);

    rt.unbatched_soft_blocks = vec![blk9.clone(), blk10.clone()];
    rt.soft_height = 10;
    rt.soft_hash = blk10.hash;
    rt.soft_state_root = blk10.state_root;
    rt.unbatched_since_ms = Some(now_ms());

    SharedNodeState::park_inflight_blocks(&mut rt, 9);

    assert_eq!(rt.inflight_batch_blocks.len(), 1);
    assert_eq!(rt.inflight_batch_blocks[0].number, 9);
    assert_eq!(rt.unbatched_soft_blocks.len(), 1);
    assert_eq!(rt.unbatched_soft_blocks[0].number, 10);

    let (reset_hash, reinjected) = SharedNodeState::apply_view_advance(&mut rt, 1);
    assert_eq!(reset_hash, B256::repeat_byte(8));
    assert_eq!(rt.view, 1);
    assert_eq!(rt.soft_height, 8);
    assert!(rt.inflight_batch_blocks.is_empty());
    assert!(rt.unbatched_soft_blocks.is_empty());
    assert!(rt.pending_work_since_ms.is_none());
    assert_eq!(reinjected, vec![tx_n6, tx_n7]);
    assert_eq!(rt.reinjected_txs.len(), 2);
}

#[derive(Default)]
struct MockExecutor {
    finalized: RwLock<Option<B256>>,
    head: RwLock<Option<B256>>,
    pool_txs: RwLock<HashSet<B256>>,
    exec_forces: RwLock<HashSet<B256>>,
    extra_headers: RwLock<HashMap<B256, (u64, B256)>>,
    fail_import_height: AtomicUsize,
    archive_anchor: Option<B256>,
    enforce_monotonic_finalized: AtomicBool,
    single_force_gas_cap: AtomicBool,
    fail_verify_checkpoint_hash: parking_lot::Mutex<Option<B256>>,
    fork_fault: parking_lot::Mutex<Option<ForkFault>>,
    force_sender_fault:
        parking_lot::Mutex<Option<Result<Result<ForceSenderInfo, ForceSenderReject>, String>>>,
    import_batch_calls: AtomicUsize,
    submit_raw_tx_calls: AtomicUsize,
    last_build_max_raw_tx_bytes: parking_lot::Mutex<Option<usize>>,

    pending_count: Arc<AtomicUsize>,
}

enum ForkFault {
    Syncing,
    LostResponse,
    BlockCheckpoint(std::path::PathBuf),
    ExitAfterCommit(std::path::PathBuf),
}

impl ChainExecutor for MockExecutor {
    fn next_base_fee(&self, _at_hash: B256) -> eyre::Result<u64> {
        Ok(1_000_000_000)
    }

    fn executable_forced_hashes(
        &self,
        _at_hash: B256,
        pending: &[PendingForce],
        _candidate: Option<&SoftBlockWire>,
        _obyte_eval_ts: u64,
        mandatory_bp_filter: Option<(u64, u128)>,
    ) -> eyre::Result<(HashSet<B256>, Vec<B256>)> {
        let mut exec = if self.single_force_gas_cap.load(Ordering::Relaxed) {
            // Simulate a 30M-gas block limit where only the first evaluated force fits!
            let base = self.exec_forces.read();
            pending
                .iter()
                .map(|f| f.tx_hash)
                .find(|h| base.contains(h))
                .into_iter()
                .collect()
        } else {
            self.exec_forces.read().clone()
        };
        if let Some((mandatory_before_mci, required_max_fee)) = mandatory_bp_filter {
            let allowed: HashSet<B256> = pending
                .iter()
                .filter(|f| {
                    f.effective_mci() < mandatory_before_mci
                        && f.max_fee_per_gas >= required_max_fee
                })
                .map(|f| f.tx_hash)
                .collect();
            exec.retain(|h| allowed.contains(h));
        }
        Ok((exec, Vec::new()))
    }

    fn has_pool_tx(&self, hash: B256) -> bool {
        self.pool_txs.read().contains(&hash)
    }

    fn submit_raw_tx<'a>(&'a self, raw_tx: &'a [u8]) -> BoxFuture<'a, eyre::Result<B256>> {
        Box::pin(async move {
            self.submit_raw_tx_calls.fetch_add(1, Ordering::SeqCst);
            let hash = alloy_primitives::keccak256(raw_tx);
            eyre::ensure!(self.pool_txs.write().insert(hash), "already imported");
            Ok(hash)
        })
    }

    fn build_next_soft_block<'a>(
        &'a self,
        _parent_hash: B256,
        _fee_recipient: Address,
        _version: &'a str,
        _forced_pending: &'a [PendingForce],
        _min_priority_fee_wei: u128,
        _reinjected_raw_txs: &'a [Vec<u8>],
        _censor_sender: Option<Address>,
        _include_mempool: bool,
        max_raw_tx_bytes: usize,
    ) -> BoxFuture<'a, eyre::Result<Option<SoftBlockWire>>> {
        *self.last_build_max_raw_tx_bytes.lock() = Some(max_raw_tx_bytes);
        Box::pin(async { Ok(None) })
    }

    fn update_forkchoice<'a>(
        &'a self,
        head: B256,
        finalized: B256,
    ) -> BoxFuture<'a, eyre::Result<()>> {
        Box::pin(async move {
            let fault = self.fork_fault.lock().take();
            if matches!(fault, Some(ForkFault::Syncing)) {
                eyre::bail!("engine syncing");
            }
            if self.enforce_monotonic_finalized.load(Ordering::Relaxed)
                && let Some(prev) = *self.finalized.read()
                && prev != finalized
                && !self.is_ancestor(prev, finalized)?
            {
                eyre::bail!("cannot regress finalized head from {prev:#x} to {finalized:#x}");
            }
            *self.finalized.write() = Some(finalized);
            *self.head.write() = Some(head);
            match fault {
                Some(ForkFault::LostResponse) => eyre::bail!("connection closed after commit"),
                Some(ForkFault::BlockCheckpoint(parent)) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o555))?;
                    }
                    #[cfg(not(unix))]
                    let _ = parent;
                }
                Some(ForkFault::ExitAfterCommit(path)) => {
                    ochain_types::state::write_atomic(&path, finalized.as_slice())?;
                    std::process::exit(59);
                }
                _ => {}
            }
            Ok(())
        })
    }

    fn is_ancestor(&self, older: B256, newer: B256) -> eyre::Result<bool> {
        if older == newer {
            return Ok(true);
        }
        let headers = self.extra_headers.read();
        let mut cur = newer;
        for _ in 0..1024 {
            let Some((_, parent)) = headers.get(&cur) else {
                break;
            };
            if *parent == older {
                return Ok(true);
            }
            if *parent == cur {
                break;
            }
            cur = *parent;
        }
        Ok(false)
    }

    fn finalized_hash(&self) -> eyre::Result<Option<B256>> {
        Ok(*self.finalized.read())
    }

    fn import_batch<'a>(&'a self, blocks: &'a [SoftBlockWire]) -> BoxFuture<'a, eyre::Result<()>> {
        Box::pin(async move {
            self.import_batch_calls.fetch_add(1, Ordering::SeqCst);
            for b in blocks {
                if self
                    .fail_import_height
                    .compare_exchange(b.number as usize, 0, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
                {
                    eyre::bail!("transient error at block {}", b.number);
                }
                self.extra_headers
                    .write()
                    .insert(b.hash, (b.number, b.parent_hash));
            }
            Ok(())
        })
    }

    fn has_header(&self, hash: B256) -> eyre::Result<bool> {
        Ok(self.extra_headers.read().contains_key(&hash)
            || self.archive_anchor.is_none_or(|anchor| hash == anchor))
    }

    fn verify_checkpoint_header(&self, checkpoint: &ChainCheckpoint) -> eyre::Result<()> {
        if *self.fail_verify_checkpoint_hash.lock() == Some(checkpoint.finalized_hash) {
            eyre::bail!("checkpoint height, canonical hash, or state root disagrees with Reth");
        }
        Ok(())
    }

    fn pending_pool_raw_txs(&self, _censor_sender: Option<Address>) -> Vec<(B256, Vec<u8>)> {
        Vec::new()
    }

    fn has_executable_pool_txs(
        &self,
        _at_hash: B256,
        _censor_sender: Option<Address>,
        _exclude: &HashSet<B256>,
    ) -> bool {
        self.pending_count.load(Ordering::Relaxed) > 0
    }

    fn inspect_force_sender(
        &self,
        _at_hash: B256,
        _tx: &ValidatedForceTx,
    ) -> eyre::Result<Result<ForceSenderInfo, ForceSenderReject>> {
        if let Some(fault) = self.force_sender_fault.lock().take() {
            return fault.map_err(|msg| eyre::eyre!(msg));
        }
        Ok(Ok(ForceSenderInfo {
            account_nonce: 0,
            account_balance: alloy_primitives::U256::MAX,
            next_base_fee: 1_000_000_000,
        }))
    }
}

async fn spawn_healthy_leader_mock(
    leader_kp: &BftKeypair,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let leader_addr = listener.local_addr().expect("local addr");
    let leader_url = format!("http://{leader_addr}");
    let kp = leader_kp.clone();
    let origin = leader_url.clone();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let kp = kp.clone();
            let origin = origin.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = std::str::from_utf8(&buf[..n]).unwrap_or("");
                let challenge = req_text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|target| target.split_once("challenge="))
                    .map(|(_, rest)| {
                        rest.split('&')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string()
                    });
                let ts = crate::executor::now_unix_secs();
                let pk_bytes = kp.pubkey_bytes();
                let dig = ochain_types::bft_status_digest(
                    424242,
                    B256::ZERO,
                    &origin,
                    challenge.as_deref().unwrap_or(""),
                    "bp",
                    1,
                    0,
                    ts,
                    false,
                    false,
                    false,
                    &pk_bytes,
                );
                let body = serde_json::to_string(&BftStatusResponse {
                    certified_view: None,
                    ok: true,
                    role: "bp".to_string(),
                    chain_id: 424242,
                    epoch: 1,
                    view: 0,
                    pubkey: kp.pubkey_hex(),
                    soft_height: 8,
                    finalized_height: 8,
                    signing_conflict: false,
                    stale_soft_chain: false,
                    recovering: false,
                    timestamp: ts,
                    responder_origin: Some(origin),
                    challenge,
                    signature: Some(hex::encode(kp.sign(&dig))),
                })
                .expect("json");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (leader_url, server_task)
}

fn make_test_bp_state(
    dir: &tempfile::TempDir,
    follower_kp: BftKeypair,
    pending_count: Arc<AtomicUsize>,
    rt: RuntimeState,
) -> SharedNodeState {
    SharedNodeState {
        cfg: ChainConfig {
            chain_id: 424242,
            genesis_hash: B256::ZERO,
            genesis_timestamp: 1_794_848_000,
            start_mci: 100,
            gov_aa: "TESTAA".to_string(),
            supported_versions: vec!["v1.0.0".to_string()],
            soft_block_ms: 250,
            batch_interval_ms: 1000,
            view_timeout_ms: 2500,
            censorship_timeout_secs: 60,
            min_force_priority_fee_wei: DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        },
        opts: NodeServiceOptions {
            role: NodeRole::Bp,
            bridge_url: "http://127.0.0.1:1".to_string(),
            bft_keypair: follower_kp,
            bft_peers: Vec::new(),
            follower_peers: Vec::new(),
            archive_peers: Vec::new(),
            self_p2p_url: String::new(),
            local_p2p_url: String::new(),
            enable_peasant: false,
            peasant_fee_recipient: Address::ZERO,
            censor_sender: None,
        },
        votes: None,
        checkpoint_store: CheckpointStore::new(dir.path().join("ckpt.json")),
        archive_db: ArchiveDb::new(dir.path().join("archive")).expect("archive"),
        executor: Arc::new(MockExecutor {
            pending_count,
            ..Default::default()
        }),
        http: reqwest::Client::new(),
        exec_lock: Mutex::new(()),
        recovering: AtomicBool::new(false),
        peer_pubkeys: RwLock::new(HashMap::new()),
        gossipped_txs: parking_lot::Mutex::new(HashMap::new()),
        gossip_peer_health: parking_lot::Mutex::new(HashMap::new()),
        batch_lock: Mutex::new(()),
        sync_lock: Mutex::new(()),
        last_saved_checkpoint: Mutex::new(None),
        produce_notify: Notify::new(),
        runtime: RwLock::new(rt),
    }
}

#[tokio::test]
async fn idle_gap_before_pending_work_does_not_trigger_immediate_timeout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader_kp = BftKeypair::generate();
    let follower_kp = BftKeypair::generate();
    let cosigners = vec![leader_kp.pubkey_bytes(), follower_kp.pubkey_bytes()];
    let (leader_url, server_task) = spawn_healthy_leader_mock(&leader_kp).await;

    let pending_count = Arc::new(AtomicUsize::new(1));
    let mut rt = make_runtime(cosigners, 2);
    rt.last_view_activity_ms = now_ms().saturating_sub(15_000);

    let state = make_test_bp_state(&dir, follower_kp, Arc::clone(&pending_count), rt);
    state
        .peer_pubkeys
        .write()
        .insert(leader_url, leader_kp.pubkey_bytes());

    bp_view_change_tick(&state).await.expect("tick 1");
    {
        let rt = state.runtime.read();
        assert_eq!(rt.view, 0);
        assert!(rt.pending_work_since_ms.is_some());
        assert!(rt.last_timeout_sent_for.is_none());
    }

    pending_count.store(0, Ordering::Relaxed);
    bp_view_change_tick(&state).await.expect("tick 2");
    assert!(state.runtime.read().pending_work_since_ms.is_none());

    pending_count.store(1, Ordering::Relaxed);
    state.runtime.write().pending_work_since_ms = Some(now_ms().saturating_sub(3_000));
    bp_view_change_tick(&state).await.expect("tick 3");
    assert!(state.runtime.read().last_timeout_sent_for.is_some());

    server_task.abort();
}

#[tokio::test]
async fn unbatched_blocks_wait_for_batch_interval_before_starting_view_timeout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader_kp = BftKeypair::generate();
    let follower_kp = BftKeypair::generate();
    let cosigners = vec![leader_kp.pubkey_bytes(), follower_kp.pubkey_bytes()];
    let (leader_url, server_task) = spawn_healthy_leader_mock(&leader_kp).await;

    let pending_count = Arc::new(AtomicUsize::new(0));
    let mut rt = make_runtime(cosigners, 2);
    let blk9 = sample_block(9, rt.finalized_hash, vec![sample_raw_tx(6)]);
    rt.soft_height = 9;
    rt.soft_hash = blk9.hash;
    rt.soft_state_root = blk9.state_root;
    rt.unbatched_soft_blocks = vec![blk9];
    rt.unbatched_since_ms = Some(now_ms());

    let state = make_test_bp_state(&dir, follower_kp, pending_count, rt);
    state
        .peer_pubkeys
        .write()
        .insert(leader_url, leader_kp.pubkey_bytes());

    bp_view_change_tick(&state)
        .await
        .expect("tick before batch_interval");
    assert!(state.runtime.read().pending_work_since_ms.is_none());

    state.runtime.write().unbatched_since_ms = Some(now_ms().saturating_sub(1_200));
    bp_view_change_tick(&state)
        .await
        .expect("tick after batch_interval");
    assert!(state.runtime.read().pending_work_since_ms.is_some());
    assert!(state.runtime.read().last_timeout_sent_for.is_none());

    server_task.abort();
}

#[tokio::test]
async fn soft_traffic_does_not_extend_an_overdue_batch_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let mut rt = make_runtime(vec![leader.pubkey_bytes(), follower.pubkey_bytes()], 2);
    let first = sample_block(9, rt.finalized_hash, vec![sample_filler_tx(0)]);
    rt.soft_height = first.number;
    rt.soft_hash = first.hash;
    rt.unbatched_soft_blocks.push(first.clone());
    rt.unbatched_since_ms = Some(now_ms().saturating_sub(4_000));
    let state = make_test_bp_state(&dir, follower, Arc::new(AtomicUsize::new(0)), rt);
    let block = sample_block(10, first.hash, vec![sample_filler_tx(1)]);
    let digest = soft_block_digest(424242, 1, 0, block.number, block.hash, block.state_root);
    state
        .handle_soft_block(BftSoftBlock {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            certified_view: None,
            block,
            signer_pubkey: leader.pubkey_bytes(),
            signature: leader.sign(&digest),
        })
        .await
        .unwrap();
    assert!(state.runtime.read().pending_work_since_ms.is_none());
    bp_view_change_tick(&state).await.unwrap();
    assert!(state.runtime.read().last_timeout_sent_for.is_some());
}

#[tokio::test]
async fn inflight_batches_get_l1_grace_but_cannot_wait_forever() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let mut rt = make_runtime(vec![leader.pubkey_bytes(), follower.pubkey_bytes()], 2);
    let first = sample_block(9, rt.finalized_hash, vec![sample_filler_tx(0)]);
    rt.unbatched_soft_blocks.push(first.clone());
    SharedNodeState::park_inflight_blocks(&mut rt, 9);
    rt.unbatched_since_ms = None;
    let state = make_test_bp_state(&dir, follower, Arc::new(AtomicUsize::new(0)), rt);
    state.runtime.write().inflight_since_ms = Some(now_ms().saturating_sub(3_000));
    bp_view_change_tick(&state).await.unwrap();
    assert!(state.runtime.read().last_timeout_sent_for.is_none());
    let expired = now_ms().saturating_sub(61_000);
    {
        let mut rt = state.runtime.write();
        rt.inflight_since_ms = Some(expired);
        rt.unbatched_soft_blocks
            .push(sample_block(10, first.hash, vec![sample_filler_tx(1)]));
        SharedNodeState::park_inflight_blocks(&mut rt, 10);
        assert_eq!(rt.inflight_since_ms, Some(expired));
        rt.last_view_activity_ms = now_ms();
        rt.pending_work_since_ms = None;
    }
    bp_view_change_tick(&state).await.unwrap();
    assert!(state.runtime.read().last_timeout_sent_for.is_some());
    let mut rt = state.runtime.write();
    SharedNodeState::apply_view_advance(&mut rt, 1);
    assert!(rt.inflight_since_ms.is_none());
}

#[test]
fn sanitize_peer_url_accepts_origins_and_rejects_paths_or_userinfo() {
    assert_eq!(
        sanitize_peer_url("https://node.example.com:8545/"),
        Some("https://node.example.com:8545".to_string())
    );
    assert_eq!(
        sanitize_peer_url(" http://127.0.0.1:9001 "),
        Some("http://127.0.0.1:9001".to_string())
    );
    assert_eq!(sanitize_peer_url(""), None);
    assert_eq!(sanitize_peer_url("ftp://node.example.com"), None);
    assert_eq!(sanitize_peer_url("http://user:pass@127.0.0.1:9001"), None);
    assert_eq!(sanitize_peer_url("http://127.0.0.1:9001/extra/path"), None);
    assert_eq!(sanitize_peer_url("http://127.0.0.1:9001/?q=1"), None);
}

#[tokio::test]
async fn validator_reorg_on_finalized_batch_drains_dead_fork_and_reinjects_orphaned_txs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader_kp = BftKeypair::generate();
    let validator_kp = BftKeypair::generate();
    let cosigners = vec![leader_kp.pubkey_bytes()];
    let rt = make_runtime(cosigners, 1);
    let parent_hash = rt.finalized_hash;

    let mut state = make_test_bp_state(&dir, validator_kp, Arc::new(AtomicUsize::new(0)), rt);
    state.opts.role = NodeRole::Validator;

    let orphan_tx = sample_raw_tx(7);
    let canon_tx = sample_raw_tx(6);
    let mut dead_blk = sample_block(9, parent_hash, vec![orphan_tx.clone()]);
    dead_blk.hash = B256::repeat_byte(0x9a);
    let soft_dig = soft_block_digest(
        424242,
        1,
        0,
        dead_blk.number,
        dead_blk.hash,
        dead_blk.state_root,
    );
    state
        .handle_soft_block(BftSoftBlock {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            certified_view: None,
            block: dead_blk,
            signer_pubkey: leader_kp.pubkey_bytes(),
            signature: leader_kp.sign(&soft_dig),
        })
        .await
        .expect("apply dead optimistic soft block on validator");
    assert_eq!(state.runtime.read().unbatched_soft_blocks.len(), 1);

    let mut canon_blk = sample_block(9, parent_hash, vec![canon_tx]);
    canon_blk.hash = B256::repeat_byte(0x9b);
    canon_blk.state_root = B256::repeat_byte(0xcb);
    let payload = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".to_string(),
        blocks: vec![canon_blk.clone()],
    };
    let (compressed, blob_sha256) = encode_batch(&payload).expect("encode canon batch");
    let temp_data_hash = ochain_types::obyte_temp_data_hash_bytes(&compressed);
    let vote_dig = batch_vote_digest(
        424242,
        1,
        0,
        9,
        9,
        &blob_sha256,
        canon_blk.state_root,
        &temp_data_hash,
    );
    let cert = ViewCertificate::from_votes(
        vec![ViewVote {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: 9,
            blob_sha256,
            temp_data_hash,
            state_root: canon_blk.state_root,
            signer: leader_kp.pubkey_bytes(),
            signature: leader_kp.sign(&vote_dig),
        }],
        1,
        &[leader_kp.pubkey_bytes()],
    )
    .expect("cert");
    let (signers, sigs) = cert
        .encode_compact(1, &[leader_kp.pubkey_bytes()])
        .expect("compact cert");
    let bev = BridgeBatchEvent {
        unit: "UNIT_CANON_9".to_string(),
        mci: 101,
        last_ball_mci: None,
        timestamp: 1_794_848_020,
        authors: vec!["TESTBP".to_string()],
        manifest: BatchManifest {
            app: BATCH_APP_TAG.to_string(),
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: BatchManifest::compact_to_height(9, 9),
            state_root: encode_b64_32(&canon_blk.state_root.0),
            blob_sha256: encode_b64_32(&blob_sha256),
            temp_data_hash: Some(encode_b64_32(&temp_data_hash)),
            author_kind: AuthorKind::Bp,
            signers,
            sigs,
        },
        blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(&compressed)),
        blob_source: Some("temp_data".to_string()),
    };
    let manifest_json = serde_json::to_string(&bev.manifest).expect("manifest json");
    assert!(!manifest_json.contains("\"archive_hint\""));
    assert!(!manifest_json.contains("\"to_height\""));
    assert!(!manifest_json.contains("\"view\""));
    assert!(!manifest_json.contains("\"author_kind\""));

    assert!(matches!(
        state
            .apply_obyte_batch(
                &bev,
                &EventPosition {
                    version: 0,
                    mci: 101,
                    count: 1,
                    prefix_hash: B256::ZERO
                }
            )
            .await
            .unwrap(),
        BatchApplyOutcome::Applied
    ));
    let rt = state.runtime.read();
    assert_eq!(rt.finalized_height, 9);
    assert_eq!(rt.finalized_hash, canon_blk.hash);
    assert_eq!(rt.soft_height, 9);
    assert_eq!(rt.soft_hash, canon_blk.hash);
    assert!(rt.unbatched_soft_blocks.is_empty());
    assert_eq!(rt.reinjected_txs.len(), 1);
    assert_eq!(rt.reinjected_txs[0].1, orphan_tx);
}

#[test]
fn satisfied_force_hashes_accepts_same_sender_and_nonce_replacement() {
    let signer = PrivateKeySigner::from_slice(&[0x11u8; 32]).expect("signer");
    let forced_raw = sample_raw_tx(5);
    let replacement_tx = TxEip1559 {
        chain_id: 424242,
        nonce: 5,
        max_priority_fee_per_gas: 2_000_000_000,
        max_fee_per_gas: 4_000_000_000,
        gas_limit: 21_000,
        to: TxKind::Call(Address::repeat_byte(0x33)),
        value: U256::from(2u64),
        ..Default::default()
    };
    let sig = signer
        .sign_hash_sync(&replacement_tx.signature_hash())
        .expect("sign");
    let replacement_raw =
        alloy_consensus::TxEnvelope::Eip1559(replacement_tx.into_signed(sig)).encoded_2718();

    let pending = vec![PendingForce {
        tx_hash: alloy_primitives::keccak256(&forced_raw),
        sender: signer.address(),
        raw_tx: forced_raw,
        value: U256::ZERO,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 21_000,
        nonce: 5,
        forced_at_obyte_ts: 1000,
        forced_at_mci: 10,
        eligible_at_mci: None,
    }];
    let block = sample_block(9, B256::ZERO, vec![replacement_raw]);
    let (included, sender_nonces) = SharedNodeState::collect_included_txs(&[block]);
    let satisfied = SharedNodeState::satisfied_force_hashes(&included, &sender_nonces, &pending);
    assert!(satisfied.contains(&pending[0].tx_hash));
    let mut reg = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
    reg.restore_pending(pending);
    assert!(
        reg.check_bp_batch_censorship(11, &satisfied, &HashSet::new(), 1_000_000_000)
            .is_ok()
    );
}

#[tokio::test]
async fn seal_and_publish_batch_self_censorship_sets_stale_without_deadlock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader = BftKeypair::generate();
    let rt = make_runtime(vec![leader.pubkey_bytes()], 1);
    let fin_hash = rt.finalized_hash;
    let forced_raw = sample_raw_tx(0);
    let forced_hash = alloy_primitives::keccak256(&forced_raw);

    let mut node = make_test_bp_state(&dir, leader, Arc::new(AtomicUsize::new(0)), rt);
    let engine = Arc::new(MockExecutor::default());
    engine.exec_forces.write().insert(forced_hash);
    node.executor = engine;
    {
        let mut rt = node.runtime.write();
        rt.last_processed_mci = 10;
        rt.force_registry
            .admit_force(&forced_raw, 424242, 100, 10)
            .expect("admit force");
        rt.unbatched_soft_blocks
            .push(sample_block(9, fin_hash, vec![sample_filler_tx(0)]));
    }

    let res = tokio::time::timeout(Duration::from_secs(2), seal_and_publish_batch(&node))
        .await
        .expect("must not deadlock on runtime RwLock");
    res.expect("self-check halts soft tail cleanly");
    assert!(node.runtime.read().stale_soft_chain);
}

#[tokio::test]
async fn handle_batch_proposal_rejects_vote_conflict_before_disk_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader = BftKeypair::generate();
    let voter = BftKeypair::generate();
    let rt = make_runtime(vec![leader.pubkey_bytes(), voter.pubkey_bytes()], 2);
    let fin_hash = rt.finalized_hash;

    let mut node = make_test_bp_state(&dir, voter, Arc::new(AtomicUsize::new(0)), rt);
    node.votes = Some(Arc::new(parking_lot::Mutex::new(
        ochain_types::quorum::DurableVoteGuard::open(
            dir.path().join("votes.json"),
            B256::ZERO,
            node.opts.bft_keypair.pubkey_bytes(),
            None,
        )
        .expect("open votes"),
    )));
    node.save_progress(&node.snapshot())
        .await
        .expect("save ckpt");

    let blk_a = sample_block(9, fin_hash, vec![sample_filler_tx(0)]);
    let pay_a = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".to_string(),
        blocks: vec![blk_a.clone()],
    };
    let (blob_a, sha_a) = encode_batch(&pay_a).expect("encode A");
    let tdh_a = ochain_types::obyte_temp_data_hash_bytes(&blob_a);
    node.record_vote_blocking(ochain_types::quorum::VoteDecision {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        from_height: 9,
        to_height: 9,
        blob_sha256: sha_a,
        temp_data_hash: tdh_a,
        state_root: blk_a.state_root,
        blocks: vec![(9, blk_a.hash)],
    })
    .await
    .expect("record vote A");

    let mut blk_b = sample_block(9, fin_hash, vec![sample_raw_tx(1)]);
    blk_b.hash = B256::repeat_byte(0x9f);
    blk_b.state_root = B256::repeat_byte(0xcf);
    let pay_b = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".to_string(),
        blocks: vec![blk_b.clone()],
    };
    let (blob_b, sha_b) = encode_batch(&pay_b).expect("encode B");
    let tdh_b = ochain_types::obyte_temp_data_hash_bytes(&blob_b);
    let dig_b = ochain_types::proposal_digest(
        424242,
        1,
        0,
        9,
        9,
        &sha_b,
        blk_b.state_root,
        &tdh_b,
    );
    let err = node
        .handle_batch_proposal(BatchProposal {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: 9,
            state_root: blk_b.state_root,
            blob_sha256: sha_b,
            temp_data_hash: tdh_b,
            compressed_blob: blob_b,
            proposer: leader.pubkey_bytes(),
            proposer_sig: leader.sign(&dig_b),
        })
        .await
        .expect_err("conflicting vote must fail before disk writes");
    assert!(
        err.to_string().contains("conflict") || err.to_string().contains("signing"),
        "{err}"
    );
    assert!(
        node.archive_db
            .get(&hex::encode(sha_b))
            .expect("db")
            .is_none()
    );
    assert!(
        node.checkpoint_store
            .load()
            .expect("ckpt")
            .expect("present")
            .reinject
            .is_empty()
    );
}

#[tokio::test]
async fn handle_soft_block_rejects_fee_recipient_cap_and_same_view_rollback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader = BftKeypair::generate();
    let validator = BftKeypair::generate();
    let rt = make_runtime(vec![leader.pubkey_bytes()], 1);
    let fin_hash = rt.finalized_hash;

    let mut node = make_test_bp_state(&dir, validator, Arc::new(AtomicUsize::new(0)), rt);
    node.opts.role = NodeRole::Validator;

    let sign_msg = |blk: SoftBlockWire| {
        let dig = soft_block_digest(424242, 1, 0, blk.number, blk.hash, blk.state_root);
        BftSoftBlock {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            certified_view: None,
            block: blk,
            signer_pubkey: leader.pubkey_bytes(),
            signature: leader.sign(&dig),
        }
    };

    let mut bad_fee = sample_block(9, fin_hash, vec![sample_filler_tx(0)]);
    bad_fee.fee_recipient = Address::repeat_byte(0xbb);
    assert!(node.handle_soft_block(sign_msg(bad_fee)).await.is_err());

    let blk9 = sample_block(9, fin_hash, vec![sample_filler_tx(0)]);
    let blk10 = sample_block(10, blk9.hash, vec![sample_filler_tx(1)]);
    node.handle_soft_block(sign_msg(blk9)).await.expect("blk9");
    node.handle_soft_block(sign_msg(blk10))
        .await
        .expect("blk10");

    let mut rollback = sample_block(9, fin_hash, vec![sample_filler_tx(2)]);
    rollback.hash = B256::repeat_byte(0x79);
    assert!(node.handle_soft_block(sign_msg(rollback)).await.is_err());

    {
        let mut rt = node.runtime.write();
        rt.unbatched_soft_blocks.clear();
        for i in 0..MAX_UNBATCHED_SOFT_BLOCKS {
            let h = 9 + i as u64;
            rt.unbatched_soft_blocks
                .push(sample_block(h, fin_hash, vec![sample_filler_tx(i as u64)]));
        }
        rt.soft_height = 8 + MAX_UNBATCHED_SOFT_BLOCKS as u64;
    }
    let mut overflow = sample_block(
        9 + MAX_UNBATCHED_SOFT_BLOCKS as u64,
        fin_hash,
        vec![sample_filler_tx(999)],
    );
    overflow.hash = alloy_primitives::keccak256(b"overflow-block-521");
    let overflow_err = node
        .handle_soft_block(sign_msg(overflow))
        .await
        .expect_err("must reject when unbatched_soft_blocks is at capacity");
    assert!(
        overflow_err.to_string().contains("buffer full"),
        "{overflow_err}"
    );
}

#[tokio::test]
async fn last_ball_mci_and_peasant_escape_strict_checks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader = BftKeypair::generate();
    let rt = make_runtime(vec![leader.pubkey_bytes()], 1);
    let fin_hash = rt.finalized_hash;

    let mut node = make_test_bp_state(&dir, leader.clone(), Arc::new(AtomicUsize::new(0)), rt);
    let engine = Arc::new(MockExecutor::default());
    node.executor = Arc::clone(&engine) as Arc<dyn ChainExecutor>;

    let obyte_base: u64 = 1_794_848_000;
    let f0_raw = sample_raw_tx(0);
    let f1_raw = sample_raw_tx(1);
    let f0_hash = alloy_primitives::keccak256(&f0_raw);
    let f1_hash = alloy_primitives::keccak256(&f1_raw);
    engine.exec_forces.write().extend([f0_hash, f1_hash]);
    {
        let mut rt = node.runtime.write();
        rt.last_valid_bp_obyte_ts = obyte_base - 200;
        rt.force_registry
            .admit_force(&f0_raw, 424242, obyte_base - 100, 100)
            .unwrap();
        rt.force_registry
            .admit_force(&f1_raw, 424242, obyte_base - 90, 105)
            .unwrap();
    }

    let make_peasant_bev = |blocks: Vec<SoftBlockWire>, to_height: Option<u64>, unit: &str| {
        let last = blocks.last().unwrap().clone();
        let from = blocks[0].number;
        let pay = BatchPayload {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            author_kind: AuthorKind::Peasant,
            version: "v1.0.0".to_string(),
            blocks,
        };
        let (raw, sha) = encode_batch(&pay).unwrap();
        BridgeBatchEvent {
            unit: unit.to_string(),
            mci: 120,
            last_ball_mci: Some(118),
            timestamp: obyte_base + 100,
            authors: vec!["PEASANT".to_string()],
            manifest: BatchManifest {
                app: BATCH_APP_TAG.to_string(),
                chain_id: 424242,
                epoch: 1,
                view: 0,
                from_height: from,
                to_height,
                state_root: encode_b64_32(&last.state_root.0),
                blob_sha256: encode_b64_32(&sha),
                temp_data_hash: None,
                author_kind: AuthorKind::Peasant,
                signers: 0,
                sigs: String::new(),
            },
            blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(raw)),
            blob_source: Some("permanent".to_string()),
        }
    };
    let pos = |mci, cnt| EventPosition {
        version: 1,
        mci,
        count: cnt,
        prefix_hash: B256::repeat_byte(cnt as u8),
    };

    let multi_blk = make_peasant_bev(
        vec![
            sample_block(9, fin_hash, vec![f0_raw.clone()]),
            sample_block(10, B256::repeat_byte(9), vec![sample_filler_tx(10)]),
        ],
        Some(10),
        "PEASANT_MULTI",
    );
    assert_eq!(
        node.apply_obyte_batch(&multi_blk, &pos(120, 1))
            .await
            .unwrap(),
        dag::BatchApplyOutcome::IgnoredInvalid
    );

    let wrong_force = make_peasant_bev(
        vec![sample_block(9, fin_hash, vec![f1_raw.clone()])],
        None,
        "PEASANT_WRONG",
    );
    let wrong_sha = wrong_force.manifest.decode_blob_sha256().unwrap();
    assert_eq!(
        node.apply_obyte_batch(&wrong_force, &pos(120, 2))
            .await
            .unwrap(),
        dag::BatchApplyOutcome::IgnoredInvalid
    );
    assert!(
        node.archive_db
            .get(&hex::encode(wrong_sha))
            .unwrap()
            .is_none()
    );

    let bp_blk = sample_block(9, fin_hash, vec![f0_raw.clone()]);
    let bp_pay = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".to_string(),
        blocks: vec![bp_blk.clone()],
    };
    let (bp_raw, bp_sha) = encode_batch(&bp_pay).unwrap();
    let bp_tdh = ochain_types::obyte_temp_data_hash_bytes(&bp_raw);
    let vote_dig = batch_vote_digest(424242, 1, 0, 9, 9, &bp_sha, bp_blk.state_root, &bp_tdh);
    let cert = ViewCertificate::from_votes(
        vec![ViewVote {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: 9,
            blob_sha256: bp_sha,
            temp_data_hash: bp_tdh,
            state_root: bp_blk.state_root,
            signer: leader.pubkey_bytes(),
            signature: leader.sign(&vote_dig),
        }],
        1,
        &[leader.pubkey_bytes()],
    )
    .unwrap();
    let (signers, sigs) = cert.encode_compact(1, &[leader.pubkey_bytes()]).unwrap();
    let bp_bev = BridgeBatchEvent {
        unit: "BP_LAG_OK".to_string(),
        mci: 106,
        last_ball_mci: Some(103),
        timestamp: obyte_base + 20,
        authors: vec!["TESTBP".to_string()],
        manifest: BatchManifest {
            app: BATCH_APP_TAG.to_string(),
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: None,
            state_root: encode_b64_32(&bp_blk.state_root.0),
            blob_sha256: encode_b64_32(&bp_sha),
            temp_data_hash: Some(encode_b64_32(&bp_tdh)),
            author_kind: AuthorKind::Bp,
            signers,
            sigs,
        },
        blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(bp_raw)),
        blob_source: Some("temp_data".to_string()),
    };
    assert_eq!(
        node.apply_obyte_batch(&bp_bev, &pos(106, 3)).await.unwrap(),
        dag::BatchApplyOutcome::Applied
    );

    let ok_peasant = make_peasant_bev(
        vec![sample_block(10, bp_blk.hash, vec![f1_raw])],
        None,
        "PEASANT_OK",
    );
    let ok_sha = ok_peasant.manifest.decode_blob_sha256().unwrap();
    assert_eq!(
        node.apply_obyte_batch(&ok_peasant, &pos(120, 4))
            .await
            .unwrap(),
        dag::BatchApplyOutcome::Applied
    );
    assert!(node.archive_db.get(&hex::encode(ok_sha)).unwrap().is_some());
}

#[tokio::test]
async fn soft_block_contiguous_tail_and_durable_timeout_guard() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let pending_count = Arc::new(AtomicUsize::new(0));
    let rt = make_runtime(vec![leader.pubkey_bytes(), follower.pubkey_bytes()], 2);
    let fin_hash = rt.finalized_hash;
    let mut node = make_test_bp_state(&dir, follower.clone(), Arc::clone(&pending_count), rt);
    node.votes = Some(Arc::new(parking_lot::Mutex::new(
        DurableVoteGuard::open(
            dir.path().join("votes.json"),
            B256::ZERO,
            follower.pubkey_bytes(),
            None,
        )
        .unwrap(),
    )));
    let engine = Arc::new(MockExecutor::default());
    node.executor = engine.clone();

    // Pre-populate executor header cache with block #9, then send #10 directly without
    // #9 in the canonical speculative queue. Must be rejected as non-contiguous!
    let blk9 = sample_block(9, fin_hash, vec![sample_raw_tx(0)]);
    let blk10 = sample_block(10, blk9.hash, vec![sample_raw_tx(1)]);
    engine
        .extra_headers
        .write()
        .insert(blk9.hash, (9, blk9.parent_hash));

    let dig10 = soft_block_digest(424242, 1, 0, 10, blk10.hash, blk10.state_root);
    let err = node
        .handle_soft_block(BftSoftBlock {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            certified_view: None,
            block: blk10.clone(),
            signer_pubkey: leader.pubkey_bytes(),
            signature: leader.sign(&dig10),
        })
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("non-contiguous soft block"),
        "{err:?}"
    );

    // Accept #9 properly, then verify a side-branch #9b or skipped #11 is rejected.
    let dig9 = soft_block_digest(424242, 1, 0, 9, blk9.hash, blk9.state_root);
    node.handle_soft_block(BftSoftBlock {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        certified_view: None,
        block: blk9.clone(),
        signer_pubkey: leader.pubkey_bytes(),
        signature: leader.sign(&dig9),
    })
    .await
    .unwrap();

    // 1. While an in-flight batch is within its L1 grace window, new mempool work
    // (`pending_count = 1`) must NOT trigger a premature view-change timeout!
    {
        let mut rt = node.runtime.write();
        SharedNodeState::park_inflight_blocks(&mut rt, 9);
        rt.inflight_since_ms = Some(now_ms().saturating_sub(1_000));
        rt.pending_work_since_ms = Some(now_ms().saturating_sub(10_000));
    }
    pending_count.store(1, Ordering::Relaxed);
    bp_view_change_tick(&node).await.unwrap();
    assert!(node.runtime.read().last_timeout_sent_for.is_none());

    // 2. Once L1 grace expires and `bp_view_change_tick` records `TimeoutVote` for
    // `next_view = 1`, stale `view = 0` batch proposals and soft blocks must be durably blocked!
    node.runtime.write().inflight_since_ms = Some(now_ms().saturating_sub(65_000));
    bp_view_change_tick(&node).await.unwrap();
    assert!(node.runtime.read().last_timeout_sent_for.is_some());

    let payload = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks: vec![blk9.clone()],
    };
    let (compressed_blob, blob_sha256) = encode_batch(&payload).unwrap();
    let temp_data_hash = ochain_types::obyte_temp_data_hash_bytes(&compressed_blob);
    let prop_dig = ochain_types::proposal_digest(
        424242,
        1,
        0,
        9,
        9,
        &blob_sha256,
        blk9.state_root,
        &temp_data_hash,
    );
    let stale_vote_err = node
        .handle_batch_proposal(BatchProposal {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: 9,
            state_root: blk9.state_root,
            blob_sha256,
            temp_data_hash,
            compressed_blob,
            proposer: leader.pubkey_bytes(),
            proposer_sig: leader.sign(&prop_dig),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            stale_vote_err.downcast_ref::<DurableVoteError>(),
            Some(DurableVoteError::ViewTimedOut {
                epoch: 1,
                view: 0,
                min_view: 1
            })
        ),
        "{stale_vote_err:?}"
    );
}

#[tokio::test]
async fn equivocation_guard_uncommitted_leader_restore_and_signed_status() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let cosigners = vec![leader.pubkey_bytes(), follower.pubkey_bytes()];

    // 1. Follower accepts soft block #9a, then rejects conflicting BatchProposal #9b.
    let mut follower_node = make_test_bp_state(
        &dir,
        follower.clone(),
        Arc::default(),
        make_runtime(cosigners.clone(), 2),
    );
    follower_node.votes = Some(Arc::new(parking_lot::Mutex::new(
        DurableVoteGuard::open(
            dir.path().join("follower_votes.json"),
            B256::ZERO,
            follower.pubkey_bytes(),
            None,
        )
        .unwrap(),
    )));
    let fin_hash = follower_node.runtime.read().finalized_hash;
    let blk9a = sample_block(9, fin_hash, vec![sample_raw_tx(0)]);
    let mut blk9b = blk9a.clone();
    blk9b.hash = B256::repeat_byte(0x9f);
    let dig9a = soft_block_digest(424242, 1, 0, 9, blk9a.hash, blk9a.state_root);
    follower_node
        .handle_soft_block(BftSoftBlock {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            certified_view: None,
            block: blk9a.clone(),
            signer_pubkey: leader.pubkey_bytes(),
            signature: leader.sign(&dig9a),
        })
        .await
        .unwrap();

    let bad_payload = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks: vec![blk9b.clone()],
    };
    let (bad_compressed, bad_sha) = encode_batch(&bad_payload).unwrap();
    let bad_tdh = ochain_types::obyte_temp_data_hash_bytes(&bad_compressed);
    let bad_dig = ochain_types::proposal_digest(
        424242,
        1,
        0,
        9,
        9,
        &bad_sha,
        blk9b.state_root,
        &bad_tdh,
    );
    let conflict_err = follower_node
        .handle_batch_proposal(BatchProposal {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: 9,
            state_root: blk9b.state_root,
            blob_sha256: bad_sha,
            temp_data_hash: bad_tdh,
            compressed_blob: bad_compressed,
            proposer: leader.pubkey_bytes(),
            proposer_sig: leader.sign(&bad_dig),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            conflict_err.downcast_ref::<DurableVoteError>(),
            Some(DurableVoteError::Conflict { height: 9, .. })
        ),
        "{conflict_err:?}"
    );
    assert!(follower_node.runtime.read().signing_conflict);
    assert!(
        follower_node
            .archive_db
            .get(&hex::encode(bad_sha))
            .unwrap()
            .is_none()
    );

    // 2. Leader records uncommitted batch `#9..=9` + archive blob, crashes, and
    // restores from checkpoint cleanly without self-conflict, pinning retry to `#9..=9` even if `#10` is queued!
    let leader_dir = tempfile::tempdir().unwrap();
    let make_leader = || {
        let engine = Arc::new(MockExecutor {
            archive_anchor: Some(fin_hash),
            ..Default::default()
        });
        *engine.finalized.write() = Some(fin_hash);
        *engine.head.write() = Some(fin_hash);
        let mut st = make_test_bp_state(
            &leader_dir,
            leader.clone(),
            Arc::default(),
            make_runtime(cosigners.clone(), 1),
        );
        st.executor = engine;
        st.opts.bridge_url = "http://nonloopback.invalid:8651".to_string();
        st.votes = Some(Arc::new(parking_lot::Mutex::new(
            DurableVoteGuard::open(
                leader_dir.path().join("leader_votes.json"),
                B256::ZERO,
                leader.pubkey_bytes(),
                None,
            )
            .unwrap(),
        )));
        st
    };
    {
        let leader_node = make_leader();
        leader_node
            .save_progress(&leader_node.snapshot())
            .await
            .unwrap();
        leader_node
            .runtime
            .write()
            .unbatched_soft_blocks
            .push(blk9a.clone());
        let err = seal_and_publish_batch(&leader_node).await.unwrap_err();
        assert!(err.to_string().contains("bridge URL must use loopback"));
        assert!(!leader_node.runtime.read().signing_conflict);
    }
    {
        let restarted = make_leader();
        restarted.restore_checkpoint().await.unwrap();
        assert!(!restarted.runtime.read().signing_conflict);
        assert_eq!(restarted.runtime.read().soft_height, 9);
        assert_eq!(restarted.runtime.read().unbatched_soft_blocks.len(), 1);

        // Append #10 before retrying batch seal: `seal_and_publish_batch` must pin to `#9..=9`
        // rather than widening to `#9..=10` and triggering `DurableVoteError::Conflict`!
        let blk10 = sample_block(10, blk9a.hash, vec![sample_raw_tx(1)]);
        restarted.runtime.write().unbatched_soft_blocks.push(blk10);
        let retry_err = seal_and_publish_batch(&restarted).await.unwrap_err();
        assert!(
            retry_err
                .to_string()
                .contains("bridge URL must use loopback"),
            "must fail at bridge publish, NOT at vote journal conflict: {retry_err:?}"
        );
        assert!(!restarted.runtime.read().signing_conflict);

        // Verify `/bft/status` challenge-response signature!
        let status = restarted.bft_status_for_challenge(Some("deadbeef01020304"));
        assert_eq!(status.challenge.as_deref(), Some("deadbeef01020304"));
        let sig_bytes = hex::decode(status.signature.as_ref().unwrap()).unwrap();
        let dig = ochain_types::bft_status_digest(
            status.chain_id,
            restarted.cfg.genesis_hash,
            status.responder_origin.as_deref().unwrap_or(""),
            "deadbeef01020304",
            &status.role,
            status.epoch,
            status.view,
            status.timestamp,
            status.recovering,
            status.signing_conflict,
            status.stale_soft_chain,
            &leader.pubkey_bytes(),
        );
        verify_sig(&leader.pubkey_bytes(), &dig, &sig_bytes).unwrap();
    }
}

#[test]
fn binary_searched_batch_prefix_selects_exact_fitting_prefix() {
    // Construct 5 blocks with ~600 KB high-entropy payloads each so 3 blocks (~1.8 MB) fit
    // `MAX_COMPRESSED_BATCH_BYTES` (2 MiB), whereas 4 blocks (~2.4 MB) exceed 2 MiB.
    // Binary search must select 3 blocks (`#9..=#11`), NOT `5 / 2 = 2`!
    let mut parent = B256::repeat_byte(8);
    let mut blocks = Vec::new();
    let mut rng_state = 0x1234_5678_9abc_def0u64;
    for i in 0..5u64 {
        let mut high_entropy = vec![0u8; 600_000];
        for chunk in high_entropy.as_chunks_mut::<8>().0 {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            chunk.copy_from_slice(&rng_state.to_le_bytes());
        }
        let blk = sample_block(9 + i, parent, vec![high_entropy]);
        parent = blk.hash;
        blocks.push(blk);
    }
    let (selected, compressed, _) =
        batch_validation::encode_largest_fitting_batch_prefix(424242, 1, 0, "v1.0.0", blocks)
            .unwrap();
    assert_eq!(selected.len(), 3);
    assert!(compressed.len() <= ochain_types::MAX_COMPRESSED_BATCH_BYTES);
}

#[tokio::test]
async fn view_change_and_peer_discovery_reject_unsigned_or_spoofed_status() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader_kp = BftKeypair::generate();
    let follower_kp = BftKeypair::generate();
    let cosigners = vec![leader_kp.pubkey_bytes(), follower_kp.pubkey_bytes()];

    // Spawn an adversarial HTTP server that serves an unsigned `signing_conflict: true` status
    // claiming `leader_kp`'s pubkey.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let spoof_url = format!("http://{}", listener.local_addr().unwrap());
    let spoof_body = serde_json::to_string(&BftStatusResponse {
        certified_view: None,
        ok: true,
        role: "bp".to_string(),
        chain_id: 424242,
        epoch: 1,
        view: 0,
        pubkey: leader_kp.pubkey_hex(),
        soft_height: 8,
        finalized_height: 8,
        signing_conflict: true,
        stale_soft_chain: true,
        recovering: true,
        timestamp: crate::executor::now_unix_secs(),
        responder_origin: Some(spoof_url.clone()),
        challenge: None,
        signature: None,
    })
    .unwrap();
    let spoof_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = spoof_body.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut rt = make_runtime(cosigners, 2);
    rt.last_view_activity_ms = now_ms().saturating_sub(15_000);
    let mut state = make_test_bp_state(&dir, follower_kp, Arc::new(AtomicUsize::new(0)), rt);
    state.opts.bft_peers = vec![spoof_url.clone()];

    // 1. `refresh_peer_pubkeys` must NOT insert the unsigned spoofed cosigner URL.
    view_change::refresh_peer_pubkeys(&state, true)
        .await
        .unwrap();
    assert!(state.peer_pubkeys.read().is_empty());

    // 2. Even if an attacker MITMs `leader_url` with an unsigned `signing_conflict: true`,
    // `bp_view_change_tick` must NOT trust the unauthenticated fault attestation!
    state
        .peer_pubkeys
        .write()
        .insert(spoof_url, leader_kp.pubkey_bytes());
    bp_view_change_tick(&state).await.unwrap();
    assert!(state.runtime.read().last_timeout_sent_for.is_none());

    spoof_task.abort();
}

#[tokio::test]
async fn sub_mci_pagination_across_gap_and_origin_mismatch_checkpoint_safety() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader_kp = BftKeypair::generate();
    let rt = make_runtime(vec![leader_kp.pubkey_bytes()], 1);

    let f0_raw = sample_raw_tx(0);
    let f1_raw = sample_raw_tx(1);
    let mk_force_json = |raw: &[u8], unit: &str, mci: i64| {
        let tx_hash = alloy_primitives::keccak256(raw);
        serde_json::json!({
            "unit": unit,
            "message_index": 0,
            "mci": mci,
            "timestamp": 1_794_848_010u64,
            "manifest": {
                "app": FORCE_APP_TAG,
                "chain_id": 424242,
                "sender_eth": "0x0000000000000000000000000000000000000001",
                "tx_hash": format!("{tx_hash:#x}"),
                "raw_tx_b64": base64::engine::general_purpose::STANDARD.encode(raw),
                "max_priority_fee_wei": "1000000000"
            }
        })
    };
    let page1_body = serde_json::to_string(&serde_json::json!({
        "ok": true,
        "stable_mci": 102,
        "obyte_now_ts": 1_794_848_010u64,
        "next_mci": 101,
        "partial_mci": 102,
        "has_more": true,
        "next_after_pos": 0,
        "event_order_version": 1,
        "peasant_data_version": 1,
        "batches": [],
        "forces": [mk_force_json(&f0_raw, "UNIT_A", 102)],
        "gov_events": []
    }))
    .unwrap();
    let page2_body = serde_json::to_string(&serde_json::json!({
        "ok": true,
        "stable_mci": 102,
        "obyte_now_ts": 1_794_848_010u64,
        "next_mci": 102,
        "has_more": false,
        "event_order_version": 1,
        "peasant_data_version": 1,
        "batches": [],
        "forces": [mk_force_json(&f1_raw, "UNIT_B", 102)],
        "gov_events": []
    }))
    .unwrap();
    let mismatch_body = serde_json::to_string(&serde_json::json!({
        "ok": true,
        "stable_mci": 103,
        "obyte_now_ts": 1_794_848_020u64,
        "next_mci": 103,
        "has_more": false,
        "event_order_version": 1,
        "peasant_data_version": 1,
        "batches": [],
        "forces": [],
        "gov_events": [{
            "aa_response_id": 1,
            "mci": 103,
            "timestamp": 1_794_848_020u64,
            "trigger_unit": "TRIG_MISMATCH",
            "aa_address": "TESTAA",
            "execution_order": serde_json::json!([1, "TRIG_MISMATCH", "TESTAA"]),
            "vars": {
                "ochain_gov": "v1",
                "event": "create_chain",
                "chain_id": 424242,
                "genesis_hash": format!("{:#x}", B256::repeat_byte(0x42)),
                "active_bp": "WRONG_ORIGIN_BP",
                "fee_recipient": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "threshold": 1,
                "cosigners": leader_kp.pubkey_hex(),
                "fee_policy": "min_gwei=1",
                "active_version": "v1.0.0",
                "challenge_seconds": 60,
                "epoch": 1
            }
        }]
    }))
    .unwrap();

    let seen_queries = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let seen_queries_srv = Arc::clone(&seen_queries);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bridge_url = format!("http://{}", listener.local_addr().unwrap());
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let queries = Arc::clone(&seen_queries_srv);
            let p1 = page1_body.clone();
            let p2 = page2_body.clone();
            let mm = mismatch_body.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                queries.lock().push(target.clone());
                let body = if target.contains("from_mci=100") {
                    p1
                } else if target.contains("from_mci=101") && target.contains("after_pos=0") {
                    p2
                } else if target.contains("from_mci=103") {
                    serde_json::to_string(&serde_json::json!({
                        "ok": true,
                        "stable_mci": 104,
                        "obyte_now_ts": 1_794_848_030u64,
                        "next_mci": 104,
                        "has_more": false,
                        "event_order_version": 1,
                        "peasant_data_version": 1,
                        "batches": [],
                        "forces": [],
                        "gov_events": []
                    }))
                    .unwrap()
                } else {
                    mm
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut node = make_test_bp_state(&dir, leader_kp, Arc::new(AtomicUsize::new(0)), rt);
    node.opts.bridge_url = bridge_url;
    node.save_progress(&node.snapshot()).await.unwrap();

    // 1. Sub-MCI pagination across empty MCI 101 (`from_mci=100` -> `partial_mci=102`) must query
    // `from_mci=101&after_pos=0` on sub-page 2 and admit both forces cleanly at `last_processed_mci=102`.
    node.sync_from_bridge_once().await.unwrap();
    assert_eq!(node.runtime.read().last_processed_mci, 102);
    assert!(node.runtime.read().partial.is_none());
    assert_eq!(node.runtime.read().force_registry.len(), 2);
    assert_eq!(seen_queries.lock().len(), 2);
    assert!(seen_queries.lock()[1].contains("from_mci=101"));
    assert!(seen_queries.lock()[1].contains("after_pos=0"));

    // 2. `OriginMismatch` at MCI 103 halts in-memory (`rt.gov.origin_mismatched == true`),
    // while keeping `ochain-checkpoint.json` on disk unbricked (`origin_mismatched == false`)!
    let err = node.sync_from_bridge_once().await.unwrap_err();
    assert!(err.to_string().contains("disagrees"), "{err}");
    assert!(node.runtime.read().gov.origin_mismatched);
    let saved_ckpt = node.checkpoint_store.load().unwrap().unwrap();
    assert!(!saved_ckpt.governance.origin_mismatched);
    assert_eq!(saved_ckpt.last_processed_mci, 102);

    // 3. `persist_cursor` I/O failure latches `recovering = true` so BFT/RPC cannot proceed on
    // uncommitted in-memory state.
    {
        let mut rt = node.runtime.write();
        rt.gov.origin_mismatched = false;
        rt.last_processed_mci = 103;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    assert!(node.sync_from_bridge_once().await.is_err());
    assert!(node.recovering.load(Ordering::Acquire));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    srv_task.abort();
}

#[tokio::test]
async fn peasant_validation_ignores_unexpired_blocker_in_exec_set() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader = BftKeypair::generate();
    let rt = make_runtime(vec![leader.pubkey_bytes()], 1);
    let fin_hash = rt.finalized_hash;

    let mut node = make_test_bp_state(&dir, leader, Arc::new(AtomicUsize::new(0)), rt);
    let engine = Arc::new(MockExecutor::default());
    engine.single_force_gas_cap.store(true, Ordering::Relaxed);
    node.executor = Arc::clone(&engine) as Arc<dyn ChainExecutor>;

    let obyte_base: u64 = 1_794_848_000;
    let blocker_signer = PrivateKeySigner::from_slice(&[0x33u8; 32]).expect("signer");
    let blocker_tx = TxEip1559 {
        chain_id: 424242,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 2_000_000_000,
        gas_limit: 29_990_000,
        to: TxKind::Call(Address::repeat_byte(0x44)),
        value: U256::from(1u64),
        ..Default::default()
    };
    let blocker_sig = blocker_signer
        .sign_hash_sync(&blocker_tx.signature_hash())
        .unwrap();
    let unexpired_raw =
        alloy_consensus::TxEnvelope::Eip1559(blocker_tx.into_signed(blocker_sig)).encoded_2718();
    let expired_raw = sample_raw_tx(0);
    let unexpired_hash = alloy_primitives::keccak256(&unexpired_raw);
    let expired_hash = alloy_primitives::keccak256(&expired_raw);
    engine
        .exec_forces
        .write()
        .extend([unexpired_hash, expired_hash]);

    {
        let mut rt = node.runtime.write();
        rt.last_valid_bp_obyte_ts = obyte_base - 200;
        // Older expired force at MCI 100
        rt.force_registry
            .admit_force(&expired_raw, 424242, obyte_base - 100, 100)
            .unwrap();
        // Separate sender UNEXPIRED force at MCI 95 (would exhaust single_force_gas_cap if evaluated!)
        rt.force_registry
            .admit_force(&unexpired_raw, 424242, obyte_base + 90, 95)
            .unwrap();
    }

    let blk9 = sample_block(9, fin_hash, vec![expired_raw]);
    let pay = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Peasant,
        version: "v1.0.0".to_string(),
        blocks: vec![blk9.clone()],
    };
    let (raw, sha) = encode_batch(&pay).unwrap();
    let bev = BridgeBatchEvent {
        unit: "PEASANT_EXPIRED_ONLY".to_string(),
        mci: 120,
        last_ball_mci: Some(118),
        timestamp: obyte_base + 100,
        authors: vec!["PEASANT".to_string()],
        manifest: BatchManifest {
            app: BATCH_APP_TAG.to_string(),
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: None,
            state_root: encode_b64_32(&blk9.state_root.0),
            blob_sha256: encode_b64_32(&sha),
            temp_data_hash: None,
            author_kind: AuthorKind::Peasant,
            signers: 0,
            sigs: String::new(),
        },
        blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(raw)),
        blob_source: Some("permanent".to_string()),
    };
    let pos = EventPosition {
        version: 1,
        mci: 120,
        count: 1,
        prefix_hash: B256::repeat_byte(1),
    };
    assert_eq!(
        node.apply_obyte_batch(&bev, &pos).await.unwrap(),
        dag::BatchApplyOutcome::Applied
    );
}

#[tokio::test]
async fn sub_page_failure_after_in_memory_mutation_forces_recovery_and_clean_replay() {
    let dir = tempfile::tempdir().expect("tempdir");
    let leader_kp = BftKeypair::generate();
    let rt = make_runtime(vec![leader_kp.pubkey_bytes()], 1);
    let f0_raw = sample_raw_tx(0);
    let f1_raw = sample_raw_tx(1);
    let make_force_json = |unit: &str, mci: i64, raw: &[u8]| {
        serde_json::json!({
            "unit": unit,
            "message_index": 0,
            "mci": mci,
            "timestamp": 1_794_848_010u64,
            "manifest": {
                "app": FORCE_APP_TAG,
                "chain_id": 424242,
                "sender_eth": format!("0x{}", "11".repeat(20)),
                "tx_hash": format!("{:#x}", alloy_primitives::keccak256(raw)),
                "raw_tx_b64": base64::engine::general_purpose::STANDARD.encode(raw),
                "max_priority_fee_wei": "1000000000"
            }
        })
    };
    let page1_body = serde_json::json!({
        "ok": true,
        "event_order_version": 1,
        "peasant_data_version": 1,
        "obyte_now_ts": 1_794_848_020u64,
        "stable_mci": 102,
        "next_mci": 101,
        "has_more": true,
        "partial_mci": 102,
        "next_after_pos": 0,
        "forces": [make_force_json("F_SUB1", 102, &f0_raw)],
        "batches": [],
        "gov_events": []
    })
    .to_string();
    let page2_good_body = serde_json::json!({
        "ok": true,
        "event_order_version": 1,
        "peasant_data_version": 1,
        "obyte_now_ts": 1_794_848_020u64,
        "stable_mci": 102,
        "next_mci": 102,
        "has_more": false,
        "forces": [make_force_json("F_SUB2", 102, &f1_raw)],
        "batches": [],
        "gov_events": []
    })
    .to_string();

    let fail_subpage2 = Arc::new(AtomicBool::new(true));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bridge_url = format!("http://{}", listener.local_addr().unwrap());
    let fail_srv = Arc::clone(&fail_subpage2);
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let fail_now = fail_srv.load(Ordering::Acquire);
            let p1 = page1_body.clone();
            let p2 = page2_good_body.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) = if first_line.contains("after_pos=0") {
                    if fail_now {
                        ("503 Service Unavailable", r#"{"ok":false,"error":"db busy"}"#.to_string())
                    } else {
                        ("200 OK", p2)
                    }
                } else {
                    ("200 OK", p1)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut node = make_test_bp_state(&dir, leader_kp, Arc::new(AtomicUsize::new(0)), rt);
    node.opts.bridge_url = bridge_url;
    node.save_progress(&node.snapshot()).await.unwrap();

    // Sub-page 1 mutates `rt.force_registry` & `rt.partial`, then sub-page 2 fails -> MUST set `recovering = true`!
    assert!(node.sync_from_bridge_once().await.is_err());
    assert!(node.recovering.load(Ordering::Acquire));

    // Once sub-page 2 recovers, `sync_from_bridge_once` runs `restore_record()`, rolls back the
    // uncommitted half-page cleanly, and replays both sequential forces to `last_processed_mci = 102`.
    fail_subpage2.store(false, Ordering::Release);
    node.sync_from_bridge_once().await.unwrap();
    assert!(!node.recovering.load(Ordering::Acquire));
    assert_eq!(node.runtime.read().last_processed_mci, 102);
    assert!(node.runtime.read().partial.is_none());
    assert_eq!(node.runtime.read().force_registry.len(), 2);

    srv_task.abort();
}

#[tokio::test]
async fn gov_subpage_checkpoint_over64_subpages_progress_and_concurrent_force_deferral()
{
    // Part A: 3 sub-pages in MCI=102 where sub-page 1 applies a Gov event (persisting cursor at
    // partial count=1), sub-page 2 mutates `force_registry` in memory, and sub-page 3 fails HTTP 503.
    // Recovery must roll back ONLY sub-page 2 (`force_registry.len() == 0`) while preserving sub-page 1's
    // durable Gov mutation (`fee_policy`), then resume from `after_pos=0` (`count=1`) on retry!
    let dir_a = tempfile::tempdir().expect("tempdir");
    let leader_kp = BftKeypair::generate();
    let rt_a = make_runtime(vec![leader_kp.pubkey_bytes()], 1);
    let f0_raw = sample_raw_tx(0);
    let f1_raw = sample_raw_tx(1);
    let make_force_json = |unit: &str, msg_idx: u32, mci: i64, raw: &[u8]| {
        serde_json::json!({
            "unit": unit,
            "message_index": msg_idx,
            "mci": mci,
            "timestamp": 1_794_848_010u64,
            "manifest": {
                "app": FORCE_APP_TAG,
                "chain_id": 424242,
                "sender_eth": format!("0x{}", "11".repeat(20)),
                "tx_hash": format!("{:#x}", alloy_primitives::keccak256(raw)),
                "raw_tx_b64": base64::engine::general_purpose::STANDARD.encode(raw),
                "max_priority_fee_wei": "1000000000"
            }
        })
    };
    let sub1 = serde_json::json!({
        "ok": true,
        "event_order_version": 1,
        "peasant_data_version": 1,
        "obyte_now_ts": 1_794_848_020u64,
        "stable_mci": 102,
        "next_mci": 101,
        "has_more": true,
        "partial_mci": 102,
        "next_after_pos": 0,
        "forces": [],
        "batches": [],
        "gov_events": [{
            "aa_response_id": 1,
            "trigger_unit": "AA_META_1",
            "aa_address": "TESTAA",
            "execution_order": [0, "AA_META_1", "TESTAA"],
            "mci": 102,
            "timestamp": 1_794_848_010u64,
            "vars": {
                "ochain_gov": "v1",
                "event": "update_bp_meta",
                "chain_id": 424242,
                "epoch": 2,
                "active_bp": "TESTBP",
                "fee_recipient": format!("{:#x}", Address::repeat_byte(0xaa)),
                "threshold": 1,
                "cosigners": hex::encode(leader_kp.pubkey_bytes()),
                "fee_policy": "min_gwei=2"
            }
        }]
    })
    .to_string();
    let sub2 = serde_json::json!({
        "ok": true,
        "event_order_version": 1,
        "peasant_data_version": 1,
        "obyte_now_ts": 1_794_848_020u64,
        "stable_mci": 102,
        "next_mci": 101,
        "has_more": true,
        "partial_mci": 102,
        "next_after_pos": 1,
        "forces": [make_force_json("B_F0", 0, 102, &f0_raw)],
        "batches": [],
        "gov_events": []
    })
    .to_string();
    let sub3 = serde_json::json!({
        "ok": true,
        "event_order_version": 1,
        "peasant_data_version": 1,
        "obyte_now_ts": 1_794_848_020u64,
        "stable_mci": 102,
        "next_mci": 102,
        "has_more": false,
        "forces": [make_force_json("C_F1", 0, 102, &f1_raw)],
        "batches": [],
        "gov_events": []
    })
    .to_string();

    let fail_sub3 = Arc::new(AtomicBool::new(true));
    let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bridge_url_a = format!("http://{}", listener_a.local_addr().unwrap());
    let fail_srv_a = Arc::clone(&fail_sub3);
    let srv_a = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener_a.accept().await else {
                break;
            };
            let fail_now = fail_srv_a.load(Ordering::Acquire);
            let (s1, s2, s3) = (sub1.clone(), sub2.clone(), sub3.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let (status, body) = if line.contains("after_pos=1") {
                    if fail_now {
                        ("503 Service Unavailable", r#"{"ok":false,"error":"busy"}"#.to_string())
                    } else {
                        ("200 OK", s3)
                    }
                } else if line.contains("after_pos=0") {
                    ("200 OK", s2)
                } else {
                    ("200 OK", s1)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut node_a = make_test_bp_state(&dir_a, leader_kp.clone(), Arc::new(AtomicUsize::new(0)), rt_a);
    node_a.opts.bridge_url = bridge_url_a;
    node_a.save_progress(&node_a.snapshot()).await.unwrap();

    assert!(node_a.sync_from_bridge_once().await.is_err());
    assert!(node_a.recovering.load(Ordering::Acquire));
    {
        let saved = node_a.last_saved_checkpoint.lock().await;
        let ckpt = saved.as_ref().expect("saved checkpoint");
        assert_eq!(ckpt.governance.active_bp.fee_policy, "min_gwei=2");
        assert!(ckpt.pending_forces.is_empty());
        assert_eq!(ckpt.partial.as_ref().map(|p| p.count), Some(1));
    }

    fail_sub3.store(false, Ordering::Release);
    node_a.sync_from_bridge_once().await.unwrap();
    assert!(!node_a.recovering.load(Ordering::Acquire));
    assert_eq!(node_a.runtime.read().last_processed_mci, 102);
    assert_eq!(node_a.runtime.read().gov.active_bp.fee_policy, "min_gwei=2");
    assert_eq!(node_a.runtime.read().force_registry.len(), 2);
    srv_a.abort();

    // Part B: A single dense stabilized MCI spanning 66 sub-pages (> MAX_SUB_MCI_PAGES_PER_TICK = 64)
    // checkpoints partial progress at 64 applied sub-pages (`Ok(())`, `!recovering`) and finishes
    // sub-pages 65..66 on the next tick without livelocking in rollback!
    let dir_b = tempfile::tempdir().expect("tempdir");
    let rt_b = make_runtime(vec![leader_kp.pubkey_bytes()], 1);
    let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bridge_url_b = format!("http://{}", listener_b.local_addr().unwrap());
    let srv_b = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener_b.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let idx: usize = line
                    .split("after_pos=")
                    .nth(1)
                    .and_then(|s| s.split(['&', ' ']).next())
                    .and_then(|s| s.parse::<usize>().ok())
                    .map(|p| p + 1)
                    .unwrap_or(0);
                let total = 66usize;
                let has_more = idx + 1 < total;
                let unit = format!("U_{idx:04}");
                // Unrecognized/bad-sender force is deterministically counted in `EventPosition`
                // without hitting the 4-per-sender pending cap across 66 sub-pages.
                let body = serde_json::json!({
                    "ok": true,
                    "event_order_version": 1,
                    "peasant_data_version": 1,
                    "obyte_now_ts": 1_794_848_020u64,
                    "stable_mci": 101,
                    "next_mci": if has_more { 100 } else { 101 },
                    "has_more": has_more,
                    "partial_mci": if has_more { serde_json::json!(101) } else { serde_json::Value::Null },
                    "next_after_pos": if has_more { serde_json::json!(idx) } else { serde_json::Value::Null },
                    "forces": [{
                        "unit": unit,
                        "message_index": 0,
                        "mci": 101,
                        "timestamp": 1_794_848_010u64,
                        "manifest": {
                            "app": FORCE_APP_TAG,
                            "chain_id": 424242,
                            "sender_eth": format!("0x{}", "ff".repeat(20)),
                            "tx_hash": format!("0x{:064x}", idx + 1),
                            "raw_tx_b64": "deadbeef",
                            "max_priority_fee_wei": "1000000000"
                        }
                    }],
                    "batches": [],
                    "gov_events": []
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut node_b = make_test_bp_state(&dir_b, leader_kp.clone(), Arc::new(AtomicUsize::new(0)), rt_b);
    node_b.opts.bridge_url = bridge_url_b;
    node_b.save_progress(&node_b.snapshot()).await.unwrap();

    node_b.sync_from_bridge_once().await.unwrap();
    assert!(!node_b.recovering.load(Ordering::Acquire));
    assert_eq!(node_b.runtime.read().last_processed_mci, 100);
    assert_eq!(node_b.runtime.read().partial.as_ref().map(|p| p.count), Some(64));

    node_b.sync_from_bridge_once().await.unwrap();
    assert!(!node_b.recovering.load(Ordering::Acquire));
    assert_eq!(node_b.runtime.read().last_processed_mci, 101);
    assert!(node_b.runtime.read().partial.is_none());
    srv_b.abort();

    // Part C: Concurrent L1 force arriving after `blocks` snapshot in `seal_and_publish_batch`
    // (advancing `bp_check_mci` past `mci_at_last_soft_block`) defers batch sealing cleanly without
    // poisoning `stale_soft_chain = true`.
    let dir_c = tempfile::tempdir().expect("tempdir");
    let mut rt_c = make_runtime(vec![leader_kp.pubkey_bytes()], 1);
    let blk9 = sample_block(9, B256::repeat_byte(8), vec![sample_raw_tx(9)]);
    rt_c.soft_height = 9;
    rt_c.soft_hash = blk9.hash;
    rt_c.soft_state_root = blk9.state_root;
    rt_c.unbatched_soft_blocks = vec![blk9];
    rt_c.unbatched_since_ms = Some(0);
    let mock_exec = Arc::new(MockExecutor::default());
    let mut raw_c = make_test_bp_state(
        &dir_c,
        leader_kp,
        Arc::new(AtomicUsize::new(0)),
        rt_c,
    );
    raw_c.executor = mock_exec.clone();
    let node_c = Arc::new(raw_c);

    let exec_hold = node_c.execution_guard().await.unwrap();
    let seal_node = Arc::clone(&node_c);
    let seal_handle = tokio::spawn(async move { producer::seal_and_publish_batch(&seal_node).await });
    // Let `seal_and_publish_batch` snapshot `blocks` at `last_processed_mci = 100` (`mci_at_last_soft_block = 101`),
    // compress `[blk9]`, and park on `execution_guard()`.
    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let force_raw = sample_raw_tx(0);
        let force_hash = alloy_primitives::keccak256(&force_raw);
        let mut rt = node_c.runtime.write();
        assert!(
            rt.force_registry
                .admit_force(&force_raw, 424242, 1_794_848_005, 101)
                .unwrap()
        );
        rt.last_processed_mci = 101;
        drop(rt);
        mock_exec.exec_forces.write().insert(force_hash);
    }
    drop(exec_hold);
    seal_handle.await.unwrap().unwrap();
    assert!(!node_c.runtime.read().stale_soft_chain);
}

#[tokio::test]
async fn leader_self_timeouts_on_unbatched_stall_and_peer_amplification() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let cosigners = vec![leader.pubkey_bytes(), follower.pubkey_bytes()];

    // 1. Leader with stalled unbatched block (`unbatched_since_ms` > batch_interval + view_timeout)
    // must NOT return early and must sign a timeout vote for view 1.
    let mut rt = make_runtime(cosigners.clone(), 2);
    let blk9 = sample_block(9, rt.finalized_hash, vec![sample_filler_tx(0)]);
    rt.soft_height = 9;
    rt.soft_hash = blk9.hash;
    rt.soft_state_root = blk9.state_root;
    rt.unbatched_soft_blocks = vec![blk9];
    rt.unbatched_since_ms = Some(now_ms().saturating_sub(4_000));
    let state = make_test_bp_state(&dir, leader.clone(), Arc::new(AtomicUsize::new(0)), rt);
    bp_view_change_tick(&state).await.unwrap();
    assert_eq!(
        state.runtime.read().last_timeout_sent_for.map(|(e, v, _)| (e, v)),
        Some((1, 1))
    );

    // 2. Bracha-style timeout amplification: in a 2-of-2 committee, 1 verified peer TimeoutVote
    // causes the leader to immediately amplify and advance to view 1 without waiting for stall.
    let dir2 = tempfile::tempdir().unwrap();
    let rt2 = make_runtime(cosigners, 2);
    let state2 = make_test_bp_state(&dir2, leader.clone(), Arc::new(AtomicUsize::new(0)), rt2);
    state2.save_progress(&state2.snapshot()).await.unwrap();
    let dig = timeout_digest_with_genesis(424242, 1, 1, None);
    let peer_vote = TimeoutVote {
        chain_id: 424242,
        epoch: 1,
        next_view: 1,
        genesis_hash: None,
        reason: "peer stall".into(),
        signer: follower.pubkey_bytes(),
        signature: follower.sign(&dig),
    };
    state2
        .handle_timeout_wire(TimeoutWire::Vote(peer_vote))
        .await
        .unwrap();
    assert_eq!(state2.runtime.read().view, 0);
    bp_view_change_tick(&state2).await.unwrap();
    assert_eq!(state2.runtime.read().view, 1);
}

#[tokio::test]
async fn unbatched_timer_resets_across_l1_finality_and_park_inflight() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let cosigners = vec![leader.pubkey_bytes(), follower.pubkey_bytes()];
    let mut rt = make_runtime(cosigners, 2);
    let fin_hash = rt.finalized_hash;
    let blk9 = sample_block(9, fin_hash, vec![sample_filler_tx(0)]);
    let blk10 = sample_block(10, blk9.hash, vec![sample_filler_tx(1)]);
    rt.soft_height = 10;
    rt.soft_hash = blk10.hash;
    rt.soft_state_root = blk10.state_root;
    rt.inflight_batch_blocks = vec![blk9.clone()];
    rt.inflight_since_ms = Some(now_ms().saturating_sub(500));
    rt.unbatched_soft_blocks = vec![blk10.clone()];
    let stale_ts = now_ms().saturating_sub(20_000);
    rt.unbatched_since_ms = Some(stale_ts);

    let mut state = make_test_bp_state(&dir, follower.clone(), Arc::new(AtomicUsize::new(0)), rt);
    state.votes = Some(Arc::new(parking_lot::Mutex::new(
        DurableVoteGuard::open(
            dir.path().join("votes.json"),
            B256::ZERO,
            follower.pubkey_bytes(),
            None,
        )
        .unwrap(),
    )));

    // 1. Apply L1 finality for block #9 while block #10 remains unbatched: `unbatched_since_ms`
    // must reset to a fresh timestamp instead of keeping `stale_ts`.
    let pay = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks: vec![blk9.clone()],
    };
    let (raw, sha) = encode_batch(&pay).unwrap();
    let tdh = ochain_types::obyte_temp_data_hash_bytes(&raw);
    let dig = batch_vote_digest(424242, 1, 0, 9, 9, &sha, blk9.state_root, &tdh);
    let cert = ViewCertificate::from_votes(
        vec![
            ViewVote {
                chain_id: 424242,
                epoch: 1,
                view: 0,
                from_height: 9,
                to_height: 9,
                blob_sha256: sha,
                temp_data_hash: tdh,
                state_root: blk9.state_root,
                signer: leader.pubkey_bytes(),
                signature: leader.sign(&dig),
            },
            ViewVote {
                chain_id: 424242,
                epoch: 1,
                view: 0,
                from_height: 9,
                to_height: 9,
                blob_sha256: sha,
                temp_data_hash: tdh,
                state_root: blk9.state_root,
                signer: follower.pubkey_bytes(),
                signature: follower.sign(&dig),
            },
        ],
        2,
        &[leader.pubkey_bytes(), follower.pubkey_bytes()],
    )
    .unwrap();
    let (signers, sigs) = cert
        .encode_compact(2, &[leader.pubkey_bytes(), follower.pubkey_bytes()])
        .unwrap();
    let bev = BridgeBatchEvent {
        unit: "UNIT_9".into(),
        mci: 101,
        last_ball_mci: None,
        timestamp: 1_794_848_020,
        authors: vec!["TESTBP".into()],
        manifest: BatchManifest {
            app: BATCH_APP_TAG.into(),
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: None,
            state_root: encode_b64_32(&blk9.state_root.0),
            blob_sha256: encode_b64_32(&sha),
            temp_data_hash: Some(encode_b64_32(&tdh)),
            author_kind: AuthorKind::Bp,
            signers,
            sigs,
        },
        blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(&raw)),
        blob_source: Some("temp_data".into()),
    };
    let pos = EventPosition {
        version: 1,
        mci: 101,
        count: 1,
        prefix_hash: B256::repeat_byte(1),
    };
    assert_eq!(
        state.apply_obyte_batch(&bev, &pos).await.unwrap(),
        BatchApplyOutcome::Applied
    );
    let refreshed = state.runtime.read().unbatched_since_ms.unwrap();
    assert!(refreshed > stale_ts, "expected refreshed timer > {stale_ts}, got {refreshed}");

    // 2. Parking #10 in `handle_batch_proposal` while #11 remains unbatched must also refresh
    // `unbatched_since_ms` instead of retaining an old timestamp.
    let blk11 = sample_block(11, blk10.hash, vec![sample_filler_tx(2)]);
    {
        let mut rt = state.runtime.write();
        rt.soft_height = 11;
        rt.soft_hash = blk11.hash;
        rt.soft_state_root = blk11.state_root;
        rt.unbatched_soft_blocks.push(blk11);
        rt.unbatched_since_ms = Some(stale_ts);
    }
    let pay10 = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks: vec![blk10.clone()],
    };
    let (raw10, sha10) = encode_batch(&pay10).unwrap();
    let tdh10 = ochain_types::obyte_temp_data_hash_bytes(&raw10);
    let prop_dig10 = ochain_types::proposal_digest(
        424242,
        1,
        0,
        10,
        10,
        &sha10,
        blk10.state_root,
        &tdh10,
    );
    state
        .handle_batch_proposal(BatchProposal {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 10,
            to_height: 10,
            blob_sha256: sha10,
            temp_data_hash: tdh10,
            state_root: blk10.state_root,
            compressed_blob: raw10,
            proposer: leader.pubkey_bytes(),
            proposer_sig: leader.sign(&prop_dig10),
        })
        .await
        .unwrap();
    let refreshed2 = state.runtime.read().unbatched_since_ms.unwrap();
    assert!(refreshed2 > stale_ts);
}

#[tokio::test]
async fn empty_block_rejection_replay_short_circuit_and_archive_order() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let cosigners = vec![leader.pubkey_bytes(), follower.pubkey_bytes()];
    let rt = make_runtime(cosigners, 2);
    let fin_hash = rt.finalized_hash;
    let engine = Arc::new(MockExecutor::default());
    let mut node = make_test_bp_state(&dir, follower.clone(), Arc::new(AtomicUsize::new(0)), rt);
    node.executor = Arc::clone(&engine) as Arc<dyn ChainExecutor>;
    node.votes = Some(Arc::new(parking_lot::Mutex::new(
        DurableVoteGuard::open(
            dir.path().join("votes.json"),
            B256::ZERO,
            follower.pubkey_bytes(),
            None,
        )
        .unwrap(),
    )));

    // Empty soft block must be rejected immediately.
    let empty_blk = sample_block(9, fin_hash, vec![]);
    let empty_dig = soft_block_digest(424242, 1, 0, 9, empty_blk.hash, empty_blk.state_root);
    let err = node
        .handle_soft_block(BftSoftBlock {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            certified_view: None,
            block: empty_blk,
            signer_pubkey: leader.pubkey_bytes(),
            signature: leader.sign(&empty_dig),
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no transactions"), "{err}");

    // Valid soft block imports once; duplicate replay at <= soft_height does NOT re-import.
    let blk9 = sample_block(9, fin_hash, vec![sample_filler_tx(0)]);
    let dig9 = soft_block_digest(424242, 1, 0, 9, blk9.hash, blk9.state_root);
    let soft9 = BftSoftBlock {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        certified_view: None,
        block: blk9.clone(),
        signer_pubkey: leader.pubkey_bytes(),
        signature: leader.sign(&dig9),
    };
    node.handle_soft_block(soft9.clone()).await.unwrap();
    assert_eq!(engine.import_batch_calls.load(Ordering::SeqCst), 1);
    node.handle_soft_block(soft9).await.unwrap();
    assert_eq!(engine.import_batch_calls.load(Ordering::SeqCst), 1);

    // Proposal claiming > MAX_BLOCKS_PER_BATCH is rejected upfront.
    let oversized_prop = BatchProposal {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        from_height: 9,
        to_height: 9 + ochain_types::MAX_BLOCKS_PER_BATCH as u64,
        blob_sha256: [1u8; 32],
        temp_data_hash: [2u8; 32],
        state_root: blk9.state_root,
        compressed_blob: vec![1, 2, 3],
        proposer: leader.pubkey_bytes(),
        proposer_sig: vec![0u8; 64],
    };
    assert!(node.handle_batch_proposal(oversized_prop).await.is_err());

    // Valid proposal archives blob, records vote, imports once; replay returns
    // identical ViewVote without re-calling `import_batch`.
    let pay = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks: vec![blk9.clone()],
    };
    let (raw, sha) = encode_batch(&pay).unwrap();
    let tdh = ochain_types::obyte_temp_data_hash_bytes(&raw);
    let prop_dig = ochain_types::proposal_digest(424242, 1, 0, 9, 9, &sha, blk9.state_root, &tdh);
    let proposal = BatchProposal {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        from_height: 9,
        to_height: 9,
        blob_sha256: sha,
        temp_data_hash: tdh,
        state_root: blk9.state_root,
        compressed_blob: raw.clone(),
        proposer: leader.pubkey_bytes(),
        proposer_sig: leader.sign(&prop_dig),
    };
    let vote1 = node.handle_batch_proposal(proposal.clone()).await.unwrap();
    assert_eq!(engine.import_batch_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        node.archive_db.get(&hex::encode(sha)).unwrap().as_deref(),
        Some(raw.as_slice())
    );
    let vote2 = node.handle_batch_proposal(proposal).await.unwrap();
    assert_eq!(vote1, vote2);
    assert_eq!(
        engine.import_batch_calls.load(Ordering::SeqCst),
        2,
        "replayed proposal must not re-run import_batch"
    );
}

#[tokio::test]
async fn finish_view_reset_persists_timeout_watermark_and_rejects_u64_max() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let cosigners = vec![leader.pubkey_bytes(), follower.pubkey_bytes()];
    let rt = make_runtime(cosigners.clone(), 2);
    let mut node = make_test_bp_state(&dir, follower.clone(), Arc::new(AtomicUsize::new(0)), rt);
    node.votes = Some(Arc::new(parking_lot::Mutex::new(
        DurableVoteGuard::open(
            dir.path().join("votes.json"),
            B256::ZERO,
            follower.pubkey_bytes(),
            None,
        )
        .unwrap(),
    )));
    node.save_progress(&node.snapshot()).await.unwrap();

    // Receiving a TimeoutCertificate for view 2 must durably advance `DurableVoteGuard`'s
    // timeout watermark so signing in view 0 or 1 is permanently blocked.
    let dig2 = timeout_digest_with_genesis(424242, 1, 2, None);
    let cert2 = TimeoutCertificate {
        chain_id: 424242,
        epoch: 1,
        next_view: 2,
        genesis_hash: None,
        signatures: vec![
            (leader.pubkey_bytes(), leader.sign(&dig2)),
            (follower.pubkey_bytes(), follower.sign(&dig2)),
        ],
    };
    node.handle_timeout_wire(TimeoutWire::Cert(cert2))
        .await
        .unwrap();
    assert_eq!(node.runtime.read().view, 2);
    assert_eq!(node.votes.as_ref().unwrap().lock().highest_timeout_view(1), 2);
    assert!(matches!(
        node.votes.as_ref().unwrap().lock().can_sign_height(1, 1, 9),
        Err(DurableVoteError::ViewTimedOut {
            epoch: 1,
            view: 1,
            min_view: 2
        })
    ));

    // `next_view == u64::MAX` must be rejected by cert verification and timeout wire,
    // and `bp_view_change_tick` must not panic/overflow at `u64::MAX - 1` or `u64::MAX`.
    let dig_max = timeout_digest_with_genesis(424242, 1, u64::MAX, None);
    let cert_max = TimeoutCertificate {
        chain_id: 424242,
        epoch: 1,
        next_view: u64::MAX,
        genesis_hash: None,
        signatures: vec![
            (leader.pubkey_bytes(), leader.sign(&dig_max)),
            (follower.pubkey_bytes(), follower.sign(&dig_max)),
        ],
    };
    assert!(
        node.verify_timeout_cert_for_epoch(&cert_max, 1, None, 2, &cosigners)
            .is_err()
    );
    assert!(
        node.handle_timeout_wire(TimeoutWire::Cert(cert_max))
            .await
            .is_err()
    );
    let vote_max = TimeoutVote {
        chain_id: 424242,
        epoch: 1,
        next_view: u64::MAX,
        genesis_hash: None,
        reason: "overflow".into(),
        signer: leader.pubkey_bytes(),
        signature: leader.sign(&dig_max),
    };
    assert!(
        node.handle_timeout_wire(TimeoutWire::Vote(vote_max))
            .await
            .is_err()
    );

    node.runtime.write().view = u64::MAX - 1;
    bp_view_change_tick(&node).await.unwrap();
    assert_eq!(node.runtime.read().view, u64::MAX - 1);
}

#[tokio::test]
async fn batch_budget_temp_data_peasant_cap_and_gossip_dedup() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let rt = make_runtime(vec![leader.pubkey_bytes()], 1);
    let fin_hash = rt.finalized_hash;
    let engine = Arc::new(MockExecutor::default());
    let mut node = make_test_bp_state(&dir, leader.clone(), Arc::new(AtomicUsize::new(0)), rt);
    node.executor = Arc::clone(&engine) as Arc<dyn ChainExecutor>;

    // Produce tick passes remaining compressed-safe batch budget (`MAX_SAFE_BATCH_RAW_BYTES - unbatched_bytes`),
    // while `build_next_soft_block` enforces the force reserve for non-forced txs and allows forces up to the full budget.
    bp_produce_tick(&node).await.unwrap();
    let initial_budget = engine.last_build_max_raw_tx_bytes.lock().take().unwrap();
    assert_eq!(initial_budget, crate::service::producer::MAX_SAFE_BATCH_RAW_BYTES);

    let blk_queued = sample_block(9, fin_hash, vec![vec![0x55u8; 100_000]]);
    node.runtime.write().unbatched_soft_blocks.push(blk_queued);
    bp_produce_tick(&node).await.unwrap();
    let reduced_budget = engine.last_build_max_raw_tx_bytes.lock().take().unwrap();
    assert!(reduced_budget < initial_budget);
    node.runtime.write().unbatched_soft_blocks.clear();

    // Legacy BP manifest missing `temp_data_hash` must be rejected as `IgnoredInvalid`.
    let blk9 = sample_block(9, fin_hash, vec![sample_filler_tx(0)]);
    let pay = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks: vec![blk9.clone()],
    };
    let (raw, sha) = encode_batch(&pay).unwrap();
    let legacy_bev = BridgeBatchEvent {
        unit: "U_LEGACY_NO_TDH".into(),
        mci: 101,
        last_ball_mci: None,
        timestamp: 1_794_848_020,
        authors: vec!["TESTBP".into()],
        manifest: BatchManifest {
            app: BATCH_APP_TAG.into(),
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: None,
            state_root: encode_b64_32(&blk9.state_root.0),
            blob_sha256: encode_b64_32(&sha),
            temp_data_hash: None,
            author_kind: AuthorKind::Bp,
            signers: 1,
            sigs: base64::engine::general_purpose::STANDARD.encode([0u8; 64]),
        },
        blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(&raw)),
        blob_source: Some("temp_data".into()),
    };
    let pos = EventPosition {
        version: 1,
        mci: 101,
        count: 1,
        prefix_hash: B256::repeat_byte(9),
    };
    assert_eq!(
        node.apply_obyte_batch(&legacy_bev, &pos).await.unwrap(),
        BatchApplyOutcome::IgnoredInvalid
    );
    assert!(matches!(
        node.batch_payload(&legacy_bev, sha, None).await.unwrap(),
        BlobOutcome::Invalid
    ));

    // Oversized inline Peasant blob (> MAX_PEASANT_BLOB_BYTES) rejected deterministically.
    let huge_peasant = vec![0xabu8; ochain_types::MAX_PEASANT_BLOB_BYTES + 1];
    let huge_sha: [u8; 32] = Sha256::digest(&huge_peasant).into();
    let mut peasant_ev = legacy_bev;
    peasant_ev.manifest.author_kind = AuthorKind::Peasant;
    peasant_ev.manifest.blob_sha256 = encode_b64_32(&huge_sha);
    peasant_ev.blob_base64 = Some(base64::engine::general_purpose::STANDARD.encode(&huge_peasant));
    assert!(matches!(
        node.batch_payload(&peasant_ev, huge_sha, None)
            .await
            .unwrap(),
        BlobOutcome::Invalid
    ));

    // Duplicate gossip tx already in pool returns early without calling `submit_raw_tx`.
    let gossip_raw = sample_filler_tx(5);
    let gossip_hex = format!("0x{}", hex::encode(&gossip_raw));
    let expected_hash = alloy_primitives::keccak256(&gossip_raw);
    assert_eq!(node.handle_gossip_tx(&gossip_hex).await.unwrap(), expected_hash);
    assert_eq!(engine.submit_raw_tx_calls.load(Ordering::SeqCst), 1);
    assert_eq!(node.handle_gossip_tx(&gossip_hex).await.unwrap(), expected_hash);
    assert_eq!(
        engine.submit_raw_tx_calls.load(Ordering::SeqCst),
        1,
        "duplicate gossip tx must short-circuit before submit_raw_tx"
    );
}

#[tokio::test]
async fn leader_suppresses_self_timeout_during_publishing_grace() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let cosigners = vec![leader.pubkey_bytes(), follower.pubkey_bytes()];

    // 1. Leader with active `publishing_quorum_since_ms` must NOT self-timeout at
    // `batch_interval_ms + view_timeout_ms`.
    let mut rt = make_runtime(cosigners.clone(), 2);
    let blk9 = sample_block(9, rt.finalized_hash, vec![sample_filler_tx(0)]);
    rt.soft_height = 9;
    rt.soft_hash = blk9.hash;
    rt.soft_state_root = blk9.state_root;
    rt.unbatched_soft_blocks = vec![blk9.clone()];
    rt.unbatched_since_ms = Some(now_ms().saturating_sub(4_000));
    let state = make_test_bp_state(&dir, leader.clone(), Arc::new(AtomicUsize::new(0)), rt);
    state.runtime.write().publishing_quorum_since_ms = Some(now_ms());
    bp_view_change_tick(&state).await.unwrap();
    assert!(
        state.runtime.read().last_timeout_sent_for.is_none(),
        "leader must not self-timeout during active bridge publication grace"
    );
    assert_eq!(state.runtime.read().view, 0);

    // 2. Once `publishing_quorum_since_ms` exceeds `publish_budget_ms`, leader DOES self-timeout.
    state.runtime.write().publishing_quorum_since_ms = Some(now_ms().saturating_sub(20_000));
    bp_view_change_tick(&state).await.unwrap();
    assert_eq!(
        state
            .runtime
            .read()
            .last_timeout_sent_for
            .map(|(e, v, _)| (e, v)),
        Some((1, 1))
    );

    // 2b. Even with a freshly refreshed `publishing_quorum_since_ms` (retry loop against a hung
    // bridge), exceeding `batch_interval_ms + view_timeout_ms + publish_budget_ms` from
    // `unbatched_since_ms` still forces leader self-timeout.
    {
        let mut rt = state.runtime.write();
        rt.last_timeout_sent_for = None;
        rt.unbatched_since_ms = Some(now_ms().saturating_sub(25_000));
        rt.publishing_quorum_since_ms = Some(now_ms());
    }
    bp_view_change_tick(&state).await.unwrap();
    assert_eq!(
        state
            .runtime
            .read()
            .last_timeout_sent_for
            .map(|(e, v, _)| (e, v)),
        Some((1, 1))
    );

    // 3. Leader stuck on quorum collection (`publishing_quorum_since_ms == None`) DOES self-timeout.
    let dir2 = tempfile::tempdir().unwrap();
    let mut rt2 = make_runtime(cosigners, 2);
    rt2.soft_height = 9;
    rt2.soft_hash = blk9.hash;
    rt2.soft_state_root = blk9.state_root;
    rt2.unbatched_soft_blocks = vec![blk9.clone()];
    rt2.unbatched_since_ms = Some(now_ms().saturating_sub(4_000));
    let state2 = make_test_bp_state(&dir2, leader.clone(), Arc::new(AtomicUsize::new(0)), rt2);
    assert!(state2.runtime.read().publishing_quorum_since_ms.is_none());
    bp_view_change_tick(&state2).await.unwrap();
    assert_eq!(
        state2
            .runtime
            .read()
            .last_timeout_sent_for
            .map(|(e, v, _)| (e, v)),
        Some((1, 1))
    );

    // 4. RAII guard clears `publishing_quorum_since_ms` even when `/batch/prepare` fails.
    let dir3 = tempfile::tempdir().unwrap();
    let mut rt3 = make_runtime(vec![leader.pubkey_bytes()], 1);
    rt3.soft_height = 9;
    rt3.soft_hash = blk9.hash;
    rt3.soft_state_root = blk9.state_root;
    rt3.unbatched_soft_blocks = vec![blk9];
    rt3.unbatched_since_ms = Some(now_ms().saturating_sub(4_000));
    let mut state3 = make_test_bp_state(&dir3, leader.clone(), Arc::new(AtomicUsize::new(0)), rt3);
    state3.votes = Some(Arc::new(parking_lot::Mutex::new(
        DurableVoteGuard::open(
            dir3.path().join("votes.json"),
            B256::ZERO,
            leader.pubkey_bytes(),
            None,
        )
        .unwrap(),
    )));
    state3.opts.bridge_url = "http://nonloopback.invalid:8651".to_string();
    assert!(seal_and_publish_batch(&state3).await.is_err());
    assert!(
        state3.runtime.read().publishing_quorum_since_ms.is_none(),
        "RAII guard must clear publishing_quorum_since_ms on failure"
    );
}

#[tokio::test]
async fn leader_rejects_self_reflected_proposal_and_soft_block() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let cosigners = vec![leader.pubkey_bytes(), follower.pubkey_bytes()];
    let mut rt = make_runtime(cosigners, 2);
    let fin_hash = rt.finalized_hash;
    let blk9 = sample_block(9, fin_hash, vec![sample_filler_tx(0)]);
    let blk10 = sample_block(10, blk9.hash, vec![sample_filler_tx(1)]);
    rt.soft_height = 9;
    rt.soft_hash = blk9.hash;
    rt.soft_state_root = blk9.state_root;
    rt.unbatched_soft_blocks = vec![blk9.clone()];
    rt.unbatched_since_ms = Some(now_ms());

    let mut leader_node =
        make_test_bp_state(&dir, leader.clone(), Arc::new(AtomicUsize::new(0)), rt);
    leader_node.votes = Some(Arc::new(parking_lot::Mutex::new(
        DurableVoteGuard::open(
            dir.path().join("votes.json"),
            B256::ZERO,
            leader.pubkey_bytes(),
            None,
        )
        .unwrap(),
    )));

    let payload = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks: vec![blk9.clone()],
    };
    let (compressed_blob, blob_sha256) = encode_batch(&payload).unwrap();
    let temp_data_hash = ochain_types::obyte_temp_data_hash_bytes(&compressed_blob);
    let prop_dig = ochain_types::proposal_digest(
        424242,
        1,
        0,
        9,
        9,
        &blob_sha256,
        blk9.state_root,
        &temp_data_hash,
    );
    let self_proposal = BatchProposal {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        from_height: 9,
        to_height: 9,
        blob_sha256,
        temp_data_hash,
        state_root: blk9.state_root,
        compressed_blob,
        proposer: leader.pubkey_bytes(),
        proposer_sig: leader.sign(&prop_dig),
    };
    let err = leader_node
        .handle_batch_proposal(self_proposal)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("ignoring self batch proposal"),
        "{err}"
    );
    {
        let rt = leader_node.runtime.read();
        assert_eq!(rt.unbatched_soft_blocks.len(), 1);
        assert!(
            rt.inflight_batch_blocks.is_empty(),
            "self-reflected proposal must not park unbatched blocks into inflight"
        );
    }

    let soft_dig = soft_block_digest(424242, 1, 0, 10, blk10.hash, blk10.state_root);
    let self_soft = BftSoftBlock {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        certified_view: None,
        block: blk10,
        signer_pubkey: leader.pubkey_bytes(),
        signature: leader.sign(&soft_dig),
    };
    let soft_err = leader_node.handle_soft_block(self_soft).await.unwrap_err();
    assert!(
        soft_err.to_string().contains("ignoring self soft block"),
        "{soft_err}"
    );
    assert_eq!(leader_node.runtime.read().soft_height, 9);
    assert_eq!(leader_node.runtime.read().unbatched_soft_blocks.len(), 1);
}

#[tokio::test]
async fn rejected_batch_from_prior_view_does_not_poison_new_view() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let cosigners = vec![leader.pubkey_bytes()];
    let mut rt = make_runtime(cosigners.clone(), 1);
    let fin_hash = rt.finalized_hash;
    let blk9 = sample_block(9, fin_hash, vec![sample_filler_tx(0)]);
    rt.view = 1;
    rt.soft_height = 9;
    rt.soft_hash = blk9.hash;
    rt.soft_state_root = blk9.state_root;
    rt.inflight_batch_blocks = vec![blk9.clone()];
    rt.inflight_since_ms = Some(now_ms());

    let node = make_test_bp_state(&dir, leader.clone(), Arc::new(AtomicUsize::new(0)), rt);
    let pos = EventPosition {
        version: 1,
        mci: 101,
        count: 1,
        prefix_hash: B256::repeat_byte(3),
    };

    let make_invalid_bp_event = |view: u64, unit: &str| {
        let mut bad_blk = blk9.clone();
        bad_blk.fee_recipient = Address::repeat_byte(0xee);
        let pay = BatchPayload {
            chain_id: 424242,
            epoch: 1,
            view,
            author_kind: AuthorKind::Bp,
            version: "v1.0.0".into(),
            blocks: vec![bad_blk.clone()],
        };
        let (raw, sha) = encode_batch(&pay).unwrap();
        let tdh = ochain_types::obyte_temp_data_hash_bytes(&raw);
        let dig = batch_vote_digest(424242, 1, view, 9, 9, &sha, bad_blk.state_root, &tdh);
        BridgeBatchEvent {
            unit: unit.into(),
            mci: 101,
            last_ball_mci: None,
            timestamp: 1_794_848_020,
            authors: vec!["TESTBP".into()],
            manifest: BatchManifest {
                app: BATCH_APP_TAG.into(),
                chain_id: 424242,
                epoch: 1,
                view,
                from_height: 9,
                to_height: None,
                state_root: encode_b64_32(&bad_blk.state_root.0),
                blob_sha256: encode_b64_32(&sha),
                temp_data_hash: Some(encode_b64_32(&tdh)),
                author_kind: AuthorKind::Bp,
                signers: 1,
                sigs: base64::engine::general_purpose::STANDARD.encode(leader.sign(&dig)),
            },
            blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(&raw)),
            blob_source: Some("temp_data".into()),
        }
    };

    // Rejected batch from prior view 0 must NOT poison `stale_soft_chain` while node is in view 1.
    let stale_view_bev = make_invalid_bp_event(0, "U_OLD_VIEW_0");
    assert_eq!(
        node.apply_obyte_batch(&stale_view_bev, &pos).await.unwrap(),
        BatchApplyOutcome::IgnoredInvalid
    );
    assert!(
        !node.runtime.read().stale_soft_chain,
        "rejected batch from view 0 must not poison view 1"
    );

    // Wrong epoch must also not poison current epoch's inflight chain.
    node.mark_inflight_stale_if_rejected(2, 1, 9, 9);
    assert!(!node.runtime.read().stale_soft_chain);

    // Rejected batch from the CURRENT `(epoch=1, view=1)` DOES mark `stale_soft_chain = true`.
    let current_view_bev = make_invalid_bp_event(1, "U_CUR_VIEW_1");
    assert_eq!(
        node.apply_obyte_batch(&current_view_bev, &pos)
            .await
            .unwrap(),
        BatchApplyOutcome::IgnoredInvalid
    );
    assert!(node.runtime.read().stale_soft_chain);
}

#[tokio::test]
async fn invalid_peasant_payload_does_not_notify_bridge_verify() {
    blobs::TEST_BRIDGE_VERIFY_TOKEN
        .scope(
            "test-bridge-read-token-0123456789abcdef".to_string(),
            async {
                let verify_calls = Arc::new(AtomicUsize::new(0));
                let verify_calls_srv = Arc::clone(&verify_calls);
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let bridge_url = format!("http://{}", listener.local_addr().unwrap());
                let server = tokio::spawn(async move {
                    loop {
                        let Ok((mut sock, _)) = listener.accept().await else {
                            break;
                        };
                        let calls = Arc::clone(&verify_calls_srv);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            let n = sock.read(&mut buf).await.unwrap_or(0);
                            let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
                            if req.starts_with("POST /blob/verify ") {
                                calls.fetch_add(1, Ordering::SeqCst);
                            }
                            let body = r#"{"ok":true}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        });
                    }
                });

                let dir = tempfile::tempdir().unwrap();
                let leader = BftKeypair::generate();
                let mut rt = make_runtime(vec![leader.pubkey_bytes()], 1);
                let fin_hash = rt.finalized_hash;
                let forced_tx = sample_raw_tx(0);
                let forced_hash = alloy_primitives::keccak256(&forced_tx);
                assert!(
                    rt.force_registry
                        .admit_force(&forced_tx, 424242, 1_794_848_000, 100)
                        .unwrap()
                );
                rt.last_valid_bp_obyte_ts = 1_794_848_000;
                rt.obyte_now_ts = 1_794_848_100;

                let engine = Arc::new(MockExecutor::default());
                engine.exec_forces.write().insert(forced_hash);
                let mut node = make_test_bp_state(&dir, leader, Arc::new(AtomicUsize::new(0)), rt);
                node.executor = Arc::clone(&engine) as Arc<dyn ChainExecutor>;
                node.opts.bridge_url = bridge_url;
                let pos = EventPosition {
                    version: 1,
                    mci: 101,
                    count: 1,
                    prefix_hash: B256::repeat_byte(4),
                };

                // 1. Corrupt undecodable Peasant payload during an open escape window must NOT call `/blob/verify`.
                let bogus_bytes = b"not-a-valid-zstd-batch".to_vec();
                let bogus_sha: [u8; 32] = Sha256::digest(&bogus_bytes).into();
                let bad_peasant_decode = BridgeBatchEvent {
                    unit: "U_PEASANT_BOGUS".into(),
                    mci: 101,
                    last_ball_mci: None,
                    timestamp: 1_794_848_100,
                    authors: vec!["PEASANT1".into()],
                    manifest: BatchManifest {
                        app: BATCH_APP_TAG.into(),
                        chain_id: 424242,
                        epoch: 1,
                        view: 0,
                        from_height: 9,
                        to_height: None,
                        state_root: encode_b64_32(&B256::repeat_byte(109).0),
                        blob_sha256: encode_b64_32(&bogus_sha),
                        temp_data_hash: None,
                        author_kind: AuthorKind::Peasant,
                        signers: 0,
                        sigs: String::new(),
                    },
                    blob_base64: Some(
                        base64::engine::general_purpose::STANDARD.encode(&bogus_bytes),
                    ),
                    blob_source: Some("data".into()),
                };
                assert_eq!(
                    node.apply_obyte_batch(&bad_peasant_decode, &pos)
                        .await
                        .unwrap(),
                    BatchApplyOutcome::IgnoredInvalid
                );
                assert_eq!(
                    verify_calls.load(Ordering::SeqCst),
                    0,
                    "corrupt peasant blob must not trigger /blob/verify"
                );

                // 2. Decodable Peasant payload missing the required expired force must NOT call `/blob/verify`.
                let missing_force_blk = sample_block(9, fin_hash, vec![sample_filler_tx(0)]);
                let missing_force_pay = BatchPayload {
                    chain_id: 424242,
                    epoch: 1,
                    view: 0,
                    author_kind: AuthorKind::Peasant,
                    version: "v1.0.0".into(),
                    blocks: vec![missing_force_blk.clone()],
                };
                let (mf_raw, mf_sha) = encode_batch(&missing_force_pay).unwrap();
                let bad_peasant_force = BridgeBatchEvent {
                    unit: "U_PEASANT_MISSING_FORCE".into(),
                    mci: 101,
                    last_ball_mci: None,
                    timestamp: 1_794_848_100,
                    authors: vec!["PEASANT2".into()],
                    manifest: BatchManifest {
                        app: BATCH_APP_TAG.into(),
                        chain_id: 424242,
                        epoch: 1,
                        view: 0,
                        from_height: 9,
                        to_height: None,
                        state_root: encode_b64_32(&missing_force_blk.state_root.0),
                        blob_sha256: encode_b64_32(&mf_sha),
                        temp_data_hash: None,
                        author_kind: AuthorKind::Peasant,
                        signers: 0,
                        sigs: String::new(),
                    },
                    blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(&mf_raw)),
                    blob_source: Some("data".into()),
                };
                assert_eq!(
                    node.apply_obyte_batch(&bad_peasant_force, &pos)
                        .await
                        .unwrap(),
                    BatchApplyOutcome::IgnoredInvalid
                );
                assert_eq!(
                    verify_calls.load(Ordering::SeqCst),
                    0,
                    "peasant batch missing required force must not trigger /blob/verify"
                );

                // 3. Valid Peasant payload including the required force DOES call `/blob/verify` once after import.
                let valid_blk = sample_block(9, fin_hash, vec![forced_tx]);
                let valid_pay = BatchPayload {
                    chain_id: 424242,
                    epoch: 1,
                    view: 0,
                    author_kind: AuthorKind::Peasant,
                    version: "v1.0.0".into(),
                    blocks: vec![valid_blk.clone()],
                };
                let (v_raw, v_sha) = encode_batch(&valid_pay).unwrap();
                let valid_peasant = BridgeBatchEvent {
                    unit: "U_PEASANT_VALID".into(),
                    mci: 101,
                    last_ball_mci: None,
                    timestamp: 1_794_848_100,
                    authors: vec!["PEASANT3".into()],
                    manifest: BatchManifest {
                        app: BATCH_APP_TAG.into(),
                        chain_id: 424242,
                        epoch: 1,
                        view: 0,
                        from_height: 9,
                        to_height: None,
                        state_root: encode_b64_32(&valid_blk.state_root.0),
                        blob_sha256: encode_b64_32(&v_sha),
                        temp_data_hash: None,
                        author_kind: AuthorKind::Peasant,
                        signers: 0,
                        sigs: String::new(),
                    },
                    blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(&v_raw)),
                    blob_source: Some("data".into()),
                };
                assert_eq!(
                    node.apply_obyte_batch(&valid_peasant, &pos).await.unwrap(),
                    BatchApplyOutcome::Applied
                );
                assert_eq!(
                    verify_calls.load(Ordering::SeqCst),
                    1,
                    "valid peasant batch must notify /blob/verify after full validation and import"
                );
                server.abort();
            },
        )
        .await;
}

#[tokio::test]
async fn self_p2p_url_origin_binding_for_status_probe() {
    let dir_leader = tempfile::tempdir().unwrap();
    let dir_follower = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let cosigners = vec![leader.pubkey_bytes(), follower.pubkey_bytes()];

    let p2p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p2p_origin = format!("http://{}", p2p_listener.local_addr().unwrap());

    let mut leader_state = make_test_bp_state(
        &dir_leader,
        leader.clone(),
        Arc::new(AtomicUsize::new(0)),
        make_runtime(cosigners.clone(), 2),
    );
    leader_state.opts.self_p2p_url = p2p_origin.clone();
    leader_state.opts.local_p2p_url = "http://0.0.0.0:18650".to_string();

    assert!(leader_state.is_self_peer_url(&p2p_origin));
    assert!(!leader_state.is_self_peer_url("http://127.0.0.1:18651"));

    let leader_arc = Arc::new(leader_state);
    let srv_state = Arc::clone(&leader_arc);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = p2p_listener.accept().await else {
                break;
            };
            let st = Arc::clone(&srv_state);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = std::str::from_utf8(&buf[..n]).unwrap_or("");
                let challenge = req_text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|target| target.split_once("challenge="))
                    .map(|(_, rest)| {
                        rest.split('&')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string()
                    });
                let body =
                    serde_json::to_string(&st.bft_status_for_challenge(challenge.as_deref()))
                        .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let follower_state = make_test_bp_state(
        &dir_follower,
        follower,
        Arc::new(AtomicUsize::new(0)),
        make_runtime(cosigners.clone(), 2),
    );
    match view_change::probe_verified_bft_status(&follower_state, &p2p_origin, Duration::from_secs(2))
        .await
    {
        view_change::StatusProbeOutcome::Verified {
            pubkey,
            origin_bound,
            status,
        } => {
            assert_eq!(pubkey, leader.pubkey_bytes());
            assert!(origin_bound, "status must be origin-bound to self_p2p_url");
            assert_eq!(
                status.responder_origin.as_deref(),
                Some(p2p_origin.as_str()),
                "responder_origin must use self_p2p_url"
            );
        }
        other => panic!(
            "expected Verified status probe for self_p2p_url, got {:?}",
            matches!(other, view_change::StatusProbeOutcome::Unreachable)
        ),
    }

    // When `self_p2p_url` is empty, only fall back to non-unspecified `local_p2p_url`.
    let dir_fallback = tempfile::tempdir().unwrap();
    let mut fallback_node = make_test_bp_state(
        &dir_fallback,
        leader,
        Arc::new(AtomicUsize::new(0)),
        make_runtime(cosigners, 2),
    );
    fallback_node.opts.self_p2p_url = String::new();
    fallback_node.opts.local_p2p_url = "http://0.0.0.0:18650".to_string();
    assert_eq!(
        fallback_node
            .bft_status_for_challenge(Some("deadbeef"))
            .responder_origin,
        None,
        "unspecified local_p2p_url must not emit responder_origin"
    );
    fallback_node.opts.local_p2p_url = "http://127.0.0.1:18650".to_string();
    assert_eq!(
        fallback_node
            .bft_status_for_challenge(Some("deadbeef"))
            .responder_origin
            .as_deref(),
        Some("http://127.0.0.1:18650")
    );

    server.abort();
}
