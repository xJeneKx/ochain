use super::*;

async fn peer(
    listener: TcpListener,
    status: u16,
    count: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (count, active, peak) = (count.clone(), active.clone(), peak.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(current, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(10)).await;
                let response = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                socket.write_all(response.as_bytes()).await.unwrap();
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    })
}

fn node(dir: &tempfile::TempDir) -> SharedNodeState {
    make_test_bp_state(
        dir,
        BftKeypair::generate(),
        Arc::default(),
        make_runtime(vec![[1; 32]], 1),
    )
}

#[tokio::test]
async fn gossip_retries_only_failed_peer_after_backoff_and_checks_http_status() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(&dir);
    let healthy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let healthy_url = format!("http://{}", healthy.local_addr().unwrap());
    let down = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let down_addr = down.local_addr().unwrap();
    let down_url = format!("http://{down_addr}");
    drop(down);
    node.opts.bft_peers = vec![healthy_url.clone(), down_url.clone()];
    let healthy_count = Arc::new(AtomicUsize::new(0));
    let healthy_task = peer(
        healthy,
        200,
        healthy_count.clone(),
        Arc::default(),
        Arc::default(),
    )
    .await;
    let raw = sample_raw_tx(0);
    let hash = alloy_primitives::keccak256(&raw);
    let pending = vec![(hash, raw)];
    gossip_pool_txs_once(&node, pending.clone()).await;
    assert_eq!(healthy_count.load(Ordering::SeqCst), 1);
    assert!(node.gossipped_txs.lock()[&(healthy_url.clone(), hash)].delivered);
    assert!(!node.gossipped_txs.lock()[&(down_url.clone(), hash)].delivered);

    let rejected_count = Arc::new(AtomicUsize::new(0));
    let rejected_task = peer(
        TcpListener::bind(down_addr).await.unwrap(),
        503,
        rejected_count.clone(),
        Arc::default(),
        Arc::default(),
    )
    .await;
    gossip_pool_txs_once(&node, pending.clone()).await;
    assert_eq!(
        rejected_count.load(Ordering::SeqCst),
        0,
        "backoff must suppress immediate retries"
    );
    node.gossipped_txs
        .lock()
        .get_mut(&(down_url.clone(), hash))
        .unwrap()
        .retry_at = None;
    node.gossip_peer_health
        .lock()
        .get_mut(&down_url)
        .unwrap()
        .cooldown_until = None;
    gossip_pool_txs_once(&node, pending.clone()).await;
    assert_eq!(rejected_count.load(Ordering::SeqCst), 1);
    assert!(
        !node.gossipped_txs.lock()[&(down_url.clone(), hash)].delivered,
        "HTTP errors are not acknowledgements"
    );
    rejected_task.abort();
    let _ = rejected_task.await;
    let recovered_count = Arc::new(AtomicUsize::new(0));
    let recovered_task = peer(
        TcpListener::bind(down_addr).await.unwrap(),
        200,
        recovered_count.clone(),
        Arc::default(),
        Arc::default(),
    )
    .await;
    node.gossipped_txs
        .lock()
        .get_mut(&(down_url.clone(), hash))
        .unwrap()
        .retry_at = None;
    node.gossip_peer_health
        .lock()
        .get_mut(&down_url)
        .unwrap()
        .cooldown_until = None;
    gossip_pool_txs_once(&node, pending.clone()).await;
    gossip_pool_txs_once(&node, pending).await;
    assert_eq!(healthy_count.load(Ordering::SeqCst), 1);
    assert_eq!(recovered_count.load(Ordering::SeqCst), 1);
    assert!(node.gossipped_txs.lock()[&(down_url, hash)].delivered);
    gossip_pool_txs_once(&node, vec![]).await;
    assert!(node.gossipped_txs.lock().is_empty());
    healthy_task.abort();
    recovered_task.abort();
}

#[tokio::test]
async fn gossip_bounds_parallel_requests_and_round_size() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    node.opts
        .bft_peers
        .push(format!("http://{}", listener.local_addr().unwrap()));
    let count = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let task = peer(listener, 200, count.clone(), Arc::default(), peak.clone()).await;
    let pending: Vec<_> = (0..70)
        .map(|n| {
            let raw = sample_raw_tx(n);
            (alloy_primitives::keccak256(&raw), raw)
        })
        .collect();
    gossip_pool_txs_once(&node, pending.clone()).await;
    assert_eq!(count.load(Ordering::SeqCst), TX_GOSSIP_ROUND_LIMIT);
    assert!(peak.load(Ordering::SeqCst) <= TX_GOSSIP_CONCURRENCY);
    gossip_pool_txs_once(&node, pending).await;
    assert_eq!(count.load(Ordering::SeqCst), 70);
    task.abort();
}

#[tokio::test]
async fn gossip_acknowledges_an_exact_transaction_already_in_pool() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(&dir);
    let raw = sample_raw_tx(0);
    let hex = hex::encode(&raw);
    let expected = alloy_primitives::keccak256(raw);
    assert_eq!(node.handle_gossip_tx(&hex).await.unwrap(), expected);
    assert_eq!(node.handle_gossip_tx(&hex).await.unwrap(), expected);
    assert!(node.handle_gossip_tx("00").await.is_err());
}

#[tokio::test]
async fn gossip_excludes_self_p2p_url() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(&dir);
    let self_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let self_p2p_url = format!("http://{}", self_listener.local_addr().unwrap());
    node.opts.self_p2p_url = self_p2p_url.clone();
    node.opts.bft_peers = vec![self_p2p_url.clone()];
    let self_hits = Arc::new(AtomicUsize::new(0));
    let task = peer(
        self_listener,
        200,
        self_hits.clone(),
        Arc::default(),
        Arc::default(),
    )
    .await;
    let raw = sample_raw_tx(0);
    let hash = alloy_primitives::keccak256(&raw);
    gossip_pool_txs_once(&node, vec![(hash, raw)]).await;
    assert_eq!(
        self_hits.load(Ordering::SeqCst),
        0,
        "gossip must exclude self_p2p_url from targets"
    );
    task.abort();
}

fn soft(leader: &BftKeypair, block: SoftBlockWire) -> BftSoftBlock {
    let digest = soft_block_digest(424242, 1, 0, block.number, block.hash, block.state_root);
    BftSoftBlock {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        certified_view: None,
        block,
        signer_pubkey: leader.pubkey_bytes(),
        signature: leader.sign(&digest),
    }
}

#[tokio::test]
async fn proposal_before_soft_advances_head_without_rebatching_or_rewinding() {
    for reversed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let leader = BftKeypair::generate();
        let mut node = make_test_bp_state(
            &dir,
            BftKeypair::generate(),
            Arc::default(),
            make_runtime(vec![leader.pubkey_bytes()], 1),
        );
        node.votes = Some(Arc::new(parking_lot::Mutex::new(
            DurableVoteGuard::open(
                dir.path().join("votes.json"),
                B256::ZERO,
                node.opts.bft_keypair.pubkey_bytes(),
                None,
            )
            .unwrap(),
        )));
        let engine = Arc::new(MockExecutor::default());
        node.executor = engine.clone();
        let blocks = vec![
            sample_block(9, B256::repeat_byte(8), vec![sample_raw_tx(0)]),
            sample_block(10, B256::repeat_byte(9), vec![sample_raw_tx(1)]),
        ];
        let payload = BatchPayload {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            author_kind: AuthorKind::Bp,
            version: "v1.0.0".into(),
            blocks: blocks.clone(),
        };
        let (compressed_blob, blob_sha256) = encode_batch(&payload).unwrap();
        let temp_data_hash = ochain_types::obyte_temp_data_hash_bytes(&compressed_blob);
        let state_root = blocks[1].state_root;
        let digest = ochain_types::proposal_digest(
            424242,
            1,
            0,
            9,
            10,
            &blob_sha256,
            state_root,
            &temp_data_hash,
        );
        node.handle_batch_proposal(BatchProposal {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: 10,
            state_root,
            blob_sha256,
            temp_data_hash,
            compressed_blob,
            proposer: leader.pubkey_bytes(),
            proposer_sig: leader.sign(&digest),
        })
        .await
        .unwrap();
        assert_eq!(node.runtime.read().soft_height, 8);
        let inflight_since = node.runtime.read().inflight_since_ms;
        for index in if reversed { [1, 0] } else { [0, 1] } {
            node.handle_soft_block(soft(&leader, blocks[index].clone()))
                .await
                .unwrap();
            if !reversed {
                assert_eq!(*engine.head.read(), Some(blocks[index].hash));
            }
        }
        node.handle_soft_block(soft(&leader, blocks[0].clone()))
            .await
            .unwrap();
        {
            let rt = node.runtime.read();
            assert_eq!(rt.soft_height, 10);
            assert_eq!(rt.soft_hash, blocks[1].hash);
            assert_eq!(*engine.head.read(), Some(blocks[1].hash));
            assert_eq!(*engine.finalized.read(), Some(B256::repeat_byte(8)));
            assert_eq!(rt.inflight_batch_blocks.len(), 2);
            assert_eq!(rt.inflight_since_ms, inflight_since);
            assert!(rt.unbatched_soft_blocks.is_empty());
        }
        node.runtime.write().finalized_height = 10;
        assert!(
            node.handle_soft_block(soft(&leader, blocks[0].clone()))
                .await
                .is_err()
        );
        assert_eq!(*engine.head.read(), Some(blocks[1].hash));
    }
}

#[tokio::test]
async fn rejects_finalized_hash_duplicate_bypass_and_tampered_parked_raw_txs() {
    let dir = tempfile::tempdir().unwrap();
    let leader = BftKeypair::generate();
    let mut node = make_test_bp_state(
        &dir,
        BftKeypair::generate(),
        Arc::default(),
        make_runtime(vec![leader.pubkey_bytes()], 1),
    );
    node.votes = Some(Arc::new(parking_lot::Mutex::new(
        DurableVoteGuard::open(
            dir.path().join("votes.json"),
            B256::ZERO,
            node.opts.bft_keypair.pubkey_bytes(),
            None,
        )
        .unwrap(),
    )));
    let engine = Arc::new(MockExecutor::default());
    node.executor = engine.clone();

    let sentinel_tx = sample_raw_tx(7);
    let sentinel_hash = B256::repeat_byte(0x77);
    let initial_activity = 123_456u64;
    let initial_pending = Some(123_000u64);
    let fin_hash = node.runtime.read().finalized_hash;
    {
        let mut rt = node.runtime.write();
        rt.last_view_activity_ms = initial_activity;
        rt.pending_work_since_ms = initial_pending;
        rt.reinjected_txs.push((sentinel_hash, sentinel_tx.clone()));
    }

    // 1. Byzantine leader sends BftSoftBlock with hash == rt.finalized_hash and number = fin + 1.
    let mut forged = sample_block(9, fin_hash, vec![sentinel_tx.clone()]);
    forged.hash = fin_hash;
    let err = node
        .handle_soft_block(soft(&leader, forged))
        .await
        .expect_err("hash == finalized_hash must be rejected");
    assert!(
        err.to_string().contains("finalized hash"),
        "unexpected error: {err}"
    );
    {
        let rt = node.runtime.read();
        assert_eq!(rt.soft_height, 8);
        assert_eq!(rt.soft_hash, fin_hash);
        assert_eq!(rt.last_view_activity_ms, initial_activity);
        assert_eq!(rt.pending_work_since_ms, initial_pending);
        assert_eq!(rt.reinjected_txs.len(), 1);
    }

    // 2. Accept a valid soft block #9, then replay exact duplicate -> Ok(()) without resetting timers.
    let valid9 = sample_block(9, fin_hash, vec![sample_raw_tx(1)]);
    node.handle_soft_block(soft(&leader, valid9.clone()))
        .await
        .unwrap();
    let tip_activity = 200_000u64;
    let tip_pending = Some(200_500u64);
    {
        let mut rt = node.runtime.write();
        rt.last_view_activity_ms = tip_activity;
        rt.pending_work_since_ms = tip_pending;
    }
    node.handle_soft_block(soft(&leader, valid9.clone()))
        .await
        .unwrap();
    {
        let rt = node.runtime.read();
        assert_eq!(rt.last_view_activity_ms, tip_activity);
        assert_eq!(rt.pending_work_since_ms, tip_pending);
    }

    // 3. Replaying rt.soft_hash with incremented number MUST be rejected (no soft_height corruption).
    let mut forged_tip = valid9.clone();
    forged_tip.number = 10;
    assert!(
        node.handle_soft_block(soft(&leader, forged_tip))
            .await
            .is_err()
    );
    assert_eq!(node.runtime.read().soft_height, 9);

    // 4. proposal_before_soft with tampered raw_txs MUST be rejected without evicting reinjected_txs.
    let dir2 = tempfile::tempdir().unwrap();
    let node2 = make_test_bp_state(
        &dir2,
        BftKeypair::generate(),
        Arc::default(),
        make_runtime(vec![leader.pubkey_bytes()], 1),
    );
    let blk9 = sample_block(9, B256::repeat_byte(8), vec![sample_raw_tx(1)]);
    {
        let mut rt = node2.runtime.write();
        rt.inflight_batch_blocks.push(blk9.clone());
        rt.reinjected_txs.push((sentinel_hash, sentinel_tx.clone()));
        rt.pending_work_since_ms = Some(300_000);
        rt.last_view_activity_ms = 299_000;
    }
    let mut tampered = blk9.clone();
    tampered.raw_txs = vec![sentinel_tx];
    assert!(
        node2
            .handle_soft_block(soft(&leader, tampered))
            .await
            .is_err(),
        "tampered raw_txs on parked block must be rejected"
    );
    assert_eq!(node2.runtime.read().reinjected_txs.len(), 1);
    // Legitimate parked block advances soft_height WITHOUT clearing pending_work_since_ms.
    node2.handle_soft_block(soft(&leader, blk9)).await.unwrap();
    assert_eq!(node2.runtime.read().soft_height, 9);
    assert_eq!(node2.runtime.read().pending_work_since_ms, Some(300_000));
    assert_eq!(node2.runtime.read().last_view_activity_ms, 299_000);
}

#[test]
fn batch_budget_anchors_to_compressed_limit_and_reserves_force_slots() {
    use crate::service::producer::{
        MAX_REGULAR_BATCH_RAW_BYTES, MAX_REGULAR_SOFT_BLOCKS_PER_BATCH, MAX_SAFE_BATCH_RAW_BYTES,
    };
    const {
        assert!(MAX_REGULAR_SOFT_BLOCKS_PER_BATCH < ochain_types::MAX_BLOCKS_PER_BATCH);
        assert!(MAX_SAFE_BATCH_RAW_BYTES < ochain_types::MAX_COMPRESSED_BATCH_BYTES);
        assert!(
            MAX_REGULAR_BATCH_RAW_BYTES + ochain_types::MAX_RAW_TX_BYTES + 64 * 1024
                <= MAX_SAFE_BATCH_RAW_BYTES
        );
    }

    // Worst-case incompressible (deterministic pseudo-random) regular blocks up to the regular cap
    // PLUS a max-sized 128 KiB incompressible force block MUST encode cleanly under 2 MiB compressed!
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_bytes = |len: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            out.push((seed >> 33) as u8);
        }
        out
    };
    let mut blocks = Vec::new();
    let mut prev = B256::repeat_byte(1);
    let mut total_est = 0usize;
    let mut height = 1u64;
    while total_est + 128 * 1024 + 512 < MAX_REGULAR_BATCH_RAW_BYTES {
        let raw = next_bytes(128 * 1024);
        let blk = sample_block(height, prev, vec![raw]);
        prev = blk.hash;
        total_est += 256 + 128 * 1024 + 8;
        height += 1;
        blocks.push(blk);
    }
    let force_blk = sample_block(height, prev, vec![next_bytes(ochain_types::MAX_RAW_TX_BYTES)]);
    blocks.push(force_blk);

    let payload = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks,
    };
    let (compressed, _sha) = encode_batch(&payload)
        .expect("regular budget + 128 KiB incompressible force must compress within 2 MiB");
    assert!(compressed.len() <= ochain_types::MAX_COMPRESSED_BATCH_BYTES);
}

#[tokio::test]
async fn per_peer_cooldown_skips_dead_and_404_archive_peers_on_new_txs() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(&dir);
    let healthy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let healthy_url = format!("http://{}", healthy.local_addr().unwrap());
    let archive_only = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let archive_only_url = format!("http://{}", archive_only.local_addr().unwrap());
    let down = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let down_url = format!("http://{}", down.local_addr().unwrap());
    drop(down);

    node.opts.bft_peers = vec![healthy_url.clone(), down_url.clone()];
    node.opts.archive_peers = vec![archive_only_url.clone()];
    let healthy_hits = Arc::new(AtomicUsize::new(0));
    let archive_hits = Arc::new(AtomicUsize::new(0));
    let healthy_task = peer(
        healthy,
        200,
        healthy_hits.clone(),
        Arc::default(),
        Arc::default(),
    )
    .await;
    let archive_task = peer(
        archive_only,
        404,
        archive_hits.clone(),
        Arc::default(),
        Arc::default(),
    )
    .await;

    let tx1 = (B256::repeat_byte(0x11), vec![0xaa, 0xbb]);
    let tx2 = (B256::repeat_byte(0x22), vec![0xcc, 0xdd]);
    gossip_pool_txs_once(&node, vec![tx1.clone()]).await;
    assert_eq!(healthy_hits.load(Ordering::SeqCst), 1);
    assert_eq!(archive_hits.load(Ordering::SeqCst), 1);

    // Round 2 with brand-new tx2: both dead peer and 404 archive-only peer MUST be skipped by per-peer cooldown!
    gossip_pool_txs_once(&node, vec![tx1, tx2]).await;
    assert_eq!(healthy_hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        archive_hits.load(Ordering::SeqCst),
        1,
        "404 archive-only peer must remain in cooldown across new txs"
    );
    {
        let health = node.gossip_peer_health.lock();
        assert!(health.get(&archive_only_url).and_then(|h| h.cooldown_until).is_some());
        assert!(health.get(&down_url).and_then(|h| h.cooldown_until).is_some());
        assert!(health.get(&healthy_url).and_then(|h| h.cooldown_until).is_none());
    }

    // Per-tx HTTP 400 Bad Request (e.g. already-consumed nonce on a healthy BP) must NOT trip
    // per-peer cooldown: a new tx in round 2 must still be sent immediately to that peer.
    let bad_tx_peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_tx_url = format!("http://{}", bad_tx_peer.local_addr().unwrap());
    let bad_tx_hits = Arc::new(AtomicUsize::new(0));
    let bad_tx_task = peer(
        bad_tx_peer,
        400,
        bad_tx_hits.clone(),
        Arc::default(),
        Arc::default(),
    )
    .await;
    node.opts.bft_peers = vec![bad_tx_url.clone()];
    node.opts.archive_peers.clear();
    let bad_tx = (B256::repeat_byte(0x33), vec![0x01, 0x02]);
    let good_tx = (B256::repeat_byte(0x44), vec![0x03, 0x04]);
    gossip_pool_txs_once(&node, vec![bad_tx.clone()]).await;
    assert_eq!(bad_tx_hits.load(Ordering::SeqCst), 1);
    assert!(
        node.gossip_peer_health
            .lock()
            .get(&bad_tx_url)
            .and_then(|h| h.cooldown_until)
            .is_none(),
        "HTTP 400 per-tx rejection must NOT put a healthy peer into cooldown"
    );
    gossip_pool_txs_once(&node, vec![bad_tx, good_tx]).await;
    assert_eq!(
        bad_tx_hits.load(Ordering::SeqCst),
        2,
        "new tx must still reach healthy peer after a prior HTTP 400 tx rejection"
    );

    healthy_task.abort();
    archive_task.abort();
    bad_tx_task.abort();
}

#[tokio::test]
async fn rejected_tier_blob_is_promoted_to_canonical_when_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let node = node(&dir);
    let blk = sample_block(9, B256::repeat_byte(8), vec![sample_raw_tx(0)]);
    let payload = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks: vec![blk],
    };
    let (compressed, sha) = encode_batch(&payload).unwrap();
    let sha_hex = hex::encode(sha);

    // Seed blob in rejected tier (simulating a previously rejected L1 unit).
    node.archive_db.put_rejected(&sha, &compressed).unwrap();
    assert!(node.archive_db.has_rejected(&sha_hex));
    assert!(!node.archive_db.has_canonical(&sha_hex));

    // When later accepted via archived_bytes / batch_payload without inline bytes, it MUST be promoted!
    let got = node.archived_bytes(sha, None).await.unwrap();
    assert_eq!(got, compressed);
    assert!(node.archive_db.has_canonical(&sha_hex));
    assert!(!node.archive_db.has_rejected(&sha_hex));
}

#[test]
fn collect_archive_sources_excludes_self_and_scales_temp_data_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = node(&dir);
    node.opts.self_p2p_url = "http://127.0.0.1:9101".into();
    node.opts.local_p2p_url = "http://127.0.0.1:9100".into();
    node.opts.archive_peers = vec![
        "http://127.0.0.1:9101".into(),
        "http://127.0.0.1:9102".into(),
    ];
    node.opts.bft_peers = vec![
        "http://127.0.0.1:9100".into(),
        "http://127.0.0.1:9103".into(),
    ];
    let sources = node.collect_archive_sources("archive/batch", &"a".repeat(64));
    let keys: Vec<&str> = sources.iter().map(|(k, _)| k.as_str()).collect();
    assert!(!keys.iter().any(|k| k.contains(":9101") || k.contains(":9100")));
    assert!(keys.iter().any(|k| k.contains(":9102")));
    assert!(keys.iter().any(|k| k.contains(":9103")));
    assert_eq!(
        crate::service::blobs::archive_fetch_timeout(crate::archive_db::MAX_ARCHIVE_BYTES),
        Duration::from_secs(10)
    );
    assert_eq!(
        crate::service::blobs::archive_fetch_timeout(crate::archive_db::MAX_TEMP_DATA_PREIMAGE_BYTES),
        Duration::from_secs(45)
    );
}

#[tokio::test]
async fn partial_mci_regression_errors_instead_of_clearing_partial_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let req_count = Arc::new(AtomicUsize::new(0));
    let req_count_c = Arc::clone(&req_count);
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let req_count = Arc::clone(&req_count_c);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let n = req_count.fetch_add(1, Ordering::SeqCst);
                let body = if n == 0 {
                    // Sub-page 1 of MCI 10: a benign governance event with has_more=true.
                    serde_json::json!({
                        "ok": true,
                        "event_order_version": 1,
                        "peasant_data_version": 1,
                        "obyte_now_ts": 1000,
                        "stable_mci": 10,
                        "next_mci": 9,
                        "has_more": true,
                        "partial_mci": 10,
                        "next_after_pos": 1,
                        "batches": [],
                        "forces": [],
                        "gov_events": [{
                            "aa_response_id": 1,
                            "trigger_unit": "U_TRIG_1",
                            "aa_address": "GOV_AA",
                            "execution_order": [0, "U_TRIG_1", "U_TRIG_1"],
                            "mci": 10,
                            "timestamp": 1000,
                            "vars": {}
                        }]
                    })
                } else {
                    // Sub-page 2 (after_pos=1): buggy/lagging bridge returns next_mci=9, has_more=false, items=[].
                    serde_json::json!({
                        "ok": true,
                        "event_order_version": 1,
                        "peasant_data_version": 1,
                        "obyte_now_ts": 1000,
                        "stable_mci": 9,
                        "next_mci": 9,
                        "has_more": false,
                        "batches": [],
                        "forces": [],
                        "gov_events": []
                    })
                };
                let payload = serde_json::to_vec(&body).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(&payload).await;
            });
        }
    });

    let mut st = node(&dir);
    st.opts.bridge_url = format!("http://{addr}");
    st.runtime.write().last_processed_mci = 9;
    // Persist initial checkpoint so sync_from_bridge_once can roll back cleanly on error.
    st.checkpoint_store.save(&st.snapshot()).unwrap();

    let err = st
        .sync_from_bridge_once()
        .await
        .expect_err("partial MCI continuation returning next_mci=9 must fail instead of wiping partial");
    assert!(
        err.to_string().contains("partial MCI continuation regressed"),
        "unexpected error: {err}"
    );
    assert_eq!(req_count.load(Ordering::SeqCst), 2);
    // Governance event persisted partial cursor at MCI 10 on sub-page 1; rollback MUST preserve it (NOT wipe partial to None)!
    let saved_ckpt = st.checkpoint_store.load().unwrap().expect("checkpoint");
    assert_eq!(saved_ckpt.last_processed_mci, 9);
    assert_eq!(saved_ckpt.partial.as_ref().map(|p| p.mci), Some(10));

    server.abort();
}
