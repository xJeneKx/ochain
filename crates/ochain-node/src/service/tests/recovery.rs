use super::*;

fn event(kp: &BftKeypair, blocks: Vec<SoftBlockWire>, unit: &str) -> BridgeBatchEvent {
    event_at_epoch(kp, 1, blocks, unit)
}

fn event_at_epoch(
    kp: &BftKeypair,
    epoch: u64,
    blocks: Vec<SoftBlockWire>,
    unit: &str,
) -> BridgeBatchEvent {
    let from = blocks[0].number;
    let last = blocks.last().unwrap();
    let to = last.number;
    let root = last.state_root;
    let payload = BatchPayload {
        chain_id: 424242,
        epoch,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks,
    };
    let (raw, sha) = encode_batch(&payload).unwrap();
    let tdh = ochain_types::obyte_temp_data_hash_bytes(&raw);
    let digest = batch_vote_digest(424242, epoch, 0, from, to, &sha, root, &tdh);
    BridgeBatchEvent {
        unit: unit.into(),
        mci: 101,
        last_ball_mci: None,
        timestamp: 1794848020,
        authors: vec!["TESTBP".into()],
        manifest: BatchManifest {
            app: BATCH_APP_TAG.into(),
            chain_id: 424242,
            epoch,
            view: 0,
            from_height: from,
            to_height: BatchManifest::compact_to_height(from, to),
            state_root: encode_b64_32(&root.0),
            blob_sha256: encode_b64_32(&sha),
            temp_data_hash: Some(encode_b64_32(&tdh)),
            author_kind: AuthorKind::Bp,
            signers: 1,
            sigs: base64::engine::general_purpose::STANDARD.encode(kp.sign(&digest)),
        },
        blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(raw)),
        blob_source: Some("temp_data".into()),
    }
}

fn state(dir: &tempfile::TempDir, kp: &BftKeypair, engine: Arc<MockExecutor>) -> SharedNodeState {
    let mut node = make_test_bp_state(
        dir,
        BftKeypair::generate(),
        Arc::new(AtomicUsize::new(0)),
        make_runtime(vec![kp.pubkey_bytes()], 1),
    );
    node.executor = engine;
    node.opts.role = NodeRole::Validator;
    node
}

fn seed_queues(node: &SharedNodeState) {
    let mut rt = node.runtime.write();
    for nonce in 0..=2 {
        assert!(
            rt.force_registry
                .admit_force(&sample_raw_tx(nonce), 424242, 10, 101)
                .unwrap()
        );
    }
    let orphan = sample_raw_tx(3);
    rt.reinjected_txs
        .push((alloy_primitives::keccak256(&orphan), orphan));
}

#[tokio::test]
async fn recover_finality_at_every_commit_boundary() {
    let kp = BftKeypair::generate();
    let blocks = vec![
        sample_block(9, B256::repeat_byte(8), vec![sample_raw_tx(0)]),
        sample_block(10, B256::repeat_byte(9), vec![sample_raw_tx(1)]),
    ];
    let batch = event(&kp, blocks, "unit");
    let pos = EventPosition {
        version: 0,
        mci: 101,
        count: 2,
        prefix_hash: B256::repeat_byte(77),
    };
    let baseline = tempfile::tempdir().unwrap();
    let control = state(&baseline, &kp, Default::default());
    seed_queues(&control);
    control.apply_obyte_batch(&batch, &pos).await.unwrap();
    let expected = control.snapshot();
    assert_eq!(expected.reinject, vec![sample_raw_tx(3)]);
    assert_eq!(expected.pending_forces.len(), 1);
    assert_eq!(
        expected.retired_forces,
        (0..=1)
            .map(|n| alloy_primitives::keccak256(sample_raw_tx(n)))
            .collect::<Vec<_>>()
    );
    for boundary in [
        "second import",
        "syncing",
        "lost response",
        "checkpoint failure",
    ] {
        for restart in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let engine = Arc::new(MockExecutor::default());
            let mut node = state(&dir, &kp, engine.clone());
            seed_queues(&node);
            let source = node.snapshot();
            node.checkpoint_store.save(&source).unwrap();
            *engine.finalized.write() = Some(source.finalized_hash);
            let ckpt_dir = dir.path().to_path_buf();
            match boundary {
                "second import" => engine.fail_import_height.store(10, Ordering::Relaxed),
                "syncing" => *engine.fork_fault.lock() = Some(ForkFault::Syncing),
                "lost response" => *engine.fork_fault.lock() = Some(ForkFault::LostResponse),
                _ => *engine.fork_fault.lock() = Some(ForkFault::BlockCheckpoint(ckpt_dir.clone())),
            }
            assert!(
                node.apply_obyte_batch(&batch, &pos).await.is_err(),
                "{boundary}"
            );
            assert_eq!(node.snapshot(), source);
            assert_eq!(node.checkpoint_store.load().unwrap().unwrap(), source);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&ckpt_dir, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            if restart {
                drop(node);
                node = state(&dir, &kp, engine.clone());
            }
            if restart || node.recovering.load(Ordering::Acquire) {
                node.restore_checkpoint().await.unwrap();
            }
            if node.runtime.read().finalized_height == 8 {
                node.apply_obyte_batch(&batch, &pos).await.unwrap();
            }
            assert_eq!(node.snapshot(), expected, "{boundary} restart={restart}");
            assert_eq!(*engine.finalized.read(), Some(expected.finalized_hash));
            assert!(
                node.checkpoint_store
                    .load_record()
                    .unwrap()
                    .unwrap()
                    .transition
                    .is_none()
            );
        }
    }
}

#[tokio::test]
async fn same_mci_prefix_survives_second_batch_retry_and_restart() {
    for (initial_version, upgrade) in [(0, false), (0, true), (1, false)] {
        same_mci_prefix_case(initial_version, upgrade).await;
    }
}

async fn same_mci_prefix_case(initial_version: usize, upgrade: bool) {
    let kp = BftKeypair::generate();
    let previous_signer = BftKeypair::generate();
    let first = event_at_epoch(
        &kp,
        2,
        vec![sample_block(9, B256::repeat_byte(8), vec![sample_filler_tx(0)])],
        "u1",
    );
    let second = event_at_epoch(
        &kp,
        2,
        vec![sample_block(10, B256::repeat_byte(9), vec![sample_filler_tx(1)])],
        "u2",
    );
    let raw = sample_raw_tx(0);
    let force_manifest = serde_json::json!({"app":"ochain.force.v1","chain_id":424242,"sender_eth":"test","tx_hash":"test","raw_tx_b64":base64::engine::general_purpose::STANDARD.encode(raw),"max_priority_fee_wei":"1000000000"});
    let json_event = |b: &BridgeBatchEvent| json!({"unit":b.unit,"mci":101,"timestamp":b.timestamp,"authors":b.authors,"manifest":b.manifest,"blob_base64":b.blob_base64});
    let mut page = json!({"ok":true,"stable_mci":101,"next_mci":101,"gov_events":[{"mci":101,"aa_response_id":1,"timestamp":1,"vars":{"ochain_gov":"v1","event":"update_bp_meta","chain_id":424242,"epoch":2,"active_bp":"TESTBP","fee_recipient":format!("{:#x}",Address::repeat_byte(0xaa)),"cosigners":hex::encode(kp.pubkey_bytes()),"threshold":1,"fee_policy":"min_gwei=2"}}],"forces":[{"mci":101,"timestamp":1,"manifest":force_manifest}],"batches":[json_event(&first),json_event(&second)]});
    page["gov_events"][0]["trigger_unit"] = json!("GOV_TRIGGER");
    page["gov_events"][0]["aa_address"] = json!("GOV");
    page["gov_events"][0]["execution_order"] = json!([1, "GOV_TRIGGER", "GOV"]);
    page["forces"][0]["unit"] = json!("FORCE_UNIT");
    page["forces"][0]["message_index"] = json!(0);
    for batch in page["batches"].as_array_mut().unwrap() {
        batch["message_index"] = json!(0);
    }
    let current_version = Arc::new(std::sync::atomic::AtomicUsize::new(initial_version));
    let server_version = current_version.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut response_id = 1;
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0; 2048];
            let _ = conn.read(&mut buf).await.unwrap();
            page["event_order_version"] = json!(server_version.load(Ordering::Relaxed));
            if initial_version == 1 {
                response_id += 1;
                page["gov_events"][0]["aa_response_id"] = json!(response_id);
            }
            let body = page.to_string();
            let msg = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(msg.as_bytes()).await.unwrap();
        }
    });
    let mut expected = None;
    for failure in [None, Some((9, true)), Some((10, false)), Some((10, true))] {
        current_version.store(initial_version, Ordering::Relaxed);
        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(MockExecutor::default());
        let mut node = state(&dir, &kp, engine.clone());
        node.runtime.write().gov.active_bp.cosigners = vec![previous_signer.pubkey_bytes()];
        node.save_progress(&node.snapshot()).await.unwrap();
        let cert = TimeoutCertificate {
            chain_id: 424242,
            epoch: 1,
            next_view: 1,
            genesis_hash: None,
            signatures: vec![(
                previous_signer.pubkey_bytes(),
                previous_signer.sign(&timeout_digest(424242, 1, 1)),
            )],
        };
        node.handle_timeout_message(serde_json::to_value(cert).unwrap())
            .await
            .unwrap();
        node.opts.bridge_url = url.clone();
        if let Some((height, restart)) = failure {
            engine.fail_import_height.store(height, Ordering::Relaxed);
            assert!(node.sync_from_bridge_once().await.is_err());
            let saved = node.checkpoint_store.load().unwrap().unwrap();
            assert_eq!(saved.finalized_height, height as u64 - 1);
            assert_eq!(saved.partial.as_ref().unwrap().count, height - 7);
            if restart {
                drop(node);
                node = state(&dir, &kp, engine);
                node.opts.bridge_url = url.clone();
                node.restore_checkpoint().await.unwrap();
            }
        }
        if upgrade {
            current_version.store(1, Ordering::Relaxed);
        }
        node.sync_from_bridge_once().await.unwrap();
        let result = node.snapshot();
        assert_eq!(result.last_processed_mci, 101);
        assert_eq!(result.governance.active_bp.fee_policy, "min_gwei=2");
        assert!(result.certified_view.is_none());
        assert_eq!(node.runtime.read().view, 0);
        assert_eq!(result.pending_forces.len(), 1);
        assert!(result.partial.is_none());
        if let Some(ref e) = expected {
            assert_eq!(&result, e);
        } else {
            expected = Some(result);
        }
    }
    server.abort();
}

#[tokio::test]
async fn later_candidate_waits_for_original_bytes_across_archive_peers() {
    let kp = BftKeypair::generate();
    let dir = tempfile::tempdir().unwrap();
    let mut node = state(&dir, &kp, Default::default());
    let mut bad = sample_block(9, B256::repeat_byte(8), vec![sample_filler_tx(0)]);
    bad.fee_recipient = Address::ZERO;
    let mut first = event(&kp, vec![bad], "01");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(first.blob_base64.take().unwrap())
        .unwrap();
    let good = event(
        &kp,
        vec![sample_block(9, B256::repeat_byte(8), vec![sample_filler_tx(1)])],
        "02",
    );
    let json_event = |b: &BridgeBatchEvent| json!({"unit":b.unit,"mci":b.mci,"timestamp":b.timestamp,"authors":b.authors,"manifest":b.manifest,"blob_base64":b.blob_base64});
    let page=json!({"ok":true,"next_mci":101,"stable_mci":101,"batches":[json_event(&first),json_event(&good)]}).to_string();
    let available = Arc::new(AtomicBool::new(false));
    let mut tasks = Vec::new();
    for idx in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        if idx == 0 {
            node.opts.bridge_url = url;
        } else {
            node.opts.archive_peers.push(url);
        }
        let available = available.clone();
        let page = page.clone();
        let bytes = bytes.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut request = [0; 2048];
                let _ = conn.read(&mut request).await.unwrap();
                let (code, body) = match idx {
                    0 => ("200 OK", page.as_bytes()),
                    2 if available.load(Ordering::Acquire) => ("200 OK", bytes.as_slice()),
                    _ => ("404 Not Found", &[][..]),
                };
                conn.write_all(
                    format!(
                        "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                conn.write_all(body).await.unwrap();
            }
        }));
    }
    assert!(node.sync_from_bridge_once().await.is_err());
    assert_eq!(node.runtime.read().last_processed_mci, 100);
    assert_eq!(node.runtime.read().finalized_height, 8);
    available.store(true, Ordering::Release);
    node.sync_from_bridge_once().await.unwrap();
    assert_eq!(node.runtime.read().batch_units[0].unit, "02");
    assert_eq!(node.runtime.read().last_processed_mci, 101);
    let sha = first.manifest.decode_blob_sha256().unwrap();
    assert_eq!(
        node.archive_db.get(&hex::encode(sha)).unwrap().unwrap(),
        bytes
    );
    for task in tasks {
        task.abort();
    }
}

#[tokio::test]
async fn process_exit_between_engine_commit_and_checkpoint() {
    const CHILD: &str = "OCHAIN_TEST_FINALIZATION_CRASH_DIR";
    let kp = BftKeypair::generate();
    let engine = Arc::new(MockExecutor::default());
    if let Some(path) = std::env::var_os(CHILD) {
        let root = std::path::PathBuf::from(path);
        let work = tempfile::tempdir_in(&root).unwrap();
        let mut node = state(&work, &kp, engine.clone());
        node.checkpoint_store = CheckpointStore::new(root.join("ckpt.json"));
        node.archive_db = ArchiveDb::new(root.join("archive")).unwrap();
        seed_queues(&node);
        let batch = event(
            &kp,
            vec![sample_block(
                9,
                B256::repeat_byte(8),
                vec![sample_raw_tx(0)],
            )],
            "unit",
        );
        *engine.fork_fault.lock() = Some(ForkFault::ExitAfterCommit(root.join("engine-head")));
        let pos = EventPosition {
            version: 0,
            mci: 101,
            count: 1,
            prefix_hash: B256::repeat_byte(7),
        };
        node.apply_obyte_batch(&batch, &pos).await.unwrap();
        panic!("child returned past crash boundary");
    }
    let dir = tempfile::tempdir().unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "service::tests::recovery::process_exit_between_engine_commit_and_checkpoint",
        ])
        .env(CHILD, dir.path())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(59));
    let node = state(&dir, &kp, engine.clone());
    let head = std::fs::read(dir.path().join("engine-head")).unwrap();
    *engine.finalized.write() = Some(B256::from_slice(&head));
    let record = node.checkpoint_store.load_record().unwrap().unwrap();
    assert_eq!(record.committed.finalized_height, 8);
    let target = record.transition.unwrap().target;
    assert_eq!(target.finalized_height, 9);
    node.restore_checkpoint().await.unwrap();
    assert_eq!(node.snapshot(), target);
    assert_eq!(node.checkpoint_store.load().unwrap(), Some(target));
    assert!(
        node.checkpoint_store
            .load_record()
            .unwrap()
            .unwrap()
            .transition
            .is_none()
    );
}

#[tokio::test]
async fn leader_and_cosigner_keep_vote_after_reopening_key() {
    let leader = BftKeypair::generate();
    let follower = BftKeypair::generate();
    let raw = sample_raw_tx(0);
    let block = sample_block(9, B256::repeat_byte(8), vec![raw.clone()]);
    let mut alternative = block.clone();
    alternative.hash = B256::repeat_byte(19);
    let proposal = |block: &SoftBlockWire| {
        let batch = event(&leader, vec![block.clone()], "unit");
        let sha = batch.manifest.decode_blob_sha256().unwrap();
        let compressed_blob = base64::engine::general_purpose::STANDARD
            .decode(batch.blob_base64.unwrap())
            .unwrap();
        let temp_data_hash = ochain_types::obyte_temp_data_hash_bytes(&compressed_blob);
        let digest = ochain_types::proposal_digest(
            424242,
            1,
            0,
            9,
            9,
            &sha,
            block.state_root,
            &temp_data_hash,
        );
        BatchProposal {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: 9,
            state_root: block.state_root,
            blob_sha256: sha,
            temp_data_hash,
            compressed_blob,
            proposer: leader.pubkey_bytes(),
            proposer_sig: leader.sign(&digest),
        }
    };
    for (key, producer) in [(&leader, true), (&follower, false)] {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            let rt = make_runtime(vec![leader.pubkey_bytes(), follower.pubkey_bytes()], 1);
            let mut node = make_test_bp_state(&dir, key.clone(), Default::default(), rt);
            let journal = DurableVoteGuard::open(
                dir.path().join("votes.json"),
                B256::ZERO,
                key.pubkey_bytes(),
                None,
            )
            .unwrap();
            node.votes = Some(Arc::new(parking_lot::Mutex::new(journal)));
            node
        };
        {
            let mut node = open();
            if producer {
                node.opts.bridge_url = "http://nonloopback.invalid:8651".to_string();
                node.runtime
                    .write()
                    .unbatched_soft_blocks
                    .push(block.clone());
                // Bridge destination validation fails after the leader has signed and recorded its vote.
                let err = seal_and_publish_batch(&node).await.unwrap_err();
                assert!(
                    err.to_string().contains("bridge URL must use loopback"),
                    "{err:?}"
                );
            } else {
                let vote = node.handle_batch_proposal(proposal(&block)).await.unwrap();
                assert_eq!(vote.signer, key.pubkey_bytes());
                assert_eq!(
                    node.checkpoint_store.load().unwrap().unwrap().reinject,
                    vec![raw.clone()]
                );
                assert!(node.runtime.read().unbatched_soft_blocks.is_empty());
                assert_eq!(
                    node.runtime.read().inflight_batch_blocks,
                    vec![block.clone()]
                );
                let deadline_start = now_ms().saturating_sub(61_000);
                node.runtime.write().inflight_since_ms = Some(deadline_start);
                node.handle_batch_proposal(proposal(&block)).await.unwrap();
                assert_eq!(node.runtime.read().inflight_since_ms, Some(deadline_start));
                let mut stale = proposal(&block);
                stale.view = 7;
                assert!(
                    node.handle_batch_proposal(stale)
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("certified view")
                );
            }
        }
        let mut reopened = open();
        if producer {
            reopened.opts.bridge_url = "http://nonloopback.invalid:8651".to_string();
            reopened
                .runtime
                .write()
                .unbatched_soft_blocks
                .push(block.clone());
            // Re-running the leader on the identical block must pass the durable vote guard
            // idempotently before failing on the same invalid bridge URL.
            let retry_err = seal_and_publish_batch(&reopened).await.unwrap_err();
            assert!(
                retry_err.to_string().contains("bridge URL must use loopback"),
                "{retry_err:?}"
            );
            reopened.runtime.write().unbatched_soft_blocks.clear();
        } else {
            reopened
                .handle_batch_proposal(proposal(&block))
                .await
                .unwrap();
        }
        let err = if producer {
            reopened
                .runtime
                .write()
                .unbatched_soft_blocks
                .push(alternative.clone());
            seal_and_publish_batch(&reopened).await.unwrap_err()
        } else {
            reopened
                .handle_batch_proposal(proposal(&alternative))
                .await
                .unwrap_err()
        };
        assert!(
            matches!(
                err.downcast_ref::<DurableVoteError>(),
                Some(DurableVoteError::Conflict { height: 9, .. })
            ),
            "{err:?}"
        );
    }
}

#[tokio::test]
async fn certified_view_is_restored_after_lost_engine_reply() {
    let author = BftKeypair::generate();
    let dir = tempfile::tempdir().unwrap();
    let engine = Arc::new(MockExecutor::default());
    let node = state(&dir, &author, engine.clone());
    node.save_progress(&node.snapshot()).await.unwrap();
    let cert = TimeoutCertificate {
        chain_id: node.cfg.chain_id,
        epoch: node.runtime.read().gov.epoch,
        next_view: 2,
        genesis_hash: None,
        signatures: vec![(
            author.pubkey_bytes(),
            author.sign(&timeout_digest(
                node.cfg.chain_id,
                node.runtime.read().gov.epoch,
                2,
            )),
        )],
    };
    *engine.fork_fault.lock() = Some(ForkFault::LostResponse);
    assert!(
        node.handle_timeout_message(serde_json::to_value(&cert).unwrap())
            .await
            .is_err()
    );
    assert!(node.recovering.load(Ordering::Acquire));
    drop(node);
    let reopened = state(&dir, &author, engine);
    reopened.restore_checkpoint().await.unwrap();
    assert_eq!(reopened.bft_status().certified_view, Some(cert));
    assert_eq!(reopened.runtime.read().view, 2);
}

#[tokio::test]
async fn recovery_keeps_all_previous_entries_when_resetting_a_large_soft_tail() {
    let dir = tempfile::tempdir().unwrap();
    let kp = BftKeypair::generate();
    let node = state(&dir, &kp, Default::default());
    let raws: Vec<Vec<u8>> = (0..4100u32).map(|n| n.to_be_bytes().to_vec()).collect();
    {
        let mut rt = node.runtime.write();
        let parent = rt.finalized_hash;
        rt.unbatched_soft_blocks
            .push(sample_block(9, parent, raws.clone()));
        SharedNodeState::apply_view_advance(&mut rt, 1);
    }
    node.save_progress(&node.snapshot()).await.unwrap();
    let restarted = state(&dir, &kp, Default::default());
    restarted.restore_checkpoint().await.unwrap();
    assert_eq!(restarted.snapshot().reinject, raws);
}

// Exercise the archive traversal and codecs with one available engine anchor.
// Execution validity is covered by the separate real-Reth import tests.
#[tokio::test]
async fn replay_long_archive_from_one_known_ancestor() {
    let dir = tempfile::tempdir().unwrap();
    let kp = BftKeypair::generate();
    let anchor = B256::repeat_byte(8);
    let engine = Arc::new(MockExecutor {
        archive_anchor: Some(anchor),
        ..Default::default()
    });
    let node = state(&dir, &kp, engine.clone());
    let mut ckpt = node.snapshot();
    let mut parent = anchor;
    for number in 9u64..265 {
        let mut block = sample_block(number, parent, vec![vec![37; 65536]; 4]);
        block.hash = alloy_primitives::keccak256(number.to_le_bytes());
        parent = block.hash;
        ckpt.finalized_height = number;
        ckpt.finalized_hash = block.hash;
        ckpt.finalized_state_root = block.state_root;
        let payload = BatchPayload {
            chain_id: ckpt.chain_id,
            epoch: 1,
            view: 0,
            author_kind: AuthorKind::Bp,
            version: "v1.0.0".into(),
            blocks: vec![block],
        };
        let (bytes, sha) = encode_batch(&payload).unwrap();
        node.archive_db.put(&sha, &bytes).unwrap();
        ckpt.batch_units.push(BatchUnitRange {
            from_height: number,
            to_height: number,
            unit: number.to_string(),
            blob_sha256: Some(sha),
        });
    }
    node.checkpoint_store.save(&ckpt).unwrap();
    node.restore_checkpoint().await.unwrap();
    assert_eq!(node.snapshot(), ckpt);
    assert_eq!(*engine.finalized.read(), Some(parent));
}

#[test]
fn quorum_is_built_from_individually_valid_unique_replies() {
    let keys: Vec<_> = (0..5).map(|_| BftKeypair::generate()).collect();
    let members: Vec<_> = keys.iter().map(BftKeypair::pubkey_bytes).collect();
    let root = B256::repeat_byte(4);
    let tdh = [5u8; 32];
    let digest = batch_vote_digest(42, 1, 0, 1, 2, &[3; 32], root, &tdh);
    let vote = |key: &BftKeypair| ViewVote {
        chain_id: 42,
        epoch: 1,
        view: 0,
        from_height: 1,
        to_height: 2,
        blob_sha256: [3; 32],
        temp_data_hash: tdh,
        state_root: root,
        signer: key.pubkey_bytes(),
        signature: key.sign(&digest),
    };
    let mut votes = vec![vote(&keys[0])];
    let mut bad = vote(&keys[1]);
    bad.signature.clear();
    for reply in [
        bad,
        vote(&keys[0]),
        vote(&BftKeypair::generate()),
        vote(&keys[1]),
        vote(&keys[2]),
    ] {
        collect_vote(&mut votes, reply, &members, &digest);
    }
    assert_eq!(votes.len(), 3);
    ViewCertificate::from_votes(votes, 3, &members).unwrap();
}

#[tokio::test]
async fn follower_requires_and_persists_certificate_on_soft_view_change() {
    let author = BftKeypair::generate();
    let dir = tempfile::tempdir().unwrap();
    let node = state(&dir, &author, Arc::new(MockExecutor::default()));
    node.save_progress(&node.snapshot()).await.unwrap();
    let block = sample_block(9, node.runtime.read().finalized_hash, vec![sample_filler_tx(0)]);
    let digest = soft_block_digest(
        node.cfg.chain_id,
        1,
        1,
        block.number,
        block.hash,
        block.state_root,
    );
    let mut msg = BftSoftBlock {
        chain_id: node.cfg.chain_id,
        epoch: 1,
        view: 1,
        block,
        signer_pubkey: author.pubkey_bytes(),
        signature: author.sign(&digest),
        certified_view: None,
    };
    assert!(node.handle_soft_block(msg.clone()).await.is_err());
    assert_eq!(node.runtime.read().view, 0);
    let cert = TimeoutCertificate {
        chain_id: node.cfg.chain_id,
        epoch: 1,
        next_view: 1,
        genesis_hash: None,
        signatures: vec![(
            author.pubkey_bytes(),
            author.sign(&timeout_digest(node.cfg.chain_id, 1, 1)),
        )],
    };
    msg.certified_view = Some(cert.clone());
    node.handle_soft_block(msg).await.unwrap();
    assert_eq!(node.runtime.read().soft_height, 9);
    assert_eq!(
        node.checkpoint_store
            .load()
            .unwrap()
            .unwrap()
            .certified_view,
        Some(cert)
    );
}

#[tokio::test]
async fn missing_permanent_escape_bytes_are_invalid_even_with_an_archive_copy() {
    let author = BftKeypair::generate();
    let dir = tempfile::tempdir().unwrap();
    let node = state(&dir, &author, Arc::new(MockExecutor::default()));
    let mut batch = event(
        &author,
        vec![sample_block(9, B256::ZERO, vec![sample_filler_tx(0)])],
        "escape",
    );
    batch.manifest.author_kind = AuthorKind::Peasant;
    batch.blob_source = Some("missing".into());
    let digest = batch.manifest.decode_blob_sha256().unwrap();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(batch.blob_base64.take().unwrap())
        .unwrap();
    node.archive_db.put(&digest, &raw).unwrap();
    assert!(matches!(
        node.batch_payload(&batch, digest, None).await.unwrap(),
        BlobOutcome::Invalid
    ));
    assert!(node.runtime.read().sync_issue.is_none());
}

#[tokio::test]
async fn ensure_committed_head_preserves_mid_batch_finality_inside_first_missing_batch() {
    let dir = tempfile::tempdir().unwrap();
    let author = BftKeypair::generate();
    let anchor = B256::repeat_byte(8);
    let blk9 = sample_block(9, anchor, vec![sample_filler_tx(0)]);
    let blk10 = sample_block(10, blk9.hash, vec![sample_filler_tx(1)]);
    let blk11 = sample_block(11, blk10.hash, vec![sample_filler_tx(2)]);

    let engine = Arc::new(MockExecutor {
        archive_anchor: Some(anchor),
        enforce_monotonic_finalized: AtomicBool::new(true),
        ..Default::default()
    });
    *engine.finalized.write() = Some(blk9.hash);
    *engine.head.write() = Some(blk9.hash);
    engine
        .extra_headers
        .write()
        .insert(blk9.hash, (9, blk9.parent_hash));

    let node = state(&dir, &author, Arc::clone(&engine));
    let b1 = event(&author, vec![blk9.clone(), blk10.clone()], "UNIT_B1");
    let b2 = event(&author, vec![blk11.clone()], "UNIT_B2");
    let sha1 = b1.manifest.decode_blob_sha256().unwrap();
    let sha2 = b2.manifest.decode_blob_sha256().unwrap();
    node.archive_db
        .put(
            &sha1,
            &base64::engine::general_purpose::STANDARD
                .decode(b1.blob_base64.unwrap())
                .unwrap(),
        )
        .unwrap();
    node.archive_db
        .put(
            &sha2,
            &base64::engine::general_purpose::STANDARD
                .decode(b2.blob_base64.unwrap())
                .unwrap(),
        )
        .unwrap();

    let mut ckpt = node.snapshot();
    ckpt.finalized_height = 11;
    ckpt.finalized_hash = blk11.hash;
    ckpt.finalized_state_root = blk11.state_root;
    ckpt.batch_units = vec![
        BatchUnitRange {
            from_height: 9,
            to_height: 10,
            unit: "UNIT_B1".to_string(),
            blob_sha256: Some(sha1),
        },
        BatchUnitRange {
            from_height: 11,
            to_height: 11,
            unit: "UNIT_B2".to_string(),
            blob_sha256: Some(sha2),
        },
    ];
    node.save_progress(&ckpt).await.unwrap();
    drop(node);

    let reopened = state(&dir, &author, Arc::clone(&engine));
    reopened.restore_checkpoint().await.unwrap();
    assert_eq!(*engine.finalized.read(), Some(blk11.hash));
    assert_eq!(reopened.runtime.read().finalized_height, 11);
}

#[tokio::test]
async fn force_transient_err_vs_reject_and_bp_rotation_preserves_escape_timer() {
    let kp = BftKeypair::generate();
    let dir = tempfile::tempdir().unwrap();
    let engine = Arc::new(MockExecutor::default());
    let mut node = state(&dir, &kp, Arc::clone(&engine));
    node.save_progress(&node.snapshot()).await.unwrap();

    let raw = sample_raw_tx(0);
    let force_manifest = json!({
        "app": FORCE_APP_TAG,
        "chain_id": 424242,
        "sender_eth": "0x0000000000000000000000000000000000000000",
        "tx_hash": format!("0x{}", "11".repeat(32)),
        "raw_tx_b64": base64::engine::general_purpose::STANDARD.encode(&raw),
        "max_priority_fee_wei": "1000000000"
    });
    let page = json!({
        "ok": true,
        "event_order_version": 1,
        "stable_mci": 102,
        "next_mci": 102,
        "forces": [{
            "unit": "FORCE_U1",
            "message_index": 0,
            "mci": 101,
            "timestamp": 1_794_848_010,
            "manifest": force_manifest
        }],
        "gov_events": [{
            "aa_response_id": 1,
            "trigger_unit": "ROTATE_TRIG",
            "aa_address": "TESTAA",
            "execution_order": [1, "ROTATE_TRIG", "TESTAA"],
            "mci": 102,
            "timestamp": 1_794_849_999,
            "vars": {
                "ochain_gov": "v1",
                "event": "activate",
                "chain_id": 424242,
                "epoch": 2,
                "active_bp": "NEXTBP",
                "fee_recipient": format!("{:#x}", Address::repeat_byte(0xbb)),
                "threshold": 1,
                "cosigners": kp.pubkey_hex(),
                "fee_policy": "min_gwei=1"
            }
        }],
        "batches": []
    })
    .to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    node.opts.bridge_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 2048];
            let _ = conn.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len()
            );
            let _ = conn.write_all(resp.as_bytes()).await;
        }
    });

    // Transient DB error MUST NOT advance `last_processed_mci` past the force event.
    *engine.force_sender_fault.lock() = Some(Err("transient MDBX snapshot error".into()));
    assert!(node.sync_from_bridge_once().await.is_err());
    assert_eq!(node.runtime.read().last_processed_mci, 100);
    assert!(node.runtime.read().partial.is_none());

    // Retry succeeds: force is admitted at MCI 101 AND BP rotation at MCI 102 does NOT advance
    // `last_valid_bp_obyte_ts` while pending forces are waiting.
    node.runtime.write().last_valid_bp_obyte_ts = 1_794_848_005;
    node.sync_from_bridge_once().await.unwrap();
    assert_eq!(node.runtime.read().last_processed_mci, 102);
    assert_eq!(node.runtime.read().force_registry.len(), 1);
    assert_eq!(node.runtime.read().last_valid_bp_obyte_ts, 1_794_848_005);

    server.abort();
}

#[tokio::test]
async fn unauthenticated_batch_never_halts_version_and_contradictory_temp_hash_is_ignored() {
    let kp = BftKeypair::generate();
    let fake_kp = BftKeypair::generate();
    let dir = tempfile::tempdir().unwrap();
    let node = state(&dir, &kp, Default::default());
    node.runtime.write().version_supported = false;

    let pos = EventPosition {
        version: 1,
        mci: 101,
        count: 1,
        prefix_hash: B256::repeat_byte(1),
    };

    // Forged/unauthenticated batch while `version_supported == false` MUST be IgnoredInvalid.
    let mut forged = event(
        &fake_kp,
        vec![sample_block(9, B256::repeat_byte(8), vec![sample_filler_tx(0)])],
        "FAKE",
    );
    forged.authors = vec!["IMPOSTOR".into()];
    assert_eq!(
        node.apply_obyte_batch(&forged, &pos).await.unwrap(),
        BatchApplyOutcome::IgnoredInvalid
    );

    // Authentic active-BP batch while `version_supported == false` returns HaltVersion.
    let authentic = event(
        &kp,
        vec![sample_block(9, B256::repeat_byte(8), vec![sample_filler_tx(1)])],
        "REAL",
    );
    assert_eq!(
        node.apply_obyte_batch(&authentic, &pos).await.unwrap(),
        BatchApplyOutcome::HaltVersion
    );

    // Contradictory `temp_data_hash` signed by BP is deterministically IgnoredInvalid.
    node.runtime.write().version_supported = true;
    let blk9 = sample_block(9, B256::repeat_byte(8), vec![sample_filler_tx(2)]);
    let payload = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks: vec![blk9.clone()],
    };
    let (raw, sha) = encode_batch(&payload).unwrap();
    let wrong_tdh = [0x99u8; 32];
    let dig = ochain_types::batch_vote_digest(
        424242,
        1,
        0,
        9,
        9,
        &sha,
        blk9.state_root,
        &wrong_tdh,
    );
    let contradictory = BridgeBatchEvent {
        unit: "BAD_TDH".into(),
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
            temp_data_hash: Some(encode_b64_32(&wrong_tdh)),
            author_kind: AuthorKind::Bp,
            signers: 1,
            sigs: base64::engine::general_purpose::STANDARD.encode(kp.sign(&dig)),
        },
        blob_base64: Some(base64::engine::general_purpose::STANDARD.encode(&raw)),
        blob_source: Some("temp_data".into()),
    };
    assert_eq!(
        node.apply_obyte_batch(&contradictory, &pos).await.unwrap(),
        BatchApplyOutcome::IgnoredInvalid
    );
}

#[tokio::test]
async fn pending_finalization_handles_mid_batch_monotonic_finality_and_validates_checkpoint() {
    let kp = BftKeypair::generate();
    let dir = tempfile::tempdir().unwrap();
    let anchor = B256::repeat_byte(8);
    let blk9 = sample_block(9, anchor, vec![sample_filler_tx(0)]);
    let blk10 = sample_block(10, blk9.hash, vec![sample_filler_tx(1)]);

    let engine = Arc::new(MockExecutor {
        archive_anchor: Some(anchor),
        enforce_monotonic_finalized: AtomicBool::new(true),
        ..Default::default()
    });
    *engine.finalized.write() = Some(blk9.hash);
    *engine.head.write() = Some(blk9.hash);
    engine
        .extra_headers
        .write()
        .insert(blk9.hash, (9, blk9.parent_hash));

    let node = state(&dir, &kp, Arc::clone(&engine));
    let batch = event(&kp, vec![blk9.clone(), blk10.clone()], "UNIT_INTENT");
    let sha = batch.manifest.decode_blob_sha256().unwrap();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(batch.blob_base64.unwrap())
        .unwrap();
    node.archive_db.put(&sha, &raw).unwrap();

    let source = node.snapshot();
    let mut target = source.clone();
    target.finalized_height = 10;
    target.finalized_hash = blk10.hash;
    target.finalized_state_root = blk10.state_root;
    target.batch_units.push(BatchUnitRange {
        from_height: 9,
        to_height: 10,
        unit: "UNIT_INTENT".into(),
        blob_sha256: Some(sha),
    });

    // Tampered checkpoint target fails before touching Reth forkchoice.
    let mut tampered = target.clone();
    tampered.batch_units[0].from_height = 11;
    node.checkpoint_store
        .prepare(
            source.clone(),
            PendingFinalization {
                target: tampered,
                blob_sha256: sha,
            },
        )
        .unwrap();
    assert!(node.restore_checkpoint().await.is_err());
    assert_eq!(*engine.finalized.read(), Some(blk9.hash));

    // Disconnected `blk9` ancestor or `verify_checkpoint_header(&old)` failure rejects recovery!
    engine
        .extra_headers
        .write()
        .insert(blk9.hash, (9, B256::repeat_byte(0xfe)));
    node.checkpoint_store
        .prepare(
            source.clone(),
            PendingFinalization {
                target: target.clone(),
                blob_sha256: sha,
            },
        )
        .unwrap();
    assert!(node.restore_checkpoint().await.is_err());
    engine
        .extra_headers
        .write()
        .insert(blk9.hash, (9, blk9.parent_hash));

    *engine.fail_verify_checkpoint_hash.lock() = Some(source.finalized_hash);
    assert!(node.restore_checkpoint().await.is_err());
    *engine.fail_verify_checkpoint_hash.lock() = None;

    // Valid intent with Reth already at mid-batch `blk9` recovers cleanly to `blk10`
    // without attempting to regress Reth finality back to `anchor` (`blk8`).
    node.checkpoint_store
        .prepare(
            source,
            PendingFinalization {
                target: target.clone(),
                blob_sha256: sha,
            },
        )
        .unwrap();
    node.restore_checkpoint().await.unwrap();
    assert_eq!(*engine.finalized.read(), Some(blk10.hash));
    assert_eq!(node.runtime.read().finalized_height, 10);
}

#[tokio::test]
async fn live_and_cold_nodes_deterministically_reject_noncanonical_temp_data_after_purge() {
    let kp = BftKeypair::generate();
    let live_dir = tempfile::tempdir().unwrap();
    let cold_dir = tempfile::tempdir().unwrap();

    // Active BP commits to `temp_data_hash = SHA256('{"evil":1}')` and an unresolvable `blob_sha256`.
    let raw_td_preimage = br#"{"evil":1}"#;
    let td_hash: [u8; 32] = Sha256::digest(raw_td_preimage).into();
    let td_hex = hex::encode(td_hash);
    let unknown_blob_sha = [0xddu8; 32];
    let state_root = B256::repeat_byte(0xab);
    let vote_dig = ochain_types::batch_vote_digest(
        424242,
        1,
        0,
        9,
        9,
        &unknown_blob_sha,
        state_root,
        &td_hash,
    );
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(kp.sign(&vote_dig));

    // Mock local bridge for `live_node`: serves `/blob/<td_hex>` (pre-purge cached `temp_data` preimage),
    // returns 404 for `unknown_blob_sha`.
    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_bridge_url = format!("http://{}", bridge_listener.local_addr().unwrap());
    let expected_blob_route = format!("GET /blob/{td_hex} ");
    let bridge_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = bridge_listener.accept().await else {
                break;
            };
            let route = expected_blob_route.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with(&route) {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        raw_td_preimage.len(),
                        std::str::from_utf8(raw_td_preimage).unwrap()
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut live_node = state(&live_dir, &kp, Arc::new(MockExecutor::default()));
    live_node.opts.bridge_url = live_bridge_url;
    live_node.recovering.store(false, Ordering::Release);

    let pos = EventPosition {
        version: 1,
        mci: 105,
        count: 1,
        prefix_hash: B256::repeat_byte(0x55),
    };

    // Unauthenticated impostor with `temp_data_invalid` is rejected before touching `ArchiveDb`!
    let mut impostor_ev = BridgeBatchEvent {
        unit: "U_IMPOSTOR_TD".into(),
        mci: 105,
        last_ball_mci: None,
        timestamp: 1_794_848_050,
        authors: vec!["IMPOSTOR".into()],
        manifest: BatchManifest {
            app: BATCH_APP_TAG.into(),
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 9,
            to_height: None,
            state_root: encode_b64_32(&state_root.0),
            blob_sha256: encode_b64_32(&unknown_blob_sha),
            temp_data_hash: Some(encode_b64_32(&td_hash)),
            author_kind: AuthorKind::Bp,
            signers: 1,
            sigs: sig_b64.clone(),
        },
        blob_base64: None,
        blob_source: Some("temp_data_invalid".into()),
    };
    assert_eq!(
        live_node.apply_obyte_batch(&impostor_ev, &pos).await.unwrap(),
        BatchApplyOutcome::IgnoredInvalid
    );
    assert_eq!(live_node.archive_db.get_temp_data(&td_hex).unwrap(), None);

    // Authentic active-BP event with valid `ViewCertificate`: live node classifies as `IgnoredInvalid`
    // AND archives the `temp_data_hash` preimage for future cold followers!
    impostor_ev.unit = "U_BP_MALFORMED_TD".into();
    impostor_ev.authors = vec!["TESTBP".into()];
    let live_ev = impostor_ev;
    assert_eq!(
        live_node.apply_obyte_batch(&live_ev, &pos).await.unwrap(),
        BatchApplyOutcome::IgnoredInvalid
    );
    assert!(live_node.runtime.read().sync_issue.is_none());
    assert_eq!(
        live_node
            .archive_db
            .get_temp_data(&td_hex)
            .unwrap()
            .as_deref(),
        Some(raw_td_preimage.as_slice())
    );

    // Serve `live_node`'s P2P `/archive/*` HTTP server so a cold follower syncing 24h later
    // (after Obyte `purgeTempData` deleted `tp.data`, leaving `blob_source = "missing"` and 404 on
    // its own local bridge) resolves `/archive/temp_data/<td_hex>` and deterministically rejects!
    let live_arc = Arc::new(live_node);
    let p2p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_p2p_url = format!("http://{}", p2p_listener.local_addr().unwrap());
    let (p2p_stop_tx, p2p_stop_rx) = tokio::sync::watch::channel(false);
    let p2p_srv = tokio::spawn(crate::p2p_http::run_p2p_server(
        p2p_listener,
        Arc::clone(&live_arc),
        p2p_stop_rx,
    ));

    let cold_bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cold_bridge_url = format!("http://{}", cold_bridge_listener.local_addr().unwrap());
    let cold_bridge_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = cold_bridge_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            });
        }
    });

    let mut cold_node = state(&cold_dir, &kp, Arc::new(MockExecutor::default()));
    cold_node.opts.bridge_url = cold_bridge_url;
    cold_node.opts.archive_peers = vec![live_p2p_url];
    cold_node.recovering.store(false, Ordering::Release);

    let mut cold_ev = live_ev;
    cold_ev.blob_source = Some("missing".into());
    assert_eq!(
        cold_node.apply_obyte_batch(&cold_ev, &pos).await.unwrap(),
        BatchApplyOutcome::IgnoredInvalid
    );
    assert!(cold_node.runtime.read().sync_issue.is_none());
    assert_eq!(
        cold_node
            .archive_db
            .get_temp_data(&td_hex)
            .unwrap()
            .as_deref(),
        Some(raw_td_preimage.as_slice())
    );

    let _ = p2p_stop_tx.send(true);
    let _ = p2p_srv.await;
    bridge_srv.abort();
    cold_bridge_srv.abort();
}

#[tokio::test]
async fn omitted_peasant_batch_missing_from_local_bridge_retries_instead_of_skipping() {
    let dir = tempfile::tempdir().unwrap();
    let kp = BftKeypair::generate();
    let engine = Arc::new(MockExecutor::default());

    let bridge_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_url = format!("http://{}", bridge_listener.local_addr().unwrap());
    let bridge_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = bridge_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            });
        }
    });

    let mut node = state(&dir, &kp, engine);
    node.opts.bridge_url = bridge_url;
    node.recovering.store(false, Ordering::Release);
    let parent_hash = node.runtime.read().finalized_hash;
    let next_height = node.runtime.read().finalized_height + 1;
    {
        let mut rt = node.runtime.write();
        rt.last_valid_bp_obyte_ts = 1_000;
        assert!(
            rt.force_registry
                .admit_force(&sample_raw_tx(0), 424242, 1_000, 10)
                .unwrap()
        );
    }

    let b1 = sample_block(next_height, parent_hash, vec![sample_raw_tx(0)]);
    let payload = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Peasant,
        version: "v1.0.0".into(),
        blocks: vec![b1.clone()],
    };
    let (_raw, sha) = encode_batch(&payload).unwrap();
    let ev = BridgeBatchEvent {
        unit: "PEASANT_OMITTED_404".into(),
        mci: 105,
        last_ball_mci: None,
        timestamp: 2_000,
        authors: vec!["ANY_PEASANT".into()],
        manifest: BatchManifest {
            app: BATCH_APP_TAG.into(),
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: next_height,
            to_height: None,
            state_root: encode_b64_32(&b1.state_root.0),
            blob_sha256: encode_b64_32(&sha),
            temp_data_hash: None,
            author_kind: AuthorKind::Peasant,
            signers: 0,
            sigs: String::new(),
        },
        blob_base64: None,
        blob_source: Some("omitted".into()),
    };
    let pos = EventPosition {
        version: 1,
        mci: 105,
        count: 1,
        prefix_hash: B256::ZERO,
    };

    let err = node.apply_obyte_batch(&ev, &pos).await.unwrap_err();
    assert!(
        err.to_string().contains("omitted peasant blob"),
        "expected retryable error on missing omitted peasant blob, got: {err}"
    );
    bridge_srv.abort();
}

#[tokio::test]
async fn leader_restart_with_uncommitted_decision_and_timeout_vote_sets_signing_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let kp = BftKeypair::generate();
    let pk = kp.pubkey_bytes();
    let engine = Arc::new(MockExecutor::default());
    let mut node = make_test_bp_state(
        &dir,
        kp,
        Arc::new(AtomicUsize::new(0)),
        make_runtime(vec![pk], 1),
    );
    node.executor = engine;
    node.votes = Some(Arc::new(parking_lot::Mutex::new(
        ochain_types::quorum::DurableVoteGuard::open(
            dir.path().join("votes.json"),
            B256::ZERO,
            pk,
            None,
        )
        .expect("open votes"),
    )));

    let parent_hash = node.runtime.read().finalized_hash;
    let next_height = node.runtime.read().finalized_height + 1;
    let b1 = sample_block(next_height, parent_hash, vec![sample_raw_tx(0)]);
    let payload = BatchPayload {
        chain_id: 424242,
        epoch: 1,
        view: 0,
        author_kind: AuthorKind::Bp,
        version: "v1.0.0".into(),
        blocks: vec![b1.clone()],
    };
    let (raw, sha) = encode_batch(&payload).unwrap();
    node.archive_db.put(&sha, &raw).unwrap();
    {
        let mut guard = node.votes.as_ref().unwrap().lock();
        guard
            .record_vote(VoteDecision {
                chain_id: 424242,
                epoch: 1,
                view: 0,
                from_height: next_height,
                to_height: next_height,
                blob_sha256: sha,
                temp_data_hash: ochain_types::obyte_temp_data_hash_bytes(&raw),
                state_root: b1.state_root,
                blocks: vec![(next_height, b1.hash)],
            })
            .unwrap();
        guard.record_timeout_vote(1, 1).unwrap();
    }

    let ckpt = node.snapshot();
    node.checkpoint_store.save(&ckpt).unwrap();
    node.restore_checkpoint().await.unwrap();

    let rt = node.runtime.read();
    assert!(
        rt.signing_conflict,
        "leader must mark signing_conflict=true when view 0 already has a durable timeout vote for view 1"
    );
    assert!(rt.unbatched_soft_blocks.is_empty());
}
