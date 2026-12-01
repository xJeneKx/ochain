use super::batch_validation::encode_largest_fitting_batch_prefix;
use super::*;

// Anchor regular block count and byte budgets to `MAX_BLOCKS_PER_BATCH` (256) and
// `MAX_COMPRESSED_BATCH_BYTES` (2 MiB) minus framing headroom so incompressible calldata can
// never cause `encode_largest_fitting_batch_prefix` to truncate off tail L1 force blocks.
pub(super) const MAX_REGULAR_SOFT_BLOCKS_PER_BATCH: usize = 240;
const BATCH_RAW_RESERVE_FOR_FORCES_BYTES: usize = MAX_RAW_TX_BYTES + 64 * 1024;
const ZSTD_AND_PAYLOAD_FRAMING_HEADROOM_BYTES: usize = 16 * 1024;
pub(super) const MAX_SAFE_BATCH_RAW_BYTES: usize =
    ochain_types::MAX_COMPRESSED_BATCH_BYTES - ZSTD_AND_PAYLOAD_FRAMING_HEADROOM_BYTES;
pub(super) const MAX_REGULAR_BATCH_RAW_BYTES: usize =
    MAX_SAFE_BATCH_RAW_BYTES - BATCH_RAW_RESERVE_FOR_FORCES_BYTES;
const P2P_VOTE_RESPONSE_MAX_BYTES: usize = 16 * 1024;

const SOFT_BLOCK_BINCODE_OVERHEAD_BYTES: usize = 256;

struct PublishingQuorumGuard<'a> {
    st: &'a SharedNodeState,
}

impl<'a> PublishingQuorumGuard<'a> {
    fn activate_if_current(
        st: &'a SharedNodeState,
        epoch: u64,
        view: u64,
        from_height: u64,
    ) -> Option<Self> {
        let mut rt = st.runtime.write();
        if rt.gov.epoch != epoch || rt.view != view || rt.finalized_height + 1 != from_height {
            return None;
        }
        rt.publishing_quorum_since_ms = Some(now_ms());
        Some(Self { st })
    }
}

impl Drop for PublishingQuorumGuard<'_> {
    fn drop(&mut self) {
        self.st.runtime.write().publishing_quorum_since_ms = None;
    }
}

fn unbatched_raw_tx_bytes(blocks: &[SoftBlockWire]) -> usize {
    blocks
        .iter()
        .map(|b| {
            SOFT_BLOCK_BINCODE_OVERHEAD_BYTES.saturating_add(
                b.raw_txs
                    .iter()
                    .map(|tx| tx.len().saturating_add(8))
                    .sum::<usize>(),
            )
        })
        .sum()
}

fn has_unsatisfied_pending_forces(
    blocks: &[SoftBlockWire],
    pending: &[PendingForce],
    censor_sender: Option<Address>,
) -> bool {
    if pending.is_empty() {
        return false;
    }
    let (included, sender_nonces) = SharedNodeState::collect_included_txs(blocks);
    let satisfied = SharedNodeState::satisfied_force_hashes(&included, &sender_nonces, pending);
    pending
        .iter()
        .any(|f| Some(f.sender) != censor_sender && !satisfied.contains(&f.tx_hash))
}

pub(super) async fn bp_produce_tick(st: &SharedNodeState) -> eyre::Result<()> {
    let my_pk = st.opts.bft_keypair.pubkey_bytes();
    let (
        is_leader,
        version_supported,
        halted,
        signing_conflict,
        stale_soft_chain,
        unbatched_len,
        unbatched_bytes,
        has_force_work,
        soft_hash,
        fee_recipient,
        active_ver,
        epoch,
        view,
        pending_forces,
        reinjected_raw,
    ) = {
        let rt = st.runtime.read();
        let leader = leader_for_view(rt.view, &rt.gov.active_bp.cosigners);
        let pending = rt.force_registry.pending_sorted();
        let force_needed = has_unsatisfied_pending_forces(
            &rt.unbatched_soft_blocks,
            &pending,
            st.opts.censor_sender,
        );
        (
            leader == Some(my_pk),
            rt.version_supported,
            rt.gov.origin_mismatched || rt.gov.invalid_active_bp,
            rt.signing_conflict,
            rt.stale_soft_chain,
            rt.unbatched_soft_blocks.len(),
            unbatched_raw_tx_bytes(&rt.unbatched_soft_blocks),
            force_needed,
            rt.soft_hash,
            rt.gov.active_bp.fee_recipient,
            rt.gov.active_version.clone(),
            rt.gov.epoch,
            rt.view,
            pending,
            rt.reinjected_txs
                .iter()
                .map(|(_, r)| r.clone())
                .collect::<Vec<_>>(),
        )
    };

    // Reserve soft block slots and compressed-safe byte headroom for urgent L1 forces.
    let regular_budget_full = !has_force_work
        && (unbatched_len >= MAX_REGULAR_SOFT_BLOCKS_PER_BATCH
            || unbatched_bytes >= MAX_REGULAR_BATCH_RAW_BYTES);

    if !is_leader
        || !version_supported
        || halted
        || signing_conflict
        || stale_soft_chain
        || unbatched_len >= ochain_types::MAX_BLOCKS_PER_BATCH
        || regular_budget_full
    {
        return Ok(());
    }

    {
        let _exec_guard = st.execution_guard().await?;
        let (cur_soft, cur_soft_height, cur_fin, cur_view, cur_epoch, blocked) = {
            let rt = st.runtime.read();
            (
                rt.soft_hash,
                rt.soft_height,
                rt.finalized_hash,
                rt.view,
                rt.gov.epoch,
                rt.gov.origin_mismatched
                    || rt.gov.invalid_active_bp
                    || rt.signing_conflict
                    || rt.stale_soft_chain
                    || rt.unbatched_soft_blocks.len() >= ochain_types::MAX_BLOCKS_PER_BATCH,
            )
        };
        if blocked || cur_view != view || cur_epoch != epoch || cur_soft != soft_hash {
            return Ok(());
        }
        if st.votes.is_some() {
            st.with_vote_guard(|g| g.can_sign_height(cur_epoch, cur_view, cur_soft_height + 1))?;
        }
        let min_prio = st.runtime.read().force_registry.min_priority_fee_wei();
        let include_mempool = !has_force_work
            || (unbatched_len < MAX_REGULAR_SOFT_BLOCKS_PER_BATCH
                && unbatched_bytes < MAX_REGULAR_BATCH_RAW_BYTES);
        let max_raw_tx_bytes = MAX_SAFE_BATCH_RAW_BYTES.saturating_sub(unbatched_bytes);
        let reinjected_slice: &[Vec<u8>] = if include_mempool { &reinjected_raw } else { &[] };
        if let Some(wire) = st
            .executor
            .build_next_soft_block(
                cur_soft,
                fee_recipient,
                &active_ver,
                &pending_forces,
                min_prio,
                reinjected_slice,
                st.opts.censor_sender,
                include_mempool,
                max_raw_tx_bytes,
            )
            .await?
        {
            let now = now_ms();
            let dig = soft_block_digest(
                st.cfg.chain_id,
                cur_epoch,
                cur_view,
                wire.number,
                wire.hash,
                wire.state_root,
            );
            st.stage_recovery_txs(&wire.raw_txs).await?;
            if st.votes.is_some() {
                let (num, h, sr) = (wire.number, wire.hash, wire.state_root);
                st.with_vote_guard_blocking(move |g| {
                    g.record_soft_block(cur_epoch, cur_view, num, h, sr)
                })
                .await?;
            }
            st.set_soft_head(wire.hash, cur_fin).await?;
            let msg = BftSoftBlock {
                chain_id: st.cfg.chain_id,
                epoch: cur_epoch,
                view: cur_view,
                certified_view: st.runtime.read().certified_view.clone(),
                block: wire.clone(),
                signer_pubkey: my_pk,
                signature: st.opts.bft_keypair.sign(&dig),
            };
            {
                let mut rt = st.runtime.write();
                SharedNodeState::remove_soft_inclusions(&mut rt, &wire.raw_txs);
                rt.soft_height = wire.number;
                rt.soft_hash = wire.hash;
                rt.soft_state_root = wire.state_root;
                rt.last_view_activity_ms = now;
                rt.pending_work_since_ms = None;
                if rt.unbatched_soft_blocks.is_empty() {
                    rt.unbatched_since_ms = Some(now);
                }
                rt.unbatched_soft_blocks.push(wire);
            }

            let peers: Vec<String> = st
                .opts
                .bft_peers
                .iter()
                .chain(st.opts.follower_peers.iter())
                .filter(|peer| !st.is_self_peer_url(peer))
                .cloned()
                .collect();
            for peer in peers {
                let url = format!("{}/bft/soft_block", peer.trim_end_matches('/'));
                let http = st.http.clone();
                let msg = msg.clone();
                tokio::spawn(async move {
                    let _ = http
                        .post(&url)
                        .timeout(Duration::from_millis(600))
                        .json(&msg)
                        .send()
                        .await;
                });
            }
        }
    }

    Ok(())
}

pub(super) async fn bp_batch_seal_tick(st: &SharedNodeState) -> eyre::Result<()> {
    let my_pk = st.opts.bft_keypair.pubkey_bytes();
    let should_flush = {
        let rt = st.runtime.read();
        rt.version_supported
            && !rt.gov.origin_mismatched
            && !rt.gov.invalid_active_bp
            && !rt.signing_conflict
            && !rt.stale_soft_chain
            && leader_for_view(rt.view, &rt.gov.active_bp.cosigners) == Some(my_pk)
            && rt
                .unbatched_soft_blocks
                .first()
                .is_some_and(|b| b.number == rt.finalized_height + 1)
            && (rt.unbatched_soft_blocks.len() >= 16
                || unbatched_raw_tx_bytes(&rt.unbatched_soft_blocks)
                    >= MAX_REGULAR_BATCH_RAW_BYTES / 2
                || rt
                    .unbatched_since_ms
                    .is_some_and(|t0| now_ms().saturating_sub(t0) >= st.cfg.batch_interval_ms))
    };

    if should_flush {
        seal_and_publish_batch(st).await?;
    }

    Ok(())
}

pub(super) fn collect_vote(
    votes: &mut Vec<ViewVote>,
    vote: ViewVote,
    authorized: &[[u8; 32]],
    digest: &[u8; 32],
) {
    let expected = &votes[0];
    if vote.chain_id == expected.chain_id
        && vote.epoch == expected.epoch
        && vote.view == expected.view
        && vote.from_height == expected.from_height
        && vote.to_height == expected.to_height
        && vote.blob_sha256 == expected.blob_sha256
        && vote.temp_data_hash == expected.temp_data_hash
        && vote.state_root == expected.state_root
        && authorized.contains(&vote.signer)
        && !votes.iter().any(|v| v.signer == vote.signer)
        && verify_sig(&vote.signer, digest, &vote.signature).is_ok()
    {
        votes.push(vote);
    }
}

pub(super) async fn seal_and_publish_batch(st: &SharedNodeState) -> eyre::Result<()> {
    let _batch_guard = st.batch_lock.lock().await;
    let _ = st.sync_from_bridge_once().await;
    let my_pk = st.opts.bft_keypair.pubkey_bytes();

    // If `sync_from_bridge_once` admitted a new mandatory force not yet in
    // `unbatched_soft_blocks`, synchronously build one soft block before sealing the batch!
    let needs_urgent_force_block = {
        let rt = st.runtime.read();
        let bp_check_mci = rt.last_processed_mci.max(0) as u64 + 1;
        let mandatory = rt.force_registry.pending_before_mci(bp_check_mci);
        leader_for_view(rt.view, &rt.gov.active_bp.cosigners) == Some(my_pk)
            && !rt.unbatched_soft_blocks.is_empty()
            && has_unsatisfied_pending_forces(
                &rt.unbatched_soft_blocks,
                &mandatory,
                st.opts.censor_sender,
            )
    };
    if needs_urgent_force_block {
        let _ = bp_produce_tick(st).await;
    }

    let (mut blocks, epoch, view, gov, mci_at_last_soft_block) = {
        let rt = st.runtime.read();
        if rt.gov.origin_mismatched || rt.gov.invalid_active_bp || !rt.version_supported {
            return Ok(());
        }
        let contiguous = rt
            .unbatched_soft_blocks
            .first()
            .is_some_and(|b| b.number == rt.finalized_height + 1);
        if !contiguous || leader_for_view(rt.view, &rt.gov.active_bp.cosigners) != Some(my_pk) {
            return Ok(());
        }
        (
            rt.unbatched_soft_blocks.clone(),
            rt.gov.epoch,
            rt.view,
            rt.gov.clone(),
            rt.last_processed_mci.max(0) as u64 + 1,
        )
    };

    // If an uncommitted batch decision already exists in `DurableVoteGuard`
    // for `(epoch, view, from_height)` and its blocks match our prefix, pin `blocks` to
    // `from_height..=prev.to_height` for idempotent retry without widening `to_height`!
    let initial_from = blocks.first().unwrap().number;
    let mut pinned_prior_decision = false;
    if let Some(ref votes) = st.votes
        && let Some(prev) = votes
            .lock()
            .uncommitted_decision_for(epoch, view, initial_from)
    {
        let prefix_matches = blocks.len() >= prev.blocks.len()
            && blocks
                .iter()
                .zip(prev.blocks.iter())
                .all(|(b, &(h, hash))| b.number == h && b.hash == hash);
        if prefix_matches {
            blocks.truncate(prev.blocks.len());
            pinned_prior_decision = true;
        }
    }

    let (blocks, compressed, blob_sha256) = encode_largest_fitting_batch_prefix(
        st.cfg.chain_id,
        epoch,
        view,
        &gov.active_version,
        blocks,
    )?;

    let temp_data_hash_bytes = ochain_types::obyte_temp_data_hash_bytes(&compressed);
    let from_height = blocks.first().unwrap().number;
    let to_height = blocks.last().unwrap().number;
    let state_root = blocks.last().unwrap().state_root;
    let block_pairs: Vec<(u64, B256)> = blocks.iter().map(|b| (b.number, b.hash)).collect();

    {
        let _exec = st.execution_guard().await?;
        let (fin_hash, pending, bp_check_mci, obyte_now_ts, min_prio) = {
            let rt = st.runtime.read();
            if rt.view != view || rt.gov.epoch != epoch || rt.finalized_height + 1 != from_height {
                return Ok(());
            }
            (
                rt.finalized_hash,
                rt.force_registry.pending_sorted(),
                rt.last_processed_mci.max(0) as u64 + 1,
                rt.obyte_now_ts,
                rt.force_registry.min_priority_fee_wei(),
            )
        };
        if let Err(err) = st.validate_bp_blocks_and_censorship(
            &blocks,
            fin_hash,
            &gov,
            None,
            bp_check_mci,
            obyte_now_ts,
            &pending,
            min_prio,
        ) {
            // If `blocks` were valid at `mci_at_last_soft_block` and a fresh L1 force
            // arrived concurrently during batch encoding (without a prior signed decision), defer
            // sealing so `bp_produce_tick` appends a block for the new force instead of poisoning
            // the honest leader's soft chain with `stale_soft_chain = true`.
            if !pinned_prior_decision
                && bp_check_mci > mci_at_last_soft_block
                && st
                    .validate_bp_blocks_and_censorship(
                        &blocks,
                        fin_hash,
                        &gov,
                        None,
                        mci_at_last_soft_block,
                        obyte_now_ts,
                        &pending,
                        min_prio,
                    )
                    .is_ok()
            {
                st.produce_notify.notify_one();
                return Ok(());
            }
            tracing::warn!(%err, "local BP batch failed censorship/linkage self-check; halting soft tail for view change");
            st.runtime.write().stale_soft_chain = true;
            return Ok(());
        }
    }

    st.put_archive_blocking(blob_sha256, compressed.clone())
        .await?;

    {
        let _exec = st.execution_guard().await?;
        let stale = {
            let rt = st.runtime.read();
            rt.view != view || rt.gov.epoch != epoch || rt.finalized_height + 1 != from_height
        };
        if stale {
            return Ok(());
        }
        st.record_vote_blocking(VoteDecision {
            chain_id: st.cfg.chain_id,
            epoch,
            view,
            from_height,
            to_height,
            blob_sha256,
            temp_data_hash: temp_data_hash_bytes,
            state_root,
            blocks: block_pairs,
        })
        .await?;
    }

    let vote_dig = ochain_types::batch_vote_digest(
        st.cfg.chain_id,
        epoch,
        view,
        from_height,
        to_height,
        &blob_sha256,
        state_root,
        &temp_data_hash_bytes,
    );
    let mut votes = vec![ViewVote {
        chain_id: st.cfg.chain_id,
        epoch,
        view,
        from_height,
        to_height,
        blob_sha256,
        temp_data_hash: temp_data_hash_bytes,
        state_root,
        signer: my_pk,
        signature: st.opts.bft_keypair.sign(&vote_dig),
    }];

    if gov.active_bp.threshold > 1 {
        let prop_dig = ochain_types::proposal_digest(
            st.cfg.chain_id,
            epoch,
            view,
            from_height,
            to_height,
            &blob_sha256,
            state_root,
            &temp_data_hash_bytes,
        );
        let proposal = BatchProposal {
            chain_id: st.cfg.chain_id,
            epoch,
            view,
            from_height,
            to_height,
            blob_sha256,
            temp_data_hash: temp_data_hash_bytes,
            state_root,
            compressed_blob: compressed.clone(),
            proposer: my_pk,
            proposer_sig: st.opts.bft_keypair.sign(&prop_dig),
        };
        let timeout = Duration::from_millis((st.cfg.view_timeout_ms / 2).max(1200));
        let mut handles = tokio::task::JoinSet::new();
        for peer in &st.opts.bft_peers {
            if st.is_self_peer_url(peer) {
                continue;
            }
            let url = format!("{}/bft/propose", peer.trim_end_matches('/'));
            let http = st.http.clone();
            let prop = proposal.clone();
            handles.spawn(async move {
                let resp = http
                    .post(&url)
                    .timeout(timeout)
                    .json(&prop)
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let buf = crate::http_util::read_reqwest_body_limited(
                    resp,
                    P2P_VOTE_RESPONSE_MAX_BYTES,
                    "P2P vote response",
                )
                .await
                .ok()?;
                serde_json::from_slice::<ViewVote>(&buf).ok()
            });
        }
        while let Some(result) = handles.join_next().await {
            if let Ok(Some(vote)) = result {
                collect_vote(&mut votes, vote, &gov.active_bp.cosigners, &vote_dig);
                if votes.len() >= usize::from(gov.active_bp.threshold) {
                    break;
                }
            }
        }
    }

    let cert =
        ViewCertificate::from_votes(votes, gov.active_bp.threshold, &gov.active_bp.cosigners)?;
    let Some(_publish_guard) =
        PublishingQuorumGuard::activate_if_current(st, epoch, view, from_height)
    else {
        return Ok(());
    };
    let (signers, sigs) = cert.encode_compact(gov.active_bp.threshold, &gov.active_bp.cosigners)?;

    let manifest = BatchManifest {
        app: BATCH_APP_TAG.to_string(),
        chain_id: st.cfg.chain_id,
        epoch,
        view,
        from_height,
        to_height: BatchManifest::compact_to_height(from_height, to_height),
        state_root: encode_b64_32(&state_root.0),
        blob_sha256: encode_b64_32(&blob_sha256),
        temp_data_hash: Some(encode_b64_32(&temp_data_hash_bytes)),
        author_kind: AuthorKind::Bp,
        signers,
        sigs,
    };

    let blob_b64 = base64::engine::general_purpose::STANDARD.encode(&compressed);
    let bridge = st.opts.bridge_url.trim_end_matches('/');
    let prepare_id = format!(
        "{}:{}:{}:{}",
        st.cfg.chain_id,
        epoch,
        view,
        hex::encode(blob_sha256)
    );

    let prep_http = crate::bridge_client::post(&format!("{bridge}/batch/prepare"))?
        .timeout(Duration::from_secs(5))
        .json(&json!({ "manifest": manifest, "blobBase64": blob_b64, "prepare_id": prepare_id }))
        .send()
        .await?;
    let prep_bytes = crate::http_util::read_reqwest_body_limited(
        prep_http,
        1024 * 1024,
        "bridge /batch/prepare response",
    )
    .await
    .map_err(|e| eyre::eyre!(e))?;
    let prep_resp: serde_json::Value = serde_json::from_slice(&prep_bytes)?;
    if prep_resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(eyre::eyre!("bridge /batch/prepare failed: {prep_resp}"));
    }
    let lease_id = prep_resp
        .get("lease_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| eyre::eyre!("missing lease_id from /batch/prepare"))?;

    let pub_http = crate::bridge_client::post(&format!("{bridge}/batch/publish"))?
        .timeout(Duration::from_secs(10))
        .json(&json!({ "manifest": manifest, "lease_id": lease_id }))
        .send()
        .await?;
    let pub_bytes = crate::http_util::read_reqwest_body_limited(
        pub_http,
        1024 * 1024,
        "bridge /batch/publish response",
    )
    .await
    .map_err(|e| eyre::eyre!(e))?;
    let pub_resp: serde_json::Value = serde_json::from_slice(&pub_bytes)?;
    if pub_resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(eyre::eyre!("bridge /batch/publish failed: {pub_resp}"));
    }

    {
        let _exec = st.execution_guard().await?;
        let mut rt = st.runtime.write();
        let now = now_ms();
        if rt.gov.epoch != epoch
            || rt.view != view
            || rt.finalized_height + 1 != from_height
            || !rt
                .unbatched_soft_blocks
                .iter()
                .take(blocks.len())
                .map(|b| b.hash)
                .eq(blocks.iter().map(|b| b.hash))
        {
            return Ok(());
        }
        SharedNodeState::park_inflight_blocks(&mut rt, to_height);
        rt.publishing_quorum_since_ms = None;
        if rt.unbatched_soft_blocks.is_empty() {
            rt.unbatched_since_ms = None;
        } else {
            rt.unbatched_since_ms = Some(now);
        }
        rt.last_view_activity_ms = now;
        rt.pending_work_since_ms = None;
    }
    tracing::info!(
        from_height,
        to_height,
        view,
        sha = %hex::encode(blob_sha256),
        unit = %pub_resp.get("unit").and_then(|v| v.as_str()).unwrap_or(""),
        "Published BFT batch to Obyte"
    );
    Ok(())
}

pub(super) async fn peasant_escape_tick(st: &SharedNodeState) -> eyre::Result<()> {
    let (
        window_open,
        origin_mismatched,
        obyte_now_ts,
        last_valid_bp_obyte_ts,
        version_supported,
        finalized_height,
        finalized_hash,
        active_ver,
        epoch,
        expired_pending,
        recent_attempt,
    ) = {
        let rt = st.runtime.read();
        let open = rt
            .force_registry
            .is_peasant_window_open(rt.obyte_now_ts, rt.last_valid_bp_obyte_ts);
        let recent = rt.last_peasant_attempt.is_some_and(|(h, ts)| {
            h == rt.finalized_height && now_ms().saturating_sub(ts) < 10_000
        });
        (
            open,
            rt.gov.origin_mismatched,
            rt.obyte_now_ts,
            rt.last_valid_bp_obyte_ts,
            rt.version_supported,
            rt.finalized_height,
            rt.finalized_hash,
            rt.gov.active_version.clone(),
            rt.gov.epoch,
            rt.force_registry
                .expired_pending_at(u64::MAX, rt.obyte_now_ts),
            recent,
        )
    };
    if !window_open
        || origin_mismatched
        || !version_supported
        || recent_attempt
        || expired_pending.is_empty()
    {
        return Ok(());
    }

    let (exec_set, _) = st.executor.executable_forced_hashes(
        finalized_hash,
        &expired_pending,
        None,
        obyte_now_ts,
        None,
    )?;
    if !st.runtime.read().force_registry.is_peasant_window_open_for(
        &exec_set,
        obyte_now_ts,
        last_valid_bp_obyte_ts,
    ) {
        return Ok(());
    }
    let exec_forces: Vec<PendingForce> = expired_pending
        .into_iter()
        .filter(|f| exec_set.contains(&f.tx_hash))
        .collect();
    if exec_forces.is_empty() {
        return Ok(());
    }

    // Bound Peasant force selection so the compressed blob fits strictly within
    // `MAX_PEASANT_BLOB_BYTES` (`24 KiB`) and permanent Obyte L1 oversize limits, while always
    // including the oldest required expired force (`exec_forces[0]`).
    let mut bounded_forces = Vec::new();
    let mut approx_raw_bytes = 512usize;
    for f in exec_forces {
        let next_bytes = approx_raw_bytes.saturating_add(f.raw_tx.len());
        if !bounded_forces.is_empty() && next_bytes > ochain_types::MAX_PEASANT_BLOB_BYTES {
            break;
        }
        approx_raw_bytes = next_bytes;
        bounded_forces.push(f);
    }

    st.runtime.write().last_peasant_attempt = Some((finalized_height, now_ms()));

    let active_ver_ref = active_ver.as_str();
    let build_and_encode = |forces_slice: Vec<PendingForce>| async move {
        let wire_opt = {
            let _exec_guard = st.execution_guard().await?;
            if st.runtime.read().finalized_hash != finalized_hash {
                return Ok::<_, eyre::Report>(None);
            }
            // Pass `min_priority_fee_wei = 0` so BP mandatory-fee prioritization cannot
            // reorder a newer higher-tip force ahead of `forces_slice[0]` (`required_peasant_force`).
            st.executor
                .build_next_soft_block(
                    finalized_hash,
                    st.opts.peasant_fee_recipient,
                    active_ver_ref,
                    &forces_slice,
                    0,
                    &[],
                    None,
                    false,
                    ochain_types::MAX_UNCOMPRESSED_BATCH_BYTES,
                )
                .await?
        };
        let Some(wire) = wire_opt else {
            return Ok(None);
        };
        let payload = BatchPayload {
            chain_id: st.cfg.chain_id,
            epoch,
            view: 0,
            author_kind: AuthorKind::Peasant,
            version: active_ver_ref.to_string(),
            blocks: vec![wire.clone()],
        };
        let (compressed, blob_sha256) = encode_batch(&payload)?;
        Ok(Some((wire, compressed, blob_sha256)))
    };

    let bounded_len = bounded_forces.len();
    let first_only = vec![bounded_forces[0].clone()];
    let Some((wire, compressed, blob_sha256)) = (match build_and_encode(bounded_forces).await? {
        Some((w, c, sha)) if c.len() <= ochain_types::MAX_PEASANT_BLOB_BYTES => Some((w, c, sha)),
        Some(_) if bounded_len > 1 => build_and_encode(first_only).await?,
        other => other,
    }) else {
        return Ok(());
    };
    if compressed.len() > ochain_types::MAX_PEASANT_BLOB_BYTES {
        return Ok(());
    }

    let state_root = wire.state_root;
    let from_height = wire.number;
    let to_height = wire.number;

    let manifest = BatchManifest {
        app: BATCH_APP_TAG.to_string(),
        chain_id: st.cfg.chain_id,
        epoch,
        view: 0,
        from_height,
        to_height: BatchManifest::compact_to_height(from_height, to_height),
        state_root: encode_b64_32(&state_root.0),
        blob_sha256: encode_b64_32(&blob_sha256),
        temp_data_hash: None,
        author_kind: AuthorKind::Peasant,
        signers: 0,
        sigs: String::new(),
    };

    let blob_b64 = base64::engine::general_purpose::STANDARD.encode(&compressed);
    let bridge = st.opts.bridge_url.trim_end_matches('/');
    let pub_http = crate::bridge_client::post(&format!("{bridge}/batch/publish"))?
        .timeout(Duration::from_secs(10))
        .json(&json!({ "manifest": manifest, "blobBase64": blob_b64 }))
        .send()
        .await?;
    let pub_bytes = crate::http_util::read_reqwest_body_limited(
        pub_http,
        1024 * 1024,
        "bridge /batch/publish response",
    )
    .await
    .map_err(|e| eyre::eyre!(e))?;
    let pub_resp: serde_json::Value = serde_json::from_slice(&pub_bytes)?;

    if pub_resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        tracing::warn!(
            height = from_height,
            unit = %pub_resp.get("unit").and_then(|v| v.as_str()).unwrap_or(""),
            "Published PEASANT ESCAPE BATCH to Obyte"
        );
    }
    Ok(())
}
