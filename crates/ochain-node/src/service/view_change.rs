use super::*;

const P2P_STATUS_MAX_BYTES: usize = 64 * 1024;

pub(super) enum StatusProbeOutcome {
    Verified {
        pubkey: [u8; 32],
        origin_bound: bool,
        status: Box<BftStatusResponse>,
    },
    InvalidSignatureOrPayload,
    Unreachable,
}

pub(super) async fn probe_verified_bft_status(
    st: &SharedNodeState,
    peer_url: &str,
    timeout: Duration,
) -> StatusProbeOutcome {
    let Some(canonical_peer) = sanitize_peer_url(peer_url) else {
        return StatusProbeOutcome::InvalidSignatureOrPayload;
    };
    let mut challenge_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut challenge_bytes);
    let challenge = hex::encode(challenge_bytes);
    let url = format!("{canonical_peer}/bft/status?challenge={challenge}");
    let Ok(resp) = st.http.get(&url).timeout(timeout).send().await else {
        return StatusProbeOutcome::Unreachable;
    };
    if !resp.status().is_success() {
        return StatusProbeOutcome::Unreachable;
    }
    let Ok(buf) =
        crate::http_util::read_reqwest_body_limited(resp, P2P_STATUS_MAX_BYTES, "P2P status").await
    else {
        return StatusProbeOutcome::InvalidSignatureOrPayload;
    };
    let Ok(status) = serde_json::from_slice::<BftStatusResponse>(&buf) else {
        return StatusProbeOutcome::InvalidSignatureOrPayload;
    };
    if !status.ok || status.chain_id != st.cfg.chain_id {
        return StatusProbeOutcome::InvalidSignatureOrPayload;
    }
    let now_secs = crate::executor::now_unix_secs();
    if now_secs.abs_diff(status.timestamp) > 60 {
        return StatusProbeOutcome::InvalidSignatureOrPayload;
    }
    let Ok(arr) = ochain_types::parse_ed25519_pubkey_hex(&status.pubkey) else {
        return StatusProbeOutcome::InvalidSignatureOrPayload;
    };
    let origin_bound = if let Some(ref origin) = status.responder_origin {
        if sanitize_peer_url(origin).as_deref() != Some(canonical_peer.as_str()) {
            return StatusProbeOutcome::InvalidSignatureOrPayload;
        }
        true
    } else {
        false
    };
    let Some(sig_hex) = status.signature.as_deref() else {
        return StatusProbeOutcome::InvalidSignatureOrPayload;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex.trim()) else {
        return StatusProbeOutcome::InvalidSignatureOrPayload;
    };
    if status.challenge.as_deref() != Some(challenge.as_str()) {
        return StatusProbeOutcome::InvalidSignatureOrPayload;
    }
    let status_origin = status.responder_origin.as_deref().unwrap_or("");
    let dig = ochain_types::bft_status_digest(
        status.chain_id,
        st.cfg.genesis_hash,
        status_origin,
        &challenge,
        &status.role,
        status.epoch,
        status.view,
        status.timestamp,
        status.recovering,
        status.signing_conflict,
        status.stale_soft_chain,
        &arr,
    );
    if verify_sig(&arr, &dig, &sig_bytes).is_err() {
        return StatusProbeOutcome::InvalidSignatureOrPayload;
    }
    StatusProbeOutcome::Verified {
        pubkey: arr,
        origin_bound,
        status: Box::new(status),
    }
}

impl SharedNodeState {
    #[cfg(test)]
    pub async fn handle_timeout_message(
        &self,
        val: serde_json::Value,
    ) -> eyre::Result<Option<TimeoutCertificate>> {
        let wire: TimeoutWire = serde_json::from_value(val)?;
        self.handle_timeout_wire(wire).await
    }

    pub async fn handle_timeout_wire(
        &self,
        wire: TimeoutWire,
    ) -> eyre::Result<Option<TimeoutCertificate>> {
        let expected_genesis = self.expected_timeout_genesis();
        match wire {
            TimeoutWire::Cert(cert) => {
                eyre::ensure!(
                    cert.next_view < u64::MAX,
                    "timeout cert next_view at u64::MAX"
                );
                eyre::ensure!(
                    cert.genesis_hash == expected_genesis,
                    "timeout cert genesis_hash mismatch"
                );
                // Verify Ed25519 signatures outside `exec_lock` and outside `runtime.write()`.
                let maybe_gov = {
                    let rt = self.runtime.read();
                    eyre::ensure!(
                        !rt.gov.origin_mismatched && !rt.gov.invalid_active_bp,
                        "governance halted"
                    );
                    if cert.chain_id == self.cfg.chain_id
                        && cert.epoch == rt.gov.epoch
                        && cert.next_view > rt.view
                    {
                        Some((
                            rt.gov.epoch,
                            rt.gov.active_bp.threshold,
                            rt.gov.active_bp.cosigners.clone(),
                        ))
                    } else {
                        None
                    }
                };
                let Some((ep, threshold, cosigners)) = maybe_gov else {
                    return Ok(Some(cert));
                };
                self.verify_timeout_cert_for_epoch(&cert, ep, None, threshold, &cosigners)?;

                let reinject = {
                    let _exec_guard = self.execution_guard().await?;
                    let should_reset = {
                        let rt = self.runtime.read();
                        eyre::ensure!(
                            !rt.gov.origin_mismatched && !rt.gov.invalid_active_bp,
                            "governance halted"
                        );
                        if cert.epoch == rt.gov.epoch && cert.next_view > rt.view {
                            if rt.gov.active_bp.threshold != threshold
                                || rt.gov.active_bp.cosigners != cosigners
                            {
                                self.verify_timeout_cert_for_epoch(
                                    &cert,
                                    rt.gov.epoch,
                                    None,
                                    rt.gov.active_bp.threshold,
                                    &rt.gov.active_bp.cosigners,
                                )?;
                            }
                            true
                        } else {
                            false
                        }
                    };
                    if should_reset {
                        self.finish_view_reset(&cert).await?
                    } else {
                        Vec::new()
                    }
                };
                for raw in reinject {
                    let _ = self.executor.submit_raw_tx(&raw).await;
                }
                Ok(Some(cert))
            }
            TimeoutWire::Vote(vote) => {
                if vote.chain_id != self.cfg.chain_id {
                    return Err(eyre::eyre!("timeout vote wrong chain_id"));
                }
                if vote.next_view == u64::MAX {
                    return Err(eyre::eyre!("timeout vote next_view at u64::MAX"));
                }
                if vote.genesis_hash != expected_genesis {
                    return Err(eyre::eyre!("timeout vote genesis_hash mismatch"));
                }
                if vote.reason.len() > MAX_TIMEOUT_VOTE_REASON_BYTES {
                    return Err(eyre::eyre!("timeout vote reason too long"));
                }

                // Read-check authorization and verify Ed25519 signature outside `exec_lock`
                // and outside `runtime.write()`.
                {
                    let rt = self.runtime.read();
                    eyre::ensure!(
                        !rt.gov.origin_mismatched && !rt.gov.invalid_active_bp,
                        "governance halted"
                    );
                    if vote.epoch != rt.gov.epoch
                        || vote.next_view <= rt.view
                        || vote.next_view > rt.view.saturating_add(MAX_FUTURE_TIMEOUT_VIEWS)
                    {
                        return Ok(None);
                    }
                    if !rt.gov.active_bp.cosigners.contains(&vote.signer) {
                        return Err(eyre::eyre!("unauthorized timeout signer"));
                    }
                }
                let dig = timeout_digest_with_genesis(
                    vote.chain_id,
                    vote.epoch,
                    vote.next_view,
                    vote.genesis_hash,
                );
                verify_sig(&vote.signer, &dig, &vote.signature)?;

                let mut assembled_cert_check: Option<(TimeoutCertificate, u8, Vec<[u8; 32]>)> = None;
                {
                    let mut rt = self.runtime.write();
                    eyre::ensure!(
                        !rt.gov.origin_mismatched && !rt.gov.invalid_active_bp,
                        "governance halted"
                    );
                    if vote.epoch != rt.gov.epoch
                        || vote.next_view <= rt.view
                        || vote.next_view > rt.view.saturating_add(MAX_FUTURE_TIMEOUT_VIEWS)
                    {
                        return Ok(None);
                    }
                    if !rt.gov.active_bp.cosigners.contains(&vote.signer) {
                        return Err(eyre::eyre!("unauthorized timeout signer"));
                    }
                    let threshold = usize::from(rt.gov.active_bp.threshold);
                    let entry = rt
                        .timeout_votes
                        .entry((vote.epoch, vote.next_view))
                        .or_default();
                    entry.insert(vote.signer, vote.clone());

                    if entry.len() >= threshold {
                        let sigs: Vec<([u8; 32], Vec<u8>)> = entry
                            .values()
                            .take(threshold)
                            .map(|v| (v.signer, v.signature.clone()))
                            .collect();
                        let cert = TimeoutCertificate {
                            chain_id: self.cfg.chain_id,
                            epoch: vote.epoch,
                            next_view: vote.next_view,
                            genesis_hash: vote.genesis_hash,
                            signatures: sigs,
                        };
                        assembled_cert_check = Some((
                            cert,
                            rt.gov.active_bp.threshold,
                            rt.gov.active_bp.cosigners.clone(),
                        ));
                    }
                }

                let assembled_cert =
                    if let Some((cert, threshold, cosigners)) = assembled_cert_check {
                        cert.verify(threshold, &cosigners)?;
                        let reinject = {
                            let _exec_guard = self.execution_guard().await?;
                            let still_relevant = {
                                let rt = self.runtime.read();
                                cert.epoch == rt.gov.epoch && cert.next_view > rt.view
                            };
                            if still_relevant {
                                self.finish_view_reset(&cert).await?
                            } else {
                                Vec::new()
                            }
                        };
                        self.broadcast_timeout_cert(cert.clone());
                        for raw in reinject {
                            let _ = self.executor.submit_raw_tx(&raw).await;
                        }
                        Some(cert)
                    } else {
                        None
                    };
                Ok(assembled_cert)
            }
        }
    }

    pub(super) fn apply_view_advance(rt: &mut RuntimeState, next_view: u64) -> (B256, Vec<Vec<u8>>) {
        rt.view = next_view;
        rt.certified_view = None;
        rt.signing_conflict = false;
        rt.stale_soft_chain = false;
        rt.publishing_quorum_since_ms = None;
        rt.timeout_votes
            .retain(|&(e, v), _| e == rt.gov.epoch && v > rt.view);
        rt.last_view_activity_ms = now_ms();
        rt.pending_work_since_ms = None;
        let dropped = Self::drain_unfinalized_blocks(rt);
        rt.soft_height = rt.finalized_height;
        rt.soft_hash = rt.finalized_hash;
        rt.soft_state_root = rt.finalized_state_root;
        let txs: Vec<Vec<u8>> = dropped.into_iter().flat_map(|b| b.raw_txs).collect();
        Self::push_reinjected_txs(&mut rt.reinjected_txs, txs.iter().cloned());
        (rt.finalized_hash, txs)
    }

    // Caller holds `exec_lock`. Returns reinjected txs so pool submission happens outside locks.
    pub(super) async fn finish_view_reset(
        &self,
        cert: &TimeoutCertificate,
    ) -> eyre::Result<Vec<Vec<u8>>> {
        let mut ckpt = self
            .last_saved_checkpoint
            .lock()
            .await
            .clone()
            .ok_or_else(|| eyre::eyre!("waiting for committed epoch"))?;
        eyre::ensure!(
            ckpt.governance == self.runtime.read().gov,
            "waiting for committed governance"
        );
        // Durably advance the timeout watermark in `DurableVoteGuard` before persisting
        // the checkpoint or advancing `rt.view` so this cosigner can never sign in superseded views.
        if self.votes.is_some() {
            let ep = cert.epoch;
            let next_view = cert.next_view;
            self.with_vote_guard_blocking(move |g| g.record_timeout_vote(ep, next_view))
                .await?;
        }
        ckpt.certified_view = Some(cert.clone());
        if let Err(err) = self.save_progress(&ckpt).await {
            self.recovering.store(true, Ordering::Release);
            return Err(err);
        }
        let hash = ckpt.finalized_hash;
        if let Err(err) = self.executor.update_forkchoice(hash, hash).await {
            self.recovering.store(true, Ordering::Release);
            return Err(err);
        }
        self.executor
            .prune_speculative_headers(ckpt.finalized_height, hash);
        let (_, reinject) = {
            let mut rt = self.runtime.write();
            let reset = Self::apply_view_advance(&mut rt, cert.next_view);
            rt.certified_view = Some(cert.clone());
            reset
        };
        Ok(reinject)
    }

    fn broadcast_timeout_cert(&self, cert: TimeoutCertificate) {
        for peer in self
            .opts
            .bft_peers
            .iter()
            .chain(self.opts.follower_peers.iter())
        {
            if self.is_self_peer_url(peer) {
                continue;
            }
            let url = format!("{}/bft/timeout", peer.trim_end_matches('/'));
            let http = self.http.clone();
            let cert = cert.clone();
            tokio::spawn(async move {
                let _ = http
                    .post(&url)
                    .timeout(Duration::from_millis(800))
                    .json(&cert)
                    .send()
                    .await;
            });
        }
    }
}

pub(super) async fn refresh_peer_pubkeys(
    st: &SharedNodeState,
    refresh_known: bool,
) -> eyre::Result<()> {
    let missing: Vec<String> = {
        let known = st.peer_pubkeys.read();
        st.opts
            .bft_peers
            .iter()
            .filter(|u| !st.is_self_peer_url(u) && (refresh_known || !known.contains_key(*u)))
            .cloned()
            .collect()
    };
    let fetches = missing.into_iter().map(|peer| async move {
        let StatusProbeOutcome::Verified {
            pubkey: arr,
            origin_bound,
            status,
        } = probe_verified_bft_status(st, &peer, Duration::from_millis(500)).await
        else {
            return None;
        };
        if status.role != "bp" {
            return None;
        }
        Some((peer, arr, origin_bound, status.certified_view))
    });
    for item in futures::future::join_all(fetches)
        .await
        .into_iter()
        .flatten()
    {
        let (peer, arr, origin_bound, certified_view) = item;
        {
            let mut map = st.peer_pubkeys.write();
            let already_owned_elsewhere = map
                .iter()
                .any(|(existing_url, existing_pk)| *existing_pk == arr && existing_url != &peer);
            if !already_owned_elsewhere || origin_bound {
                // Enforce a 1-to-1 pubkey -> peer URL mapping and never let an unbound
                // status response displace an already-registered peer URL.
                map.retain(|existing_url, existing_pk| *existing_pk != arr || existing_url == &peer);
                map.insert(peer, arr);
            }
        }
        if let Some(cert) = certified_view
            && cert.next_view > st.runtime.read().view
        {
            let _ = st.handle_timeout_wire(TimeoutWire::Cert(cert)).await;
        }
    }
    Ok(())
}

fn has_disconnected_unbatched(rt: &RuntimeState) -> bool {
    let Some(first) = rt.unbatched_soft_blocks.first() else {
        return false;
    };
    let anchor_height = rt
        .inflight_batch_blocks
        .last()
        .map_or(rt.finalized_height, |tip| tip.number);
    first.number != anchor_height + 1
}

pub(super) async fn bp_view_change_tick(st: &SharedNodeState) -> eyre::Result<()> {
    let now = now_ms();
    let my_pk = st.opts.bft_keypair.pubkey_bytes();
    let (
        epoch,
        view,
        target_next_view,
        amplified_timeout,
        last_act,
        soft_hash,
        tail_hash,
        pending_forces,
        tracked_tx_hashes,
        leader_pk,
        leader_url_opt,
        already_sent_recent,
    ) = {
        let rt = st.runtime.read();
        if rt.gov.origin_mismatched
            || rt.gov.invalid_active_bp
            || !rt.version_supported
            || !rt.gov.active_bp.cosigners.contains(&my_pk)
        {
            return Ok(());
        }
        let Some(leader_pk) = leader_for_view(rt.view, &rt.gov.active_bp.cosigners) else {
            return Ok(());
        };
        let Some(default_next_view) = rt.view.checked_add(1).filter(|&v| v < u64::MAX) else {
            tracing::warn!(
                epoch = rt.gov.epoch,
                view = rt.view,
                "view counter reached u64::MAX; cannot trigger view change"
            );
            return Ok(());
        };
        // Bracha-style timeout amplification when >= (N - threshold + 1) peers have
        // already signed a verified `TimeoutVote` for a higher view in this epoch.
        let amp_threshold = rt
            .gov
            .active_bp
            .cosigners
            .len()
            .saturating_sub(usize::from(rt.gov.active_bp.threshold))
            .saturating_add(1);
        let amplified_view = rt
            .timeout_votes
            .iter()
            .filter(|&(&(e, v), votes)| {
                e == rt.gov.epoch
                    && v > rt.view
                    && v < u64::MAX
                    && v <= rt.view.saturating_add(MAX_FUTURE_TIMEOUT_VIEWS)
                    && votes.keys().filter(|pk| **pk != my_pk).count() >= amp_threshold
            })
            .map(|(&(_, v), _)| v)
            .min();
        let target_next_view = amplified_view.unwrap_or(default_next_view);
        let publish_budget_ms = st
            .cfg
            .censorship_timeout_secs
            .saturating_mul(1000)
            .min(15_000)
            .max(st.cfg.view_timeout_ms);
        let unbatched_grace_ceiling = st
            .cfg
            .batch_interval_ms
            .saturating_add(st.cfg.view_timeout_ms)
            .saturating_add(publish_budget_ms);
        let publishing_grace_active = leader_pk == my_pk
            && rt
                .publishing_quorum_since_ms
                .is_some_and(|ts| now.saturating_sub(ts) < publish_budget_ms)
            && rt
                .unbatched_since_ms
                .is_some_and(|since| now.saturating_sub(since) < unbatched_grace_ceiling);
        let unbatched_stalled = !publishing_grace_active
            && rt
                .unbatched_soft_blocks
                .first()
                .is_some_and(|b| b.number == rt.finalized_height + 1)
            && rt.unbatched_since_ms.is_some_and(|since| {
                now.saturating_sub(since)
                    >= st
                        .cfg
                        .batch_interval_ms
                        .saturating_add(st.cfg.view_timeout_ms)
            });
        let inflight_stalled = !rt.inflight_batch_blocks.is_empty()
            && rt.inflight_since_ms.is_some_and(|since| {
                now.saturating_sub(since)
                    >= st
                        .cfg
                        .censorship_timeout_secs
                        .saturating_mul(1000)
                        .max(st.cfg.view_timeout_ms)
            });
        let disconnected = has_disconnected_unbatched(&rt);
        if leader_pk == my_pk
            && !rt.signing_conflict
            && !rt.stale_soft_chain
            && !unbatched_stalled
            && !inflight_stalled
            && !disconnected
            && amplified_view.is_none()
        {
            return Ok(());
        }
        let leader_url = st
            .peer_pubkeys
            .read()
            .iter()
            .find(|(_, pk)| **pk == leader_pk)
            .map(|(url, _)| url.clone());
        let sent_recent = rt.last_timeout_sent_for.is_some_and(|(e, v, ts)| {
            e == rt.gov.epoch
                && v == target_next_view
                && now.saturating_sub(ts) < st.cfg.view_timeout_ms / 2
        });
        let tail_hash = rt
            .unbatched_soft_blocks
            .last()
            .or_else(|| rt.inflight_batch_blocks.last())
            .map(|b| b.hash);
        let tracked_tx_hashes: HashSet<B256> = rt
            .inflight_batch_blocks
            .iter()
            .chain(&rt.unbatched_soft_blocks)
            .flat_map(|b| b.raw_txs.iter())
            .map(alloy_primitives::keccak256)
            .collect();
        (
            rt.gov.epoch,
            rt.view,
            target_next_view,
            amplified_view.is_some(),
            rt.last_view_activity_ms,
            rt.soft_hash,
            tail_hash,
            rt.force_registry.pending_sorted(),
            tracked_tx_hashes,
            leader_pk,
            leader_url,
            sent_recent,
        )
    };

    if already_sent_recent {
        return Ok(());
    }

    let eval_hash = tail_hash
        .filter(|&h| st.executor.has_header(h).unwrap_or(false))
        .unwrap_or(soft_hash);
    let has_exec_pool =
        st.executor
            .has_executable_pool_txs(eval_hash, st.opts.censor_sender, &tracked_tx_hashes);
    let (exec_forces, _) = if pending_forces.is_empty() {
        (HashSet::new(), Vec::new())
    } else {
        let obyte_ts = st.runtime.read().obyte_now_ts;
        st.executor
            .executable_forced_hashes(eval_hash, &pending_forces, None, obyte_ts, None)
            .unwrap_or_default()
    };
    let has_exec_force = pending_forces.iter().any(|f| {
        Some(f.sender) != st.opts.censor_sender
            && exec_forces.contains(&f.tx_hash)
            && !tracked_tx_hashes.contains(&f.tx_hash)
    });

    let work_stalled = {
        let mut rt = st.runtime.write();
        let publish_budget_ms = st
            .cfg
            .censorship_timeout_secs
            .saturating_mul(1000)
            .min(15_000)
            .max(st.cfg.view_timeout_ms);
        let unbatched_grace_ceiling = st
            .cfg
            .batch_interval_ms
            .saturating_add(st.cfg.view_timeout_ms)
            .saturating_add(publish_budget_ms);
        let publishing_grace_active = leader_pk == my_pk
            && rt
                .publishing_quorum_since_ms
                .is_some_and(|ts| now.saturating_sub(ts) < publish_budget_ms)
            && rt
                .unbatched_since_ms
                .is_some_and(|since| now.saturating_sub(since) < unbatched_grace_ceiling);
        let batch_due = rt
            .unbatched_soft_blocks
            .first()
            .is_some_and(|b| b.number == rt.finalized_height + 1)
            && (rt.unbatched_soft_blocks.len() >= 16
                || rt
                    .unbatched_since_ms
                    .is_some_and(|t0| now.saturating_sub(t0) >= st.cfg.batch_interval_ms));
        let unbatched_stalled = !publishing_grace_active
            && batch_due
            && rt.unbatched_since_ms.is_some_and(|since| {
                now.saturating_sub(since)
                    >= st
                        .cfg
                        .batch_interval_ms
                        .saturating_add(st.cfg.view_timeout_ms)
            });
        let inflight_stalled = !rt.inflight_batch_blocks.is_empty()
            && rt.inflight_since_ms.is_some_and(|since| {
                now.saturating_sub(since)
                    >= st
                        .cfg
                        .censorship_timeout_secs
                        .saturating_mul(1000)
                        .max(st.cfg.view_timeout_ms)
            });
        let unbatched_disconnected = has_disconnected_unbatched(&rt);
        let unbatched_full = rt.unbatched_soft_blocks.len() >= MAX_UNBATCHED_SOFT_BLOCKS;
        let urgent_fault = rt.signing_conflict || rt.stale_soft_chain || unbatched_disconnected;
        // Do not let a transient mempool `pending_work_since_ms` tear down an active
        // in-flight batch while it is still within its L1 stabilization grace window!
        let inflight_grace_active =
            !rt.inflight_batch_blocks.is_empty() && !inflight_stalled && !urgent_fault;
        let has_pending_work = urgent_fault
            || (batch_due && !publishing_grace_active)
            || (!inflight_grace_active
                && !publishing_grace_active
                && !unbatched_full
                && (has_exec_pool || has_exec_force));
        if has_pending_work {
            let since = *rt.pending_work_since_ms.get_or_insert(now);
            amplified_timeout
                || unbatched_stalled
                || inflight_stalled
                || now.saturating_sub(since) >= st.cfg.view_timeout_ms
        } else {
            rt.pending_work_since_ms = None;
            amplified_timeout || inflight_stalled
        }
    };

    let idle_elapsed = now.saturating_sub(last_act);
    let leader_dead = if !work_stalled && leader_pk != my_pk && idle_elapsed >= st.cfg.view_timeout_ms {
        if let Some(url) = leader_url_opt {
            let mut outcome =
                probe_verified_bft_status(st, &url, Duration::from_millis(800)).await;
            if matches!(outcome, StatusProbeOutcome::Unreachable) {
                tokio::time::sleep(Duration::from_millis(100)).await;
                outcome = probe_verified_bft_status(st, &url, Duration::from_millis(800)).await;
            }
            match outcome {
                StatusProbeOutcome::Verified { pubkey, status, .. } => {
                    !(pubkey == leader_pk
                        && status.role == "bp"
                        && !status.signing_conflict
                        && !status.stale_soft_chain
                        && !status.recovering)
                }
                // Never trust an unsigned/spoofed status response as a leader fault signal.
                StatusProbeOutcome::InvalidSignatureOrPayload => false,
                StatusProbeOutcome::Unreachable => true,
            }
        } else {
            false
        }
    } else {
        false
    };

    if !work_stalled && !leader_dead {
        return Ok(());
    }

    // Re-check that view/epoch/activity did not advance while `/bft/status` probes were in flight
    // before durably locking out signing in `view`.
    {
        let rt = st.runtime.read();
        if rt.gov.epoch != epoch
            || rt.view != view
            || (!work_stalled && rt.last_view_activity_ms != last_act)
        {
            return Ok(());
        }
    }

    let next_view = target_next_view;
    // Durably record `next_view` in `VoteJournal` BEFORE signing `TimeoutVote` so
    // this cosigner can never sign a batch vote or soft block in `view <= next_view - 1`!
    if st.votes.is_some() {
        st.with_vote_guard_blocking(move |g| g.record_timeout_vote(epoch, next_view))
            .await?;
    }

    let genesis_hash = st.expected_timeout_genesis();
    let dig = timeout_digest_with_genesis(st.cfg.chain_id, epoch, next_view, genesis_hash);
    let vote = TimeoutVote {
        chain_id: st.cfg.chain_id,
        epoch,
        next_view,
        genesis_hash,
        reason: if leader_dead {
            "leader unreachable".to_string()
        } else {
            "pending work stalled".to_string()
        },
        signer: my_pk,
        signature: st.opts.bft_keypair.sign(&dig),
    };
    st.runtime.write().last_timeout_sent_for = Some((epoch, next_view, now_ms()));

    let _ = st
        .handle_timeout_wire(TimeoutWire::Vote(vote.clone()))
        .await;
    for peer in &st.opts.bft_peers {
        if st.is_self_peer_url(peer) {
            continue;
        }
        let url = format!("{}/bft/timeout", peer.trim_end_matches('/'));
        let http = st.http.clone();
        let vote = vote.clone();
        tokio::spawn(async move {
            let _ = http
                .post(&url)
                .timeout(Duration::from_millis(700))
                .json(&vote)
                .send()
                .await;
        });
    }
    Ok(())
}
