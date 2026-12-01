use super::*;

impl SharedNodeState {
    pub async fn handle_gossip_tx(&self, raw_tx_hex: &str) -> eyre::Result<B256> {
        let raw_tx = ochain_types::decode_raw_tx_hex(raw_tx_hex, MAX_RAW_TX_BYTES)?;
        let fast_hash = alloy_primitives::keccak256(&raw_tx);
        if self.executor.has_pool_tx(fast_hash) {
            return Ok(fast_hash);
        }
        let (signed, sender) = ochain_types::decode_supported_tx_2718(&raw_tx, MAX_RAW_TX_BYTES)?;
        let hash = *signed.hash();
        if Some(sender) == self.opts.censor_sender || self.executor.has_pool_tx(hash) {
            return Ok(hash);
        }
        if let Err(err) = self
            .executor
            .submit_decoded_tx(&raw_tx, signed, sender)
            .await
            && !self.executor.has_pool_tx(hash)
        {
            return Err(err);
        }
        self.produce_notify.notify_one();
        Ok(hash)
    }

    pub async fn handle_soft_block(&self, msg: BftSoftBlock) -> eyre::Result<()> {
        if msg.chain_id != self.cfg.chain_id {
            return Err(eyre::eyre!("wrong chain_id"));
        }
        eyre::ensure!(
            msg.signer_pubkey != self.opts.bft_keypair.pubkey_bytes(),
            "ignoring self soft block"
        );
        if msg.block.raw_txs.is_empty() {
            return Err(eyre::eyre!("soft block contains no transactions"));
        }
        let max_ts = crate::executor::now_unix_secs()
            .max(self.runtime.read().obyte_now_ts)
            .saturating_add(MAX_SOFT_BLOCK_FUTURE_DRIFT_SECS);
        if msg.block.timestamp > max_ts {
            return Err(eyre::eyre!("soft block timestamp too far in the future"));
        }
        // Snapshot committee and verify `TimeoutCertificate` outside locks,
        // skipping redundant Ed25519 re-verification under `exec_lock` when unchanged.
        let precheck_committee = {
            let rt = self.runtime.read();
            if rt.gov.origin_mismatched || rt.gov.invalid_active_bp {
                return Err(eyre::eyre!("governance halted"));
            }
            if !rt.version_supported {
                return Err(eyre::eyre!("unsupported protocol version"));
            }
            if msg.epoch != rt.gov.epoch {
                return Err(eyre::eyre!("stale epoch in soft block"));
            }
            if msg.view < rt.view {
                return Err(eyre::eyre!("stale follower soft block view"));
            }
            let expected_leader = leader_for_view(msg.view, &rt.gov.active_bp.cosigners);
            if Some(msg.signer_pubkey) != expected_leader {
                return Err(eyre::eyre!("soft block signer is not view leader"));
            }
            if msg.view > rt.view {
                Some((
                    rt.gov.epoch,
                    rt.gov.active_bp.threshold,
                    rt.gov.active_bp.cosigners.clone(),
                ))
            } else {
                None
            }
        };
        if let Some((ep, threshold, ref cosigners)) = precheck_committee {
            let cert = msg
                .certified_view
                .as_ref()
                .ok_or_else(|| eyre::eyre!("missing soft block view certificate"))?;
            self.verify_timeout_cert_for_epoch(cert, ep, Some(msg.view), threshold, cosigners)?;
        }
        let digest = soft_block_digest(
            msg.chain_id,
            msg.epoch,
            msg.view,
            msg.block.number,
            msg.block.hash,
            msg.block.state_root,
        );
        verify_sig(&msg.signer_pubkey, &digest, &msg.signature)
            .map_err(|e| eyre::eyre!("soft block signature invalid: {e}"))?;

        let view_reset_reinject = {
            let _guard = self.execution_guard().await?;
            let (expected_leader, epoch, current_view, version_supported, halted, threshold, cosigners) = {
                let rt = self.runtime.read();
                let leader = leader_for_view(msg.view, &rt.gov.active_bp.cosigners);
                (
                    leader,
                    rt.gov.epoch,
                    rt.view,
                    rt.version_supported,
                    rt.gov.origin_mismatched || rt.gov.invalid_active_bp,
                    rt.gov.active_bp.threshold,
                    rt.gov.active_bp.cosigners.clone(),
                )
            };
            if halted {
                return Err(eyre::eyre!("governance halted"));
            }
            if msg.epoch != epoch {
                return Err(eyre::eyre!("stale epoch in soft block"));
            }
            if !version_supported {
                return Err(eyre::eyre!("unsupported protocol version"));
            }
            if msg.view < current_view {
                return Err(eyre::eyre!("stale follower soft block view"));
            }
            if Some(msg.signer_pubkey) != expected_leader {
                return Err(eyre::eyre!("soft block signer is not view leader"));
            }

            let view_reset_reinject = if msg.view > current_view {
                let cert = msg
                    .certified_view
                    .as_ref()
                    .ok_or_else(|| eyre::eyre!("missing soft block view certificate"))?;
                if precheck_committee
                    .as_ref()
                    .is_none_or(|(ep, thr, cos)| *ep != epoch || *thr != threshold || cos != &cosigners)
                {
                    self.verify_timeout_cert_for_epoch(
                        cert,
                        epoch,
                        Some(msg.view),
                        threshold,
                        &cosigners,
                    )?;
                } else {
                    eyre::ensure!(
                        cert.chain_id == msg.chain_id
                            && cert.epoch == epoch
                            && cert.next_view == msg.view
                            && cert.genesis_hash == self.expected_timeout_genesis(),
                        "timeout certificate header mismatch"
                    );
                }
                self.finish_view_reset(cert).await?
            } else {
                Vec::new()
            };

            let (expected_ver, expected_fee_recipient, current_finalized_hash) = {
                let rt = self.runtime.read();
                (
                    rt.gov.active_version.clone(),
                    rt.gov.active_bp.fee_recipient,
                    rt.finalized_hash,
                )
            };
            if msg.block.version != expected_ver {
                return Err(eyre::eyre!("soft block version mismatch"));
            }
            if msg.block.fee_recipient != expected_fee_recipient {
                return Err(eyre::eyre!("soft block fee_recipient mismatch"));
            }

            enum SoftBlockDisposition {
                ExactCurrentTip,
                TrackedParked(Box<SoftBlockWire>),
                NewSoftBlock,
            }

            let disposition = {
                let mut rt = self.runtime.write();
                eyre::ensure!(
                    msg.block.number > rt.finalized_height,
                    "soft block already finalized"
                );
                eyre::ensure!(
                    msg.block.hash != rt.finalized_hash,
                    "soft block hash cannot equal finalized hash"
                );
                // Detect equivocating soft block at an already-accepted height in
                // the same view before importing into Reth or mutating soft queues.
                let height_conflict = (msg.block.number == rt.soft_height
                    && (msg.block.hash != rt.soft_hash
                        || msg.block.state_root != rt.soft_state_root))
                    || rt
                        .inflight_batch_blocks
                        .iter()
                        .chain(&rt.unbatched_soft_blocks)
                        .any(|b| {
                            b.number == msg.block.number
                                && (b.hash != msg.block.hash
                                    || b.state_root != msg.block.state_root)
                        });
                if height_conflict {
                    if self.opts.role == NodeRole::Bp {
                        rt.signing_conflict = true;
                    }
                    return Err(eyre::eyre!(
                        "conflicting soft block at height #{} in view {}",
                        msg.block.number,
                        msg.view
                    ));
                }

                let tracked_by_hash = rt
                    .inflight_batch_blocks
                    .iter()
                    .chain(&rt.unbatched_soft_blocks)
                    .find(|b| b.hash == msg.block.hash)
                    .cloned();

                if msg.block.hash == rt.soft_hash {
                    if msg.block.number != rt.soft_height
                        || msg.block.state_root != rt.soft_state_root
                    {
                        if self.opts.role == NodeRole::Bp {
                            rt.signing_conflict = true;
                        }
                        return Err(eyre::eyre!(
                            "conflicting duplicate soft block metadata for current tip #{}",
                            rt.soft_height
                        ));
                    }
                    if let Some(ref tracked) = tracked_by_hash
                        && tracked != &msg.block
                    {
                        return Err(eyre::eyre!(
                            "conflicting duplicate soft block payload for current tip #{}",
                            rt.soft_height
                        ));
                    }
                    SoftBlockDisposition::ExactCurrentTip
                } else if let Some(tracked) = tracked_by_hash {
                    eyre::ensure!(
                        tracked == msg.block,
                        "conflicting duplicate soft block payload at height #{}",
                        tracked.number
                    );
                    SoftBlockDisposition::TrackedParked(Box::new(tracked))
                } else {
                    eyre::ensure!(
                        rt.unbatched_soft_blocks.len() < MAX_UNBATCHED_SOFT_BLOCKS,
                        "unbatched soft block buffer full"
                    );
                    eyre::ensure!(
                        msg.block.number > rt.soft_height,
                        "stale soft block outside tracked branch"
                    );
                    // Enforce strict contiguous linkage onto the canonical speculative tip.
                    let (expected_height, expected_parent) = rt
                        .unbatched_soft_blocks
                        .last()
                        .or_else(|| rt.inflight_batch_blocks.last())
                        .map_or(
                            (rt.finalized_height + 1, rt.finalized_hash),
                            |tip| (tip.number + 1, tip.hash),
                        );
                    eyre::ensure!(
                        msg.block.number == expected_height
                            && msg.block.parent_hash == expected_parent,
                        "non-contiguous soft block #{}: expected #{expected_height} on parent {expected_parent}",
                        msg.block.number
                    );
                    SoftBlockDisposition::NewSoftBlock
                }
            };

            match disposition {
                SoftBlockDisposition::ExactCurrentTip => {}
                SoftBlockDisposition::TrackedParked(tracked) => {
                    if tracked.number > self.runtime.read().soft_height {
                        if self.votes.is_some() {
                            self.with_vote_guard(|g| {
                                g.check_soft_block(
                                    msg.epoch,
                                    msg.view,
                                    tracked.number,
                                    tracked.hash,
                                    tracked.state_root,
                                    false,
                                )
                            })?;
                        }
                        if !self.executor.has_header(tracked.hash)? {
                            self.executor
                                .import_batch(std::slice::from_ref(tracked.as_ref()))
                                .await?;
                        }
                        if self.votes.is_some() {
                            let (ep, vw, num, h, sr) = (
                                msg.epoch,
                                msg.view,
                                tracked.number,
                                tracked.hash,
                                tracked.state_root,
                            );
                            self.with_vote_guard_blocking(move |g| {
                                g.record_observed_soft_block(ep, vw, num, h, sr)
                            })
                            .await?;
                        }
                        self.set_soft_head(tracked.hash, current_finalized_hash)
                            .await?;
                        let mut rt = self.runtime.write();
                        rt.soft_height = tracked.number;
                        rt.soft_hash = tracked.hash;
                        rt.soft_state_root = tracked.state_root;
                        Self::remove_soft_inclusions(&mut rt, &tracked.raw_txs);
                    }
                }
                SoftBlockDisposition::NewSoftBlock => {
                    if self.votes.is_some() {
                        self.with_vote_guard(|g| {
                            g.check_soft_block(
                                msg.epoch,
                                msg.view,
                                msg.block.number,
                                msg.block.hash,
                                msg.block.state_root,
                                false,
                            )
                        })?;
                    }
                    self.executor
                        .import_batch(std::slice::from_ref(&msg.block))
                        .await?;
                    self.stage_recovery_txs(&msg.block.raw_txs).await?;
                    if self.votes.is_some() {
                        let (ep, vw, num, h, sr) = (
                            msg.epoch,
                            msg.view,
                            msg.block.number,
                            msg.block.hash,
                            msg.block.state_root,
                        );
                        self.with_vote_guard_blocking(move |g| {
                            g.record_observed_soft_block(ep, vw, num, h, sr)
                        })
                        .await?;
                    }
                    self.set_soft_head(msg.block.hash, current_finalized_hash)
                        .await?;

                    let now = now_ms();
                    let mut rt = self.runtime.write();
                    rt.soft_height = msg.block.number;
                    rt.soft_hash = msg.block.hash;
                    rt.soft_state_root = msg.block.state_root;
                    rt.last_view_activity_ms = now;
                    rt.pending_work_since_ms = None;
                    Self::remove_soft_inclusions(&mut rt, &msg.block.raw_txs);
                    if rt.unbatched_soft_blocks.is_empty() {
                        rt.unbatched_since_ms = Some(now);
                    }
                    rt.unbatched_soft_blocks.push(msg.block);
                }
            }
            view_reset_reinject
        };

        for raw in view_reset_reinject {
            let _ = self.executor.submit_raw_tx(&raw).await;
        }
        Ok(())
    }

    pub async fn handle_batch_proposal(&self, proposal: BatchProposal) -> eyre::Result<ViewVote> {
        if self.opts.role != NodeRole::Bp {
            return Err(eyre::eyre!("only BP cosigners vote on proposals"));
        }
        eyre::ensure!(
            proposal.proposer != self.opts.bft_keypair.pubkey_bytes(),
            "ignoring self batch proposal"
        );
        if proposal.chain_id != self.cfg.chain_id {
            return Err(eyre::eyre!("wrong chain_id"));
        }
        if proposal.to_height < proposal.from_height
            || proposal.to_height.saturating_sub(proposal.from_height)
                >= ochain_types::MAX_BLOCKS_PER_BATCH as u64
        {
            return Err(eyre::eyre!("invalid proposal height range"));
        }

        let needs_sync = {
            let rt = self.runtime.read();
            if rt.gov.origin_mismatched || rt.gov.invalid_active_bp {
                return Err(eyre::eyre!("governance halted"));
            }
            if !rt.version_supported {
                return Err(eyre::eyre!("node does not support active version"));
            }
            eyre::ensure!(
                rt.gov.active_bp.cosigners.contains(&proposal.proposer),
                "proposer is not an active cosigner"
            );
            proposal.from_height > rt.finalized_height + 1
        };
        let prop_dig = ochain_types::proposal_digest(
            proposal.chain_id,
            proposal.epoch,
            proposal.view,
            proposal.from_height,
            proposal.to_height,
            &proposal.blob_sha256,
            proposal.state_root,
            &proposal.temp_data_hash,
        );
        if needs_sync {
            verify_sig(&proposal.proposer, &prop_dig, &proposal.proposer_sig)
                .map_err(|e| eyre::eyre!("invalid proposer sig: {e}"))?;
            let _ = self.sync_from_bridge_once().await;
        }

        let _guard = self.execution_guard().await?;
        let (expected_leader, gov, version_supported, finalized_height, finalized_hash) = {
            let rt = self.runtime.read();
            if rt.gov.origin_mismatched || rt.gov.invalid_active_bp {
                return Err(eyre::eyre!("governance halted"));
            }
            eyre::ensure!(
                proposal.view == rt.view,
                "proposal does not match certified view"
            );
            (
                leader_for_view(proposal.view, &rt.gov.active_bp.cosigners),
                rt.gov.clone(),
                rt.version_supported,
                rt.finalized_height,
                rt.finalized_hash,
            )
        };
        if !version_supported {
            return Err(eyre::eyre!("node does not support active version"));
        }
        if proposal.epoch != gov.epoch {
            return Err(eyre::eyre!(
                "proposal epoch {} != {}",
                proposal.epoch,
                gov.epoch
            ));
        }
        if Some(proposal.proposer) != expected_leader {
            return Err(eyre::eyre!(
                "proposer is not leader for view {}",
                proposal.view
            ));
        }
        if proposal.from_height != finalized_height + 1 {
            return Err(eyre::eyre!(
                "proposal from_height {} != expected {}",
                proposal.from_height,
                finalized_height + 1
            ));
        }

        if !needs_sync {
            verify_sig(&proposal.proposer, &prop_dig, &proposal.proposer_sig)
                .map_err(|e| eyre::eyre!("invalid proposer sig: {e}"))?;
        }

        // Verify `temp_data_hash` matches the compressed Obyte v4 `temp_data` string hash.
        let actual_tdh = ochain_types::obyte_temp_data_hash_bytes(&proposal.compressed_blob);
        if actual_tdh != proposal.temp_data_hash {
            return Err(eyre::eyre!(
                "proposal temp_data_hash disagrees with compressed_blob"
            ));
        }

        let payload = decode_batch(&proposal.compressed_blob, &proposal.blob_sha256)
            .map_err(|e| eyre::eyre!("decode proposal blob failed: {e}"))?;
        if payload.blocks.is_empty()
            || payload.blocks.len() > ochain_types::MAX_BLOCKS_PER_BATCH
            || payload.blocks.iter().any(|b| b.raw_txs.is_empty())
            || payload.version != gov.active_version
            || payload.chain_id != proposal.chain_id
            || payload.epoch != proposal.epoch
            || payload.view != proposal.view
            || payload.author_kind != AuthorKind::Bp
        {
            return Err(eyre::eyre!(
                "invalid batch payload version, block count, or empty blocks"
            ));
        }
        if payload.blocks.first().unwrap().number != proposal.from_height
            || payload.blocks.last().unwrap().number != proposal.to_height
            || payload.blocks.last().unwrap().state_root != proposal.state_root
        {
            return Err(eyre::eyre!("proposal range/state_root mismatch"));
        }

        let max_ts = crate::executor::now_unix_secs()
            .max(self.runtime.read().obyte_now_ts)
            .saturating_add(MAX_BLOCK_FUTURE_DRIFT_SECS);
        let (pending, bp_check_mci, obyte_now_ts, min_prio) = {
            let rt = self.runtime.read();
            (
                rt.force_registry.pending_sorted(),
                rt.last_processed_mci.max(0) as u64 + 1,
                rt.obyte_now_ts,
                rt.force_registry.min_priority_fee_wei(),
            )
        };
        let block_pairs = self.validate_bp_blocks_and_censorship(
            &payload.blocks,
            finalized_hash,
            &gov,
            Some(max_ts),
            bp_check_mci,
            obyte_now_ts,
            &pending,
            min_prio,
        )?;

        let decision = VoteDecision {
            chain_id: self.cfg.chain_id,
            epoch: proposal.epoch,
            view: proposal.view,
            from_height: proposal.from_height,
            to_height: proposal.to_height,
            blob_sha256: proposal.blob_sha256,
            temp_data_hash: proposal.temp_data_hash,
            state_root: proposal.state_root,
            blocks: block_pairs,
        };
        let already_recorded = {
            let (result, matched) = {
                let guard = self
                    .votes
                    .as_ref()
                    .ok_or_else(|| eyre::eyre!("BP vote journal unavailable"))?
                    .lock();
                let res = guard.check_vote(&decision);
                let matched = res.is_ok()
                    && guard
                        .uncommitted_decision_for(decision.epoch, decision.view, decision.from_height)
                        .as_ref()
                        == Some(&decision);
                (res, matched)
            };
            if matches!(
                result,
                Err(DurableVoteError::Conflict { .. } | DurableVoteError::ViewTimedOut { .. })
            ) {
                self.runtime.write().signing_conflict = true;
            }
            result?;
            matched
        };

        let already_parked = already_recorded && {
            let rt = self.runtime.read();
            payload.blocks.iter().all(|blk| {
                rt.inflight_batch_blocks
                    .iter()
                    .any(|b| b.number == blk.number && b.hash == blk.hash)
            })
        };

        if !already_parked {
            // Also guard in-memory `inflight_batch_blocks` / `unbatched_soft_blocks` before
            // importing into Reth or writing to disk.
            {
                let mut rt = self.runtime.write();
                for blk in &payload.blocks {
                    let conflicts = rt
                        .inflight_batch_blocks
                        .iter()
                        .chain(&rt.unbatched_soft_blocks)
                        .any(|existing| {
                            existing.number == blk.number
                                && (existing.hash != blk.hash
                                    || existing.state_root != blk.state_root)
                        });
                    if conflicts {
                        rt.signing_conflict = true;
                        return Err(DurableVoteError::Conflict {
                            epoch: proposal.epoch,
                            view: proposal.view,
                            height: blk.number,
                        }
                        .into());
                    }
                }
            }

            self.executor.import_batch(&payload.blocks).await?;
            // Persist the archive blob before durably recording the vote so a crash
            // between the two never leaves an unrecoverable recorded vote on restart.
            self.put_archive_blocking(proposal.blob_sha256, proposal.compressed_blob.clone())
                .await?;
            self.record_vote_blocking(decision).await?;
            let raws = payload
                .blocks
                .iter()
                .flat_map(|b| b.raw_txs.iter().cloned())
                .collect::<Vec<_>>();
            self.stage_recovery_txs(&raws).await?;

            {
                let mut rt = self.runtime.write();
                let now = now_ms();
                Self::park_inflight_blocks(&mut rt, proposal.to_height);
                let mut inflight_nums: HashSet<u64> =
                    rt.inflight_batch_blocks.iter().map(|b| b.number).collect();
                for block in &payload.blocks {
                    Self::remove_soft_inclusions(&mut rt, &block.raw_txs);
                    if inflight_nums.insert(block.number) {
                        rt.inflight_batch_blocks.push(block.clone());
                    }
                }
                rt.inflight_batch_blocks.sort_by_key(|b| b.number);
                rt.inflight_since_ms.get_or_insert(now);

                // Ensure any remaining `unbatched_soft_blocks` above `proposal.to_height`
                // link contiguously onto the parked proposal tip; drain disconnected orphans cleanly.
                let mut expected_height = proposal.to_height + 1;
                let mut expected_parent = payload.blocks.last().unwrap().hash;
                let mut valid_suffix = Vec::with_capacity(rt.unbatched_soft_blocks.len());
                let mut orphaned_txs = Vec::new();
                for blk in rt.unbatched_soft_blocks.drain(..) {
                    if blk.number == expected_height && blk.parent_hash == expected_parent {
                        expected_height = blk.number + 1;
                        expected_parent = blk.hash;
                        valid_suffix.push(blk);
                    } else {
                        orphaned_txs.extend(blk.raw_txs);
                    }
                }
                rt.unbatched_soft_blocks = valid_suffix;
                if !orphaned_txs.is_empty() {
                    Self::push_reinjected_txs(&mut rt.reinjected_txs, orphaned_txs);
                }
                if rt.unbatched_soft_blocks.is_empty() {
                    rt.unbatched_since_ms = None;
                } else {
                    rt.unbatched_since_ms = Some(now);
                }
                rt.last_view_activity_ms = now;
                rt.pending_work_since_ms = None;
            }
        }

        let vote_dig = ochain_types::batch_vote_digest(
            proposal.chain_id,
            proposal.epoch,
            proposal.view,
            proposal.from_height,
            proposal.to_height,
            &proposal.blob_sha256,
            proposal.state_root,
            &proposal.temp_data_hash,
        );
        let vote = ViewVote {
            chain_id: proposal.chain_id,
            epoch: proposal.epoch,
            view: proposal.view,
            from_height: proposal.from_height,
            to_height: proposal.to_height,
            blob_sha256: proposal.blob_sha256,
            temp_data_hash: proposal.temp_data_hash,
            state_root: proposal.state_root,
            signer: self.opts.bft_keypair.pubkey_bytes(),
            signature: self.opts.bft_keypair.sign(&vote_dig),
        };
        Ok(vote)
    }
}
