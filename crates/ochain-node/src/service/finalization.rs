use super::*;

impl SharedNodeState {
    pub(super) async fn apply_obyte_batch(
        &self,
        bev: &BridgeBatchEvent,
        position: &EventPosition,
    ) -> eyre::Result<BatchApplyOutcome> {
        let (gov, version_supported, finalized_height, finalized_hash, last_valid_bp_ts) = {
            let rt = self.runtime.read();
            (
                rt.gov.clone(),
                rt.version_supported,
                rt.finalized_height,
                rt.finalized_hash,
                rt.last_valid_bp_obyte_ts,
            )
        };

        if bev.manifest.app != BATCH_APP_TAG || bev.manifest.chain_id != self.cfg.chain_id {
            return Ok(BatchApplyOutcome::IgnoredInvalid);
        }
        if gov.origin_mismatched {
            tracing::warn!(unit = %bev.unit, "Ignoring batch while governance origin is mismatched");
            return Ok(BatchApplyOutcome::IgnoredInvalid);
        }
        let to_height = bev.manifest.end_height();
        if to_height < bev.manifest.from_height {
            tracing::warn!(unit = %bev.unit, "Ignoring batch with to_height < from_height");
            return Ok(BatchApplyOutcome::IgnoredInvalid);
        }
        if to_height.saturating_sub(bev.manifest.from_height)
            >= ochain_types::MAX_BLOCKS_PER_BATCH as u64
        {
            tracing::warn!(unit = %bev.unit, "Ignoring batch exceeding max blocks per batch");
            return Ok(BatchApplyOutcome::IgnoredInvalid);
        }
        if to_height <= finalized_height {
            return Ok(BatchApplyOutcome::AlreadyCovered);
        }
        if bev.manifest.from_height != finalized_height + 1 {
            tracing::warn!(
                unit = %bev.unit,
                from = bev.manifest.from_height,
                expected = finalized_height + 1,
                "Ignoring non-contiguous or losing fork batch"
            );
            return Ok(BatchApplyOutcome::IgnoredInvalid);
        }

        let Ok(expected_sha) = bev.manifest.decode_blob_sha256() else {
            tracing::warn!(unit = %bev.unit, "Ignoring batch with invalid blob_sha256");
            return Ok(BatchApplyOutcome::IgnoredInvalid);
        };
        let Ok(manifest_state_root) = bev.manifest.decode_state_root() else {
            tracing::warn!(unit = %bev.unit, "Ignoring batch with invalid state_root");
            return Ok(BatchApplyOutcome::IgnoredInvalid);
        };

        let expected_temp_data_hash: Option<[u8; 32]> = match bev.manifest.author_kind {
            AuthorKind::Bp => {
                if gov.invalid_active_bp {
                    tracing::warn!(unit = %bev.unit, "Ignoring BP batch while active BP key is invalid");
                    return Ok(BatchApplyOutcome::IgnoredInvalid);
                }
                if !bev.authors.contains(&gov.active_bp.obyte_address)
                    || bev.manifest.epoch != gov.epoch
                {
                    tracing::warn!(unit = %bev.unit, "Ignoring batch from non-active BP or wrong epoch");
                    return Ok(BatchApplyOutcome::IgnoredInvalid);
                }
                let Ok(expected_tdh) = bev.manifest.decode_required_temp_data_hash() else {
                    tracing::warn!(unit = %bev.unit, "Ignoring BP batch missing or invalid temp_data_hash");
                    return Ok(BatchApplyOutcome::IgnoredInvalid);
                };
                if let Err(err) = verify_manifest_quorum(
                    &bev.manifest,
                    &expected_sha,
                    expected_tdh,
                    manifest_state_root,
                    &gov,
                ) {
                    tracing::warn!(unit = %bev.unit, %err, "Ignoring BP batch with invalid ViewCertificate");
                    return Ok(BatchApplyOutcome::IgnoredInvalid);
                }
                if bev.blob_base64.is_some() || bev.blob_source.as_deref() == Some("omitted") {
                    self.notify_bridge_blob_verified(expected_sha).await;
                }
                Some(expected_tdh)
            }
            AuthorKind::Peasant => {
                if bev.manifest.view != 0
                    || bev.manifest.signers != 0
                    || !bev.manifest.sigs.is_empty()
                    || bev.manifest.to_height.is_some()
                    || bev.manifest.temp_data_hash.is_some()
                    || bev.manifest.epoch != gov.epoch
                {
                    tracing::warn!(unit = %bev.unit, "Ignoring malformed peasant batch manifest");
                    return Ok(BatchApplyOutcome::IgnoredInvalid);
                }
                let window_open = self
                    .runtime
                    .read()
                    .force_registry
                    .is_peasant_window_open(bev.timestamp, last_valid_bp_ts);
                if !window_open {
                    tracing::warn!(unit = %bev.unit, "Ignoring premature peasant batch");
                    return Ok(BatchApplyOutcome::IgnoredInvalid);
                }
                None
            }
        };

        // Only halt for an unsupported version AFTER authenticating the L1 batch author
        // and quorum certificate (or open Peasant escape window).
        if !version_supported {
            tracing::warn!(
                active_version = %gov.active_version,
                "Node binary does not support active governance version; halting sync"
            );
            return Ok(BatchApplyOutcome::HaltVersion);
        }

        let is_bp = bev.manifest.author_kind == AuthorKind::Bp;
        let BlobOutcome::Valid(payload, raw_blob) = self
            .batch_payload(bev, expected_sha, expected_temp_data_hash)
            .await?
        else {
            if is_bp {
                self.mark_inflight_stale_if_rejected(
                    bev.manifest.epoch,
                    bev.manifest.view,
                    bev.manifest.from_height,
                    to_height,
                );
            }
            return Ok(BatchApplyOutcome::IgnoredInvalid);
        };
        let reject_bp = |raw_opt: Option<Vec<u8>>| async move {
            if is_bp {
                if let Some(raw) = raw_opt {
                    self.put_rejected_archive_blocking(expected_sha, raw).await?;
                }
                self.mark_inflight_stale_if_rejected(
                    bev.manifest.epoch,
                    bev.manifest.view,
                    bev.manifest.from_height,
                    to_height,
                );
            }
            Ok::<_, eyre::Report>(BatchApplyOutcome::IgnoredInvalid)
        };
        if payload.chain_id != self.cfg.chain_id
            || payload.view != bev.manifest.view
            || payload.author_kind != bev.manifest.author_kind
            || payload.version != gov.active_version
            || payload.blocks.is_empty()
            || payload.blocks.len() > ochain_types::MAX_BLOCKS_PER_BATCH
            || payload.blocks.iter().any(|b| b.raw_txs.is_empty())
        {
            tracing::warn!(unit = %bev.unit, "Ignoring batch with mismatched metadata, block count, or empty blocks");
            return reject_bp(raw_blob).await;
        }

        for blk in &payload.blocks {
            if bev.timestamp > 0
                && blk.timestamp > bev.timestamp.saturating_add(MAX_BLOCK_FUTURE_DRIFT_SECS)
            {
                tracing::warn!(
                    unit = %bev.unit,
                    height = blk.number,
                    block_ts = blk.timestamp,
                    obyte_ts = bev.timestamp,
                    "Ignoring batch with block timestamp too far ahead of Obyte L1"
                );
                return reject_bp(raw_blob).await;
            }
        }
        let (included, included_sender_nonces) = Self::collect_included_txs(&payload.blocks);

        let live_queue = {
            let _exec_guard = self.execution_guard().await?;
            let (pending_forces, min_prio) = {
                let rt = self.runtime.read();
                (
                    rt.force_registry.pending_sorted(),
                    rt.force_registry.min_priority_fee_wei(),
                )
            };
            let stale = match bev.manifest.author_kind {
                AuthorKind::Bp => {
                    if payload.epoch != gov.epoch {
                        tracing::warn!(unit = %bev.unit, "Ignoring batch with mismatched payload epoch");
                        return reject_bp(raw_blob).await;
                    }
                    let base_fee = self.executor.next_base_fee(finalized_hash)?;
                    let min_fee = u128::from(base_fee);
                    let required_max_fee = min_fee.saturating_add(min_prio);
                    let batch_mci = bev.mci.max(0) as u64;
                    let mandatory_before_mci = bev
                        .last_ball_mci
                        .map(|m| (m.max(0) as u64).clamp(batch_mci.saturating_sub(16), batch_mci))
                        .unwrap_or(batch_mci);
                    let (exec_set, stale) = self.executor.executable_forced_hashes(
                        finalized_hash,
                        &pending_forces,
                        payload.blocks.first(),
                        bev.timestamp,
                        Some((mandatory_before_mci, required_max_fee)),
                    )?;
                    let satisfied = Self::satisfied_force_hashes(
                        &included,
                        &included_sender_nonces,
                        &pending_forces,
                    );
                    let check_res = self
                        .runtime
                        .read()
                        .force_registry
                        .check_bp_batch_censorship(
                            mandatory_before_mci,
                            &satisfied,
                            &exec_set,
                            min_fee,
                        );
                    if let Err(err) = check_res {
                        tracing::warn!(unit = %bev.unit, mci = bev.mci, %err, "REJECTED CENSORING BP BATCH");
                        return reject_bp(raw_blob).await;
                    }
                    stale
                }
                AuthorKind::Peasant => {
                    if payload.epoch != gov.epoch || payload.blocks.len() != 1 {
                        tracing::warn!(unit = %bev.unit, "Ignoring multi-block or wrong-epoch peasant batch");
                        return Ok(BatchApplyOutcome::IgnoredInvalid);
                    }
                    let peasant_mci = bev.mci.max(0) as u64;
                    let expired_forces = self
                        .runtime
                        .read()
                        .force_registry
                        .expired_pending_at(peasant_mci, bev.timestamp);
                    let (exec_set, mut stale) = self.executor.executable_forced_hashes(
                        finalized_hash,
                        &expired_forces,
                        payload.blocks.first(),
                        bev.timestamp,
                        None,
                    )?;
                    if expired_forces.len() != pending_forces.len() {
                        let (_, all_stale) = self.executor.executable_forced_hashes(
                            finalized_hash,
                            &pending_forces,
                            payload.blocks.first(),
                            bev.timestamp,
                            None,
                        )?;
                        for h in all_stale {
                            if !stale.contains(&h) {
                                stale.push(h);
                            }
                        }
                    }
                    let satisfied = Self::satisfied_force_hashes(
                        &included,
                        &included_sender_nonces,
                        &pending_forces,
                    );
                    let required_hash = self.runtime.read().force_registry.required_peasant_force(
                        &exec_set,
                        peasant_mci,
                        bev.timestamp,
                        last_valid_bp_ts,
                    );
                    let Some(required_hash) = required_hash else {
                        tracing::warn!(unit = %bev.unit, "Ignoring peasant batch before executable force timeout");
                        return Ok(BatchApplyOutcome::IgnoredInvalid);
                    };
                    if !satisfied.contains(&required_hash) {
                        tracing::warn!(
                            unit = %bev.unit,
                            %required_hash,
                            "Ignoring peasant batch missing oldest required expired force tx"
                        );
                        return Ok(BatchApplyOutcome::IgnoredInvalid);
                    }
                    stale
                }
            };

            // `decode_batch` guarantees `!payload.blocks.is_empty()`.
            let first = &payload.blocks[0];
            let last = payload.blocks.last().expect("non-empty batch blocks");
            if first.parent_hash != finalized_hash
                || first.number != bev.manifest.from_height
                || last.number != to_height
                || last.state_root != manifest_state_root
            {
                tracing::warn!(unit = %bev.unit, "Ignoring batch with mismatched parent hash or height/state_root");
                return reject_bp(raw_blob).await;
            }

            let mut expected_parent = finalized_hash;
            for blk in &payload.blocks {
                if blk.parent_hash != expected_parent || blk.version != gov.active_version {
                    return reject_bp(raw_blob).await;
                }
                if is_bp && blk.fee_recipient != gov.active_bp.fee_recipient {
                    return reject_bp(raw_blob).await;
                }
                expected_parent = blk.hash;
            }

            if let Err(err) = self.executor.import_batch(&payload.blocks).await {
                if err.is::<crate::executor::InvalidWire>() {
                    tracing::warn!(unit = %bev.unit, %err, "rejected invalid wire batch");
                    return reject_bp(raw_blob).await;
                }
                return Err(err);
            }
            if let Some(raw) = raw_blob {
                self.put_archive_blocking(expected_sha, raw).await?;
                if !is_bp
                    && (bev.blob_base64.is_some()
                        || bev.blob_source.as_deref() == Some("omitted"))
                {
                    self.notify_bridge_blob_verified(expected_sha).await;
                }
            }
            self.commit_finality(
                bev,
                position,
                &payload,
                expected_sha,
                included,
                included_sender_nonces,
                stale,
            )
            .await?
        };
        for (_, raw) in live_queue {
            let _ = self.executor.submit_raw_tx(&raw).await;
        }
        Ok(BatchApplyOutcome::Applied)
    }
}

/// The durable queue includes every speculative transaction needed if recovery
/// drops the optimistic head and resumes from the confirmed head.
fn recovery_queue(rt: &RuntimeState) -> Vec<(B256, Vec<u8>)> {
    let mut queue = Vec::new();
    SharedNodeState::push_reinjected_txs(
        &mut queue,
        rt.reinjected_txs.iter().map(|(_, raw)| raw.clone()),
    );
    SharedNodeState::push_reinjected_txs(
        &mut queue,
        rt.inflight_batch_blocks
            .iter()
            .chain(&rt.unbatched_soft_blocks)
            .flat_map(|b| b.raw_txs.iter().cloned()),
    );
    queue
}

impl SharedNodeState {
    pub(super) fn snapshot(&self) -> ChainCheckpoint {
        let rt = self.runtime.read();
        ChainCheckpoint {
            chain_id: self.cfg.chain_id,
            finalized_height: rt.finalized_height,
            finalized_hash: rt.finalized_hash,
            finalized_state_root: rt.finalized_state_root,
            last_processed_mci: rt.last_processed_mci,
            partial: rt.partial.clone(),
            last_valid_bp_obyte_ts: rt.last_valid_bp_obyte_ts,
            governance: rt.gov.clone(),
            certified_view: rt.certified_view.clone(),
            batch_units: rt.batch_units.iter().cloned().collect(),
            pending_forces: rt.force_registry.pending_sorted(),
            retired_forces: rt.force_registry.retired(),
            reinject: recovery_queue(&rt)
                .into_iter()
                .map(|(_, raw)| raw)
                .collect(),
        }
    }

    pub(super) async fn save_progress(&self, ckpt: &ChainCheckpoint) -> eyre::Result<()> {
        let mut saved = self.last_saved_checkpoint.lock().await;
        if saved.as_ref() != Some(ckpt) {
            self.save_checkpoint_blocking(ckpt.clone()).await?;
            *saved = Some(ckpt.clone());
        }
        Ok(())
    }

    // Caller holds exec_lock. Extend the last committed DAG position even when
    // the bridge is partway through applying the next page.
    pub(super) async fn stage_recovery_txs(&self, raws: &[Vec<u8>]) -> eyre::Result<()> {
        if raws.is_empty() {
            return Ok(());
        }
        let mut saved = self.last_saved_checkpoint.lock().await;
        let mut checkpoint = match saved.as_ref() {
            Some(ckpt) => ckpt.clone(),
            None => self
                .checkpoint_store
                .load()?
                .unwrap_or_else(|| self.snapshot()),
        };
        let mut hashes: HashSet<_> = checkpoint
            .reinject
            .iter()
            .map(alloy_primitives::keccak256)
            .collect();
        let mut total_bytes: usize = checkpoint.reinject.iter().map(Vec::len).sum();
        let old_len = checkpoint.reinject.len();
        for raw in raws {
            if checkpoint.reinject.len() >= ochain_types::MAX_CHECKPOINT_REINJECT_TXS {
                break;
            }
            if raw.is_empty() || raw.len() > ochain_types::MAX_RAW_TX_BYTES {
                continue;
            }
            if total_bytes.saturating_add(raw.len()) > ochain_types::MAX_CHECKPOINT_REINJECT_BYTES {
                continue;
            }
            if hashes.insert(alloy_primitives::keccak256(raw)) {
                total_bytes = total_bytes.saturating_add(raw.len());
                checkpoint.reinject.push(raw.clone());
            }
        }
        if checkpoint.reinject.len() != old_len {
            self.save_checkpoint_blocking(checkpoint.clone()).await?;
            *saved = Some(checkpoint);
        }
        Self::push_reinjected_txs(
            &mut self.runtime.write().reinjected_txs,
            raws.iter().cloned(),
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_finality(
        &self,
        event: &BridgeBatchEvent,
        position: &EventPosition,
        payload: &BatchPayload,
        sha: [u8; 32],
        included: HashSet<B256>,
        included_sender_nonces: HashSet<(Address, u64)>,
        stale: Vec<B256>,
    ) -> eyre::Result<Vec<(B256, Vec<u8>)>> {
        let last = payload.blocks.last().unwrap();
        let source = self.snapshot();
        let mut target = source.clone();
        target.finalized_height = last.number;
        target.finalized_hash = last.hash;
        target.finalized_state_root = last.state_root;
        target.partial = Some(position.clone());
        target.last_processed_mci = position.mci - 1;
        let new_unit_range = BatchUnitRange {
            from_height: event.manifest.from_height,
            to_height: last.number,
            unit: event.unit.clone(),
            blob_sha256: Some(sha),
        };
        if target.batch_units.len() >= MAX_BATCH_UNITS {
            let skip = target.batch_units.len() + 1 - MAX_BATCH_UNITS;
            target.batch_units.drain(0..skip);
        }
        target.batch_units.push(new_unit_range.clone());
        if event.manifest.author_kind == AuthorKind::Bp {
            target.last_valid_bp_obyte_ts = target.last_valid_bp_obyte_ts.max(event.timestamp);
        }

        let (forces, head, reset, live_queue, durable_queue) = {
            let rt = self.runtime.read();
            let mut forces = rt.force_registry.clone();
            if !forces.is_empty() {
                for hash in payload
                    .blocks
                    .iter()
                    .flat_map(|b| &b.raw_txs)
                    .map(alloy_primitives::keccak256)
                {
                    if included.contains(&hash) {
                        forces.mark_included(hash);
                    }
                }
                let mut sender_nonce_vec: Vec<(Address, u64)> =
                    included_sender_nonces.into_iter().collect();
                sender_nonce_vec.sort_unstable();
                forces.mark_included_sender_nonces(&sender_nonce_vec, event.mci.max(0) as u64);
            }
            for hash in stale {
                forces.retire_invalid(hash);
            }

            let mut parent = last.hash;
            let mut height = last.number;
            let mut valid_tail = true;
            for b in rt
                .inflight_batch_blocks
                .iter()
                .chain(&rt.unbatched_soft_blocks)
            {
                if b.number <= last.number {
                    if let Some(canon) = b
                        .number
                        .checked_sub(event.manifest.from_height)
                        .and_then(|i| payload.blocks.get(i as usize))
                    {
                        valid_tail &= canon.hash == b.hash;
                    }
                } else {
                    valid_tail &= b.number == height + 1 && b.parent_hash == parent;
                    height = b.number;
                    parent = b.hash;
                }
            }
            let keep = valid_tail
                && rt.soft_height > last.number
                && rt.soft_height == height
                && rt.soft_hash == parent;
            let mut durable = recovery_queue(&rt);
            let executed: Vec<_> = payload
                .blocks
                .iter()
                .flat_map(|b| b.raw_txs.iter().cloned())
                .collect();
            Self::prune_reinjected_txs(&mut durable, &executed);
            let live = if keep {
                let mut q = rt.reinjected_txs.clone();
                Self::prune_reinjected_txs(&mut q, &executed);
                q
            } else {
                durable.clone()
            };
            (
                forces,
                if keep { rt.soft_hash } else { last.hash },
                !keep,
                live,
                durable,
            )
        };
        target.pending_forces = forces.pending_sorted();
        target.retired_forces = forces.retired();
        target.reinject = durable_queue.into_iter().map(|(_, raw)| raw).collect();

        if let Err(error) = self
            .prepare_checkpoint_blocking(
                source,
                PendingFinalization {
                    target: target.clone(),
                    blob_sha256: sha,
                },
            )
            .await
        {
            if !matches!(
                self.checkpoint_store.load_record(),
                Ok(ref record) if record.as_ref().is_none_or(|r| r.transition.is_none())
            ) {
                self.recovering.store(true, Ordering::Release);
            }
            return Err(error);
        }
        if let Err(err) = self.finish_finalization(head, &target).await {
            self.recovering.store(true, Ordering::Release);
            return Err(err);
        }
        if reset {
            self.executor
                .prune_speculative_headers(last.number, last.hash);
        }
        {
            let mut rt = self.runtime.write();
            rt.finalized_height = last.number;
            rt.finalized_hash = last.hash;
            rt.finalized_state_root = last.state_root;
            rt.last_valid_bp_obyte_ts = target.last_valid_bp_obyte_ts;
            rt.partial = target.partial.clone();
            rt.last_processed_mci = target.last_processed_mci;
            rt.batch_units.push_back(new_unit_range);
            while rt.batch_units.len() > MAX_BATCH_UNITS {
                rt.batch_units.pop_front();
            }
            rt.force_registry = forces;
            let prev_inflight_len = rt.inflight_batch_blocks.len();
            rt.inflight_batch_blocks
                .retain(|b| !reset && b.number > last.number);
            // Preserve original inflight deadline and mark narrowed residual ranges stale.
            if rt.inflight_batch_blocks.is_empty() {
                rt.inflight_since_ms = None;
                rt.stale_soft_chain = false;
            } else {
                rt.inflight_since_ms = Some(rt.inflight_since_ms.unwrap_or_else(now_ms));
                if rt.inflight_batch_blocks.len() < prev_inflight_len {
                    rt.stale_soft_chain = true;
                }
            }
            rt.unbatched_soft_blocks
                .retain(|b| !reset && b.number > last.number);
            if rt.unbatched_soft_blocks.is_empty() {
                rt.unbatched_since_ms = None;
            } else if rt.inflight_batch_blocks.is_empty() {
                // Reset batching timer once L1 finality clears the prior in-flight batch
                // so newly eligible unbatched blocks get a fresh seal/view-change window.
                rt.unbatched_since_ms = Some(now_ms());
            }
            if reset {
                rt.soft_hash = last.hash;
                rt.soft_height = last.number;
                rt.soft_state_root = last.state_root;
            }
            rt.publishing_quorum_since_ms = None;
            rt.reinjected_txs = live_queue.clone();
            rt.last_view_activity_ms = now_ms();
            rt.pending_work_since_ms = None;
        }
        *self.last_saved_checkpoint.lock().await = Some(target);
        self.prune_votes(last.number);
        self.recovering.store(false, Ordering::Release);
        Ok(live_queue)
    }

    async fn finish_finalization(&self, head: B256, target: &ChainCheckpoint) -> eyre::Result<()> {
        self.executor
            .update_forkchoice(head, target.finalized_hash)
            .await?;
        self.executor.verify_checkpoint_header(target)?;
        self.save_checkpoint_blocking(target.clone()).await?;
        Ok(())
    }

    pub async fn restore_checkpoint(&self) -> eyre::Result<u64> {
        let start = Instant::now();
        let _guard = self.exec_lock.lock().await;
        self.restore_record().await?;
        let elapsed = start.elapsed().as_millis() as u64;
        self.runtime.write().recovery_ms = elapsed;
        Ok(elapsed)
    }

    pub(super) async fn restore_record(&self) -> eyre::Result<()> {
        let Some(record) = self.checkpoint_store.load_record()? else {
            eyre::ensure!(
                self.executor
                    .finalized_hash()?
                    .is_none_or(|h| h == self.cfg.genesis_hash),
                "missing checkpoint for non-genesis engine finality"
            );
            self.executor
                .update_forkchoice(self.cfg.genesis_hash, self.cfg.genesis_hash)
                .await?;
            self.executor
                .prune_speculative_headers(0, self.cfg.genesis_hash);
            self.save_progress(&self.snapshot()).await?;
            self.recovering.store(false, Ordering::Release);
            return Ok(());
        };
        let parent = self
            .checkpoint_store
            .path()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        std::fs::File::open(parent)?.sync_all()?;
        let old = record.committed;
        // Validate structural & cryptographic checkpoint invariants before touching Reth!
        old.validate_for_node(self.cfg.chain_id, self.cfg.genesis_hash)
            .map_err(|e| eyre::eyre!(e))?;

        let actual = self.executor.finalized_hash()?;
        let target = if let Some(intent) = record.transition {
            let t = intent.target;
            t.validate_for_node(self.cfg.chain_id, self.cfg.genesis_hash)
                .map_err(|e| eyre::eyre!(e))?;
            eyre::ensure!(
                t.chain_id == old.chain_id && t.finalized_height > old.finalized_height,
                "inconsistent finalization intent"
            );
            if actual != Some(t.finalized_hash) {
                let blocks = self.archived_payload(intent.blob_sha256).await?;
                eyre::ensure!(
                    blocks
                        .blocks
                        .first()
                        .is_some_and(|b| b.parent_hash == old.finalized_hash)
                        && blocks
                            .blocks
                            .last()
                            .is_some_and(|b| b.hash == t.finalized_hash
                                && b.state_root == t.finalized_state_root),
                    "archived intent mismatch"
                );
                // Reth may have persisted a mid-batch block `act` inside `intent`
                // (`old.finalized_height < act < t.finalized_height`). Never regress Reth's
                // finalized marker back to `old.finalized_hash` in that case!
                let actual_in_intent = actual.and_then(|act| {
                    blocks
                        .blocks
                        .iter()
                        .find(|b| {
                            b.hash == act
                                && b.number > old.finalized_height
                                && b.number < t.finalized_height
                        })
                        .map(|b| (b.hash, b.number))
                });
                if let Some((act_hash, act_num)) = actual_in_intent {
                    if self.executor.has_header(old.finalized_hash)? {
                        eyre::ensure!(
                            self.executor.is_ancestor(old.finalized_hash, act_hash)?,
                            "Reth mid-batch finality is incompatible with committed checkpoint"
                        );
                        self.executor.verify_checkpoint_header(&old)?;
                    } else {
                        self.rebuild_missing_committed_headers(
                            &old,
                            Some(act_hash),
                            Some((act_hash, act_num)),
                        )
                        .await?;
                    }
                    self.executor.import_batch(&blocks.blocks).await?;
                } else {
                    self.ensure_committed_head(&old, actual).await?;
                    self.executor.import_batch(&blocks.blocks).await?;
                }
            }
            self.finish_finalization(t.finalized_hash, &t).await?;
            t
        } else {
            self.ensure_committed_head(&old, actual).await?;
            old
        };
        self.executor
            .prune_speculative_headers(target.finalized_height, target.finalized_hash);
        self.prune_votes_blocking(target.finalized_height).await;
        if self.votes.is_some() && target.governance.epoch > 0 {
            let min_ep = target.governance.epoch;
            self.with_vote_guard_blocking(move |g| g.advance_min_epoch(min_ep))
                .await?;
        }

        // Restore uncommitted BP batch decision from `ArchiveDb` on restart so an
        // interrupted leader finishes publishing idempotently, or flag `signing_conflict = true`
        // immediately if its signed height cannot be reconstructed!
        let restored_view = target.certified_view.as_ref().map_or(0, |c| c.next_view);
        let is_view_leader = self.opts.role == NodeRole::Bp
            && leader_for_view(restored_view, &target.governance.active_bp.cosigners)
                == Some(self.opts.bft_keypair.pubkey_bytes());
        let mut restored_blocks: Option<Vec<SoftBlockWire>> = None;
        let mut startup_signing_conflict = false;
        if self.opts.role == NodeRole::Bp
            && let Some(ref votes) = self.votes
        {
            let view_already_timed_out =
                votes.lock().highest_timeout_view(target.governance.epoch) > restored_view;
            if view_already_timed_out {
                startup_signing_conflict = true;
            } else {
                let uncommitted = votes.lock().uncommitted_decision_for(
                    target.governance.epoch,
                    restored_view,
                    target.finalized_height + 1,
                );
                if let Some(dec) = uncommitted {
                    match self
                        .archive_db
                        .get(&hex::encode(dec.blob_sha256))
                        .ok()
                        .flatten()
                        .and_then(|bytes| decode_batch(&bytes, &dec.blob_sha256).ok())
                    {
                        Some(payload)
                            if payload
                                .blocks
                                .first()
                                .is_some_and(|b| b.parent_hash == target.finalized_hash) =>
                        {
                            self.executor.import_batch(&payload.blocks).await?;
                            if is_view_leader {
                                let tip = payload.blocks.last().unwrap().hash;
                                self.executor
                                    .update_forkchoice(tip, target.finalized_hash)
                                    .await?;
                            }
                            restored_blocks = Some(payload.blocks);
                        }
                        _ => {
                            startup_signing_conflict = true;
                        }
                    }
                } else if is_view_leader
                    && votes
                        .lock()
                        .can_sign_height(
                            target.governance.epoch,
                            restored_view,
                            target.finalized_height + 1,
                        )
                        .is_err()
                {
                    startup_signing_conflict = true;
                }
            }
        }

        let reinject_to_pool: Vec<Vec<u8>> = {
            let mut rt = self.runtime.write();
            rt.certified_view = target.certified_view.clone();
            rt.view = restored_view;
            rt.signing_conflict = startup_signing_conflict;
            rt.stale_soft_chain = false;
            rt.publishing_quorum_since_ms = None;
            rt.gov = target.governance.clone();
            rt.sync_issue = rt
                .gov
                .origin_mismatched
                .then(|| "governance origin mismatch".into());
            rt.version_supported = rt.gov.is_version_supported(&self.cfg.supported_versions);
            rt.finalized_height = target.finalized_height;
            rt.finalized_hash = target.finalized_hash;
            rt.finalized_state_root = target.finalized_state_root;
            rt.soft_hash = target.finalized_hash;
            rt.soft_height = target.finalized_height;
            rt.soft_state_root = target.finalized_state_root;
            rt.inflight_batch_blocks.clear();
            rt.inflight_since_ms = None;
            rt.unbatched_soft_blocks.clear();
            rt.unbatched_since_ms = None;
            rt.pending_work_since_ms = None;
            rt.last_processed_mci = target.last_processed_mci;
            rt.partial = target.partial.clone();
            rt.batch_units = VecDeque::from(target.batch_units.clone());
            rt.last_valid_bp_obyte_ts = target.last_valid_bp_obyte_ts;
            let effective_min_prio = self.effective_force_min_priority_wei(&target.governance);
            let mut forces =
                ForceRegistry::new(self.cfg.censorship_timeout_secs, effective_min_prio);
            for h in &target.retired_forces {
                forces.retire_invalid(*h);
            }
            forces.restore_pending(target.pending_forces.clone());
            rt.force_registry = forces;
            rt.reinjected_txs = target
                .reinject
                .iter()
                .map(|raw| (alloy_primitives::keccak256(raw), raw.clone()))
                .collect();

            if let Some(blocks) = restored_blocks {
                for b in &blocks {
                    Self::remove_soft_inclusions(&mut rt, &b.raw_txs);
                }
                if is_view_leader {
                    let tip = blocks.last().unwrap();
                    rt.soft_height = tip.number;
                    rt.soft_hash = tip.hash;
                    rt.soft_state_root = tip.state_root;
                    rt.unbatched_soft_blocks = blocks;
                    rt.unbatched_since_ms = Some(now_ms());
                } else {
                    rt.inflight_batch_blocks = blocks;
                    rt.inflight_since_ms = Some(now_ms());
                }
            }
            rt.reinjected_txs.iter().map(|(_, raw)| raw.clone()).collect()
        };
        for raw in &reinject_to_pool {
            let _ = self.executor.submit_raw_tx(raw).await;
        }
        *self.last_saved_checkpoint.lock().await = Some(target);
        self.recovering.store(false, Ordering::Release);
        Ok(())
    }

    async fn archived_payload(&self, digest: [u8; 32]) -> eyre::Result<BatchPayload> {
        let bytes = self.archived_bytes(digest, None).await?;
        Ok(decode_batch(&bytes, &digest)?)
    }

    async fn rebuild_missing_committed_headers(
        &self,
        ckpt: &ChainCheckpoint,
        actual: Option<B256>,
        external_floor: Option<(B256, u64)>,
    ) -> eyre::Result<()> {
        let mut missing = Vec::new();
        let mut needed = ckpt.finalized_hash;
        for range in ckpt.batch_units.iter().rev() {
            let sha = range.blob_sha256.ok_or_else(|| {
                eyre::eyre!(
                    "legacy checkpoint lacks recovery blob for {}; replay from genesis into a fresh datadir",
                    range.unit
                )
            })?;
            let payload = self.archived_payload(sha).await?;
            eyre::ensure!(
                payload.blocks.last().is_some_and(|b| b.hash == needed),
                "archive is not on committed chain"
            );
            needed = payload.blocks[0].parent_hash;
            missing.push(payload);
            if self.executor.has_header(needed)? {
                break;
            }
        }
        eyre::ensure!(
            self.executor.has_header(needed)? && !missing.is_empty(),
            "no durable recovery ancestor in retained index; replay from genesis into a fresh datadir"
        );
        let floor_finalized = if let Some((act_hash, act_num)) = external_floor {
            eyre::ensure!(
                self.executor.is_ancestor(needed, act_hash)?,
                "Reth finality outside durable recovery prefix"
            );
            Some((act_hash, act_num))
        } else {
            let actual_in_first_batch = actual.and_then(|act| {
                missing
                    .last()
                    .and_then(|first_batch| first_batch.blocks.iter().find(|b| b.hash == act))
                    .map(|b| (b.hash, b.number))
            });
            if let Some(actual_hash) = actual {
                let valid = self.executor.is_ancestor(actual_hash, needed)?
                    || (actual_in_first_batch.is_some()
                        && self.executor.is_ancestor(needed, actual_hash)?);
                eyre::ensure!(valid, "Reth finality outside durable recovery prefix");
            }
            actual_in_first_batch
        };
        let mut ancestor = needed;
        for payload in missing.into_iter().rev() {
            let last = payload.blocks.last().unwrap();
            let hash = last.hash;
            let number = last.number;
            self.executor.import_batch(&payload.blocks).await?;
            let step_finalized = match floor_finalized {
                Some((_, act_num)) if number < act_num => None,
                Some((act_hash, _)) => Some(act_hash),
                None => Some(actual.unwrap_or(ancestor)),
            };
            if let Some(fin) = step_finalized {
                self.executor.update_forkchoice(hash, fin).await?;
            }
            ancestor = hash;
        }
        Ok(())
    }

    async fn ensure_committed_head(
        &self,
        ckpt: &ChainCheckpoint,
        actual: Option<B256>,
    ) -> eyre::Result<()> {
        if !self.executor.has_header(ckpt.finalized_hash)? {
            self.rebuild_missing_committed_headers(ckpt, actual, None)
                .await?;
        }
        if let Some(actual) = actual
            && actual != ckpt.finalized_hash
        {
            eyre::ensure!(
                self.executor.is_ancestor(actual, ckpt.finalized_hash)?,
                "Reth finality is incompatible with Ochain checkpoint"
            );
        }
        self.executor
            .update_forkchoice(ckpt.finalized_hash, ckpt.finalized_hash)
            .await?;
        self.executor.verify_checkpoint_header(ckpt)
    }
}
