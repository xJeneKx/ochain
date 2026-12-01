use super::*;

pub(super) fn verify_manifest_quorum(
    manifest: &BatchManifest,
    expected_sha: &[u8; 32],
    expected_temp_data_hash: [u8; 32],
    manifest_state_root: B256,
    gov: &GovernanceSnapshot,
) -> eyre::Result<()> {
    ViewCertificate::from_compact(
        manifest.chain_id,
        manifest.epoch,
        manifest.view,
        manifest.from_height,
        manifest.end_height(),
        *expected_sha,
        expected_temp_data_hash,
        manifest_state_root,
        manifest.signers,
        &manifest.sigs,
        gov.active_bp.threshold,
        &gov.active_bp.cosigners,
    )?;
    Ok(())
}

/// Binary-searches the largest prefix `1..=max_len` of `blocks` whose encoded batch fits
/// within `MAX_UNCOMPRESSED_BATCH_BYTES` and `MAX_COMPRESSED_BATCH_BYTES`.
pub(super) fn encode_largest_fitting_batch_prefix(
    chain_id: u64,
    epoch: u64,
    view: u64,
    version: &str,
    mut blocks: Vec<SoftBlockWire>,
) -> eyre::Result<(Vec<SoftBlockWire>, Vec<u8>, [u8; 32])> {
    if blocks.len() > ochain_types::MAX_BLOCKS_PER_BATCH {
        blocks.truncate(ochain_types::MAX_BLOCKS_PER_BATCH);
    }
    let try_len = |len: usize, src: &[SoftBlockWire]| {
        let payload = BatchPayload {
            chain_id,
            epoch,
            view,
            author_kind: AuthorKind::Bp,
            version: version.to_string(),
            blocks: src[..len].to_vec(),
        };
        encode_batch(&payload)
    };

    match try_len(blocks.len(), &blocks) {
        Ok((compressed, sha)) => return Ok((blocks, compressed, sha)),
        Err(BatchCodecError::UncompressedTooLarge | BatchCodecError::CompressedTooLarge(_))
            if blocks.len() > 1 => {}
        Err(err) => return Err(err.into()),
    }

    let (compressed_one, sha_one) = try_len(1, &blocks)?;
    let mut best_len = 1usize;
    let mut best_compressed = compressed_one;
    let mut best_sha = sha_one;
    let mut lo = 2usize;
    let mut hi = blocks.len() - 1;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        match try_len(mid, &blocks) {
            Ok((comp, sha)) => {
                best_len = mid;
                best_compressed = comp;
                best_sha = sha;
                lo = mid + 1;
            }
            Err(BatchCodecError::UncompressedTooLarge | BatchCodecError::CompressedTooLarge(_)) => {
                hi = mid - 1;
            }
            Err(err) => return Err(err.into()),
        }
    }
    blocks.truncate(best_len);
    Ok((blocks, best_compressed, best_sha))
}

impl SharedNodeState {
    pub(super) fn collect_included_txs(
        blocks: &[SoftBlockWire],
    ) -> (HashSet<B256>, HashSet<(Address, u64)>) {
        let mut included = HashSet::new();
        let mut sender_nonces = HashSet::new();
        for blk in blocks {
            for raw in &blk.raw_txs {
                if let Ok((tx, sender)) =
                    ochain_types::decode_supported_tx_2718(raw, MAX_RAW_TX_BYTES)
                {
                    included.insert(*tx.hash());
                    sender_nonces.insert((sender, tx.nonce()));
                }
            }
        }
        (included, sender_nonces)
    }

    pub(super) fn satisfied_force_hashes(
        included: &HashSet<B256>,
        included_sender_nonces: &HashSet<(Address, u64)>,
        pending: &[PendingForce],
    ) -> HashSet<B256> {
        let mut satisfied = included.clone();
        for f in pending {
            if included_sender_nonces.contains(&(f.sender, f.nonce)) {
                satisfied.insert(f.tx_hash);
            }
        }
        satisfied
    }

    /// Shared BP block-linkage, fee-recipient, version, timestamp, and force-censorship check
    /// used by `handle_batch_proposal` and `seal_and_publish_batch`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn validate_bp_blocks_and_censorship(
        &self,
        blocks: &[SoftBlockWire],
        finalized_hash: B256,
        gov: &GovernanceSnapshot,
        max_ts: Option<u64>,
        bp_check_mci: u64,
        obyte_eval_ts: u64,
        pending: &[PendingForce],
        min_prio: u128,
    ) -> eyre::Result<Vec<(u64, B256)>> {
        eyre::ensure!(
            !blocks.is_empty() && blocks.len() <= ochain_types::MAX_BLOCKS_PER_BATCH,
            "batch block count {} out of bounds (1..={})",
            blocks.len(),
            ochain_types::MAX_BLOCKS_PER_BATCH
        );
        let mut expected_parent = finalized_hash;
        let mut block_pairs = Vec::with_capacity(blocks.len());
        for blk in blocks {
            if blk.raw_txs.is_empty()
                || blk.parent_hash != expected_parent
                || blk.fee_recipient != gov.active_bp.fee_recipient
                || blk.version != gov.active_version
                || max_ts.is_some_and(|limit| blk.timestamp > limit)
            {
                return Err(eyre::eyre!(
                    "block #{} violates active BP/parent/timestamp/non-empty rules",
                    blk.number
                ));
            }
            block_pairs.push((blk.number, blk.hash));
            expected_parent = blk.hash;
        }

        if !pending.is_empty() {
            let (included, included_sender_nonces) = Self::collect_included_txs(blocks);
            let base_fee = self.executor.next_base_fee(finalized_hash)?;
            let min_fee = u128::from(base_fee);
            let required_max_fee = min_fee.saturating_add(min_prio);
            let (exec_set, _stale) = self.executor.executable_forced_hashes(
                finalized_hash,
                pending,
                blocks.first(),
                obyte_eval_ts,
                Some((bp_check_mci, required_max_fee)),
            )?;
            let effective_exec: HashSet<B256> = if let Some(c_addr) = self.opts.censor_sender {
                pending
                    .iter()
                    .filter(|f| f.sender != c_addr && exec_set.contains(&f.tx_hash))
                    .map(|f| f.tx_hash)
                    .collect()
            } else {
                exec_set
            };
            let satisfied =
                Self::satisfied_force_hashes(&included, &included_sender_nonces, pending);
            self.runtime
                .read()
                .force_registry
                .check_bp_batch_censorship(bp_check_mci, &satisfied, &effective_exec, min_fee)?;
        }

        Ok(block_pairs)
    }
}
