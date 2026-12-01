use super::*;

// A page is measured in MCIs. Eight MCIs keep a single response bounded even
// when every MCI contains a maximum-size batch blob, while still advancing
// faster than Obyte's main-chain cadence.
const BRIDGE_EVENTS_PAGE_MCIS: &str = "8";
const MAX_BRIDGE_EVENTS_BYTES: usize = 64 * 1024 * 1024;
const MAX_SUB_MCI_PAGES_PER_TICK: usize = 64;
const MAX_TOTAL_SUB_MCI_PAGES_SCAN: usize = 4_096;

#[derive(Debug, Deserialize)]
struct BridgeEventsResponse {
    ok: bool,
    error: Option<String>,
    #[serde(default)]
    event_order_version: u8,
    #[serde(default)]
    peasant_data_version: u8,
    #[serde(default)]
    obyte_now_ts: u64,
    #[serde(default)]
    stable_mci: i64,
    #[serde(default)]
    next_mci: i64,
    #[serde(default)]
    has_more: bool,
    #[serde(default)]
    partial_mci: Option<i64>,
    #[serde(default)]
    next_after_pos: Option<usize>,
    #[serde(default)]
    batches: Vec<RawBridgeBatchEvent>,
    #[serde(default)]
    forces: Vec<RawBridgeForceEvent>,
    #[serde(default)]
    gov_events: Vec<BridgeGovEvent>,
}

#[derive(Debug, Deserialize)]
struct RawBridgeBatchEvent {
    #[serde(default)]
    message_index: u32,
    unit: String,
    mci: i64,
    #[serde(default)]
    last_ball_mci: Option<i64>,
    timestamp: u64,
    #[serde(default)]
    authors: Vec<String>,
    manifest: serde_json::Value,
    blob_base64: Option<String>,
    #[serde(default)]
    blob_source: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawBridgeForceEvent {
    #[serde(default)]
    unit: String,
    #[serde(default)]
    message_index: u32,
    mci: i64,
    timestamp: u64,
    manifest: serde_json::Value,
}

#[derive(Debug, Clone)]
pub(super) struct BridgeBatchEvent {
    pub(super) unit: String,
    pub(super) mci: i64,
    pub(super) last_ball_mci: Option<i64>,
    pub(super) timestamp: u64,
    pub(super) authors: Vec<String>,
    pub(super) manifest: BatchManifest,
    pub(super) blob_base64: Option<String>,
    pub(super) blob_source: Option<String>,
}

#[derive(Debug, Clone)]
struct BridgeForceEvent {
    unit: String,
    message_index: u32,
    mci: i64,
    timestamp: u64,
    manifest: ochain_types::ForceManifest,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct BridgeGovEvent {
    aa_response_id: i64,
    #[serde(default)]
    trigger_unit: String,
    #[serde(default)]
    aa_address: String,
    #[serde(default)]
    execution_order: Option<(u64, String, String)>,
    mci: i64,
    timestamp: u64,
    vars: serde_json::Value,
}

enum OrderedDagItem {
    Gov(BridgeGovEvent),
    Force(BridgeForceEvent),
    Batch(BridgeBatchEvent, u32),
}

impl OrderedDagItem {
    fn mci(&self) -> i64 {
        match self {
            Self::Gov(g) => g.mci,
            Self::Force(f) => f.mci,
            Self::Batch(b, _) => b.mci,
        }
    }

    fn sort_key(&self, version: u8) -> (i64, u8, u64, String, String, u32) {
        match self {
            Self::Gov(g) if version == 1 => {
                let (level, unit, path) = g
                    .execution_order
                    .as_ref()
                    .expect("validated execution order");
                (g.mci, 0, *level, unit.clone(), path.clone(), 0)
            }
            Self::Gov(g) => (
                g.mci,
                0,
                g.aa_response_id as u64,
                String::new(),
                String::new(),
                0,
            ),
            Self::Force(f) => (
                f.mci,
                1,
                0,
                if version == 0 {
                    f.manifest.tx_hash.clone()
                } else {
                    f.unit.clone()
                },
                String::new(),
                if version == 0 { 0 } else { f.message_index },
            ),
            Self::Batch(b, index) => (
                b.mci,
                2,
                0,
                b.unit.clone(),
                String::new(),
                if version == 0 { 0 } else { *index },
            ),
        }
    }

    fn position_after(
        &self,
        previous: Option<&EventPosition>,
        version: u8,
    ) -> eyre::Result<EventPosition> {
        let mci = self.mci();
        let previous = previous.filter(|p| p.mci == mci);
        let mut hash = Sha256::new();
        if let Some(p) = previous {
            hash.update(p.prefix_hash);
        }
        let identity = match (version, self) {
            // Keep the exact pre-versioned serialization for existing partial cursors.
            (0, Self::Gov(e)) => {
                #[derive(Serialize)]
                struct LegacyGov<'a> {
                    aa_response_id: i64,
                    mci: i64,
                    timestamp: u64,
                    vars: &'a serde_json::Value,
                }
                serde_json::to_vec(&(
                    "gov",
                    LegacyGov {
                        aa_response_id: e.aa_response_id,
                        mci: e.mci,
                        timestamp: e.timestamp,
                        vars: &e.vars,
                    },
                ))?
            }
            (0, Self::Force(e)) => serde_json::to_vec(&("force", e.timestamp, &e.manifest))?,
            (0, Self::Batch(e, _)) => {
                serde_json::to_vec(&("batch", &e.unit, e.timestamp, &e.authors, &e.manifest))?
            }
            (1, Self::Gov(e)) => {
                let vars = canonicalize_json(&e.vars);
                serde_json::to_vec(&(
                    "gov-v1",
                    &e.trigger_unit,
                    &e.aa_address,
                    &e.execution_order,
                    e.timestamp,
                    &vars,
                ))?
            }
            (1, Self::Force(e)) => serde_json::to_vec(&(
                "force-v1",
                &e.unit,
                e.message_index,
                e.timestamp,
                &e.manifest,
            ))?,
            (1, Self::Batch(e, index)) => serde_json::to_vec(&(
                "batch-v1",
                &e.unit,
                index,
                e.timestamp,
                &e.authors,
                &e.manifest,
            ))?,
            _ => eyre::bail!("unsupported DAG cursor version {version}"),
        };
        hash.update(identity);
        Ok(EventPosition {
            version,
            mci,
            count: previous.map_or(1, |p| p.count + 1),
            prefix_hash: B256::from(<[u8; 32]>::from(hash.finalize())),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BatchApplyOutcome {
    Applied,
    AlreadyCovered,
    IgnoredInvalid,
    HaltVersion,
}

fn canonicalize_json(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            let mut out = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                out.insert(k.clone(), canonicalize_json(v));
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

impl SharedNodeState {
    pub(super) fn effective_force_min_priority_wei(&self, gov: &GovernanceSnapshot) -> u128 {
        ochain_types::fee_policy_min_priority_wei(&gov.active_bp.fee_policy)
            .unwrap_or(self.cfg.min_force_priority_fee_wei)
            .min(self.cfg.min_force_priority_fee_wei)
    }

    pub async fn sync_from_bridge_once(&self) -> eyre::Result<()> {
        let _sync_guard = self.sync_lock.lock().await;
        if self.recovering.load(Ordering::Acquire) {
            let _exec = self.exec_lock.lock().await;
            self.restore_record().await?;
        }
        let (from_mci, resume) = {
            let rt = self.runtime.read();
            (rt.last_processed_mci, rt.partial.clone())
        };
        let mut dirty_runtime = false;
        let res = self
            .sync_from_bridge_pages(from_mci, resume, &mut dirty_runtime)
            .await;
        // If an earlier sub-page or item mutated in-memory `RuntimeState` without a
        // committed checkpoint and a subsequent sub-page/validation fails, force recovery so BFT
        // and RPC never operate on uncommitted state ahead of `last_saved_checkpoint`.
        if res.is_err() && dirty_runtime {
            self.recovering.store(true, Ordering::Release);
        }
        res
    }

    async fn sync_from_bridge_pages(
        &self,
        from_mci: i64,
        resume: Option<EventPosition>,
        dirty_runtime: &mut bool,
    ) -> eyre::Result<()> {
        let mut page_from_mci = from_mci;
        let mut after_pos: Option<usize> = None;
        let mut position: Option<EventPosition> = None;
        let mut resumed = resume.is_none();
        let mut final_next_mci;
        let mut scanned_sub_pages = 0usize;
        let mut applied_sub_pages = 0usize;

        loop {
            scanned_sub_pages += 1;
            eyre::ensure!(
                scanned_sub_pages <= MAX_TOTAL_SUB_MCI_PAGES_SCAN,
                "exceeded {MAX_TOTAL_SUB_MCI_PAGES_SCAN} scanned sub-MCI pages at MCI {}",
                page_from_mci + 1
            );

            let mut params = vec![
                ("chain_id", self.cfg.chain_id.to_string()),
                ("gov_aa", self.cfg.gov_aa.clone()),
                ("from_mci", page_from_mci.to_string()),
                ("limit", BRIDGE_EVENTS_PAGE_MCIS.to_string()),
                ("include_gov_state", "0".to_string()),
            ];
            if let Some(ap) = after_pos {
                params.push(("after_pos", ap.to_string()));
            }
            let url = crate::bridge_client::endpoint(&self.opts.bridge_url, "/events", &params)?;
            let response = crate::bridge_client::get(url)
                .timeout(Duration::from_secs(5))
                .send()
                .await
                .map_err(|err| {
                    eyre::eyre!(
                        "bridge /events request failed: {}",
                        crate::http_util::sanitize_reqwest_error(err)
                    )
                })?;
            let body = crate::http_util::read_reqwest_body_limited(
                response,
                MAX_BRIDGE_EVENTS_BYTES,
                "bridge /events response",
            )
            .await
            .map_err(|e| eyre::eyre!(e))?;
            let resp: BridgeEventsResponse = serde_json::from_slice(&body)?;

            if !resp.ok {
                return Err(eyre::eyre!(
                    "bridge /events: {}",
                    resp.error.as_deref().unwrap_or("ok=false")
                ));
            }

            if resp.obyte_now_ts > 0 {
                let mut rt = self.runtime.write();
                rt.obyte_now_ts = rt.obyte_now_ts.max(resp.obyte_now_ts);
            }

            eyre::ensure!(
                resp.event_order_version <= 1,
                "unsupported bridge event order version"
            );
            if let Some(saved) = &resume {
                eyre::ensure!(
                    saved.version <= resp.event_order_version,
                    "bridge event order version regressed"
                );
            }
            eyre::ensure!(
                resp.next_mci >= page_from_mci && resp.next_mci <= resp.stable_mci,
                "invalid stable DAG page"
            );
            if after_pos.is_some() && !resp.has_more {
                eyre::ensure!(
                    resp.next_mci == page_from_mci + 1,
                    "partial MCI continuation regressed: expected next_mci={}, got {}",
                    page_from_mci + 1,
                    resp.next_mci
                );
            }

            let version_at = |mci| {
                resume
                    .as_ref()
                    .filter(|p| p.mci == mci)
                    .map_or(resp.event_order_version, |p| p.version)
            };

            let mut items: Vec<OrderedDagItem> =
                Vec::with_capacity(resp.gov_events.len() + resp.forces.len() + resp.batches.len());
            for g in resp.gov_events {
                if g.mci < 0 {
                    continue;
                }
                if version_at(g.mci) == 1 {
                    eyre::ensure!(
                        !g.trigger_unit.is_empty()
                            && !g.aa_address.is_empty()
                            && g.execution_order.is_some(),
                        "missing canonical governance identity"
                    );
                }
                items.push(OrderedDagItem::Gov(g));
            }
            for f in resp.forces {
                if f.mci < 0 {
                    continue;
                }
                match serde_json::from_value::<ForceManifest>(f.manifest) {
                    Ok(manifest) => items.push(OrderedDagItem::Force(BridgeForceEvent {
                        unit: f.unit,
                        message_index: f.message_index,
                        mci: f.mci,
                        timestamp: f.timestamp,
                        manifest,
                    })),
                    Err(err) => {
                        tracing::warn!(mci = f.mci, %err, "Ignoring malformed force manifest");
                    }
                }
            }
            for b in resp.batches {
                if b.mci < 0 {
                    continue;
                }
                match serde_json::from_value::<BatchManifest>(b.manifest) {
                    Ok(manifest) => {
                        eyre::ensure!(
                            manifest.author_kind != AuthorKind::Peasant
                                || resp.peasant_data_version == 1,
                            "upgrade bridge to verify permanent peasant data"
                        );
                        items.push(OrderedDagItem::Batch(
                            BridgeBatchEvent {
                                unit: b.unit,
                                mci: b.mci,
                                last_ball_mci: b.last_ball_mci,
                                timestamp: b.timestamp,
                                authors: b.authors,
                                manifest,
                                blob_base64: b.blob_base64,
                                blob_source: b.blob_source,
                            },
                            b.message_index,
                        ));
                    }
                    Err(err) => {
                        tracing::warn!(unit = %b.unit, mci = b.mci, %err, "Ignoring malformed batch manifest");
                    }
                }
            }
            items.sort_by_key(|item| item.sort_key(version_at(item.mci())));

            let page_upper_mci = if resp.has_more {
                resp.partial_mci.unwrap_or(page_from_mci + 1)
            } else {
                resp.next_mci
            };

            // Pre-validate the entire page and prefix continuity before mutating state.
            let mut positions = Vec::with_capacity(items.len());
            {
                let mut check_pos = position.clone();
                let mut check_resumed = resumed;
                for item in &items {
                    let mci = item.mci();
                    eyre::ensure!(
                        mci > page_from_mci && mci <= page_upper_mci,
                        "event outside requested DAG page"
                    );
                    let next = item.position_after(check_pos.as_ref(), version_at(mci))?;
                    check_pos = Some(next.clone());
                    if !check_resumed {
                        let saved = resume.as_ref().unwrap();
                        if !(mci < saved.mci || (mci == saved.mci && next.count < saved.count)) {
                            eyre::ensure!(&next == saved, "stable DAG prefix changed at MCI {mci}");
                            check_resumed = true;
                        }
                    }
                    positions.push(next);
                }
                if !resp.has_more {
                    eyre::ensure!(check_resumed, "stable DAG page lost committed prefix");
                }
            }

            let mut page_applied_any = false;
            for (item, next) in items.iter().zip(positions) {
                let mci = item.mci();
                position = Some(next.clone());
                if !resumed {
                    let saved = resume.as_ref().unwrap();
                    if mci < saved.mci || (mci == saved.mci && next.count < saved.count) {
                        continue;
                    }
                    resumed = true;
                    continue;
                }
                page_applied_any = true;
                match self.apply_item(item, &next).await {
                    Ok(
                        outcome @ (BatchApplyOutcome::Applied
                        | BatchApplyOutcome::AlreadyCovered
                        | BatchApplyOutcome::IgnoredInvalid),
                    ) => {
                        let is_gov = matches!(item, OrderedDagItem::Gov(_));
                        let batch_committed = matches!(
                            (item, &outcome),
                            (OrderedDagItem::Batch(..), BatchApplyOutcome::Applied)
                        );
                        {
                            let mut rt = self.runtime.write();
                            rt.last_processed_mci = mci - 1;
                            rt.partial = Some(next.clone());
                        }
                        *dirty_runtime = !batch_committed;
                        if is_gov {
                            // Commit governance transitions and epoch floor immediately.
                            self.persist_cursor(mci - 1, Some(next), true).await?;
                            *dirty_runtime = false;
                        }
                    }
                    outcome => {
                        if !self.recovering.load(Ordering::Acquire) {
                            let partial =
                                self.runtime.read().partial.clone().filter(|p| p.mci == mci);
                            self.persist_cursor(mci - 1, partial, false).await?;
                            *dirty_runtime = false;
                        }
                        return outcome.map(|_| ());
                    }
                }
            }
            if page_applied_any {
                applied_sub_pages += 1;
            }

            final_next_mci = resp.next_mci;
            if resp.has_more {
                let partial_mci = resp.partial_mci.unwrap_or(page_from_mci + 1);
                eyre::ensure!(
                    partial_mci > page_from_mci && resp.next_mci == partial_mci - 1,
                    "invalid partial_mci in bridge /events response"
                );
                let next_ap = resp.next_after_pos.ok_or_else(|| {
                    eyre::eyre!("bridge /events returned has_more without next_after_pos")
                })?;
                eyre::ensure!(
                    after_pos.is_none_or(|prev| next_ap > prev),
                    "bridge /events returned non-advancing next_after_pos"
                );
                if applied_sub_pages >= MAX_SUB_MCI_PAGES_PER_TICK {
                    // Checkpoint progress cleanly instead of returning `Err`
                    // and rolling back when a single dense MCI spans > 64 sub-pages.
                    self.persist_cursor(
                        partial_mci - 1,
                        position.filter(|p| p.mci == partial_mci),
                        true,
                    )
                    .await?;
                    *dirty_runtime = false;
                    return Ok(());
                }
                page_from_mci = partial_mci - 1;
                after_pos = Some(next_ap);
            } else {
                break;
            }
        }

        if final_next_mci != from_mci || resume.is_some() || position.is_some() || *dirty_runtime {
            if let Some(p) = position.as_ref().or(resume.as_ref()) {
                eyre::ensure!(
                    final_next_mci >= p.mci,
                    "refusing to clear partial cursor at MCI {} when final_next_mci={final_next_mci}",
                    p.mci
                );
            }
            self.persist_cursor(final_next_mci, None, true).await?;
            *dirty_runtime = false;
        }
        Ok(())
    }

    async fn persist_cursor(
        &self,
        mci: i64,
        partial: Option<EventPosition>,
        preserve_origin_mismatch: bool,
    ) -> eyre::Result<()> {
        let _exec = match self.execution_guard().await {
            Ok(guard) => guard,
            Err(err) => {
                self.recovering.store(true, Ordering::Release);
                return Err(err);
            }
        };
        let mut ckpt = self.snapshot();
        if !preserve_origin_mismatch {
            // Do not brick `ochain-checkpoint.json` with `origin_mismatched = true`
            // when persisting a pre-event cursor before an uncommitted mismatch event.
            ckpt.governance.origin_mismatched = false;
        }
        ckpt.last_processed_mci = mci;
        ckpt.partial = partial.clone();
        if let Err(err) = self.save_progress(&ckpt).await {
            self.recovering.store(true, Ordering::Release);
            return Err(err);
        }
        let mut rt = self.runtime.write();
        rt.last_processed_mci = mci;
        rt.partial = partial;
        Ok(())
    }

    async fn apply_item(
        &self,
        item: &OrderedDagItem,
        position: &EventPosition,
    ) -> eyre::Result<BatchApplyOutcome> {
        match item {
            OrderedDagItem::Gov(ev) => {
                let txs = {
                    let _exec = self.execution_guard().await?;
                    let (mut gov, prev_gov, fin_hash) = {
                        let rt = self.runtime.read();
                        (rt.gov.clone(), rt.gov.clone(), rt.finalized_hash)
                    };
                    match gov.apply_aa_event(&ev.vars) {
                        Ok(true) => {
                            if let Some(l1_genesis) = gov.genesis_hash
                                && self.cfg.genesis_hash != B256::ZERO
                                && l1_genesis != self.cfg.genesis_hash
                            {
                                let msg = format!(
                                    "L1 create_chain genesis_hash {l1_genesis:#x} disagrees with local genesis {:#x}",
                                    self.cfg.genesis_hash
                                );
                                {
                                    let mut rt = self.runtime.write();
                                    rt.gov.origin_mismatched = true;
                                    rt.sync_issue = Some("governance origin mismatch".into());
                                }
                                tracing::error!(mci = ev.mci, %msg, "governance genesis_hash mismatch");
                                return Err(eyre::eyre!(msg));
                            }
                            if gov.invalid_active_bp {
                                tracing::warn!(
                                    mci = ev.mci,
                                    epoch = gov.epoch,
                                    "Active BP carries an invalid Ed25519 cosigner key; halting BP consensus until governance repair"
                                );
                            }
                            let bp_changed =
                                gov.active_bp.obyte_address != prev_gov.active_bp.obyte_address;
                            let reset_view = gov.epoch != prev_gov.epoch
                                || bp_changed
                                || gov.active_bp.cosigners != prev_gov.active_bp.cosigners
                                || gov.active_bp.threshold != prev_gov.active_bp.threshold;
                            let reset = prev_gov.requires_chain_reset(&gov);
                            if reset && let Err(err) = self.set_soft_head(fin_hash, fin_hash).await
                            {
                                self.recovering.store(true, Ordering::Release);
                                return Err(err);
                            }
                            if gov.epoch > prev_gov.epoch
                                && self.votes.is_some()
                                && let Err(err) =
                                    self.with_vote_guard(|g| g.advance_min_epoch(gov.epoch))
                            {
                                self.recovering.store(true, Ordering::Release);
                                return Err(err);
                            }
                            let new_min_prio = self.effective_force_min_priority_wei(&gov);
                            let mut rt = self.runtime.write();
                            rt.version_supported =
                                gov.is_version_supported(&self.cfg.supported_versions);
                            rt.force_registry.set_min_priority_fee_wei(new_min_prio);
                            // Never reset the censorship escape clock on BP rotation when
                            // pending forced transactions are already waiting!
                            if ev.vars["event"] == "create_chain" || rt.force_registry.is_empty() {
                                rt.last_valid_bp_obyte_ts =
                                    rt.last_valid_bp_obyte_ts.max(ev.timestamp);
                            }
                            rt.gov = gov;
                            if reset_view {
                                rt.timeout_votes.clear();
                                rt.last_timeout_sent_for = None;
                                Self::apply_view_advance(&mut rt, 0).1
                            } else if reset {
                                Self::reset_soft_tail_keeping_view(&mut rt)
                            } else {
                                Vec::new()
                            }
                        }
                        Ok(false) => Vec::new(),
                        Err(ochain_types::GovError::OriginMismatch(msg)) => {
                            {
                                let mut rt = self.runtime.write();
                                rt.gov.origin_mismatched = true;
                                rt.sync_issue = Some("governance origin mismatch".into());
                            }
                            tracing::error!(mci = ev.mci, %msg, "governance origin mismatch");
                            return Err(eyre::eyre!(msg));
                        }
                        Err(err) => {
                            tracing::warn!(mci = ev.mci, %err, "invalid governance event");
                            Vec::new()
                        }
                    }
                };
                for raw in txs {
                    let _ = self.executor.submit_raw_tx(&raw).await;
                }
            }
            OrderedDagItem::Force(fev) => {
                if fev.manifest.app != FORCE_APP_TAG || fev.manifest.chain_id != self.cfg.chain_id {
                    tracing::warn!(
                        mci = fev.mci,
                        app = %fev.manifest.app,
                        chain_id = fev.manifest.chain_id,
                        "Ignoring force event with mismatched app tag or chain_id"
                    );
                    return Ok(BatchApplyOutcome::IgnoredInvalid);
                }
                let Ok(raw_tx) = base64::engine::general_purpose::STANDARD
                    .decode(fev.manifest.raw_tx_b64.as_bytes())
                else {
                    tracing::warn!(
                        mci = fev.mci,
                        tx_hash = %fev.manifest.tx_hash,
                        "Ignoring force event with invalid base64 raw_tx"
                    );
                    return Ok(BatchApplyOutcome::IgnoredInvalid);
                };
                let (admitted, validated_sender) = {
                    let _exec = self.execution_guard().await?;
                    let (fin_hash, min_prio) = {
                        let rt = self.runtime.read();
                        (rt.finalized_hash, rt.force_registry.min_priority_fee_wei())
                    };
                    let Ok(validated) =
                        ochain_types::validate_force_tx(&raw_tx, self.cfg.chain_id, min_prio)
                    else {
                        tracing::warn!(
                            mci = fev.mci,
                            tx_hash = %fev.manifest.tx_hash,
                            "Ignoring force event failing tx validation"
                        );
                        return Ok(BatchApplyOutcome::IgnoredInvalid);
                    };
                    // Transient DB/state errors return `Err` without advancing the cursor;
                    // only deterministic `ForceSenderReject` returns `IgnoredInvalid`.
                    let sender_info = match self
                        .executor
                        .inspect_force_sender(fin_hash, &validated)?
                    {
                        Ok(info) => info,
                        Err(reject) => {
                            tracing::warn!(
                                mci = fev.mci,
                                tx_hash = %fev.manifest.tx_hash,
                                %reject,
                                "Ignoring unfunded or invalid-nonce force event"
                            );
                            return Ok(BatchApplyOutcome::IgnoredInvalid);
                        }
                    };
                    let validated_sender = validated.sender;
                    let required_max_fee =
                        u128::from(sender_info.next_base_fee).saturating_add(min_prio);
                    let mut rt = self.runtime.write();
                    let admitted = rt.force_registry.admit_force_checked(
                        validated,
                        sender_info.account_nonce,
                        sender_info.account_balance,
                        required_max_fee,
                        fev.timestamp,
                        fev.mci.max(0) as u64,
                    );
                    (admitted, validated_sender)
                };
                if admitted && Some(validated_sender) != self.opts.censor_sender {
                    let _ = self.executor.submit_raw_tx(&raw_tx).await;
                    self.produce_notify.notify_one();
                }
            }
            OrderedDagItem::Batch(bev, _) => return self.apply_obyte_batch(bev, position).await,
        }
        Ok(BatchApplyOutcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gov(id: i64, level: u64, trigger: &str) -> OrderedDagItem {
        OrderedDagItem::Gov(BridgeGovEvent {
            aa_response_id: id,
            mci: 8,
            timestamp: 100,
            trigger_unit: trigger.to_owned(),
            aa_address: "GOV".to_owned(),
            execution_order: Some((level, "ROOT".to_owned(), "PARENT/GOV".to_owned())),
            vars: serde_json::json!({"event":"register_candidate"}),
        })
    }

    #[test]
    fn canonical_governance_position_and_order_ignore_local_response_ids() {
        let first = gov(10, 4, "CHILD");
        let replay = gov(900, 4, "CHILD");
        assert_eq!(first.sort_key(1), replay.sort_key(1));
        assert_eq!(
            first.position_after(None, 1).unwrap(),
            replay.position_after(None, 1).unwrap()
        );
        assert!(first.sort_key(1) < gov(1, 9, "DIRECT").sort_key(1));
        assert_ne!(
            first.position_after(None, 1).unwrap(),
            gov(10, 4, "OTHER").position_after(None, 1).unwrap()
        );
    }

    #[test]
    fn unversioned_partial_keeps_exact_legacy_hash() {
        let event = gov(10, 4, "CHILD");
        let old_bytes = br#"["gov",{"aa_response_id":10,"mci":8,"timestamp":100,"vars":{"event":"register_candidate"}}]"#;
        let old_hash = B256::from(<[u8; 32]>::from(Sha256::digest(old_bytes)));
        let saved: EventPosition = serde_json::from_value(serde_json::json!({
            "mci":8, "count":1, "prefix_hash":old_hash
        }))
        .unwrap();
        assert_eq!(saved.version, 0);
        assert_eq!(saved, event.position_after(None, saved.version).unwrap());
        let next = gov(11, 9, "NEXT")
            .position_after(Some(&saved), saved.version)
            .unwrap();
        assert_eq!(next.version, 0);
        assert_eq!(next.count, 2);
        assert_ne!(saved, event.position_after(None, 1).unwrap());
    }

    #[test]
    fn duplicate_force_hashes_keep_distinct_l1_message_positions() {
        let manifest: ForceManifest = serde_json::from_value(serde_json::json!({
            "app":"ochain/force/v1", "chain_id":133701,
            "sender_eth":format!("0x{}", "11".repeat(20)),
            "tx_hash":format!("0x{}", "bb".repeat(32)),
            "raw_tx_b64":"AgECAw==", "max_priority_fee_wei":"1"
        }))
        .unwrap();
        let force = |unit: &str, index| {
            OrderedDagItem::Force(BridgeForceEvent {
                unit: unit.to_owned(),
                message_index: index,
                mci: 8,
                timestamp: 100,
                manifest: manifest.clone(),
            })
        };
        let first = force("A", 0);
        let other_message = force("A", 2);
        let other_unit = force("B", 0);
        assert!(first.sort_key(1) < other_message.sort_key(1));
        assert!(other_message.sort_key(1) < other_unit.sort_key(1));
        assert_ne!(
            first.position_after(None, 1).unwrap(),
            other_message.position_after(None, 1).unwrap()
        );
        assert_ne!(
            first.position_after(None, 1).unwrap(),
            other_unit.position_after(None, 1).unwrap()
        );
    }
}
