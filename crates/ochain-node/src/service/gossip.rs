use super::*;

const GOSSIP_UNSUPPORTED_COOLDOWN_SECS: u64 = 300;
const GOSSIP_RATE_LIMITED_COOLDOWN_SECS: u64 = 5;

#[derive(Clone, Copy, PartialEq, Eq)]
enum GossipAttemptOutcome {
    Delivered,
    Rejected,
    Unsupported,
    RateLimited,
    Failed,
}

// One owner awaits every bounded round; no detached per-peer senders can
// accumulate when peers are slow. Failed deliveries stay eligible until the
// transaction leaves the pool, with per-tx AND per-peer circuit-breaker backoff
// so a single dead, tarpitting, or archive-only (`404`) peer never stalls
// propagation to honest BPs.
pub(super) async fn gossip_pool_txs_once(state: &SharedNodeState, raw_txs: Vec<(B256, Vec<u8>)>) {
    let self_p2p_url = sanitize_peer_url(&state.opts.self_p2p_url);
    let local_url = sanitize_peer_url(&state.opts.local_p2p_url);
    let mut targets_set: HashSet<String> = HashSet::new();
    let mut targets: Vec<String> = Vec::new();
    for peer in state
        .opts
        .bft_peers
        .iter()
        .chain(&state.opts.archive_peers)
        .filter_map(|peer| sanitize_peer_url(peer))
        .filter(|peer| Some(peer) != self_p2p_url.as_ref() && Some(peer) != local_url.as_ref())
    {
        if targets_set.insert(peer.clone()) {
            targets.push(peer);
        }
    }
    let pool: HashSet<_> = raw_txs.iter().map(|(hash, _)| *hash).collect();
    let now = Instant::now();

    let active_targets: Vec<String> = {
        let mut peer_health = state.gossip_peer_health.lock();
        peer_health.retain(|peer, _| targets_set.contains(peer));
        targets
            .iter()
            .filter(|peer| {
                peer_health
                    .get(peer.as_str())
                    .is_none_or(|h| h.cooldown_until.is_none_or(|until| until <= now))
            })
            .cloned()
            .collect()
    };

    // Collect lightweight `(retry_at, peer_idx, tx_idx)` tuples under the
    // dedicated Mutex, then sort/truncate before cloning or hex-encoding <= TX_GOSSIP_ROUND_LIMIT items.
    let mut eligible: Vec<(Option<Instant>, usize, usize)> = {
        let mut table = state.gossipped_txs.lock();
        table.retain(|(peer, hash), _| targets_set.contains(peer) && pool.contains(hash));
        let mut eligible = Vec::new();
        for (peer_idx, peer) in active_targets.iter().enumerate() {
            let mut lookup_key = (peer.clone(), B256::ZERO);
            for (tx_idx, (hash, _)) in raw_txs.iter().enumerate() {
                lookup_key.1 = *hash;
                let delivery = table.get(&lookup_key);
                if delivery.is_none_or(|delivery| {
                    (!delivery.delivered && delivery.retry_at.is_none_or(|retry| retry <= now))
                        || (delivery.delivered
                            && delivery.delivered_at.is_some_and(|at| {
                                now.duration_since(at)
                                    >= Duration::from_secs(GOSSIP_RETRY_AFTER_ACK_SECS)
                            }))
                }) {
                    eligible.push((delivery.and_then(|d| d.retry_at), peer_idx, tx_idx));
                }
            }
        }
        eligible
    };

    eligible.sort_by_key(|(retry_at, peer_idx, tx_idx)| (*retry_at, *tx_idx, *peer_idx));
    eligible.truncate(TX_GOSSIP_ROUND_LIMIT);

    let requests: Vec<_> = eligible
        .into_iter()
        .map(|(_, peer_idx, tx_idx)| {
            let (hash, ref raw) = raw_txs[tx_idx];
            (
                (active_targets[peer_idx].clone(), hash),
                format!("0x{}", hex::encode(raw)),
            )
        })
        .collect();

    let results = futures::stream::iter(requests.into_iter().map(|(key, raw)| async move {
        let outcome = match state
            .http
            .post(format!("{}/bft/tx", key.0))
            .timeout(Duration::from_millis(600))
            .json(&json!({"raw_tx_hex": raw}))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => GossipAttemptOutcome::Delivered,
            Ok(resp)
                if matches!(
                    resp.status(),
                    reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::METHOD_NOT_ALLOWED
                ) =>
            {
                GossipAttemptOutcome::Unsupported
            }
            Ok(resp) if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS => {
                GossipAttemptOutcome::RateLimited
            }
            Ok(resp)
                if resp.status().is_client_error()
                    && resp.status() != reqwest::StatusCode::REQUEST_TIMEOUT =>
            {
                // Per-tx 400/413/422 rejections (e.g. consumed nonce during soft-block races) prove
                // the peer is responsive and MUST NOT trip the per-peer circuit breaker.
                GossipAttemptOutcome::Rejected
            }
            _ => GossipAttemptOutcome::Failed,
        };
        (key, outcome)
    }))
    .buffer_unordered(TX_GOSSIP_CONCURRENCY)
    .collect::<Vec<_>>()
    .await;

    #[derive(Default)]
    struct PeerRoundSummary {
        any_responsive: bool,
        any_unsupported: bool,
        any_rate_limited: bool,
        any_failed: bool,
    }
    let mut per_peer_round: HashMap<String, PeerRoundSummary> = HashMap::new();
    let now = Instant::now();
    {
        let mut table = state.gossipped_txs.lock();
        for (key, outcome) in results {
            let summary = per_peer_round.entry(key.0.clone()).or_default();
            match outcome {
                GossipAttemptOutcome::Delivered | GossipAttemptOutcome::Rejected => {
                    summary.any_responsive = true;
                }
                GossipAttemptOutcome::Unsupported => summary.any_unsupported = true,
                GossipAttemptOutcome::RateLimited => summary.any_rate_limited = true,
                GossipAttemptOutcome::Failed => summary.any_failed = true,
            }
            let delivered = outcome == GossipAttemptOutcome::Delivered;
            let delivery = table.entry(key).or_default();
            delivery.delivered = delivered;
            if delivered {
                delivery.delivered_at = Some(now);
                delivery.failures = 0;
                delivery.retry_at = None;
            } else {
                delivery.delivered_at = None;
                delivery.failures = delivery.failures.saturating_add(1);
                let delay = match outcome {
                    GossipAttemptOutcome::Unsupported => GOSSIP_UNSUPPORTED_COOLDOWN_SECS,
                    GossipAttemptOutcome::RateLimited => GOSSIP_RATE_LIMITED_COOLDOWN_SECS,
                    _ => (1u64 << delivery.failures.min(5)).min(30),
                };
                delivery.retry_at = Some(now + Duration::from_secs(delay));
            }
        }
    }
    {
        let mut peer_health = state.gossip_peer_health.lock();
        for (peer, summary) in per_peer_round {
            let entry = peer_health.entry(peer).or_default();
            if summary.any_responsive {
                entry.failures = 0;
                entry.cooldown_until = None;
            } else if summary.any_unsupported {
                entry.failures = 0;
                entry.cooldown_until =
                    Some(now + Duration::from_secs(GOSSIP_UNSUPPORTED_COOLDOWN_SECS));
            } else if summary.any_rate_limited && !summary.any_failed {
                entry.cooldown_until =
                    Some(now + Duration::from_secs(GOSSIP_RATE_LIMITED_COOLDOWN_SECS));
            } else if summary.any_failed {
                entry.failures = entry.failures.saturating_add(1);
                let delay = (1u64 << entry.failures.min(5)).min(30);
                entry.cooldown_until = Some(now + Duration::from_secs(delay));
            }
        }
    }
}
