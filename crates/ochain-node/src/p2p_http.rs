use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use dashmap::DashMap;
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use ochain_types::{
    BatchProposal, BftSoftBlock, leader_for_view, proposal_digest, soft_block_digest, verify_sig,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::gateway::canonical_ip;
use crate::http_util::read_hyper_body_limited;
use crate::service::{NodeRole, SharedNodeState};

const MAX_P2P_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_TIMEOUT_BODY_BYTES: usize = 64 * 1024;
const MAX_GOSSIP_TX_BODY_BYTES: usize = ochain_types::MAX_RAW_TX_BYTES * 2 + 1024;
const MAX_P2P_CONNECTIONS: usize = 256;
const RESERVED_TRUSTED_P2P_CONNECTIONS: usize = 64;
const MAX_P2P_CONNS_PER_PUBLIC_IP: usize = 16;
const MAX_P2P_CONNS_PER_TRUSTED_IP: usize = 32;
const MAX_P2P_CONNS_PER_TRUSTED_MULTI_PEER_CAP: usize = 128;
const MAX_BFT_HANDLER_CONCURRENCY: usize = 16;
const MAX_TRUSTED_BFT_CONCURRENCY_PER_IP: usize = 4;
const MAX_TRUSTED_BFT_CONCURRENCY_MULTI_PEER_CAP: usize = 12;
const MAX_TRUSTED_MISC_CONCURRENCY_PER_IP: usize = 8;
const MAX_TRUSTED_MISC_CONCURRENCY_MULTI_PEER_CAP: usize = 24;
const MAX_TRUSTED_TEMP_DATA_CONCURRENCY_PER_IP: usize = 2;
const MAX_TRUSTED_TEMP_DATA_CONCURRENCY_MULTI_PEER_CAP: usize = 3;
const MAX_PUBLIC_BFT_HANDLER_CONCURRENCY: usize = 4;
const MAX_PUBLIC_BFT_CONCURRENCY_PER_IP: usize = 1;
const MAX_PUBLIC_HANDLER_CONCURRENCY: usize = 32;
const MAX_PUBLIC_MISC_CONCURRENCY_PER_IP: usize = 4;
const MAX_TEMP_DATA_ARCHIVE_CONCURRENCY: usize = 4;
const MAX_PUBLIC_TEMP_DATA_CONCURRENCY_PER_IP: usize = 1;
const P2P_BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);
const P2P_CONN_TIMEOUT: Duration = Duration::from_secs(45);
const P2P_PUBLIC_CONN_TIMEOUT: Duration = Duration::from_secs(35);
const TRUSTED_PEER_DNS_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const TX_GOSSIP_RATE_LIMIT_RPS: f64 = 20.0;
const TX_GOSSIP_RATE_LIMIT_BURST: f64 = 40.0;
const FOLLOWER_TX_GOSSIP_RATE_LIMIT_RPS: f64 = 100.0;
const FOLLOWER_TX_GOSSIP_RATE_LIMIT_BURST: f64 = 200.0;
const TRUSTED_BFT_TX_GOSSIP_RATE_LIMIT_RPS: f64 = 500.0;
const TRUSTED_BFT_TX_GOSSIP_RATE_LIMIT_BURST: f64 = 1000.0;
const MAX_TX_GOSSIP_RATE_LIMIT_BUCKETS: usize = 8_192;
const TX_GOSSIP_BUCKET_IDLE_TTL: Duration = Duration::from_secs(300);
const TX_GOSSIP_SWEEP_COOLDOWN_SECS: u64 = 5;
const PERMIT_BODY_CHUNK_BYTES: usize = 64 * 1024;

/// `bytes::Buf` chunk that carries acquired concurrency semaphore permits and per-IP slot guards
/// inside Hyper's `WriteBuf` so all leases remain held until response bytes are flushed to the
/// socket or the connection is closed/timed out.
struct PermitBytes {
    data: Bytes,
    _permits: Vec<OwnedSemaphorePermit>,
    _ip_guards: Vec<IpSlotGuard>,
}

impl Buf for PermitBytes {
    fn remaining(&self) -> usize {
        self.data.remaining()
    }

    fn chunk(&self) -> &[u8] {
        self.data.chunk()
    }

    fn advance(&mut self, cnt: usize) {
        self.data.advance(cnt);
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        self.data.copy_to_bytes(len)
    }
}

/// Response body wrapper that yields bounded chunks as `PermitBytes`, keeping acquired
/// concurrency permits and per-IP guards alive on the body and on the final queued `PermitBytes`
/// chunk until Hyper flushes the response to the TCP socket or drops the connection.
struct PermitBody {
    data: Bytes,
    permits: Vec<OwnedSemaphorePermit>,
    ip_guards: Vec<IpSlotGuard>,
}

impl PermitBody {
    fn from_bytes(data: Bytes) -> Self {
        Self {
            data,
            permits: Vec::new(),
            ip_guards: Vec::new(),
        }
    }

    #[cfg(test)]
    fn with_permits(data: Bytes, permits: Vec<OwnedSemaphorePermit>) -> Self {
        Self::with_leases(data, permits, Vec::new())
    }

    fn with_leases(
        data: Bytes,
        permits: Vec<OwnedSemaphorePermit>,
        ip_guards: Vec<IpSlotGuard>,
    ) -> Self {
        Self {
            data,
            permits,
            ip_guards,
        }
    }
}

impl Body for PermitBody {
    type Data = PermitBytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.data.is_empty() {
            return Poll::Ready(None);
        }
        let chunk = if self.data.len() > PERMIT_BODY_CHUNK_BYTES {
            PermitBytes {
                data: self.data.split_to(PERMIT_BODY_CHUNK_BYTES),
                _permits: Vec::new(),
                _ip_guards: Vec::new(),
            }
        } else {
            PermitBytes {
                data: std::mem::take(&mut self.data),
                _permits: std::mem::take(&mut self.permits),
                _ip_guards: std::mem::take(&mut self.ip_guards),
            }
        };
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.data.len() as u64)
    }
}

#[derive(Debug, Clone)]
struct TxRateBucket {
    tokens: f64,
    last_refill: Instant,
}

/// Aggregates IPv4 peers by exact address and IPv6 peers by `/64` prefix so interface-ID
/// rotation cannot bypass public per-IP connection or tx-gossip rate limits.
fn public_ip_bucket(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

fn tx_rate_limit_key(ip: IpAddr) -> IpAddr {
    public_ip_bucket(ip)
}

#[derive(Clone)]
struct TxGossipRateLimiter {
    rps: f64,
    burst: f64,
    max_buckets: usize,
    idle_ttl: Duration,
    epoch: Instant,
    last_sweep_secs: Arc<AtomicU64>,
    buckets: Arc<DashMap<IpAddr, TxRateBucket>>,
}

impl TxGossipRateLimiter {
    fn new(rps: f64, burst: f64, max_buckets: usize, idle_ttl: Duration) -> Self {
        Self {
            rps,
            burst,
            max_buckets,
            idle_ttl,
            epoch: Instant::now(),
            last_sweep_secs: Arc::new(AtomicU64::new(0)),
            buckets: Arc::new(DashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let key = tx_rate_limit_key(ip);
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.max_buckets {
            let now_secs = now.saturating_duration_since(self.epoch).as_secs();
            let last = self.last_sweep_secs.load(Ordering::Relaxed);
            if now_secs >= last.saturating_add(TX_GOSSIP_SWEEP_COOLDOWN_SECS)
                && self
                    .last_sweep_secs
                    .compare_exchange(last, now_secs, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            {
                self.buckets
                    .retain(|_, b| now.saturating_duration_since(b.last_refill) < self.idle_ttl);
            }
            if self.buckets.len() >= self.max_buckets {
                return false;
            }
        }
        let mut entry = self.buckets.entry(key).or_insert_with(|| TxRateBucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now
            .saturating_duration_since(entry.last_refill)
            .as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * self.rps).min(self.burst);
        entry.last_refill = now;
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum TimeoutWire {
    Cert(ochain_types::TimeoutCertificate),
    Vote(ochain_types::TimeoutVote),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BftStatusResponse {
    pub ok: bool,
    pub role: String,
    pub chain_id: u64,
    pub epoch: u64,
    pub view: u64,
    #[serde(default)]
    pub certified_view: Option<ochain_types::TimeoutCertificate>,
    pub pubkey: String,
    pub soft_height: u64,
    pub finalized_height: u64,
    #[serde(default)]
    pub signing_conflict: bool,
    #[serde(default)]
    pub stale_soft_chain: bool,
    #[serde(default)]
    pub recovering: bool,
    #[serde(default)]
    pub timestamp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responder_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GossipTxRequest {
    pub raw_tx_hex: String,
}

// Vec<u8> on the existing JSON wire uses at most four bytes per byte
// (a three-digit integer plus its separator); reserve space for the signed envelope.
fn request_body_limit(path: &str) -> usize {
    if path == "/bft/propose" {
        ochain_types::MAX_COMPRESSED_BATCH_BYTES * 4 + 4096
    } else if path == "/bft/soft_block" {
        // Soft blocks contain uncompressed transactions and may also carry a
        // timeout certificate with up to 32 signatures.
        ochain_types::MAX_UNCOMPRESSED_BATCH_BYTES * 4 + 16 * 1024
    } else if path == "/bft/timeout" {
        MAX_TIMEOUT_BODY_BYTES
    } else if path == "/bft/tx" {
        MAX_GOSSIP_TX_BODY_BYTES
    } else {
        MAX_P2P_BODY_BYTES
    }
}

fn json_response(status: StatusCode, value: &impl Serialize) -> Response<PermitBody> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(PermitBody::from_bytes(Bytes::from(body)))
        .unwrap()
}

fn err_response(status: StatusCode, msg: impl Into<String>) -> Response<PermitBody> {
    json_response(
        status,
        &serde_json::json!({ "ok": false, "error": msg.into() }),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerTrustTier {
    /// Configured via `--bft-peer`; eligible for reserved connection slots, `trusted_bft`
    /// concurrency (subject to per-IP caps), and bypassing public tx-gossip rate limits.
    TrustedBft { peer_count_on_ip: usize },
    /// Configured via `--follower-peer` (not in `--bft-peer`); eligible for archive/misc
    /// convenience and a dedicated follower tx-gossip rate limit, WITHOUT `trusted_bft`
    /// permits and WITHOUT consuming the 64 reserved BFT connection slots.
    TrustedFollower,
    /// Public / unconfigured caller (including `--archive-peer`, which is outbound-only).
    Public,
}

#[derive(Debug, Default, Clone)]
struct PeerTargets {
    /// Literal IP -> count of distinct `(ip, port)` peer entries targeting that IP.
    literal_ip_counts: HashMap<IpAddr, usize>,
    /// Distinct `(lowercase_host, port)` DNS peer entries.
    dns_targets: Vec<(String, u16)>,
}

#[derive(Debug, Default, Clone)]
struct TieredPeerTargets {
    bft: PeerTargets,
    follower: PeerTargets,
}

#[derive(Debug, Default, Clone)]
struct TrustedPeerSets {
    /// BFT peer IP -> count of configured `--bft-peer` endpoints resolving to this IP.
    bft_ips: HashMap<IpAddr, usize>,
    /// Follower peer IPs from `--follower-peer` (outbound-only `--archive-peer` is excluded).
    follower_ips: HashSet<IpAddr>,
}

impl TrustedPeerSets {
    fn classify(&self, peer_ip: IpAddr, archive_only: bool) -> PeerTrustTier {
        if archive_only {
            return PeerTrustTier::Public;
        }
        let canon = canonical_ip(peer_ip);
        if let Some(&count) = self.bft_ips.get(&canon) {
            PeerTrustTier::TrustedBft {
                peer_count_on_ip: count.max(1),
            }
        } else if self.follower_ips.contains(&canon) {
            PeerTrustTier::TrustedFollower
        } else {
            PeerTrustTier::Public
        }
    }
}

fn trusted_bft_conn_limit(peer_count_on_ip: usize) -> usize {
    MAX_P2P_CONNS_PER_TRUSTED_IP
        .saturating_mul(peer_count_on_ip.max(1))
        .min(MAX_P2P_CONNS_PER_TRUSTED_MULTI_PEER_CAP)
}

fn trusted_bft_concurrency_limit(peer_count_on_ip: usize) -> usize {
    MAX_TRUSTED_BFT_CONCURRENCY_PER_IP
        .saturating_mul(peer_count_on_ip.max(1))
        .min(MAX_TRUSTED_BFT_CONCURRENCY_MULTI_PEER_CAP)
}

fn trusted_misc_concurrency_limit(peer_count_on_ip: usize) -> usize {
    MAX_TRUSTED_MISC_CONCURRENCY_PER_IP
        .saturating_mul(peer_count_on_ip.max(1))
        .min(MAX_TRUSTED_MISC_CONCURRENCY_MULTI_PEER_CAP)
}

fn trusted_temp_data_concurrency_limit(peer_count_on_ip: usize) -> usize {
    MAX_TRUSTED_TEMP_DATA_CONCURRENCY_PER_IP
        .saturating_mul(peer_count_on_ip.max(1))
        .min(MAX_TRUSTED_TEMP_DATA_CONCURRENCY_MULTI_PEER_CAP)
}

fn extract_peer_targets_from_urls(urls: &[String]) -> PeerTargets {
    let mut literal_ip_counts: HashMap<IpAddr, usize> = HashMap::new();
    let mut seen_literal_endpoints: HashSet<(IpAddr, u16)> = HashSet::new();
    let mut dns_targets = Vec::new();
    let mut seen_dns = HashSet::new();
    for raw in urls {
        let Ok(url) = reqwest::Url::parse(raw.trim()) else {
            continue;
        };
        if url.scheme() != "http" && url.scheme() != "https" {
            continue;
        }
        let Some(host) = url.host_str() else {
            continue;
        };
        let port = url.port_or_known_default().unwrap_or(80);
        let clean = host.trim_matches(['[', ']']);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            let canon = canonical_ip(ip);
            if seen_literal_endpoints.insert((canon, port)) {
                *literal_ip_counts.entry(canon).or_insert(0) += 1;
            }
            continue;
        }
        let key = (clean.to_ascii_lowercase(), port);
        if seen_dns.insert(key.clone()) {
            dns_targets.push(key);
        }
    }
    PeerTargets {
        literal_ip_counts,
        dns_targets,
    }
}

/// Splits inbound trust targets into `bft_peers` vs `follower_peers` and excludes
/// `archive_peers` completely (archive peers are outbound-only SHA-256 verified blob sources).
fn extract_tiered_peer_targets(bft_peers: &[String], follower_peers: &[String]) -> TieredPeerTargets {
    TieredPeerTargets {
        bft: extract_peer_targets_from_urls(bft_peers),
        follower: extract_peer_targets_from_urls(follower_peers),
    }
}

async fn resolve_peer_ip_counts(
    targets: &PeerTargets,
    dns_cache: &mut HashMap<(String, u16), Vec<IpAddr>>,
) -> HashMap<IpAddr, usize> {
    let mut counts = targets.literal_ip_counts.clone();
    for target in &targets.dns_targets {
        let resolved = match tokio::time::timeout(
            Duration::from_secs(1),
            tokio::net::lookup_host((target.0.as_str(), target.1)),
        )
        .await
        {
            Ok(Ok(addrs)) => {
                let mut seen = HashSet::new();
                let list: Vec<IpAddr> = addrs
                    .map(|a| canonical_ip(a.ip()))
                    .filter(|ip| seen.insert(*ip))
                    .collect();
                if !list.is_empty() {
                    dns_cache.insert(target.clone(), list.clone());
                    Some(list)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(list) = resolved {
            for ip in list {
                *counts.entry(ip).or_insert(0) += 1;
            }
        } else if let Some(cached) = dns_cache.get(target) {
            for &ip in cached {
                *counts.entry(ip).or_insert(0) += 1;
            }
        }
    }
    counts
}

async fn resolve_tiered_peer_sets(
    targets: &TieredPeerTargets,
    dns_cache: &mut HashMap<(String, u16), Vec<IpAddr>>,
) -> TrustedPeerSets {
    let bft_ips = resolve_peer_ip_counts(&targets.bft, dns_cache).await;
    let follower_ips = resolve_peer_ip_counts(&targets.follower, dns_cache)
        .await
        .into_keys()
        .collect();
    TrustedPeerSets {
        bft_ips,
        follower_ips,
    }
}

struct IpSlotGuard {
    map: Arc<DashMap<IpAddr, usize>>,
    key: IpAddr,
}

impl Drop for IpSlotGuard {
    fn drop(&mut self) {
        if let dashmap::mapref::entry::Entry::Occupied(mut e) = self.map.entry(self.key) {
            if *e.get() <= 1 {
                e.remove();
            } else {
                *e.get_mut() -= 1;
            }
        }
    }
}

fn try_acquire_ip_slot(
    map: &Arc<DashMap<IpAddr, usize>>,
    key: IpAddr,
    max_slots: usize,
) -> Option<IpSlotGuard> {
    if max_slots == 0 {
        return None;
    }
    match map.entry(key) {
        dashmap::mapref::entry::Entry::Occupied(mut e) => {
            if *e.get() >= max_slots {
                return None;
            }
            *e.get_mut() += 1;
        }
        dashmap::mapref::entry::Entry::Vacant(e) => {
            e.insert(1);
        }
    }
    Some(IpSlotGuard {
        map: Arc::clone(map),
        key,
    })
}

struct HandlerPermit {
    _sem_permit: OwnedSemaphorePermit,
    _ip_guard: Option<IpSlotGuard>,
}

#[derive(Clone)]
struct P2pConnLimiter {
    total_conn_limit: Arc<Semaphore>,
    public_conn_limit: Arc<Semaphore>,
    trusted_ip_conns: Arc<DashMap<IpAddr, usize>>,
    ip_conns: Arc<DashMap<IpAddr, usize>>,
}

struct P2pConnGuard {
    _total_permit: OwnedSemaphorePermit,
    _public_permit: Option<OwnedSemaphorePermit>,
    _ip_guard: IpSlotGuard,
}

impl P2pConnLimiter {
    fn new(max_total: usize, reserved_trusted: usize) -> Self {
        Self {
            total_conn_limit: Arc::new(Semaphore::new(max_total)),
            public_conn_limit: Arc::new(Semaphore::new(max_total.saturating_sub(reserved_trusted))),
            trusted_ip_conns: Arc::new(DashMap::new()),
            ip_conns: Arc::new(DashMap::new()),
        }
    }

    fn try_acquire(&self, peer_ip: IpAddr, trust_tier: PeerTrustTier) -> Option<P2pConnGuard> {
        let total_permit = self.total_conn_limit.clone().try_acquire_owned().ok()?;
        let (public_permit, ip_guard) = match trust_tier {
            PeerTrustTier::TrustedBft { peer_count_on_ip } => {
                // Even trusted BFT cosigners are capped per IP so a single Byzantine
                // cosigner can never exhaust total_conn_limit or the 64 reserved BFT slots.
                let cap = trusted_bft_conn_limit(peer_count_on_ip);
                let guard = try_acquire_ip_slot(&self.trusted_ip_conns, canonical_ip(peer_ip), cap)?;
                (None, guard)
            }
            PeerTrustTier::TrustedFollower | PeerTrustTier::Public => {
                // Followers and public callers share public_conn_limit (never
                // consuming reserved BFT slots) and are capped per IPv4 / IPv6 `/64` bucket.
                let pub_permit = self.public_conn_limit.clone().try_acquire_owned().ok()?;
                let bucket = public_ip_bucket(peer_ip);
                let guard = try_acquire_ip_slot(&self.ip_conns, bucket, MAX_P2P_CONNS_PER_PUBLIC_IP)?;
                (Some(pub_permit), guard)
            }
        };
        Some(P2pConnGuard {
            _total_permit: total_permit,
            _public_permit: public_permit,
            _ip_guard: ip_guard,
        })
    }
}

#[derive(Clone)]
struct P2pHandlerLimits {
    trusted_bft: Arc<Semaphore>,
    trusted_bft_per_ip: Arc<DashMap<IpAddr, usize>>,
    trusted_misc: Arc<Semaphore>,
    trusted_misc_per_ip: Arc<DashMap<IpAddr, usize>>,
    trusted_temp_data_archive: Arc<Semaphore>,
    trusted_temp_data_per_ip: Arc<DashMap<IpAddr, usize>>,
    public_bft: Arc<Semaphore>,
    public_bft_per_ip: Arc<DashMap<IpAddr, usize>>,
    public: Arc<Semaphore>,
    public_misc_per_ip: Arc<DashMap<IpAddr, usize>>,
    temp_data_archive: Arc<Semaphore>,
    public_temp_data_per_ip: Arc<DashMap<IpAddr, usize>>,
    trusted_bft_tx_rate_limiter: TxGossipRateLimiter,
    follower_tx_rate_limiter: TxGossipRateLimiter,
    tx_rate_limiter: TxGossipRateLimiter,
}

impl P2pHandlerLimits {
    fn new() -> Self {
        Self {
            trusted_bft: Arc::new(Semaphore::new(MAX_BFT_HANDLER_CONCURRENCY)),
            trusted_bft_per_ip: Arc::new(DashMap::new()),
            trusted_misc: Arc::new(Semaphore::new(MAX_PUBLIC_HANDLER_CONCURRENCY)),
            trusted_misc_per_ip: Arc::new(DashMap::new()),
            trusted_temp_data_archive: Arc::new(Semaphore::new(MAX_TEMP_DATA_ARCHIVE_CONCURRENCY)),
            trusted_temp_data_per_ip: Arc::new(DashMap::new()),
            public_bft: Arc::new(Semaphore::new(MAX_PUBLIC_BFT_HANDLER_CONCURRENCY)),
            public_bft_per_ip: Arc::new(DashMap::new()),
            public: Arc::new(Semaphore::new(MAX_PUBLIC_HANDLER_CONCURRENCY)),
            public_misc_per_ip: Arc::new(DashMap::new()),
            temp_data_archive: Arc::new(Semaphore::new(MAX_TEMP_DATA_ARCHIVE_CONCURRENCY)),
            public_temp_data_per_ip: Arc::new(DashMap::new()),
            trusted_bft_tx_rate_limiter: TxGossipRateLimiter::new(
                TRUSTED_BFT_TX_GOSSIP_RATE_LIMIT_RPS,
                TRUSTED_BFT_TX_GOSSIP_RATE_LIMIT_BURST,
                MAX_TX_GOSSIP_RATE_LIMIT_BUCKETS,
                TX_GOSSIP_BUCKET_IDLE_TTL,
            ),
            follower_tx_rate_limiter: TxGossipRateLimiter::new(
                FOLLOWER_TX_GOSSIP_RATE_LIMIT_RPS,
                FOLLOWER_TX_GOSSIP_RATE_LIMIT_BURST,
                MAX_TX_GOSSIP_RATE_LIMIT_BUCKETS,
                TX_GOSSIP_BUCKET_IDLE_TTL,
            ),
            tx_rate_limiter: TxGossipRateLimiter::new(
                TX_GOSSIP_RATE_LIMIT_RPS,
                TX_GOSSIP_RATE_LIMIT_BURST,
                MAX_TX_GOSSIP_RATE_LIMIT_BUCKETS,
                TX_GOSSIP_BUCKET_IDLE_TTL,
            ),
        }
    }

    fn try_acquire_bft(&self, peer_ip: IpAddr, trust_tier: PeerTrustTier) -> Option<HandlerPermit> {
        match trust_tier {
            PeerTrustTier::TrustedBft { peer_count_on_ip } => {
                let ip_cap = trusted_bft_concurrency_limit(peer_count_on_ip);
                let ip_guard =
                    try_acquire_ip_slot(&self.trusted_bft_per_ip, canonical_ip(peer_ip), ip_cap)?;
                let sem_permit = self.trusted_bft.clone().try_acquire_owned().ok()?;
                Some(HandlerPermit {
                    _sem_permit: sem_permit,
                    _ip_guard: Some(ip_guard),
                })
            }
            PeerTrustTier::TrustedFollower | PeerTrustTier::Public => {
                let ip_guard = try_acquire_ip_slot(
                    &self.public_bft_per_ip,
                    public_ip_bucket(peer_ip),
                    MAX_PUBLIC_BFT_CONCURRENCY_PER_IP,
                )?;
                let sem_permit = self.public_bft.clone().try_acquire_owned().ok()?;
                Some(HandlerPermit {
                    _sem_permit: sem_permit,
                    _ip_guard: Some(ip_guard),
                })
            }
        }
    }

    fn try_acquire_status(
        &self,
        peer_ip: IpAddr,
        trust_tier: PeerTrustTier,
    ) -> Option<HandlerPermit> {
        match trust_tier {
            PeerTrustTier::TrustedBft { peer_count_on_ip } => {
                let ip_cap = trusted_bft_concurrency_limit(peer_count_on_ip);
                let ip_guard =
                    try_acquire_ip_slot(&self.trusted_bft_per_ip, canonical_ip(peer_ip), ip_cap)?;
                let sem_permit = self.trusted_bft.clone().try_acquire_owned().ok()?;
                Some(HandlerPermit {
                    _sem_permit: sem_permit,
                    _ip_guard: Some(ip_guard),
                })
            }
            PeerTrustTier::TrustedFollower | PeerTrustTier::Public => {
                self.try_acquire_misc(peer_ip, trust_tier)
            }
        }
    }

    fn try_acquire_misc(
        &self,
        peer_ip: IpAddr,
        trust_tier: PeerTrustTier,
    ) -> Option<HandlerPermit> {
        match trust_tier {
            PeerTrustTier::TrustedBft { peer_count_on_ip } => {
                let ip_cap = trusted_misc_concurrency_limit(peer_count_on_ip);
                let ip_guard =
                    try_acquire_ip_slot(&self.trusted_misc_per_ip, canonical_ip(peer_ip), ip_cap)?;
                let sem_permit = self.trusted_misc.clone().try_acquire_owned().ok()?;
                Some(HandlerPermit {
                    _sem_permit: sem_permit,
                    _ip_guard: Some(ip_guard),
                })
            }
            PeerTrustTier::TrustedFollower => {
                let ip_guard = try_acquire_ip_slot(
                    &self.trusted_misc_per_ip,
                    canonical_ip(peer_ip),
                    MAX_TRUSTED_MISC_CONCURRENCY_PER_IP,
                )?;
                let sem_permit = self.trusted_misc.clone().try_acquire_owned().ok()?;
                Some(HandlerPermit {
                    _sem_permit: sem_permit,
                    _ip_guard: Some(ip_guard),
                })
            }
            PeerTrustTier::Public => {
                let ip_guard = try_acquire_ip_slot(
                    &self.public_misc_per_ip,
                    public_ip_bucket(peer_ip),
                    MAX_PUBLIC_MISC_CONCURRENCY_PER_IP,
                )?;
                let sem_permit = self.public.clone().try_acquire_owned().ok()?;
                Some(HandlerPermit {
                    _sem_permit: sem_permit,
                    _ip_guard: Some(ip_guard),
                })
            }
        }
    }

    fn try_acquire_archive_batch(
        &self,
        peer_ip: IpAddr,
        trust_tier: PeerTrustTier,
    ) -> Option<(Vec<OwnedSemaphorePermit>, Vec<IpSlotGuard>)> {
        let permit = self.try_acquire_misc(peer_ip, trust_tier)?;
        Some((
            vec![permit._sem_permit],
            permit._ip_guard.into_iter().collect(),
        ))
    }

    fn try_acquire_archive_temp_data(
        &self,
        peer_ip: IpAddr,
        trust_tier: PeerTrustTier,
    ) -> Option<(Vec<OwnedSemaphorePermit>, Vec<IpSlotGuard>)> {
        let (temp_ip_guard, temp_permit) = match trust_tier {
            PeerTrustTier::TrustedBft { peer_count_on_ip } => {
                let cap = trusted_temp_data_concurrency_limit(peer_count_on_ip);
                let ip_guard = try_acquire_ip_slot(
                    &self.trusted_temp_data_per_ip,
                    canonical_ip(peer_ip),
                    cap,
                )?;
                let sem = self
                    .trusted_temp_data_archive
                    .clone()
                    .try_acquire_owned()
                    .ok()?;
                (ip_guard, sem)
            }
            PeerTrustTier::TrustedFollower => {
                let ip_guard = try_acquire_ip_slot(
                    &self.trusted_temp_data_per_ip,
                    canonical_ip(peer_ip),
                    MAX_TRUSTED_TEMP_DATA_CONCURRENCY_PER_IP,
                )?;
                let sem = self
                    .trusted_temp_data_archive
                    .clone()
                    .try_acquire_owned()
                    .ok()?;
                (ip_guard, sem)
            }
            PeerTrustTier::Public => {
                let ip_guard = try_acquire_ip_slot(
                    &self.public_temp_data_per_ip,
                    public_ip_bucket(peer_ip),
                    MAX_PUBLIC_TEMP_DATA_CONCURRENCY_PER_IP,
                )?;
                let sem = self.temp_data_archive.clone().try_acquire_owned().ok()?;
                (ip_guard, sem)
            }
        };
        let misc_permit = self.try_acquire_misc(peer_ip, trust_tier)?;
        let mut ip_guards = vec![temp_ip_guard];
        if let Some(g) = misc_permit._ip_guard {
            ip_guards.push(g);
        }
        Some((vec![temp_permit, misc_permit._sem_permit], ip_guards))
    }

    fn allow_tx_gossip(&self, peer_ip: IpAddr, trust_tier: PeerTrustTier) -> bool {
        match trust_tier {
            PeerTrustTier::TrustedBft { .. } => self.trusted_bft_tx_rate_limiter.allow(peer_ip),
            PeerTrustTier::TrustedFollower => self.follower_tx_rate_limiter.allow(peer_ip),
            PeerTrustTier::Public => self.tx_rate_limiter.allow(peer_ip),
        }
    }
}

fn decode_and_preverify_soft_block(
    body: Vec<u8>,
    expected_chain_id: u64,
    expected_epoch: u64,
    min_view: u64,
    cosigners: Vec<[u8; 32]>,
) -> Result<BftSoftBlock, String> {
    let msg: BftSoftBlock =
        serde_json::from_slice(&body).map_err(|e| format!("invalid soft_block json: {e}"))?;
    drop(body);
    if msg.chain_id != expected_chain_id {
        return Err("wrong chain_id".to_string());
    }
    if msg.epoch != expected_epoch {
        return Err("stale epoch in soft block".to_string());
    }
    if msg.view < min_view {
        return Err("stale follower soft block view".to_string());
    }
    if Some(msg.signer_pubkey) != leader_for_view(msg.view, &cosigners) {
        return Err("soft block signer is not view leader".to_string());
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
        .map_err(|e| format!("soft block signature invalid: {e}"))?;
    Ok(msg)
}

fn decode_and_preverify_proposal(
    body: Vec<u8>,
    expected_chain_id: u64,
    cosigners: Vec<[u8; 32]>,
) -> Result<BatchProposal, String> {
    let proposal: BatchProposal =
        serde_json::from_slice(&body).map_err(|e| format!("invalid proposal json: {e}"))?;
    drop(body);
    if proposal.chain_id != expected_chain_id {
        return Err("wrong chain_id".to_string());
    }
    if !cosigners.contains(&proposal.proposer) {
        return Err("proposer is not an active cosigner".to_string());
    }
    let prop_dig = proposal_digest(
        proposal.chain_id,
        proposal.epoch,
        proposal.view,
        proposal.from_height,
        proposal.to_height,
        &proposal.blob_sha256,
        proposal.state_root,
        &proposal.temp_data_hash,
    );
    verify_sig(&proposal.proposer, &prop_dig, &proposal.proposer_sig)
        .map_err(|e| format!("invalid proposer sig: {e}"))?;
    Ok(proposal)
}

async fn handle_p2p(
    state: Arc<SharedNodeState>,
    limits: P2pHandlerLimits,
    peer_ip: IpAddr,
    trust_tier: PeerTrustTier,
    archive_only: bool,
    req: Request<Incoming>,
) -> Response<PermitBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if method == Method::GET && path.starts_with("/archive/batch/") {
        let Some((permits, ip_guards)) = limits.try_acquire_archive_batch(peer_ip, trust_tier)
        else {
            return err_response(StatusCode::SERVICE_UNAVAILABLE, "archive handler busy");
        };
        let sha = path.trim_start_matches("/archive/batch/").to_string();
        let st = Arc::clone(&state);
        return match tokio::task::spawn_blocking(move || {
            let res = st.archive_db.get(&sha);
            (permits, ip_guards, res)
        })
        .await
        {
            Ok((permits, ip_guards, Ok(Some(blob)))) => Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/octet-stream")
                .body(PermitBody::with_leases(
                    Bytes::from(blob),
                    permits,
                    ip_guards,
                ))
                .unwrap(),
            Ok((_permits, _ip_guards, Ok(None))) => {
                err_response(StatusCode::NOT_FOUND, "batch blob not found")
            }
            Ok((_permits, _ip_guards, Err(e))) => {
                err_response(StatusCode::BAD_REQUEST, e.to_string())
            }
            Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
    }

    if method == Method::GET && path.starts_with("/archive/temp_data/") {
        let Some((permits, ip_guards)) = limits.try_acquire_archive_temp_data(peer_ip, trust_tier)
        else {
            return err_response(StatusCode::SERVICE_UNAVAILABLE, "archive handler busy");
        };
        let sha = path.trim_start_matches("/archive/temp_data/").to_string();
        let st = Arc::clone(&state);
        return match tokio::task::spawn_blocking(move || {
            let res = st.archive_db.get_temp_data(&sha);
            (permits, ip_guards, res)
        })
        .await
        {
            Ok((permits, ip_guards, Ok(Some(blob)))) => Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/octet-stream")
                .body(PermitBody::with_leases(
                    Bytes::from(blob),
                    permits,
                    ip_guards,
                ))
                .unwrap(),
            Ok((_permits, _ip_guards, Ok(None))) => {
                err_response(StatusCode::NOT_FOUND, "temp_data preimage not found")
            }
            Ok((_permits, _ip_guards, Err(e))) => {
                err_response(StatusCode::BAD_REQUEST, e.to_string())
            }
            Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
    }

    if archive_only {
        return err_response(StatusCode::NOT_FOUND, "unknown endpoint");
    }

    if method == Method::GET && path == "/bft/status" {
        let Some(_permit) = limits.try_acquire_status(peer_ip, trust_tier) else {
            return err_response(StatusCode::SERVICE_UNAVAILABLE, "status handler busy");
        };
        let challenge = req.uri().query().and_then(|q| {
            q.split('&')
                .find_map(|kv| kv.strip_prefix("challenge="))
                .filter(|s| {
                    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_hexdigit())
                })
        });
        let status = state.bft_status_for_challenge(challenge);
        return json_response(StatusCode::OK, &status);
    }

    if state.recovering.load(std::sync::atomic::Ordering::Acquire) {
        return err_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "checkpoint recovery in progress",
        );
    }
    if method != Method::POST {
        return err_response(StatusCode::NOT_FOUND, "unknown endpoint");
    }

    let is_bft_route = matches!(
        path.as_str(),
        "/bft/soft_block" | "/bft/propose" | "/bft/timeout"
    );
    if !is_bft_route && path != "/bft/tx" {
        return err_response(StatusCode::NOT_FOUND, "unknown endpoint");
    }
    if path == "/bft/propose" && state.opts.role != NodeRole::Bp {
        return err_response(
            StatusCode::BAD_REQUEST,
            "only BP cosigners vote on proposals",
        );
    }
    if path == "/bft/tx" && !limits.allow_tx_gossip(peer_ip, trust_tier) {
        return err_response(
            StatusCode::TOO_MANY_REQUESTS,
            "tx gossip rate limit exceeded",
        );
    }

    // Acquire isolated trusted-BFT (with per-IP cap) vs public-BFT vs misc
    // handler permits BEFORE reading request bodies so Slowloris callers or a single Byzantine
    // cosigner can never starve honest BFT peers.
    let permit = if is_bft_route {
        let Some(p) = limits.try_acquire_bft(peer_ip, trust_tier) else {
            return err_response(StatusCode::SERVICE_UNAVAILABLE, "P2P handler busy");
        };
        p
    } else {
        let Some(p) = limits.try_acquire_misc(peer_ip, trust_tier) else {
            return err_response(StatusCode::SERVICE_UNAVAILABLE, "P2P handler busy");
        };
        p
    };

    let limit = request_body_limit(&path);
    let body = match read_hyper_body_limited(req, limit, P2P_BODY_READ_TIMEOUT, "P2P body").await {
        Ok(b) => b,
        Err((code, msg)) => return err_response(code, msg),
    };

    match path.as_str() {
        "/bft/soft_block" => {
            let (chain_id, epoch, min_view, cosigners, halted, ver_ok) = {
                let rt = state.runtime.read();
                (
                    state.cfg.chain_id,
                    rt.gov.epoch,
                    rt.view,
                    rt.gov.active_bp.cosigners.clone(),
                    rt.gov.origin_mismatched || rt.gov.invalid_active_bp,
                    rt.version_supported,
                )
            };
            if halted {
                return err_response(StatusCode::BAD_REQUEST, "governance halted");
            }
            if !ver_ok {
                return err_response(StatusCode::BAD_REQUEST, "unsupported protocol version");
            }
            let parsed = tokio::task::spawn_blocking(move || {
                let res = decode_and_preverify_soft_block(body, chain_id, epoch, min_view, cosigners);
                (permit, res)
            })
            .await;
            let (permit, msg) = match parsed {
                Ok((p, Ok(m))) => (p, m),
                Ok((_p, Err(msg))) => return err_response(StatusCode::BAD_REQUEST, msg),
                Err(e) => return err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            };
            let st = Arc::clone(&state);
            match tokio::spawn(async move {
                let _permit = permit;
                st.handle_soft_block(msg).await
            })
            .await
            {
                Ok(Ok(_)) => json_response(StatusCode::OK, &serde_json::json!({ "ok": true })),
                Ok(Err(e)) => err_response(StatusCode::BAD_REQUEST, e.to_string()),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            }
        }
        "/bft/propose" => {
            let (chain_id, cosigners, halted, ver_ok) = {
                let rt = state.runtime.read();
                (
                    state.cfg.chain_id,
                    rt.gov.active_bp.cosigners.clone(),
                    rt.gov.origin_mismatched || rt.gov.invalid_active_bp,
                    rt.version_supported,
                )
            };
            if halted {
                return err_response(StatusCode::BAD_REQUEST, "governance halted");
            }
            if !ver_ok {
                return err_response(
                    StatusCode::BAD_REQUEST,
                    "node does not support active version",
                );
            }
            let parsed = tokio::task::spawn_blocking(move || {
                let res = decode_and_preverify_proposal(body, chain_id, cosigners);
                (permit, res)
            })
            .await;
            let (permit, proposal) = match parsed {
                Ok((p, Ok(prop))) => (p, prop),
                Ok((_p, Err(msg))) => return err_response(StatusCode::BAD_REQUEST, msg),
                Err(e) => return err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            };
            let st = Arc::clone(&state);
            match tokio::spawn(async move {
                let _permit = permit;
                st.handle_batch_proposal(proposal).await
            })
            .await
            {
                Ok(Ok(vote)) => json_response(StatusCode::OK, &vote),
                Ok(Err(e)) => err_response(StatusCode::BAD_REQUEST, e.to_string()),
                Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            }
        }
        "/bft/timeout" => match serde_json::from_slice::<TimeoutWire>(&body) {
            Ok(wire) => {
                drop(body);
                let st = Arc::clone(&state);
                match tokio::spawn(async move {
                    let _permit = permit;
                    st.handle_timeout_wire(wire).await
                })
                .await
                {
                    Ok(Ok(cert_opt)) => json_response(
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "certificate": cert_opt }),
                    ),
                    Ok(Err(e)) => err_response(StatusCode::BAD_REQUEST, e.to_string()),
                    Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
                }
            }
            Err(e) => err_response(
                StatusCode::BAD_REQUEST,
                format!("invalid timeout json: {e}"),
            ),
        },
        "/bft/tx" => match serde_json::from_slice::<GossipTxRequest>(&body) {
            Ok(gossip) => {
                drop(body);
                let st = Arc::clone(&state);
                let raw_hex = gossip.raw_tx_hex;
                match tokio::spawn(async move {
                    let _permit = permit;
                    st.handle_gossip_tx(&raw_hex).await
                })
                .await
                {
                    Ok(Ok(hash)) => json_response(
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "tx_hash": format!("{hash:#x}") }),
                    ),
                    Ok(Err(e)) => err_response(StatusCode::BAD_REQUEST, e.to_string()),
                    Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
                }
            }
            Err(e) => err_response(StatusCode::BAD_REQUEST, format!("invalid tx json: {e}")),
        },
        _ => err_response(StatusCode::NOT_FOUND, "unknown endpoint"),
    }
}

pub async fn run_p2p_server(
    listener: TcpListener,
    state: Arc<SharedNodeState>,
    shutdown: watch::Receiver<bool>,
) -> eyre::Result<()> {
    run_p2p_server_inner(listener, state, shutdown, false).await
}

pub async fn run_archive_server(
    listener: TcpListener,
    state: Arc<SharedNodeState>,
    shutdown: watch::Receiver<bool>,
) -> eyre::Result<()> {
    run_p2p_server_inner(listener, state, shutdown, true).await
}

async fn run_p2p_server_inner(
    listener: TcpListener,
    state: Arc<SharedNodeState>,
    mut shutdown: watch::Receiver<bool>,
    archive_only: bool,
) -> eyre::Result<()> {
    let addr = listener.local_addr()?;
    let conn_limiter = P2pConnLimiter::new(MAX_P2P_CONNECTIONS, RESERVED_TRUSTED_P2P_CONNECTIONS);
    let handler_limits = P2pHandlerLimits::new();

    let peer_targets = if archive_only {
        TieredPeerTargets::default()
    } else {
        extract_tiered_peer_targets(&state.opts.bft_peers, &state.opts.follower_peers)
    };
    let mut dns_cache: HashMap<(String, u16), Vec<IpAddr>> = HashMap::new();
    let initial_trusted = if archive_only {
        TrustedPeerSets::default()
    } else {
        resolve_tiered_peer_sets(&peer_targets, &mut dns_cache).await
    };
    let trusted_peers = Arc::new(RwLock::new(initial_trusted));

    let has_dns_targets = !archive_only
        && (!peer_targets.bft.dns_targets.is_empty()
            || !peer_targets.follower.dns_targets.is_empty());
    let dns_refresh_handle = if has_dns_targets {
        let refresh_peers = Arc::clone(&trusted_peers);
        let mut refresh_shutdown = shutdown.clone();
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(TRUSTED_PEER_DNS_REFRESH_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = refresh_shutdown.changed() => {
                        if *refresh_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let updated =
                            resolve_tiered_peer_sets(&peer_targets, &mut dns_cache).await;
                        *refresh_peers.write() = updated;
                    }
                }
            }
        }))
    } else {
        None
    };

    if archive_only {
        tracing::info!(%addr, "Read-only public archive HTTP server listening");
    } else {
        tracing::info!(%addr, "P2P/archive HTTP server listening");
    }

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(conn) => conn,
                    Err(err) => {
                        tracing::warn!(?err, "P2P accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let peer_ip = canonical_ip(peer_addr.ip());
                let trust_tier = trusted_peers.read().classify(peer_ip, archive_only);
                let Some(conn_guard) = conn_limiter.try_acquire(peer_ip, trust_tier) else {
                    drop(stream);
                    continue;
                };

                let st = Arc::clone(&state);
                let limits = handler_limits.clone();
                let conn_timeout = match trust_tier {
                    PeerTrustTier::TrustedBft { .. } => P2P_CONN_TIMEOUT,
                    PeerTrustTier::TrustedFollower | PeerTrustTier::Public => {
                        P2P_PUBLIC_CONN_TIMEOUT
                    }
                };
                tokio::spawn(async move {
                    let _conn_guard = conn_guard;
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| {
                        let st_inner = Arc::clone(&st);
                        let lim_inner = limits.clone();
                        async move {
                            Ok::<_, hyper::Error>(
                                handle_p2p(
                                    st_inner,
                                    lim_inner,
                                    peer_ip,
                                    trust_tier,
                                    archive_only,
                                    req,
                                )
                                .await,
                            )
                        }
                    });
                    match tokio::time::timeout(
                        conn_timeout,
                        http1::Builder::new()
                            .keep_alive(false)
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5))
                            .serve_connection(io, svc),
                    )
                    .await
                    {
                        Ok(Err(err)) => tracing::debug!(?err, "P2P HTTP connection closed"),
                        Err(_) => tracing::debug!("P2P HTTP connection timed out"),
                        Ok(Ok(())) => {}
                    }
                });
            }
        }
    }
    if let Some(handle) = dns_refresh_handle {
        handle.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compressible_soft_block_fits_json_transport() {
        use alloy_consensus::{SignableTransaction, TxEip1559};
        use alloy_eips::eip2718::Encodable2718;
        use alloy_primitives::{Address, B256, TxKind};
        use alloy_signer::SignerSync;
        use alloy_signer_local::PrivateKeySigner;
        use ochain_types::{AuthorKind, BatchPayload, BftSoftBlock, SoftBlockWire};

        let signer = PrivateKeySigner::from_slice(&[0x11; 32]).unwrap();
        let raw_txs = (0..20)
            .map(|nonce| {
                let tx = TxEip1559 {
                    chain_id: 424242,
                    nonce,
                    gas_limit: 1_221_000,
                    max_fee_per_gas: 2_000_000_000,
                    max_priority_fee_per_gas: 1_000_000_000,
                    to: TxKind::Call(Address::repeat_byte(0x22)),
                    input: vec![0; 120_000].into(),
                    ..Default::default()
                };
                let sig = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
                alloy_consensus::TxEnvelope::Eip1559(tx.into_signed(sig)).encoded_2718()
            })
            .collect();
        let block = SoftBlockWire {
            number: 1,
            hash: B256::ZERO,
            parent_hash: B256::ZERO,
            timestamp: 1,
            fee_recipient: Address::ZERO,
            version: "v1".into(),
            extra_data: b"v1".to_vec(),
            raw_txs,
            state_root: B256::ZERO,
            gas_used: 24_420_000,
            base_fee_per_gas: 1,
        };
        // The protocol codec accepts these bytes, despite their much larger JSON
        // representation on the soft-block route.
        ochain_types::encode_batch(&BatchPayload {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            author_kind: AuthorKind::Bp,
            version: "v1".into(),
            blocks: vec![block.clone()],
        })
        .unwrap();
        let msg = BftSoftBlock {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            certified_view: None,
            block,
            signer_pubkey: [0; 32],
            signature: vec![0; 64],
        };
        let len = serde_json::to_vec(&msg).unwrap().len();
        assert!(len > MAX_P2P_BODY_BYTES);
        assert!(len <= request_body_limit("/bft/soft_block"));
    }

    #[test]
    fn largest_proposal_fits_the_json_transport() {
        use alloy_primitives::B256;
        let proposal = ochain_types::BatchProposal {
            chain_id: u64::MAX,
            epoch: u64::MAX,
            view: u64::MAX,
            from_height: u64::MAX,
            to_height: u64::MAX,
            blob_sha256: [255; 32],
            temp_data_hash: [255; 32],
            state_root: B256::repeat_byte(255),
            compressed_blob: vec![255; ochain_types::MAX_COMPRESSED_BATCH_BYTES],
            proposer: [255; 32],
            proposer_sig: vec![255; 64],
        };
        let len = serde_json::to_vec(&proposal).unwrap().len();
        assert!(len > MAX_P2P_BODY_BYTES && len <= request_body_limit("/bft/propose"));
        assert_eq!(request_body_limit("/bft/tx"), MAX_GOSSIP_TX_BODY_BYTES);
        assert_eq!(request_body_limit("/bft/timeout"), MAX_TIMEOUT_BODY_BYTES);
    }

    #[test]
    fn decode_and_preverify_rejects_unauthorized_or_malformed_soft_block_before_engine() {
        use alloy_primitives::{Address, B256};
        use ochain_types::{BftKeypair, SoftBlockWire};

        let leader = BftKeypair::generate();
        let attacker = BftKeypair::generate();
        let block = SoftBlockWire {
            number: 9,
            hash: B256::repeat_byte(9),
            parent_hash: B256::repeat_byte(8),
            timestamp: 100,
            fee_recipient: Address::ZERO,
            version: "v1.0.0".into(),
            extra_data: b"v1.0.0".to_vec(),
            raw_txs: Vec::new(),
            state_root: B256::repeat_byte(109),
            gas_used: 0,
            base_fee_per_gas: 1_000_000_000,
        };
        let dig = soft_block_digest(424242, 1, 0, 9, block.hash, block.state_root);
        let bad_leader_msg = BftSoftBlock {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            certified_view: None,
            block: block.clone(),
            signer_pubkey: attacker.pubkey_bytes(),
            signature: attacker.sign(&dig),
        };
        let err = decode_and_preverify_soft_block(
            serde_json::to_vec(&bad_leader_msg).unwrap(),
            424242,
            1,
            0,
            vec![leader.pubkey_bytes()],
        )
        .unwrap_err();
        assert!(err.contains("not view leader"), "{err}");

        let ok_msg = BftSoftBlock {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            certified_view: None,
            block,
            signer_pubkey: leader.pubkey_bytes(),
            signature: leader.sign(&dig),
        };
        assert!(
            decode_and_preverify_soft_block(
                serde_json::to_vec(&ok_msg).unwrap(),
                424242,
                1,
                0,
                vec![leader.pubkey_bytes()],
            )
            .is_ok()
        );

        let bad_sig_prop = BatchProposal {
            chain_id: 424242,
            epoch: 1,
            view: 0,
            from_height: 1,
            to_height: 1,
            blob_sha256: [1; 32],
            temp_data_hash: [3; 32],
            state_root: B256::repeat_byte(2),
            compressed_blob: vec![1, 2, 3],
            proposer: leader.pubkey_bytes(),
            proposer_sig: vec![0; 64],
        };
        let err = decode_and_preverify_proposal(
            serde_json::to_vec(&bad_sig_prop).unwrap(),
            424242,
            vec![leader.pubkey_bytes()],
        )
        .unwrap_err();
        assert!(err.contains("invalid proposer sig"), "{err}");

        // Wire JSON missing `temp_data_hash` must fail deserialization cleanly.
        let mut raw_val = serde_json::to_value(&bad_sig_prop).unwrap();
        raw_val.as_object_mut().unwrap().remove("temp_data_hash");
        let missing_tdh_err = decode_and_preverify_proposal(
            serde_json::to_vec(&raw_val).unwrap(),
            424242,
            vec![leader.pubkey_bytes()],
        )
        .unwrap_err();
        assert!(missing_tdh_err.contains("temp_data_hash"), "{missing_tdh_err}");

        let prop_dig = proposal_digest(
            424242,
            1,
            0,
            1,
            1,
            &[1; 32],
            B256::repeat_byte(2),
            &[3; 32],
        );
        let ok_prop = BatchProposal {
            proposer_sig: leader.sign(&prop_dig),
            ..bad_sig_prop
        };
        assert!(
            decode_and_preverify_proposal(
                serde_json::to_vec(&ok_prop).unwrap(),
                424242,
                vec![leader.pubkey_bytes()],
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn permit_body_holds_semaphore_permits_until_socket_flush_completes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let sem_a = Arc::new(Semaphore::new(1));
        let sem_b = Arc::new(Semaphore::new(1));
        let payload = vec![0xABu8; 256 * 1024];

        // Small duplex buffer (8 KiB) forces Hyper to stall mid-transmission while the
        // client has not yet drained the response bytes.
        let (mut client, server) = tokio::io::duplex(8 * 1024);
        let sa = Arc::clone(&sem_a);
        let sb = Arc::clone(&sem_b);
        let body_bytes = Bytes::from(payload.clone());

        let server_task = tokio::spawn(async move {
            let io = TokioIo::new(server);
            let svc = service_fn(move |_req: Request<Incoming>| {
                let p_a = sa.clone().try_acquire_owned().unwrap();
                let p_b = sb.clone().try_acquire_owned().unwrap();
                let bytes = body_bytes.clone();
                async move {
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(PermitBody::with_permits(bytes, vec![p_a, p_b]))
                            .unwrap(),
                    )
                }
            });
            let _ = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(io, svc)
                .await;
        });

        client
            .write_all(b"GET /archive/batch/deadbeef HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        // Read just the first chunk (headers + tiny slice of body); remaining ~250 KiB are
        // still unflushed in Hyper/PermitBody, so BOTH permits MUST remain held (0 available).
        let mut head = [0u8; 256];
        let n = client.read(&mut head).await.unwrap();
        assert!(n > 0);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(sem_a.available_permits(), 0);
        assert_eq!(sem_b.available_permits(), 0);

        // Drain the entire response; permits are released only once transmission finishes.
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        server_task.await.unwrap();
        assert!(n + rest.len() >= payload.len());
        assert_eq!(sem_a.available_permits(), 1);
        assert_eq!(sem_b.available_permits(), 1);
    }

    #[test]
    fn tx_gossip_rate_limiter_enforces_burst_refill_ipv6_subnet_and_bucket_cap() {
        let limiter = TxGossipRateLimiter::new(20.0, 40.0, 2, Duration::from_secs(60));
        let t0 = Instant::now();
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2_a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let ip2_b: IpAddr = "2001:db8:1:2::9999".parse().unwrap();
        let ip3: IpAddr = "198.51.100.3".parse().unwrap();

        for _ in 0..40 {
            assert!(limiter.allow_at(ip1, t0));
        }
        assert!(!limiter.allow_at(ip1, t0));

        // 100ms later at 20 req/s => 2 tokens refilled.
        let t1 = t0 + Duration::from_millis(100);
        assert!(limiter.allow_at(ip1, t1));
        assert!(limiter.allow_at(ip1, t1));
        assert!(!limiter.allow_at(ip1, t1));

        // Two IPv6 addresses in the same /64 share a single bucket and exhaust burst together.
        for _ in 0..20 {
            assert!(limiter.allow_at(ip2_a, t1));
            assert!(limiter.allow_at(ip2_b, t1));
        }
        assert!(!limiter.allow_at(ip2_b, t1));

        // Bucket table is at cap (2); unseen IPv4 is rejected until idle eviction + sweep cooldown.
        assert!(!limiter.allow_at(ip3, t1));
        assert!(limiter.allow_at(ip3, t1 + Duration::from_secs(61)));
    }

    #[tokio::test]
    async fn tiered_peer_targets_exclude_archive_peers_and_split_bft_vs_follower() {
        let bft_peers = vec![
            "http://127.0.0.1:9101".to_string(),
            "http://127.0.0.1:9101/".to_string(), // duplicate endpoint should not inflate count
            "http://127.0.0.1:9102".to_string(),
            "http://127.0.0.1:9103".to_string(),
            "http://127.0.0.1:9104".to_string(),
            "http://198.51.100.10:9100".to_string(),
            "http://[2001:db8:1:2::10]:9100".to_string(),
            "ftp://198.51.100.99:9100".to_string(), // non-HTTP schemes must be ignored
            "http://bft-cached.invalid:9100".to_string(),
        ];
        let follower_peers = vec![
            "http://198.51.100.20:9100".to_string(),
            "http://127.0.0.1:9200".to_string(), // overlapping IP with bft_peers stays TrustedBft
            "http://follower-cached.invalid:9100".to_string(),
        ];
        let archive_only_peer_ip: IpAddr = "198.51.100.30".parse().unwrap();
        let non_http_ip: IpAddr = "198.51.100.99".parse().unwrap();
        let cached_bft_ip: IpAddr = "198.51.100.41".parse().unwrap();
        let cached_follower_ip: IpAddr = "198.51.100.42".parse().unwrap();

        let targets = extract_tiered_peer_targets(&bft_peers, &follower_peers);
        let mut dns_cache = HashMap::new();
        dns_cache.insert(("bft-cached.invalid".to_string(), 9100), vec![cached_bft_ip]);
        dns_cache.insert(
            ("follower-cached.invalid".to_string(), 9100),
            vec![cached_follower_ip],
        );
        let sets = resolve_tiered_peer_sets(&targets, &mut dns_cache).await;

        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let remote_bft: IpAddr = "198.51.100.10".parse().unwrap();
        let remote_bft_v6: IpAddr = "2001:db8:1:2::10".parse().unwrap();
        let remote_follower: IpAddr = "198.51.100.20".parse().unwrap();

        assert_eq!(
            sets.classify(loopback, false),
            PeerTrustTier::TrustedBft {
                peer_count_on_ip: 4
            }
        );
        assert_eq!(
            sets.classify(remote_bft, false),
            PeerTrustTier::TrustedBft {
                peer_count_on_ip: 1
            }
        );
        assert_eq!(
            sets.classify(remote_bft_v6, false),
            PeerTrustTier::TrustedBft {
                peer_count_on_ip: 1
            }
        );
        assert_eq!(
            sets.classify(cached_bft_ip, false),
            PeerTrustTier::TrustedBft {
                peer_count_on_ip: 1
            }
        );
        assert_eq!(
            sets.classify(remote_follower, false),
            PeerTrustTier::TrustedFollower
        );
        assert_eq!(
            sets.classify(cached_follower_ip, false),
            PeerTrustTier::TrustedFollower
        );
        assert_eq!(sets.classify(non_http_ip, false), PeerTrustTier::Public);
        // Archive peers are never included in trusted_bft_ips or trusted_follower_ips.
        assert!(!sets.bft_ips.contains_key(&archive_only_peer_ip));
        assert!(!sets.follower_ips.contains(&archive_only_peer_ip));
        assert_eq!(
            sets.classify(archive_only_peer_ip, false),
            PeerTrustTier::Public
        );
        // Dedicated archive-only listener treats every caller as Public.
        assert_eq!(sets.classify(remote_bft, true), PeerTrustTier::Public);
        assert_eq!(sets.classify(remote_follower, true), PeerTrustTier::Public);
    }

    #[test]
    fn conn_limiter_enforces_trusted_per_ip_cap_multi_peer_scaling_and_reserved_bft_slots() {
        let limiter = P2pConnLimiter::new(MAX_P2P_CONNECTIONS, RESERVED_TRUSTED_P2P_CONNECTIONS);
        let byzantine_bft: IpAddr = "198.51.100.10".parse().unwrap();
        let honest_bft: IpAddr = "198.51.100.11".parse().unwrap();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();

        // Single remote BFT peer is strictly capped at MAX_P2P_CONNS_PER_TRUSTED_IP (32).
        let mut byz_guards = Vec::new();
        for _ in 0..MAX_P2P_CONNS_PER_TRUSTED_IP {
            byz_guards.push(
                limiter
                    .try_acquire(
                        byzantine_bft,
                        PeerTrustTier::TrustedBft {
                            peer_count_on_ip: 1,
                        },
                    )
                    .expect("within single-peer trusted cap"),
            );
        }
        assert!(
            limiter
                .try_acquire(
                    byzantine_bft,
                    PeerTrustTier::TrustedBft {
                        peer_count_on_ip: 1,
                    },
                )
                .is_none(),
            "single Byzantine cosigner must not exceed per-IP connection cap"
        );
        // Honest cosigner on another IP can still connect freely.
        let honest_guard = limiter
            .try_acquire(
                honest_bft,
                PeerTrustTier::TrustedBft {
                    peer_count_on_ip: 1,
                },
            )
            .expect("honest BFT peer remains unaffected");
        drop(honest_guard);
        drop(byz_guards);
        assert!(
            limiter.trusted_ip_conns.is_empty(),
            "dropping guards must clean up trusted_ip_conns map entries"
        );

        // Local 5-BP cluster (4 peers on 127.0.0.1) scales up to 128 connections.
        let scaled_cap = trusted_bft_conn_limit(4);
        assert_eq!(scaled_cap, 128);
        let mut local_guards = Vec::new();
        for _ in 0..scaled_cap {
            local_guards.push(
                limiter
                    .try_acquire(
                        loopback,
                        PeerTrustTier::TrustedBft {
                            peer_count_on_ip: 4,
                        },
                    )
                    .expect("local multi-BP cluster has headroom"),
            );
        }
        assert!(
            limiter
                .try_acquire(
                    loopback,
                    PeerTrustTier::TrustedBft {
                        peer_count_on_ip: 4,
                    },
                )
                .is_none()
        );
        drop(local_guards);

        // Follower peers MUST NOT consume the 64 reserved BFT connection slots.
        let small = P2pConnLimiter::new(10, 4); // 6 public slots, 4 reserved BFT slots
        let mut pub_guards = Vec::new();
        for i in 1..=6u8 {
            let ip: IpAddr = format!("203.0.113.{i}").parse().unwrap();
            pub_guards.push(
                small
                    .try_acquire(ip, PeerTrustTier::Public)
                    .expect("public slot"),
            );
        }
        let follower_ip: IpAddr = "198.51.100.20".parse().unwrap();
        assert!(
            small
                .try_acquire(follower_ip, PeerTrustTier::TrustedFollower)
                .is_none(),
            "follower must not consume reserved BFT connection slots"
        );
        // Trusted BFT peer CAN still use the reserved BFT slots.
        let bft_guard = small
            .try_acquire(
                honest_bft,
                PeerTrustTier::TrustedBft {
                    peer_count_on_ip: 1,
                },
            )
            .expect("trusted BFT peer can use reserved BFT slots");
        drop(bft_guard);
        drop(pub_guards);
    }

    #[test]
    fn conn_limiter_aggregates_public_ipv6_slash64_in_ip_conns() {
        let limiter = P2pConnLimiter::new(MAX_P2P_CONNECTIONS, RESERVED_TRUSTED_P2P_CONNECTIONS);
        let mut guards = Vec::new();
        for host_id in 1..=MAX_P2P_CONNS_PER_PUBLIC_IP {
            let ip: IpAddr = format!("2001:db8:abcd:1::{host_id:x}").parse().unwrap();
            guards.push(
                limiter
                    .try_acquire(ip, PeerTrustTier::Public)
                    .expect("within /64 cap"),
            );
        }
        // Rotating to a brand-new interface ID in the same /64 MUST be rejected.
        let rotated_same_64: IpAddr = "2001:db8:abcd:1::ffff".parse().unwrap();
        assert!(
            limiter
                .try_acquire(rotated_same_64, PeerTrustTier::Public)
                .is_none(),
            "IPv6 /64 interface-ID rotation must not bypass per-IP public conn cap"
        );
        // A different /64 is unaffected.
        let other_64: IpAddr = "2001:db8:abcd:2::1".parse().unwrap();
        let other_guard = limiter
            .try_acquire(other_64, PeerTrustTier::Public)
            .expect("different /64 should be allowed");
        // A trusted BFT peer sharing the same /64 is isolated in trusted_ip_conns and unaffected.
        let trusted_v6: IpAddr = "2001:db8:abcd:1::42".parse().unwrap();
        let trusted_guard = limiter
            .try_acquire(
                trusted_v6,
                PeerTrustTier::TrustedBft {
                    peer_count_on_ip: 1,
                },
            )
            .expect("trusted BFT peer is isolated from public /64 saturation");

        // IPv4-mapped IPv6 unwraps cleanly to IPv4 and does not collide across distinct IPv4s.
        let v4_mapped_a: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        let v4_plain_a: IpAddr = "198.51.100.7".parse().unwrap();
        let v4_mapped_b: IpAddr = "::ffff:198.51.100.8".parse().unwrap();
        assert_eq!(public_ip_bucket(v4_mapped_a), v4_plain_a);
        assert_ne!(public_ip_bucket(v4_mapped_a), public_ip_bucket(v4_mapped_b));

        drop(trusted_guard);
        drop(other_guard);
        drop(guards);
        assert!(
            limiter.ip_conns.is_empty(),
            "dropping guards must clean up ip_conns entries"
        );
        assert!(limiter.trusted_ip_conns.is_empty());
    }

    #[test]
    fn handler_limits_isolate_follower_from_trusted_bft_and_cap_trusted_bft_per_ip() {
        let limits = P2pHandlerLimits::new();
        let follower_ip: IpAddr = "198.51.100.20".parse().unwrap();
        let byz_bft_ip: IpAddr = "198.51.100.10".parse().unwrap();
        let honest_bft_ip: IpAddr = "198.51.100.11".parse().unwrap();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();

        // Followers MUST NOT receive trusted_bft permits on BFT routes or /bft/status,
        // and each public/follower IP bucket is capped to MAX_PUBLIC_BFT_CONCURRENCY_PER_IP (1)
        // so one caller cannot starve the remaining public_bft permits.
        let single_ip_bft = limits
            .try_acquire_bft(follower_ip, PeerTrustTier::TrustedFollower)
            .expect("first follower_ip acquires 1 public_bft slot");
        assert!(
            limits
                .try_acquire_bft(follower_ip, PeerTrustTier::TrustedFollower)
                .is_none(),
            "single follower/public IP must be capped at 1 public_bft slot"
        );
        let mut follower_bft_permits = vec![single_ip_bft];
        for octet in 21u8..(20 + MAX_PUBLIC_BFT_HANDLER_CONCURRENCY as u8) {
            let ip: IpAddr = format!("198.51.100.{octet}").parse().unwrap();
            follower_bft_permits.push(
                limits
                    .try_acquire_bft(ip, PeerTrustTier::TrustedFollower)
                    .expect("distinct follower IP uses remaining public_bft slots"),
            );
        }
        let extra_follower_ip: IpAddr = "198.51.100.99".parse().unwrap();
        assert!(
            limits
                .try_acquire_bft(extra_follower_ip, PeerTrustTier::TrustedFollower)
                .is_none(),
            "followers must exhaust only public_bft (4), never trusted_bft (16)"
        );
        assert_eq!(
            limits.trusted_bft.available_permits(),
            MAX_BFT_HANDLER_CONCURRENCY
        );
        let follower_status_permit = limits
            .try_acquire_status(follower_ip, PeerTrustTier::TrustedFollower)
            .expect("follower status uses trusted_misc");
        assert_eq!(
            limits.trusted_bft.available_permits(),
            MAX_BFT_HANDLER_CONCURRENCY
        );
        assert_eq!(
            limits.trusted_misc.available_permits(),
            MAX_PUBLIC_HANDLER_CONCURRENCY - 1
        );
        drop(follower_status_permit);
        drop(follower_bft_permits);

        // Single remote Byzantine cosigner can hold at most MAX_TRUSTED_BFT_CONCURRENCY_PER_IP (4)
        // trusted_bft permits, leaving 12 permits free for honest cosigners.
        let mut byz_permits = Vec::new();
        for _ in 0..MAX_TRUSTED_BFT_CONCURRENCY_PER_IP {
            byz_permits.push(
                limits
                    .try_acquire_bft(
                        byz_bft_ip,
                        PeerTrustTier::TrustedBft {
                            peer_count_on_ip: 1,
                        },
                    )
                    .expect("within per-IP trusted_bft cap"),
            );
        }
        assert!(
            limits
                .try_acquire_bft(
                    byz_bft_ip,
                    PeerTrustTier::TrustedBft {
                        peer_count_on_ip: 1,
                    },
                )
                .is_none(),
            "single Byzantine cosigner must be capped below global trusted_bft pool"
        );
        assert_eq!(
            limits.trusted_bft.available_permits(),
            MAX_BFT_HANDLER_CONCURRENCY - MAX_TRUSTED_BFT_CONCURRENCY_PER_IP
        );
        // Honest cosigner on another IP acquires trusted_bft cleanly.
        let honest_permit = limits
            .try_acquire_bft(
                honest_bft_ip,
                PeerTrustTier::TrustedBft {
                    peer_count_on_ip: 1,
                },
            )
            .expect("honest cosigner retains trusted_bft headroom");
        drop(honest_permit);
        drop(byz_permits);
        assert!(
            limits.trusted_bft_per_ip.is_empty(),
            "dropping HandlerPermit must clean up trusted_bft_per_ip entries"
        );

        // Multi-peer loopback (4 local BPs on 127.0.0.1) scales to 12 while leaving 4 free.
        let mut local_permits = Vec::new();
        for _ in 0..trusted_bft_concurrency_limit(4) {
            local_permits.push(
                limits
                    .try_acquire_bft(
                        loopback,
                        PeerTrustTier::TrustedBft {
                            peer_count_on_ip: 4,
                        },
                    )
                    .expect("local 5-BP cluster gets scaled concurrency"),
            );
        }
        assert_eq!(local_permits.len(), 12);
        assert!(
            limits
                .try_acquire_bft(
                    loopback,
                    PeerTrustTier::TrustedBft {
                        peer_count_on_ip: 4,
                    },
                )
                .is_none()
        );
        assert_eq!(limits.trusted_bft.available_permits(), 4);
        drop(local_permits);
        assert!(limits.trusted_bft_per_ip.is_empty());

        // `try_acquire_status` enforces the same per-IP cap for TrustedBft peers.
        let mut status_permits = Vec::new();
        for _ in 0..MAX_TRUSTED_BFT_CONCURRENCY_PER_IP {
            status_permits.push(
                limits
                    .try_acquire_status(
                        byz_bft_ip,
                        PeerTrustTier::TrustedBft {
                            peer_count_on_ip: 1,
                        },
                    )
                    .expect("within per-IP trusted_bft status cap"),
            );
        }
        assert!(
            limits
                .try_acquire_status(
                    byz_bft_ip,
                    PeerTrustTier::TrustedBft {
                        peer_count_on_ip: 1,
                    },
                )
                .is_none()
        );
        drop(status_permits);
        assert!(limits.trusted_bft_per_ip.is_empty());

        // When global `trusted_bft` is exhausted across other IPs, a failed acquire from a new IP
        // must roll back its `trusted_bft_per_ip` slot guard cleanly (no leak).
        let mut fill_permits = Vec::new();
        for octet in 1..=4u8 {
            let ip: IpAddr = format!("198.51.100.{octet}").parse().unwrap();
            for _ in 0..MAX_TRUSTED_BFT_CONCURRENCY_PER_IP {
                fill_permits.push(
                    limits
                        .try_acquire_bft(ip, PeerTrustTier::TrustedBft { peer_count_on_ip: 1 })
                        .expect("fill global trusted_bft"),
                );
            }
        }
        assert_eq!(limits.trusted_bft.available_permits(), 0);
        let extra_ip: IpAddr = "198.51.100.200".parse().unwrap();
        assert!(
            limits
                .try_acquire_bft(extra_ip, PeerTrustTier::TrustedBft { peer_count_on_ip: 1 })
                .is_none()
        );
        assert!(
            !limits.trusted_bft_per_ip.contains_key(&extra_ip),
            "failed global semaphore acquire must release per-IP slot immediately"
        );
        assert!(
            limits
                .try_acquire_status(extra_ip, PeerTrustTier::TrustedBft { peer_count_on_ip: 1 })
                .is_none()
        );
        assert!(!limits.trusted_bft_per_ip.contains_key(&extra_ip));
        drop(fill_permits);
        assert!(limits.trusted_bft_per_ip.is_empty());

        // Followers get dedicated higher tx gossip rate limit than public, while TrustedBft gets
        // a generous bounded rate limit (rather than an unbounded bypass).
        for _ in 0..50 {
            assert!(limits.allow_tx_gossip(follower_ip, PeerTrustTier::TrustedFollower));
            assert!(limits.allow_tx_gossip(byz_bft_ip, PeerTrustTier::TrustedBft { peer_count_on_ip: 1 }));
        }
        let mut bft_allowed = 0usize;
        let flood_ip: IpAddr = "198.51.100.77".parse().unwrap();
        for _ in 0..1200 {
            if limits.allow_tx_gossip(flood_ip, PeerTrustTier::TrustedBft { peer_count_on_ip: 1 }) {
                bft_allowed += 1;
            }
        }
        assert!(
            (990..1200).contains(&bft_allowed),
            "TrustedBft tx gossip must be generously bounded, got {bft_allowed}"
        );
    }

    #[test]
    fn per_ip_caps_isolate_misc_archive_temp_data_and_permit_body_guards() {
        let limits = P2pHandlerLimits::new();
        let byz_bft_ip: IpAddr = "203.0.113.10".parse().unwrap();
        let honest_bft_ip: IpAddr = "203.0.113.11".parse().unwrap();
        let pub_ip_a: IpAddr = "198.51.100.40".parse().unwrap();
        let pub_ip_b: IpAddr = "198.51.100.41".parse().unwrap();

        // Single TrustedBft IP cannot exhaust trusted_misc (32); capped at 8 leaving 24 free.
        let mut byz_misc = Vec::new();
        for _ in 0..MAX_TRUSTED_MISC_CONCURRENCY_PER_IP {
            byz_misc.push(
                limits
                    .try_acquire_misc(byz_bft_ip, PeerTrustTier::TrustedBft { peer_count_on_ip: 1 })
                    .expect("within per-IP trusted_misc cap"),
            );
        }
        assert!(
            limits
                .try_acquire_misc(byz_bft_ip, PeerTrustTier::TrustedBft { peer_count_on_ip: 1 })
                .is_none(),
            "single TrustedBft IP must not exceed per-IP trusted_misc cap"
        );
        let honest_misc = limits
            .try_acquire_misc(
                honest_bft_ip,
                PeerTrustTier::TrustedBft {
                    peer_count_on_ip: 1,
                },
            )
            .expect("honest peer must still acquire trusted_misc");
        drop(honest_misc);
        drop(byz_misc);
        assert!(limits.trusted_misc_per_ip.is_empty());

        // Single TrustedBft IP cannot exhaust trusted_temp_data_archive (4); capped at 2.
        let mut byz_td = Vec::new();
        for _ in 0..MAX_TRUSTED_TEMP_DATA_CONCURRENCY_PER_IP {
            byz_td.push(
                limits
                    .try_acquire_archive_temp_data(
                        byz_bft_ip,
                        PeerTrustTier::TrustedBft {
                            peer_count_on_ip: 1,
                        },
                    )
                    .expect("within per-IP trusted_temp_data cap"),
            );
        }
        assert!(
            limits
                .try_acquire_archive_temp_data(
                    byz_bft_ip,
                    PeerTrustTier::TrustedBft {
                        peer_count_on_ip: 1,
                    },
                )
                .is_none()
        );
        let honest_td = limits
            .try_acquire_archive_temp_data(
                honest_bft_ip,
                PeerTrustTier::TrustedBft {
                    peer_count_on_ip: 1,
                },
            )
            .expect("honest peer can still acquire trusted_temp_data");
        drop(honest_td);
        drop(byz_td);
        assert!(limits.trusted_temp_data_per_ip.is_empty());

        // Public IP is capped at 1 temp_data slot and 4 misc slots; PermitBody retains IpSlotGuard until drop.
        let (permits, ip_guards) = limits
            .try_acquire_archive_temp_data(pub_ip_a, PeerTrustTier::Public)
            .expect("first public temp_data");
        assert!(
            limits
                .try_acquire_archive_temp_data(pub_ip_a, PeerTrustTier::Public)
                .is_none(),
            "single public IP capped at 1 temp_data slot"
        );
        assert!(
            limits
                .try_acquire_archive_temp_data(pub_ip_b, PeerTrustTier::Public)
                .is_some(),
            "second public IP must not be starved"
        );
        let body = PermitBody::with_leases(Bytes::from_static(b"stream-bytes"), permits, ip_guards);
        assert!(
            limits.public_temp_data_per_ip.contains_key(&pub_ip_a),
            "IpSlotGuard must stay alive inside PermitBody"
        );
        drop(body);
        assert!(
            !limits.public_temp_data_per_ip.contains_key(&pub_ip_a),
            "dropping PermitBody must release IpSlotGuard"
        );
    }
}
