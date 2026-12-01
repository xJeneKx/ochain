use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, TxKind, U256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use bytes::Bytes;
use dashmap::DashMap;
use eyre::eyre;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures::future::join_all;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use zeroize::Zeroize;

pub use crate::gateway_ui::{
    GatewayPublicMeta, format_wei_amount, render_game_js, render_gateway_css, render_gateway_js,
    render_gateway_page, render_tx_js, render_tx_page,
};
use crate::http_util::{
    BodyReadError, read_hyper_body_limited, read_reqwest_body_limited_typed, rpc_post,
    rpc_post_typed, validate_http_url,
};
use crate::rpc_ext::ChainStatusRpc;

pub const MAX_GATEWAY_BODY_BYTES: usize = 294_912;
pub const MAX_LOG_BLOCK_SPAN: u64 = 1_024;
pub const MAX_LOG_ADDRESSES: usize = 32;
pub const MAX_LOG_TOPICS: usize = 4;
pub const MAX_LOG_TOPIC_ALTERNATIVES: usize = 16;
pub const MAX_PUBLIC_RPC_GAS_CAP: u64 = 15_000_000;
pub const MAX_FAUCET_FEE_PER_GAS_WEI: u128 = 50_000_000_000;
pub const DEFAULT_FAUCET_SUBNET_RPS: f64 = 1.0 / 1800.0;
#[cfg(test)]
pub const DEFAULT_FAUCET_SUBNET_BURST: f64 = 2.0;
#[cfg(test)]
pub const DEFAULT_FAUCET_GLOBAL_DAILY_CAP_WEI: u128 = 100_000_000_000_000_000_000;
pub const HEALTH_CACHE_TTL: Duration = Duration::from_millis(500);
pub const UNHEALTHY_CACHE_TTL: Duration = Duration::from_millis(250);
const UPSTREAM_DEMOTION_COOLDOWN: Duration = Duration::from_secs(5);
const UPSTREAM_PROBE_BACKOFF: Duration = Duration::from_secs(5);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_RATE_LIMIT_BUCKETS: usize = 16_384;
const BUCKET_IDLE_TTL: Duration = Duration::from_secs(600);
const MAX_FINALIZED_BLOCK_CACHE_ENTRIES: usize = 4_096;
const MAX_GATEWAY_CONNECTIONS: usize = 512;
const MAX_GATEWAY_SUBNET_CONNECTIONS: usize = 64;
const GATEWAY_BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);
const GATEWAY_CONN_TIMEOUT: Duration = Duration::from_secs(30);
const FAUCET_RPC_TIMEOUT: Duration = Duration::from_secs(3);
const FAUCET_STUCK_TX_THRESHOLD: Duration = Duration::from_secs(15);
const FAUCET_SPEND_WINDOW: Duration = Duration::from_secs(86_400);
const FAUCET_GLOBAL_RPS: f64 = 1.0;
const FAUCET_GLOBAL_BURST: f64 = 4.0;
const MAX_FAUCET_INFLIGHT: usize = 4;
const FINALIZED_BLOCK_CACHE_TTL: Duration = Duration::from_secs(60);
const FAUCET_VARY: &str = "Origin, Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site";
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_HEALTH_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_FINALITY_BLOCK_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_FINALITY_UNIT_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_INFLIGHT_RPC_RESPONSES: usize = 32;
const MAX_INFLIGHT_HEAVY_RPCS: usize = 16;
const STATIC_ASSET_CACHE_CONTROL: &str = "public, max-age=60, must-revalidate";
const UNCOMPRESSED_GAME_JS_COST: f64 = 5.0;

const ALLOWED_RPC_METHODS: &[&str] = &[
    "eth_chainId",
    "net_version",
    "web3_clientVersion",
    "eth_blockNumber",
    "eth_getBlockByNumber",
    "eth_getBlockByHash",
    "eth_getBalance",
    "eth_getTransactionCount",
    "eth_getCode",
    "eth_getStorageAt",
    "eth_call",
    "eth_estimateGas",
    "eth_gasPrice",
    "eth_maxPriorityFeePerGas",
    "eth_feeHistory",
    "eth_sendRawTransaction",
    "eth_getTransactionByHash",
    "eth_getTransactionReceipt",
    "eth_getBlockTransactionCountByNumber",
    "eth_getBlockTransactionCountByHash",
    "eth_getTransactionByBlockNumberAndIndex",
    "eth_getTransactionByBlockHashAndIndex",
    "eth_getLogs",
    "ochain_chainStatus",
    "ochain_softHead",
    "ochain_finalizedHead",
    "ochain_governance",
    "ochain_blockUnit",
];

#[derive(Clone)]
pub struct GatewayConfig {
    pub listen_addr: SocketAddr,
    pub validator_rpcs: Vec<String>,
    pub max_lag_blocks: u64,
    pub rate_limit_rps: f64,
    pub rate_limit_burst: f64,
    pub hmac_secret: [u8; 32],
    pub faucet_key_hex: Option<String>,
    pub faucet_amount_wei: u128,
    pub faucet_subnet_rps: f64,
    pub faucet_subnet_burst: f64,
    pub faucet_global_daily_cap_wei: u128,
    pub chain_name: String,
    pub currency_name: String,
    pub currency_symbol: String,
    pub explorer_url: Option<String>,
    pub public_rpc_url: Option<String>,
    pub obyte_explorer_url: Option<String>,
    pub trusted_proxies: Vec<IpAddr>,
    pub trusted_proxy_cidrs: Vec<IpCidr>,
    pub game_contract: Option<Address>,
}

impl std::fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayConfig")
            .field("listen_addr", &self.listen_addr)
            .field("validator_rpcs", &self.validator_rpcs)
            .field("max_lag_blocks", &self.max_lag_blocks)
            .field("rate_limit_rps", &self.rate_limit_rps)
            .field("rate_limit_burst", &self.rate_limit_burst)
            .field("hmac_secret", &"<redacted>")
            .field(
                "faucet_key_hex",
                &self.faucet_key_hex.as_ref().map(|_| "<redacted>"),
            )
            .field("faucet_amount_wei", &self.faucet_amount_wei)
            .field("faucet_subnet_rps", &self.faucet_subnet_rps)
            .field("faucet_subnet_burst", &self.faucet_subnet_burst)
            .field(
                "faucet_global_daily_cap_wei",
                &self.faucet_global_daily_cap_wei,
            )
            .field("chain_name", &self.chain_name)
            .field("currency_name", &self.currency_name)
            .field("currency_symbol", &self.currency_symbol)
            .field("explorer_url", &self.explorer_url)
            .field("public_rpc_url", &self.public_rpc_url)
            .field("obyte_explorer_url", &self.obyte_explorer_url)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs)
            .field("game_contract", &self.game_contract)
            .finish()
    }
}

impl Drop for GatewayConfig {
    fn drop(&mut self) {
        if let Some(ref mut key_hex) = self.faucet_key_hex {
            key_hex.zeroize();
        }
        self.hmac_secret.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl IpCidr {
    pub fn from_ip(ip: IpAddr) -> Self {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => Self::V4 {
                network: u32::from(v4),
                prefix_len: 32,
            },
            IpAddr::V6(v6) => Self::V6 {
                network: u128::from(v6),
                prefix_len: 128,
            },
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, canonical_ip(ip)) {
            (Self::V4 { network, prefix_len }, IpAddr::V4(v4)) => {
                let mask = if prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix_len)
                };
                (u32::from(v4) & mask) == network
            }
            (Self::V6 { network, prefix_len }, IpAddr::V6(v6)) => {
                let mask = if prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix_len)
                };
                (u128::from(v6) & mask) == network
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for IpCidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", std::net::Ipv4Addr::from(network)),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", std::net::Ipv6Addr::from(network)),
        }
    }
}

impl std::str::FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let Some((addr_part, prefix_part)) = trimmed.split_once('/') else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| format!("invalid IP or CIDR: {trimmed}"))?;
            return Ok(Self::from_ip(ip));
        };
        if prefix_part.is_empty() || !prefix_part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid CIDR prefix length in: {trimmed}"));
        }
        let ip: IpAddr = addr_part
            .trim()
            .parse()
            .map_err(|_| format!("invalid CIDR address in: {trimmed}"))?;
        let raw_prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("invalid CIDR prefix length in: {trimmed}"))?;
        match ip {
            IpAddr::V4(v4) => {
                if raw_prefix > 32 {
                    return Err(format!("IPv4 CIDR prefix exceeds /32 in: {trimmed}"));
                }
                let mask = if raw_prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - raw_prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    prefix_len: raw_prefix,
                })
            }
            IpAddr::V6(v6) => {
                if raw_prefix > 128 {
                    return Err(format!("IPv6 CIDR prefix exceeds /128 in: {trimmed}"));
                }
                if let Some(mapped_v4) = v6.to_ipv4_mapped()
                    && raw_prefix >= 96
                {
                    let v4_prefix = raw_prefix - 96;
                    let mask = if v4_prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - v4_prefix)
                    };
                    return Ok(Self::V4 {
                        network: u32::from(mapped_v4) & mask,
                        prefix_len: v4_prefix,
                    });
                }
                let mask = if raw_prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - raw_prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    prefix_len: raw_prefix,
                })
            }
        }
    }
}

pub fn is_trusted_proxy_cidr(ip: IpAddr, cidrs: &[IpCidr]) -> bool {
    let ip = canonical_ip(ip);
    cidrs.iter().any(|c| c.contains(ip))
}

pub fn build_gateway_meta(cfg: &GatewayConfig) -> GatewayPublicMeta {
    GatewayPublicMeta {
        chain_name: cfg.chain_name.clone(),
        currency_name: cfg.currency_name.clone(),
        currency_symbol: cfg.currency_symbol.clone(),
        decimals: 18,
        explorer_url: cfg.explorer_url.clone(),
        public_rpc_url: cfg.public_rpc_url.clone(),
        obyte_explorer_url: cfg.obyte_explorer_url.clone(),
        game_contract: cfg.game_contract.map(|a| format!("{a:#x}")),
        faucet_enabled: cfg.faucet_key_hex.is_some(),
        faucet_amount_wei: cfg.faucet_amount_wei.to_string(),
        faucet_amount_formatted: format_wei_amount(cfg.faucet_amount_wei),
    }
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

pub struct SubnetRateLimiter {
    buckets: DashMap<String, Bucket>,
    len: AtomicUsize,
    epoch: Instant,
    last_sweep_ms: AtomicU64,
    rps: f64,
    burst: f64,
}

impl SubnetRateLimiter {
    pub fn new(rps: f64, burst: f64) -> Self {
        Self {
            buckets: DashMap::new(),
            len: AtomicUsize::new(0),
            epoch: Instant::now(),
            last_sweep_ms: AtomicU64::new(0),
            rps: if rps.is_finite() {
                rps.max(1e-9)
            } else {
                DEFAULT_FAUCET_SUBNET_RPS
            },
            burst: if burst.is_finite() {
                burst.max(1.0)
            } else {
                1.0
            },
        }
    }

    fn effective_idle_ttl(&self) -> Duration {
        let refill_secs = (self.burst / self.rps).min(86_400.0);
        BUCKET_IDLE_TTL.max(Duration::from_secs_f64(refill_secs))
    }

    pub fn allow(&self, key: &str, now: Instant) -> bool {
        self.allow_cost(key, 1.0, now)
    }

    pub fn can_allow(&self, key: &str, now: Instant) -> bool {
        if let Some(entry) = self.buckets.get(key) {
            let elapsed = now
                .saturating_duration_since(entry.last_refill)
                .as_secs_f64();
            return (entry.tokens + elapsed * self.rps).min(self.burst) >= 1.0;
        }
        if self.len.load(Ordering::Relaxed) >= MAX_RATE_LIMIT_BUCKETS {
            self.try_evict_reclaimable(now);
        }
        self.len.load(Ordering::Relaxed) < MAX_RATE_LIMIT_BUCKETS
    }

    fn refund(&self, key: &str, amount: f64) {
        if let Some(mut entry) = self.buckets.get_mut(key) {
            entry.tokens = (entry.tokens + amount.max(0.0)).min(self.burst);
        }
    }

    fn try_evict_reclaimable(&self, now: Instant) {
        let now_rel_ms = now.saturating_duration_since(self.epoch).as_millis() as u64 + 1;
        let prev_sweep = self.last_sweep_ms.load(Ordering::Relaxed);
        // Throttle full-table reclamation to at most once per second so misses on
        // a saturated table cannot trigger back-to-back O(N) shard-locking sweeps.
        if prev_sweep != 0 && now_rel_ms.saturating_sub(prev_sweep) < 1_000 {
            return;
        }
        if self
            .last_sweep_ms
            .compare_exchange(prev_sweep, now_rel_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }

        let idle_ttl = self.effective_idle_ttl();
        let mut reclaimable: Vec<(Instant, String)> = Vec::new();
        for entry in self.buckets.iter() {
            let elapsed_dur = now.saturating_duration_since(entry.value().last_refill);
            if elapsed_dur >= idle_ttl {
                reclaimable.push((entry.value().last_refill, entry.key().clone()));
                continue;
            }
            let cur = (entry.value().tokens + elapsed_dur.as_secs_f64() * self.rps).min(self.burst);
            if cur >= self.burst {
                reclaimable.push((entry.value().last_refill, entry.key().clone()));
            }
        }
        if reclaimable.is_empty() {
            return;
        }
        reclaimable.sort_unstable_by_key(|(ts, _)| *ts);
        let cur_len = self.len.load(Ordering::Relaxed);
        let target_evict = cur_len
            .saturating_sub(MAX_RATE_LIMIT_BUCKETS / 2)
            .max(1024)
            .min(reclaimable.len());
        for (ts, k) in reclaimable.into_iter().take(target_evict) {
            let removed = self.buckets.remove_if(&k, |_, b| {
                if b.last_refill != ts {
                    return false;
                }
                let elapsed_dur = now.saturating_duration_since(b.last_refill);
                if elapsed_dur >= idle_ttl {
                    return true;
                }
                let cur = (b.tokens + elapsed_dur.as_secs_f64() * self.rps).min(self.burst);
                cur >= self.burst
            });
            if removed.is_some() {
                self.len.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    pub fn allow_cost(&self, key: &str, cost: f64, now: Instant) -> bool {
        let charge = cost.max(1.0);
        if charge > self.burst {
            return false;
        }
        if let Some(mut existing) = self.buckets.get_mut(key) {
            let elapsed = now
                .saturating_duration_since(existing.last_refill)
                .as_secs_f64();
            if elapsed > 0.0 {
                existing.tokens = (existing.tokens + elapsed * self.rps).min(self.burst);
                existing.last_refill = now;
            }
            if existing.tokens >= charge {
                existing.tokens -= charge;
                return true;
            }
            return false;
        }

        if self.len.load(Ordering::Relaxed) >= MAX_RATE_LIMIT_BUCKETS {
            self.try_evict_reclaimable(now);
            if self.len.load(Ordering::Relaxed) >= MAX_RATE_LIMIT_BUCKETS {
                return false;
            }
        }

        let mut inserted = false;
        let mut entry = self.buckets.entry(key.to_string()).or_insert_with(|| {
            inserted = true;
            Bucket {
                tokens: self.burst,
                last_refill: now,
            }
        });
        if inserted {
            self.len.fetch_add(1, Ordering::Relaxed);
        } else {
            let elapsed = now
                .saturating_duration_since(entry.last_refill)
                .as_secs_f64();
            if elapsed > 0.0 {
                entry.tokens = (entry.tokens + elapsed * self.rps).min(self.burst);
                entry.last_refill = now;
            }
        }
        if entry.tokens >= charge {
            entry.tokens -= charge;
            true
        } else {
            false
        }
    }
}

/// Rolling 24-hour global faucet spend cap tracker.
struct FaucetSpendWindow {
    cap_wei: u128,
    entries: parking_lot::Mutex<VecDeque<(Instant, u128)>>,
}

impl FaucetSpendWindow {
    fn new(cap_wei: u128) -> Self {
        Self {
            cap_wei,
            entries: parking_lot::Mutex::new(VecDeque::new()),
        }
    }

    fn prune(entries: &mut VecDeque<(Instant, u128)>, now: Instant) {
        while let Some((ts, _)) = entries.front() {
            if now.saturating_duration_since(*ts) >= FAUCET_SPEND_WINDOW {
                entries.pop_front();
            } else {
                break;
            }
        }
    }

    fn try_reserve(&self, amount_wei: u128, now: Instant) -> bool {
        if self.cap_wei == 0 {
            return amount_wei == 0;
        }
        let mut entries = self.entries.lock();
        Self::prune(&mut entries, now);
        let spent: u128 = entries
            .iter()
            .fold(0u128, |acc, (_, amt)| acc.saturating_add(*amt));
        if spent.saturating_add(amount_wei) > self.cap_wei {
            return false;
        }
        entries.push_back((now, amount_wei));
        true
    }

    fn refund(&self, amount_wei: u128, reserved_at: Instant) {
        let mut entries = self.entries.lock();
        if let Some(pos) = entries
            .iter()
            .rposition(|(ts, amt)| *ts == reserved_at && *amt == amount_wei)
        {
            entries.remove(pos);
        }
    }
}

/// Atomically reserves 1 token from both `subnet_limiter` and `addr_limiter`, refunding the subnet
/// token if the address limiter rejects so saturated/cooldown address checks never burn subnet quota.
fn reserve_faucet_quota(
    subnet_limiter: &SubnetRateLimiter,
    subnet_tag: &str,
    addr_limiter: &SubnetRateLimiter,
    addr_tag: &str,
    now: Instant,
) -> bool {
    if !addr_limiter.can_allow(addr_tag, now) || !subnet_limiter.can_allow(subnet_tag, now) {
        return false;
    }
    if !subnet_limiter.allow(subnet_tag, now) {
        return false;
    }
    if !addr_limiter.allow(addr_tag, now) {
        subnet_limiter.refund(subnet_tag, 1.0);
        return false;
    }
    true
}

/// IPv4 clients of a dual-stack listener arrive as IPv4-mapped IPv6 peers
/// (`::ffff:a.b.c.d`). Unwrap them first, otherwise every IPv4 client shares
/// a single IPv6 rate-limit bucket.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

/// Normalizes client IPs to `/24` for IPv4 and `/48` for IPv6.
pub fn normalize_subnet(ip: IpAddr) -> String {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

struct GatewayHmacKeys {
    rpc_rate: [u8; 32],
    faucet_rate: [u8; 32],
    faucet_addr: [u8; 32],
}

impl Drop for GatewayHmacKeys {
    fn drop(&mut self) {
        self.rpc_rate.zeroize();
        self.faucet_rate.zeroize();
        self.faucet_addr.zeroize();
    }
}

impl GatewayHmacKeys {
    fn derive(secret: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"ochain-gateway-hkdf-v1"), secret);
        let mut rpc_rate = [0u8; 32];
        let mut faucet_rate = [0u8; 32];
        let mut faucet_addr = [0u8; 32];
        hk.expand(b"rpc-rate", &mut rpc_rate)
            .expect("32-byte HKDF expansion never fails");
        hk.expand(b"faucet-rate", &mut faucet_rate)
            .expect("32-byte HKDF expansion never fails");
        hk.expand(b"faucet-addr", &mut faucet_addr)
            .expect("32-byte HKDF expansion never fails");
        Self {
            rpc_rate,
            faucet_rate,
            faucet_addr,
        }
    }
}

fn hmac_tag_with_subkey(subkey: &[u8; 32], input: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(subkey).expect("HMAC accepts 32-byte key");
    mac.update(input.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
pub fn hmac_subnet_tag(secret: &[u8; 32], domain: &[u8], subnet: &str) -> String {
    let hk = Hkdf::<Sha256>::new(Some(b"ochain-gateway-hkdf-v1"), secret);
    let mut subkey = [0u8; 32];
    hk.expand(domain, &mut subkey)
        .expect("32-byte HKDF expansion never fails");
    hmac_tag_with_subkey(&subkey, subnet)
}

fn parse_xff_hop(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(canonical_ip(sock.ip()));
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<IpAddr>()
    {
        return Some(canonical_ip(ip));
    }
    None
}

/// Extracts the client IP when `peer_ip` belongs to `trusted_proxy_cidrs`:
/// walks `X-Forwarded-For` strictly right-to-left (stopping on the first untrusted hop or
/// falling back to `peer_ip` on any malformed hop, without trusting client-spoofable `X-Real-IP`).
pub fn extract_client_ip_cidrs(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    trusted_proxy_cidrs: &[IpCidr],
) -> IpAddr {
    let peer_ip = canonical_ip(peer_ip);
    if !is_trusted_proxy_cidr(peer_ip, trusted_proxy_cidrs) {
        return peer_ip;
    }
    let xff_headers: Vec<&http::HeaderValue> = headers.get_all("x-forwarded-for").iter().collect();
    for hdr in xff_headers.into_iter().rev() {
        let Ok(s) = hdr.to_str() else {
            return peer_ip;
        };
        for part in s.rsplit(',') {
            let Some(hop_ip) = parse_xff_hop(part) else {
                return peer_ip;
            };
            if !is_trusted_proxy_cidr(hop_ip, trusted_proxy_cidrs) {
                return hop_ip;
            }
        }
    }
    peer_ip
}

#[cfg(test)]
pub fn extract_client_ip(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &[IpAddr],
) -> IpAddr {
    let cidrs: Vec<IpCidr> = trusted_proxies.iter().copied().map(IpCidr::from_ip).collect();
    extract_client_ip_cidrs(peer_ip, headers, &cidrs)
}

#[derive(Debug, Clone)]
struct SelectedValidatorHealth {
    status: ChainStatusRpc,
    /// Indices of all healthy, synced serving validators (ordered by preference).
    serving_indices: Vec<usize>,
    /// Indices of all live candidate validators participating in cross-height finalized hash checks.
    candidate_indices: Vec<usize>,
}

fn select_healthy_validator(
    snapshots: &[Result<ChainStatusRpc, String>],
    max_lag_blocks: u64,
) -> Result<SelectedValidatorHealth, String> {
    if snapshots.is_empty() {
        return Err("no validator upstreams configured".into());
    }

    let mut candidates: Vec<(usize, &ChainStatusRpc)> = Vec::new();
    let mut last_exclusion_err: Option<String> = None;

    for (idx, res) in snapshots.iter().enumerate() {
        match res {
            Ok(st) => {
                // Hard safety violations fail closed regardless of which validator reports them.
                if st.role != "validator" {
                    return Err(format!("upstream role must be validator, got {}", st.role));
                }
                if !st.version_supported {
                    return Err(format!(
                        "validator halted on unsupported protocol version {}",
                        st.active_version
                    ));
                }
                // Transient single-validator liveness/sync states exclude that upstream from
                // serving rather than taking down the entire gateway when peers are healthy.
                if st.recovering {
                    last_exclusion_err = Some("validator unavailable: recovering".to_string());
                    continue;
                }
                if let Some(reason) = &st.unavailable_reason {
                    last_exclusion_err = Some(format!("validator unavailable: {reason}"));
                    continue;
                }
                candidates.push((idx, st));
            }
            Err(e) => {
                last_exclusion_err = Some(format!("validator upstream unreachable: {e}"));
            }
        }
    }

    if candidates.is_empty() {
        return Err(last_exclusion_err.unwrap_or_else(|| "no healthy validators available".into()));
    }

    // Hard consensus safety checks across all live non-recovering validators.
    for i in 0..candidates.len() {
        for j in (i + 1)..candidates.len() {
            let (_, a) = candidates[i];
            let (_, b) = candidates[j];
            if a.chain_id != b.chain_id {
                return Err(format!(
                    "validator chain_id mismatch: {} vs {}",
                    a.chain_id, b.chain_id
                ));
            }
            // Tie governance epoch agreement to `(last_processed_mci, finalized_height)`:
            // fail closed on any same-MCI epoch split or non-monotonic epoch vs MCI/finalized height,
            // while allowing a strictly lagging cold-starting secondary even >1 epoch behind
            // (excluded from `serving_indices` below via `st.epoch == max_epoch`).
            if a.epoch != b.epoch {
                let a_strictly_lagging = a.epoch < b.epoch
                    && a.last_processed_mci < b.last_processed_mci
                    && a.finalized_height <= b.finalized_height;
                let b_strictly_lagging = b.epoch < a.epoch
                    && b.last_processed_mci < a.last_processed_mci
                    && b.finalized_height <= a.finalized_height;
                if !a_strictly_lagging && !b_strictly_lagging {
                    return Err(format!(
                        "validator governance epoch mismatch: epoch {} (mci={}, fin={}) vs epoch {} (mci={}, fin={})",
                        a.epoch,
                        a.last_processed_mci,
                        a.finalized_height,
                        b.epoch,
                        b.last_processed_mci,
                        b.finalized_height,
                    ));
                }
            }
            if a.finalized_height == b.finalized_height && a.finalized_hash != b.finalized_hash {
                return Err(format!(
                    "validator finalized fork divergence at #{}: {} vs {}",
                    a.finalized_height, a.finalized_hash, b.finalized_hash
                ));
            }
            if a.epoch == b.epoch
                && a.view == b.view
                && a.soft_height == b.soft_height
                && a.soft_hash != b.soft_hash
            {
                return Err(format!(
                    "validator soft fork divergence at #{}: {} vs {}",
                    a.soft_height, a.soft_hash, b.soft_hash
                ));
            }
        }
    }

    // Filter serving candidates hierarchically in causal consensus order:
    // max_epoch -> finalized_height window -> max_view -> max_soft computed strictly over the
    // highest-finalized subset within max_view, so lagging or pre-reset stale-view validators
    // can never poison max_soft and trigger 503 outages or route traffic to dead views.
    let max_epoch = candidates.iter().map(|(_, s)| s.epoch).max().unwrap_or(0);
    let epoch_candidates: Vec<(usize, &ChainStatusRpc)> = candidates
        .iter()
        .copied()
        .filter(|(_, s)| s.epoch == max_epoch)
        .collect();
    let max_fin = epoch_candidates
        .iter()
        .map(|(_, s)| s.finalized_height)
        .max()
        .unwrap_or(0);
    let fin_synced: Vec<(usize, &ChainStatusRpc)> = epoch_candidates
        .into_iter()
        .filter(|(_, st)| max_fin.saturating_sub(st.finalized_height) <= max_lag_blocks)
        .collect();
    let max_view = fin_synced.iter().map(|(_, s)| s.view).max().unwrap_or(0);
    let view_synced: Vec<(usize, &ChainStatusRpc)> = fin_synced
        .into_iter()
        .filter(|(_, st)| st.view == max_view)
        .collect();
    let max_view_fin = view_synced
        .iter()
        .map(|(_, s)| s.finalized_height)
        .max()
        .unwrap_or(0);
    let max_soft = view_synced
        .iter()
        .filter(|(_, s)| s.finalized_height == max_view_fin)
        .map(|(_, s)| s.soft_height)
        .max()
        .unwrap_or(0);

    let mut serving: Vec<(usize, &ChainStatusRpc)> = view_synced
        .into_iter()
        .filter(|(_, st)| {
            max_soft.saturating_sub(st.soft_height) <= max_lag_blocks
                && !(st.finalized_height < max_view_fin && st.soft_height > max_soft)
        })
        .collect();
    serving.sort_by_key(|(_, st)| st.finalized_height < max_view_fin);

    let Some(&(_active_idx, active_status)) = serving.first() else {
        return Err(format!(
            "no synced validators within lag window (max_soft={max_soft} max_fin={max_fin} max_view={max_view} max_epoch={max_epoch})"
        ));
    };

    Ok(SelectedValidatorHealth {
        status: active_status.clone(),
        serving_indices: serving.iter().map(|(idx, _)| *idx).collect(),
        candidate_indices: candidates.iter().map(|(idx, _)| *idx).collect(),
    })
}

#[cfg(test)]
pub fn check_validator_snapshots(
    snapshots: &[Result<ChainStatusRpc, String>],
    max_lag_blocks: u64,
) -> Result<ChainStatusRpc, String> {
    select_healthy_validator(snapshots, max_lag_blocks).map(|selected| selected.status)
}

fn parse_block_tag(
    val: &serde_json::Value,
    latest_height: u64,
    finalized_height: u64,
) -> Result<u64, String> {
    match val {
        serde_json::Value::String(s) => match s.as_str() {
            "latest" | "pending" => Ok(latest_height),
            "safe" | "finalized" => Ok(finalized_height),
            "earliest" => Ok(0),
            hex_str => {
                let clean = hex_str
                    .strip_prefix("0x")
                    .ok_or_else(|| format!("invalid block tag: {hex_str}"))?;
                u64::from_str_radix(clean, 16)
                    .map_err(|_| format!("invalid hex block number: {hex_str}"))
            }
        },
        _ => Err("block number must be hex string or tag".into()),
    }
}

fn is_eth_address(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_get_logs_params(
    params: Option<&serde_json::Value>,
    latest_height: u64,
    finalized_height: u64,
) -> Result<(), String> {
    let filter = params
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_object())
        .ok_or_else(|| "eth_getLogs requires filter object".to_string())?;

    // Alloy treats an explicit JSON null as an omitted optional field.
    let field = |name: &str| filter.get(name).filter(|v| !v.is_null());

    // Bound `address` and `topics` filter cardinality before hitting Reth bloom/DB scans.
    if let Some(addr_val) = field("address") {
        match addr_val {
            serde_json::Value::String(s) => {
                if !is_eth_address(s) {
                    return Err("eth_getLogs invalid address".into());
                }
            }
            serde_json::Value::Array(arr) => {
                if arr.len() > MAX_LOG_ADDRESSES {
                    return Err(format!(
                        "eth_getLogs address list exceeds {MAX_LOG_ADDRESSES} entries"
                    ));
                }
                if !arr
                    .iter()
                    .all(|item| item.as_str().is_some_and(is_eth_address))
                {
                    return Err("eth_getLogs invalid address entry".into());
                }
            }
            _ => return Err("eth_getLogs invalid address filter".into()),
        }
    }

    if let Some(topics_val) = field("topics") {
        let topics = topics_val
            .as_array()
            .ok_or_else(|| "eth_getLogs topics must be an array".to_string())?;
        if topics.len() > MAX_LOG_TOPICS {
            return Err(format!(
                "eth_getLogs topics exceeds {MAX_LOG_TOPICS} positions"
            ));
        }
        for topic in topics {
            match topic {
                serde_json::Value::Null => {}
                serde_json::Value::String(s) => {
                    if !is_rpc_hash(s) {
                        return Err("eth_getLogs invalid topic hash".into());
                    }
                }
                serde_json::Value::Array(alts) => {
                    if alts.len() > MAX_LOG_TOPIC_ALTERNATIVES {
                        return Err(format!(
                            "eth_getLogs topic alternatives exceed {MAX_LOG_TOPIC_ALTERNATIVES} entries"
                        ));
                    }
                    if !alts.iter().all(|item| item.as_str().is_some_and(is_rpc_hash)) {
                        return Err("eth_getLogs invalid topic alternative".into());
                    }
                }
                _ => return Err("eth_getLogs invalid topic entry".into()),
            }
        }
    }

    if let Some(hash) = field("blockHash") {
        if !hash.as_str().is_some_and(is_rpc_hash) {
            return Err("invalid blockHash".into());
        }
        if field("fromBlock").is_some() || field("toBlock").is_some() {
            return Err("blockHash cannot be combined with a block range".into());
        }
        return Ok(());
    }
    let from = field("fromBlock")
        .map(|v| parse_block_tag(v, latest_height, finalized_height))
        .transpose()?
        .unwrap_or(latest_height);
    let to = field("toBlock")
        .map(|v| parse_block_tag(v, latest_height, finalized_height))
        .transpose()?
        .unwrap_or(latest_height);

    if to < from {
        return Err(format!(
            "eth_getLogs invalid range: toBlock ({to}) < fromBlock ({from})"
        ));
    }
    let span = to.saturating_sub(from);
    if span > MAX_LOG_BLOCK_SPAN {
        return Err(format!(
            "eth_getLogs block range {span} exceeds limit of {MAX_LOG_BLOCK_SPAN} blocks"
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct FaucetRequest {
    address: String,
}

#[derive(Debug, Serialize)]
struct HealthPayload {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<ChainStatusRpc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    gateway: GatewayPublicMeta,
}

/// Pre-compressed static HTTP asset with distinct representation strong SHA-256 `ETag`s.
struct StaticAsset {
    raw: Bytes,
    gzip: Bytes,
    etag_raw: String,
    etag_gzip: String,
}

impl StaticAsset {
    fn new(raw: Bytes) -> Self {
        let digest = hex::encode(Sha256::digest(&raw));
        let etag_raw = format!("\"{digest}\"");
        let etag_gzip = format!("\"{digest}-gzip\"");
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        let gzip = if encoder.write_all(&raw).is_ok() {
            encoder
                .finish()
                .map(Bytes::from)
                .unwrap_or_else(|_| Bytes::new())
        } else {
            Bytes::new()
        };
        Self {
            raw,
            gzip,
            etag_raw,
            etag_gzip,
        }
    }
}

static STYLE_CSS_ASSET: LazyLock<StaticAsset> =
    LazyLock::new(|| StaticAsset::new(Bytes::from_static(render_gateway_css().as_bytes())));
static APP_JS_ASSET: LazyLock<StaticAsset> =
    LazyLock::new(|| StaticAsset::new(Bytes::from_static(render_gateway_js().as_bytes())));
static GAME_JS_ASSET: LazyLock<StaticAsset> =
    LazyLock::new(|| StaticAsset::new(Bytes::from_static(render_game_js().as_bytes())));
static TX_JS_ASSET: LazyLock<StaticAsset> =
    LazyLock::new(|| StaticAsset::new(Bytes::from_static(render_tx_js().as_bytes())));

/// Builds a strict Content-Security-Policy header restricting `connect-src` to `'self'` plus the
/// validated `public_rpc_url` origin if configured.
pub fn build_gateway_csp(public_rpc_url: Option<&str>) -> String {
    let mut connect_src = "'self'".to_string();
    if let Some(raw) = public_rpc_url
        && let Ok(valid) = validate_http_url(raw, "public_rpc_url")
        && let Ok(parsed) = reqwest::Url::parse(&valid)
    {
        let origin = parsed.origin().ascii_serialization();
        if !origin.is_empty() && origin != "null" {
            connect_src.push(' ');
            connect_src.push_str(&origin);
        }
    }
    format!(
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src {connect_src}; img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
}

#[derive(Debug, Clone)]
struct CachedHealth {
    status: ChainStatusRpc,
    active_upstream_idx: usize,
    serving_indices: Vec<usize>,
    serving_statuses: HashMap<usize, ChainStatusRpc>,
}

#[derive(Debug, Clone)]
struct PendingFaucetTx {
    submitted_at: Instant,
    priority_fee: u128,
    max_fee: u128,
}

#[derive(Debug, Default)]
struct FaucetTxTracker {
    /// Per-nonce record of in-flight faucet transactions, pruned below `latest_nonce`.
    pending_txs: BTreeMap<u64, PendingFaucetTx>,
}

struct GatewayState {
    cfg: GatewayConfig,
    meta: GatewayPublicMeta,
    hmac_keys: GatewayHmacKeys,
    csp_header: String,
    status_page_html: StaticAsset,
    tx_page_html: Bytes,
    http: reqwest::Client,
    trusted_proxy_cidrs: Vec<IpCidr>,
    subnet_http_inflight: Arc<DashMap<String, usize>>,
    rpc_limiter: SubnetRateLimiter,
    faucet_limiter: SubnetRateLimiter,
    faucet_address_limiter: SubnetRateLimiter,
    faucet_global_limiter: SubnetRateLimiter,
    faucet_spend_window: FaucetSpendWindow,
    faucet_inflight_sem: Arc<Semaphore>,
    rpc_response_sem: Arc<Semaphore>,
    heavy_rpc_sem: Arc<Semaphore>,
    faucet_signer: Option<PrivateKeySigner>,
    faucet_lock: tokio::sync::Mutex<FaucetTxTracker>,
    cached_health: RwLock<Option<(Instant, Result<CachedHealth, String>)>>,
    upstream_demoted_until: RwLock<Vec<Option<Instant>>>,
    upstream_probe_backoff_until: RwLock<Vec<Option<Instant>>>,
    finalized_block_cache: DashMap<(usize, u64), (String, Instant)>,
    health_refresh_lock: tokio::sync::Mutex<()>,
}

fn scrub_internal_urls(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for token in msg.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        let cleaned = token.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';' | '"' | '\''));
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
            out.push_str("<upstream>");
            continue;
        }
        let mut rest = token;
        while let Some(pos) = [rest.find("http://"), rest.find("https://")]
            .into_iter()
            .flatten()
            .min()
        {
            out.push_str(&rest[..pos]);
            out.push_str("<upstream>");
            let after_scheme = &rest[pos..];
            let end = after_scheme
                .find(|c: char| {
                    matches!(
                        c,
                        '"' | '\'' | ')' | ']' | '}' | ',' | ';' | '<' | '>'
                    )
                })
                .unwrap_or(after_scheme.len());
            rest = &after_scheme[end..];
        }
        out.push_str(rest);
    }
    out
}

async fn fetch_chain_status(http: &reqwest::Client, url: &str) -> Result<ChainStatusRpc, String> {
    rpc_post::<ChainStatusRpc>(
        http,
        url,
        "ochain_chainStatus",
        serde_json::json!([]),
        Duration::from_secs(2),
        MAX_HEALTH_RESPONSE_BYTES,
    )
    .await
    .map_err(|e| scrub_internal_urls(&e))
}

async fn fetch_block_hash_by_number(
    http: &reqwest::Client,
    url: &str,
    height: u64,
) -> Result<Option<String>, String> {
    let val = rpc_post::<serde_json::Value>(
        http,
        url,
        "eth_getBlockByNumber",
        serde_json::json!([format!("0x{height:x}"), false]),
        Duration::from_secs(2),
        MAX_HEALTH_RESPONSE_BYTES,
    )
    .await
    .map_err(|e| scrub_internal_urls(&e))?;
    Ok(val
        .get("hash")
        .and_then(|h| h.as_str())
        .map(|s| s.to_ascii_lowercase()))
}

fn insert_bounded_finalized_cache(
    cache: &DashMap<(usize, u64), (String, Instant)>,
    key: (usize, u64),
    hash: String,
    now: Instant,
) {
    if !cache.contains_key(&key) && cache.len() >= MAX_FINALIZED_BLOCK_CACHE_ENTRIES {
        cache.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < FINALIZED_BLOCK_CACHE_TTL);
        if cache.len() >= MAX_FINALIZED_BLOCK_CACHE_ENTRIES {
            let mut entries: Vec<(Instant, (usize, u64))> = cache
                .iter()
                .map(|e| (e.value().1, *e.key()))
                .collect();
            entries.sort_unstable_by_key(|(ts, _)| *ts);
            let evict_n = cache
                .len()
                .saturating_sub(MAX_FINALIZED_BLOCK_CACHE_ENTRIES)
                .saturating_add(256)
                .min(entries.len());
            for (_, k) in entries.into_iter().take(evict_n) {
                cache.remove(&k);
            }
        }
    }
    cache.insert(key, (hash, now));
}

fn prioritize_serving_indices(state: &GatewayState, indices: &[usize]) -> Vec<usize> {
    let now = Instant::now();
    let demoted = state.upstream_demoted_until.read();
    let mut non_demoted = Vec::with_capacity(indices.len());
    let mut still_demoted = Vec::new();
    for &idx in indices {
        let is_demoted = demoted
            .get(idx)
            .and_then(|o| *o)
            .is_some_and(|until| until > now);
        if is_demoted {
            still_demoted.push(idx);
        } else {
            non_demoted.push(idx);
        }
    }
    non_demoted.extend(still_demoted);
    non_demoted
}

fn demote_upstream(state: &GatewayState, idx: usize) {
    let now = Instant::now();
    let until = now + UPSTREAM_DEMOTION_COOLDOWN;
    {
        let mut demoted = state.upstream_demoted_until.write();
        if let Some(slot) = demoted.get_mut(idx) {
            *slot = Some(until);
        }
    }
    let mut cache_guard = state.cached_health.write();
    let should_invalidate = match cache_guard.as_mut() {
        Some((_, Ok(cached))) => {
            let reordered = prioritize_serving_indices(state, &cached.serving_indices);
            if let Some(&next_idx) = reordered.first()
                && next_idx != idx
                && let Some(next_status) = cached.serving_statuses.get(&next_idx).cloned()
            {
                cached.serving_indices = reordered;
                cached.active_upstream_idx = next_idx;
                cached.status = next_status;
                false
            } else {
                true
            }
        }
        _ => true,
    };
    if should_invalidate {
        *cache_guard = None;
    }
}

fn active_upstream_url(state: &GatewayState, active_idx: usize) -> &str {
    state
        .cfg
        .validator_rpcs
        .get(active_idx)
        .map(String::as_str)
        .unwrap_or_else(|| &state.cfg.validator_rpcs[0])
}

fn is_upstream_transport_err(err: &str) -> bool {
    !err.starts_with("JSON-RPC error:")
        && !err.starts_with("upstream HTTP status 4")
        && !(err.contains(" exceeds ") && err.ends_with(" bytes"))
}

fn is_probe_timeout_err(err: &str) -> bool {
    err.contains("timed out")
}

fn record_probe_result(state: &GatewayState, idx: usize, res: &Result<ChainStatusRpc, String>) {
    let mut backoff = state.upstream_probe_backoff_until.write();
    let Some(slot) = backoff.get_mut(idx) else {
        return;
    };
    match res {
        Ok(_) => *slot = None,
        Err(err) if is_probe_timeout_err(err) => {
            *slot = Some(Instant::now() + UPSTREAM_PROBE_BACKOFF);
        }
        Err(_) => {}
    }
}

async fn refresh_health(state: &GatewayState) -> Result<CachedHealth, String> {
    let n = state.cfg.validator_rpcs.len();
    let now = Instant::now();
    let backed_off: Vec<bool> = {
        let backoff = state.upstream_probe_backoff_until.read();
        (0..n)
            .map(|idx| {
                backoff
                    .get(idx)
                    .and_then(|o| *o)
                    .is_some_and(|until| until > now)
            })
            .collect()
    };
    let has_non_backed_off = backed_off.iter().any(|&b| !b);

    let mut results: Vec<Result<ChainStatusRpc, String>> =
        vec![Err("upstream probe skipped during timeout backoff".into()); n];
    let initial_indices: Vec<usize> = if has_non_backed_off {
        (0..n).filter(|&idx| !backed_off[idx]).collect()
    } else {
        (0..n).collect()
    };
    let initial_res = join_all(
        initial_indices
            .iter()
            .map(|&idx| fetch_chain_status(&state.http, &state.cfg.validator_rpcs[idx])),
    )
    .await;
    for (idx, res) in initial_indices.into_iter().zip(initial_res) {
        record_probe_result(state, idx, &res);
        results[idx] = res;
    }

    // If we skipped backed-off validators and the remaining set yielded no healthy candidate,
    // probe the skipped validators as a fallback before failing health.
    let mut selection = select_healthy_validator(&results, state.cfg.max_lag_blocks);
    if selection.is_err() && has_non_backed_off {
        let skipped_indices: Vec<usize> = (0..n).filter(|&idx| backed_off[idx]).collect();
        if !skipped_indices.is_empty() {
            let fallback_res = join_all(
                skipped_indices
                    .iter()
                    .map(|&idx| fetch_chain_status(&state.http, &state.cfg.validator_rpcs[idx])),
            )
            .await;
            for (idx, res) in skipped_indices.into_iter().zip(fallback_res) {
                record_probe_result(state, idx, &res);
                results[idx] = res;
            }
            selection = select_healthy_validator(&results, state.cfg.max_lag_blocks);
        }
    }

    let evaluated = match selection {
        Err(err) => Err(err),
        Ok(selected) => {
            let candidates: Vec<(usize, &str, &ChainStatusRpc)> = selected
                .candidate_indices
                .iter()
                .filter_map(|&idx| {
                    let url = state.cfg.validator_rpcs.get(idx)?.as_str();
                    let st = results.get(idx)?.as_ref().ok()?;
                    Some((idx, url, st))
                })
                .collect();

            let mut hard_fork_err: Option<String> = None;
            let mut checkpoints = std::collections::BTreeMap::<u64, String>::new();
            for &(_, _, st) in &candidates {
                if st.finalized_height == 0 {
                    continue;
                }
                let h = st.finalized_height;
                let hash_lc = st.finalized_hash.to_ascii_lowercase();
                if let Some(prev) = checkpoints.get(&h) {
                    if *prev != hash_lc {
                        hard_fork_err = Some(format!(
                            "validator finalized fork divergence at #{h}: {prev} vs {hash_lc}"
                        ));
                        break;
                    }
                } else {
                    checkpoints.insert(h, hash_lc);
                }
            }

            let mut probe_failed: HashSet<usize> = HashSet::new();
            let mut last_probe_err: Option<String> = None;

            if hard_fork_err.is_none() && candidates.len() >= 2 {
                let now = Instant::now();
                let mut to_fetch: Vec<(usize, &str, u64, &str)> = Vec::new();
                'outer: for (check_h, expected_hash) in &checkpoints {
                    for &(idx, url, st) in &candidates {
                        if st.finalized_height <= *check_h {
                            continue;
                        }
                        if let Some(entry) = state.finalized_block_cache.get(&(idx, *check_h))
                            && now.saturating_duration_since(entry.1) < FINALIZED_BLOCK_CACHE_TTL
                        {
                            if entry.0 != *expected_hash {
                                hard_fork_err = Some(format!(
                                    "validator finalized fork divergence at #{check_h}: {expected_hash} vs {}",
                                    entry.0
                                ));
                                break 'outer;
                            }
                            continue;
                        }
                        to_fetch.push((idx, url, *check_h, expected_hash.as_str()));
                    }
                }

                if hard_fork_err.is_none() && !to_fetch.is_empty() {
                    let hashes = join_all(to_fetch.iter().map(|(_, url, check_h, _)| {
                        fetch_block_hash_by_number(&state.http, url, *check_h)
                    }))
                    .await;
                    for ((idx, _, check_h, expected_hash), res) in to_fetch.into_iter().zip(hashes)
                    {
                        match res {
                            Ok(Some(hash)) => {
                                if hash != expected_hash {
                                    hard_fork_err = Some(format!(
                                        "validator finalized fork divergence at #{check_h}: {expected_hash} vs {hash}"
                                    ));
                                    break;
                                }
                                insert_bounded_finalized_cache(
                                    &state.finalized_block_cache,
                                    (idx, check_h),
                                    hash,
                                    now,
                                );
                            }
                            Ok(None) => {
                                probe_failed.insert(idx);
                                last_probe_err = Some(format!(
                                    "validator missing finalized block #{check_h} on upstream"
                                ));
                            }
                            Err(err) => {
                                probe_failed.insert(idx);
                                last_probe_err = Some(format!(
                                    "validator finalized block #{check_h} probe failed: {}",
                                    scrub_internal_urls(&err)
                                ));
                            }
                        }
                    }
                }
            }

            if !probe_failed.is_empty() {
                let demote_until = Instant::now() + UPSTREAM_DEMOTION_COOLDOWN;
                let mut demoted = state.upstream_demoted_until.write();
                for &idx in &probe_failed {
                    if let Some(slot) = demoted.get_mut(idx) {
                        *slot = Some(demote_until);
                    }
                }
            }

            if let Some(fork_err) = hard_fork_err {
                Err(fork_err)
            } else {
                let available: Vec<usize> = selected
                    .serving_indices
                    .into_iter()
                    .filter(|idx| !probe_failed.contains(idx))
                    .collect();
                let ordered_serving = prioritize_serving_indices(state, &available);
                if let Some(&chosen_idx) = ordered_serving.first() {
                    let mut serving_statuses = HashMap::with_capacity(ordered_serving.len());
                    for &idx in &ordered_serving {
                        if let Some(Ok(st)) = results.get(idx) {
                            serving_statuses.insert(idx, st.clone());
                        }
                    }
                    let chosen_status = serving_statuses
                        .get(&chosen_idx)
                        .cloned()
                        .unwrap_or_else(|| selected.status.clone());
                    serving_statuses
                        .entry(chosen_idx)
                        .or_insert_with(|| chosen_status.clone());
                    Ok(CachedHealth {
                        status: chosen_status,
                        active_upstream_idx: chosen_idx,
                        serving_indices: ordered_serving,
                        serving_statuses,
                    })
                } else {
                    Err(last_probe_err.unwrap_or_else(|| {
                        "no healthy validators passed finalized block probe".into()
                    }))
                }
            }
        }
    };
    *state.cached_health.write() = Some((Instant::now(), evaluated.clone()));
    evaluated
}

fn fresh_cached_health(state: &GatewayState) -> Option<Result<CachedHealth, String>> {
    let guard = state.cached_health.read();
    let (at, result) = guard.as_ref()?;
    let ttl = if result.is_ok() {
        HEALTH_CACHE_TTL
    } else {
        UNHEALTHY_CACHE_TTL
    };
    (at.elapsed() < ttl).then(|| (*result).clone())
}

async fn get_cached_health(state: &GatewayState) -> Result<CachedHealth, String> {
    if let Some(result) = fresh_cached_health(state) {
        return result;
    }
    let _refresh_guard = state.health_refresh_lock.lock().await;
    if let Some(result) = fresh_cached_health(state) {
        return result;
    }
    refresh_health(state).await
}

fn json_resp(status: StatusCode, body: &impl Serialize) -> Response<Full<Bytes>> {
    let data = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::new(Bytes::from(data)))
        .unwrap()
}

fn json_resp_same_origin(status: StatusCode, body: &impl Serialize) -> Response<Full<Bytes>> {
    let data = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::VARY, FAUCET_VARY)
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::new(Bytes::from(data)))
        .unwrap()
}

fn rpc_error_resp(
    status: StatusCode,
    id: serde_json::Value,
    code: i32,
    msg: &str,
) -> Response<Full<Bytes>> {
    json_resp(
        status,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": msg }
        }),
    )
}

fn is_rpc_hash(hash: &str) -> bool {
    hash.len() == 66 && hash.starts_with("0x") && hash[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Deserialize)]
struct FinalityReceiptRpc {
    #[serde(rename = "blockNumber")]
    block_number: Option<String>,
    #[serde(rename = "blockHash")]
    block_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FinalityBlockRpc {
    hash: Option<String>,
}

async fn query_obyte_finality(state: &GatewayState, hash: &str) -> Response<Full<Bytes>> {
    if !is_rpc_hash(hash) {
        return json_resp(
            StatusCode::NOT_FOUND,
            &serde_json::json!({ "ok": false, "error": "invalid transaction hash" }),
        );
    }
    // Guard receipt/block response buffering under `rpc_response_sem`.
    let Ok(_resp_permit) = state.rpc_response_sem.try_acquire() else {
        return json_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            &serde_json::json!({ "ok": false, "error": "gateway finality capacity temporarily saturated" }),
        );
    };
    let hash_lower = hash.to_ascii_lowercase();
    let health = match get_cached_health(state).await {
        Ok(h) => h,
        Err(err) => {
            return json_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                &serde_json::json!({ "ok": false, "error": scrub_internal_urls(&err) }),
            );
        }
    };
    let candidates = if health.serving_indices.is_empty() {
        vec![health.active_upstream_idx]
    } else {
        prioritize_serving_indices(state, &health.serving_indices)
    };
    let max_attempts = candidates.len().min(2);

    // Pin all three finality checks (receipt, canonical block hash, blockUnit) and
    // the `finalized_height` comparison to a single validator per attempt so failover to a lagging
    // validator can never compare a speculative receipt against another validator's finalized_height.
    for &upstream_idx in candidates.iter().take(max_attempts) {
        let Some(validator_status) = health.serving_statuses.get(&upstream_idx) else {
            continue;
        };
        let upstream = active_upstream_url(state, upstream_idx);
        let receipt = match rpc_post_typed::<Option<FinalityReceiptRpc>>(
            &state.http,
            upstream,
            "eth_getTransactionReceipt",
            serde_json::json!([&hash_lower]),
            Duration::from_secs(3),
            MAX_UPSTREAM_RESPONSE_BYTES,
        )
        .await
        {
            Ok(r) => r,
            Err(err) => {
                let transport = err.is_transport();
                let scrubbed = scrub_internal_urls(&err.to_string());
                tracing::warn!(err = %scrubbed, "obyte-finality receipt query failed");
                if transport {
                    demote_upstream(state, upstream_idx);
                    continue;
                }
                return json_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &serde_json::json!({ "ok": false, "error": "validator upstream unavailable" }),
                );
            }
        };

        let Some(receipt) = receipt else {
            return json_resp(
                StatusCode::OK,
                &serde_json::json!({ "phase": "waiting", "status": "pending" }),
            );
        };

        let block_num = receipt
            .block_number
            .as_deref()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(u64::MAX);
        let block_hash = receipt.block_hash.unwrap_or_default();

        if block_num > validator_status.finalized_height || !is_rpc_hash(&block_hash) {
            return json_resp(
                StatusCode::OK,
                &serde_json::json!({
                    "phase": "waiting",
                    "status": "included",
                    "block": block_hash
                }),
            );
        }

        let canon_block = match rpc_post_typed::<Option<FinalityBlockRpc>>(
            &state.http,
            upstream,
            "eth_getBlockByNumber",
            serde_json::json!([format!("0x{block_num:x}"), false]),
            Duration::from_secs(3),
            MAX_FINALITY_BLOCK_RESPONSE_BYTES,
        )
        .await
        {
            Ok(b) => b,
            Err(err) => {
                let transport = err.is_transport();
                let scrubbed = scrub_internal_urls(&err.to_string());
                tracing::warn!(err = %scrubbed, "obyte-finality canonical block query failed");
                if transport {
                    demote_upstream(state, upstream_idx);
                    continue;
                }
                return json_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &serde_json::json!({ "ok": false, "error": "validator upstream unavailable" }),
                );
            }
        };
        let canon_hash = canon_block
            .and_then(|b| b.hash)
            .unwrap_or_default();
        if !canon_hash.eq_ignore_ascii_case(&block_hash) {
            return json_resp(
                StatusCode::OK,
                &serde_json::json!({
                    "phase": "waiting",
                    "status": "pending",
                    "block": block_hash
                }),
            );
        }

        // Propagate `ochain_blockUnit` RPC errors as HTTP 503 rather than returning 200 with unit=null.
        let unit_opt = match rpc_post_typed::<Option<String>>(
            &state.http,
            upstream,
            "ochain_blockUnit",
            serde_json::json!([block_num]),
            Duration::from_secs(3),
            MAX_FINALITY_UNIT_RESPONSE_BYTES,
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                let transport = err.is_transport();
                let scrubbed = scrub_internal_urls(&err.to_string());
                tracing::warn!(err = %scrubbed, "obyte-finality block unit query failed");
                if transport {
                    demote_upstream(state, upstream_idx);
                    continue;
                }
                return json_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &serde_json::json!({ "ok": false, "error": "validator upstream unavailable" }),
                );
            }
        };
        let unit = unit_opt.filter(|s| !s.is_empty());

        return json_resp(
            StatusCode::OK,
            &serde_json::json!({
                "phase": "finalized",
                "status": "finalized",
                "block": block_hash,
                "unit": unit,
            }),
        );
    }

    json_resp(
        StatusCode::SERVICE_UNAVAILABLE,
        &serde_json::json!({ "ok": false, "error": "validator upstream unavailable" }),
    )
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(http::header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|part| {
            let mut segs = part.split(';');
            let enc = segs.next().unwrap_or("").trim();
            if !enc.eq_ignore_ascii_case("gzip") {
                return false;
            }
            for param in segs {
                let p = param.trim();
                if let Some(q) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q="))
                    && q.trim().parse::<f32>().ok().is_some_and(|v| v <= 0.0)
                {
                    return false;
                }
            }
            true
        })
}

fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(http::header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .any(|candidate| {
            candidate == "*"
                || candidate == etag
                || candidate.strip_prefix("W/") == Some(etag)
        })
}

#[allow(clippy::too_many_arguments)]
fn serve_static_asset(
    state: &GatewayState,
    ip_tag: &str,
    req_headers: &HeaderMap,
    content_type: &'static str,
    cache_control: &'static str,
    with_csp: bool,
    asset: &StaticAsset,
    uncompressed_cost: f64,
) -> Response<Full<Bytes>> {
    let use_gzip = accepts_gzip(req_headers)
        && !asset.gzip.is_empty()
        && asset.gzip.len() < asset.raw.len();
    let etag = if use_gzip {
        &asset.etag_gzip
    } else {
        &asset.etag_raw
    };
    let not_modified = if_none_match_matches(req_headers, etag);
    let cost = if not_modified || use_gzip {
        1.0
    } else {
        uncompressed_cost.max(1.0)
    };
    if !state.rpc_limiter.allow_cost(ip_tag, cost, Instant::now()) {
        tracing::warn!(subnet_tag = %ip_tag, "gateway rate limit exceeded");
        return json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            &serde_json::json!({ "ok": false, "error": "rate limit exceeded" }),
        );
    }

    if not_modified {
        let mut builder = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(http::header::CACHE_CONTROL, cache_control)
            .header(http::header::ETAG, etag)
            .header(http::header::VARY, "Accept-Encoding")
            .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff");
        if with_csp {
            builder = builder
                .header(http::header::CONTENT_SECURITY_POLICY, &state.csp_header)
                .header(http::header::REFERRER_POLICY, "no-referrer")
                .header(http::header::X_FRAME_OPTIONS, "DENY");
        }
        return builder.body(Full::new(Bytes::new())).unwrap_or_else(|_| {
            json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                &serde_json::json!({ "ok": false, "error": "failed to construct response" }),
            )
        });
    }

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, content_type)
        .header(http::header::CACHE_CONTROL, cache_control)
        .header(http::header::ETAG, etag)
        .header(http::header::VARY, "Accept-Encoding")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if use_gzip {
        builder = builder.header(http::header::CONTENT_ENCODING, "gzip");
    }
    if with_csp {
        builder = builder
            .header(http::header::CONTENT_SECURITY_POLICY, &state.csp_header)
            .header(http::header::REFERRER_POLICY, "no-referrer")
            .header(http::header::X_FRAME_OPTIONS, "DENY");
    }
    let body = if use_gzip {
        asset.gzip.clone()
    } else {
        asset.raw.clone()
    };
    builder.body(Full::new(body)).unwrap_or_else(|_| {
        json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            &serde_json::json!({ "ok": false, "error": "failed to construct response" }),
        )
    })
}

fn handle_tx_page_route(state: &GatewayState, ip_tag: &str, hash: &str) -> Response<Full<Bytes>> {
    if !state.rpc_limiter.allow(ip_tag, Instant::now()) {
        return json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            &serde_json::json!({ "ok": false, "error": "rate limit exceeded" }),
        );
    }
    if !is_rpc_hash(hash) {
        return json_resp(
            StatusCode::NOT_FOUND,
            &serde_json::json!({ "ok": false, "error": "invalid transaction hash" }),
        );
    }
    if let Some(ref exp) = state.cfg.explorer_url
        && let Ok(valid_exp) = validate_http_url(exp, "explorer_url")
    {
        let location = format!("{valid_exp}/tx/{}", hash.to_ascii_lowercase());
        if let Ok(loc_val) = http::HeaderValue::from_str(&location)
            && let Ok(resp) = Response::builder()
                .status(StatusCode::FOUND)
                .header(http::header::LOCATION, loc_val)
                .header(http::header::CACHE_CONTROL, "no-store")
                .header(http::header::REFERRER_POLICY, "no-referrer")
                .header(http::header::X_FRAME_OPTIONS, "DENY")
                .body(Full::new(Bytes::new()))
        {
            return resp;
        }
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(http::header::CACHE_CONTROL, "no-store")
        .header(http::header::CONTENT_SECURITY_POLICY, &state.csp_header)
        .header(http::header::REFERRER_POLICY, "no-referrer")
        .header(http::header::X_FRAME_OPTIONS, "DENY")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::new(state.tx_page_html.clone()))
        .unwrap_or_else(|_| {
            json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                &serde_json::json!({ "ok": false, "error": "failed to render transaction page" }),
            )
        })
}

async fn handle_health_route(state: &GatewayState, ip_tag: &str) -> Response<Full<Bytes>> {
    if !state.rpc_limiter.allow(ip_tag, Instant::now()) {
        tracing::warn!(subnet_tag = %ip_tag, "gateway rate limit exceeded");
        return json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            &HealthPayload {
                ok: false,
                status: None,
                error: Some("rate limit exceeded".to_string()),
                gateway: state.meta.clone(),
            },
        );
    }
    match get_cached_health(state).await {
        Ok(health) => json_resp(
            StatusCode::OK,
            &HealthPayload {
                ok: true,
                status: Some(health.status),
                error: None,
                gateway: state.meta.clone(),
            },
        ),
        Err(err) => json_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            &HealthPayload {
                ok: false,
                status: None,
                error: Some(scrub_internal_urls(&err)),
                gateway: state.meta.clone(),
            },
        ),
    }
}

fn is_full_tx_block_query(val: &serde_json::Value) -> bool {
    let Some(params) = val.get("params") else {
        return false;
    };
    if let Some(arr) = params.as_array() {
        return arr.get(1).and_then(|v| v.as_bool()).unwrap_or(false);
    }
    if let Some(obj) = params.as_object() {
        return obj
            .get("full")
            .or_else(|| obj.get("fullTransactions"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    }
    false
}

fn rpc_method_cost(val: &serde_json::Value) -> f64 {
    match val.get("method").and_then(|m| m.as_str()) {
        Some("eth_estimateGas") => 15.0,
        Some("eth_getLogs") => 10.0,
        Some("eth_feeHistory") => 8.0,
        Some("eth_call") => 5.0,
        Some("eth_getBlockByNumber" | "eth_getBlockByHash") if is_full_tx_block_query(val) => 4.0,
        _ => 1.0,
    }
}

fn is_idempotent_rpc_payload(val: &serde_json::Value) -> bool {
    if let Some(arr) = val.as_array() {
        arr.iter()
            .all(|item| item.get("method").and_then(|m| m.as_str()) != Some("eth_sendRawTransaction"))
    } else {
        val.get("method").and_then(|m| m.as_str()) != Some("eth_sendRawTransaction")
    }
}

async fn forward_rpc_proxy_payload(
    state: &GatewayState,
    health: &CachedHealth,
    rpc_id: serde_json::Value,
    forward_body: Bytes,
    is_idempotent: bool,
) -> Response<Full<Bytes>> {
    let candidates = prioritize_serving_indices(state, &health.serving_indices);
    let max_attempts = if is_idempotent {
        candidates.len().min(2)
    } else {
        candidates.len().min(1)
    };
    let attempt_indices = if candidates.is_empty() {
        vec![health.active_upstream_idx]
    } else {
        candidates.into_iter().take(max_attempts).collect()
    };

    for (attempt, upstream_idx) in attempt_indices.iter().copied().enumerate() {
        let has_next = attempt + 1 < attempt_indices.len();
        let upstream = active_upstream_url(state, upstream_idx);
        match state
            .http
            .post(upstream)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(forward_body.clone())
            .timeout(Duration::from_secs(10))
            .send()
            .await
        {
            Ok(up_resp) => {
                let code = StatusCode::from_u16(up_resp.status().as_u16())
                    .unwrap_or(StatusCode::BAD_GATEWAY);
                if code.is_server_error() {
                    demote_upstream(state, upstream_idx);
                    if has_next {
                        tracing::warn!(
                            status = %code,
                            "validator upstream returned 5xx; retrying idempotent RPC on next healthy validator"
                        );
                        continue;
                    }
                }
                match read_reqwest_body_limited_typed(
                    up_resp,
                    MAX_UPSTREAM_RESPONSE_BYTES,
                    Duration::from_secs(10),
                    "upstream response",
                )
                .await
                {
                    Ok(bytes) => {
                        return Response::builder()
                            .status(code)
                            .header(http::header::CONTENT_TYPE, "application/json")
                            .header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                            .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                            .body(Full::new(bytes.into()))
                            .unwrap();
                    }
                    Err(err @ BodyReadError::TooLarge { .. }) => {
                        // Deterministic response-size overflow is a query-size rejection,
                        // never an upstream transport failure; do not demote, retry, or bust cache.
                        return rpc_error_resp(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            rpc_id,
                            -32005,
                            &err.to_string(),
                        );
                    }
                    Err(err) => {
                        let err_str = err.to_string();
                        demote_upstream(state, upstream_idx);
                        if has_next {
                            tracing::warn!(
                                err = %scrub_internal_urls(&err_str),
                                "validator upstream body read failed; retrying idempotent RPC on next healthy validator"
                            );
                            continue;
                        }
                        return rpc_error_resp(
                            StatusCode::BAD_GATEWAY,
                            rpc_id,
                            -32603,
                            &scrub_internal_urls(&err_str),
                        );
                    }
                }
            }
            Err(err) => {
                demote_upstream(state, upstream_idx);
                tracing::warn!(%err, "validator upstream RPC request failed");
                if has_next {
                    continue;
                }
                return rpc_error_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    rpc_id,
                    -32603,
                    "validator upstream unavailable",
                );
            }
        }
    }

    rpc_error_resp(
        StatusCode::SERVICE_UNAVAILABLE,
        rpc_id,
        -32603,
        "validator upstream unavailable",
    )
}

async fn handle_rpc_proxy_route(
    state: &GatewayState,
    ip_tag: &str,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    if !state.rpc_limiter.allow(ip_tag, Instant::now()) {
        tracing::warn!(subnet_tag = %ip_tag, "gateway rate limit exceeded");
        return rpc_error_resp(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::Value::Null,
            -32005,
            "rate limit exceeded",
        );
    }

    let body = match read_hyper_body_limited(
        req,
        MAX_GATEWAY_BODY_BYTES,
        GATEWAY_BODY_READ_TIMEOUT,
        "request",
    )
    .await
    {
        Ok(b) => b,
        Err((status, msg)) => {
            return rpc_error_resp(status, serde_json::Value::Null, -32600, &msg);
        }
    };

    let val: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return rpc_error_resp(
                StatusCode::BAD_REQUEST,
                serde_json::Value::Null,
                -32700,
                &format!("parse error: {e}"),
            );
        }
    };

    let total_cost = if let Some(arr) = val.as_array() {
        if arr.is_empty() {
            return rpc_error_resp(
                StatusCode::BAD_REQUEST,
                serde_json::Value::Null,
                -32600,
                "empty batch",
            );
        }
        if arr.len() > 20 {
            return rpc_error_resp(
                StatusCode::BAD_REQUEST,
                serde_json::Value::Null,
                -32600,
                "batch size exceeds 20 calls",
            );
        }
        arr.iter().map(rpc_method_cost).sum::<f64>()
    } else {
        rpc_method_cost(&val)
    };

    let extra_cost = total_cost - 1.0;
    if extra_cost >= 1.0
        && !state
            .rpc_limiter
            .allow_cost(ip_tag, extra_cost, Instant::now())
    {
        tracing::warn!(subnet_tag = %ip_tag, "gateway weighted RPC rate limit exceeded");
        return rpc_error_resp(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::Value::Null,
            -32005,
            "rate limit exceeded",
        );
    }

    let rpc_id = val.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let health = match get_cached_health(state).await {
        Ok(h) => h,
        Err(err) => {
            return rpc_error_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                rpc_id,
                -32000,
                &scrub_internal_urls(&err),
            );
        }
    };
    let status = &health.status;

    if let Some(arr) = val.as_array() {
        for item in arr {
            if let Err((code, msg)) =
                validate_single_rpc_call(item, status.soft_height, status.finalized_height)
            {
                return rpc_error_resp(
                    StatusCode::BAD_REQUEST,
                    item.get("id").cloned().unwrap_or(serde_json::Value::Null),
                    code,
                    &msg,
                );
            }
        }
    } else if let Err((code, msg)) =
        validate_single_rpc_call(&val, status.soft_height, status.finalized_height)
    {
        return rpc_error_resp(StatusCode::BAD_REQUEST, rpc_id, code, &msg);
    }

    // Forward the re-serialized validated JSON-RPC AST instead of raw un-reserialized bytes.
    let forward_body = match serde_json::to_vec(&val) {
        Ok(b) => b,
        Err(e) => {
            return rpc_error_resp(
                StatusCode::BAD_REQUEST,
                rpc_id,
                -32603,
                &format!("failed to serialize RPC request: {e}"),
            );
        }
    };

    // Bound total concurrent in-flight upstream response buffering and heavy RPC fanout.
    let Ok(_resp_permit) = state.rpc_response_sem.try_acquire() else {
        return rpc_error_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            rpc_id,
            -32005,
            "gateway RPC capacity temporarily saturated",
        );
    };
    let _heavy_permit = if total_cost >= 4.0 {
        match state.heavy_rpc_sem.try_acquire() {
            Ok(p) => Some(p),
            Err(_) => {
                return rpc_error_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    rpc_id,
                    -32005,
                    "gateway heavy RPC capacity temporarily saturated",
                );
            }
        }
    } else {
        None
    };

    let is_idempotent = is_idempotent_rpc_payload(&val);
    forward_rpc_proxy_payload(state, &health, rpc_id, Bytes::from(forward_body), is_idempotent).await
}

/// Validates Fetch Metadata (`Sec-Fetch-Site`), `Origin` vs `Host`, and JSON `Content-Type` on
/// `POST /faucet` before authentication/rate-limit checks.
pub fn validate_faucet_request_headers(headers: &HeaderMap) -> Result<(), (StatusCode, &'static str)> {
    let mut site_iter = headers.get_all("sec-fetch-site").iter();
    if let Some(site_val) = site_iter.next() {
        if site_iter.next().is_some() {
            return Err((StatusCode::FORBIDDEN, "duplicate Sec-Fetch-Site header"));
        }
        let site = site_val
            .to_str()
            .map_err(|_| (StatusCode::FORBIDDEN, "invalid Sec-Fetch-Site header"))?
            .trim();
        if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
            return Err((StatusCode::FORBIDDEN, "cross-site faucet requests are forbidden"));
        }
    }

    let mut origin_iter = headers.get_all(http::header::ORIGIN).iter();
    if let Some(origin_val) = origin_iter.next() {
        if origin_iter.next().is_some() {
            return Err((StatusCode::FORBIDDEN, "duplicate Origin header"));
        }
        let origin_str = origin_val
            .to_str()
            .map_err(|_| (StatusCode::FORBIDDEN, "invalid Origin header"))?
            .trim();
        let parsed = reqwest::Url::parse(origin_str)
            .map_err(|_| (StatusCode::FORBIDDEN, "invalid Origin URL"))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err((StatusCode::FORBIDDEN, "cross-origin faucet requests are forbidden"));
        }
        let host_hdr = headers
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let default_port_suffix = if parsed.scheme() == "https" { ":443" } else { ":80" };
        let normalized_host = host_hdr
            .strip_suffix(default_port_suffix)
            .unwrap_or(host_hdr);
        let origin_authority = match parsed.port() {
            Some(port) => format!("{}:{port}", parsed.host_str().unwrap_or("")),
            None => parsed.host_str().unwrap_or("").to_string(),
        };
        if normalized_host.is_empty() || !origin_authority.eq_ignore_ascii_case(normalized_host) {
            return Err((StatusCode::FORBIDDEN, "cross-origin faucet requests are forbidden"));
        }
    }

    let content_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        .unwrap_or("");
    if !content_type.eq_ignore_ascii_case("application/json") {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        ));
    }
    Ok(())
}

async fn handle_faucet_route(
    state: &GatewayState,
    ip_tag: &str,
    subnet: &str,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    // Charge general gateway rate limiter BEFORE reading body or checking health.
    if !state.rpc_limiter.allow(ip_tag, Instant::now()) {
        tracing::warn!(subnet_tag = %ip_tag, "gateway rate limit exceeded on faucet");
        return json_resp_same_origin(
            StatusCode::TOO_MANY_REQUESTS,
            &serde_json::json!({ "ok": false, "error": "rate limit exceeded" }),
        );
    }

    if let Err((status, msg)) = validate_faucet_request_headers(req.headers()) {
        return json_resp_same_origin(
            status,
            &serde_json::json!({ "ok": false, "error": msg }),
        );
    }

    let Some(ref signer) = state.faucet_signer else {
        return json_resp_same_origin(
            StatusCode::NOT_FOUND,
            &serde_json::json!({ "ok": false, "error": "faucet disabled" }),
        );
    };

    let body =
        match read_hyper_body_limited(req, 4096, GATEWAY_BODY_READ_TIMEOUT, "faucet request").await
        {
            Ok(b) => b,
            Err((status, msg)) => {
                return json_resp_same_origin(
                    status,
                    &serde_json::json!({ "ok": false, "error": msg }),
                );
            }
        };
    let req_json: FaucetRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return json_resp_same_origin(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "ok": false, "error": e.to_string() }),
            );
        }
    };
    let Ok(to_addr) = req_json.address.parse::<Address>() else {
        return json_resp_same_origin(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({ "ok": false, "error": "invalid eth address" }),
        );
    };

    // Verify validator health BEFORE reserving faucet rate-limit quota or locking `faucet_lock`.
    if let Err(err) = get_cached_health(state).await {
        tracing::warn!(%err, "faucet health preflight failed");
        return json_resp_same_origin(
            StatusCode::SERVICE_UNAVAILABLE,
            &serde_json::json!({ "ok": false, "error": "faucet upstream unavailable" }),
        );
    }

    // Enforce bounded faucet concurrency BEFORE burning faucet quota or awaiting faucet_lock.
    let Ok(inflight_permit) = state.faucet_inflight_sem.try_acquire() else {
        return json_resp_same_origin(
            StatusCode::TOO_MANY_REQUESTS,
            &serde_json::json!({ "ok": false, "error": "faucet busy, try again shortly" }),
        );
    };

    let now = Instant::now();
    let faucet_tag = hmac_tag_with_subkey(&state.hmac_keys.faucet_rate, subnet);
    let addr_tag = hmac_tag_with_subkey(&state.hmac_keys.faucet_addr, &format!("{to_addr:#x}"));
    if !reserve_faucet_quota(
        &state.faucet_limiter,
        &faucet_tag,
        &state.faucet_address_limiter,
        &addr_tag,
        now,
    ) {
        return json_resp_same_origin(
            StatusCode::TOO_MANY_REQUESTS,
            &serde_json::json!({ "ok": false, "error": "faucet cooldown active" }),
        );
    }

    if !state.faucet_global_limiter.allow("global", now) {
        state.faucet_limiter.refund(&faucet_tag, 1.0);
        state.faucet_address_limiter.refund(&addr_tag, 1.0);
        return json_resp_same_origin(
            StatusCode::TOO_MANY_REQUESTS,
            &serde_json::json!({ "ok": false, "error": "faucet global rate limit active" }),
        );
    }

    if !state
        .faucet_spend_window
        .try_reserve(state.cfg.faucet_amount_wei, now)
    {
        state.faucet_global_limiter.refund("global", 1.0);
        state.faucet_limiter.refund(&faucet_tag, 1.0);
        state.faucet_address_limiter.refund(&addr_tag, 1.0);
        return json_resp_same_origin(
            StatusCode::TOO_MANY_REQUESTS,
            &serde_json::json!({ "ok": false, "error": "faucet daily budget exhausted" }),
        );
    }

    let send_res = send_faucet_tx(state, signer, to_addr, inflight_permit).await;

    match send_res {
        Ok(tx_hash) => json_resp_same_origin(
            StatusCode::OK,
            &serde_json::json!({ "ok": true, "tx_hash": tx_hash }),
        ),
        Err(FaucetSendError::PreBroadcast(err)) => {
            // Refund quotas and global daily spend when send definitely failed before broadcast.
            state
                .faucet_spend_window
                .refund(state.cfg.faucet_amount_wei, now);
            state.faucet_global_limiter.refund("global", 1.0);
            state.faucet_limiter.refund(&faucet_tag, 1.0);
            state.faucet_address_limiter.refund(&addr_tag, 1.0);
            tracing::warn!(%err, "faucet transaction failed before broadcast");
            json_resp_same_origin(
                StatusCode::SERVICE_UNAVAILABLE,
                &serde_json::json!({ "ok": false, "error": "faucet transaction failed" }),
            )
        }
        Err(FaucetSendError::PostBroadcast(err)) => {
            tracing::warn!(%err, "faucet transaction failed after or during broadcast");
            json_resp_same_origin(
                StatusCode::SERVICE_UNAVAILABLE,
                &serde_json::json!({ "ok": false, "error": "faucet transaction failed" }),
            )
        }
    }
}

async fn handle_gateway_req(
    state: Arc<GatewayState>,
    peer_ip: IpAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let peer_ip = canonical_ip(peer_ip);
    let from_trusted_proxy = is_trusted_proxy_cidr(peer_ip, &state.trusted_proxy_cidrs);
    let effective_ip =
        extract_client_ip_cidrs(peer_ip, req.headers(), &state.trusted_proxy_cidrs);

    if method == Method::OPTIONS {
        if path == "/faucet" {
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header(http::header::VARY, FAUCET_VARY)
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .header(
                http::header::ACCESS_CONTROL_ALLOW_METHODS,
                "GET, POST, OPTIONS",
            )
            .header(http::header::ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type")
            .body(Full::new(Bytes::new()))
            .unwrap();
    }

    let subnet = normalize_subnet(effective_ip);
    // Enforce per-subnet active HTTP request cap when TCP connections are multiplexed
    // behind a trusted reverse proxy.
    let _proxy_subnet_guard = if from_trusted_proxy {
        let Some(guard) = SubnetConnGuard::try_acquire(&state.subnet_http_inflight, &subnet) else {
            let body =
                serde_json::json!({ "ok": false, "error": "too many concurrent requests from subnet" });
            return if path == "/faucet" {
                json_resp_same_origin(StatusCode::TOO_MANY_REQUESTS, &body)
            } else {
                json_resp(StatusCode::TOO_MANY_REQUESTS, &body)
            };
        };
        Some(guard)
    } else {
        None
    };

    let ip_tag = hmac_tag_with_subkey(&state.hmac_keys.rpc_rate, &subnet);

    match (method, path.as_str()) {
        (Method::GET, "/") => serve_static_asset(
            &state,
            &ip_tag,
            req.headers(),
            "text/html; charset=utf-8",
            STATIC_ASSET_CACHE_CONTROL,
            true,
            &state.status_page_html,
            1.0,
        ),
        (Method::GET, "/style.css") => serve_static_asset(
            &state,
            &ip_tag,
            req.headers(),
            "text/css; charset=utf-8",
            STATIC_ASSET_CACHE_CONTROL,
            false,
            &STYLE_CSS_ASSET,
            1.0,
        ),
        (Method::GET, "/app.js") => serve_static_asset(
            &state,
            &ip_tag,
            req.headers(),
            "text/javascript; charset=utf-8",
            STATIC_ASSET_CACHE_CONTROL,
            false,
            &APP_JS_ASSET,
            1.0,
        ),
        (Method::GET, "/game.js") => serve_static_asset(
            &state,
            &ip_tag,
            req.headers(),
            "text/javascript; charset=utf-8",
            STATIC_ASSET_CACHE_CONTROL,
            false,
            &GAME_JS_ASSET,
            UNCOMPRESSED_GAME_JS_COST,
        ),
        (Method::GET, "/tx.js") => serve_static_asset(
            &state,
            &ip_tag,
            req.headers(),
            "text/javascript; charset=utf-8",
            STATIC_ASSET_CACHE_CONTROL,
            false,
            &TX_JS_ASSET,
            1.0,
        ),
        (Method::GET, p) if p.starts_with("/tx/") => handle_tx_page_route(&state, &ip_tag, &p[4..]),
        (Method::GET, p) if p.starts_with("/ochain/obyte-finality/") => {
            // Charge weighted cost (3.0) reflecting up to 3 upstream RPCs per request.
            if !state.rpc_limiter.allow_cost(&ip_tag, 3.0, Instant::now()) {
                tracing::warn!(subnet_tag = %ip_tag, "gateway rate limit exceeded");
                return json_resp(
                    StatusCode::TOO_MANY_REQUESTS,
                    &serde_json::json!({ "ok": false, "error": "rate limit exceeded" }),
                );
            }
            query_obyte_finality(&state, p.trim_start_matches("/ochain/obyte-finality/")).await
        }
        (Method::GET, "/health" | "/healthz") => handle_health_route(&state, &ip_tag).await,
        (Method::POST, "/" | "/rpc") => handle_rpc_proxy_route(&state, &ip_tag, req).await,
        (Method::POST, "/faucet") => handle_faucet_route(&state, &ip_tag, &subnet, req).await,
        _ => json_resp(
            StatusCode::NOT_FOUND,
            &serde_json::json!({ "ok": false, "error": "not found" }),
        ),
    }
}

pub fn validate_single_rpc_call(
    val: &serde_json::Value,
    latest_height: u64,
    finalized_height: u64,
) -> Result<(), (i32, String)> {
    let method = val
        .get("method")
        .and_then(|m| m.as_str())
        .ok_or((-32600, "missing jsonrpc method".to_string()))?;
    if !ALLOWED_RPC_METHODS.contains(&method) {
        return Err((-32601, format!("method {method} not allowed on gateway")));
    }
    // Reject named-object JSON-RPC `params` across all allowlisted methods so clients
    // cannot bypass positional param validators, cost accounting, or `heavy_rpc_sem`.
    if let Some(params) = val.get("params")
        && !params.is_null()
        && !params.is_array()
    {
        return Err((
            -32602,
            format!("{method} requires array params on public gateway"),
        ));
    }
    if method == "eth_sendRawTransaction" {
        let raw_hex = val
            .get("params")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            .ok_or((
                -32602,
                "eth_sendRawTransaction requires hex string param".to_string(),
            ))?;
        let raw_bytes = ochain_types::decode_raw_tx_hex(raw_hex, ochain_types::MAX_RAW_TX_BYTES)
            .map_err(|e| (-32602, e.to_string()))?;
        ochain_types::decode_supported_tx_2718(&raw_bytes, ochain_types::MAX_RAW_TX_BYTES)
            .map_err(|e| (-32602, e.to_string()))?;
    }
    if method == "eth_call" || method == "eth_estimateGas" {
        let params = val
            .get("params")
            .and_then(|v| v.as_array())
            .ok_or((-32602, format!("{method} requires array params")))?;
        let has_override_params = params.iter().skip(2).any(|v| !v.is_null());
        if params.is_empty() || params.len() > 4 || has_override_params {
            return Err((
                -32602,
                format!("{method} accepts at most [tx, blockId]; stateOverride and blockOverrides are disabled on public gateway"),
            ));
        }
        let tx_obj = params
            .first()
            .and_then(|v| v.as_object())
            .ok_or((-32602, format!("{method} requires transaction object")))?;
        if let Some(gas_val) = tx_obj.get("gas").filter(|v| !v.is_null()) {
            let gas = gas_val
                .as_str()
                .and_then(|s| s.strip_prefix("0x"))
                .and_then(|h| u64::from_str_radix(h, 16).ok())
                .ok_or((-32602, format!("{method} invalid hex gas limit")))?;
            if gas > MAX_PUBLIC_RPC_GAS_CAP {
                return Err((
                    -32602,
                    format!("{method} gas {gas} exceeds public cap of {MAX_PUBLIC_RPC_GAS_CAP}"),
                ));
            }
        }
    }
    if method == "eth_feeHistory" {
        let params = val
            .get("params")
            .and_then(|v| v.as_array())
            .ok_or((-32602, "eth_feeHistory requires array params".to_string()))?;
        let block_count = match params.first() {
            Some(serde_json::Value::Number(n)) => n.as_u64(),
            Some(serde_json::Value::String(s)) => s
                .strip_prefix("0x")
                .and_then(|h| u64::from_str_radix(h, 16).ok()),
            _ => None,
        }
        .ok_or((-32602, "eth_feeHistory invalid blockCount".to_string()))?;
        if block_count > 1024 {
            return Err((-32602, "eth_feeHistory blockCount exceeds 1024".to_string()));
        }
        if let Some(percentiles) = params.get(2).filter(|v| !v.is_null()) {
            let arr = percentiles.as_array().ok_or((
                -32602,
                "eth_feeHistory rewardPercentiles must be an array".to_string(),
            ))?;
            if arr.len() > 100 {
                return Err((
                    -32602,
                    "eth_feeHistory rewardPercentiles exceeds 100 entries".to_string(),
                ));
            }
        }
    }
    if method == "eth_getLogs" {
        validate_get_logs_params(val.get("params"), latest_height, finalized_height)
            .map_err(|e| (-32602, e))?;
    }
    Ok(())
}

pub fn compute_faucet_max_fee_wei(gas_price_wei: u128) -> eyre::Result<(u128, u128)> {
    eyre::ensure!(
        gas_price_wei <= MAX_FAUCET_FEE_PER_GAS_WEI,
        "upstream gas price {gas_price_wei} exceeds faucet fee cap {MAX_FAUCET_FEE_PER_GAS_WEI}"
    );
    let priority_fee: u128 = 1_000_000_000;
    let max_fee = gas_price_wei
        .saturating_mul(2)
        .saturating_add(priority_fee)
        .max(2_000_000_000);
    eyre::ensure!(
        max_fee <= MAX_FAUCET_FEE_PER_GAS_WEI,
        "computed faucet maxFeePerGas {max_fee} exceeds cap {MAX_FAUCET_FEE_PER_GAS_WEI}"
    );
    Ok((priority_fee, max_fee))
}

pub fn compute_faucet_replacement_fees_wei(
    prev_priority_fee: u128,
    prev_max_fee: u128,
    current_gas_price_wei: u128,
) -> eyre::Result<(u128, u128)> {
    let (cur_prio, cur_max) = compute_faucet_max_fee_wei(current_gas_price_wei)?;
    let bumped_prio = prev_priority_fee
        .saturating_mul(120)
        .saturating_add(99)
        / 100;
    let bumped_prio = bumped_prio
        .max(prev_priority_fee.saturating_add(1))
        .max(cur_prio)
        .min(MAX_FAUCET_FEE_PER_GAS_WEI);

    let bumped_max = prev_max_fee
        .saturating_mul(120)
        .saturating_add(99)
        / 100;
    let bumped_max = bumped_max
        .max(prev_max_fee.saturating_add(1))
        .max(cur_max)
        .max(bumped_prio)
        .min(MAX_FAUCET_FEE_PER_GAS_WEI);

    eyre::ensure!(
        bumped_prio > prev_priority_fee && bumped_max > prev_max_fee,
        "faucet replacement fees already at cap {MAX_FAUCET_FEE_PER_GAS_WEI}"
    );
    Ok((bumped_prio, bumped_max))
}

enum FaucetSendError {
    PreBroadcast(eyre::Report),
    PostBroadcast(eyre::Report),
}

fn is_definite_pre_broadcast_send_err(err: &str) -> bool {
    err.starts_with("JSON-RPC error:")
        || err == "upstream connection failed"
        || err.starts_with("upstream HTTP status 4")
}

fn sign_faucet_eip1559(
    signer: &PrivateKeySigner,
    chain_id: u64,
    nonce: u64,
    priority_fee: u128,
    max_fee: u128,
    to: Address,
    value: U256,
) -> eyre::Result<(String, String)> {
    let tx = TxEip1559 {
        chain_id,
        nonce,
        max_priority_fee_per_gas: priority_fee,
        max_fee_per_gas: max_fee,
        gas_limit: 21_000,
        to: TxKind::Call(to),
        value,
        ..Default::default()
    };
    let sig = signer.sign_hash_sync(&tx.signature_hash())?;
    let envelope = alloy_consensus::TxEnvelope::Eip1559(tx.into_signed(sig));
    let expected_hash = format!("{:#x}", envelope.tx_hash());
    let raw_hex = format!("0x{}", hex::encode(envelope.encoded_2718()));
    Ok((raw_hex, expected_hash))
}

async fn send_faucet_tx(
    state: &GatewayState,
    signer: &PrivateKeySigner,
    to: Address,
    _inflight_permit: tokio::sync::SemaphorePermit<'_>,
) -> Result<String, FaucetSendError> {
    let mut tracker = state.faucet_lock.lock().await;
    // Re-resolve the active healthy upstream AFTER acquiring `faucet_lock` so queued
    // faucet requests never submit to an upstream that was demoted while waiting.
    let health = get_cached_health(state)
        .await
        .map_err(|e| FaucetSendError::PreBroadcast(eyre!(scrub_internal_urls(&e))))?;
    let active_upstream_idx = health.active_upstream_idx;
    let chain_id = health.status.chain_id;
    let from = signer.address();
    let upstream = active_upstream_url(state, active_upstream_idx);
    let from_hex = format!("{from:#x}");

    let rpc_err = |e: String| -> FaucetSendError {
        if is_upstream_transport_err(&e) {
            demote_upstream(state, active_upstream_idx);
        }
        FaucetSendError::PreBroadcast(eyre!(scrub_internal_urls(&e)))
    };

    // Short 3s per-request timeouts under `faucet_lock`, strictly checking JSON-RPC `error`.
    let (pending_hex, latest_hex, gas_price_hex) = tokio::try_join!(
        async {
            rpc_post::<String>(
                &state.http,
                upstream,
                "eth_getTransactionCount",
                serde_json::json!([from_hex, "pending"]),
                FAUCET_RPC_TIMEOUT,
                MAX_HEALTH_RESPONSE_BYTES,
            )
            .await
            .map_err(&rpc_err)
        },
        async {
            rpc_post::<String>(
                &state.http,
                upstream,
                "eth_getTransactionCount",
                serde_json::json!([from_hex, "latest"]),
                FAUCET_RPC_TIMEOUT,
                MAX_HEALTH_RESPONSE_BYTES,
            )
            .await
            .map_err(&rpc_err)
        },
        async {
            rpc_post::<String>(
                &state.http,
                upstream,
                "eth_gasPrice",
                serde_json::json!([]),
                FAUCET_RPC_TIMEOUT,
                MAX_HEALTH_RESPONSE_BYTES,
            )
            .await
            .map_err(&rpc_err)
        },
    )?;

    let pending_nonce = u64::from_str_radix(pending_hex.trim_start_matches("0x"), 16)
        .map_err(|e| FaucetSendError::PreBroadcast(e.into()))?;
    let latest_nonce = u64::from_str_radix(latest_hex.trim_start_matches("0x"), 16)
        .map_err(|e| FaucetSendError::PreBroadcast(e.into()))?;
    // Never under-shoot latest_nonce if pending_nonce transiently lags latest_nonce.
    let nonce = pending_nonce.max(latest_nonce);
    let gas_price = u128::from_str_radix(gas_price_hex.trim_start_matches("0x"), 16)
        .map_err(|e| FaucetSendError::PreBroadcast(e.into()))?;
    let (priority_fee, max_fee) =
        compute_faucet_max_fee_wei(gas_price).map_err(FaucetSendError::PreBroadcast)?;

    let now = Instant::now();
    // Prune confirmed entries and clear entirely when no pending txs exist (handles mempool
    // eviction cleanly without carrying over stale timestamps onto fresh txs at the same nonce).
    if pending_nonce <= latest_nonce {
        tracker.pending_txs.clear();
    } else {
        tracker
            .pending_txs
            .retain(|&n, _| n >= latest_nonce && n < pending_nonce);
        // Ensure `latest_nonce` is tracked even after restart or validator failover/soft reorg.
        tracker
            .pending_txs
            .entry(latest_nonce)
            .or_insert_with(|| PendingFaucetTx {
                submitted_at: now,
                priority_fee,
                max_fee,
            });
    }

    // Attempt stuck-nonce EIP-1559 self-replacement BEFORE backlog rejection so a
    // 64-tx backlog can always self-heal instead of permanently wedging the faucet.
    // Replacement fees bump from `oldest.priority_fee` and `oldest.max_fee` and cap at `MAX_FAUCET_FEE_PER_GAS_WEI`.
    if pending_nonce > latest_nonce
        && let Some(oldest) = tracker.pending_txs.get(&latest_nonce).cloned()
        && now.saturating_duration_since(oldest.submitted_at) >= FAUCET_STUCK_TX_THRESHOLD
    {
        match compute_faucet_replacement_fees_wei(oldest.priority_fee, oldest.max_fee, gas_price) {
            Ok((rep_prio, rep_max)) => {
                if let Ok((rep_raw, _rep_hash)) = sign_faucet_eip1559(
                    signer,
                    chain_id,
                    latest_nonce,
                    rep_prio,
                    rep_max,
                    from,
                    U256::ZERO,
                ) {
                    match rpc_post::<String>(
                        &state.http,
                        upstream,
                        "eth_sendRawTransaction",
                        serde_json::json!([rep_raw]),
                        FAUCET_RPC_TIMEOUT,
                        MAX_HEALTH_RESPONSE_BYTES,
                    )
                    .await
                    {
                        Ok(rep_tx) => {
                            tracing::info!(
                                nonce = latest_nonce,
                                tx = %rep_tx,
                                rep_prio,
                                rep_max,
                                "broadcast EIP-1559 replacement for stuck faucet nonce"
                            );
                            tracker.pending_txs.insert(
                                latest_nonce,
                                PendingFaucetTx {
                                    submitted_at: Instant::now(),
                                    priority_fee: rep_prio,
                                    max_fee: rep_max,
                                },
                            );
                        }
                        Err(err) => {
                            let err_lc = err.to_ascii_lowercase();
                            if err_lc.contains("underpriced")
                                || err_lc.contains("fee too low")
                                || err_lc.contains("replacement")
                            {
                                // Advance fee floor so subsequent attempts converge instead of retrying the same fee.
                                tracker.pending_txs.insert(
                                    latest_nonce,
                                    PendingFaucetTx {
                                        submitted_at: oldest.submitted_at,
                                        priority_fee: rep_prio,
                                        max_fee: rep_max,
                                    },
                                );
                            }
                            tracing::warn!(
                                nonce = latest_nonce,
                                err = %scrub_internal_urls(&err),
                                "faucet stuck-nonce replacement broadcast failed"
                            );
                        }
                    }
                }
            }
            Err(err) => {
                tracing::warn!(%err, nonce = latest_nonce, "skipping faucet replacement at fee cap");
            }
        }
    }

    if nonce.saturating_sub(latest_nonce) >= 64 {
        return Err(FaucetSendError::PreBroadcast(eyre!(
            "faucet pending nonce backlog ({nonce} - {latest_nonce})"
        )));
    }

    let (raw_hex, expected_hash) = sign_faucet_eip1559(
        signer,
        chain_id,
        nonce,
        priority_fee,
        max_fee,
        to,
        U256::from(state.cfg.faucet_amount_wei),
    )
    .map_err(FaucetSendError::PreBroadcast)?;

    let returned = rpc_post::<String>(
        &state.http,
        upstream,
        "eth_sendRawTransaction",
        serde_json::json!([raw_hex]),
        FAUCET_RPC_TIMEOUT,
        MAX_HEALTH_RESPONSE_BYTES,
    )
    .await
    .map_err(|e| {
        if is_upstream_transport_err(&e) {
            demote_upstream(state, active_upstream_idx);
        }
        let report = eyre!("faucet send failed: {}", scrub_internal_urls(&e));
        if is_definite_pre_broadcast_send_err(&e) {
            FaucetSendError::PreBroadcast(report)
        } else {
            FaucetSendError::PostBroadcast(report)
        }
    })?;

    tracker.pending_txs.insert(
        nonce,
        PendingFaucetTx {
            submitted_at: Instant::now(),
            priority_fee,
            max_fee,
        },
    );

    if !returned.eq_ignore_ascii_case(&expected_hash) {
        return Err(FaucetSendError::PostBroadcast(eyre!(
            "upstream returned mismatched faucet tx hash: {returned} vs {expected_hash}"
        )));
    }
    Ok(returned)
}

struct SubnetConnGuard {
    map: Arc<DashMap<String, usize>>,
    key: String,
}

impl SubnetConnGuard {
    fn try_acquire(map: &Arc<DashMap<String, usize>>, subnet: &str) -> Option<Self> {
        let key = subnet.to_string();
        match map.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(mut e) => {
                if *e.get() >= MAX_GATEWAY_SUBNET_CONNECTIONS {
                    return None;
                }
                *e.get_mut() += 1;
            }
            dashmap::mapref::entry::Entry::Vacant(e) => {
                e.insert(1);
            }
        }
        Some(Self {
            map: Arc::clone(map),
            key,
        })
    }
}

impl Drop for SubnetConnGuard {
    fn drop(&mut self) {
        if let dashmap::mapref::entry::Entry::Occupied(mut entry) = self.map.entry(self.key.clone())
        {
            if *entry.get() <= 1 {
                entry.remove();
            } else {
                *entry.get_mut() -= 1;
            }
        }
    }
}

pub async fn run_gateway(
    mut cfg: GatewayConfig,
    mut shutdown: watch::Receiver<bool>,
) -> eyre::Result<()> {
    if cfg.validator_rpcs.is_empty() {
        return Err(eyre!("at least one --validator-rpc URL is required"));
    }
    // Validate configured public URLs upfront before rendering pages or redirects.
    if let Some(ref raw) = cfg.explorer_url {
        cfg.explorer_url = Some(validate_http_url(raw, "explorer_url")?);
    }
    if let Some(ref raw) = cfg.public_rpc_url {
        cfg.public_rpc_url = Some(validate_http_url(raw, "public_rpc_url")?);
    }
    if let Some(ref raw) = cfg.obyte_explorer_url {
        cfg.obyte_explorer_url = Some(validate_http_url(raw, "obyte_explorer_url")?);
    }

    let meta = build_gateway_meta(&cfg);
    let faucet_signer = cfg
        .faucet_key_hex
        .as_deref()
        .map(|k| k.parse::<PrivateKeySigner>())
        .transpose()?;
    let hmac_keys = GatewayHmacKeys::derive(&cfg.hmac_secret);

    // Immediately wipe raw secret buffers after signer and HKDF subkey construction.
    if let Some(ref mut key_hex) = cfg.faucet_key_hex {
        key_hex.zeroize();
    }
    cfg.faucet_key_hex = None;
    cfg.hmac_secret.zeroize();

    let trusted_proxy_cidrs: Vec<IpCidr> = cfg
        .trusted_proxies
        .iter()
        .copied()
        .map(IpCidr::from_ip)
        .chain(cfg.trusted_proxy_cidrs.iter().copied())
        .collect();
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
        .timeout(Duration::from_secs(10))
        .build()?;

    for url in &cfg.validator_rpcs {
        let Ok(st) = fetch_chain_status(&http, url).await else {
            continue;
        };
        if st.role != "validator" {
            return Err(eyre!(
                "gateway isolation violation: upstream {url} has role={}, expected validator",
                st.role
            ));
        }
    }

    // Pre-compress static assets at startup.
    let _ = &*STYLE_CSS_ASSET;
    let _ = &*APP_JS_ASSET;
    let _ = &*GAME_JS_ASSET;
    let _ = &*TX_JS_ASSET;

    let csp_header = build_gateway_csp(cfg.public_rpc_url.as_deref());
    let status_page_html = StaticAsset::new(Bytes::from(render_gateway_page(&meta).into_bytes()));
    let tx_page_html = Bytes::from(render_tx_page(&meta).into_bytes());
    let listen_addr = cfg.listen_addr;

    let upstream_count = cfg.validator_rpcs.len();
    let state = Arc::new(GatewayState {
        rpc_limiter: SubnetRateLimiter::new(cfg.rate_limit_rps, cfg.rate_limit_burst),
        faucet_limiter: SubnetRateLimiter::new(cfg.faucet_subnet_rps, cfg.faucet_subnet_burst),
        faucet_address_limiter: SubnetRateLimiter::new(1.0 / 60.0, 1.0),
        faucet_global_limiter: SubnetRateLimiter::new(FAUCET_GLOBAL_RPS, FAUCET_GLOBAL_BURST),
        faucet_spend_window: FaucetSpendWindow::new(cfg.faucet_global_daily_cap_wei),
        faucet_inflight_sem: Arc::new(Semaphore::new(MAX_FAUCET_INFLIGHT)),
        rpc_response_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_RPC_RESPONSES)),
        heavy_rpc_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_HEAVY_RPCS)),
        faucet_signer,
        trusted_proxy_cidrs,
        subnet_http_inflight: Arc::new(DashMap::new()),
        faucet_lock: tokio::sync::Mutex::new(FaucetTxTracker::default()),
        cached_health: RwLock::new(None),
        upstream_demoted_until: RwLock::new(vec![None; upstream_count]),
        upstream_probe_backoff_until: RwLock::new(vec![None; upstream_count]),
        finalized_block_cache: DashMap::new(),
        health_refresh_lock: tokio::sync::Mutex::new(()),
        meta,
        hmac_keys,
        csp_header,
        status_page_html,
        tx_page_html,
        cfg,
        http,
    });

    let listener = TcpListener::bind(listen_addr).await?;
    let conn_limit = Arc::new(Semaphore::new(MAX_GATEWAY_CONNECTIONS));
    let subnet_conns: Arc<DashMap<String, usize>> = Arc::new(DashMap::new());
    tracing::info!(addr = %listen_addr, "Ochain public RPC gateway listening");

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(conn) => conn,
                    Err(err) => {
                        tracing::warn!(?err, "gateway accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let peer_ip = canonical_ip(peer.ip());
                let subnet_guard = if is_trusted_proxy_cidr(peer_ip, &state.trusted_proxy_cidrs) {
                    None
                } else {
                    let key = normalize_subnet(peer_ip);
                    let Some(g) = SubnetConnGuard::try_acquire(&subnet_conns, &key) else {
                        drop(permit);
                        drop(stream);
                        continue;
                    };
                    Some(g)
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _subnet_guard = subnet_guard;
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| {
                        let st_inner = Arc::clone(&st);
                        let ip = peer.ip();
                        async move { Ok::<_, hyper::Error>(handle_gateway_req(st_inner, ip, req).await) }
                    });
                    match tokio::time::timeout(
                        GATEWAY_CONN_TIMEOUT,
                        http1::Builder::new()
                            .keep_alive(false)
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5))
                            .serve_connection(io, svc),
                    )
                    .await
                    {
                        Ok(Err(err)) => tracing::debug!(?err, "gateway HTTP connection closed"),
                        Err(_) => tracing::debug!("gateway HTTP connection timed out"),
                        Ok(Ok(())) => {}
                    }
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_test_gateway_state(cfg: GatewayConfig) -> Arc<GatewayState> {
        let meta = build_gateway_meta(&cfg);
        let hmac_keys = GatewayHmacKeys::derive(&cfg.hmac_secret);
        let csp_header = build_gateway_csp(cfg.public_rpc_url.as_deref());
        let faucet_signer = cfg
            .faucet_key_hex
            .as_deref()
            .map(|k| k.parse::<PrivateKeySigner>().expect("valid test faucet key"));
        let rpc_limiter = SubnetRateLimiter::new(cfg.rate_limit_rps, cfg.rate_limit_burst);
        let faucet_limiter =
            SubnetRateLimiter::new(cfg.faucet_subnet_rps, cfg.faucet_subnet_burst);
        let faucet_spend_window = FaucetSpendWindow::new(cfg.faucet_global_daily_cap_wei);
        let upstream_count = cfg.validator_rpcs.len();
        Arc::new(GatewayState {
            cfg,
            meta,
            hmac_keys,
            csp_header,
            status_page_html: StaticAsset::new(Bytes::from_static(b"<html></html>")),
            tx_page_html: Bytes::from_static(b"<html>tx</html>"),
            http: reqwest::Client::builder()
                .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
                .timeout(Duration::from_secs(5))
                .build()
                .expect("client"),
            trusted_proxy_cidrs: Vec::new(),
            subnet_http_inflight: Arc::new(DashMap::new()),
            rpc_limiter,
            faucet_limiter,
            faucet_address_limiter: SubnetRateLimiter::new(1.0 / 60.0, 1.0),
            faucet_global_limiter: SubnetRateLimiter::new(FAUCET_GLOBAL_RPS, FAUCET_GLOBAL_BURST),
            faucet_spend_window,
            faucet_inflight_sem: Arc::new(Semaphore::new(MAX_FAUCET_INFLIGHT)),
            rpc_response_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_RPC_RESPONSES)),
            heavy_rpc_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_HEAVY_RPCS)),
            faucet_signer,
            faucet_lock: tokio::sync::Mutex::new(FaucetTxTracker::default()),
            cached_health: RwLock::new(None),
            upstream_demoted_until: RwLock::new(vec![None; upstream_count]),
            upstream_probe_backoff_until: RwLock::new(vec![None; upstream_count]),
            finalized_block_cache: DashMap::new(),
            health_refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    #[test]
    fn normalizes_ipv4_24_and_ipv6_48_and_hmacs_deterministically() {
        let v4_a = normalize_subnet(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)));
        let v4_b = normalize_subnet(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 244)));
        assert_eq!(v4_a, "198.51.100.0/24");
        assert_eq!(v4_a, v4_b);

        let v6_a = normalize_subnet(IpAddr::V6(
            "2001:db8:1234:5678::1".parse::<Ipv6Addr>().unwrap(),
        ));
        let v6_b = normalize_subnet(IpAddr::V6(
            "2001:db8:1234:5678:abcd::99".parse::<Ipv6Addr>().unwrap(),
        ));
        let v6_c = normalize_subnet(IpAddr::V6(
            "2001:db8:1234:9999::1".parse::<Ipv6Addr>().unwrap(),
        ));
        assert_eq!(v6_a, "2001:db8:1234::/48");
        assert_eq!(v6_a, v6_b);
        assert_eq!(v6_a, v6_c);

        let mapped_a = IpAddr::V6("::ffff:198.51.100.12".parse::<Ipv6Addr>().unwrap());
        let mapped_b = IpAddr::V6("::ffff:198.51.100.244".parse::<Ipv6Addr>().unwrap());
        assert_eq!(normalize_subnet(mapped_a), "198.51.100.0/24");
        assert_eq!(normalize_subnet(mapped_a), normalize_subnet(mapped_b));
        assert!(
            canonical_ip(IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap())).is_loopback()
        );

        let secret = [0x42u8; 32];
        let t1 = hmac_subnet_tag(&secret, b"rpc-rate", &v4_a);
        let t2 = hmac_subnet_tag(&secret, b"faucet-rate", &v4_a);
        assert_eq!(t1.len(), 64);
        assert_ne!(t1, t2);

        let limiter = SubnetRateLimiter::new(1.0, 2.0);
        let now = Instant::now();
        assert!(limiter.allow(&t1, now));
        assert!(limiter.allow(&t1, now));
        assert!(!limiter.allow(&t1, now));
        assert!(limiter.allow(&t1, now + Duration::from_secs(1)));
    }

    #[test]
    fn public_gateway_does_not_expose_the_internal_force_queue() {
        let call = serde_json::json!({"method": "ochain_forceQueue", "params": []});
        assert!(validate_single_rpc_call(&call, 10, 10).is_err());
        let allowed = serde_json::json!({"method": "ochain_blockUnit", "params": [1]});
        assert!(validate_single_rpc_call(&allowed, 10, 10).is_ok());
    }

    #[test]
    fn log_ranges_resolve_consensus_markers_at_their_real_heights() {
        for tag in ["safe", "finalized"] {
            let call = serde_json::json!({"method": "eth_getLogs", "params": [{"fromBlock":tag, "toBlock":"0x65"}]});
            assert!(validate_single_rpc_call(&call, 105, 100).is_ok());
            let wide = serde_json::json!({"method": "eth_getLogs", "params": [{"fromBlock":tag, "toBlock":"latest"}]});
            assert!(validate_single_rpc_call(&wide, 5000, 100).is_err());
        }
    }

    #[test]
    fn logs_apply_range_limits_unless_a_single_block_hash_is_selected() {
        let check = |filter: serde_json::Value| {
            let call = serde_json::json!({"method": "eth_getLogs", "params": [filter]});
            validate_single_rpc_call(&call, 5000, 4000)
        };
        let hash = format!("0x{}", "12".repeat(32));
        assert!(check(serde_json::json!({"blockHash": hash})).is_ok());
        assert!(
            check(serde_json::json!({"blockHash": null, "fromBlock": "0xfff", "toBlock": null}))
                .is_ok()
        );
        assert!(check(serde_json::json!({"blockHash": null, "fromBlock": "earliest"})).is_err());
        assert!(check(serde_json::json!({"blockHash": hash, "fromBlock": "earliest"})).is_err());
        for invalid in [serde_json::json!(false), serde_json::json!("0x12")] {
            assert!(check(serde_json::json!({"blockHash": invalid})).is_err());
        }
    }

    #[test]
    fn enforces_eth_get_logs_span_limit_and_detects_fork_divergence() {
        let ok_params = serde_json::json!([{ "fromBlock": "latest", "toBlock": "latest" }]);
        validate_get_logs_params(Some(&ok_params), 5000, 5000).unwrap();

        let bad_params = serde_json::json!([{ "fromBlock": "0x1", "toBlock": "0x7d2" }]);
        assert!(validate_get_logs_params(Some(&bad_params), 5000, 5000).is_err());

        let mk = |role: &str, fin_h: u64, fin_hash: &str| ChainStatusRpc {
            role: role.into(),
            chain_id: 133701,
            epoch: 1,
            view: 0,
            soft_height: fin_h,
            soft_hash: fin_hash.into(),
            finalized_height: fin_h,
            finalized_hash: fin_hash.into(),
            finalized_state_root: "0x00".into(),
            last_processed_mci: 10,
            active_bp: "AAA".into(),
            fee_recipient: "0x1111111111111111111111111111111111111111".into(),
            active_version: "v1.0.0".into(),
            version_supported: true,
            recovering: false,
            unavailable_reason: None,
            pending_forces: 0,
            recovery_ms: 5,
            obyte_now_ts: 1000,
            last_valid_bp_obyte_ts: 1000,
        };

        assert!(check_validator_snapshots(&[Ok(mk("bp", 10, "0xaa"))], 8).is_err());
        assert!(
            check_validator_snapshots(
                &[
                    Ok(mk("validator", 10, "0xaa")),
                    Ok(mk("validator", 10, "0xbb"))
                ],
                8
            )
            .is_err()
        );
        assert!(
            check_validator_snapshots(
                &[
                    Ok(mk("validator", 10, "0xaa")),
                    Ok(mk("validator", 9, "0x09")),
                    Ok(mk("validator", 10, "0xcc")),
                ],
                8
            )
            .is_err()
        );
        let mut bad_sec = mk("validator", 10, "0xaa");
        bad_sec.unavailable_reason = Some("awaiting archive".into());
        assert!(
            check_validator_snapshots(&[Ok(bad_sec.clone())], 8)
                .unwrap_err()
                .contains("awaiting archive")
        );
        bad_sec.unavailable_reason = None;
        bad_sec.version_supported = false;
        assert!(
            check_validator_snapshots(&[Ok(mk("validator", 10, "0xaa")), Ok(bad_sec)], 8).is_err()
        );
        assert!(
            check_validator_snapshots(
                &[
                    Ok(mk("validator", 10, "0xaa")),
                    Ok(mk("validator", 10, "0xaa"))
                ],
                8
            )
            .is_ok()
        );
    }

    #[test]
    fn formats_wei_amounts_and_renders_gateway_ui_safely() {
        assert_eq!(format_wei_amount(1_000_000_000_000_000_000), "1");
        assert_eq!(format_wei_amount(500_000_000_000_000_000), "0.5");
        assert_eq!(format_wei_amount(25_000_000_000_000_000), "0.025");
        assert_eq!(format_wei_amount(0), "0");

        let game_addr: Address = "0x2222222222222222222222222222222222222222"
            .parse()
            .unwrap();
        let cfg = GatewayConfig {
            listen_addr: "127.0.0.1:8545".parse().unwrap(),
            validator_rpcs: vec!["http://127.0.0.1:8555".into()],
            max_lag_blocks: 8,
            rate_limit_rps: 200.0,
            rate_limit_burst: 400.0,
            hmac_secret: [0u8; 32],
            faucet_key_hex: Some(
                "0x1111111111111111111111111111111111111111111111111111111111111111".into(),
            ),
            faucet_amount_wei: 1_000_000_000_000_000_000,
            faucet_subnet_rps: DEFAULT_FAUCET_SUBNET_RPS,
            faucet_subnet_burst: DEFAULT_FAUCET_SUBNET_BURST,
            faucet_global_daily_cap_wei: DEFAULT_FAUCET_GLOBAL_DAILY_CAP_WEI,
            chain_name: "Ochain <script>alert(1)</script>".into(),
            currency_name: "Ochain ETH".into(),
            currency_symbol: "OCH".into(),
            explorer_url: Some("http://127.0.0.1:4000".into()),
            public_rpc_url: Some("http://127.0.0.1:8545/rpc".into()),
            obyte_explorer_url: None,
            trusted_proxies: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            game_contract: Some(game_addr),
        };

        let meta = build_gateway_meta(&cfg);
        assert!(meta.faucet_enabled);
        assert_eq!(meta.faucet_amount_formatted, "1");
        assert_eq!(
            meta.game_contract.as_deref(),
            Some("0x2222222222222222222222222222222222222222")
        );

        let html = render_gateway_page(&meta);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<style"));
        assert!(!html.contains("<img"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("/app.js"));
        assert!(html.contains("/game.js"));
        assert!(html.contains("/style.css"));
        assert!(html.contains(r#"role="tab""#));
        assert!(html.contains(r#"aria-selected="true""#));
        assert!(html.contains(r#"hidden="until-found""#));
        assert!(html.contains("Waiting for stabilization on Obyte"));
        assert!(html.contains("http://127.0.0.1:4000"));

        let app_js = render_gateway_js();
        assert!(app_js.contains("wallet_addEthereumChain"));
        assert!(app_js.contains("blockExplorerUrls"));
        assert!(app_js.contains("/faucet"));
        assert!(app_js.contains("/ochain/obyte-finality/"));
        assert!(!app_js.contains(".style."));

        let game_js = render_game_js();
        assert!(game_js.contains("eth_sendRawTransaction"));
        assert!(game_js.contains("signEip1559Tx"));
        assert!(game_js.contains("beforematch"));
        assert!(!game_js.contains(".style."));
        assert!(!game_js.contains("setAttribute('style'"));

        let css = render_gateway_css();
        assert!(css.contains("#1560bd"));
        assert!(css.contains("@container"));

        let tx_html = render_tx_page(&meta);
        assert!(!tx_html.contains("<script>alert(1)</script>"));
        assert!(tx_html.contains("/tx.js"));
        assert!(tx_html.contains("Back to faucet"));

        let tx_js = render_tx_js();
        assert!(tx_js.contains("eth_getTransactionReceipt"));
        assert!(tx_js.contains("/ochain/obyte-finality/"));
        assert!(!tx_js.contains(".style."));
    }

    #[tokio::test]
    async fn cached_health_probes_in_parallel_and_respects_ttl() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        async fn spawn_mock_validator(
            delay: Duration,
            fail_flag: Arc<AtomicBool>,
        ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let count = Arc::new(AtomicUsize::new(0));
            let count_srv = Arc::clone(&count);
            let status = ChainStatusRpc {
                role: "validator".into(),
                chain_id: 424242,
                epoch: 1,
                view: 0,
                soft_height: 10,
                soft_hash: "0xaa".into(),
                finalized_height: 10,
                finalized_hash: "0xaa".into(),
                finalized_state_root: "0x00".into(),
                last_processed_mci: 10,
                active_bp: "AAA".into(),
                fee_recipient: "0x1111111111111111111111111111111111111111".into(),
                active_version: "v1.0.0".into(),
                version_supported: true,
                recovering: false,
                unavailable_reason: None,
                pending_forces: 0,
                recovery_ms: 5,
                obyte_now_ts: 1000,
                last_valid_bp_obyte_ts: 1000,
            };
            let ok_body = serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": status,
            }))
            .expect("json");
            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let count_conn = Arc::clone(&count_srv);
                    let fail_conn = Arc::clone(&fail_flag);
                    let ok_body = ok_body.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let count_req = Arc::clone(&count_conn);
                            let fail_req = Arc::clone(&fail_conn);
                            let ok_body = ok_body.clone();
                            async move {
                                let _ = req.into_body().collect().await;
                                count_req.fetch_add(1, Ordering::Relaxed);
                                if !delay.is_zero() {
                                    tokio::time::sleep(delay).await;
                                }
                                if fail_req.load(Ordering::Relaxed) {
                                    Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                                            .body(Full::new(Bytes::from_static(b"err")))
                                            .unwrap(),
                                    )
                                } else {
                                    Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header(http::header::CONTENT_TYPE, "application/json")
                                            .body(Full::new(Bytes::from(ok_body)))
                                            .unwrap(),
                                    )
                                }
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            });
            (format!("http://{addr}"), count, task)
        }

        let fail1 = Arc::new(AtomicBool::new(false));
        let fail2 = Arc::new(AtomicBool::new(false));
        let (u1, c1, t1) =
            spawn_mock_validator(Duration::from_millis(120), Arc::clone(&fail1)).await;
        let (u2, c2, t2) =
            spawn_mock_validator(Duration::from_millis(120), Arc::clone(&fail2)).await;

        let cfg = GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            validator_rpcs: vec![u1, u2],
            max_lag_blocks: 8,
            rate_limit_rps: 200.0,
            rate_limit_burst: 400.0,
            hmac_secret: [0u8; 32],
            faucet_key_hex: None,
            faucet_amount_wei: 0,
            faucet_subnet_rps: DEFAULT_FAUCET_SUBNET_RPS,
            faucet_subnet_burst: DEFAULT_FAUCET_SUBNET_BURST,
            faucet_global_daily_cap_wei: DEFAULT_FAUCET_GLOBAL_DAILY_CAP_WEI,
            chain_name: "Ochain".into(),
            currency_name: "Ochain".into(),
            currency_symbol: "OCH".into(),
            explorer_url: None,
            public_rpc_url: None,
            obyte_explorer_url: None,
            trusted_proxies: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            game_contract: None,
        };
        let state = make_test_gateway_state(cfg);

        let start = Instant::now();
        let st1 = refresh_health(&state).await.expect("refresh ok");
        let elapsed = start.elapsed();
        assert_eq!(st1.status.soft_height, 10);
        assert_eq!(st1.active_upstream_idx, 0);
        assert!(
            elapsed < Duration::from_millis(220),
            "expected parallel probe, took {elapsed:?}"
        );
        assert_eq!(c1.load(Ordering::Relaxed), 1);
        assert_eq!(c2.load(Ordering::Relaxed), 1);

        let (r_a, r_b) = tokio::join!(get_cached_health(&state), get_cached_health(&state));
        assert!(r_a.is_ok() && r_b.is_ok());
        assert_eq!(c1.load(Ordering::Relaxed), 1);
        assert_eq!(c2.load(Ordering::Relaxed), 1);

        tokio::time::sleep(HEALTH_CACHE_TTL + Duration::from_millis(40)).await;
        assert!(get_cached_health(&state).await.is_ok());
        assert_eq!(c1.load(Ordering::Relaxed), 2);
        assert_eq!(c2.load(Ordering::Relaxed), 2);

        // Primary failure seamlessly fails over to healthy secondary (index 1).
        fail1.store(true, Ordering::Relaxed);
        tokio::time::sleep(HEALTH_CACHE_TTL + Duration::from_millis(40)).await;
        let failover = get_cached_health(&state).await.expect("failover to secondary");
        assert_eq!(failover.active_upstream_idx, 1);
        assert_eq!(c1.load(Ordering::Relaxed), 3);
        assert_eq!(c2.load(Ordering::Relaxed), 3);

        // When ALL validators fail, unhealthy cache TTL deduplicates concurrent probes.
        fail2.store(true, Ordering::Relaxed);
        tokio::time::sleep(HEALTH_CACHE_TTL + Duration::from_millis(40)).await;
        let burst = join_all((0..20).map(|_| get_cached_health(&state))).await;
        assert!(burst.iter().all(Result::is_err));
        assert_eq!(c1.load(Ordering::Relaxed), 4);
        assert_eq!(c2.load(Ordering::Relaxed), 4);
        fail1.store(false, Ordering::Relaxed);
        fail2.store(false, Ordering::Relaxed);
        let (r_a, r_b) = tokio::join!(get_cached_health(&state), get_cached_health(&state));
        assert!(r_a.is_err() && r_b.is_err());
        assert_eq!(c1.load(Ordering::Relaxed), 4);
        assert_eq!(c2.load(Ordering::Relaxed), 4);

        tokio::time::sleep(UNHEALTHY_CACHE_TTL + Duration::from_millis(40)).await;
        let (r_a, r_b) = tokio::join!(get_cached_health(&state), get_cached_health(&state));
        assert!(r_a.is_ok() && r_b.is_ok());
        assert_eq!(r_a.unwrap().active_upstream_idx, 0);
        assert_eq!(c1.load(Ordering::Relaxed), 5);
        assert_eq!(c2.load(Ordering::Relaxed), 5);

        t1.abort();
        t2.abort();
    }

    #[test]
    fn rate_limiter_charges_batch_cost_evicts_without_clearing_and_guards_view_on_soft_hash() {
        let now = Instant::now();
        let limiter = SubnetRateLimiter::new(1.0, 5.0);
        assert!(limiter.allow_cost("hot", 4.0, now));
        assert!(!limiter.allow_cost("hot", 2.0, now));

        for i in 0..=MAX_RATE_LIMIT_BUCKETS + 10 {
            limiter.allow(&format!("k-{i}"), now + Duration::from_millis(i as u64));
        }
        assert!(limiter.buckets.len() < MAX_RATE_LIMIT_BUCKETS);
        assert!(
            limiter
                .buckets
                .contains_key(&format!("k-{}", MAX_RATE_LIMIT_BUCKETS + 10))
        );

        let mut s1 = ChainStatusRpc {
            role: "validator".into(),
            chain_id: 133701,
            epoch: 1,
            view: 0,
            soft_height: 12,
            soft_hash: "0xaa".into(),
            finalized_height: 10,
            finalized_hash: "0x10".into(),
            finalized_state_root: "0x00".into(),
            last_processed_mci: 10,
            active_bp: "AAA".into(),
            fee_recipient: "0x1111111111111111111111111111111111111111".into(),
            active_version: "v1.0.0".into(),
            version_supported: true,
            recovering: false,
            unavailable_reason: None,
            pending_forces: 0,
            recovery_ms: 5,
            obyte_now_ts: 1000,
            last_valid_bp_obyte_ts: 1000,
        };
        let mut s2 = s1.clone();
        s2.view = 1;
        s2.soft_hash = "0xbb".into();
        assert!(check_validator_snapshots(&[Ok(s1.clone()), Ok(s2)], 8).is_ok());

        s1.soft_hash = "0xaa".into();
        let mut s3 = s1.clone();
        s3.soft_hash = "0xbb".into();
        assert!(check_validator_snapshots(&[Ok(s1), Ok(s3)], 8).is_err());
    }

    #[tokio::test]
    async fn refresh_health_detects_finalized_fork_across_different_heights() {
        async fn spawn_validator_with_block(
            fin_height: u64,
            fin_hash: String,
            block10_hash: String,
        ) -> (String, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let status = ChainStatusRpc {
                role: "validator".into(),
                chain_id: 424242,
                epoch: 1,
                view: 0,
                soft_height: fin_height,
                soft_hash: fin_hash.clone(),
                finalized_height: fin_height,
                finalized_hash: fin_hash,
                finalized_state_root: "0x00".into(),
                last_processed_mci: 10,
                active_bp: "AAA".into(),
                fee_recipient: "0x1111111111111111111111111111111111111111".into(),
                active_version: "v1.0.0".into(),
                version_supported: true,
                recovering: false,
                unavailable_reason: None,
                pending_forces: 0,
                recovery_ms: 5,
                obyte_now_ts: 1000,
                last_valid_bp_obyte_ts: 1000,
            };
            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let status = status.clone();
                    let block10_hash = block10_hash.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let status = status.clone();
                            let block10_hash = block10_hash.clone();
                            async move {
                                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                                let text = String::from_utf8_lossy(&bytes);
                                let payload = if text.contains("eth_getBlockByNumber") {
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": 1,
                                        "result": { "hash": block10_hash }
                                    })
                                } else {
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": 1,
                                        "result": status
                                    })
                                };
                                Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(http::header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(
                                            serde_json::to_vec(&payload).unwrap(),
                                        )))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            });
            (format!("http://{addr}"), task)
        }

        let hash_10_a = format!("0x{}", "aa".repeat(32));
        let hash_10_b = format!("0x{}", "bb".repeat(32));
        let hash_12_b = format!("0x{}", "cc".repeat(32));

        let (u1, t1) = spawn_validator_with_block(10, hash_10_a.clone(), hash_10_a.clone()).await;
        let (u2_fork, t2) = spawn_validator_with_block(12, hash_12_b, hash_10_b).await;

        let cfg = GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            validator_rpcs: vec![u1, u2_fork],
            max_lag_blocks: 8,
            rate_limit_rps: 200.0,
            rate_limit_burst: 400.0,
            hmac_secret: [0u8; 32],
            faucet_key_hex: None,
            faucet_amount_wei: 0,
            faucet_subnet_rps: DEFAULT_FAUCET_SUBNET_RPS,
            faucet_subnet_burst: DEFAULT_FAUCET_SUBNET_BURST,
            faucet_global_daily_cap_wei: DEFAULT_FAUCET_GLOBAL_DAILY_CAP_WEI,
            chain_name: "Ochain".into(),
            currency_name: "Ochain".into(),
            currency_symbol: "OCH".into(),
            explorer_url: None,
            public_rpc_url: None,
            obyte_explorer_url: None,
            trusted_proxies: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            game_contract: None,
        };
        let state = make_test_gateway_state(cfg);

        let err = refresh_health(&state)
            .await
            .expect_err("must detect fork at #10");
        assert!(err.contains("finalized fork divergence at #10"), "{err}");

        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn refresh_health_catches_fork_across_three_distinct_heights_and_tolerates_secondary_recovering()
     {
        async fn spawn_validator_with_blocks(
            fin_height: u64,
            fin_hash: String,
            blocks: std::collections::HashMap<u64, String>,
        ) -> (String, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let status = ChainStatusRpc {
                role: "validator".into(),
                chain_id: 424242,
                epoch: 1,
                view: 0,
                soft_height: fin_height,
                soft_hash: fin_hash.clone(),
                finalized_height: fin_height,
                finalized_hash: fin_hash,
                finalized_state_root: "0x00".into(),
                last_processed_mci: 10,
                active_bp: "AAA".into(),
                fee_recipient: "0x1111111111111111111111111111111111111111".into(),
                active_version: "v1.0.0".into(),
                version_supported: true,
                recovering: false,
                unavailable_reason: None,
                pending_forces: 0,
                recovery_ms: 5,
                obyte_now_ts: 1000,
                last_valid_bp_obyte_ts: 1000,
            };
            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let status = status.clone();
                    let blocks = blocks.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let status = status.clone();
                            let blocks = blocks.clone();
                            async move {
                                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                                let val: serde_json::Value =
                                    serde_json::from_slice(&bytes).unwrap_or_default();
                                let method = val
                                    .get("method")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default();
                                let payload = if method == "eth_getBlockByNumber" {
                                    let num_hex = val
                                        .get("params")
                                        .and_then(|p| p.get(0))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("0x0");
                                    let num =
                                        u64::from_str_radix(num_hex.trim_start_matches("0x"), 16)
                                            .unwrap_or(0);
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": 1,
                                        "result": blocks.get(&num).map(|h| serde_json::json!({ "hash": h }))
                                    })
                                } else {
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": 1,
                                        "result": status
                                    })
                                };
                                Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(http::header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(
                                            serde_json::to_vec(&payload).unwrap(),
                                        )))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            });
            (format!("http://{addr}"), task)
        }

        let h10 = format!("0x{}", "10".repeat(32));
        let h11_a = format!("0x{}", "a1".repeat(32));
        let h11_b = format!("0x{}", "b1".repeat(32));
        let h12_a = format!("0x{}", "a2".repeat(32));

        // Validators agree on #10, but v0 (height 12) and v1 (height 11) diverged at #11.
        let (u0, t0) = spawn_validator_with_blocks(
            12,
            h12_a.clone(),
            [(10, h10.clone()), (11, h11_a)].into_iter().collect(),
        )
        .await;
        let (u1, t1) = spawn_validator_with_blocks(
            11,
            h11_b.clone(),
            [(10, h10.clone())].into_iter().collect(),
        )
        .await;
        let (u2, t2) =
            spawn_validator_with_blocks(10, h10.clone(), std::collections::HashMap::new()).await;

        let cfg = GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            validator_rpcs: vec![u0, u1, u2],
            max_lag_blocks: 8,
            rate_limit_rps: 200.0,
            rate_limit_burst: 400.0,
            hmac_secret: [0u8; 32],
            faucet_key_hex: None,
            faucet_amount_wei: 0,
            faucet_subnet_rps: DEFAULT_FAUCET_SUBNET_RPS,
            faucet_subnet_burst: DEFAULT_FAUCET_SUBNET_BURST,
            faucet_global_daily_cap_wei: DEFAULT_FAUCET_GLOBAL_DAILY_CAP_WEI,
            chain_name: "Ochain".into(),
            currency_name: "Ochain".into(),
            currency_symbol: "OCH".into(),
            explorer_url: None,
            public_rpc_url: None,
            obyte_explorer_url: None,
            trusted_proxies: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            game_contract: None,
        };
        let state = make_test_gateway_state(cfg);
        let err = refresh_health(&state)
            .await
            .expect_err("must detect divergence at #11 despite #10 agreement");
        assert!(err.contains("finalized fork divergence at #11"), "{err}");

        t0.abort();
        t1.abort();
        t2.abort();

        // Depleted rate-limit buckets cannot be evicted by a rapid flood under burst window.
        let now = Instant::now();
        let limiter = SubnetRateLimiter::new(0.2, 2.0);
        assert!(limiter.allow("victim", now));
        assert!(limiter.allow("victim", now));
        assert!(!limiter.allow("victim", now));
        for i in 0..=MAX_RATE_LIMIT_BUCKETS + 5 {
            limiter.allow(&format!("flood-{i}"), now);
        }
        assert!(limiter.buckets.contains_key("victim"));
        assert!(!limiter.allow(&format!("flood-{}", MAX_RATE_LIMIT_BUCKETS + 5), now));

        // Secondary recovering validator does not fail gateway health (even when `unavailable_reason` is a sync error).
        let s_primary = ChainStatusRpc {
            role: "validator".into(),
            chain_id: 133701,
            epoch: 1,
            view: 0,
            soft_height: 12,
            soft_hash: "0xaa".into(),
            finalized_height: 10,
            finalized_hash: "0x10".into(),
            finalized_state_root: "0x00".into(),
            last_processed_mci: 10,
            active_bp: "AAA".into(),
            fee_recipient: "0x1111111111111111111111111111111111111111".into(),
            active_version: "v1.0.0".into(),
            version_supported: true,
            recovering: false,
            unavailable_reason: None,
            pending_forces: 0,
            recovery_ms: 5,
            obyte_now_ts: 1000,
            last_valid_bp_obyte_ts: 1000,
        };
        let mut s_sec_rec = s_primary.clone();
        s_sec_rec.recovering = true;
        s_sec_rec.unavailable_reason = Some("awaiting archive sha256=deadbeef".into());
        assert!(check_validator_snapshots(&[Ok(s_primary), Ok(s_sec_rec)], 8).is_ok());
    }

    #[test]
    fn gateway_xff_faucet_csrf_fee_cap_and_rpc_amplification_guards() {
        // 1. Rightmost untrusted IP extraction from X-Forwarded-For ignores spoofed leftmost entries and X-Real-IP.
        let proxy1: IpAddr = "10.0.0.1".parse().unwrap();
        let proxy2: IpAddr = "10.0.0.2".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "1.1.1.1, 198.51.100.77, 10.0.0.2".parse().unwrap(),
        );
        headers.insert("x-real-ip", "8.8.8.8".parse().unwrap());
        assert_eq!(
            extract_client_ip(proxy1, &headers, &[proxy1, proxy2]),
            "198.51.100.77".parse::<IpAddr>().unwrap()
        );
        // Untrusted peer cannot spoof X-Forwarded-For at all.
        let direct_peer: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(
            extract_client_ip(direct_peer, &headers, &[proxy1, proxy2]),
            direct_peer
        );

        // 1b. CIDR-based trusted proxy matching (IPv4 /12, IPv6 /48, IPv4-mapped IPv6, /0 & invalid prefixes).
        let cidrs: Vec<IpCidr> = vec![
            "10.0.0.0/8".parse().unwrap(),
            "172.16.0.0/12".parse().unwrap(),
            "2001:db8:abcd::/48".parse().unwrap(),
        ];
        assert!(is_trusted_proxy_cidr("172.31.255.254".parse().unwrap(), &cidrs));
        assert!(!is_trusted_proxy_cidr("172.32.0.1".parse().unwrap(), &cidrs));
        assert!(is_trusted_proxy_cidr("::ffff:10.42.9.8".parse().unwrap(), &cidrs));
        assert!(is_trusted_proxy_cidr("2001:db8:abcd:9999::1".parse().unwrap(), &cidrs));
        assert!(!is_trusted_proxy_cidr("2001:db8:abce::1".parse().unwrap(), &cidrs));
        assert_eq!(
            extract_client_ip_cidrs("::ffff:172.20.1.5".parse().unwrap(), &headers, &cidrs),
            "198.51.100.77".parse::<IpAddr>().unwrap()
        );
        let mut xff_ports = HeaderMap::new();
        xff_ports.insert(
            "x-forwarded-for",
            "1.1.1.1, 198.51.100.77:54321, [2001:db8:abcd::1]:443"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            extract_client_ip_cidrs("10.0.0.5".parse().unwrap(), &xff_ports, &cidrs),
            "198.51.100.77".parse::<IpAddr>().unwrap()
        );
        let mut xff_malformed_right = HeaderMap::new();
        xff_malformed_right.insert(
            "x-forwarded-for",
            "198.51.100.99, malformed-hop".parse().unwrap(),
        );
        assert_eq!(
            extract_client_ip_cidrs("10.0.0.5".parse().unwrap(), &xff_malformed_right, &cidrs),
            "10.0.0.5".parse::<IpAddr>().unwrap()
        );
        let mut spoofed_x_real_ip = HeaderMap::new();
        spoofed_x_real_ip.insert("x-real-ip", "8.8.8.8".parse().unwrap());
        assert_eq!(
            extract_client_ip_cidrs("10.0.0.5".parse().unwrap(), &spoofed_x_real_ip, &cidrs),
            "10.0.0.5".parse::<IpAddr>().unwrap()
        );
        assert!("0.0.0.0/0".parse::<IpCidr>().unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!("::/0".parse::<IpCidr>().unwrap().contains("2001:db8::1".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<IpCidr>().is_err());
        assert!("2001:db8::/129".parse::<IpCidr>().is_err());
        assert!("10.0.0.0/".parse::<IpCidr>().is_err());

        // 2. Faucet CSRF Fetch-Metadata, Origin, and Content-Type checks.
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(http::header::CONTENT_TYPE, "application/json; charset=utf-8".parse().unwrap());
        ok_headers.insert(http::header::HOST, "faucet.ochain.local:8545".parse().unwrap());
        ok_headers.insert(http::header::ORIGIN, "http://faucet.ochain.local:8545".parse().unwrap());
        ok_headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(validate_faucet_request_headers(&ok_headers).is_ok());

        let mut cross_site = ok_headers.clone();
        cross_site.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert_eq!(
            validate_faucet_request_headers(&cross_site).unwrap_err().0,
            StatusCode::FORBIDDEN
        );

        let mut cross_origin = ok_headers.clone();
        cross_origin.remove("sec-fetch-site");
        cross_origin.insert(http::header::ORIGIN, "https://evil.example".parse().unwrap());
        assert_eq!(
            validate_faucet_request_headers(&cross_origin).unwrap_err().0,
            StatusCode::FORBIDDEN
        );

        let mut plain_text = ok_headers.clone();
        plain_text.insert(http::header::CONTENT_TYPE, "text/plain".parse().unwrap());
        assert_eq!(
            validate_faucet_request_headers(&plain_text).unwrap_err().0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        // 3. Atomic faucet quota reservation refunds subnet token when address limiter rejects.
        let now = Instant::now();
        let sub_lim = SubnetRateLimiter::new(0.2, 1.0);
        let addr_lim = SubnetRateLimiter::new(0.01, 1.0);
        assert!(reserve_faucet_quota(&sub_lim, "sub-a", &addr_lim, "addr-1", now));
        // Second call to same `addr-1` from a DIFFERENT `sub-b` must fail WITHOUT burning `sub-b`'s 1.0 token!
        assert!(!reserve_faucet_quota(&sub_lim, "sub-b", &addr_lim, "addr-1", now));
        assert!(reserve_faucet_quota(&sub_lim, "sub-b", &addr_lim, "addr-2", now));

        // 4. Faucet maxFeePerGas cap rejects spiked upstream gasPrice.
        assert!(compute_faucet_max_fee_wei(1_000_000_000).is_ok());
        assert!(compute_faucet_max_fee_wei(MAX_FAUCET_FEE_PER_GAS_WEI).is_err());

        // 5. `eth_call` / `eth_estimateGas` reject `stateOverride` and `gas > 15M`; `eth_getLogs` caps addresses/topics; URL scrubber hides internal upstreams.
        let state_override_call = serde_json::json!({
            "method": "eth_call",
            "params": [
                {"to": "0x1111111111111111111111111111111111111111", "data": "0x"},
                "latest",
                {"0x1111111111111111111111111111111111111111": {"code": "0x6000"}}
            ]
        });
        assert!(validate_single_rpc_call(&state_override_call, 10, 10).is_err());

        let huge_gas_call = serde_json::json!({
            "method": "eth_estimateGas",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "gas": "0x2faf080"}]
        });
        assert!(validate_single_rpc_call(&huge_gas_call, 10, 10).is_err());

        let ok_call = serde_json::json!({
            "method": "eth_call",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "gas": "0xe4e1c0"}, "latest"]
        });
        assert!(validate_single_rpc_call(&ok_call, 10, 10).is_ok());

        let too_many_addrs: Vec<String> = (0..33)
            .map(|i| format!("0x{i:040x}"))
            .collect();
        let bad_logs_addrs = serde_json::json!([{
            "fromBlock": "latest",
            "toBlock": "latest",
            "address": too_many_addrs
        }]);
        assert!(validate_get_logs_params(Some(&bad_logs_addrs), 100, 100).is_err());

        assert_eq!(
            scrub_internal_urls("error sending request for url (http://10.24.0.9:8555/)"),
            "error sending request for url <upstream>"
        );
        assert_eq!(
            scrub_internal_urls("upstream=http://10.0.0.2:8555/rpc {\"err\":\"https://internal:8555/x\"}"),
            "upstream=<upstream> {\"err\":\"<upstream>\"}"
        );

        // 6. Default ports (:443 / :80) in Host must match Origin after URL normalization.
        let mut https_default_port = HeaderMap::new();
        https_default_port.insert(http::header::ORIGIN, "https://faucet.example.com".parse().unwrap());
        https_default_port.insert(http::header::HOST, "faucet.example.com:443".parse().unwrap());
        https_default_port.insert(http::header::CONTENT_TYPE, "application/json".parse().unwrap());
        assert!(validate_faucet_request_headers(&https_default_port).is_ok());

        // 7. Saturated faucet rate limiter must reclaim expired buckets via `can_allow` (no permanent lockout).
        let sat_sub = SubnetRateLimiter::new(1.0, 1.0);
        let sat_addr = SubnetRateLimiter::new(1.0, 1.0);
        let t0 = Instant::now();
        for i in 0..MAX_RATE_LIMIT_BUCKETS {
            assert!(sat_addr.allow(&format!("old-addr-{i}"), t0));
        }
        assert_eq!(sat_addr.buckets.len(), MAX_RATE_LIMIT_BUCKETS);
        let later = t0 + Duration::from_secs(2);
        assert!(reserve_faucet_quota(&sat_sub, "fresh-sub", &sat_addr, "fresh-addr", later));
        assert!(sat_addr.buckets.len() <= MAX_RATE_LIMIT_BUCKETS / 2 + 1);
    }

    #[tokio::test]
    async fn gateway_faucet_limits_failover_csp_static_assets_and_finality_errors() {
        // Slow subnet faucet rps (2 claims/hour) preserves sub-millihertz refill rates, and daily spend window caps & refunds.
        let t0 = Instant::now();
        let slow_faucet =
            SubnetRateLimiter::new(DEFAULT_FAUCET_SUBNET_RPS, DEFAULT_FAUCET_SUBNET_BURST);
        assert!(slow_faucet.allow("sub-1", t0));
        assert!(slow_faucet.allow("sub-1", t0));
        assert!(!slow_faucet.allow("sub-1", t0));
        assert!(!slow_faucet.allow("sub-1", t0 + Duration::from_secs(1200)));
        assert!(slow_faucet.allow("sub-1", t0 + Duration::from_secs(1800)));

        let spend = FaucetSpendWindow::new(2_000_000_000_000_000_000u128);
        assert!(spend.try_reserve(1_000_000_000_000_000_000u128, t0));
        assert!(spend.try_reserve(1_000_000_000_000_000_000u128, t0));
        assert!(!spend.try_reserve(1_000_000_000_000_000_000u128, t0));
        spend.refund(1_000_000_000_000_000_000u128, t0);
        assert!(spend.try_reserve(1_000_000_000_000_000_000u128, t0));
        assert!(spend.try_reserve(
            1_000_000_000_000_000_000u128,
            t0 + FAUCET_SPEND_WINDOW + Duration::from_secs(1)
        ));

        // Symmetric failover on primary unreachable, recovering, sync_issue, lag, or 1-epoch transition lag.
        let mk_val = |epoch: u64, height: u64, hash: &str| ChainStatusRpc {
            role: "validator".into(),
            chain_id: 133701,
            epoch,
            view: 0,
            soft_height: height,
            soft_hash: hash.into(),
            finalized_height: height,
            finalized_hash: hash.into(),
            finalized_state_root: "0x00".into(),
            last_processed_mci: 10,
            active_bp: "AAA".into(),
            fee_recipient: "0x1111111111111111111111111111111111111111".into(),
            active_version: "v1.0.0".into(),
            version_supported: true,
            recovering: false,
            unavailable_reason: None,
            pending_forces: 0,
            recovery_ms: 5,
            obyte_now_ts: 1000,
            last_valid_bp_obyte_ts: 1000,
        };

        let sel_unreach = select_healthy_validator(
            &[Err("connect refused".into()), Ok(mk_val(2, 20, "0xaa"))],
            8,
        )
        .expect("failover to secondary on primary unreachable");
        assert_eq!(sel_unreach.serving_indices, vec![1]);

        let mut primary_sync = mk_val(2, 20, "0xaa");
        primary_sync.unavailable_reason = Some("sync_issue".into());
        let sel_sync = select_healthy_validator(&[Ok(primary_sync), Ok(mk_val(2, 20, "0xaa"))], 8)
            .expect("failover on sync_issue");
        assert_eq!(sel_sync.serving_indices, vec![1]);

        let sel_lag = select_healthy_validator(
            &[Ok(mk_val(2, 5, "0x05")), Ok(mk_val(2, 20, "0x20"))],
            8,
        )
        .expect("failover when primary lags > max_lag_blocks");
        assert_eq!(sel_lag.serving_indices, vec![1]);

        // 1-epoch transition lag (where secondary advanced to a newer MCI) excludes lagging primary
        // while keeping serving available on epoch 2 secondary, even when both are at view 0 with
        // legitimately different speculative soft hashes at finalized_height + 1.
        let mut ep1_soft = mk_val(1, 20, "0xaa");
        ep1_soft.last_processed_mci = 10;
        ep1_soft.soft_height = 21;
        ep1_soft.soft_hash = "0x1111".into();
        let mut ep2_soft = mk_val(2, 20, "0xaa");
        ep2_soft.last_processed_mci = 11;
        ep2_soft.soft_height = 21;
        ep2_soft.soft_hash = "0x2222".into();
        let sel_epoch = select_healthy_validator(&[Ok(ep1_soft), Ok(ep2_soft)], 8)
            .expect("tolerate 1-epoch transition lag with distinct speculative soft hash");
        assert_eq!(sel_epoch.serving_indices, vec![1]);

        // Same-epoch, same-view soft fork divergence still fails closed.
        let mut same_ep_a = mk_val(2, 20, "0xaa");
        same_ep_a.soft_height = 21;
        same_ep_a.soft_hash = "0x1111".into();
        let mut same_ep_b = mk_val(2, 20, "0xaa");
        same_ep_b.soft_height = 21;
        same_ep_b.soft_hash = "0x2222".into();
        assert!(select_healthy_validator(&[Ok(same_ep_a), Ok(same_ep_b)], 8).is_err());

        // Same-MCI epoch split (even by 1 epoch) fails closed.
        assert!(
            select_healthy_validator(&[Ok(mk_val(1, 20, "0xaa")), Ok(mk_val(2, 20, "0xaa"))], 8)
                .is_err()
        );
        assert!(
            select_healthy_validator(&[Ok(mk_val(1, 20, "0xaa")), Ok(mk_val(3, 20, "0xaa"))], 8)
                .is_err()
        );

        // Replacement fee computation bumps both fees by >=20% and enforces cap.
        let (rep_prio, rep_max) =
            compute_faucet_replacement_fees_wei(1_000_000_000, 3_000_000_000, 1_000_000_000)
                .expect("bump ok");
        assert!(rep_prio >= 1_200_000_000);
        assert!(rep_max >= 3_600_000_000);
        assert!(
            compute_faucet_replacement_fees_wei(
                MAX_FAUCET_FEE_PER_GAS_WEI,
                MAX_FAUCET_FEE_PER_GAS_WEI,
                1_000_000_000
            )
            .is_err()
        );

        // Weighted RPC method costs for feeHistory and full-tx block queries.
        assert_eq!(
            rpc_method_cost(&serde_json::json!({"method": "eth_feeHistory", "params": [10, "latest"]})),
            8.0
        );
        assert_eq!(
            rpc_method_cost(
                &serde_json::json!({"method": "eth_getBlockByNumber", "params": ["latest", true]})
            ),
            4.0
        );
        assert_eq!(
            rpc_method_cost(
                &serde_json::json!({"method": "eth_getBlockByNumber", "params": ["latest", false]})
            ),
            1.0
        );
        assert_eq!(
            rpc_method_cost(
                &serde_json::json!({"method": "eth_getBlockByHash", "params": ["0x00", true]})
            ),
            4.0
        );

        // Dynamic CSP restricts connect-src to 'self' plus a validated public_rpc_url origin only.
        let csp_none = build_gateway_csp(None);
        assert!(csp_none.contains("connect-src 'self';"));
        assert!(!csp_none.contains("https:"));
        assert!(!csp_none.contains("http:"));
        let csp_rpc = build_gateway_csp(Some("https://rpc.ochain.example:8443/rpc"));
        assert!(csp_rpc.contains("connect-src 'self' https://rpc.ochain.example:8443;"));

        // UI sanitization strips javascript: URLs and shows secure disabled-faucet configuration flags.
        let cfg = GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            validator_rpcs: vec!["http://127.0.0.1:1".into()],
            max_lag_blocks: 8,
            rate_limit_rps: 1.0,
            rate_limit_burst: 6.0,
            hmac_secret: [0x11u8; 32],
            faucet_key_hex: None,
            faucet_amount_wei: 1_000_000_000_000_000_000,
            faucet_subnet_rps: DEFAULT_FAUCET_SUBNET_RPS,
            faucet_subnet_burst: DEFAULT_FAUCET_SUBNET_BURST,
            faucet_global_daily_cap_wei: DEFAULT_FAUCET_GLOBAL_DAILY_CAP_WEI,
            chain_name: "Ochain".into(),
            currency_name: "Ochain".into(),
            currency_symbol: "OCH".into(),
            explorer_url: Some("javascript:alert(1)".into()),
            public_rpc_url: Some("https://rpc.ochain.example/rpc".into()),
            obyte_explorer_url: Some("javascript:alert(2)".into()),
            trusted_proxies: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            game_contract: None,
        };
        let meta = build_gateway_meta(&cfg);
        let html = render_gateway_page(&meta);
        assert!(!html.contains("javascript:"));
        assert!(html.contains("OCHAIN_FAUCET_KEY_HEX"));
        assert!(html.contains("--faucet-key-file"));
        assert!(!html.contains("--faucet-key-hex"));
        let tx_html = render_tx_page(&meta);
        assert!(!tx_html.contains("javascript:"));

        // serve_static_asset serves gzip + ETag + 304 + Referrer-Policy + X-Frame-Options.
        let state = make_test_gateway_state(cfg);
        let mut gzip_hdrs = HeaderMap::new();
        gzip_hdrs.insert(http::header::ACCEPT_ENCODING, "gzip, deflate".parse().unwrap());
        let resp_gz = serve_static_asset(
            &state,
            "client-a",
            &gzip_hdrs,
            "text/javascript; charset=utf-8",
            STATIC_ASSET_CACHE_CONTROL,
            false,
            &GAME_JS_ASSET,
            UNCOMPRESSED_GAME_JS_COST,
        );
        assert_eq!(resp_gz.status(), StatusCode::OK);
        assert_eq!(resp_gz.headers().get(http::header::CONTENT_ENCODING).unwrap(), "gzip");
        assert_eq!(resp_gz.headers().get(http::header::VARY).unwrap(), "Accept-Encoding");
        assert_eq!(
            resp_gz.headers().get(http::header::CACHE_CONTROL).unwrap(),
            STATIC_ASSET_CACHE_CONTROL
        );
        let etag = resp_gz
            .headers()
            .get(http::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(etag.ends_with("-gzip\""));

        let mut inm_hdrs = HeaderMap::new();
        inm_hdrs.insert(http::header::ACCEPT_ENCODING, "gzip".parse().unwrap());
        inm_hdrs.insert(http::header::IF_NONE_MATCH, etag.parse().unwrap());
        let resp_304 = serve_static_asset(
            &state,
            "client-a",
            &inm_hdrs,
            "text/javascript; charset=utf-8",
            STATIC_ASSET_CACHE_CONTROL,
            false,
            &GAME_JS_ASSET,
            UNCOMPRESSED_GAME_JS_COST,
        );
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);

        // Pre-broadcast vs ambiguous post-broadcast error classification.
        assert!(is_definite_pre_broadcast_send_err("JSON-RPC error: {\"code\":-32000}"));
        assert!(is_definite_pre_broadcast_send_err("upstream connection failed"));
        assert!(is_definite_pre_broadcast_send_err("upstream HTTP status 400"));
        assert!(!is_definite_pre_broadcast_send_err("upstream request timed out"));
        assert!(!is_definite_pre_broadcast_send_err("upstream HTTP status 502"));

        // Uncompressed /game.js costs 5.0 tokens (burst=6.0 -> first succeeds, second hits 429).
        let empty_hdrs = HeaderMap::new();
        let resp_raw1 = serve_static_asset(
            &state,
            "client-b",
            &empty_hdrs,
            "text/javascript; charset=utf-8",
            STATIC_ASSET_CACHE_CONTROL,
            false,
            &GAME_JS_ASSET,
            UNCOMPRESSED_GAME_JS_COST,
        );
        assert_eq!(resp_raw1.status(), StatusCode::OK);
        let resp_raw2 = serve_static_asset(
            &state,
            "client-b",
            &empty_hdrs,
            "text/javascript; charset=utf-8",
            STATIC_ASSET_CACHE_CONTROL,
            false,
            &GAME_JS_ASSET,
            UNCOMPRESSED_GAME_JS_COST,
        );
        assert_eq!(resp_raw2.status(), StatusCode::TOO_MANY_REQUESTS);

        // HTML & /tx/ page headers include Referrer-Policy and X-Frame-Options without panicking on bad explorer_url.
        let resp_root = serve_static_asset(
            &state,
            "client-c",
            &empty_hdrs,
            "text/html; charset=utf-8",
            STATIC_ASSET_CACHE_CONTROL,
            true,
            &state.status_page_html,
            1.0,
        );
        assert_eq!(
            resp_root.headers().get(http::header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            resp_root.headers().get(http::header::X_FRAME_OPTIONS).unwrap(),
            "DENY"
        );
        let valid_hash = format!("0x{}", "ab".repeat(32));
        let resp_tx = handle_tx_page_route(&state, "client-c", &valid_hash);
        assert_eq!(resp_tx.status(), StatusCode::OK);
        assert_eq!(
            resp_tx.headers().get(http::header::REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            resp_tx.headers().get(http::header::X_FRAME_OPTIONS).unwrap(),
            "DENY"
        );

        // query_obyte_finality propagates ochain_blockUnit RPC errors as HTTP 503.
        let block_hash = format!("0x{}", "cd".repeat(32));
        let bh_srv = block_hash.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let status_ok = mk_val(1, 10, &block_hash);
        let mock_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let bh = bh_srv.clone();
                let st = status_ok.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let bh = bh.clone();
                        let st = st.clone();
                        async move {
                            let bytes = req.into_body().collect().await.unwrap().to_bytes();
                            let val: serde_json::Value =
                                serde_json::from_slice(&bytes).unwrap_or_default();
                            let method = val
                                .get("method")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            let payload = match method {
                                "ochain_chainStatus" => serde_json::json!({
                                    "jsonrpc": "2.0", "id": 1, "result": st
                                }),
                                "eth_getTransactionReceipt" => serde_json::json!({
                                    "jsonrpc": "2.0", "id": 1,
                                    "result": { "blockNumber": "0xa", "blockHash": bh, "status": "0x1" }
                                }),
                                "eth_getBlockByNumber" => serde_json::json!({
                                    "jsonrpc": "2.0", "id": 1, "result": { "hash": bh }
                                }),
                                "ochain_blockUnit" => serde_json::json!({
                                    "jsonrpc": "2.0", "id": 1,
                                    "error": { "code": -32000, "message": "db read failed" }
                                }),
                                _ => serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": null }),
                            };
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(http::header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(
                                        serde_json::to_vec(&payload).unwrap(),
                                    )))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let fin_cfg = GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            validator_rpcs: vec![format!("http://{addr}")],
            max_lag_blocks: 8,
            rate_limit_rps: 200.0,
            rate_limit_burst: 400.0,
            hmac_secret: [0u8; 32],
            faucet_key_hex: None,
            faucet_amount_wei: 0,
            faucet_subnet_rps: DEFAULT_FAUCET_SUBNET_RPS,
            faucet_subnet_burst: DEFAULT_FAUCET_SUBNET_BURST,
            faucet_global_daily_cap_wei: DEFAULT_FAUCET_GLOBAL_DAILY_CAP_WEI,
            chain_name: "Ochain".into(),
            currency_name: "Ochain".into(),
            currency_symbol: "OCH".into(),
            explorer_url: None,
            public_rpc_url: None,
            obyte_explorer_url: None,
            trusted_proxies: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            game_contract: None,
        };
        let fin_state = make_test_gateway_state(fin_cfg);
        let fin_resp = query_obyte_finality(&fin_state, &valid_hash).await;
        assert_eq!(fin_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        mock_srv.abort();
    }

    #[test]
    fn dag_aware_epoch_check_and_faucet_replacement_at_cap() {
        let mk_dag = |epoch: u64, mci: i64, fin_h: u64, hash: &str| ChainStatusRpc {
            role: "validator".into(),
            chain_id: 133701,
            epoch,
            view: 0,
            soft_height: fin_h,
            soft_hash: hash.into(),
            finalized_height: fin_h,
            finalized_hash: hash.into(),
            finalized_state_root: "0x00".into(),
            last_processed_mci: mci,
            active_bp: "AAA".into(),
            fee_recipient: "0x1111111111111111111111111111111111111111".into(),
            active_version: "v1.0.0".into(),
            version_supported: true,
            recovering: false,
            unavailable_reason: None,
            pending_forces: 0,
            recovery_ms: 5,
            obyte_now_ts: 1000,
            last_valid_bp_obyte_ts: 1000,
        };

        // Cold-starting secondary >1 epoch behind succeeds, serves from primary, and stays in candidates.
        let primary = mk_dag(5, 500, 200, "0x200");
        let cold_secondary = mk_dag(1, 10, 5, "0x005");
        let sel = select_healthy_validator(&[Ok(primary.clone()), Ok(cold_secondary)], 8)
            .expect("cold-starting secondary >1 epoch behind must be tolerated");
        assert_eq!(sel.serving_indices, vec![0]);
        assert_eq!(sel.candidate_indices, vec![0, 1]);

        // Same-MCI 1-epoch split MUST fail closed.
        let split_a = mk_dag(2, 100, 50, "0x50");
        let split_b = mk_dag(3, 100, 50, "0x50");
        let split_err = select_healthy_validator(&[Ok(split_a), Ok(split_b)], 8)
            .expect_err("same-MCI 1-epoch split must fail closed");
        assert!(split_err.contains("governance epoch mismatch"), "{split_err}");

        // Non-monotonic epoch vs MCI (lower MCI claiming higher epoch) MUST fail closed.
        let non_mono_a = mk_dag(3, 90, 50, "0x50");
        let non_mono_b = mk_dag(2, 110, 60, "0x60");
        assert!(select_healthy_validator(&[Ok(non_mono_a), Ok(non_mono_b)], 8).is_err());

        // Lagging-epoch validator with stale speculative soft_height > finalized + max_lag_blocks
        // must not poison `max_soft` and lock out the up-to-date `max_epoch` validator after epoch reset.
        let mut reset_primary = mk_dag(2, 11, 20, "0x20");
        reset_primary.soft_height = 20;
        let mut stale_soft_sec = mk_dag(1, 10, 20, "0x20");
        stale_soft_sec.soft_height = 35;
        let sel_reset = select_healthy_validator(&[Ok(reset_primary), Ok(stale_soft_sec)], 8)
            .expect("stale-epoch speculative soft_height must not poison max_epoch serving");
        assert_eq!(sel_reset.serving_indices, vec![0]);

        // Lagging epoch/MCI claiming higher finalized height MUST fail closed.
        let bad_fin_a = mk_dag(1, 10, 250, "0x250");
        assert!(select_healthy_validator(&[Ok(primary), Ok(bad_fin_a)], 8).is_err());

        // Stuck faucet tx at (1 gwei, 3 gwei) when current gas_price = 24.5 gwei
        // (`compute_faucet_max_fee_wei` returns `max_fee == 50 gwei == cap`) must succeed cleanly.
        let gas_price = 24_500_000_000u128;
        let (_cur_prio, cur_max) =
            compute_faucet_max_fee_wei(gas_price).expect("24.5 gwei within cap");
        assert_eq!(cur_max, MAX_FAUCET_FEE_PER_GAS_WEI);
        let (rep_prio, rep_max) =
            compute_faucet_replacement_fees_wei(1_000_000_000, 3_000_000_000, gas_price)
                .expect("replacement must not fail when current max_fee hits cap");
        assert_eq!(rep_prio, 1_200_000_000);
        assert_eq!(rep_max, MAX_FAUCET_FEE_PER_GAS_WEI);
    }

    #[tokio::test]
    async fn serving_indices_failover_demotion_faucet_reresolve_and_blackhole_backoff() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        let status = ChainStatusRpc {
            role: "validator".into(),
            chain_id: 424242,
            epoch: 1,
            view: 0,
            soft_height: 10,
            soft_hash: format!("0x{}", "aa".repeat(32)),
            finalized_height: 10,
            finalized_hash: format!("0x{}", "aa".repeat(32)),
            finalized_state_root: "0x00".into(),
            last_processed_mci: 10,
            active_bp: "AAA".into(),
            fee_recipient: "0x1111111111111111111111111111111111111111".into(),
            active_version: "v1.0.0".into(),
            version_supported: true,
            recovering: false,
            unavailable_reason: None,
            pending_forces: 0,
            recovery_ms: 5,
            obyte_now_ts: 1000,
            last_valid_bp_obyte_ts: 1000,
        };

        async fn spawn_validator(
            st: ChainStatusRpc,
            fail_non_status: Arc<AtomicBool>,
            blackhole_status: Arc<AtomicBool>,
            label: &'static str,
        ) -> (
            String,
            Arc<AtomicUsize>,
            Arc<AtomicUsize>,
            tokio::task::JoinHandle<()>,
        ) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let status_hits = Arc::new(AtomicUsize::new(0));
            let rpc_hits = Arc::new(AtomicUsize::new(0));
            let sh = Arc::clone(&status_hits);
            let rh = Arc::clone(&rpc_hits);
            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let st = st.clone();
                    let fail_non_status = Arc::clone(&fail_non_status);
                    let blackhole_status = Arc::clone(&blackhole_status);
                    let sh = Arc::clone(&sh);
                    let rh = Arc::clone(&rh);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let st = st.clone();
                            let fail_non_status = Arc::clone(&fail_non_status);
                            let blackhole_status = Arc::clone(&blackhole_status);
                            let sh = Arc::clone(&sh);
                            let rh = Arc::clone(&rh);
                            async move {
                                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                                let val: serde_json::Value =
                                    serde_json::from_slice(&bytes).unwrap_or_default();
                                let method = val
                                    .get("method")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default();
                                if method == "ochain_chainStatus" {
                                    sh.fetch_add(1, Ordering::Relaxed);
                                    if blackhole_status.load(Ordering::Relaxed) {
                                        tokio::time::sleep(Duration::from_secs(5)).await;
                                    }
                                    let payload = serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": 1,
                                        "result": st,
                                    });
                                    return Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header(http::header::CONTENT_TYPE, "application/json")
                                            .body(Full::new(Bytes::from(
                                                serde_json::to_vec(&payload).unwrap(),
                                            )))
                                            .unwrap(),
                                    );
                                }
                                rh.fetch_add(1, Ordering::Relaxed);
                                if fail_non_status.load(Ordering::Relaxed) {
                                    return Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                                            .body(Full::new(Bytes::from_static(b"upstream 500")))
                                            .unwrap(),
                                    );
                                }
                                let result = match method {
                                    "eth_blockNumber" => serde_json::json!(label),
                                    "eth_getTransactionCount" => serde_json::json!("0x0"),
                                    "eth_gasPrice" => serde_json::json!("0x3b9aca00"),
                                    "eth_sendRawTransaction" => {
                                        let raw = val
                                            .get("params")
                                            .and_then(|p| p.get(0))
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("0x");
                                        let raw_bytes = hex::decode(raw.trim_start_matches("0x"))
                                            .unwrap_or_default();
                                        let hash = alloy_primitives::keccak256(&raw_bytes);
                                        serde_json::json!(format!("{hash:#x}"))
                                    }
                                    _ => serde_json::json!(label),
                                };
                                let payload = serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": result,
                                });
                                Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(http::header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(
                                            serde_json::to_vec(&payload).unwrap(),
                                        )))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            });
            (format!("http://{addr}"), status_hits, rpc_hits, task)
        }

        let fail0 = Arc::new(AtomicBool::new(false));
        let bh0 = Arc::new(AtomicBool::new(false));
        let fail1 = Arc::new(AtomicBool::new(false));
        let bh1 = Arc::new(AtomicBool::new(false));

        let (u0, sh0, rh0, t0) =
            spawn_validator(status.clone(), Arc::clone(&fail0), Arc::clone(&bh0), "0x10").await;
        let (u1, sh1, rh1, t1) =
            spawn_validator(status.clone(), Arc::clone(&fail1), Arc::clone(&bh1), "0x20").await;

        let faucet_key =
            "0x1111111111111111111111111111111111111111111111111111111111111111".to_string();
        let cfg = GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            validator_rpcs: vec![u0, u1],
            max_lag_blocks: 8,
            rate_limit_rps: 200.0,
            rate_limit_burst: 400.0,
            hmac_secret: [0u8; 32],
            faucet_key_hex: Some(faucet_key),
            faucet_amount_wei: 1_000_000_000_000_000,
            faucet_subnet_rps: DEFAULT_FAUCET_SUBNET_RPS,
            faucet_subnet_burst: DEFAULT_FAUCET_SUBNET_BURST,
            faucet_global_daily_cap_wei: DEFAULT_FAUCET_GLOBAL_DAILY_CAP_WEI,
            chain_name: "Ochain".into(),
            currency_name: "Ochain".into(),
            currency_symbol: "OCH".into(),
            explorer_url: None,
            public_rpc_url: None,
            obyte_explorer_url: None,
            trusted_proxies: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            game_contract: None,
        };
        let state = make_test_gateway_state(cfg);

        // 1. Both validators healthy -> serving_indices contains [0, 1].
        let h0 = refresh_health(&state).await.expect("initial health");
        assert_eq!(h0.serving_indices, vec![0, 1]);
        assert_eq!(h0.active_upstream_idx, 0);

        // 2. Primary fails RPC with 500 -> idempotent proxy retries once on secondary, demotes primary.
        fail0.store(true, Ordering::Relaxed);
        let req_bytes = Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#);
        let resp = forward_rpc_proxy_payload(&state, &h0, serde_json::json!(1), req_bytes.clone(), true).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["result"], "0x20");
        assert_eq!(rh0.load(Ordering::Relaxed), 1);
        assert_eq!(rh1.load(Ordering::Relaxed), 1);

        // Subsequent call sees demoted primary rotated behind secondary in cached health & refresh.
        let h_after = get_cached_health(&state).await.expect("cached health rotated");
        assert_eq!(h_after.active_upstream_idx, 1);
        assert_eq!(h_after.serving_indices, vec![1, 0]);
        let resp2 = forward_rpc_proxy_payload(&state, &h_after, serde_json::json!(2), req_bytes, true).await;
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(rh0.load(Ordering::Relaxed), 1, "demoted primary must not be hit");
        assert_eq!(rh1.load(Ordering::Relaxed), 2);

        // 3. Non-idempotent eth_sendRawTransaction must NOT retry on secondary after failure.
        assert!(!is_idempotent_rpc_payload(&serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": ["0x02"]
        })));
        assert!(!is_idempotent_rpc_payload(&serde_json::json!([
            {"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []},
            {"jsonrpc": "2.0", "id": 2, "method": "eth_sendRawTransaction", "params": ["0x02"]}
        ])));
        assert!(is_idempotent_rpc_payload(&serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []
        })));
        fail1.store(true, Ordering::Relaxed);
        let rh0_before = rh0.load(Ordering::Relaxed);
        let rh1_before = rh1.load(Ordering::Relaxed);
        let send_raw_resp = forward_rpc_proxy_payload(
            &state,
            &h_after,
            serde_json::json!(3),
            Bytes::from_static(br#"{"jsonrpc":"2.0","id":3,"method":"eth_sendRawTransaction","params":["0x02"]}"#),
            false,
        )
        .await;
        assert_eq!(send_raw_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(rh1.load(Ordering::Relaxed), rh1_before + 1);
        assert_eq!(rh0.load(Ordering::Relaxed), rh0_before, "eth_sendRawTransaction must never retry on another upstream");

        // 4. send_faucet_tx re-resolves active healthy upstream AFTER acquiring faucet_lock.
        // Hold faucet_lock while primary is still active, demote primary before releasing lock,
        // then confirm send_faucet_tx resolves secondary (index 1) and succeeds.
        fail1.store(false, Ordering::Relaxed);
        *state.upstream_demoted_until.write() = vec![None, None];
        let _ = refresh_health(&state).await.expect("both healthy");
        let signer = state.faucet_signer.as_ref().expect("signer");
        let to_addr: Address = "0x2222222222222222222222222222222222222222"
            .parse()
            .unwrap();
        let lock_guard = state.faucet_lock.lock().await;
        let state_bg = Arc::clone(&state);
        let signer_bg = signer.clone();
        let faucet_task = tokio::spawn(async move {
            let permit = state_bg.faucet_inflight_sem.try_acquire().unwrap();
            send_faucet_tx(&state_bg, &signer_bg, to_addr, permit).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Demote primary while faucet_task is queued on faucet_lock.
        demote_upstream(&state, 0);
        drop(lock_guard);
        let faucet_tx_hash = faucet_task
            .await
            .unwrap()
            .unwrap_or_else(|e| match e {
                FaucetSendError::PreBroadcast(r) | FaucetSendError::PostBroadcast(r) => {
                    panic!("faucet must re-resolve to secondary and succeed: {r}")
                }
            });
        assert!(faucet_tx_hash.starts_with("0x"));

        // 5. Blackholed primary probe timeout backoff avoids stalling refresh_health for 2s every 500ms.
        bh0.store(true, Ordering::Relaxed);
        *state.upstream_probe_backoff_until.write() = vec![None, None];
        let sh0_before = sh0.load(Ordering::Relaxed);
        let h_bh1 = refresh_health(&state).await.expect("secondary serves while primary blackholed");
        assert_eq!(h_bh1.active_upstream_idx, 1);
        assert_eq!(sh0.load(Ordering::Relaxed), sh0_before + 1);

        let sh1_before = sh1.load(Ordering::Relaxed);
        let t_start = Instant::now();
        let h_bh2 = refresh_health(&state).await.expect("second refresh skips blackholed primary");
        let elapsed = t_start.elapsed();
        assert_eq!(h_bh2.active_upstream_idx, 1);
        assert_eq!(sh0.load(Ordering::Relaxed), sh0_before + 1, "blackholed primary must be skipped during backoff");
        assert_eq!(sh1.load(Ordering::Relaxed), sh1_before + 1);
        assert!(
            elapsed < Duration::from_millis(500),
            "refresh_health must not stall on blackholed primary during backoff, took {elapsed:?}"
        );

        t0.abort();
        t1.abort();
    }

    #[tokio::test]
    async fn finality_pinning_view_hierarchy_named_params_and_oversize_response() {
        use std::sync::atomic::AtomicUsize;

        let mk_st = |epoch: u64, view: u64, fin: u64, soft: u64, fin_hash: &str| ChainStatusRpc {
            role: "validator".into(),
            chain_id: 424242,
            epoch,
            view,
            soft_height: soft,
            soft_hash: format!("0x{:064x}", soft),
            finalized_height: fin,
            finalized_hash: fin_hash.into(),
            finalized_state_root: "0x00".into(),
            last_processed_mci: 100 + fin as i64,
            active_bp: "AAA".into(),
            fee_recipient: "0x1111111111111111111111111111111111111111".into(),
            active_version: "ochain/1".into(),
            version_supported: true,
            recovering: false,
            unavailable_reason: None,
            pending_forces: 0,
            recovery_ms: 5,
            obyte_now_ts: 1000,
            last_valid_bp_obyte_ts: 1000,
        };

        async fn spawn_custom_rpc_server<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
        where
            F: Fn(Vec<u8>) -> (StatusCode, Vec<u8>) + Send + Sync + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handler = Arc::new(handler);
            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let handler = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let handler = Arc::clone(&handler);
                            async move {
                                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                                let (status, body) = handler(bytes.to_vec());
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .header(http::header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            });
            (format!("http://{addr}"), task)
        }

        // Same-epoch finalized soft-reset must NOT cause 503 or poison max_soft.
        let up_to_date = mk_st(1, 0, 110, 110, "0x110");
        let lag_far = mk_st(1, 0, 100, 120, "0x100");
        let sel_far = select_healthy_validator(&[Ok(up_to_date.clone()), Ok(lag_far)], 8)
            .expect("finalized soft-reset must not 503");
        assert_eq!(sel_far.serving_indices, vec![0]);

        let lag_near = mk_st(1, 0, 105, 120, "0x105");
        let sel_near = select_healthy_validator(&[Ok(up_to_date.clone()), Ok(lag_near)], 8)
            .expect("lagging validator within max_lag_blocks holding pre-reset soft must not poison max_soft");
        assert_eq!(sel_near.serving_indices, vec![0]);

        // Same-epoch BFT view change excludes dead view=0 even with higher stale soft_height.
        let live_v1 = mk_st(1, 1, 100, 100, "0x100");
        let dead_v0 = mk_st(1, 0, 100, 120, "0x100");
        let sel_view = select_healthy_validator(&[Ok(dead_v0), Ok(live_v1)], 8)
            .expect("live view=1 must be selected over dead view=0");
        assert_eq!(sel_view.serving_indices, vec![1]);

        // Named-object JSON-RPC params are rejected (-32602) AND priced at 4.0 cost.
        let named_block_call = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getBlockByNumber",
            "params": { "number": "latest", "full": true }
        });
        assert_eq!(rpc_method_cost(&named_block_call), 4.0);
        let err = validate_single_rpc_call(&named_block_call, 100, 100).unwrap_err();
        assert_eq!(err.0, -32602);
        let named_hash_call = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "eth_getBlockByHash",
            "params": { "hash": "0x0000000000000000000000000000000000000000000000000000000000000001", "full": true }
        });
        assert_eq!(rpc_method_cost(&named_hash_call), 4.0);
        assert_eq!(validate_single_rpc_call(&named_hash_call, 100, 100).unwrap_err().0, -32602);

        // Multi-validator mock server (V0 fin=100, V1 fin=95 soft=100).
        let v0_hits = Arc::new(AtomicUsize::new(0));
        let v1_hits = Arc::new(AtomicUsize::new(0));
        let soft98_hash = format!("0x{}", "98".repeat(32));
        let tx_hash = format!("0x{}", "ab".repeat(32));

        let v0_status = mk_st(1, 1, 100, 100, "0x100");
        let v1_status = mk_st(1, 1, 95, 100, "0x095");
        let v0_hits_c = Arc::clone(&v0_hits);
        let v0_st_c = v0_status.clone();
        let (v0_url, v0_task) = spawn_custom_rpc_server(move |body| {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
            match method {
                "ochain_chainStatus" => (
                    StatusCode::OK,
                    serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","id":1,"result":v0_st_c})).unwrap(),
                ),
                "eth_getBlockByNumber" => {
                    let tag = v["params"][0].as_str().unwrap_or("");
                    let hash = if tag == "0x5f" { "0x095" } else { "0x100" };
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"hash":hash}})).unwrap(),
                    )
                }
                "eth_getTransactionReceipt" => {
                    // Force transport failover from V0 -> V1.
                    (StatusCode::INTERNAL_SERVER_ERROR, b"boom".to_vec())
                }
                "eth_getLogs" => {
                    v0_hits_c.fetch_add(1, Ordering::Relaxed);
                    // Oversized (> 8 MiB) deterministic RPC response.
                    let huge = vec![b'a'; MAX_UPSTREAM_RESPONSE_BYTES + 1024];
                    (StatusCode::OK, huge)
                }
                _ => (
                    StatusCode::OK,
                    serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x1"})).unwrap(),
                ),
            }
        })
        .await;

        let v1_hits_c = Arc::clone(&v1_hits);
        let v1_st_c = v1_status.clone();
        let soft98_c = soft98_hash.clone();
        let (v1_url, v1_task) = spawn_custom_rpc_server(move |body| {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
            match method {
                "ochain_chainStatus" => (
                    StatusCode::OK,
                    serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","id":1,"result":v1_st_c})).unwrap(),
                ),
                "eth_getTransactionReceipt" => {
                    // Receipt for speculative soft block #98 (> V1 fin=95, <= V0 fin=100), with bulky logs!
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&serde_json::json!({
                            "jsonrpc":"2.0","id":1,
                            "result":{
                                "blockNumber":"0x62",
                                "blockHash": soft98_c,
                                "logs":[{"data": "0x".to_string() + &"ff".repeat(4096)}]
                            }
                        }))
                        .unwrap(),
                    )
                }
                "eth_getBlockByNumber" => (
                    StatusCode::OK,
                    serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"hash": soft98_c}})).unwrap(),
                ),
                "ochain_blockUnit" => (
                    StatusCode::OK,
                    serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","id":1,"result":null})).unwrap(),
                ),
                "eth_getLogs" => {
                    v1_hits_c.fetch_add(1, Ordering::Relaxed);
                    (StatusCode::OK, b"{}".to_vec())
                }
                _ => (
                    StatusCode::OK,
                    serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","id":1,"result":"0x1"})).unwrap(),
                ),
            }
        })
        .await;

        let state = make_test_gateway_state(GatewayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            validator_rpcs: vec![v0_url, v1_url],
            max_lag_blocks: 8,
            rate_limit_rps: 200.0,
            rate_limit_burst: 400.0,
            hmac_secret: [0u8; 32],
            faucet_key_hex: None,
            faucet_amount_wei: 1_000_000_000_000_000,
            faucet_subnet_rps: DEFAULT_FAUCET_SUBNET_RPS,
            faucet_subnet_burst: DEFAULT_FAUCET_SUBNET_BURST,
            faucet_global_daily_cap_wei: DEFAULT_FAUCET_GLOBAL_DAILY_CAP_WEI,
            chain_name: "Ochain".into(),
            currency_name: "Ochain".into(),
            currency_symbol: "OCH".into(),
            explorer_url: None,
            public_rpc_url: None,
            obyte_explorer_url: None,
            trusted_proxies: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            game_contract: None,
        });
        let h0 = refresh_health(&state).await.expect("both healthy");
        assert_eq!(h0.active_upstream_idx, 0);
        assert_eq!(h0.status.finalized_height, 100);
        assert_eq!(h0.serving_indices, vec![0, 1]);

        // Oversized > 8 MiB response returns 413 (-32005) WITHOUT demoting V0, retrying V1, or clearing cached_health.
        let oversize_resp = forward_rpc_proxy_payload(
            &state,
            &h0,
            serde_json::json!(99),
            Bytes::from_static(br#"{"jsonrpc":"2.0","id":99,"method":"eth_getLogs","params":[{"fromBlock":"0x1","toBlock":"0x2"}]}"#),
            true,
        )
        .await;
        assert_eq!(oversize_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(v0_hits.load(Ordering::Relaxed), 1);
        assert_eq!(v1_hits.load(Ordering::Relaxed), 0, "oversize response must NOT retry on V1");
        assert!(
            state.upstream_demoted_until.read()[0].is_none(),
            "oversize response must NOT demote healthy V0"
        );
        assert!(
            fresh_cached_health(&state).is_some(),
            "oversize response must NOT clear cached_health"
        );

        // Failover from V0 (fin=100, 500 error) -> V1 (fin=95) for receipt at #98 MUST NOT
        // compare #98 against V0's fin=100 and falsely attest finalized with unit=null!
        let fin_resp = query_obyte_finality(&state, &tx_hash).await;
        assert_eq!(fin_resp.status(), StatusCode::OK);
        let fin_bytes = http_body_util::BodyExt::collect(fin_resp.into_body())
            .await
            .unwrap()
            .to_bytes();
        let fin_json: serde_json::Value = serde_json::from_slice(&fin_bytes).unwrap();
        assert_eq!(fin_json["phase"], "waiting");
        assert_eq!(fin_json["status"], "included");
        assert_eq!(fin_json["block"], soft98_hash);

        // demote_upstream updated cached.status to V1's snapshot (fin=95), not stale V0 (fin=100).
        let h_demoted = fresh_cached_health(&state)
            .expect("cache still present after rotation")
            .expect("ok health");
        assert_eq!(h_demoted.active_upstream_idx, 1);
        assert_eq!(h_demoted.status.finalized_height, 95);

        // Exhausting rpc_response_sem causes query_obyte_finality to return 503.
        let mut held_permits = Vec::new();
        while let Ok(p) = state.rpc_response_sem.try_acquire() {
            held_permits.push(p);
        }
        let sat_resp = query_obyte_finality(&state, &tx_hash).await;
        assert_eq!(sat_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(held_permits);

        v0_task.abort();
        v1_task.abort();
    }
}
