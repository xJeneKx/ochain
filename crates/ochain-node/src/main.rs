mod archive_db;
mod bridge_client;
mod consensus;
mod executor;
mod gateway;
mod gateway_ui;
mod http_util;
mod p2p_http;
mod rpc_ext;
mod service;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_genesis::Genesis;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use clap::{Args, Parser, Subcommand, ValueEnum};
use eyre::{WrapErr, eyre};
use jsonrpsee::{
    MethodResponse,
    core::middleware::{Batch, BatchEntry, Notification, RpcServiceT},
    types::{ErrorObjectOwned, Id, Request},
};
use ochain_types::{
    BftKeypair, BpConfig, ChainConfig, CheckpointStore, DEFAULT_CENSORSHIP_TIMEOUT_SECS,
    DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI, ForceRegistry, GovernanceSnapshot,
    fee_policy_min_priority_wei, parse_cosigners_hex, write_atomic_private,
};
use parking_lot::RwLock;
use rand::RngCore;
use reth_ethereum::node::{
    EthereumAddOns, EthereumNode,
    builder::{NodeBuilder, NodeHandle},
    core::{
        args::{DatadirArgs, RpcServerArgs, TxPoolArgs},
        node_config::NodeConfig,
    },
};
use reth_ethereum::provider::{
    DatabaseProviderFactory, HeaderProvider,
    db::{Database as _, init_db},
};
use reth_ethereum::rpc::builder::RethRpcModule;
use reth_ethereum::tasks::{RuntimeBuilder, RuntimeConfig, TokioConfig};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, watch};
use zeroize::Zeroize;

use crate::archive_db::ArchiveDb;
use crate::consensus::OchainConsensusBuilder;
use crate::executor::{
    OchainExecutor, build_chain_spec, build_chain_spec_from_genesis, now_unix_secs,
};
use crate::gateway::{GatewayConfig, run_gateway};
use crate::p2p_http::{run_archive_server, run_p2p_server};
use crate::rpc_ext::{OchainExtApiServer, OchainRpcExt};
use crate::service::{
    NodeRole, NodeServiceOptions, RuntimeState, SharedNodeState, spawn_background_services,
};

#[derive(Parser)]
#[command(
    name = "ochain-node",
    version,
    about = "Ochain fast EVM sidechain node & gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliRole {
    Bp,
    Validator,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedOchainBundle {
    chain: ChainConfig,
    initial_gov: GovernanceSnapshot,
}

#[derive(Args)]
struct KeygenArgs {
    /// Write keypair JSON atomically with mode 0600 instead of printing the secret to stdout.
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Args)]
struct GenesisArgs {
    #[arg(long, default_value_t = 424242)]
    chain_id: u64,
    #[arg(long, default_value_t = -1)]
    start_mci: i64,
    #[arg(long)]
    gov_aa: String,
    #[arg(long)]
    initial_bp_obyte: String,
    #[arg(long)]
    fee_recipient: Address,
    #[arg(long, default_value_t = 1)]
    threshold: u8,
    #[arg(long)]
    cosigners: String,
    #[arg(long, default_value = "min_gwei=1")]
    fee_policy: String,
    #[arg(long, default_value = "v1.0.0")]
    version: String,
    #[arg(long, default_value_t = 60)]
    challenge_seconds: u64,
    #[arg(long, default_value_t = 250)]
    soft_block_ms: u64,
    #[arg(long, default_value_t = 1000)]
    batch_interval_ms: u64,
    #[arg(long, default_value_t = 2500)]
    view_timeout_ms: u64,
    #[arg(long, default_value_t = DEFAULT_CENSORSHIP_TIMEOUT_SECS)]
    censorship_timeout_secs: u64,
    #[arg(long, default_value_t = DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI)]
    min_force_priority_fee_wei: u128,
    #[arg(long = "prefund")]
    prefunds: Vec<String>,
    #[arg(long)]
    out_dir: PathBuf,
}

#[derive(Args)]
struct RunArgs {
    #[arg(long, value_enum)]
    role: CliRole,
    #[arg(long)]
    datadir: PathBuf,
    #[arg(long)]
    genesis: Option<PathBuf>,
    #[arg(long)]
    ochain_config: Option<PathBuf>,
    #[arg(long, default_value = "127.0.0.1")]
    http_addr: IpAddr,
    #[arg(long, default_value_t = 8545)]
    http_port: u16,
    #[arg(long, default_value = "127.0.0.1:9100")]
    p2p_addr: SocketAddr,
    /// Optional separate listen address serving only public read-only `/archive/*` endpoints.
    #[arg(long)]
    archive_addr: Option<SocketAddr>,
    /// Optional externally reachable P2P base URL advertised in signed BFT status origin bindings.
    #[arg(long, default_value = "")]
    self_p2p_url: String,
    #[arg(long)]
    bridge_url: String,
    #[arg(long)]
    bft_key_hex: Option<String>,
    /// Path to a mode-0600 file containing the BFT secret hex (or `keygen --out` JSON).
    #[arg(long)]
    bft_key_file: Option<PathBuf>,
    /// Persistent directory strictly outside `--datadir`, shared by local instances using the same signing key.
    #[arg(long)]
    vote_journal_dir: Option<PathBuf>,
    #[arg(long = "bft-peer")]
    bft_peers: Vec<String>,
    #[arg(long = "follower-peer")]
    follower_peers: Vec<String>,
    #[arg(long = "archive-peer")]
    archive_peers: Vec<String>,
    #[arg(long = "supported-version")]
    supported_versions: Vec<String>,
    #[arg(long, default_value_t = false)]
    enable_peasant: bool,
    #[arg(long, default_value = "0x3333333333333333333333333333333333333333")]
    peasant_fee_recipient: Address,
    #[arg(long, hide = true)]
    censor_sender: Option<Address>,
    #[arg(long)]
    soft_block_ms: Option<u64>,
    #[arg(long)]
    batch_interval_ms: Option<u64>,
    #[arg(long)]
    view_timeout_ms: Option<u64>,
    #[arg(long)]
    censorship_timeout_secs: Option<u64>,
    #[arg(long, default_value_t = false)]
    enable_debug_rpc: bool,
}

#[derive(Args)]
struct GatewayArgs {
    #[arg(long, default_value = "127.0.0.1:8545")]
    listen_addr: SocketAddr,
    #[arg(long = "validator-rpc", required = true)]
    validator_rpcs: Vec<String>,
    #[arg(long, default_value_t = 8)]
    max_lag_blocks: u64,
    #[arg(long, default_value_t = 200.0)]
    rate_limit_rps: f64,
    #[arg(long, default_value_t = 400.0)]
    rate_limit_burst: f64,
    #[arg(long)]
    hmac_secret_hex: Option<String>,
    /// Path to a mode-0600 file containing the 32-byte gateway HMAC secret hex.
    #[arg(long)]
    hmac_secret_file: Option<PathBuf>,
    #[arg(long)]
    faucet_key_hex: Option<String>,
    /// Path to a mode-0600 file containing the EVM faucet private key hex.
    #[arg(long)]
    faucet_key_file: Option<PathBuf>,
    #[arg(long, default_value_t = 1_000_000_000_000_000_000u128)]
    faucet_amount_wei: u128,
    #[arg(long, default_value_t = 1.0 / 1800.0)]
    faucet_subnet_rps: f64,
    #[arg(long, default_value_t = 2.0)]
    faucet_subnet_burst: f64,
    #[arg(long, default_value_t = 100_000_000_000_000_000_000u128)]
    faucet_global_daily_cap_wei: u128,
    #[arg(long, default_value = "Ochain")]
    chain_name: String,
    #[arg(long, default_value = "Ochain ETH")]
    currency_name: String,
    #[arg(long, default_value = "OCH")]
    currency_symbol: String,
    #[arg(long)]
    explorer_url: Option<String>,
    #[arg(long)]
    public_rpc_url: Option<String>,
    #[arg(long)]
    obyte_explorer_url: Option<String>,
    #[arg(long = "trusted-proxy")]
    trusted_proxies: Vec<IpAddr>,
    #[arg(
        long = "trusted-proxy-cidrs",
        visible_alias = "trusted-proxy-cidr",
        value_delimiter = ','
    )]
    trusted_proxy_cidrs: Vec<crate::gateway::IpCidr>,
    #[arg(long)]
    game_contract: Option<Address>,
}

#[derive(Args)]
struct SignTestTxArgs {
    #[arg(long)]
    private_key_hex: String,
    #[arg(long)]
    chain_id: u64,
    #[arg(long)]
    nonce: u64,
    #[arg(long)]
    to: Option<Address>,
    #[arg(long, default_value_t = 0)]
    value_wei: u128,
    #[arg(long, default_value_t = 21_000)]
    gas_limit: u64,
    #[arg(long, default_value_t = 2_000_000_000)]
    max_fee_wei: u128,
    #[arg(long, default_value_t = 1_000_000_000)]
    max_priority_fee_wei: u128,
    #[arg(long)]
    data_hex: Option<String>,
    #[arg(long)]
    random_data_bytes: Option<usize>,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate an Ed25519 BFT cosigner keypair (printed as JSON or written to --out with mode 0600)
    Keygen(KeygenArgs),
    /// Generate Reth genesis.json and ochain-config.json for a chain
    Genesis(GenesisArgs),
    /// Run a BP cosigner or Follower Validator node
    Run(Box<RunArgs>),
    /// Run an isolated public HTTP RPC Gateway downstream of Follower Validators
    Gateway(GatewayArgs),
    #[command(hide = true)]
    SignTestTx(SignTestTxArgs),
}

/// Rejects `eth_*` and non-diagnostic JSON-RPC calls while checkpoint/engine recovery
/// is incomplete, while keeping `ochain_chainStatus` available for operator/test readiness probes.
#[derive(Clone)]
struct RecoveryRpcGateService<S> {
    inner: S,
    state_cell: Arc<OnceLock<Arc<SharedNodeState>>>,
}

impl<S> RecoveryRpcGateService<S> {
    fn is_recovering(&self) -> bool {
        self.state_cell
            .get()
            .is_none_or(|st| st.recovering.load(Ordering::Acquire))
    }

    fn recovering_error(id: Id<'_>) -> MethodResponse {
        MethodResponse::error(
            id,
            ErrorObjectOwned::owned(-32000, "node is recovering", None::<()>),
        )
    }
}

impl<S> RpcServiceT for RecoveryRpcGateService<S>
where
    S: RpcServiceT<
            MethodResponse = MethodResponse,
            BatchResponse = MethodResponse,
            NotificationResponse = MethodResponse,
        > + Send
        + Sync
        + Clone
        + 'static,
{
    type MethodResponse = MethodResponse;
    type NotificationResponse = MethodResponse;
    type BatchResponse = MethodResponse;

    fn call<'a>(&self, req: Request<'a>) -> impl Future<Output = Self::MethodResponse> + Send + 'a {
        let blocked = req.method_name() != "ochain_chainStatus" && self.is_recovering();
        let inner = self.inner.clone();
        async move {
            if blocked {
                Self::recovering_error(req.id())
            } else {
                inner.call(req).await
            }
        }
    }

    fn batch<'a>(&self, req: Batch<'a>) -> impl Future<Output = Self::BatchResponse> + Send + 'a {
        let blocked = self.is_recovering()
            && req.iter().any(|entry| {
                !matches!(
                    entry,
                    Ok(BatchEntry::Call(r)) if r.method_name() == "ochain_chainStatus"
                )
            });
        let inner = self.inner.clone();
        async move {
            if blocked {
                Self::recovering_error(Id::Null)
            } else {
                inner.batch(req).await
            }
        }
    }

    fn notification<'a>(
        &self,
        n: Notification<'a>,
    ) -> impl Future<Output = Self::NotificationResponse> + Send + 'a {
        let blocked = n.method_name() != "ochain_chainStatus" && self.is_recovering();
        let inner = self.inner.clone();
        async move {
            if blocked {
                MethodResponse::notification()
            } else {
                inner.notification(n).await
            }
        }
    }
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,reth=warn")),
        )
        .with_target(false)
        .try_init();
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    init_tracing();
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen(args) => run_keygen_cmd(args),
        Commands::Genesis(args) => run_genesis_cmd(args),
        Commands::Run(args) => run_node_cmd(*args).await,
        Commands::Gateway(args) => run_gateway_cmd(args).await,
        Commands::SignTestTx(args) => run_sign_test_tx_cmd(args),
    }
}

fn run_keygen_cmd(args: KeygenArgs) -> eyre::Result<()> {
    let kp = BftKeypair::generate();
    let mut secret_hex = kp.secret_hex();
    let pubkey_hex = kp.pubkey_hex();
    let mut payload = serde_json::to_vec_pretty(&serde_json::json!({
        "secret_hex": secret_hex,
        "pubkey_hex": pubkey_hex,
    }))?;
    secret_hex.zeroize();
    if let Some(out_path) = args.out {
        let write_res = write_atomic_private(&out_path, &payload);
        payload.zeroize();
        write_res?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "pubkey_hex": pubkey_hex,
                "out": out_path,
            }))?
        );
    } else {
        let mut out_str = String::from_utf8(payload)?;
        println!("{out_str}");
        out_str.zeroize();
    }
    Ok(())
}

fn read_private_secret_file(path: &Path, flag: &str) -> eyre::Result<String> {
    use std::io::Read;
    const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

    let file = fs::File::open(path)
        .wrap_err_with(|| format!("cannot open {flag} ({})", path.display()))?;
    let meta = file
        .metadata()
        .wrap_err_with(|| format!("cannot stat {flag} ({})", path.display()))?;
    eyre::ensure!(
        meta.is_file(),
        "{flag} ({}) must be a regular file",
        path.display()
    );
    eyre::ensure!(
        meta.len() <= MAX_SECRET_FILE_BYTES,
        "{flag} ({}) exceeds {MAX_SECRET_FILE_BYTES} bytes",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        eyre::ensure!(
            mode & 0o177 == 0,
            "{flag} ({}) must have mode 0600 or stricter (no execute/group/other permissions; got {:04o})",
            path.display(),
            mode
        );
    }
    let mut raw = String::new();
    file.take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .wrap_err_with(|| format!("cannot read {flag} ({})", path.display()))?;
    if raw.len() as u64 > MAX_SECRET_FILE_BYTES {
        raw.zeroize();
        eyre::bail!("{flag} ({}) exceeds {MAX_SECRET_FILE_BYTES} bytes", path.display());
    }
    let trimmed = raw.trim().to_string();
    raw.zeroize();
    eyre::ensure!(
        !trimmed.is_empty(),
        "{flag} ({}) must not be empty",
        path.display()
    );
    Ok(trimmed)
}

fn read_bft_key_file(path: &Path) -> eyre::Result<String> {
    #[derive(Deserialize)]
    struct KeygenFile {
        secret_hex: String,
    }

    let mut contents = read_private_secret_file(path, "--bft-key-file")?;
    if contents.starts_with('{') {
        let parsed = serde_json::from_str::<KeygenFile>(&contents);
        contents.zeroize();
        let mut parsed = parsed.wrap_err("invalid JSON in --bft-key-file")?;
        let trimmed = parsed.secret_hex.trim().to_string();
        parsed.secret_hex.zeroize();
        eyre::ensure!(
            !trimmed.is_empty(),
            "--bft-key-file JSON missing non-empty secret_hex"
        );
        return Ok(trimmed);
    }
    Ok(contents)
}

fn validate_chain_bundle(
    bundle: &PersistedOchainBundle,
    expected_genesis_hash: B256,
) -> eyre::Result<()> {
    bundle
        .initial_gov
        .validate()
        .wrap_err("invalid initial governance configuration")?;
    eyre::ensure!(
        bundle.initial_gov.chain_id == bundle.chain.chain_id,
        "ochain-config.json chain_id disagrees with its governance snapshot"
    );
    eyre::ensure!(
        bundle.chain.genesis_hash == expected_genesis_hash,
        "bundle/genesis mismatch"
    );
    eyre::ensure!(
        bundle.initial_gov.genesis_hash == Some(expected_genesis_hash),
        "initial governance genesis_hash must match genesis block hash"
    );
    eyre::ensure!(
        !bundle.initial_gov.origin_mismatched,
        "initial governance must not have origin_mismatched set"
    );
    eyre::ensure!(
        !bundle.initial_gov.invalid_active_bp,
        "initial governance must not have invalid_active_bp set"
    );
    eyre::ensure!(
        bundle.initial_gov.epoch >= 1,
        "initial governance epoch must be >= 1"
    );
    eyre::ensure!(
        !bundle.chain.gov_aa.trim().is_empty(),
        "gov_aa must not be empty"
    );
    eyre::ensure!(
        !bundle.initial_gov.active_bp.obyte_address.trim().is_empty(),
        "active_bp.obyte_address must not be empty"
    );
    eyre::ensure!(
        bundle.chain.soft_block_ms >= 50,
        "soft_block_ms must be >= 50 (got {})",
        bundle.chain.soft_block_ms
    );
    eyre::ensure!(
        bundle.chain.batch_interval_ms >= 100,
        "batch_interval_ms must be >= 100 (got {})",
        bundle.chain.batch_interval_ms
    );
    eyre::ensure!(
        bundle.chain.view_timeout_ms >= 500,
        "view_timeout_ms must be >= 500 (got {})",
        bundle.chain.view_timeout_ms
    );
    eyre::ensure!(
        bundle.chain.censorship_timeout_secs >= 1,
        "censorship_timeout_secs must be >= 1 (got {})",
        bundle.chain.censorship_timeout_secs
    );
    Ok(())
}

fn normalize_abs_path(path: &Path) -> eyre::Result<PathBuf> {
    normalize_abs_path_depth(path, 0)
}

fn normalize_abs_path_depth(path: &Path, depth: u8) -> eyre::Result<PathBuf> {
    eyre::ensure!(
        depth <= 16,
        "too many nested symlinks while resolving {}",
        path.display()
    );
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    // Walk left-to-right, canonicalizing existing prefixes (including symlinks) BEFORE
    // applying `..`, so POSIX symlink traversal such as `/tmp/link_to_datadir_sub/..`
    // resolves to `<datadir>` rather than lexically popping `link_to_datadir_sub`.
    let mut resolved = PathBuf::new();
    let mut non_existent_depth = 0usize;
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => resolved.push(p.as_os_str()),
            Component::RootDir => resolved.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if non_existent_depth == 0 {
                    if resolved.exists() {
                        resolved = fs::canonicalize(&resolved)?;
                    }
                    resolved.pop();
                } else {
                    resolved.pop();
                    non_existent_depth -= 1;
                }
            }
            Component::Normal(part) => {
                resolved.push(part);
                if non_existent_depth == 0 {
                    match fs::symlink_metadata(&resolved) {
                        Ok(meta) => {
                            if let Ok(canon) = fs::canonicalize(&resolved) {
                                resolved = canon;
                            } else if meta.file_type().is_symlink() {
                                // Dangling symlink: resolve target relative to symlink parent so
                                // subsequent `..` or containment checks see the actual target path.
                                let target = fs::read_link(&resolved)?;
                                let base = resolved.parent().unwrap_or_else(|| Path::new("/"));
                                let joined = if target.is_absolute() {
                                    target
                                } else {
                                    base.join(target)
                                };
                                resolved = normalize_abs_path_depth(&joined, depth + 1)?;
                                if !resolved.exists() {
                                    non_existent_depth = 1;
                                }
                            }
                        }
                        Err(_) => {
                            non_existent_depth = 1;
                        }
                    }
                } else {
                    non_existent_depth += 1;
                }
            }
        }
    }
    if resolved.exists() {
        resolved = fs::canonicalize(&resolved)?;
    }
    Ok(resolved)
}

fn resolve_vote_journal_dir(datadir: &Path, explicit: Option<PathBuf>) -> eyre::Result<PathBuf> {
    let abs_datadir = normalize_abs_path(datadir)?;
    let raw_dir = match explicit {
        Some(dir) => dir,
        None => {
            let parent = abs_datadir.parent().ok_or_else(|| {
                eyre!(
                    "--datadir ({}) has no parent directory for default ochain-votes; pass --vote-journal-dir explicitly",
                    abs_datadir.display()
                )
            })?;
            parent.join("ochain-votes")
        }
    };
    let abs_vote_dir = normalize_abs_path(&raw_dir)?;
    eyre::ensure!(
        !abs_vote_dir.starts_with(&abs_datadir),
        "BP vote journal directory ({}) must be strictly outside --datadir ({})",
        abs_vote_dir.display(),
        abs_datadir.display()
    );
    Ok(abs_vote_dir)
}

fn run_genesis_cmd(args: GenesisArgs) -> eyre::Result<()> {
    let mut parsed_prefunds = Vec::new();
    for entry in args.prefunds {
        let (addr_s, bal_s) = entry
            .split_once(':')
            .ok_or_else(|| eyre!("prefund must be <0xaddr>:<wei>, got {entry}"))?;
        let addr: Address = addr_s.parse()?;
        let bal = U256::from_str_radix(bal_s.trim(), 10)?;
        parsed_prefunds.push((addr, bal));
    }

    let cosigner_keys = parse_cosigners_hex(&args.cosigners)?;
    let ts = now_unix_secs();
    let spec = build_chain_spec(args.chain_id, ts, parsed_prefunds);
    let genesis_hash = spec.genesis_hash();
    let genesis_json = serde_json::to_vec_pretty(spec.genesis())?;

    let bundle = PersistedOchainBundle {
        chain: ChainConfig {
            chain_id: args.chain_id,
            genesis_hash,
            genesis_timestamp: ts,
            start_mci: args.start_mci,
            gov_aa: args.gov_aa,
            supported_versions: vec![args.version.clone()],
            soft_block_ms: args.soft_block_ms,
            batch_interval_ms: args.batch_interval_ms,
            view_timeout_ms: args.view_timeout_ms,
            censorship_timeout_secs: args.censorship_timeout_secs,
            min_force_priority_fee_wei: args.min_force_priority_fee_wei,
        },
        initial_gov: GovernanceSnapshot {
            chain_id: args.chain_id,
            epoch: 1,
            active_bp: BpConfig {
                obyte_address: args.initial_bp_obyte,
                fee_recipient: args.fee_recipient,
                threshold: args.threshold,
                cosigners: cosigner_keys,
                fee_policy: args.fee_policy,
            },
            active_version: args.version,
            challenge_seconds: args.challenge_seconds,
            genesis_hash: Some(genesis_hash),
            origin_mismatched: false,
            origin_bp: None,
            invalid_active_bp: false,
        },
    };
    validate_chain_bundle(&bundle, genesis_hash)?;
    let config_json = serde_json::to_vec_pretty(&bundle)?;

    let parent = args
        .out_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    fs::create_dir_all(parent)?;
    let mut staging = tempfile::Builder::new();
    if let Ok(existing) = args.out_dir.symlink_metadata() {
        eyre::ensure!(
            existing.is_dir() && fs::read_dir(&args.out_dir)?.next().is_none(),
            "genesis needs a new or empty output directory"
        );
        staging.permissions(existing.permissions());
    }
    let staging = staging.prefix(".ochain-genesis-").tempdir_in(parent)?;
    for (name, bytes) in [
        ("genesis.json", genesis_json),
        ("ochain-config.json", config_json),
    ] {
        let path = staging.path().join(name);
        fs::write(&path, bytes)?;
        fs::File::open(path)?.sync_all()?;
    }
    fs::File::open(staging.path())?.sync_all()?;
    fs::rename(staging.path(), &args.out_dir)
        .wrap_err("genesis needs a new or empty output directory")?;
    let _ = staging.keep();
    fs::File::open(parent)?.sync_all()?;

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "chain_id": args.chain_id,
            "genesis_hash": format!("{genesis_hash:#x}"),
            "out_dir": args.out_dir,
        }))?
    );
    Ok(())
}

const STARTUP_SHUTDOWN_GRACE: Duration = Duration::from_millis(1_500);
const BG_TASKS_SHUTDOWN_GRACE: Duration = Duration::from_millis(5_500);

/// Waits up to `grace` for background tasks notified via `shutdown_tx` to finish their
/// current tick cleanly (e.g. `sync_from_bridge_once`), aborting only tasks that exceed `grace`.
async fn drain_or_abort_tasks(
    mut handles: Vec<tokio::task::JoinHandle<()>>,
    grace: Duration,
) -> usize {
    if handles.is_empty() {
        return 0;
    }
    if tokio::time::timeout(grace, futures::future::join_all(handles.iter_mut()))
        .await
        .is_ok()
    {
        return 0;
    }
    let mut pending = Vec::new();
    for h in handles {
        if !h.is_finished() {
            h.abort();
            pending.push(h);
        }
    }
    let aborted = pending.len();
    for h in pending {
        let _ = tokio::time::timeout(Duration::from_millis(200), h).await;
    }
    aborted
}

async fn shutdown_engine(
    shutdown_tx: &watch::Sender<bool>,
    startup: &mut Option<tokio::task::JoinHandle<()>>,
    bg_handles: &Arc<parking_lot::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    shared: &Arc<SharedNodeState>,
    trigger_engine_shutdown: impl FnOnce() -> Option<tokio::sync::oneshot::Receiver<()>>,
) {
    let _ = shutdown_tx.send(true);
    if let Some(startup_handle) = startup.take() {
        let _ = drain_or_abort_tasks(vec![startup_handle], STARTUP_SHUTDOWN_GRACE).await;
    }
    let handles = std::mem::take(&mut *bg_handles.lock());
    let _ = drain_or_abort_tasks(handles, BG_TASKS_SHUTDOWN_GRACE).await;
    let _exec_guard = shared.exec_lock.lock().await;
    if !shared.recovering.load(Ordering::Acquire) {
        let fin = shared.runtime.read().finalized_hash;
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            shared.executor.update_forkchoice(fin, fin),
        )
        .await;
    }
    if let Some(done_rx) = trigger_engine_shutdown() {
        let _ = tokio::time::timeout(Duration::from_secs(5), done_rx).await;
    }
}

fn normalize_optional_self_p2p_url(raw: &str, flag: &str) -> eyre::Result<String> {
    if raw.trim().is_empty() {
        return Ok(String::new());
    }
    let validated = crate::http_util::validate_http_url(raw, flag)?;
    let origin = crate::service::sanitize_peer_url(&validated).ok_or_else(|| {
        eyre!(
            "invalid {flag}: expected http:// or https:// origin without path, query, or fragment"
        )
    })?;
    if let Ok(parsed) = reqwest::Url::parse(&origin)
        && let Some(host) = parsed.host_str()
        && let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
    {
        eyre::ensure!(
            !ip.is_unspecified(),
            "invalid {flag}: host IP must not be unspecified ({ip})"
        );
    }
    Ok(origin)
}

fn validate_node_bridge_auth(
    role: CliRole,
    enable_peasant: bool,
    force_submit_token: Option<&str>,
    mutation_token: Option<&str>,
) -> eyre::Result<()> {
    if let Some(tok) = force_submit_token {
        crate::http_util::validate_ascii_secret(tok, "OCHAIN_FORCE_SUBMIT_TOKEN")?;
    }
    if matches!(role, CliRole::Bp) || enable_peasant || force_submit_token.is_some() {
        let reason = if matches!(role, CliRole::Bp) {
            "--role bp"
        } else if enable_peasant {
            "--enable-peasant"
        } else {
            "OCHAIN_FORCE_SUBMIT_TOKEN"
        };
        let mtok = mutation_token
            .ok_or_else(|| eyre!("{reason} requires BRIDGE_MUTATION_TOKEN to be configured"))?;
        crate::http_util::validate_ascii_secret(mtok, "BRIDGE_MUTATION_TOKEN")
            .wrap_err_with(|| format!("{reason} requires a valid BRIDGE_MUTATION_TOKEN"))?;
    }
    Ok(())
}

async fn run_node_cmd(args: RunArgs) -> eyre::Result<()> {
    if args.censor_sender.is_some() {
        tracing::warn!(
            censor_sender = ?args.censor_sender,
            "Fault-injection --censor-sender is active"
        );
    }
    fs::create_dir_all(&args.datadir)?;
    let genesis_path = args
        .genesis
        .unwrap_or_else(|| args.datadir.join("genesis.json"));
    let cfg_path = args
        .ochain_config
        .unwrap_or_else(|| args.datadir.join("ochain-config.json"));

    let genesis_data: Genesis = serde_json::from_slice(&fs::read(&genesis_path)?)?;
    let mut bundle: PersistedOchainBundle = serde_json::from_slice(&fs::read(&cfg_path)?)?;
    eyre::ensure!(
        genesis_data.config.chain_id == bundle.chain.chain_id,
        "genesis.json config.chain_id {} disagrees with ochain-config.json chain_id {}",
        genesis_data.config.chain_id,
        bundle.chain.chain_id
    );
    let bridge_url = args.bridge_url.trim().to_string();
    crate::bridge_client::base_url(&bridge_url)
        .wrap_err("invalid --bridge-url (loopback HTTP origin required)")?;
    let force_submit_token = std::env::var("OCHAIN_FORCE_SUBMIT_TOKEN")
        .ok()
        .filter(|v| !v.is_empty());
    let mutation_token = std::env::var("BRIDGE_MUTATION_TOKEN")
        .ok()
        .filter(|v| !v.is_empty());
    validate_node_bridge_auth(
        args.role,
        args.enable_peasant,
        force_submit_token.as_deref(),
        mutation_token.as_deref(),
    )?;
    drop(force_submit_token);
    drop(mutation_token);
    if !args.supported_versions.is_empty() {
        bundle.chain.supported_versions = args.supported_versions;
    }
    if let Some(ms) = args.soft_block_ms {
        bundle.chain.soft_block_ms = ms;
    }
    if let Some(ms) = args.batch_interval_ms {
        bundle.chain.batch_interval_ms = ms;
    }
    if let Some(ms) = args.view_timeout_ms {
        bundle.chain.view_timeout_ms = ms;
    }
    if let Some(secs) = args.censorship_timeout_secs {
        eyre::ensure!(
            secs == bundle.chain.censorship_timeout_secs,
            "censorship timeout must match ochain-config.json"
        );
    }

    let chain_spec = build_chain_spec_from_genesis(bundle.chain.chain_id, genesis_data);
    let genesis_hash = chain_spec.genesis_hash();
    validate_chain_bundle(&bundle, genesis_hash)?;

    eyre::ensure!(
        !(args.bft_key_hex.is_some() && args.bft_key_file.is_some()),
        "specify at most one of --bft-key-hex or --bft-key-file"
    );
    let bft_key_hex = if let Some(ref path) = args.bft_key_file {
        Some(read_bft_key_file(path)?)
    } else if let Some(hex_s) = args.bft_key_hex.filter(|s| !s.trim().is_empty()) {
        tracing::warn!(
            "passing --bft-key-hex on the command line exposes secrets in process listings; prefer --bft-key-file (mode 0600) or OCHAIN_BFT_KEY_HEX"
        );
        Some(hex_s)
    } else {
        std::env::var("OCHAIN_BFT_KEY_HEX")
            .ok()
            .filter(|s| !s.trim().is_empty())
    };
    let bft_keypair = match bft_key_hex {
        Some(mut hex_s) => {
            let parsed = BftKeypair::from_secret_hex(&hex_s);
            hex_s.zeroize();
            parsed?
        }
        None if matches!(args.role, CliRole::Bp) => eyre::bail!(
            "the BP role requires --bft-key-file, --bft-key-hex, or OCHAIN_BFT_KEY_HEX; refusing to start with an ephemeral signer"
        ),
        None => BftKeypair::generate(),
    };
    if matches!(args.role, CliRole::Bp)
        && !bundle
            .initial_gov
            .active_bp
            .cosigners
            .contains(&bft_keypair.pubkey_bytes())
    {
        tracing::warn!(
            pubkey = %bft_keypair.pubkey_hex(),
            "local BFT key is not an initial cosigner; it can act only after a governance change"
        );
    }

    let self_p2p_url = normalize_optional_self_p2p_url(&args.self_p2p_url, "--self-p2p-url")?;
    let local_p2p_url = format!("http://{}", args.p2p_addr);

    let mut rpc_args = RpcServerArgs::default().with_unused_ports().with_http();
    rpc_args.http_addr = args.http_addr;
    rpc_args.http_port = args.http_port;
    let mut modules = vec![RethRpcModule::Eth, RethRpcModule::Net, RethRpcModule::Web3];
    if args.enable_debug_rpc {
        eyre::ensure!(
            crate::gateway::canonical_ip(args.http_addr).is_loopback(),
            "--enable-debug-rpc requires a loopback --http-addr (got {})",
            args.http_addr
        );
        modules.push(RethRpcModule::Debug);
        modules.push(RethRpcModule::Trace);
        modules.push(RethRpcModule::Txpool);
    }
    rpc_args.http_api = Some(modules.into());
    rpc_args.http_corsdomain = None;
    rpc_args.ipcdisable = true;
    rpc_args.rpc_gas_cap = 15_000_000;

    let datadir_args = DatadirArgs {
        datadir: args.datadir.clone().into(),
        ..Default::default()
    };
    let reth_chain_dir = datadir_args
        .datadir
        .clone()
        .unwrap_or_chain_default(chain_spec.chain(), datadir_args.clone());
    let db_path = reth_chain_dir.data_dir().join("db");
    let checkpoint_store = CheckpointStore::new(args.datadir.join("ochain-checkpoint.json"));
    let votes = if matches!(args.role, CliRole::Bp) {
        let legacy = if db_path.exists() || checkpoint_store.path().exists() {
            Some(
                checkpoint_store
                    .load_record()?
                    .map_or(bundle.initial_gov.epoch, |r| {
                        r.committed.governance.epoch.max(
                            r.transition
                                .as_ref()
                                .map_or(0, |t| t.target.governance.epoch),
                        )
                    }),
            )
        } else {
            None
        };
        let fname = format!(
            "{}-{}.json",
            hex::encode(genesis_hash),
            bft_keypair.pubkey_hex()
        );
        let dir = resolve_vote_journal_dir(&args.datadir, args.vote_journal_dir)?;
        let path = dir.join(fname);
        Some(Arc::new(parking_lot::Mutex::new(
            ochain_types::quorum::DurableVoteGuard::open(
                path,
                genesis_hash,
                bft_keypair.pubkey_bytes(),
                legacy,
            )?,
        )))
    } else {
        None
    };
    let db = Arc::new(init_db(&db_path, Default::default())?);

    let txpool_args = TxPoolArgs {
        disable_blobs_support: true,
        max_account_slots: 1024,
        max_tx_input_bytes: ochain_types::MAX_RAW_TX_BYTES,
        ..Default::default()
    };

    let mut node_config = NodeConfig::new(chain_spec.clone())
        .with_unused_ports()
        .with_disabled_discovery()
        .with_datadir_args(datadir_args)
        .with_rpc(rpc_args)
        .with_txpool(txpool_args);
    node_config
        .engine
        .always_process_payload_attributes_on_canonical_head = true;
    node_config.engine.allow_unwind_canonical_header = true;
    node_config.engine.prewarm_reuse = true;
    node_config.engine.cross_block_cache_size = 128;

    let runtime_cfg = RuntimeConfig::default().with_tokio(TokioConfig::existing_handle(
        tokio::runtime::Handle::current(),
    ));
    let runtime = RuntimeBuilder::new(runtime_cfg).build()?;

    let state_cell: Arc<OnceLock<Arc<SharedNodeState>>> = Arc::new(OnceLock::new());
    let ext_cell = Arc::clone(&state_cell);
    let gate_cell = Arc::clone(&state_cell);
    let rpc_gate = tower_layer::layer_fn(move |inner| RecoveryRpcGateService {
        inner,
        state_cell: Arc::clone(&gate_cell),
    });

    let NodeHandle {
        node,
        node_exit_future,
    } = NodeBuilder::new(node_config)
        .with_database(db)
        .with_launch_context(runtime)
        .with_types::<EthereumNode>()
        .with_components(EthereumNode::components().consensus(OchainConsensusBuilder))
        .with_add_ons(EthereumAddOns::default().with_rpc_middleware(rpc_gate))
        .extend_rpc_modules(move |ctx| {
            let ext = OchainRpcExt {
                state_cell: Arc::clone(&ext_cell),
            };
            ctx.modules.merge_configured(ext.into_rpc())?;
            Ok(())
        })
        .launch()
        .await?;

    let genesis_state_root = node
        .provider
        .sealed_header_by_hash(genesis_hash)?
        .ok_or_else(|| eyre!("missing genesis header {genesis_hash} in Reth provider"))?
        .state_root;

    let executor = Arc::new(OchainExecutor::new(
        chain_spec,
        node.provider.clone(),
        node.pool.clone(),
        node.beacon_engine_handle.clone(),
        Arc::new({
            let provider = node.provider.clone();
            move |hash| {
                // Ensure MDBX RO snapshot and in-memory overlay are observed across the
                // same committed write transaction ID.
                for attempt in 0..4 {
                    let before = provider.as_ref().last_txnid();
                    let ro = provider.database_provider_ro()?;
                    let state = provider.state_provider_from_database(ro, hash);
                    let after = provider.as_ref().last_txnid();
                    if before == after || attempt == 3 {
                        return Ok(state);
                    }
                    std::thread::yield_now();
                }
                unreachable!()
            }
        }),
    ));

    let version_ok = bundle
        .initial_gov
        .is_version_supported(&bundle.chain.supported_versions);
    let initial_min_prio = fee_policy_min_priority_wei(&bundle.initial_gov.active_bp.fee_policy)
        .unwrap_or(bundle.chain.min_force_priority_fee_wei)
        .min(bundle.chain.min_force_priority_fee_wei);
    let force_registry = ForceRegistry::new(bundle.chain.censorship_timeout_secs, initial_min_prio);
    let archive_db = ArchiveDb::new(args.datadir.join("batches"))?;

    let initial_start_mci = bundle.chain.start_mci;
    let shared = Arc::new(SharedNodeState {
        cfg: bundle.chain,
        opts: NodeServiceOptions {
            role: match args.role {
                CliRole::Bp => NodeRole::Bp,
                CliRole::Validator => NodeRole::Validator,
            },
            bridge_url,
            bft_keypair,
            bft_peers: args.bft_peers,
            follower_peers: args.follower_peers,
            archive_peers: args.archive_peers,
            self_p2p_url,
            local_p2p_url,
            enable_peasant: args.enable_peasant,
            peasant_fee_recipient: args.peasant_fee_recipient,
            censor_sender: args.censor_sender,
        },
        checkpoint_store,
        votes,
        archive_db,
        executor,
        http: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?,
        exec_lock: Mutex::new(()),
        recovering: AtomicBool::new(true),
        peer_pubkeys: RwLock::new(HashMap::new()),
        gossipped_txs: parking_lot::Mutex::new(HashMap::new()),
        gossip_peer_health: parking_lot::Mutex::new(HashMap::new()),
        batch_lock: Mutex::new(()),
        sync_lock: Mutex::new(()),
        last_saved_checkpoint: Mutex::new(None),
        produce_notify: tokio::sync::Notify::new(),
        runtime: RwLock::new(RuntimeState {
            certified_view: None,
            gov: bundle.initial_gov,
            view: 0,
            soft_height: 0,
            soft_hash: genesis_hash,
            soft_state_root: genesis_state_root,
            finalized_height: 0,
            finalized_hash: genesis_hash,
            finalized_state_root: genesis_state_root,
            last_processed_mci: initial_start_mci,
            partial: None,
            last_valid_bp_obyte_ts: 0,
            obyte_now_ts: now_unix_secs(),
            version_supported: version_ok,
            sync_issue: None,
            recovery_ms: 0,
            force_registry,
            inflight_batch_blocks: Vec::new(),
            unbatched_soft_blocks: Vec::new(),
            unbatched_since_ms: None,
            inflight_since_ms: None,
            publishing_quorum_since_ms: None,
            reinjected_txs: Vec::new(),
            timeout_votes: BTreeMap::new(),
            signing_conflict: false,
            stale_soft_chain: false,
            last_view_activity_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            pending_work_since_ms: None,
            last_timeout_sent_for: None,
            last_peasant_attempt: None,
            batch_units: VecDeque::new(),
        }),
    });

    let _ = state_cell.set(Arc::clone(&shared));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    if let Some(archive_addr) = args.archive_addr {
        eyre::ensure!(
            archive_addr.port() == 0 || archive_addr != args.p2p_addr,
            "--archive-addr ({archive_addr}) must differ from --p2p-addr ({})",
            args.p2p_addr
        );
    }
    let p2p_listener = tokio::net::TcpListener::bind(args.p2p_addr)
        .await
        .wrap_err_with(|| format!("bind P2P/archive server on {}", args.p2p_addr))?;
    let archive_listener = if let Some(archive_addr) = args.archive_addr {
        Some(
            tokio::net::TcpListener::bind(archive_addr)
                .await
                .wrap_err_with(|| format!("bind archive-only server on {archive_addr}"))?,
        )
    } else {
        None
    };

    let p2p_state = Arc::clone(&shared);
    let p2p_rx = shutdown_rx.clone();
    let mut p2p_handle =
        tokio::spawn(async move { run_p2p_server(p2p_listener, p2p_state, p2p_rx).await });

    let mut archive_handle = archive_listener.map(|listener| {
        let archive_state = Arc::clone(&shared);
        let archive_rx = shutdown_rx.clone();
        tokio::spawn(async move { run_archive_server(listener, archive_state, archive_rx).await })
    });

    let bg_handles: Arc<parking_lot::Mutex<Vec<tokio::task::JoinHandle<()>>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let startup_bg = Arc::clone(&bg_handles);
    let startup_state = Arc::clone(&shared);
    let mut startup_shutdown = shutdown_rx.clone();
    let mut startup = Some(tokio::spawn(async move {
        loop {
            match startup_state.restore_checkpoint().await {
                Ok(ms) => {
                    {
                        let mut rt = startup_state.runtime.write();
                        rt.sync_issue = rt
                            .gov
                            .origin_mismatched
                            .then(|| "governance origin mismatch".into());
                    }
                    if *startup_shutdown.borrow() {
                        return;
                    }
                    tracing::info!(recovery_ms = ms, "ochain-node ready");
                    let handles = spawn_background_services(startup_state, shutdown_rx);
                    *startup_bg.lock() = handles;
                    return;
                }
                Err(err) => {
                    startup_state.runtime.write().sync_issue = Some(err.to_string());
                    tracing::warn!(%err, "checkpoint recovery pending");
                }
            }
            tokio::select! {
                _ = startup_shutdown.changed() => return,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }));

    let engine_shutdown = node.add_ons_handle.engine_shutdown;
    enum NodeExit {
        Signal,
        RethExit(eyre::Result<()>),
        P2pExit(Result<eyre::Result<()>, tokio::task::JoinError>),
        ArchiveExit(Result<eyre::Result<()>, tokio::task::JoinError>),
    }

    let exit = tokio::select! {
        _ = shutdown_signal() => NodeExit::Signal,
        res = node_exit_future => NodeExit::RethExit(res),
        p2p_res = &mut p2p_handle => NodeExit::P2pExit(p2p_res),
        archive_res = async {
            match archive_handle.as_mut() {
                Some(handle) => handle.await,
                None => std::future::pending().await,
            }
        } => NodeExit::ArchiveExit(archive_res),
    };

    match exit {
        NodeExit::Signal => {
            tracing::info!("Shutdown signal received, stopping ochain-node");
            let _ = shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut p2p_handle).await;
            if !p2p_handle.is_finished() {
                p2p_handle.abort();
            }
            if let Some(mut handle) = archive_handle.take() {
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut handle).await;
                if !handle.is_finished() {
                    handle.abort();
                }
            }
            shutdown_engine(&shutdown_tx, &mut startup, &bg_handles, &shared, || engine_shutdown.shutdown()).await;
        }
        NodeExit::RethExit(res) => {
            let _ = shutdown_tx.send(true);
            if let Some(startup_handle) = startup.take() {
                let _ = drain_or_abort_tasks(vec![startup_handle], STARTUP_SHUTDOWN_GRACE).await;
            }
            let handles = std::mem::take(&mut *bg_handles.lock());
            let _ = drain_or_abort_tasks(handles, BG_TASKS_SHUTDOWN_GRACE).await;
            let _ = p2p_handle.await;
            if let Some(handle) = archive_handle.take() {
                let _ = handle.await;
            }
            res?;
        }
        NodeExit::P2pExit(p2p_res) => {
            let _ = shutdown_tx.send(true);
            if let Some(mut handle) = archive_handle.take() {
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut handle).await;
                if !handle.is_finished() {
                    handle.abort();
                }
            }
            shutdown_engine(&shutdown_tx, &mut startup, &bg_handles, &shared, || engine_shutdown.shutdown()).await;
            match p2p_res {
                Ok(Ok(())) => eyre::bail!("P2P/archive server exited unexpectedly"),
                Ok(Err(err)) => return Err(err.wrap_err("P2P/archive server exited with error")),
                Err(err) => return Err(eyre::eyre!("P2P/archive server task panicked/cancelled: {err}")),
            }
        }
        NodeExit::ArchiveExit(archive_res) => {
            let _ = shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut p2p_handle).await;
            if !p2p_handle.is_finished() {
                p2p_handle.abort();
            }
            shutdown_engine(&shutdown_tx, &mut startup, &bg_handles, &shared, || engine_shutdown.shutdown()).await;
            match archive_res {
                Ok(Ok(())) => eyre::bail!("archive-only server exited unexpectedly"),
                Ok(Err(err)) => return Err(err.wrap_err("archive-only server exited with error")),
                Err(err) => return Err(eyre::eyre!("archive-only server task panicked/cancelled: {err}")),
            }
        }
    }
    Ok(())
}

async fn run_gateway_cmd(args: GatewayArgs) -> eyre::Result<()> {
    eyre::ensure!(
        !(args.hmac_secret_hex.is_some() && args.hmac_secret_file.is_some()),
        "specify at most one of --hmac-secret-hex or --hmac-secret-file"
    );
    eyre::ensure!(
        !(args.faucet_key_hex.is_some() && args.faucet_key_file.is_some()),
        "specify at most one of --faucet-key-hex or --faucet-key-file"
    );
    let hmac_secret_hex = if let Some(ref path) = args.hmac_secret_file {
        Some(read_private_secret_file(path, "--hmac-secret-file")?)
    } else if let Some(hex_s) = args.hmac_secret_hex.filter(|s| !s.trim().is_empty()) {
        tracing::warn!(
            "passing --hmac-secret-hex on the command line exposes secrets in process listings; prefer --hmac-secret-file (mode 0600) or OCHAIN_HMAC_SECRET_HEX"
        );
        Some(hex_s)
    } else {
        std::env::var("OCHAIN_HMAC_SECRET_HEX")
            .ok()
            .filter(|s| !s.trim().is_empty())
    };
    let faucet_key_hex = if let Some(ref path) = args.faucet_key_file {
        Some(read_private_secret_file(path, "--faucet-key-file")?)
    } else if let Some(hex_s) = args.faucet_key_hex.filter(|s| !s.trim().is_empty()) {
        tracing::warn!(
            "passing --faucet-key-hex on the command line exposes secrets in process listings; prefer --faucet-key-file (mode 0600) or OCHAIN_FAUCET_KEY_HEX"
        );
        Some(hex_s)
    } else {
        std::env::var("OCHAIN_FAUCET_KEY_HEX")
            .ok()
            .filter(|s| !s.trim().is_empty())
    };
    if let Some(ref key) = faucet_key_hex {
        key.parse::<PrivateKeySigner>()
            .wrap_err("invalid --faucet-key-file / --faucet-key-hex / OCHAIN_FAUCET_KEY_HEX")?;
    }
    let mut secret = [0u8; 32];
    if let Some(mut hex_s) = hmac_secret_hex {
        let decoded = hex::decode(hex_s.trim().strip_prefix("0x").unwrap_or(hex_s.trim()));
        hex_s.zeroize();
        let mut raw = decoded?;
        if raw.len() != 32 {
            raw.zeroize();
            eyre::bail!("--hmac-secret-hex / --hmac-secret-file must decode to 32 bytes");
        }
        secret.copy_from_slice(&raw);
        raw.zeroize();
    } else {
        rand::rngs::OsRng.fill_bytes(&mut secret);
    }

    let validate_opt_url = |flag: &str, opt: Option<String>| -> eyre::Result<Option<String>> {
        let Some(raw) = opt else {
            return Ok(None);
        };
        if raw.trim().trim_end_matches('/').is_empty() {
            return Ok(None);
        }
        crate::http_util::validate_http_url(&raw, flag).map(Some)
    };

    let validator_rpcs: Vec<String> = args
        .validator_rpcs
        .into_iter()
        .map(|u| crate::http_util::validate_http_url(&u, "--validator-rpc"))
        .collect::<eyre::Result<_>>()?;
    if !args.rate_limit_rps.is_finite() || args.rate_limit_rps <= 0.0 {
        eyre::bail!("--rate-limit-rps must be finite and > 0");
    }
    if !args.rate_limit_burst.is_finite() || args.rate_limit_burst < 15.0 {
        eyre::bail!("--rate-limit-burst must be finite and >= 15");
    }
    if !args.faucet_subnet_rps.is_finite() || args.faucet_subnet_rps <= 0.0 {
        eyre::bail!("--faucet-subnet-rps must be finite and > 0");
    }
    if !args.faucet_subnet_burst.is_finite() || args.faucet_subnet_burst < 1.0 {
        eyre::bail!("--faucet-subnet-burst must be finite and >= 1");
    }
    if args.faucet_global_daily_cap_wei == 0 {
        eyre::bail!("--faucet-global-daily-cap-wei must be > 0");
    }

    let cfg = GatewayConfig {
        listen_addr: args.listen_addr,
        validator_rpcs,
        max_lag_blocks: args.max_lag_blocks,
        rate_limit_rps: args.rate_limit_rps,
        rate_limit_burst: args.rate_limit_burst,
        hmac_secret: secret,
        faucet_key_hex,
        faucet_amount_wei: args.faucet_amount_wei,
        faucet_subnet_rps: args.faucet_subnet_rps,
        faucet_subnet_burst: args.faucet_subnet_burst,
        faucet_global_daily_cap_wei: args.faucet_global_daily_cap_wei,
        chain_name: args.chain_name,
        currency_name: args.currency_name,
        currency_symbol: args.currency_symbol,
        explorer_url: validate_opt_url("--explorer-url", args.explorer_url)?,
        public_rpc_url: validate_opt_url("--public-rpc-url", args.public_rpc_url)?,
        obyte_explorer_url: validate_opt_url("--obyte-explorer-url", args.obyte_explorer_url)?,
        trusted_proxies: args.trusted_proxies,
        trusted_proxy_cidrs: args.trusted_proxy_cidrs,
        game_contract: args.game_contract,
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });
    run_gateway(cfg, shutdown_rx).await
}

fn run_sign_test_tx_cmd(args: SignTestTxArgs) -> eyre::Result<()> {
    let signer: PrivateKeySigner = args.private_key_hex.parse()?;
    let input = if let Some(h) = args.data_hex {
        let clean = h.trim().strip_prefix("0x").unwrap_or(h.trim());
        Bytes::from(hex::decode(clean)?)
    } else if let Some(n) = args.random_data_bytes {
        Bytes::from(vec![0xab; n])
    } else {
        Bytes::new()
    };

    let tx = TxEip1559 {
        chain_id: args.chain_id,
        nonce: args.nonce,
        max_priority_fee_per_gas: args.max_priority_fee_wei,
        max_fee_per_gas: args.max_fee_wei,
        gas_limit: args.gas_limit,
        to: args.to.map_or(TxKind::Create, TxKind::Call),
        value: U256::from(args.value_wei),
        input,
        ..Default::default()
    };
    let sig = signer.sign_hash_sync(&tx.signature_hash())?;
    let envelope = alloy_consensus::TxEnvelope::Eip1559(tx.into_signed(sig));
    let tx_hash = *envelope.tx_hash();
    let raw = envelope.encoded_2718();
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "sender": format!("{:#x}", signer.address()),
            "tx_hash": format!("{tx_hash:#x}"),
            "raw_tx_hex": format!("0x{}", hex::encode(&raw)),
            "size_bytes": raw.len(),
        }))?
    );
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[tokio::test]
    async fn drain_or_abort_tasks_lets_cooperative_task_finish_and_aborts_hung_task() {
        let (tx, mut rx) = watch::channel(false);
        let completed_cleanly = Arc::new(AtomicBool::new(false));
        let done_flag = Arc::clone(&completed_cleanly);

        let cooperative = tokio::spawn(async move {
            let _ = rx.changed().await;
            // Simulate finishing an in-flight `sync_from_bridge_once` page + checkpoint fsync.
            tokio::time::sleep(Duration::from_millis(40)).await;
            done_flag.store(true, Ordering::Release);
        });
        let _ = tx.send(true);
        let aborted = drain_or_abort_tasks(vec![cooperative], Duration::from_millis(500)).await;
        assert_eq!(aborted, 0);
        assert!(completed_cleanly.load(Ordering::Acquire));

        let hung = tokio::spawn(async move {
            std::future::pending::<()>().await;
        });
        let aborted_hung = drain_or_abort_tasks(vec![hung], Duration::from_millis(30)).await;
        assert_eq!(aborted_hung, 1);

        // Mixed vector: one task completes inside `grace`, another hangs past `grace`.
        // Must NOT re-poll the completed JoinHandle (which would panic in Tokio).
        let mixed_fast_done = Arc::new(AtomicBool::new(false));
        let mixed_flag = Arc::clone(&mixed_fast_done);
        let fast = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            mixed_flag.store(true, Ordering::Release);
        });
        let slow = tokio::spawn(async move {
            std::future::pending::<()>().await;
        });
        let aborted_mixed =
            drain_or_abort_tasks(vec![fast, slow], Duration::from_millis(60)).await;
        assert_eq!(aborted_mixed, 1);
        assert!(mixed_fast_done.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn recovery_rpc_gate_blocks_notifications_while_recovering() {
        #[derive(Clone)]
        struct CountingRpc(Arc<std::sync::atomic::AtomicUsize>);
        impl RpcServiceT for CountingRpc {
            type MethodResponse = MethodResponse;
            type NotificationResponse = MethodResponse;
            type BatchResponse = MethodResponse;
            fn call<'a>(
                &self,
                req: Request<'a>,
            ) -> impl Future<Output = Self::MethodResponse> + Send + 'a {
                self.0.fetch_add(1, Ordering::AcqRel);
                std::future::ready(MethodResponse::error(
                    req.id(),
                    ErrorObjectOwned::owned(-32601, "unused", None::<()>),
                ))
            }
            fn batch<'a>(
                &self,
                _req: Batch<'a>,
            ) -> impl Future<Output = Self::BatchResponse> + Send + 'a {
                self.0.fetch_add(1, Ordering::AcqRel);
                std::future::ready(MethodResponse::notification())
            }
            fn notification<'a>(
                &self,
                _n: Notification<'a>,
            ) -> impl Future<Output = Self::NotificationResponse> + Send + 'a {
                self.0.fetch_add(1, Ordering::AcqRel);
                std::future::ready(MethodResponse::notification())
            }
        }

        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let svc = RecoveryRpcGateService {
            inner: CountingRpc(Arc::clone(&hits)),
            state_cell: Arc::new(OnceLock::new()), // uninitialized => recovering == true
        };
        let blocked_notif: Notification<'_> =
            serde_json::from_str(r#"{"jsonrpc":"2.0","method":"eth_sendRawTransaction","params":[]}"#)
                .unwrap();
        let _ = svc.notification(blocked_notif).await;
        assert_eq!(hits.load(Ordering::Acquire), 0);

        let allowed_notif: Notification<'_> =
            serde_json::from_str(r#"{"jsonrpc":"2.0","method":"ochain_chainStatus","params":[]}"#)
                .unwrap();
        let _ = svc.notification(allowed_notif).await;
        assert_eq!(hits.load(Ordering::Acquire), 1);
    }

    #[test]
    fn cli_gateway_accepts_trusted_proxy_cidrs_aliases_and_legacy_flag() {
        let parsed = Cli::try_parse_from([
            "ochain-node",
            "gateway",
            "--validator-rpc",
            "http://127.0.0.1:8545",
            "--trusted-proxy",
            "127.0.0.1",
            "--trusted-proxy-cidrs",
            "10.0.0.0/8,172.16.0.0/12",
            "--trusted-proxy-cidr",
            "2001:db8::/32",
        ])
        .expect("parse gateway CLI");
        let Commands::Gateway(gw) = parsed.command else {
            panic!("expected gateway command");
        };
        assert_eq!(gw.trusted_proxies.len(), 1);
        assert_eq!(gw.trusted_proxy_cidrs.len(), 3);
        assert!((gw.faucet_subnet_rps - (1.0 / 1800.0)).abs() < f64::EPSILON);
        assert_eq!(gw.faucet_subnet_burst, 2.0);
        assert_eq!(
            gw.faucet_global_daily_cap_wei,
            100_000_000_000_000_000_000u128
        );
    }

    #[test]
    fn vote_journal_dir_defaults_beside_datadir_and_rejects_in_datadir_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let datadir = tmp.path().join("bp0");
        fs::create_dir_all(&datadir).unwrap();

        let default_dir = resolve_vote_journal_dir(&datadir, None).unwrap();
        let canon_tmp = fs::canonicalize(tmp.path()).unwrap();
        assert_eq!(default_dir, canon_tmp.join("ochain-votes"));

        // Reject equal to datadir or nested inside datadir (including via `..` traversal).
        assert!(resolve_vote_journal_dir(&datadir, Some(datadir.clone())).is_err());
        assert!(resolve_vote_journal_dir(&datadir, Some(datadir.join("ochain-votes"))).is_err());
        assert!(
            resolve_vote_journal_dir(&datadir, Some(datadir.join("sub/../nested-votes"))).is_err()
        );

        #[cfg(unix)]
        {
            // Symlink pointing into datadir followed by `..` resolves to datadir and MUST be rejected.
            let sub = datadir.join("sub");
            fs::create_dir_all(&sub).unwrap();
            let link = tmp.path().join("link_into_datadir");
            std::os::unix::fs::symlink(&sub, &link).unwrap();
            assert!(resolve_vote_journal_dir(&datadir, Some(link.join(".."))).is_err());
        }

        // Allow sibling directory even if it shares a string prefix with datadir.
        let sibling_prefix = tmp.path().join("bp0-votes");
        let resolved = resolve_vote_journal_dir(&datadir, Some(sibling_prefix)).unwrap();
        assert_eq!(resolved, canon_tmp.join("bp0-votes"));
    }

    #[test]
    fn validate_chain_bundle_enforces_genesis_gov_and_timing_bounds() {
        let kp = BftKeypair::generate();
        let genesis_hash = B256::repeat_byte(0x42);
        let make_valid = || PersistedOchainBundle {
            chain: ChainConfig {
                chain_id: 424242,
                genesis_hash,
                genesis_timestamp: 1_700_000_000,
                start_mci: 0,
                gov_aa: "GOVAAADDRESS12345678901234567890".into(),
                supported_versions: vec!["v1.0.0".into()],
                soft_block_ms: 250,
                batch_interval_ms: 1000,
                view_timeout_ms: 2500,
                censorship_timeout_secs: 60,
                min_force_priority_fee_wei: DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
            },
            initial_gov: GovernanceSnapshot {
                chain_id: 424242,
                epoch: 1,
                active_bp: BpConfig {
                    obyte_address: "BPADDRESS12345678901234567890123".into(),
                    fee_recipient: Address::repeat_byte(0x11),
                    threshold: 1,
                    cosigners: vec![kp.pubkey_bytes()],
                    fee_policy: "min_gwei=1".into(),
                },
                active_version: "v1.0.0".into(),
                challenge_seconds: 60,
                genesis_hash: Some(genesis_hash),
                origin_mismatched: false,
                origin_bp: None,
                invalid_active_bp: false,
            },
        };

        assert!(validate_chain_bundle(&make_valid(), genesis_hash).is_ok());

        let mut bad = make_valid();
        bad.initial_gov.genesis_hash = None;
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());

        let mut bad = make_valid();
        bad.initial_gov.genesis_hash = Some(B256::repeat_byte(0x99));
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());

        let mut bad = make_valid();
        bad.initial_gov.origin_mismatched = true;
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());

        let mut bad = make_valid();
        bad.initial_gov.invalid_active_bp = true;
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());

        let mut bad = make_valid();
        bad.initial_gov.epoch = 0;
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());

        let mut bad = make_valid();
        bad.chain.gov_aa = "   ".into();
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());

        let mut bad = make_valid();
        bad.initial_gov.active_bp.obyte_address = String::new();
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());

        let mut bad = make_valid();
        bad.chain.soft_block_ms = 49;
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());

        let mut bad = make_valid();
        bad.chain.batch_interval_ms = 99;
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());

        let mut bad = make_valid();
        bad.chain.view_timeout_ms = 499;
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());

        let mut bad = make_valid();
        bad.chain.censorship_timeout_secs = 0;
        assert!(validate_chain_bundle(&bad, genesis_hash).is_err());
    }

    #[test]
    fn private_secret_file_enforces_0600_and_supports_keygen_json() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("bp0.json");
        run_keygen_cmd(KeygenArgs {
            out: Some(key_path.clone()),
        })
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let extracted = read_bft_key_file(&key_path).unwrap();
        assert!(BftKeypair::from_secret_hex(&extracted).is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_bft_key_file(&key_path).is_err());
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();
            assert!(read_bft_key_file(&key_path).is_err());
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(read_bft_key_file(&key_path).is_err());
        }
    }

    #[test]
    fn cli_parses_keygen_out_archive_addr_secret_files_and_faucet_limits() {
        let keygen = Cli::try_parse_from(["ochain-node", "keygen", "--out", "/tmp/k.json"])
            .expect("parse keygen --out");
        let Commands::Keygen(kg) = keygen.command else {
            panic!("expected keygen");
        };
        assert_eq!(kg.out, Some(PathBuf::from("/tmp/k.json")));

        let run = Cli::try_parse_from([
            "ochain-node",
            "run",
            "--role",
            "bp",
            "--datadir",
            "/tmp/bp0",
            "--bridge-url",
            "http://127.0.0.1:8651",
            "--bft-key-file",
            "/tmp/bp0.key",
            "--archive-addr",
            "0.0.0.0:9200",
        ])
        .expect("parse run");
        let Commands::Run(r) = run.command else {
            panic!("expected run");
        };
        assert_eq!(r.bft_key_file, Some(PathBuf::from("/tmp/bp0.key")));
        assert_eq!(r.archive_addr, Some("0.0.0.0:9200".parse().unwrap()));

        let gw = Cli::try_parse_from([
            "ochain-node",
            "gateway",
            "--validator-rpc",
            "http://127.0.0.1:8545",
            "--hmac-secret-file",
            "/tmp/hmac.key",
            "--faucet-key-file",
            "/tmp/faucet.key",
            "--faucet-subnet-rps",
            "0.01",
            "--faucet-subnet-burst",
            "5",
            "--faucet-global-daily-cap-wei",
            "50000000000000000000",
        ])
        .expect("parse gateway");
        let Commands::Gateway(g) = gw.command else {
            panic!("expected gateway");
        };
        assert_eq!(g.hmac_secret_file, Some(PathBuf::from("/tmp/hmac.key")));
        assert_eq!(g.faucet_key_file, Some(PathBuf::from("/tmp/faucet.key")));
        assert_eq!(g.faucet_subnet_rps, 0.01);
        assert_eq!(g.faucet_subnet_burst, 5.0);
        assert_eq!(g.faucet_global_daily_cap_wei, 50_000_000_000_000_000_000u128);
    }

    #[test]
    fn cli_parses_and_validates_self_p2p_url() {
        let default_run = Cli::try_parse_from([
            "ochain-node",
            "run",
            "--role",
            "bp",
            "--datadir",
            "/tmp/bp0",
            "--bridge-url",
            "http://127.0.0.1:8651",
        ])
        .expect("parse run without --self-p2p-url");
        let Commands::Run(default_r) = default_run.command else {
            panic!("expected run");
        };
        assert_eq!(default_r.self_p2p_url, "");
        assert_eq!(
            normalize_optional_self_p2p_url(&default_r.self_p2p_url, "--self-p2p-url").unwrap(),
            ""
        );

        let custom_run = Cli::try_parse_from([
            "ochain-node",
            "run",
            "--role",
            "bp",
            "--datadir",
            "/tmp/bp0",
            "--bridge-url",
            "http://127.0.0.1:8651",
            "--self-p2p-url",
            "https://bp0.ochain.example:9100/",
        ])
        .expect("parse run with --self-p2p-url");
        let Commands::Run(custom_r) = custom_run.command else {
            panic!("expected run");
        };
        assert_eq!(
            normalize_optional_self_p2p_url(&custom_r.self_p2p_url, "--self-p2p-url").unwrap(),
            "https://bp0.ochain.example:9100"
        );

        assert_eq!(
            normalize_optional_self_p2p_url("   ", "--self-p2p-url").unwrap(),
            ""
        );
        assert!(
            normalize_optional_self_p2p_url("ftp://bp0.example:9100", "--self-p2p-url").is_err()
        );
        assert!(normalize_optional_self_p2p_url("not-a-url", "--self-p2p-url").is_err());
        assert!(
            normalize_optional_self_p2p_url("http://user:pass@bp0.example:9100", "--self-p2p-url")
                .is_err()
        );
        assert!(
            normalize_optional_self_p2p_url(
                "http://bp0.example:9100/bad path",
                "--self-p2p-url"
            )
            .is_err()
        );
        assert!(normalize_optional_self_p2p_url("///", "--self-p2p-url").is_err());
        // Must match `service::sanitize_peer_url` (origin-only) and reject unspecified hosts.
        assert!(
            normalize_optional_self_p2p_url("https://bp0.example:9100/p2p", "--self-p2p-url")
                .is_err()
        );
        assert!(
            normalize_optional_self_p2p_url("https://bp0.example:9100/?a=1", "--self-p2p-url")
                .is_err()
        );
        assert!(
            normalize_optional_self_p2p_url("https://bp0.example:9100/#frag", "--self-p2p-url")
                .is_err()
        );
        assert!(
            normalize_optional_self_p2p_url("http://0.0.0.0:9100", "--self-p2p-url").is_err()
        );
        assert!(
            normalize_optional_self_p2p_url("http://[::]:9100", "--self-p2p-url").is_err()
        );
    }

    #[test]
    fn validate_node_bridge_auth_enforces_mutation_token_for_peasant_bp_and_force_submit() {
        let valid_mut = "m".repeat(40);
        let valid_force = "f".repeat(40);

        // Read-only validator needs no mutation token.
        assert!(validate_node_bridge_auth(CliRole::Validator, false, None, None).is_ok());

        // Peasant validator, force-submit validator, and BP MUST fail fast without valid mutation token.
        assert!(validate_node_bridge_auth(CliRole::Validator, true, None, None).is_err());
        assert!(
            validate_node_bridge_auth(CliRole::Validator, false, Some(&valid_force), None).is_err()
        );
        assert!(validate_node_bridge_auth(CliRole::Bp, false, None, None).is_err());
        assert!(validate_node_bridge_auth(CliRole::Validator, true, None, Some("short")).is_err());
        assert!(
            validate_node_bridge_auth(CliRole::Validator, false, Some("bad"), Some(&valid_mut))
                .is_err()
        );

        // All succeed when valid tokens are configured.
        assert!(
            validate_node_bridge_auth(CliRole::Validator, true, None, Some(&valid_mut)).is_ok()
        );
        assert!(
            validate_node_bridge_auth(
                CliRole::Validator,
                false,
                Some(&valid_force),
                Some(&valid_mut)
            )
            .is_ok()
        );
        assert!(validate_node_bridge_auth(CliRole::Bp, false, None, Some(&valid_mut)).is_ok());
    }
}
