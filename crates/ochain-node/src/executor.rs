use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_IMPORTED_HEADERS_CACHE: usize = 4096;

use alloy_consensus::{BlockHeader, Transaction};
use alloy_eips::eip2718::Encodable2718;
use alloy_genesis::{Genesis, GenesisAccount};
use alloy_primitives::{Address, B256, Bytes, U256};
use eyre::{Context, eyre};
use ochain_types::{
    FORCE_EXPIRY_SECS, MAX_FORCE_RAW_TX_BYTES, MAX_PENDING_FORCES_PER_SENDER, MAX_RAW_TX_BYTES,
    PendingForce, SoftBlockWire, ValidatedForceTx, decode_supported_tx_2718,
};
use reth_engine_primitives::ConsensusEngineHandle;
use reth_ethereum::{
    TransactionSigned,
    chainspec::{
        Chain, ChainSpec, ChainSpecBuilder, EthChainSpec, EthereumHardforks,
        blob_params_to_schedule, create_chain_config,
    },
    evm::{
        EthEvmConfig,
        primitives::{
            ConfigureEvm, Evm, EvmEnv, NextBlockEnvAttributes,
            database::StateProviderDatabase,
            execute::{BlockBuilder, BlockBuilderOutcome, BlockValidationError},
        },
    },
    node::EthEngineTypes,
    pool::{BestTransactionsAttributes, PoolTransaction, TransactionPool},
    primitives::{Recovered, SealedHeader},
    provider::{
        BlockHashReader, BlockNumReader, DatabaseProviderFactory, HeaderProvider,
        StateProviderFactory,
    },
    rpc::types::engine::{ExecutionData, ForkchoiceState, PayloadStatusEnum},
    storage::{StateProvider, StateProviderBox},
};
use reth_payload_builder::EthBuiltPayload;

pub fn build_chain_spec(
    chain_id: u64,
    genesis_timestamp: u64,
    prefunded: Vec<(Address, U256)>,
) -> Arc<ChainSpec> {
    let mut alloc = BTreeMap::new();
    for (addr, balance) in prefunded {
        alloc.insert(addr, GenesisAccount::default().with_balance(balance));
    }
    let mut genesis = Genesis {
        timestamp: genesis_timestamp,
        gas_limit: 30_000_000,
        base_fee_per_gas: Some(1_000_000_000),
        alloc,
        ..Default::default()
    };
    let template = ChainSpecBuilder::default()
        .chain(Chain::from_id(chain_id))
        .genesis(genesis.clone())
        .prague_activated()
        .build();
    genesis.config = create_chain_config(
        Some(Chain::from_id(chain_id)),
        &template.hardforks,
        None,
        blob_params_to_schedule(&template.blob_params, &template.hardforks),
    );
    build_chain_spec_from_genesis(chain_id, genesis)
}

pub fn build_chain_spec_from_genesis(chain_id: u64, genesis: Genesis) -> Arc<ChainSpec> {
    Arc::new(
        ChainSpecBuilder::default()
            .chain(Chain::from_id(chain_id))
            .genesis(genesis)
            .prague_activated()
            .build(),
    )
}

fn next_block_attrs(
    timestamp: u64,
    fee_recipient: Address,
    gas_limit: u64,
    extra_data: Bytes,
) -> NextBlockEnvAttributes {
    NextBlockEnvAttributes {
        timestamp,
        suggested_fee_recipient: fee_recipient,
        prev_randao: B256::ZERO,
        gas_limit,
        parent_beacon_block_root: Some(B256::ZERO),
        withdrawals: Some(Default::default()),
        extra_data,
        slot_number: None,
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn fits_force_envelope(
    tx: &TransactionSigned,
    sender: Address,
    block_limit: u64,
    rules: &reth_ethereum::evm::primitives::EvmTransactionValidationGasRules,
) -> bool {
    let access = tx.access_list();
    let gas = rules.calculate(
        sender,
        tx.kind(),
        tx.value(),
        tx.input(),
        access.map_or(0, |list| list.len() as u64),
        access.map_or(0, |list| list.storage_keys_count() as u64),
        tx.authorization_count().unwrap_or_default(),
    );
    tx.gas_limit() <= block_limit
        && tx.gas_limit() >= gas.intrinsic_gas.max(gas.floor_gas)
        && tx.max_priority_fee_per_gas().unwrap_or_default() <= tx.max_fee_per_gas()
}

/// Only this error proves that replay of these bytes violates a block rule.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct InvalidWire(pub String);

/// Deterministic L1 force sender rejection, distinct from transient DB/provider errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ForceSenderReject(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForceSenderInfo {
    pub account_nonce: u64,
    pub account_balance: U256,
    pub next_base_fee: u64,
}

fn verify_wire_header(
    wire: &SoftBlockWire,
    header: &SealedHeader<alloy_consensus::Header>,
) -> eyre::Result<()> {
    if header.hash() != wire.hash
        || header.number != wire.number
        || header.parent_hash != wire.parent_hash
        || header.timestamp != wire.timestamp
        || header.beneficiary != wire.fee_recipient
        || header.state_root != wire.state_root
        || header.extra_data.as_ref() != wire.version.as_bytes()
        || header.extra_data.as_ref() != wire.extra_data
        || header.gas_used != wire.gas_used
        || header.base_fee_per_gas.unwrap_or_default() != wire.base_fee_per_gas
        || wire
            .raw_txs
            .iter()
            .any(|tx| decode_supported_tx_2718(tx, MAX_RAW_TX_BYTES).is_err())
        || alloy_consensus::proofs::ordered_trie_root_encoded(&wire.raw_txs)
            != header.transactions_root
    {
        return Err(InvalidWire(format!("wire/header mismatch at height {}", wire.number)).into());
    }
    Ok(())
}

type ReplayState = dyn Fn(B256) -> eyre::Result<StateProviderBox> + Send + Sync;
type ImportedHeaderCache = parking_lot::RwLock<(
    VecDeque<B256>,
    HashMap<B256, SealedHeader<alloy_consensus::Header>>,
)>;

struct BuiltBlockArtifacts {
    exec_data: ExecutionData,
    sealed_header: SealedHeader<alloy_consensus::Header>,
    block_hash: B256,
    block_number: u64,
    state_root: B256,
    gas_used: u64,
    base_fee_per_gas: u64,
}

#[derive(Clone)]
pub struct OchainExecutor<Provider, Pool> {
    pub chain_spec: Arc<ChainSpec>,
    pub provider: Provider,
    pub pool: Pool,
    pub engine: ConsensusEngineHandle<EthEngineTypes>,
    pub evm_config: EthEvmConfig,
    replay_state: Arc<ReplayState>,
    imported_headers: Arc<ImportedHeaderCache>,
}

fn order_pending_forces_by_sender_nonce(pending: &[PendingForce]) -> Vec<&PendingForce> {
    let mut by_sender: BTreeMap<Address, Vec<&PendingForce>> = BTreeMap::new();
    for f in pending {
        by_sender.entry(f.sender).or_default().push(f);
    }
    for list in by_sender.values_mut() {
        list.sort_by_key(|f| (f.effective_mci(), f.forced_at_obyte_ts, f.tx_hash));
        list.sort_by_key(|f| f.nonce);
        list.reverse();
    }
    let mut ordered = Vec::with_capacity(pending.len());
    for f in pending {
        if let Some(list) = by_sender.get_mut(&f.sender)
            && let Some(next) = list.pop()
        {
            ordered.push(next);
        }
    }
    ordered
}

fn order_forces_prioritizing_mandatory(
    pending: &[PendingForce],
    required_max_fee: u128,
) -> Vec<&PendingForce> {
    let base_order = order_pending_forces_by_sender_nonce(pending);
    let mut blocked_senders: HashSet<Address> = HashSet::new();
    let mut mandatory = Vec::with_capacity(base_order.len());
    let mut optional = Vec::new();
    for f in base_order {
        if !blocked_senders.contains(&f.sender) && f.max_fee_per_gas >= required_max_fee {
            mandatory.push(f);
        } else {
            blocked_senders.insert(f.sender);
            optional.push(f);
        }
    }
    mandatory.extend(optional);
    mandatory
}

impl<Provider, Pool> OchainExecutor<Provider, Pool>
where
    Provider: StateProviderFactory
        + DatabaseProviderFactory
        + HeaderProvider<Header = alloy_consensus::Header>
        + BlockNumReader
        + BlockHashReader
        + Clone
        + Send
        + Sync
        + 'static,
    <Provider as DatabaseProviderFactory>::Provider: BlockHashReader,
    Pool: TransactionPool<Transaction: PoolTransaction<Consensus = TransactionSigned>>
        + Clone
        + Send
        + Sync
        + 'static,
{
    pub fn new(
        chain_spec: Arc<ChainSpec>,
        provider: Provider,
        pool: Pool,
        engine: ConsensusEngineHandle<EthEngineTypes>,
        replay_state: Arc<ReplayState>,
    ) -> Self {
        let evm_config = EthEvmConfig::new(chain_spec.clone()).with_jit_support();
        Self {
            chain_spec,
            provider,
            pool,
            engine,
            replay_state,
            evm_config,
            imported_headers: Arc::new(parking_lot::RwLock::new((VecDeque::new(), HashMap::new()))),
        }
    }

    fn record_imported_header(&self, header: SealedHeader<alloy_consensus::Header>) {
        let mut guard = self.imported_headers.write();
        let hash = header.hash();
        if guard.1.insert(hash, header).is_none() {
            guard.0.push_back(hash);
            while guard.0.len() > MAX_IMPORTED_HEADERS_CACHE {
                if let Some(evicted) = guard.0.pop_front() {
                    guard.1.remove(&evicted);
                }
            }
        }
    }

    pub fn prune_imported_headers_above(&self, max_number: u64, keep_hash: B256) {
        let mut guard = self.imported_headers.write();
        guard
            .1
            .retain(|hash, hdr| *hash == keep_hash || hdr.number < max_number);
        let retained: HashSet<B256> = guard.1.keys().copied().collect();
        guard.0.retain(|hash| retained.contains(hash));
    }

    pub fn persisted_header_by_hash(
        &self,
        hash: B256,
    ) -> eyre::Result<Option<SealedHeader<alloy_consensus::Header>>> {
        Ok(self.provider.sealed_header_by_hash(hash)?)
    }

    pub fn header_by_hash(
        &self,
        hash: B256,
    ) -> eyre::Result<Option<SealedHeader<alloy_consensus::Header>>> {
        if let Some(hdr) = self.provider.sealed_header_by_hash(hash)? {
            return Ok(Some(hdr));
        }
        Ok(self.imported_headers.read().1.get(&hash).cloned())
    }

    fn open_parent_state(&self, parent_hash: B256) -> eyre::Result<StateProviderBox> {
        self.provider
            .state_by_block_hash(parent_hash)
            .or_else(|_| (self.replay_state)(parent_hash))
    }

    fn finalize_built_block<B>(
        &self,
        builder: B,
        state_provider: &dyn StateProvider,
        block_ts: u64,
        fallback_base_fee: u64,
        total_fees: U256,
    ) -> eyre::Result<BuiltBlockArtifacts>
    where
        B: BlockBuilder<Primitives = reth_ethereum::EthPrimitives>,
    {
        let BlockBuilderOutcome {
            execution_result,
            block,
            block_access_list,
            ..
        } = builder.finish(state_provider, None)?;

        let block_hash = block.hash();
        let block_number = block.number();
        let state_root = block.state_root();
        let gas_used = block.gas_used();
        let base_fee_per_gas = block.base_fee_per_gas().unwrap_or(fallback_base_fee);
        let sealed_header = block.clone_sealed_header();
        let requests = self
            .chain_spec
            .is_prague_active_at_timestamp(block_ts)
            .then_some(execution_result.requests);
        let bal = block_access_list.map(|b| b.split().1);
        let exec_data: ExecutionData =
            EthBuiltPayload::new(Arc::new(block), total_fees, requests, bal).into_execution_data();

        Ok(BuiltBlockArtifacts {
            exec_data,
            sealed_header,
            block_hash,
            block_number,
            state_root,
            gas_used,
            base_fee_per_gas,
        })
    }

    pub fn next_base_fee(&self, at_hash: B256) -> eyre::Result<u64> {
        let hdr = self
            .header_by_hash(at_hash)?
            .ok_or_else(|| eyre!("header not found for hash {at_hash}"))?;
        let base_fee = self
            .chain_spec
            .next_block_base_fee(hdr.header(), hdr.timestamp())
            .unwrap_or(1_000_000_000);
        Ok(base_fee)
    }

    pub fn inspect_force_sender(
        &self,
        at_block_hash: B256,
        tx: &ValidatedForceTx,
    ) -> eyre::Result<Result<ForceSenderInfo, ForceSenderReject>> {
        let parent = self
            .header_by_hash(at_block_hash)?
            .ok_or_else(|| eyre!("missing finalized header {at_block_hash}"))?;
        let next_base_fee = self
            .chain_spec
            .next_block_base_fee(parent.header(), parent.timestamp())
            .unwrap_or(1_000_000_000);
        let attrs = next_block_attrs(
            parent.timestamp,
            parent.beneficiary,
            parent.gas_limit,
            Bytes::new(),
        );
        let env = self.evm_config.next_evm_env(&parent, &attrs)?;
        let (signed, sender) = match decode_supported_tx_2718(&tx.raw_tx, MAX_FORCE_RAW_TX_BYTES) {
            Ok(pair) => pair,
            Err(e) => return Ok(Err(ForceSenderReject(e.to_string()))),
        };
        if sender != tx.sender
            || !fits_force_envelope(
                &signed,
                tx.sender,
                parent.gas_limit,
                &env.transaction_validation_gas_rules(),
            )
        {
            return Ok(Err(ForceSenderReject(
                "force violates transaction or block gas rules".into(),
            )));
        }
        let state = self.open_parent_state(at_block_hash)?;
        let acct = state.basic_account(&tx.sender)?.unwrap_or_default();
        if tx.nonce < acct.nonce {
            return Ok(Err(ForceSenderReject(format!(
                "forced tx nonce {} below account nonce {}",
                tx.nonce, acct.nonce
            ))));
        }
        if tx.nonce >= acct.nonce.saturating_add(MAX_PENDING_FORCES_PER_SENDER as u64) {
            return Ok(Err(ForceSenderReject(format!(
                "forced tx nonce {} exceeds sender pending window above {}",
                tx.nonce, acct.nonce
            ))));
        }
        let max_cost = tx.value.saturating_add(
            U256::from(tx.gas_limit).saturating_mul(U256::from(tx.max_fee_per_gas)),
        );
        if acct.balance < max_cost {
            return Ok(Err(ForceSenderReject(
                "insufficient sender balance for forced transaction".into(),
            )));
        }
        Ok(Ok(ForceSenderInfo {
            account_nonce: acct.nonce,
            account_balance: acct.balance,
            next_base_fee,
        }))
    }

    pub fn executable_forced_hashes(
        &self,
        at_block_hash: B256,
        pending: &[PendingForce],
        candidate: Option<&SoftBlockWire>,
        obyte_eval_ts: u64,
        mandatory_bp_filter: Option<(u64, u128)>,
    ) -> eyre::Result<(HashSet<B256>, Vec<B256>)> {
        let mut executable = HashSet::new();
        let mut stale = Vec::new();
        if pending.is_empty() {
            return Ok((executable, stale));
        }
        let parent = self
            .header_by_hash(at_block_hash)?
            .ok_or_else(|| eyre!("missing force parent header"))?;
        let attrs = next_block_attrs(
            candidate.map_or(parent.timestamp, |b| b.timestamp),
            candidate.map_or(parent.beneficiary, |b| b.fee_recipient),
            parent.gas_limit,
            Bytes::new(),
        );
        let state = self.open_parent_state(at_block_hash)?;
        let db = (&state).into_evm_state_provider();
        let mut builder = self.evm_config.builder_for_next_block(
            StateProviderDatabase::new(&db),
            &parent,
            attrs,
        )?;
        builder.apply_pre_execution_changes()?;
        let rules = builder.evm_env().transaction_validation_gas_rules();
        let eval_ts = if obyte_eval_ts > 0 {
            obyte_eval_ts
        } else {
            candidate.map_or(parent.timestamp, |b| b.timestamp)
        };
        let ordered = order_pending_forces_by_sender_nonce(pending);
        let mut remaining_gas = parent.gas_limit;
        for f in ordered {
            let Some(tx) = decode_supported_tx_2718(&f.raw_tx, MAX_RAW_TX_BYTES)
                .ok()
                .map(|(signed, sender)| Recovered::new_unchecked(signed, sender))
            else {
                stale.push(f.tx_hash);
                continue;
            };
            let initial_acct = state.basic_account(&f.sender)?.unwrap_or_default();
            let evolving_acct = builder
                .evm_mut()
                .state_db_mut()
                .get_account(&f.sender)?
                .unwrap_or_default();
            let max_cost = tx.value().saturating_add(
                U256::from(tx.gas_limit()).saturating_mul(U256::from(tx.max_fee_per_gas())),
            );
            let expired_by_l1_ts = f.forced_at_obyte_ts > 0
                && eval_ts >= f.forced_at_obyte_ts.saturating_add(FORCE_EXPIRY_SECS);

            if !fits_force_envelope(tx.inner(), tx.signer(), parent.gas_limit, &rules)
                || f.nonce < initial_acct.nonce
                || f.nonce < evolving_acct.nonce
                || f.nonce >= initial_acct.nonce.saturating_add(64)
                || (f.nonce == initial_acct.nonce
                    && f.nonce == evolving_acct.nonce
                    && initial_acct.balance < max_cost
                    && evolving_acct.balance < max_cost)
            {
                stale.push(f.tx_hash);
                continue;
            }

            if let Some((mandatory_before_mci, required_max_fee)) = mandatory_bp_filter {
                if f.max_fee_per_gas < required_max_fee {
                    if expired_by_l1_ts {
                        stale.push(f.tx_hash);
                    }
                    continue;
                }
                if f.effective_mci() >= mandatory_before_mci {
                    // Not yet mandatory within the lag window; do not retire a fee-sufficient force
                    // solely because it was recently unblocked after `FORCE_EXPIRY_SECS`.
                    continue;
                }
            }

            if f.nonce != evolving_acct.nonce || evolving_acct.balance < max_cost {
                if expired_by_l1_ts {
                    stale.push(f.tx_hash);
                }
                continue;
            }
            if tx.gas_limit() > remaining_gas {
                continue;
            }
            match builder.execute_transaction(tx) {
                Ok(gas) => {
                    remaining_gas = remaining_gas.saturating_sub(gas.tx_gas_used());
                    executable.insert(f.tx_hash);
                }
                Err(e) if matches!(e.as_validation(), Some(BlockValidationError::InvalidTx { .. }
                    | BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas { .. }
                    | BlockValidationError::TransactionBlobGasMoreThanAvailableBlockBlobGas { .. })) =>
                {
                    if expired_by_l1_ts {
                        stale.push(f.tx_hash);
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok((executable, stale))
    }

    pub async fn submit_recovered_tx_to_pool(
        &self,
        recovered: Recovered<TransactionSigned>,
    ) -> eyre::Result<B256> {
        let tx_hash = *recovered.tx_hash();
        let pool_tx = <Pool::Transaction as PoolTransaction>::try_from_consensus(recovered)
            .map_err(|_| eyre!("pool conversion failed"))?;
        let _ = self
            .pool
            .add_external_transaction(pool_tx)
            .await
            .map_err(|e| eyre!("txpool add failed: {e}"))?;
        Ok(tx_hash)
    }

    pub async fn submit_raw_tx_to_pool(&self, raw_tx: &[u8]) -> eyre::Result<B256> {
        let (signed, sender) =
            decode_supported_tx_2718(raw_tx, MAX_RAW_TX_BYTES).map_err(|e| eyre!(e))?;
        let recovered = Recovered::new_unchecked(signed, sender);
        self.submit_recovered_tx_to_pool(recovered).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn build_next_soft_block(
        &self,
        parent_hash: B256,
        fee_recipient: Address,
        version: &str,
        forced_pending: &[PendingForce],
        min_priority_fee_wei: u128,
        reinjected_raw_txs: &[Vec<u8>],
        censor_sender: Option<Address>,
        include_mempool: bool,
        max_raw_tx_bytes: usize,
    ) -> eyre::Result<Option<SoftBlockWire>> {
        let parent_header = self
            .header_by_hash(parent_hash)?
            .ok_or_else(|| eyre!("parent header missing: {parent_hash}"))?;

        let block_ts = now_unix_secs().max(parent_header.timestamp());
        let expected_base_fee = self
            .chain_spec
            .next_block_base_fee(parent_header.header(), block_ts)
            .unwrap_or(1_000_000_000);
        let required_force_max_fee =
            u128::from(expected_base_fee).saturating_add(min_priority_fee_wei);

        let mut candidates: Vec<(Recovered<TransactionSigned>, bool)> = Vec::new();
        let mut seen_hashes: HashSet<B256> = HashSet::new();

        for f in order_forces_prioritizing_mandatory(forced_pending, required_force_max_fee) {
            if Some(f.sender) == censor_sender {
                continue;
            }
            if let Ok((signed, sender)) = decode_supported_tx_2718(&f.raw_tx, MAX_RAW_TX_BYTES) {
                let recovered = Recovered::new_unchecked(signed, sender);
                if seen_hashes.insert(*recovered.tx_hash()) {
                    candidates.push((recovered, true));
                }
            }
        }

        if include_mempool {
            let mut reinjected_by_sender: BTreeMap<Address, Vec<Recovered<TransactionSigned>>> =
                BTreeMap::new();
            let mut reinjected_sender_order: Vec<Address> = Vec::new();
            for raw in reinjected_raw_txs {
                if let Ok((signed, signer)) = decode_supported_tx_2718(raw, MAX_RAW_TX_BYTES) {
                    if Some(signer) == censor_sender {
                        continue;
                    }
                    let recovered = Recovered::new_unchecked(signed, signer);
                    let entry = reinjected_by_sender.entry(signer).or_insert_with(|| {
                        reinjected_sender_order.push(signer);
                        Vec::new()
                    });
                    entry.push(recovered);
                }
            }
            for sender in reinjected_sender_order {
                if let Some(mut list) = reinjected_by_sender.remove(&sender) {
                    list.sort_by_key(|tx| (tx.nonce(), *tx.tx_hash()));
                    for recovered in list {
                        if seen_hashes.insert(*recovered.tx_hash()) {
                            candidates.push((recovered, false));
                        }
                    }
                }
            }

            let best =
                self.pool
                    .best_transactions_with_attributes(BestTransactionsAttributes::new(
                        expected_base_fee,
                        Some(1),
                    ));
            for pool_tx in best {
                let recovered = pool_tx.to_consensus();
                if Some(recovered.signer()) == censor_sender || recovered.inner().is_eip4844() {
                    continue;
                }
                let enc_len = recovered.inner().encoded_2718().len();
                if enc_len > MAX_RAW_TX_BYTES {
                    continue;
                }
                if seen_hashes.insert(*recovered.tx_hash()) {
                    candidates.push((recovered, false));
                }
            }
        }

        if candidates.is_empty() {
            return Ok(None);
        }

        let extra_data = Bytes::copy_from_slice(version.as_bytes());
        let (built, wire) = {
            let state_provider = self.open_parent_state(parent_header.hash())?;
            let evm_state_provider = (&state_provider).into_evm_state_provider();
            let state_db = StateProviderDatabase::new(&evm_state_provider);

            let block_gas_limit = parent_header.gas_limit();
            let mut builder = self.evm_config.builder_for_next_block(
                state_db,
                &parent_header,
                next_block_attrs(block_ts, fee_recipient, block_gas_limit, extra_data.clone()),
            )?;

            let base_fee = builder.evm_env().block_base_fee();
            builder.apply_pre_execution_changes()?;

            const SOFT_BLOCK_BINCODE_OVERHEAD_BYTES: usize = 256;
            const BATCH_RAW_RESERVE_FOR_FORCES_BYTES: usize = MAX_RAW_TX_BYTES + 64 * 1024;
            let regular_byte_limit =
                max_raw_tx_bytes.saturating_sub(BATCH_RAW_RESERVE_FOR_FORCES_BYTES);
            let mut cumulative_gas: u64 = 0;
            let mut cumulative_raw_bytes: usize = SOFT_BLOCK_BINCODE_OVERHEAD_BYTES;
            let mut total_fees = U256::ZERO;
            let mut executed_raw: Vec<Vec<u8>> = Vec::new();

            for (recovered, is_force) in candidates {
                if executed_raw.len() >= ochain_types::MAX_TXS_PER_SOFT_BLOCK {
                    break;
                }
                if cumulative_gas.saturating_add(recovered.gas_limit()) > block_gas_limit {
                    continue;
                }
                let raw_bytes = recovered.inner().encoded_2718();
                let tx_wire_bytes = raw_bytes.len().saturating_add(8);
                let byte_limit = if is_force {
                    max_raw_tx_bytes
                } else {
                    regular_byte_limit
                };
                if cumulative_raw_bytes.saturating_add(tx_wire_bytes) > byte_limit {
                    continue;
                }
                let tip = recovered.effective_tip_per_gas(base_fee).unwrap_or(0);
                if let Ok(gas_output) = builder.execute_transaction(recovered) {
                    let used = gas_output.tx_gas_used();
                    cumulative_gas = cumulative_gas.saturating_add(used);
                    cumulative_raw_bytes = cumulative_raw_bytes.saturating_add(tx_wire_bytes);
                    total_fees += U256::from(tip) * U256::from(used);
                    executed_raw.push(raw_bytes);
                }
            }

            if executed_raw.is_empty() {
                return Ok(None);
            }

            let built = self.finalize_built_block(
                builder,
                state_provider.as_ref(),
                block_ts,
                expected_base_fee,
                total_fees,
            )?;

            let wire = SoftBlockWire {
                number: built.block_number,
                hash: built.block_hash,
                parent_hash: parent_header.hash(),
                timestamp: block_ts,
                fee_recipient,
                version: version.to_string(),
                extra_data: extra_data.to_vec(),
                raw_txs: executed_raw,
                state_root: built.state_root,
                gas_used: built.gas_used,
                base_fee_per_gas: built.base_fee_per_gas,
            };
            (built, wire)
        };

        self.import_payload(built.exec_data).await?;
        self.record_imported_header(built.sealed_header);
        Ok(Some(wire))
    }

    fn execute_wire_block_once(
        &self,
        wire: &SoftBlockWire,
        parent_header: &SealedHeader<alloy_consensus::Header>,
    ) -> eyre::Result<BuiltBlockArtifacts> {
        let state_provider = self.open_parent_state(parent_header.hash())?;
        let evm_state_provider = (&state_provider).into_evm_state_provider();
        let state_db = StateProviderDatabase::new(&evm_state_provider);

        let mut builder = self.evm_config.builder_for_next_block(
            state_db,
            parent_header,
            next_block_attrs(
                wire.timestamp,
                wire.fee_recipient,
                parent_header.gas_limit(),
                Bytes::copy_from_slice(&wire.extra_data),
            ),
        )?;

        let base_fee = builder.evm_env().block_base_fee();
        builder.apply_pre_execution_changes()?;

        let mut total_fees = U256::ZERO;

        for raw_tx in &wire.raw_txs {
            let (signed, sender) = decode_supported_tx_2718(raw_tx, MAX_RAW_TX_BYTES)
                .map_err(|e| InvalidWire(format!("wire tx invalid: {e}")))?;
            let recovered = Recovered::new_unchecked(signed, sender);
            let tip = recovered.effective_tip_per_gas(base_fee).unwrap_or(0);
            let tx_hash = *recovered.tx_hash();
            let gas_output = builder
                .execute_transaction(recovered)
                .map_err(|e| match e.as_validation() {
                    Some(
                        BlockValidationError::InvalidTx { .. }
                        | BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas { .. }
                        | BlockValidationError::TransactionBlobGasMoreThanAvailableBlockBlobGas {
                            ..
                        },
                    ) => InvalidWire(format!("invalid wire tx {tx_hash}: {e}")).into(),
                    _ => eyre!(e),
                })?;
            total_fees += U256::from(tip) * U256::from(gas_output.tx_gas_used());
        }

        let built = self.finalize_built_block(
            builder,
            state_provider.as_ref(),
            wire.timestamp,
            wire.base_fee_per_gas,
            total_fees,
        )?;

        if built.block_hash != wire.hash || built.state_root != wire.state_root {
            return Err(InvalidWire(format!(
                "deterministic execution mismatch at height #{}: got hash={} root={}, expected hash={} root={}",
                wire.number,
                built.block_hash,
                built.state_root,
                wire.hash,
                wire.state_root
            ))
            .into());
        }

        verify_wire_header(wire, &built.sealed_header)?;
        Ok(built)
    }

    async fn import_wire_block(
        &self,
        wire: &SoftBlockWire,
        previous: Option<SealedHeader<alloy_consensus::Header>>,
    ) -> eyre::Result<SealedHeader<alloy_consensus::Header>> {
        if wire.extra_data != wire.version.as_bytes() {
            return Err(InvalidWire("extra_data/version mismatch".into()).into());
        }

        // Only skip engine import when `wire.hash` is already canonical at or below
        // Reth's finalized block number; speculative / unfinalized headers may have been evicted
        // by an async `RemoveBlocksAbove` unwind.
        if let Some(fin_num) = self.provider.finalized_block_number()?
            && wire.number <= fin_num
            && self.provider.block_hash(wire.number)? == Some(wire.hash)
            && let Some(header) = self.persisted_header_by_hash(wire.hash)?
        {
            verify_wire_header(wire, &header)?;
            return Ok(header);
        }

        let parent_header = match previous {
            Some(h) if h.hash() == wire.parent_hash => h,
            Some(_) => return Err(InvalidWire("disconnected wire blocks".into()).into()),
            None => self.header_by_hash(wire.parent_hash)?.ok_or_else(|| {
                eyre!(
                    "missing parent header {} for block #{}",
                    wire.parent_hash,
                    wire.number
                )
            })?,
        };

        if wire.number != parent_header.number + 1 {
            return Err(InvalidWire(format!(
                "invalid block number: got {}, expected {}",
                wire.number,
                parent_header.number + 1
            ))
            .into());
        }
        if wire.timestamp < parent_header.timestamp() {
            return Err(InvalidWire(format!(
                "invalid block timestamp {} < parent {}",
                wire.timestamp,
                parent_header.timestamp()
            ))
            .into());
        }

        let built = match self.execute_wire_block_once(wire, &parent_header) {
            Ok(b) => b,
            Err(err) if err.is::<InvalidWire>() => return Err(err),
            Err(_) => {
                // Retry once against a fresh snapshot if a concurrent MDBX commit raced.
                self.execute_wire_block_once(wire, &parent_header)?
            }
        };

        self.import_payload(built.exec_data).await?;
        self.record_imported_header(built.sealed_header.clone());
        Ok(built.sealed_header)
    }

    pub async fn import_batch(&self, blocks: &[SoftBlockWire]) -> eyre::Result<()> {
        let mut parent = None;
        for block in blocks {
            parent = Some(self.import_wire_block(block, parent).await?);
        }
        Ok(())
    }

    pub async fn update_forkchoice(&self, head: B256, finalized: B256) -> eyre::Result<()> {
        let target_head_number = self.header_by_hash(head)?.map(|h| h.number);
        let fcu = ForkchoiceState {
            head_block_hash: head,
            safe_block_hash: finalized,
            finalized_block_hash: finalized,
        };
        for _ in 0..2 {
            let reply = self
                .engine
                .fork_choice_updated(fcu, None)
                .await
                .map_err(|e| eyre!("fork_choice_updated failed: {e:?}"))?;
            eyre::ensure!(
                matches!(reply.payload_status.status, PayloadStatusEnum::Valid),
                "forkchoice for {head} not confirmed: {:?}",
                reply.payload_status
            );
            if self.provider.chain_info()?.best_hash == head
                && self.provider.safe_block_hash()? == Some(finalized)
                && self.provider.finalized_block_hash()? == Some(finalized)
            {
                if let Some(head_number) = target_head_number {
                    let disk_needs_unwind = || -> eyre::Result<bool> {
                        let db_tip = self.provider.last_block_number()?;
                        if db_tip > head_number {
                            return Ok(true);
                        }
                        if db_tip > 0 {
                            let db_ro = self.provider.database_provider_ro()?;
                            if let Some(disk_hash) = db_ro.block_hash(db_tip)? {
                                let expected_hash = if db_tip == head_number {
                                    Some(head)
                                } else {
                                    self.provider.block_hash(db_tip)?
                                };
                                if expected_hash.is_some_and(|canon| canon != disk_hash) {
                                    return Ok(true);
                                }
                            }
                        }
                        Ok(false)
                    };
                    if disk_needs_unwind()? {
                        let deadline =
                            tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                        while disk_needs_unwind()? {
                            if tokio::time::Instant::now() >= deadline {
                                tracing::warn!(
                                    head_number,
                                    db_tip = self.provider.last_block_number().ok(),
                                    "timed out waiting for async RemoveBlocksAbove unwind"
                                );
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    }
                }
                return Ok(());
            }
        }
        Err(eyre!(
            "Reth forkchoice markers differ from head {head} and finalized {finalized}"
        ))
    }

    async fn import_payload(&self, exec_data: ExecutionData) -> eyre::Result<()> {
        let (status, _) = self
            .engine
            .reth_new_payload(exec_data, true, false)
            .await
            .wrap_err("engine reth_new_payload failed")?;
        match status.status {
            PayloadStatusEnum::Valid => Ok(()),
            PayloadStatusEnum::Invalid { validation_error } => {
                Err(InvalidWire(validation_error).into())
            }
            other => Err(eyre!("engine has not validated payload: {other:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_transfer_respects_intrinsic_and_block_gas_limits() {
        use alloy_consensus::{SignableTransaction, TxEip1559};
        use alloy_primitives::TxKind;
        use alloy_signer::SignerSync;
        use alloy_signer_local::PrivateKeySigner;
        let spec = build_chain_spec(424242, 1_000_000, vec![]);
        let env = EthEvmConfig::new(spec.clone())
            .evm_env(spec.genesis_header())
            .unwrap();
        let rules = env.transaction_validation_gas_rules();
        let signer = PrivateKeySigner::from_slice(&[0x11; 32]).unwrap();
        for (gas_limit, valid) in [(20_999, false), (21_000, true), (30_000_001, false)] {
            let tx = TxEip1559 {
                gas_limit,
                to: TxKind::Call(Address::repeat_byte(0x22)),
                ..Default::default()
            };
            let sig = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
            let signed = TransactionSigned::Eip1559(tx.into_signed(sig));
            assert_eq!(
                fits_force_envelope(&signed, signer.address(), 30_000_000, &rules),
                valid
            );
        }
    }

    #[test]
    fn wire_claims_match_execution_and_stored_header() {
        use alloy_consensus::{SignableTransaction, TxEip1559};
        use alloy_primitives::TxKind;
        use alloy_signer::SignerSync;
        use alloy_signer_local::PrivateKeySigner;
        let signer = PrivateKeySigner::from_slice(&[0x11; 32]).unwrap();
        let make_tx = |nonce| {
            let tx = TxEip1559 {
                chain_id: 424242,
                nonce,
                max_priority_fee_per_gas: 1_000_000_000,
                max_fee_per_gas: 2_000_000_000,
                gas_limit: 21_000,
                to: TxKind::Call(Address::repeat_byte(0x22)),
                ..Default::default()
            };
            let sig = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
            TransactionSigned::Eip1559(tx.into_signed(sig)).encoded_2718()
        };
        let mut header = alloy_consensus::Header::default();
        let raw_txs = vec![make_tx(0), make_tx(1)];
        header.transactions_root = alloy_consensus::proofs::ordered_trie_root_encoded(&raw_txs);
        header.extra_data = Bytes::from_static(b"v1");
        header.gas_used = 42_000;
        header.base_fee_per_gas = Some(1_000_000_000);
        let header = SealedHeader::seal_slow(header);
        let wire = SoftBlockWire {
            number: header.number,
            hash: header.hash(),
            parent_hash: header.parent_hash,
            state_root: header.state_root,
            fee_recipient: header.beneficiary,
            timestamp: header.timestamp,
            version: "v1".into(),
            extra_data: b"v1".to_vec(),
            raw_txs,
            gas_used: 42_000,
            base_fee_per_gas: 1_000_000_000,
        };
        verify_wire_header(&wire, &header).unwrap();
        let mut incorrect = wire.clone();
        incorrect.raw_txs.reverse();
        assert!(verify_wire_header(&incorrect, &header).is_err());
        let mut wrong_root = wire.clone();
        wrong_root.state_root = B256::repeat_byte(33);
        assert!(verify_wire_header(&wrong_root, &header).is_err());
        let mut bad_gas = wire.clone();
        bad_gas.gas_used = 40;
        assert!(verify_wire_header(&bad_gas, &header).is_err());
        let mut bad_base_fee = wire;
        bad_base_fee.base_fee_per_gas = 17;
        assert!(verify_wire_header(&bad_base_fee, &header).is_err());
    }

    #[test]
    fn build_chain_spec_populates_genesis_config_and_orders_forces_by_sender_nonce_and_mandatory_fee() {
        let spec = build_chain_spec(424242, 1_700_000_000, vec![]);
        let cfg = &spec.genesis().config;
        assert_eq!(cfg.chain_id, 424242);
        assert_eq!(cfg.cancun_time, Some(0));
        assert_eq!(cfg.prague_time, Some(0));
        assert!(!cfg.blob_schedule.is_empty());

        let alice = Address::repeat_byte(0xaa);
        let bob = Address::repeat_byte(0xbb);
        let mk = |sender: Address, nonce: u64, max_fee: u128, byte: u8| PendingForce {
            tx_hash: B256::repeat_byte(byte),
            sender,
            raw_tx: vec![2],
            value: U256::ZERO,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 21_000,
            nonce,
            forced_at_obyte_ts: 1000,
            forced_at_mci: 10,
            eligible_at_mci: None,
        };
        let pending = vec![
            mk(alice, 5, 1_500_000_000, 1),
            mk(bob, 0, 2_500_000_000, 2),
            mk(alice, 4, 1_500_000_000, 3),
        ];
        let ordered: Vec<(Address, u64)> = order_pending_forces_by_sender_nonce(&pending)
            .into_iter()
            .map(|f| (f.sender, f.nonce))
            .collect();
        assert_eq!(ordered, vec![(alice, 4), (bob, 0), (alice, 5)]);

        // Mandatory fee prioritization puts Bob's mandatory force ahead of Alice's optional forces
        // while keeping Alice's nonces in ascending order.
        let prioritized: Vec<(Address, u64)> =
            order_forces_prioritizing_mandatory(&pending, 2_000_000_000)
                .into_iter()
                .map(|f| (f.sender, f.nonce))
                .collect();
        assert_eq!(prioritized, vec![(bob, 0), (alice, 4), (alice, 5)]);
    }
}
