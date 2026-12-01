use std::collections::{BTreeMap, HashSet, VecDeque};

use alloy_consensus::transaction::SignerRecoverable;
use alloy_consensus::{EthereumTxEnvelope, Transaction, TxEip4844, TxEnvelope};
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_RAW_TX_BYTES: usize = 131_072;
pub const MAX_FORCE_RAW_TX_BYTES: usize = 16_384;
pub const MAX_INITCODE_BYTES: usize = 49_152;
pub const DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI: u128 = 1_000_000_000;
pub const DEFAULT_CENSORSHIP_TIMEOUT_SECS: u64 = 60;
pub const MAX_PENDING_FORCES: usize = 4096;
pub const MAX_PENDING_FORCES_PER_SENDER: usize = 4;
pub const FORCE_EXPIRY_SECS: u64 = 3600;
pub const MAX_RETIRED_FORCES: usize = 65_536;

#[derive(Debug, Error)]
pub enum ForceError {
    #[error("raw transaction exceeds maximum allowed size")]
    TxTooLarge,
    #[error("empty raw transaction")]
    EmptyTx,
    #[error("invalid hex encoding: {0}")]
    BadHex(String),
    #[error("EIP-2718 decode error: {0}")]
    Decode(String),
    #[error("unsupported transaction type: {0:#x}")]
    UnsupportedTxType(u8),
    #[error("gas_limit must be greater than zero")]
    ZeroGasLimit,
    #[error("gas_limit {0} below 21000 intrinsic minimum")]
    GasLimitTooLow(u64),
    #[error("wrong chain_id: expected {expected}, got {got:?}")]
    WrongChainId { expected: u64, got: Option<u64> },
    #[error("EIP-3860 initcode too large: {0} > {MAX_INITCODE_BYTES}")]
    InitcodeTooLarge(usize),
    #[error("max_priority_fee_per_gas ({priority}) exceeds max_fee_per_gas ({max_fee})")]
    PriorityFeeAboveMaxFee { priority: u128, max_fee: u128 },
    #[error("priority fee too low: {got} < {min} wei")]
    FeeTooLow { got: u128, min: u128 },
    #[error("invalid signature: {0}")]
    BadSignature(String),
    #[error("BP batch censored mandatory forced tx {0}")]
    CensorshipViolation(B256),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedForceTx {
    pub tx_hash: B256,
    pub sender: Address,
    pub raw_tx: Vec<u8>,
    pub value: U256,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub gas_limit: u64,
    pub nonce: u64,
}

impl ValidatedForceTx {
    pub fn max_cost(&self) -> Option<U256> {
        U256::from(self.gas_limit)
            .checked_mul(U256::from(self.max_fee_per_gas))?
            .checked_add(self.value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingForce {
    pub tx_hash: B256,
    pub sender: Address,
    #[serde(with = "crate::bytes_serde::base64_bytes")]
    pub raw_tx: Vec<u8>,
    #[serde(default, skip_serializing_if = "U256::is_zero")]
    pub value: U256,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub gas_limit: u64,
    pub nonce: u64,
    pub forced_at_obyte_ts: u64,
    pub forced_at_mci: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eligible_at_mci: Option<u64>,
}

impl PendingForce {
    pub fn effective_mci(&self) -> u64 {
        self.eligible_at_mci
            .unwrap_or(self.forced_at_mci)
            .max(self.forced_at_mci)
    }

    pub fn max_cost(&self) -> Option<U256> {
        let inferred_value = if self.value.is_zero() {
            TxEnvelope::decode_2718_exact(&self.raw_tx)
                .map(|env| env.value())
                .unwrap_or(U256::ZERO)
        } else {
            self.value
        };
        U256::from(self.gas_limit)
            .checked_mul(U256::from(self.max_fee_per_gas))?
            .checked_add(inferred_value)
    }
}

/// Decodes a hex string into raw transaction bytes with a pre-decode length check.
pub fn decode_raw_tx_hex(hex_str: &str, max_bytes: usize) -> Result<Vec<u8>, ForceError> {
    let trimmed = hex_str.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.is_empty() {
        return Err(ForceError::EmptyTx);
    }
    if clean.len() > max_bytes.saturating_mul(2) {
        return Err(ForceError::TxTooLarge);
    }
    hex::decode(clean).map_err(|e| ForceError::BadHex(e.to_string()))
}

pub type SupportedSignedTx = EthereumTxEnvelope<TxEip4844>;

/// Decodes and validates a standard L2 EIP-2718 transaction (rejecting EIP-4844,
/// invalid gas envelopes, oversized initcode, and recovering the sender).
pub fn decode_supported_tx_2718(
    raw_tx: &[u8],
    max_bytes: usize,
) -> Result<(SupportedSignedTx, Address), ForceError> {
    if raw_tx.is_empty() {
        return Err(ForceError::EmptyTx);
    }
    if raw_tx.len() > max_bytes {
        return Err(ForceError::TxTooLarge);
    }
    let envelope = SupportedSignedTx::decode_2718_exact(raw_tx)
        .map_err(|e| ForceError::Decode(e.to_string()))?;
    if envelope.is_eip4844() {
        return Err(ForceError::UnsupportedTxType(envelope.tx_type() as u8));
    }
    if envelope.gas_limit() == 0 {
        return Err(ForceError::ZeroGasLimit);
    }
    if envelope.gas_limit() < 21_000 {
        return Err(ForceError::GasLimitTooLow(envelope.gas_limit()));
    }
    if envelope.nonce() == u64::MAX {
        return Err(ForceError::Decode("nonce u64::MAX is invalid".into()));
    }
    if envelope
        .authorization_list()
        .is_some_and(|list| list.is_empty())
    {
        return Err(ForceError::Decode(
            "empty EIP-7702 authorization list".into(),
        ));
    }
    if envelope.is_create() && envelope.input().len() > MAX_INITCODE_BYTES {
        return Err(ForceError::InitcodeTooLarge(envelope.input().len()));
    }
    let max_fee = envelope.max_fee_per_gas();
    if let Some(prio) = envelope.max_priority_fee_per_gas()
        && prio > max_fee
    {
        return Err(ForceError::PriorityFeeAboveMaxFee {
            priority: prio,
            max_fee,
        });
    }
    let sender = envelope
        .recover_signer()
        .map_err(|e| ForceError::BadSignature(e.to_string()))?;
    Ok((envelope, sender))
}

pub fn validate_force_tx(
    raw_tx: &[u8],
    expected_chain_id: u64,
    min_priority_fee_wei: u128,
) -> Result<ValidatedForceTx, ForceError> {
    let (envelope, sender) = decode_supported_tx_2718(raw_tx, MAX_FORCE_RAW_TX_BYTES)?;
    let got_chain = envelope.chain_id();
    if got_chain != Some(expected_chain_id) {
        return Err(ForceError::WrongChainId {
            expected: expected_chain_id,
            got: got_chain,
        });
    }
    let max_fee = envelope.max_fee_per_gas();
    let max_prio = envelope.max_priority_fee_per_gas().unwrap_or(max_fee);
    if max_prio < min_priority_fee_wei {
        return Err(ForceError::FeeTooLow {
            got: max_prio,
            min: min_priority_fee_wei,
        });
    }

    Ok(ValidatedForceTx {
        tx_hash: *envelope.tx_hash(),
        sender,
        raw_tx: raw_tx.to_vec(),
        value: envelope.value(),
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: max_prio,
        gas_limit: envelope.gas_limit(),
        nonce: envelope.nonce(),
    })
}

fn is_valid_fee_replacement(prev: &PendingForce, next: &ValidatedForceTx) -> bool {
    let req_max = prev
        .max_fee_per_gas
        .saturating_add(prev.max_fee_per_gas / 10)
        .max(prev.max_fee_per_gas.saturating_add(1));
    let req_prio = prev
        .max_priority_fee_per_gas
        .saturating_add(prev.max_priority_fee_per_gas / 10)
        .max(prev.max_priority_fee_per_gas.saturating_add(1));
    next.max_fee_per_gas >= req_max && next.max_priority_fee_per_gas >= req_prio
}

#[derive(Debug, Clone)]
pub struct ForceRegistry {
    pending: BTreeMap<B256, PendingForce>,
    retired: HashSet<B256>,
    retired_order: VecDeque<B256>,
    censorship_timeout_secs: u64,
    min_priority_fee_wei: u128,
}

impl ForceRegistry {
    pub fn new(censorship_timeout_secs: u64, min_priority_fee_wei: u128) -> Self {
        Self {
            pending: BTreeMap::new(),
            retired: HashSet::new(),
            retired_order: VecDeque::new(),
            censorship_timeout_secs: censorship_timeout_secs.max(1),
            min_priority_fee_wei,
        }
    }

    fn record_retired(&mut self, tx_hash: B256) {
        if self.retired.insert(tx_hash) {
            self.retired_order.push_back(tx_hash);
            while self.retired_order.len() > MAX_RETIRED_FORCES {
                if let Some(evicted) = self.retired_order.pop_front() {
                    self.retired.remove(&evicted);
                }
            }
        }
    }

    fn is_expired_at(&self, start_ts: u64, now_obyte_ts: u64) -> bool {
        now_obyte_ts >= start_ts.saturating_add(self.censorship_timeout_secs)
    }

    fn is_ttl_expired(forced_at_obyte_ts: u64, eval_obyte_ts: u64) -> bool {
        forced_at_obyte_ts > 0
            && eval_obyte_ts >= forced_at_obyte_ts.saturating_add(FORCE_EXPIRY_SECS)
    }

    pub fn retired(&self) -> Vec<B256> {
        self.retired_order.iter().copied().collect()
    }

    pub fn restore_pending(&mut self, items: Vec<PendingForce>) {
        for mut item in items {
            if self.retired.contains(&item.tx_hash) {
                continue;
            }
            if item.value.is_zero()
                && let Ok(env) = TxEnvelope::decode_2718_exact(&item.raw_tx)
            {
                item.value = env.value();
            }
            self.pending.insert(item.tx_hash, item);
        }
    }

    pub fn set_min_priority_fee_wei(&mut self, min_priority_fee_wei: u128) {
        self.min_priority_fee_wei = min_priority_fee_wei;
    }

    pub fn sender_reserved_cost(&self, sender: Address, exclude_tx: Option<B256>) -> Option<U256> {
        let mut total = U256::ZERO;
        for f in self.pending.values() {
            if f.sender == sender && Some(f.tx_hash) != exclude_tx {
                total = total.checked_add(f.max_cost()?)?;
            }
        }
        Some(total)
    }

    fn retire_sender_from_nonce(&mut self, sender: Address, min_nonce: u64) -> usize {
        let mut doomed: Vec<(u64, B256)> = self
            .pending
            .values()
            .filter(|f| f.sender == sender && f.nonce >= min_nonce)
            .map(|f| (f.nonce, f.tx_hash))
            .collect();
        doomed.sort_unstable();
        let count = doomed.len();
        for (_, h) in doomed {
            self.pending.remove(&h);
            self.record_retired(h);
        }
        count
    }

    fn sender_active_nonces(&self, sender: Address, min_nonce: u64) -> Vec<u64> {
        let mut nonces: Vec<u64> = self
            .pending
            .values()
            .filter(|f| f.sender == sender && f.nonce >= min_nonce)
            .map(|f| f.nonce)
            .collect();
        nonces.sort_unstable();
        nonces
    }

    fn sender_expired_cutoff(
        &self,
        sender: Address,
        min_nonce: u64,
        eval_obyte_ts: u64,
    ) -> Option<u64> {
        self.pending
            .values()
            .filter(|f| {
                f.sender == sender
                    && f.nonce >= min_nonce
                    && Self::is_ttl_expired(f.forced_at_obyte_ts, eval_obyte_ts)
            })
            .map(|f| f.nonce)
            .min()
    }

    fn retire_sender_expired_deterministic(
        &mut self,
        sender: Address,
        min_nonce: u64,
        eval_obyte_ts: u64,
    ) -> usize {
        let Some(cutoff) = self.sender_expired_cutoff(sender, min_nonce, eval_obyte_ts) else {
            return 0;
        };
        self.retire_sender_from_nonce(sender, cutoff)
    }

    /// Deterministically retires pending forces that have exceeded `FORCE_EXPIRY_SECS`
    /// strictly measured against a stabilized L1 Obyte event timestamp,
    /// cascading to dependent higher nonces of the same sender so no nonce gaps remain.
    pub fn retire_expired_deterministic(&mut self, event_obyte_ts: u64) -> usize {
        let mut min_expired_by_sender: BTreeMap<Address, u64> = BTreeMap::new();
        for f in self.pending.values() {
            if Self::is_ttl_expired(f.forced_at_obyte_ts, event_obyte_ts) {
                min_expired_by_sender
                    .entry(f.sender)
                    .and_modify(|cur| *cur = (*cur).min(f.nonce))
                    .or_insert(f.nonce);
            }
        }
        let mut total = 0usize;
        for (sender, min_nonce) in min_expired_by_sender {
            total += self.retire_sender_from_nonce(sender, min_nonce);
        }
        total
    }

    fn promote_higher_sender_nonces(&mut self, sender: Address, newly_filled_nonce: u64, mci: u64, obyte_ts: u64) {
        for f in self.pending.values_mut() {
            if f.sender == sender && f.nonce > newly_filled_nonce {
                if mci > f.effective_mci() {
                    f.eligible_at_mci = Some(mci);
                }
                if obyte_ts > f.forced_at_obyte_ts {
                    f.forced_at_obyte_ts = obyte_ts;
                }
            }
        }
    }

    fn ensure_global_capacity(
        &mut self,
        incoming_sender: Address,
        incoming_max_fee: u128,
        event_obyte_ts: u64,
    ) -> bool {
        if self.pending.len() < MAX_PENDING_FORCES {
            return true;
        }
        self.retire_expired_deterministic(event_obyte_ts);
        if self.pending.len() < MAX_PENDING_FORCES {
            return true;
        }
        let Some((evict_sender, evict_nonce)) = self
            .pending
            .values()
            .filter(|f| f.sender != incoming_sender)
            .min_by_key(|f| {
                (
                    f.max_fee_per_gas,
                    f.max_priority_fee_per_gas,
                    std::cmp::Reverse(f.nonce),
                    f.forced_at_mci,
                    f.tx_hash,
                )
            })
            .filter(|lowest| incoming_max_fee > lowest.max_fee_per_gas)
            .map(|lowest| (lowest.sender, lowest.nonce))
        else {
            return false;
        };
        // Evict the chosen entry and any dependent higher nonces of that sender so
        // fee-based eviction never leaves a non-contiguous nonce gap.
        self.retire_sender_from_nonce(evict_sender, evict_nonce);
        true
    }

    /// Read-only preflight check matching `admit_force_checked` so `ochain_submitForce` can reject
    /// duplicate, non-sequential nonce, or cumulatively underfunded submissions before L1 publication.
    pub fn can_admit_force_checked(
        &self,
        validated: &ValidatedForceTx,
        account_nonce: u64,
        account_balance: U256,
        required_max_fee_wei: u128,
        obyte_ts: u64,
    ) -> Result<(), &'static str> {
        if self.retired.contains(&validated.tx_hash) || self.pending.contains_key(&validated.tx_hash)
        {
            return Err("forced transaction already pending or retired");
        }
        let min_required_fee = required_max_fee_wei.max(self.min_priority_fee_wei);
        if validated.max_fee_per_gas < min_required_fee {
            return Err("max_fee_per_gas below mandatory force floor");
        }
        if validated.nonce < account_nonce {
            return Err("forced transaction nonce outside sender admission window");
        }
        let expired_cutoff = self.sender_expired_cutoff(validated.sender, account_nonce, obyte_ts);
        let is_live_sender_entry = |f: &&PendingForce| {
            f.sender == validated.sender
                && f.nonce >= account_nonce
                && expired_cutoff.is_none_or(|cut| f.nonce < cut)
        };
        let existing_same_nonce = self
            .pending
            .values()
            .filter(is_live_sender_entry)
            .find(|f| f.nonce == validated.nonce);
        if let Some(prev) = existing_same_nonce {
            if !is_valid_fee_replacement(prev, validated) {
                return Err("replacement forced transaction requires >= 10% fee bump");
            }
        } else {
            let mut active_nonces: Vec<u64> = self
                .pending
                .values()
                .filter(is_live_sender_entry)
                .map(|f| f.nonce)
                .collect();
            active_nonces.sort_unstable();
            if active_nonces.len() >= MAX_PENDING_FORCES_PER_SENDER {
                return Err("sender reached maximum pending forced transactions");
            }
            let expected_next_nonce = account_nonce
                .checked_add(active_nonces.len() as u64)
                .ok_or("forced transaction nonce overflow")?;
            let contiguous = active_nonces
                .iter()
                .enumerate()
                .all(|(idx, &n)| n == account_nonce + idx as u64);
            if !contiguous || validated.nonce != expected_next_nonce {
                return Err("forced transaction nonce must equal expected sequential sender nonce");
            }
        }
        let tx_cost = validated
            .max_cost()
            .ok_or("forced transaction max_cost overflow")?;
        let mut prior_cost = U256::ZERO;
        for f in self.pending.values().filter(is_live_sender_entry) {
            if Some(f.tx_hash) != existing_same_nonce.map(|p| p.tx_hash) {
                let item_cost = f
                    .max_cost()
                    .ok_or("sender cumulative force max_cost overflow")?;
                prior_cost = prior_cost
                    .checked_add(item_cost)
                    .ok_or("sender cumulative force max_cost overflow")?;
            }
        }
        let cumulative_cost = prior_cost
            .checked_add(tx_cost)
            .ok_or("sender cumulative force max_cost overflow")?;
        if cumulative_cost > account_balance {
            return Err("insufficient sender balance for cumulative pending forced transactions");
        }
        if existing_same_nonce.is_none() {
            let reclaimable_self = self
                .pending
                .values()
                .filter(|f| {
                    f.sender == validated.sender
                        && (f.nonce < account_nonce
                            || expired_cutoff.is_some_and(|cut| f.nonce >= cut))
                })
                .count();
            if self.pending.len().saturating_sub(reclaimable_self) >= MAX_PENDING_FORCES {
                let has_expired = self.pending.values().any(|f| {
                    f.sender != validated.sender
                        && Self::is_ttl_expired(f.forced_at_obyte_ts, obyte_ts)
                });
                let beats_lowest = self
                    .pending
                    .values()
                    .filter(|f| f.sender != validated.sender)
                    .map(|f| f.max_fee_per_gas)
                    .min()
                    .is_some_and(|lowest| validated.max_fee_per_gas > lowest);
                if !has_expired && !beats_lowest {
                    return Err("force queue is full at higher fee levels");
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn admit_force_checked(
        &mut self,
        validated: ValidatedForceTx,
        account_nonce: u64,
        account_balance: U256,
        required_max_fee_wei: u128,
        obyte_ts: u64,
        mci: u64,
    ) -> bool {
        if self.retired.contains(&validated.tx_hash)
            || self.pending.contains_key(&validated.tx_hash)
        {
            return false;
        }
        let min_required_fee = required_max_fee_wei.max(self.min_priority_fee_wei);
        if validated.max_fee_per_gas < min_required_fee || validated.nonce < account_nonce {
            return false;
        }

        // Clean up any pending entries of this sender already superseded by `account_nonce`
        // or expired by deterministic L1 TTL.
        let stale_self: Vec<B256> = self
            .pending
            .values()
            .filter(|f| f.sender == validated.sender && f.nonce < account_nonce)
            .map(|f| f.tx_hash)
            .collect();
        for h in stale_self {
            self.pending.remove(&h);
            self.record_retired(h);
        }
        self.retire_sender_expired_deterministic(validated.sender, account_nonce, obyte_ts);

        let existing_same_nonce = self
            .pending
            .values()
            .find(|f| f.sender == validated.sender && f.nonce == validated.nonce)
            .cloned();
        if let Some(ref prev) = existing_same_nonce {
            if !is_valid_fee_replacement(prev, &validated) {
                return false;
            }
        } else {
            if self.pending.len() >= MAX_PENDING_FORCES {
                self.retire_expired_deterministic(obyte_ts);
            }
            let active_nonces = self.sender_active_nonces(validated.sender, account_nonce);
            if active_nonces.len() >= MAX_PENDING_FORCES_PER_SENDER {
                return false;
            }
            let Some(expected_next_nonce) = account_nonce.checked_add(active_nonces.len() as u64)
            else {
                return false;
            };
            let contiguous = active_nonces
                .iter()
                .enumerate()
                .all(|(idx, &n)| n == account_nonce + idx as u64);
            if !contiguous || validated.nonce != expected_next_nonce {
                return false;
            }
        }

        let Some(tx_cost) = validated.max_cost() else {
            return false;
        };
        let Some(prior_cost) =
            self.sender_reserved_cost(validated.sender, existing_same_nonce.as_ref().map(|p| p.tx_hash))
        else {
            return false;
        };
        let Some(cumulative_cost) = prior_cost.checked_add(tx_cost) else {
            return false;
        };
        if cumulative_cost > account_balance {
            return false;
        }

        if existing_same_nonce.is_none() {
            if !self.ensure_global_capacity(validated.sender, validated.max_fee_per_gas, obyte_ts) {
                return false;
            }
        } else if let Some(prev) = existing_same_nonce {
            self.pending.remove(&prev.tx_hash);
            self.record_retired(prev.tx_hash);
        }

        self.promote_higher_sender_nonces(validated.sender, validated.nonce, mci, obyte_ts);
        let max_lower_mci = self
            .pending
            .values()
            .filter(|f| f.sender == validated.sender && f.nonce < validated.nonce)
            .map(PendingForce::effective_mci)
            .max()
            .unwrap_or(mci);
        let eligible_at_mci = (max_lower_mci > mci).then_some(max_lower_mci);

        self.pending.insert(
            validated.tx_hash,
            PendingForce {
                tx_hash: validated.tx_hash,
                sender: validated.sender,
                raw_tx: validated.raw_tx,
                value: validated.value,
                max_fee_per_gas: validated.max_fee_per_gas,
                max_priority_fee_per_gas: validated.max_priority_fee_per_gas,
                gas_limit: validated.gas_limit,
                nonce: validated.nonce,
                forced_at_obyte_ts: obyte_ts,
                forced_at_mci: mci,
                eligible_at_mci,
            },
        );
        true
    }

    pub fn admit_force(
        &mut self,
        raw_tx: &[u8],
        chain_id: u64,
        obyte_ts: u64,
        mci: u64,
    ) -> Result<bool, ForceError> {
        let validated = validate_force_tx(raw_tx, chain_id, self.min_priority_fee_wei)?;
        if self.retired.contains(&validated.tx_hash)
            || self.pending.contains_key(&validated.tx_hash)
        {
            return Ok(false);
        }
        self.retire_sender_expired_deterministic(validated.sender, 0, obyte_ts);
        let existing_same_nonce = self
            .pending
            .values()
            .find(|f| f.sender == validated.sender && f.nonce == validated.nonce)
            .cloned();
        if let Some(ref prev) = existing_same_nonce {
            if !is_valid_fee_replacement(prev, &validated) {
                return Ok(false);
            }
            self.pending.remove(&prev.tx_hash);
            self.record_retired(prev.tx_hash);
        } else {
            if self.pending.len() >= MAX_PENDING_FORCES {
                self.retire_expired_deterministic(obyte_ts);
            }
            let sender_nonces = self.sender_active_nonces(validated.sender, 0);
            if sender_nonces.len() >= MAX_PENDING_FORCES_PER_SENDER {
                return Ok(false);
            }
            if let Some(&last_nonce) = sender_nonces.last() {
                let contiguous = sender_nonces.windows(2).all(|w| w[1] == w[0] + 1);
                if !contiguous || Some(validated.nonce) != last_nonce.checked_add(1) {
                    return Ok(false);
                }
            }
            if !self.ensure_global_capacity(validated.sender, validated.max_fee_per_gas, obyte_ts) {
                return Ok(false);
            }
        }
        self.promote_higher_sender_nonces(validated.sender, validated.nonce, mci, obyte_ts);
        let max_lower_mci = self
            .pending
            .values()
            .filter(|f| f.sender == validated.sender && f.nonce < validated.nonce)
            .map(PendingForce::effective_mci)
            .max()
            .unwrap_or(mci);
        let eligible_at_mci = (max_lower_mci > mci).then_some(max_lower_mci);
        self.pending.insert(
            validated.tx_hash,
            PendingForce {
                tx_hash: validated.tx_hash,
                sender: validated.sender,
                raw_tx: validated.raw_tx,
                value: validated.value,
                max_fee_per_gas: validated.max_fee_per_gas,
                max_priority_fee_per_gas: validated.max_priority_fee_per_gas,
                gas_limit: validated.gas_limit,
                nonce: validated.nonce,
                forced_at_obyte_ts: obyte_ts,
                forced_at_mci: mci,
                eligible_at_mci,
            },
        );
        Ok(true)
    }

    /// Marks a forced transaction as included on-chain, retiring it and any earlier
    /// nonces of the same sender that were still pending.
    ///
    /// Non-pending transactions (such as normal mempool transactions) are ignored and
    /// never populate `retired`, preventing ordinary L2 traffic from flushing the bounded
    /// `retired_forces` ring buffer.
    pub fn mark_included(&mut self, tx_hash: B256) {
        if let Some(removed) = self.pending.remove(&tx_hash) {
            self.record_retired(tx_hash);
            let mut earlier: Vec<(u64, B256)> = self
                .pending
                .values()
                .filter(|f| f.sender == removed.sender && f.nonce <= removed.nonce)
                .map(|f| (f.nonce, f.tx_hash))
                .collect();
            earlier.sort_unstable();
            for (_, h) in earlier {
                self.pending.remove(&h);
                self.record_retired(h);
            }
        }
    }

    /// Retires pending forces superseded on-chain by `(sender, <= nonce)` and
    /// advances `eligible_at_mci` of higher-nonce forces whose gap was just closed.
    pub fn mark_included_sender_nonces(&mut self, pairs: &[(Address, u64)], batch_mci: u64) {
        if pairs.is_empty() {
            return;
        }
        let mut max_nonce_by_sender: BTreeMap<Address, u64> = BTreeMap::new();
        for &(sender, nonce) in pairs {
            max_nonce_by_sender
                .entry(sender)
                .and_modify(|cur| *cur = (*cur).max(nonce))
                .or_insert(nonce);
        }
        let mut superseded: Vec<(u64, u64, u64, B256)> = self
            .pending
            .values()
            .filter(|f| {
                max_nonce_by_sender
                    .get(&f.sender)
                    .is_some_and(|&max_nonce| f.nonce <= max_nonce)
            })
            .map(|f| (f.effective_mci(), f.forced_at_obyte_ts, f.nonce, f.tx_hash))
            .collect();
        superseded.sort_unstable();
        for (_, _, _, h) in superseded {
            self.pending.remove(&h);
            self.record_retired(h);
        }
        for f in self.pending.values_mut() {
            if max_nonce_by_sender.contains_key(&f.sender) && batch_mci > f.effective_mci() {
                f.eligible_at_mci = Some(batch_mci);
            }
        }
    }

    pub fn retire_invalid(&mut self, tx_hash: B256) {
        if let Some(removed) = self.pending.remove(&tx_hash) {
            self.record_retired(tx_hash);
            self.retire_sender_from_nonce(removed.sender, removed.nonce);
        } else {
            self.record_retired(tx_hash);
        }
    }

    pub fn pending_sorted_refs(&self) -> Vec<&PendingForce> {
        let mut items: Vec<&PendingForce> = self.pending.values().collect();
        items.sort_by_key(|f| {
            (
                f.effective_mci(),
                f.forced_at_obyte_ts,
                f.nonce,
                f.tx_hash,
            )
        });
        items
    }

    pub fn pending_sorted(&self) -> Vec<PendingForce> {
        self.pending_sorted_refs().into_iter().cloned().collect()
    }

    pub fn pending_before_mci(&self, mci_exclusive: u64) -> Vec<PendingForce> {
        let mut items: Vec<PendingForce> = self
            .pending
            .values()
            .filter(|f| f.effective_mci() < mci_exclusive)
            .cloned()
            .collect();
        items.sort_by_key(|f| {
            (
                f.effective_mci(),
                f.forced_at_obyte_ts,
                f.nonce,
                f.tx_hash,
            )
        });
        items
    }

    pub fn expired_pending_at(&self, peasant_batch_mci: u64, now_obyte_ts: u64) -> Vec<PendingForce> {
        let mut items: Vec<PendingForce> = self
            .pending
            .values()
            .filter(|f| {
                f.effective_mci() < peasant_batch_mci
                    && self.is_expired_at(f.forced_at_obyte_ts, now_obyte_ts)
            })
            .cloned()
            .collect();
        items.sort_by_key(|f| {
            (
                f.effective_mci(),
                f.forced_at_obyte_ts,
                f.nonce,
                f.tx_hash,
            )
        });
        items
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn min_priority_fee_wei(&self) -> u128 {
        self.min_priority_fee_wei
    }

    pub fn censorship_timeout_secs(&self) -> u64 {
        self.censorship_timeout_secs
    }

    pub fn oldest_forced_ts(&self) -> Option<u64> {
        self.pending.values().map(|f| f.forced_at_obyte_ts).min()
    }

    pub fn check_bp_batch_censorship(
        &self,
        bp_batch_mci: u64,
        included_tx_hashes: &HashSet<B256>,
        executable_pending_hashes: &HashSet<B256>,
        batch_min_fee_wei: u128,
    ) -> Result<(), ForceError> {
        let required_max_fee = batch_min_fee_wei.saturating_add(self.min_priority_fee_wei);
        for f in self.pending.values() {
            if f.effective_mci() < bp_batch_mci
                && executable_pending_hashes.contains(&f.tx_hash)
                && f.max_fee_per_gas >= required_max_fee
                && !included_tx_hashes.contains(&f.tx_hash)
            {
                return Err(ForceError::CensorshipViolation(f.tx_hash));
            }
        }
        Ok(())
    }

    /// Oldest executable force that was stable before `peasant_batch_mci` and
    /// has waited at least `censorship_timeout_secs`, provided the BP itself has
    /// stalled for at least `censorship_timeout_secs`.
    pub fn required_peasant_force(
        &self,
        executable_hashes: &HashSet<B256>,
        peasant_batch_mci: u64,
        now_obyte_ts: u64,
        last_valid_bp_obyte_ts: u64,
    ) -> Option<B256> {
        if !self.is_expired_at(last_valid_bp_obyte_ts, now_obyte_ts) {
            return None;
        }
        self.pending
            .values()
            .filter(|f| {
                executable_hashes.contains(&f.tx_hash)
                    && f.effective_mci() < peasant_batch_mci
                    && self.is_expired_at(f.forced_at_obyte_ts, now_obyte_ts)
            })
            .min_by_key(|f| {
                (
                    f.effective_mci(),
                    f.forced_at_obyte_ts,
                    f.nonce,
                    f.tx_hash,
                )
            })
            .map(|f| f.tx_hash)
    }

    pub fn is_peasant_window_open(&self, now_obyte_ts: u64, last_valid_bp_obyte_ts: u64) -> bool {
        let Some(oldest_ts) = self.oldest_forced_ts() else {
            return false;
        };
        self.is_expired_at(oldest_ts, now_obyte_ts)
            && self.is_expired_at(last_valid_bp_obyte_ts, now_obyte_ts)
    }

    pub fn is_peasant_window_open_for(
        &self,
        executable_hashes: &HashSet<B256>,
        now_obyte_ts: u64,
        last_valid_bp_obyte_ts: u64,
    ) -> bool {
        let Some(oldest_ts) = self
            .pending
            .values()
            .filter(|f| executable_hashes.contains(&f.tx_hash))
            .map(|f| f.forced_at_obyte_ts)
            .min()
        else {
            return false;
        };
        self.is_expired_at(oldest_ts, now_obyte_ts)
            && self.is_expired_at(last_valid_bp_obyte_ts, now_obyte_ts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559};
    use alloy_eips::eip2718::Encodable2718;
    use alloy_primitives::TxKind;
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;

    fn signed_raw_tx_with(
        key_byte: u8,
        nonce: u64,
        gas_limit: u64,
        max_fee: u128,
        max_priority: u128,
        value: u64,
    ) -> Vec<u8> {
        let signer = PrivateKeySigner::from_slice(&[key_byte; 32]).expect("signer");
        let tx = TxEip1559 {
            chain_id: 1337,
            nonce,
            max_priority_fee_per_gas: max_priority,
            max_fee_per_gas: max_fee,
            gas_limit,
            to: TxKind::Call(Address::repeat_byte(0x22)),
            value: U256::from(value),
            ..Default::default()
        };
        let sig = signer.sign_hash_sync(&tx.signature_hash()).expect("sign");
        alloy_consensus::TxEnvelope::Eip1559(tx.into_signed(sig)).encoded_2718()
    }

    fn signed_raw_tx(gas_limit: u64, max_fee: u128, max_priority: u128) -> Vec<u8> {
        signed_raw_tx_with(0x11, 0, gas_limit, max_fee, max_priority, 1)
    }

    #[test]
    fn rejects_impossible_fee_and_gas_envelopes() {
        let raw = signed_raw_tx(21_000, 2_000_000_000, 1_000_000_000);
        assert!(validate_force_tx(&raw, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI).is_ok());

        let above_max = signed_raw_tx(21_000, 1_000_000_000, 2_000_000_000);
        assert!(matches!(
            validate_force_tx(&above_max, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI),
            Err(ForceError::PriorityFeeAboveMaxFee { .. })
        ));

        let zero_gas = signed_raw_tx(0, 2_000_000_000, 1_000_000_000);
        assert!(matches!(
            validate_force_tx(&zero_gas, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI),
            Err(ForceError::ZeroGasLimit)
        ));
    }

    #[test]
    fn rejects_oversized_raw_tx_before_decode() {
        let huge = vec![0x02u8; MAX_RAW_TX_BYTES + 1];
        assert!(matches!(
            validate_force_tx(&huge, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI),
            Err(ForceError::TxTooLarge)
        ));
        let over_force_cap = vec![0x02u8; MAX_FORCE_RAW_TX_BYTES + 1];
        assert!(matches!(
            validate_force_tx(&over_force_cap, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI),
            Err(ForceError::TxTooLarge)
        ));
    }

    #[test]
    fn peasant_window_requires_timeout_and_censorship_detection() {
        let mut reg = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        let h = B256::repeat_byte(0x42);
        reg.pending.insert(
            h,
            PendingForce {
                tx_hash: h,
                sender: Address::repeat_byte(0x11),
                raw_tx: vec![2, 1, 2],
                value: U256::ZERO,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_500_000_000,
                gas_limit: 21000,
                nonce: 0,
                forced_at_obyte_ts: 1000,
                forced_at_mci: 10,
                eligible_at_mci: None,
            },
        );
        assert!(!reg.is_peasant_window_open(1059, 1000));
        assert!(reg.is_peasant_window_open(1060, 1000));

        let included = HashSet::new();
        let exec = HashSet::from([h]);
        assert!(matches!(
            reg.check_bp_batch_censorship(12, &included, &exec, 1_000_000_000),
            Err(ForceError::CensorshipViolation(_))
        ));
        let included_ok = HashSet::from([h]);
        assert!(
            reg.check_bp_batch_censorship(12, &included_ok, &exec, 1_000_000_000)
                .is_ok()
        );
        // Same-MCI peasant batch must never open the escape window before stabilization ordering.
        assert_eq!(reg.required_peasant_force(&exec, 10, 1060, 1000), None);
        assert_eq!(reg.required_peasant_force(&exec, 11, 1060, 1000), Some(h));
        // A force whose max_fee_per_gas leaves zero tip above base_fee is not mandatory.
        assert!(
            reg.check_bp_batch_censorship(12, &included, &exec, 1_500_000_000)
                .is_ok()
        );
    }

    #[test]
    fn queue_caps_eip4844_base64_and_peasant_window_per_exec() {
        let signer_4844 = PrivateKeySigner::from_slice(&[0x11u8; 32]).expect("signer");
        let tx_4844 = alloy_consensus::TxEip4844 {
            chain_id: 1337,
            nonce: 0,
            gas_limit: 21_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_500_000_000,
            max_fee_per_blob_gas: 1_000_000_000,
            blob_versioned_hashes: vec![B256::repeat_byte(0x01)],
            to: Address::repeat_byte(0x22),
            ..Default::default()
        };
        let sig_4844 = signer_4844
            .sign_hash_sync(&tx_4844.signature_hash())
            .expect("sign");
        let raw_4844 = alloy_consensus::TxEnvelope::Eip4844(
            alloy_consensus::TxEip4844Variant::TxEip4844(tx_4844).into_signed(sig_4844),
        )
        .encoded_2718();
        assert!(matches!(
            validate_force_tx(&raw_4844, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI),
            Err(ForceError::UnsupportedTxType(0x03))
        ));

        let mut reg = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        let h_stale = B256::repeat_byte(0x01);
        let h_fresh = B256::repeat_byte(0x02);
        let mk_entry = |tx_hash: B256, ts: u64, nonce: u64, raw: Vec<u8>| PendingForce {
            tx_hash,
            sender: Address::repeat_byte(0x11),
            raw_tx: raw,
            value: U256::ZERO,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_500_000_000,
            gas_limit: 21_000,
            nonce,
            forced_at_obyte_ts: ts,
            forced_at_mci: 10,
            eligible_at_mci: None,
        };
        let older_non_exec = mk_entry(h_stale, 900, 0, vec![0x02, 0xaa]);
        reg.pending.insert(h_stale, older_non_exec);
        reg.pending
            .insert(h_fresh, mk_entry(h_fresh, 1000, 1, vec![0x02, 0xbb]));
        let exec = HashSet::from([h_fresh]);
        assert!(!reg.is_peasant_window_open_for(&exec, 1059, 950));
        assert!(reg.is_peasant_window_open_for(&exec, 1060, 950));

        // Base64 serde check on PendingForce::raw_tx
        let encoded = serde_json::to_string(&reg.pending[&h_fresh]).expect("json");
        assert!(encoded.contains("\"raw_tx\":\"Ars=\""));
        let decoded: PendingForce = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded.raw_tx, vec![0x02, 0xbb]);

        // Per-sender pending limit check (MAX_PENDING_FORCES_PER_SENDER = 4)
        let signer = PrivateKeySigner::from_slice(&[0x22u8; 32]).expect("signer");
        let mut cap_reg = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        for nonce in 0..=MAX_PENDING_FORCES_PER_SENDER as u64 {
            let tx = TxEip1559 {
                chain_id: 1337,
                nonce,
                max_priority_fee_per_gas: 1_500_000_000,
                max_fee_per_gas: 2_000_000_000,
                gas_limit: 21_000,
                to: TxKind::Call(Address::repeat_byte(0x22)),
                ..Default::default()
            };
            let sig = signer.sign_hash_sync(&tx.signature_hash()).expect("sign");
            let raw = alloy_consensus::TxEnvelope::Eip1559(tx.into_signed(sig)).encoded_2718();
            let res = cap_reg.admit_force(&raw, 1337, 1000 + nonce, 10 + nonce);
            if nonce < MAX_PENDING_FORCES_PER_SENDER as u64 {
                assert!(
                    matches!(res, Ok(true)),
                    "unexpected at nonce {nonce}: {res:?}"
                );
            } else {
                assert!(
                    matches!(res, Ok(false)),
                    "expected cap at nonce {nonce}: {res:?}"
                );
            }
        }
    }

    #[test]
    fn admit_force_checked_enforces_strict_sequential_nonces_cumulative_balance_and_replacement() {
        let mut reg = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        let raw_n0 = signed_raw_tx_with(0x33, 0, 21_000, 3_000_000_000, 1_500_000_000, 100);
        let raw_n1 = signed_raw_tx_with(0x33, 1, 21_000, 3_000_000_000, 1_500_000_000, 100);
        let raw_n2 = signed_raw_tx_with(0x33, 2, 21_000, 3_000_000_000, 1_500_000_000, 100);
        let val_n0 = validate_force_tx(&raw_n0, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI).unwrap();
        let val_n1 = validate_force_tx(&raw_n1, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI).unwrap();
        let val_n2 = validate_force_tx(&raw_n2, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI).unwrap();
        let one_tx_cost = val_n0.max_cost().unwrap();
        let bal_two = one_tx_cost * U256::from(2u64);

        // Skipping nonce=0 when account_nonce=0 must be rejected in both preflight and admission.
        assert_eq!(
            reg.can_admit_force_checked(&val_n1, 0, bal_two, 2_000_000_000, 1000),
            Err("forced transaction nonce must equal expected sequential sender nonce")
        );
        assert!(!reg.admit_force_checked(val_n1.clone(), 0, bal_two, 2_000_000_000, 1000, 10));

        // Admit sequential nonce=0 at mci=10, then reject skipping nonce=1 to nonce=2.
        assert!(reg.can_admit_force_checked(&val_n0, 0, bal_two, 2_000_000_000, 1000).is_ok());
        assert!(reg.admit_force_checked(val_n0.clone(), 0, bal_two, 2_000_000_000, 1000, 10));
        assert_eq!(
            reg.can_admit_force_checked(&val_n2, 0, bal_two, 2_000_000_000, 1001),
            Err("forced transaction nonce must equal expected sequential sender nonce")
        );
        assert!(!reg.admit_force_checked(val_n2.clone(), 0, bal_two, 2_000_000_000, 1001, 11));

        // Admit sequential nonce=1 at mci=11.
        assert!(reg.admit_force_checked(val_n1.clone(), 0, bal_two, 2_000_000_000, 1005, 11));

        // Duplicate same-nonce without >=10% bump is rejected with exact 10% error message.
        let raw_n0_dup = signed_raw_tx_with(0x33, 0, 21_000, 3_000_000_000, 1_500_000_000, 200);
        let val_n0_dup =
            validate_force_tx(&raw_n0_dup, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI).unwrap();
        assert_eq!(
            reg.can_admit_force_checked(&val_n0_dup, 0, bal_two, 2_000_000_000, 1006),
            Err("replacement forced transaction requires >= 10% fee bump")
        );
        assert!(!reg.admit_force_checked(val_n0_dup, 0, bal_two, 2_000_000_000, 1006, 12));

        // Replacing nonce=0 with >=10% bump at mci=16 promotes nonce=1's eligible_at_mci to 16.
        let raw_n0_bump = signed_raw_tx_with(0x33, 0, 21_000, 3_300_000_000, 1_650_000_000, 100);
        let val_n0_bump =
            validate_force_tx(&raw_n0_bump, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI).unwrap();
        let bumped_bal = val_n0_bump.max_cost().unwrap() + one_tx_cost;
        assert!(
            reg.can_admit_force_checked(&val_n0_bump, 0, bumped_bal, 2_000_000_000, 1020)
                .is_ok()
        );
        assert!(reg.admit_force_checked(val_n0_bump, 0, bumped_bal, 2_000_000_000, 1020, 16));

        let n1_entry = reg.pending.get(&val_n1.tx_hash).unwrap();
        assert_eq!(n1_entry.effective_mci(), 16);
        assert_eq!(n1_entry.forced_at_obyte_ts, 1020);
        let exec = HashSet::from([val_n1.tx_hash]);
        assert!(
            reg.check_bp_batch_censorship(15, &HashSet::new(), &exec, 1_000_000_000)
                .is_ok()
        );

        // Third sequential tx (nonce=2) exceeds cumulative balance `bumped_bal` and is rejected.
        assert!(!reg.admit_force_checked(val_n2, 0, bumped_bal, 2_000_000_000, 1025, 17));
    }

    #[test]
    fn admit_force_and_global_eviction_never_create_sender_nonce_gaps() {
        // 1. Stateless `admit_force` rejects gaps and backward nonces.
        let mut stateless = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        let raw1 = signed_raw_tx_with(0x44, 1, 21_000, 2_000_000_000, 1_000_000_000, 0);
        let raw0 = signed_raw_tx_with(0x44, 0, 21_000, 2_000_000_000, 1_000_000_000, 0);
        let raw3 = signed_raw_tx_with(0x44, 3, 21_000, 2_000_000_000, 1_000_000_000, 0);
        let raw2 = signed_raw_tx_with(0x44, 2, 21_000, 2_000_000_000, 1_000_000_000, 0);
        assert!(stateless.admit_force(&raw1, 1337, 100, 10).unwrap());
        assert!(!stateless.admit_force(&raw0, 1337, 101, 11).unwrap());
        assert!(!stateless.admit_force(&raw3, 1337, 102, 12).unwrap());
        assert!(stateless.admit_force(&raw2, 1337, 103, 13).unwrap());

        // 2. Global capacity eviction:
        //    - Sender A has equal-fee chain [0, 1] @ 2 gwei -> evicts tail nonce=1 first, keeping [0].
        //    - Sender B has fee-shielded chain [0 @ 2.5 gwei, 1 @ 50 gwei] -> cascade-evicts [0, 1], leaving [].
        let mut reg = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        let sender_a = Address::repeat_byte(0xa1);
        let sender_b = Address::repeat_byte(0xb2);

        let insert_dummy =
            |reg: &mut ForceRegistry, tag: u16, sender: Address, nonce: u64, max_fee: u128| {
                let mut hash_bytes = [0u8; 32];
                hash_bytes[0..2].copy_from_slice(&tag.to_be_bytes());
                let h = B256::from(hash_bytes);
                reg.pending.insert(
                    h,
                    PendingForce {
                        tx_hash: h,
                        sender,
                        raw_tx: vec![0x02, 0x01],
                        value: U256::ZERO,
                        max_fee_per_gas: max_fee,
                        max_priority_fee_per_gas: DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
                        gas_limit: 21_000,
                        nonce,
                        forced_at_obyte_ts: 1_000 + nonce,
                        forced_at_mci: 10 + nonce,
                        eligible_at_mci: None,
                    },
                );
            };

        insert_dummy(&mut reg, 1, sender_a, 0, 2_000_000_000);
        insert_dummy(&mut reg, 2, sender_a, 1, 2_000_000_000);
        insert_dummy(&mut reg, 3, sender_b, 0, 2_500_000_000);
        insert_dummy(&mut reg, 4, sender_b, 1, 50_000_000_000);
        for i in 4..MAX_PENDING_FORCES {
            let mut addr = [0u8; 20];
            addr[0] = 0xc0;
            addr[1..3].copy_from_slice(&(i as u16).to_be_bytes());
            insert_dummy(
                &mut reg,
                100 + i as u16,
                Address::from(addr),
                0,
                20_000_000_000,
            );
        }
        assert_eq!(reg.len(), MAX_PENDING_FORCES);

        // First high-fee admission evicts Sender A's tail (nonce=1), keeping Sender A contiguous at [0].
        let v1_raw = signed_raw_tx_with(0x55, 0, 21_000, 10_000_000_000, 2_000_000_000, 0);
        let v1 = validate_force_tx(&v1_raw, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI).unwrap();
        let rich = U256::from(10u128.pow(18));
        assert!(reg.admit_force_checked(v1, 0, rich, 2_000_000_000, 1_005, 12));
        assert_eq!(reg.sender_active_nonces(sender_a, 0), vec![0]);

        // Second high-fee admission evicts Sender A's remaining [0].
        let v2_raw = signed_raw_tx_with(0x56, 0, 21_000, 10_000_000_000, 2_000_000_000, 0);
        let v2 = validate_force_tx(&v2_raw, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI).unwrap();
        assert!(reg.admit_force_checked(v2, 0, rich, 2_000_000_000, 1_006, 12));
        assert!(reg.sender_active_nonces(sender_a, 0).is_empty());

        // Third high-fee admission hits Sender B's shielded [0 @ 2.5 gwei, 1 @ 50 gwei] and
        // cascade-evicts BOTH nonces so Sender B is never left with an unexecutable [1] gap!
        let v3_raw = signed_raw_tx_with(0x57, 0, 21_000, 10_000_000_000, 2_000_000_000, 0);
        let v3 = validate_force_tx(&v3_raw, 1337, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI).unwrap();
        assert!(reg.admit_force_checked(v3, 0, rich, 2_000_000_000, 1_007, 12));
        assert!(reg.sender_active_nonces(sender_b, 0).is_empty());
    }

    #[test]
    fn retire_invalid_mark_included_and_self_expiry_never_strand_gapped_nonces() {
        let rich = U256::from(10u128.pow(18));

        // 1. `retire_invalid` on nonce=0 cascades to nonce=1 so the sender is not locked out.
        let mut reg = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        let s_n0 = validate_force_tx(
            &signed_raw_tx_with(0x66, 0, 21_000, 2_000_000_000, 1_000_000_000, 0),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        let s_n1 = validate_force_tx(
            &signed_raw_tx_with(0x66, 1, 21_000, 10_000_000_000, 2_000_000_000, 0),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        let sender_s = s_n0.sender;
        let s_n0_hash = s_n0.tx_hash;
        assert!(reg.admit_force_checked(s_n0, 0, rich, 1_000_000_000, 1_000, 10));
        assert!(reg.admit_force_checked(s_n1, 0, rich, 1_000_000_000, 2_000, 11));
        assert_eq!(reg.sender_active_nonces(sender_s, 0), vec![0, 1]);

        reg.retire_invalid(s_n0_hash);
        assert!(reg.sender_active_nonces(sender_s, 0).is_empty());
        assert_eq!(reg.len(), 0);

        let s_n0_fresh = validate_force_tx(
            &signed_raw_tx_with(0x66, 0, 21_000, 20_000_000_000, 2_000_000_000, 1),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        assert!(
            reg.can_admit_force_checked(&s_n0_fresh, 0, rich, 5_000_000_000, 4_601)
                .is_ok()
        );
        assert!(reg.admit_force_checked(s_n0_fresh, 0, rich, 5_000_000_000, 4_601, 12));

        // 2. `mark_included` on nonce=1 retires <= 1 and leaves [2] contiguous at account_nonce=2.
        let s_n1_fresh = validate_force_tx(
            &signed_raw_tx_with(0x66, 1, 21_000, 20_000_000_000, 2_000_000_000, 1),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        let s_n2_fresh = validate_force_tx(
            &signed_raw_tx_with(0x66, 2, 21_000, 20_000_000_000, 2_000_000_000, 1),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        let s_n1_hash = s_n1_fresh.tx_hash;
        assert!(reg.admit_force_checked(s_n1_fresh, 0, rich, 5_000_000_000, 4_602, 13));
        assert!(reg.admit_force_checked(s_n2_fresh, 0, rich, 5_000_000_000, 4_603, 14));
        reg.mark_included(s_n1_hash);
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.sender_active_nonces(sender_s, 2), vec![2]);

        // 3. Below 4096 entries, expired sender entries are retired/ignored so nonce=2 cannot stack
        //    onto an expired nonce=0 and a fresh nonce=0 needs no +10% bump over the expired entry.
        let mut ttl_reg = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        let t_n0 = validate_force_tx(
            &signed_raw_tx_with(0x67, 0, 21_000, 50_000_000_000, 5_000_000_000, 0),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        let t_n1 = validate_force_tx(
            &signed_raw_tx_with(0x67, 1, 21_000, 50_000_000_000, 5_000_000_000, 0),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        let t_n2 = validate_force_tx(
            &signed_raw_tx_with(0x67, 2, 21_000, 50_000_000_000, 5_000_000_000, 0),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        assert!(ttl_reg.admit_force_checked(t_n0.clone(), 0, rich, 1_000_000_000, 1_000, 10));
        assert!(ttl_reg.admit_force_checked(t_n1, 0, rich, 1_000_000_000, 2_000, 11));
        assert_eq!(
            ttl_reg.can_admit_force_checked(&t_n2, 0, rich, 1_000_000_000, 4_601),
            Err("forced transaction nonce must equal expected sequential sender nonce")
        );
        assert!(!ttl_reg.admit_force_checked(t_n2, 0, rich, 1_000_000_000, 4_601, 12));
        assert_eq!(ttl_reg.len(), 0);

        let mut ttl_reg2 = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        let t_n0_low_fee = validate_force_tx(
            &signed_raw_tx_with(0x67, 0, 21_000, 3_000_000_000, 1_500_000_000, 99),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        assert!(ttl_reg2.admit_force_checked(t_n0, 0, rich, 1_000_000_000, 1_000, 10));
        assert!(
            ttl_reg2
                .can_admit_force_checked(&t_n0_low_fee, 0, rich, 1_000_000_000, 4_601)
                .is_ok()
        );
        assert!(ttl_reg2.admit_force_checked(t_n0_low_fee, 0, rich, 1_000_000_000, 4_601, 13));
        assert_eq!(ttl_reg2.len(), 1);

        // 4. Inverted fee profile [0 @ 50 gwei, 1 @ 2 gwei, 2 @ 50 gwei] at global cap evicts [1, 2]
        //    while keeping [0] contiguous.
        let mut cap_reg = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        let sender_c = Address::repeat_byte(0xc9);
        for (tag, nonce, fee) in [
            (1u16, 0u64, 50_000_000_000u128),
            (2u16, 1u64, 2_000_000_000u128),
            (3u16, 2u64, 50_000_000_000u128),
        ] {
            let mut hb = [0u8; 32];
            hb[0..2].copy_from_slice(&tag.to_be_bytes());
            let h = B256::from(hb);
            cap_reg.pending.insert(
                h,
                PendingForce {
                    tx_hash: h,
                    sender: sender_c,
                    raw_tx: vec![0x02, 0x01],
                    value: U256::ZERO,
                    max_fee_per_gas: fee,
                    max_priority_fee_per_gas: DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
                    gas_limit: 21_000,
                    nonce,
                    forced_at_obyte_ts: 1_000,
                    forced_at_mci: 10,
                    eligible_at_mci: None,
                },
            );
        }
        for i in 3..MAX_PENDING_FORCES {
            let mut addr = [0u8; 20];
            addr[0] = 0xd0;
            addr[1..3].copy_from_slice(&(i as u16).to_be_bytes());
            let mut hb = [0u8; 32];
            hb[0..2].copy_from_slice(&(100 + i as u16).to_be_bytes());
            let h = B256::from(hb);
            cap_reg.pending.insert(
                h,
                PendingForce {
                    tx_hash: h,
                    sender: Address::from(addr),
                    raw_tx: vec![0x02, 0x01],
                    value: U256::ZERO,
                    max_fee_per_gas: 20_000_000_000,
                    max_priority_fee_per_gas: DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
                    gas_limit: 21_000,
                    nonce: 0,
                    forced_at_obyte_ts: 1_000,
                    forced_at_mci: 10,
                    eligible_at_mci: None,
                },
            );
        }
        let incoming = validate_force_tx(
            &signed_raw_tx_with(0x68, 0, 21_000, 10_000_000_000, 2_000_000_000, 0),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        assert!(cap_reg.admit_force_checked(incoming, 0, rich, 1_000_000_000, 1_005, 12));
        assert_eq!(cap_reg.sender_active_nonces(sender_c, 0), vec![0]);
    }

    #[test]
    fn mark_included_ignores_non_pending_and_pending_sorted_refs_matches_order() {
        let mut reg = ForceRegistry::new(60, DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI);
        assert!(reg.is_empty());
        assert!(reg.pending_sorted_refs().is_empty());

        // Non-pending normal L2 txs must NOT populate `retired_forces`.
        let normal_tx_1 = B256::repeat_byte(0xaa);
        let normal_tx_2 = B256::repeat_byte(0xbb);
        reg.mark_included(normal_tx_1);
        reg.mark_included(normal_tx_2);
        assert!(reg.retired().is_empty());

        let rich = U256::from(10u128.pow(18));
        let f_later = validate_force_tx(
            &signed_raw_tx_with(0x71, 0, 21_000, 3_000_000_000, 1_500_000_000, 1),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        let f_earlier = validate_force_tx(
            &signed_raw_tx_with(0x72, 0, 21_000, 3_000_000_000, 1_500_000_000, 1),
            1337,
            DEFAULT_MIN_FORCE_PRIORITY_FEE_WEI,
        )
        .unwrap();
        let h_later = f_later.tx_hash;
        let h_earlier = f_earlier.tx_hash;

        assert!(reg.admit_force_checked(f_later, 0, rich, 1_000_000_000, 2_000, 20));
        assert!(reg.admit_force_checked(f_earlier, 0, rich, 1_000_000_000, 1_000, 10));
        assert!(!reg.is_empty());

        // `pending_sorted_refs` returns refs in identical order to `pending_sorted`.
        let refs: Vec<B256> = reg.pending_sorted_refs().iter().map(|f| f.tx_hash).collect();
        let owned: Vec<B256> = reg.pending_sorted().iter().map(|f| f.tx_hash).collect();
        assert_eq!(refs, vec![h_earlier, h_later]);
        assert_eq!(refs, owned);

        // Including a real pending force retires ONLY that pending force (not unrelated hashes).
        reg.mark_included(h_earlier);
        reg.mark_included(normal_tx_1);
        assert_eq!(reg.retired(), vec![h_earlier]);
        assert_eq!(reg.len(), 1);
    }
}
