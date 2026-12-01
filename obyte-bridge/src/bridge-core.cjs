'use strict';

const crypto = require('node:crypto');
const objectLength = require('ocore/object_length');
const { getJsonSourceString } = require('ocore/string_utils');
const { parseOscriptWithAddress } = require('../../contracts/governance.cjs');
const {
  BATCH_APP_TAG,
  FORCE_APP_TAG,
  MAX_BATCH_BLOB_BYTES,
  MAX_PEASANT_BLOB_BYTES,
  MAX_PERMANENT_L1_UNIT_BYTES,
  MAX_L1_UNIT_FEE_BYTES,
  GOV_OPERATING_FEE_BYTES,
  sha256Hex,
  sha256B64,
  b64ToHex32,
  isValidAaAddress,
  isValidGovAaParam,
  parseChainId,
  validateBatchManifest,
  validateForceManifest,
  getBase64ObjectHashV4,
  getTempDataHashB64,
  buildInlineDataMessage,
} = require('./codec.cjs');

const MAX_EVENTS_RESPONSE_BYTES = 32 * 1024 * 1024;
const MAX_INLINE_BLOB_BYTES = 16 * 1024 * 1024;
const MAX_TEMP_DATA_B64_LEN = 4 * Math.ceil(MAX_BATCH_BLOB_BYTES / 3);
const MAX_TEMP_DATA_DECODED_BYTES = (MAX_TEMP_DATA_B64_LEN / 4) * 3;
const MAX_EVENTS_CACHE_ENTRIES = 16;
const MAX_EVENTS_ITEMS_PER_PAGE = 512;
const RECENT_AUTHOR_MCI_WINDOW = 2048;
const DEFAULT_SEND_TIMEOUT_MS = 30000;
const DEFAULT_DRAIN_TIMEOUT_MS = 6000;
const MAX_WALLET_QUEUE_DEPTH = 32;
const DEFAULT_MAX_TIP_AGE_SECS = 300;
const OBYTE_V4_THRESHOLD_SIZE = 10000;
const ESTIMATED_UNIT_HEADER_AND_PAYMENT_BYTES = 600;

function bridgeError(message, statusCode = 400) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

function estimatePermanentOversizeFee(messages) {
  const payloadSize = objectLength.getTotalPayloadSize({ messages });
  const totalSize = ESTIMATED_UNIT_HEADER_AND_PAYMENT_BYTES + payloadSize;
  if (totalSize <= OBYTE_V4_THRESHOLD_SIZE) {
    return { totalSize, oversizeFee: 0 };
  }
  const oversizeFee = Math.ceil(totalSize * (Math.exp(totalSize / OBYTE_V4_THRESHOLD_SIZE - 1) - 1));
  return { totalSize, oversizeFee };
}

const MIN_USABLE_UTXO_AMOUNT = 10000;
const FANOUT_FEE_RESERVE_BYTES = 5000;

function computeFanoutOutputs({
  usableCount,
  spendableTotal,
  amounts = null,
  minUtxoCount = 8,
  utxoAmount = 20000,
  feeReserve = FANOUT_FEE_RESERVE_BYTES,
  minUsableAmount = MIN_USABLE_UTXO_AMOUNT,
  address,
}) {
  if (usableCount >= minUtxoCount) return [];
  const needed = Math.max(2, minUtxoCount - usableCount);
  const maxAffordable = Math.floor(Math.max(0, spendableTotal - feeReserve) / utxoAmount);
  const maxCount = Math.min(needed, maxAffordable);
  if (maxCount < 2) return [];

  if (Array.isArray(amounts)) {
    const sorted = amounts
      .map(Number)
      .filter(a => Number.isFinite(a) && a > 0)
      .sort((a, b) => b - a);
    let bestCount = 0;
    let bestGain = 0;
    for (let count = 2; count <= maxCount; count += 1) {
      const target = count * utxoAmount + feeReserve;
      let sum = 0;
      let usedUsable = 0;
      for (let i = 0; i < sorted.length && sum < target; i += 1) {
        sum += sorted[i];
        if (sorted[i] >= minUsableAmount) usedUsable += 1;
      }
      if (sum < target) break;
      const change = sum - target;
      const newUsable =
        (utxoAmount >= minUsableAmount ? count : 0) + (change >= minUsableAmount ? 1 : 0);
      const netGain = newUsable - usedUsable;
      if (netGain > bestGain) {
        bestGain = netGain;
        bestCount = count;
      }
    }
    if (bestGain <= 0 || bestCount < 2) return [];
    return Array.from({ length: bestCount }, () => ({ address, amount: utxoAmount }));
  }

  return Array.from({ length: maxCount }, () => ({ address, amount: utxoAmount }));
}

class BridgeCore {
  constructor({
    db,
    wallet,
    blobStore,
    address,
    network = null,
    eventBus = null,
    initialCatchingUp = false,
    leaseTtlMs = 15000,
    sendTimeoutMs = DEFAULT_SEND_TIMEOUT_MS,
    maxWalletQueueDepth = MAX_WALLET_QUEUE_DEPTH,
    maxTipAgeSecs = DEFAULT_MAX_TIP_AGE_SECS,
    allowStaleTip = false,
    nowMs = () => Date.now(),
    maxUnitFeeBytes = Number(process.env.OBYTE_MAX_UNIT_FEE_BYTES || MAX_L1_UNIT_FEE_BYTES),
    minUtxoCount = 8,
    utxoAmount = 20000,
  }) {
    this.db = db;
    this.wallet = wallet;
    this.blobStore = blobStore;
    this.address = address;
    this.network = network;
    this.eventBus = eventBus;
    this.eventBusCatchingUp = Boolean(initialCatchingUp);
    this.leaseTtlMs = leaseTtlMs;
    this.sendTimeoutMs = sendTimeoutMs;
    this.maxWalletQueueDepth =
      Number.isSafeInteger(maxWalletQueueDepth) && maxWalletQueueDepth > 0
        ? maxWalletQueueDepth
        : MAX_WALLET_QUEUE_DEPTH;
    this.maxTipAgeSecs =
      Number.isFinite(maxTipAgeSecs) && maxTipAgeSecs >= 0
        ? maxTipAgeSecs
        : DEFAULT_MAX_TIP_AGE_SECS;
    this.allowStaleTip = Boolean(allowStaleTip);
    this.nowMs = typeof nowMs === 'function' ? nowMs : () => Date.now();
    this.maxUnitFeeBytes = Number.isFinite(maxUnitFeeBytes) && maxUnitFeeBytes > 0
      ? maxUnitFeeBytes
      : MAX_L1_UNIT_FEE_BYTES;
    this.minUtxoCount = minUtxoCount;
    this.utxoAmount = utxoAmount;
    this.leases = new Map();
    this.peasantInFlight = new Map();
    this.forceInFlight = new Map();
    this.eventsCache = new Map();
    this.eventsInFlight = new Map();
    this.govStateCache = { key: '', value: {} };
    this.fanoutInFlight = null;
    this.walletQueue = Promise.resolve();
    this.walletQueueDepth = 0;
    this.activeWalletHead = null;
    this.activeOps = new Set();
    this.scanActive = 0;
    this.scanWaiters = [];
    this.closing = false;

    this._onCatchingUpStarted = () => {
      this.eventBusCatchingUp = true;
    };
    this._onCatchingUpDone = () => {
      this.eventBusCatchingUp = false;
    };
    this._onNewJoint = () => {
      // Ocore's requestCatchup() emits `catching_up_started` even when the peer replies `ifCurrent`
      // or errors without ever emitting `catching_up_done`; `new_joint` is only emitted when `!bCatchingUp`.
      const netBusy =
        this.network && typeof this.network.isCatchingUp === 'function'
          ? Boolean(this.network.isCatchingUp())
          : false;
      if (!netBusy) {
        this.eventBusCatchingUp = false;
      }
    };
    if (this.eventBus && typeof this.eventBus.on === 'function') {
      this.eventBus.on('catching_up_started', this._onCatchingUpStarted);
      this.eventBus.on('catching_up_done', this._onCatchingUpDone);
      this.eventBus.on('new_joint', this._onNewJoint);
    }
  }

  _detachEventBus() {
    if (!this.eventBus) return;
    if (typeof this.eventBus.removeListener === 'function') {
      this.eventBus.removeListener('catching_up_started', this._onCatchingUpStarted);
      this.eventBus.removeListener('catching_up_done', this._onCatchingUpDone);
      this.eventBus.removeListener('new_joint', this._onNewJoint);
    } else if (typeof this.eventBus.off === 'function') {
      this.eventBus.off('catching_up_started', this._onCatchingUpStarted);
      this.eventBus.off('catching_up_done', this._onCatchingUpDone);
      this.eventBus.off('new_joint', this._onNewJoint);
    }
  }

  _ensureNotClosing() {
    if (this.closing) {
      throw bridgeError('bridge shutting down', 503);
    }
  }

  _trackOp(fn) {
    const p = Promise.resolve().then(fn);
    this.activeOps.add(p);
    p.finally(() => {
      this.activeOps.delete(p);
    }).catch(() => {});
    return p;
  }

  _enqueueWalletOp(fn, shouldAbort = null, hasTimedOut = null) {
    this._ensureNotClosing();
    if (
      this.activeWalletHead &&
      (this.activeWalletHead.timedOut ||
        this.activeWalletHead.hasTimedOut?.() ||
        this.activeWalletHead.shouldAbort?.())
    ) {
      throw bridgeError('wallet queue busy: active wallet operation timed out', 503);
    }
    if (this.walletQueueDepth >= this.maxWalletQueueDepth) {
      throw bridgeError(`wallet queue depth limit (${this.maxWalletQueueDepth}) exceeded`, 503);
    }

    const entry = { timedOut: false, shouldAbort, hasTimedOut };
    const markTimedOut = () => {
      entry.timedOut = true;
    };
    const checkAlive = () => {
      if (typeof shouldAbort === 'function' && shouldAbort()) {
        entry.timedOut = true;
        throw bridgeError(`wallet operation timed out after ${this.sendTimeoutMs}ms`, 503);
      }
      if (this.closing) {
        throw bridgeError('bridge is shutting down', 503);
      }
    };

    this.walletQueueDepth += 1;
    // Serialize `walletQueue`, bound queue depth, fail fast when the head
    // wallet op has already timed out, and track `activeOps` on the underlying `op` promise.
    const op = this.walletQueue.then(async () => {
      this.activeWalletHead = entry;
      try {
        checkAlive();
        return await fn(checkAlive);
      } finally {
        if (this.activeWalletHead === entry) {
          this.activeWalletHead = null;
        }
      }
    });
    const settled = op.then(
      () => {},
      () => {},
    );
    this.walletQueue = settled;
    this.activeOps.add(settled);
    settled.finally(() => {
      this.walletQueueDepth = Math.max(0, this.walletQueueDepth - 1);
      this.activeOps.delete(settled);
    });
    return { op, settled, markTimedOut };
  }

  async _withWalletLock(fn) {
    let timedOut = false;
    const { op, markTimedOut } = this._enqueueWalletOp(fn, () => timedOut, () => timedOut);
    let timer = null;
    return Promise.race([
      op,
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          markTimedOut();
          reject(bridgeError(`wallet operation timed out after ${this.sendTimeoutMs}ms`, 503));
        }, this.sendTimeoutMs);
        timer.unref?.();
      }),
    ]).finally(() => {
      if (timer) clearTimeout(timer);
    });
  }

  _createTimedInFlight(buildOp) {
    let activeCallers = 0;
    let everTimedOut = false;
    const shouldAbort = () => everTimedOut && activeCallers === 0;
    const hasTimedOut = () => everTimedOut;
    const op = Promise.resolve().then(() => buildOp(shouldAbort, hasTimedOut));
    const settled = op.then(
      () => {},
      () => {},
    );
    this.activeOps.add(settled);
    settled.finally(() => {
      this.activeOps.delete(settled);
    });

    const awaitWithTimeout = () => {
      activeCallers += 1;
      let timer = null;
      return Promise.race([
        op,
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            everTimedOut = true;
            reject(bridgeError(`wallet operation timed out after ${this.sendTimeoutMs}ms`, 503));
          }, this.sendTimeoutMs);
          timer.unref?.();
        }),
      ]).finally(() => {
        if (timer) clearTimeout(timer);
        activeCallers = Math.max(0, activeCallers - 1);
      });
    };

    return { op, settled, awaitWithTimeout };
  }

  async _withScanSlot(fn) {
    while (this.scanActive >= 2) {
      await new Promise(resolve => this.scanWaiters.push(resolve));
    }
    this.scanActive += 1;
    try {
      return await fn();
    } finally {
      this.scanActive -= 1;
      const next = this.scanWaiters.shift();
      if (next) next();
    }
  }

  _enforcePermanentUnitLimits(messages, label) {
    const { totalSize, oversizeFee } = estimatePermanentOversizeFee(messages);
    if (totalSize > MAX_PERMANENT_L1_UNIT_BYTES) {
      throw bridgeError(
        `${label} permanent L1 unit size ${totalSize} exceeds ${MAX_PERMANENT_L1_UNIT_BYTES} bytes`,
        400,
      );
    }
    if (oversizeFee > this.maxUnitFeeBytes) {
      throw bridgeError(
        `${label} estimated oversize_fee ${oversizeFee} exceeds ${this.maxUnitFeeBytes} bytes`,
        400,
      );
    }
  }

  pruneLeases(now = Date.now()) {
    for (const [key, lease] of this.leases.entries()) {
      if (lease.inFlight) {
        // Never evict a lease while its underlying wallet op is still actively running.
        continue;
      }
      if (lease.expiresAt <= now) {
        this.leases.delete(key);
      }
    }
  }

  _activeLeaseBlobShas() {
    const shas = [];
    for (const lease of this.leases.values()) {
      if (lease.blobShaHex) shas.push(lease.blobShaHex);
    }
    return shas;
  }

  acquireLease(leaseKey, manifestHash, prepareId = null, now = Date.now(), meta = {}) {
    this.pruneLeases(now);
    const epoch = meta.epoch ?? 0;
    const view = meta.view ?? 0;
    const existing = this.leases.get(leaseKey);
    if (
      existing?.manifestHash === manifestHash &&
      ((existing.inFlight || existing.result) || (prepareId && existing.prepareId === prepareId))
    ) {
      existing.expiresAt = Math.max(existing.expiresAt, now + this.leaseTtlMs);
      return existing;
    }
    if (existing && !existing.result) {
      const viewAdvancedWhileIdle =
        !existing.inFlight &&
        existing.epoch !== undefined &&
        (epoch > existing.epoch || (epoch === existing.epoch && view > (existing.view ?? 0)));
      if (!viewAdvancedWhileIdle) {
        throw bridgeError(`active lease conflict for ${leaseKey} until ${existing.expiresAt}`, 409);
      }
    }
    const leaseId = crypto.randomUUID();
    const record = {
      leaseId,
      leaseKey,
      expiresAt: now + this.leaseTtlMs,
      manifestHash,
      epoch,
      view,
      ...(meta.blobShaHex ? { blobShaHex: meta.blobShaHex } : {}),
      ...(prepareId ? { prepareId } : {}),
    };
    this.leases.set(leaseKey, record);
    return record;
  }

  async readLastStableTip() {
    const rows = await this.db.query(
      'SELECT main_chain_index AS stable_mci, timestamp AS tip_timestamp FROM units WHERE is_stable=1 AND is_on_main_chain=1 ORDER BY main_chain_index DESC LIMIT 1',
    );
    const row = rows?.[0];
    const stableMci = Number.isFinite(Number(row?.stable_mci)) ? Number(row.stable_mci) : 0;
    const rawTs = row?.tip_timestamp;
    const tipTimestamp =
      rawTs !== null && rawTs !== undefined && Number.isFinite(Number(rawTs)) && Number(rawTs) > 0
        ? Number(rawTs)
        : null;
    return { stableMci, tipTimestamp };
  }

  async readLastStableMci() {
    const { stableMci } = await this.readLastStableTip();
    return stableMci;
  }

  async readPendingCatchupBalls() {
    if (!this.db || typeof this.db.query !== 'function') return 0;
    let pending = 0;
    for (const table of ['hash_tree_balls', 'catchup_chain_balls']) {
      try {
        const rows = await this.db.query(`SELECT 1 AS pending FROM ${table} LIMIT 1`);
        if (Array.isArray(rows) && rows.length > 0 && rows[0]?.pending != null) {
          pending += 1;
        }
      } catch (err) {
        const msg = String(err?.message || err || '');
        if (/no such table/i.test(msg)) {
          continue;
        }
        throw err;
      }
    }
    return pending;
  }

  async readSpendableUtxos() {
    const rows = await this.db.query(
      `SELECT o.amount
       FROM outputs o
       JOIN units u USING(unit)
       WHERE o.address = ?
         AND o.asset IS NULL
         AND o.is_spent = 0
         AND u.sequence = 'good'
         AND (u.is_stable = 1 OR EXISTS (SELECT 1 FROM unit_authors ua WHERE ua.unit = u.unit AND ua.address = ?))`,
      [this.address, this.address],
    );
    const amounts = rows
      .map(r => Number(r.amount || 0))
      .filter(a => Number.isFinite(a) && a > 0);
    const usableCount = amounts.filter(a => a >= MIN_USABLE_UTXO_AMOUNT).length;
    const spendableTotal = amounts.reduce((acc, a) => acc + a, 0);
    return { usableCount, spendableTotal, amounts };
  }

  async _ensureUtxoFanoutUnlocked(checkAlive = null) {
    if (this.closing) return { fanned_out: false, closing: true };
    if (typeof checkAlive === 'function') checkAlive();
    const { usableCount, spendableTotal, amounts } = await this.readSpendableUtxos();
    if (typeof checkAlive === 'function') checkAlive();
    const outputs = computeFanoutOutputs({
      usableCount,
      spendableTotal,
      amounts,
      minUtxoCount: this.minUtxoCount,
      utxoAmount: this.utxoAmount,
      address: this.address,
    });
    if (outputs.length === 0) {
      return { fanned_out: false, usable_count: usableCount, spendable_total: spendableTotal };
    }
    const { unit } = await this.wallet.sendMultiPayment({
      paying_addresses: [this.address],
      base_outputs: outputs,
      change_address: this.address,
      spend_unconfirmed: 'own',
    });
    return { fanned_out: true, unit, outputs_created: outputs.length };
  }

  async ensureUtxoFanout() {
    if (this.closing) return { fanned_out: false, closing: true };
    if (this.fanoutInFlight) return this.fanoutInFlight.awaitWithTimeout();
    const handle = this._createTimedInFlight((shouldAbort, hasTimedOut) =>
      this._enqueueWalletOp(
        checkAlive => this._ensureUtxoFanoutUnlocked(checkAlive),
        shouldAbort,
        hasTimedOut,
      ).op,
    );
    this.fanoutInFlight = handle;
    const clearFanout = () => {
      if (this.fanoutInFlight === handle) {
        this.fanoutInFlight = null;
      }
    };
    handle.op.then(clearFanout, clearFanout);
    return handle.awaitWithTimeout();
  }

  buildBatchMessages(manifest, blobBuf) {
    const permanent = manifest.author_kind === 'peasant';
    const payload = permanent ? { ...manifest, blob_base64: blobBuf.toString('base64') } : manifest;
    const dataMsg = buildInlineDataMessage(payload);
    if (permanent) return [dataMsg];
    const dataStr = blobBuf.toString('base64');
    const data_length = objectLength.getLength(dataStr, true);
    const data_hash = getTempDataHashB64(dataStr);
    if (manifest.temp_data_hash !== data_hash) {
      throw bridgeError('manifest temp_data_hash does not match blob temp_data hash', 400);
    }
    const tempMeta = { data_length, data_hash };
    const tempMsg = {
      app: 'temp_data',
      payload_location: 'inline',
      payload_hash: getBase64ObjectHashV4(tempMeta),
      payload: {
        data_length,
        data_hash,
        data: dataStr,
      },
    };
    return [dataMsg, tempMsg];
  }

  async _isOcoreUnitValid(unit) {
    if (!unit || !this.db || typeof this.db.query !== 'function') return true;
    const rows = await this.db.query(
      'SELECT (SELECT sequence FROM units WHERE unit = ? LIMIT 1) AS seq, (SELECT 1 FROM units LIMIT 1) AS has_any_units',
      [unit],
    );
    if (!Array.isArray(rows) || rows.length === 0) {
      // Lightweight unit-test mock DB that does not emulate the `units` table.
      return true;
    }
    const row = rows[0];
    if (!row || (row.seq === undefined && row.has_any_units === undefined)) {
      return true;
    }
    if (row.seq === 'good') return true;
    if (row.seq !== null && row.seq !== undefined) return false;
    return row.has_any_units !== 1;
  }

  async _checkPublishedBatch(manifest) {
    if (typeof this.blobStore.getPublishedBatch !== 'function') return null;
    const toHeight = manifest.to_height ?? manifest.from_height;
    const manifestHash = getBase64ObjectHashV4(manifest);
    const published = await this.blobStore.getPublishedBatch({
      chainId: manifest.chain_id,
      fromHeight: manifest.from_height,
      toHeight,
      manifestHash,
    });
    if (!published) return null;
    if (!(await this._isOcoreUnitValid(published.unit))) {
      await this.blobStore.deletePublishedBatch?.({
        chainId: manifest.chain_id,
        fromHeight: manifest.from_height,
        toHeight,
        manifestHash,
      });
      return null;
    }
    await this.blobStore.markVerified?.(b64ToHex32(manifest.blob_sha256, 'blob_sha256'));
    return {
      ok: true,
      unit: published.unit,
      blob_sha256: manifest.blob_sha256,
      manifest,
      duplicate: true,
    };
  }

  async _findExistingAuthorDataUnit(dataPayloadHash) {
    if (!dataPayloadHash || !this.address || !this.db || typeof this.db.query !== 'function') {
      return null;
    }
    const stableMci = await this.readLastStableMci();
    const minMci = Math.max(0, stableMci - RECENT_AUTHOR_MCI_WINDOW);
    const rows = await this.db.query(
      `SELECT unit FROM (
         SELECT u.unit, u.creation_date FROM messages m
         JOIN unit_authors ua ON ua.unit = m.unit
         JOIN units u ON u.unit = m.unit
         WHERE ua.address = ? AND ua._mci IS NULL
           AND m.app = 'data' AND m.payload_hash = ? AND u.sequence = 'good'
         UNION ALL
         SELECT u.unit, u.creation_date FROM messages m
         JOIN unit_authors ua ON ua.unit = m.unit
         JOIN units u ON u.unit = m.unit
         WHERE ua.address = ? AND ua._mci >= ?
           AND m.app = 'data' AND m.payload_hash = ? AND u.sequence = 'good'
       ) ORDER BY creation_date DESC, unit DESC LIMIT 1`,
      [this.address, dataPayloadHash, this.address, minMci, dataPayloadHash],
    );
    return rows?.[0]?.unit || null;
  }

  async prepareBatch({ manifest: rawManifest, blobBase64, prepare_id: prepareId = null }) {
    this._ensureNotClosing();
    return this._trackOp(async () => {
      const manifest = validateBatchManifest(rawManifest);
      const blobBuf = Buffer.from(String(blobBase64 || ''), 'base64');
      const maxLen = manifest.author_kind === 'peasant' ? MAX_PEASANT_BLOB_BYTES : MAX_BATCH_BLOB_BYTES;
      if (blobBuf.length < 1 || blobBuf.length > maxLen) {
        throw bridgeError('invalid blob length', 400);
      }
      const blobShaHex = b64ToHex32(manifest.blob_sha256, 'blob_sha256');
      if (sha256Hex(blobBuf) !== blobShaHex) {
        throw bridgeError('blob sha256 mismatch', 400);
      }
      if (manifest.author_kind !== 'peasant' && getTempDataHashB64(blobBuf) !== manifest.temp_data_hash) {
        throw bridgeError('manifest temp_data_hash mismatch', 400);
      }
      await this.blobStore.put(blobShaHex, blobBuf, { verified: true });
      const leaseKey = `batch:${manifest.chain_id}:${manifest.from_height}`;
      const digest = getBase64ObjectHashV4(manifest);
      const lease = this.acquireLease(
        leaseKey,
        digest,
        typeof prepareId === 'string' && prepareId ? prepareId : null,
        Date.now(),
        { epoch: manifest.epoch, view: manifest.view ?? 0, blobShaHex },
      );
      return {
        lease_id: lease.leaseId,
        lease_key: leaseKey,
        expires_at: lease.expiresAt,
        manifest_hash_b64: digest,
        blob_sha256: manifest.blob_sha256,
      };
    });
  }

  async publishBatch({ manifest: rawManifest, blobBase64, lease_id: leaseId }) {
    this._ensureNotClosing();
    return this._trackOp(async () => {
      const manifest = validateBatchManifest(rawManifest);
      const alreadyPublished = await this._checkPublishedBatch(manifest);
      if (alreadyPublished) return alreadyPublished;

      const leaseKey = `batch:${manifest.chain_id}:${manifest.from_height}`;
      const manifestHash = getBase64ObjectHashV4(manifest);
      this.pruneLeases();

      if (leaseId == null) {
        if (manifest.author_kind !== 'peasant') {
          throw bridgeError('prepared batch requires its lease', 400);
        }
        const peasantKey = `peasant:${manifest.chain_id}:${manifest.from_height}:${manifestHash}`;
        let handle = this.peasantInFlight.get(peasantKey);
        if (!handle) {
          handle = this._createTimedInFlight((shouldAbort, hasTimedOut) =>
            this._runBatchSend(manifest, blobBase64, null, shouldAbort, hasTimedOut),
          );
          this.peasantInFlight.set(peasantKey, handle);
          const clearPeasant = () => {
            if (this.peasantInFlight.get(peasantKey) === handle) {
              this.peasantInFlight.delete(peasantKey);
            }
          };
          handle.op.then(clearPeasant, clearPeasant);
        }
        return handle.awaitWithTimeout();
      }

      const lease = this.leases.get(leaseKey);
      if (!lease || lease.leaseId !== leaseId) {
        throw bridgeError('invalid or expired batch lease', 400);
      }
      if (lease.manifestHash !== manifestHash) {
        throw bridgeError('batch lease manifest mismatch', 400);
      }
      if (lease.result) return lease.result;
      if (lease.inFlight) return lease.inFlight.awaitWithTimeout();

      const handle = this._createTimedInFlight((shouldAbort, hasTimedOut) =>
        this._runBatchSend(
          manifest,
          blobBase64,
          () => {
            this.pruneLeases();
            if (this.leases.get(leaseKey) !== lease) {
              throw bridgeError('batch lease expired while queued', 409);
            }
          },
          shouldAbort,
          hasTimedOut,
        ),
      );
      lease.inFlight = handle;
      handle.op.then(
        result => {
          lease.result = result;
          lease.expiresAt = Date.now() + this.leaseTtlMs;
          if (lease.inFlight === handle) {
            lease.inFlight = null;
          }
        },
        () => {
          if (lease.inFlight === handle) {
            lease.inFlight = null;
          }
          if (this.leases.get(leaseKey) === lease) {
            this.leases.delete(leaseKey);
          }
        },
      );
      return handle.awaitWithTimeout();
    });
  }

  async _runBatchSend(
    manifest,
    blobBase64,
    onWalletLockAcquired = null,
    shouldAbort = null,
    hasTimedOut = null,
  ) {
    const expectedShaHex = b64ToHex32(manifest.blob_sha256, 'blob_sha256');
    const toHeight = manifest.to_height ?? manifest.from_height;
    const manifestHash = getBase64ObjectHashV4(manifest);
    const maxLen = manifest.author_kind === 'peasant' ? MAX_PEASANT_BLOB_BYTES : MAX_BATCH_BLOB_BYTES;

    let blobBuf = null;
    if (blobBase64) {
      blobBuf = Buffer.from(String(blobBase64), 'base64');
      if (
        blobBuf.length < 1 ||
        blobBuf.length > maxLen ||
        sha256B64(blobBuf) !== manifest.blob_sha256
      ) {
        throw bridgeError('blob payload failed digest check', 400);
      }
      await this.blobStore.put(expectedShaHex, blobBuf, { verified: true });
    } else {
      blobBuf = await this.blobStore.get(expectedShaHex);
      if (!blobBuf || blobBuf.length > maxLen) {
        throw bridgeError(`blob ${manifest.blob_sha256} missing from prepare store`, 400);
      }
      await this.blobStore.markVerified?.(expectedShaHex);
    }

    const messages = this.buildBatchMessages(manifest, blobBuf);
    if (manifest.author_kind === 'peasant') {
      this._enforcePermanentUnitLimits(messages, 'peasant batch');
    }

    const dataPayloadHash = messages[0]?.payload_hash;
    const { op } = this._enqueueWalletOp(async checkAlive => {
      checkAlive();
      const alreadyPublished = await this._checkPublishedBatch(manifest);
      if (alreadyPublished) return alreadyPublished;

      const existingUnit = await this._findExistingAuthorDataUnit(dataPayloadHash);
      if (existingUnit) {
        await this.blobStore.putPublishedBatch?.({
          chainId: manifest.chain_id,
          fromHeight: manifest.from_height,
          toHeight,
          manifestHash,
          blobSha256: manifest.blob_sha256,
          unit: existingUnit,
        });
        return { ok: true, unit: existingUnit, blob_sha256: manifest.blob_sha256, manifest, duplicate: true };
      }

      if (typeof onWalletLockAcquired === 'function') onWalletLockAcquired();
      await this._ensureUtxoFanoutUnlocked(checkAlive).catch(() => {});
      checkAlive();
      if (typeof onWalletLockAcquired === 'function') onWalletLockAcquired();
      const sent = await this.wallet.sendMultiPayment({
        paying_addresses: [this.address],
        change_address: this.address,
        spend_unconfirmed: 'own',
        messages,
      });
      // Always persist the published unit even if the HTTP caller already timed out.
      await this.blobStore.putPublishedBatch?.({
        chainId: manifest.chain_id,
        fromHeight: manifest.from_height,
        toHeight,
        manifestHash,
        blobSha256: manifest.blob_sha256,
        unit: sent.unit,
      });
      return { unit: sent.unit, blob_sha256: manifest.blob_sha256, manifest };
    }, shouldAbort, hasTimedOut);
    return await op;
  }

  async publishForce({ manifest: rawManifest }) {
    this._ensureNotClosing();
    return this._trackOp(async () => {
      const manifest = validateForceManifest(rawManifest);
      const forceKey = `${manifest.chain_id}:${manifest.tx_hash}`;
      let handle = this.forceInFlight.get(forceKey);
      if (!handle) {
        handle = this._createTimedInFlight((shouldAbort, hasTimedOut) => {
          const msg = buildInlineDataMessage(manifest);
          this._enforcePermanentUnitLimits([msg], 'force tx');

          return this._enqueueWalletOp(async checkAlive => {
            checkAlive();
            if (typeof this.blobStore.getPublishedForce === 'function') {
              const cached = await this.blobStore.getPublishedForce({
                chainId: manifest.chain_id,
                txHash: manifest.tx_hash,
              });
              if (cached) {
                if (await this._isOcoreUnitValid(cached.unit)) {
                  return { unit: cached.unit, tx_hash: manifest.tx_hash, manifest, duplicate: true };
                }
                await this.blobStore.deletePublishedForce?.({
                  chainId: manifest.chain_id,
                  txHash: manifest.tx_hash,
                });
              }
            }

            const existingUnit = await this._findExistingAuthorDataUnit(msg.payload_hash);
            if (existingUnit) {
              await this.blobStore.putPublishedForce?.({
                chainId: manifest.chain_id,
                txHash: manifest.tx_hash,
                unit: existingUnit,
              });
              return { unit: existingUnit, tx_hash: manifest.tx_hash, manifest, duplicate: true };
            }

            await this._ensureUtxoFanoutUnlocked(checkAlive).catch(() => {});
            checkAlive();
            const sent = await this.wallet.sendMultiPayment({
              paying_addresses: [this.address],
              change_address: this.address,
              spend_unconfirmed: 'own',
              messages: [msg],
            });
            // Always persist the published force unit even if the HTTP caller already timed out.
            await this.blobStore.putPublishedForce?.({
              chainId: manifest.chain_id,
              txHash: manifest.tx_hash,
              unit: sent.unit,
            });
            return { unit: sent.unit, tx_hash: manifest.tx_hash, manifest };
          }, shouldAbort, hasTimedOut).op;
        });

        this.forceInFlight.set(forceKey, handle);
        const clearForce = () => {
          if (this.forceInFlight.get(forceKey) === handle) {
            this.forceInFlight.delete(forceKey);
          }
        };
        handle.op.then(clearForce, clearForce);
      }
      return handle.awaitWithTimeout();
    });
  }

  async deployAA({ oscript }) {
    this._ensureNotClosing();
    return this._trackOp(async () => {
      if (typeof oscript !== 'string' || !oscript.trim()) {
        throw bridgeError('oscript source string is required', 400);
      }
      const { definition, address: aa_address } = await parseOscriptWithAddress(oscript);
      const existing = await this.db.query('SELECT unit FROM aa_addresses WHERE address = ?', [aa_address]);
      if (existing && existing.length > 0) {
        return { already_deployed: true, aa_address, unit: existing[0].unit };
      }
      const payload = { address: aa_address, definition };
      const defMsg = {
        app: 'definition',
        payload_location: 'inline',
        payload_hash: getBase64ObjectHashV4(payload),
        payload,
      };
      const unit = await this._withWalletLock(async checkAlive => {
        checkAlive();
        await this._ensureUtxoFanoutUnlocked(checkAlive).catch(() => {});
        checkAlive();
        const sent = await this.wallet.sendMultiPayment({
          paying_addresses: [this.address],
          change_address: this.address,
          spend_unconfirmed: 'own',
          messages: [defMsg],
        });
        return sent.unit;
      });
      return { already_deployed: false, aa_address, unit };
    });
  }

  async triggerAA({ aa, amount = GOV_OPERATING_FEE_BYTES, data }) {
    this._ensureNotClosing();
    return this._trackOp(async () => {
      if (!isValidAaAddress(aa)) {
        throw bridgeError(`invalid AA address: ${aa}`, 400);
      }
      const numAmount = Number(amount);
      if (!Number.isSafeInteger(numAmount) || numAmount < GOV_OPERATING_FEE_BYTES) {
        throw bridgeError(`invalid AA trigger amount: ${amount}`, 400);
      }
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw bridgeError('data payload object is required', 400);
      }
      const msg = buildInlineDataMessage(data);
      const unit = await this._withWalletLock(async checkAlive => {
        checkAlive();
        await this._ensureUtxoFanoutUnlocked(checkAlive).catch(() => {});
        checkAlive();
        const sent = await this.wallet.sendMultiPayment({
          paying_addresses: [this.address],
          change_address: this.address,
          base_outputs: [{ address: aa, amount: numAmount }],
          spend_unconfirmed: 'own',
          messages: [msg],
        });
        return sent.unit;
      });
      return { unit, aa_address: aa, address: this.address };
    });
  }

  async requestTestnetFaucet({ pairingCode } = {}) {
    this._ensureNotClosing();
    return this._trackOp(async () => {
      const code = pairingCode || 'AxBxXDnPOzE/AxLHmidAjwLPFtQ6dK3k70zM0yKVeDzC@obyte.org/bb-test#0000';
      const match = /^([A-Za-z0-9+/=]+)@([^#]+)#(.+)$/.exec(String(code).trim());
      if (!match) {
        throw bridgeError(`invalid pairing code: ${code}`, 400);
      }
      const [, pubkey, hub, secret] = match;
      const device = require('ocore/device');
      const deviceAddress = await new Promise((resolve, reject) => {
        device.addUnconfirmedCorrespondent(pubkey, hub, 'Testnet Faucet', addr => {
          if (!addr) return reject(new Error('invalid hub URL for correspondent'));
          resolve(addr);
        });
      });
      const pairingInfo = await new Promise(resolve => {
        device.startWaitingForPairing(info => resolve(info));
      });
      await new Promise((resolve, reject) => {
        device.sendPairingMessage(hub, pubkey, secret, pairingInfo.pairing_secret, {
          ifOk: resolve,
          ifError: err => reject(new Error(String(err))),
        });
      });
      await new Promise(resolve => setTimeout(resolve, 2000));
      await new Promise((resolve, reject) => {
        device.sendMessageToDevice(deviceAddress, 'text', this.address, {
          ifOk: resolve,
          ifError: err => reject(new Error(String(err))),
        });
      });
      return { requested: true, address: this.address, device_address: deviceAddress };
    });
  }

  async readJointAsync(unit) {
    const storage = require('ocore/storage');
    return new Promise(resolve => {
      storage.readJoint(this.db, unit, {
        ifFound: joint => resolve(joint),
        ifNotFound: () => resolve(null),
      });
    });
  }

  async readGovState(govAa) {
    if (!govAa) return {};
    const storage = require('ocore/storage');
    const merged = {};
    let prefixFrom = '';
    const pageSize = 1000;
    for (let page = 0; page < 64; page++) {
      const chunk = await new Promise(resolve => {
        storage.readAAStateVars(govAa, prefixFrom, '~', pageSize, vars => {
          resolve(vars || {});
        });
      });
      const keys = Object.keys(chunk).sort();
      for (const k of keys) {
        merged[k] = chunk[k];
      }
      if (keys.length < pageSize) break;
      const lastKey = keys[keys.length - 1];
      const nextFrom = `${lastKey}\x00`;
      if (nextFrom <= prefixFrom) break;
      prefixFrom = nextFrom;
    }
    return merged;
  }

  async readGovStateCached(govAa, stableMci) {
    if (!govAa) return {};
    const key = `${govAa}:${stableMci}`;
    if (this.govStateCache.key === key) {
      return this.govStateCache.value;
    }
    const value = await this.readGovState(govAa);
    this.govStateCache = { key, value };
    return value;
  }

  _putEventsCache(cacheKey, value) {
    this.eventsCache.delete(cacheKey);
    while (this.eventsCache.size >= MAX_EVENTS_CACHE_ENTRIES) {
      const oldestKey = this.eventsCache.keys().next().value;
      if (oldestKey === undefined) break;
      this.eventsCache.delete(oldestKey);
    }
    this.eventsCache.set(cacheKey, { expiresAt: Date.now() + 250, value });
  }

  async scanDagEvents({
    chainId,
    govAa,
    fromMci = -1,
    afterPos = null,
    limit = 100,
    includeGovState = true,
  }) {
    const now = Date.now();
    for (const [k, entry] of this.eventsCache.entries()) {
      if (entry.expiresAt <= now) {
        this.eventsCache.delete(k);
      }
    }
    const normalizedAfterPos = afterPos == null ? '' : String(afterPos);
    const cacheKey = `${chainId}:${govAa || ''}:${fromMci}:${normalizedAfterPos}:${limit}:${includeGovState ? 1 : 0}`;
    const cached = this.eventsCache.get(cacheKey);
    if (cached) {
      this.eventsCache.delete(cacheKey);
      this.eventsCache.set(cacheKey, cached);
      return cached.value;
    }
    const inFlight = this.eventsInFlight.get(cacheKey);
    if (inFlight) {
      return inFlight;
    }
    const promise = this._trackOp(() => {
      this._ensureNotClosing();
      return this._withScanSlot(() =>
        this._scanDagEventsUncached({ chainId, govAa, fromMci, afterPos, limit, includeGovState }),
      );
    })
      .then(res => {
        this._putEventsCache(cacheKey, res);
        return res;
      })
      .finally(() => {
        this.eventsInFlight.delete(cacheKey);
      });
    this.eventsInFlight.set(cacheKey, promise);
    return promise;
  }

  async _readStabilityBoundary(fromMci) {
    const [boundary] = await this.db.query(
      `SELECT COALESCE(MAX(main_chain_index), -1) AS stable_mci,
        (SELECT MIN(mci) FROM aa_triggers) AS pending_mci
       FROM units WHERE is_stable=1 AND is_on_main_chain=1`,
    );
    const stableMci = Number(boundary.stable_mci);
    const pendingMci = boundary.pending_mci;
    const completeMci = pendingMci == null ? stableMci : Math.min(stableMci, Number(pendingMci) - 1);
    if (completeMci < fromMci) {
      throw bridgeError(`DAG cursor ${fromMci} is beyond completed MCI ${completeMci}`, 503);
    }
    return { stableMci, completeMci };
  }

  async _fetchOrderedGovEvents(govAa, requestedChain, fromMci, cappedToMci) {
    const govByMci = new Map();
    if (!govAa) return govByMci;
    const aaRows = await this.db.query(
      `SELECT * FROM (WITH RECURSIVE ancestry(event_id, trigger_unit, aa_address, address_path, depth) AS (
         SELECT aa_response_id, trigger_unit, aa_address, aa_address, 0
         FROM aa_responses WHERE aa_address = ? AND mci > ? AND mci <= ? AND bounced = 0
         UNION ALL
         SELECT a.event_id, p.trigger_unit, p.aa_address, p.aa_address || '/' || a.address_path, a.depth + 1
         FROM ancestry a JOIN aa_responses p ON p.response_unit = a.trigger_unit
         WHERE a.depth < 64
       ), roots AS (
         SELECT a.event_id, a.trigger_unit AS primary_unit, u.level AS primary_level, a.address_path
         FROM ancestry a JOIN units u ON u.unit = a.trigger_unit
         WHERE NOT EXISTS (SELECT 1 FROM aa_responses p WHERE p.response_unit = a.trigger_unit)
       )
       SELECT r.aa_response_id, r.mci, r.aa_address, r.trigger_unit,
         r.response_unit, r.response, u.timestamp, roots.primary_unit, roots.primary_level, roots.address_path,
         (SELECT mc.timestamp FROM units mc
          WHERE mc.main_chain_index = r.mci
            AND mc.is_on_main_chain = 1 AND mc.is_stable = 1 LIMIT 1) AS mc_timestamp
       FROM aa_responses r
       JOIN units u ON u.unit = r.trigger_unit
       LEFT JOIN roots ON roots.event_id = r.aa_response_id
       WHERE r.aa_address = ? AND r.mci > ? AND r.mci <= ? AND r.bounced = 0
       ) ORDER BY mci ASC, primary_level ASC, primary_unit ASC, address_path ASC`,
      [govAa, fromMci, cappedToMci, govAa, fromMci, cappedToMci],
    );
    for (const r of aaRows || []) {
      if (r.primary_unit == null || r.primary_level == null) {
        throw bridgeError(`missing AA response ancestry for trigger ${r.trigger_unit}`, 503);
      }
      const parsed = typeof r.response === 'string' ? JSON.parse(r.response) : r.response;
      const vars = parsed?.responseVars || {};
      if (
        vars.ochain_gov === 'v1' &&
        (vars.chain_id === undefined || (requestedChain !== null && parseChainId(vars.chain_id) === requestedChain))
      ) {
        const mci = Number(r.mci);
        if (!govByMci.has(mci)) govByMci.set(mci, []);
        govByMci.get(mci).push({
          aa_response_id: Number(r.aa_response_id),
          aa_address: r.aa_address,
          execution_order: [Number(r.primary_level), r.primary_unit, r.address_path],
          mci,
          timestamp: Number(r.mc_timestamp || r.timestamp || 0),
          trigger_unit: r.trigger_unit,
          response_unit: r.response_unit,
          vars,
        });
      }
    }
    return govByMci;
  }

  _indexUnitTempData(tempMsgs) {
    const byDataHash = new Map();
    for (const tm of tempMsgs) {
      const tp = tm.payload;
      if (!tp || typeof tp !== 'object' || Array.isArray(tp)) continue;
      const hasRawData = Object.hasOwn(tp, 'data');
      if (hasRawData) {
        if (!tp.data) continue;
        if (
          tp.data_length !== undefined &&
          (!Number.isSafeInteger(tp.data_length) ||
            tp.data_length < 1 ||
            tp.data_length > MAX_TEMP_DATA_B64_LEN)
        ) {
          continue;
        }
        if (tp.data_hash !== undefined) {
          try {
            b64ToHex32(tp.data_hash, 'data_hash');
          } catch {
            continue;
          }
        }
        let actualLen;
        try {
          actualLen =
            typeof tp.data === 'string'
              ? tp.data.length
              : objectLength.getLength(tp.data, true);
        } catch {
          continue;
        }
        if (actualLen < 1 || actualLen > MAX_TEMP_DATA_B64_LEN) {
          continue;
        }
        if (tp.data_length !== undefined && actualLen !== tp.data_length) {
          continue;
        }

        let decoded = null;
        let rawB64 = null;
        let blobShaB64 = null;
        let tempSourceBuf = null;
        let computedDataHash = null;

        if (typeof tp.data === 'string') {
          const buf = Buffer.from(tp.data, 'base64');
          if (
            buf.length >= 1 &&
            buf.length <= MAX_TEMP_DATA_DECODED_BYTES &&
            buf.toString('base64') === tp.data
          ) {
            decoded = buf;
            rawB64 = tp.data;
            blobShaB64 = sha256B64(buf);
            computedDataHash = getTempDataHashB64(tp.data);
            if (tp.data_hash !== undefined && tp.data_hash !== computedDataHash) {
              continue;
            }
          }
        }

        if (computedDataHash === null) {
          let jsonSource;
          try {
            jsonSource = getJsonSourceString(tp.data);
          } catch {
            continue;
          }
          tempSourceBuf = Buffer.from(jsonSource, 'utf8');
          computedDataHash = sha256B64(tempSourceBuf);
          if (tp.data_hash !== undefined && tp.data_hash !== computedDataHash) {
            continue;
          }
        }

        if (!byDataHash.has(computedDataHash)) {
          byDataHash.set(computedDataHash, {
            hasRawData: true,
            decoded,
            rawB64,
            blobShaB64,
            tempSourceBuf,
          });
        }
      } else {
        if (
          !Number.isSafeInteger(tp.data_length) ||
          tp.data_length < 1 ||
          tp.data_length > MAX_TEMP_DATA_B64_LEN
        ) {
          continue;
        }
        try {
          b64ToHex32(tp.data_hash, 'data_hash');
        } catch {
          continue;
        }
        if (!byDataHash.has(tp.data_hash)) {
          byDataHash.set(tp.data_hash, {
            hasRawData: false,
            decoded: null,
            rawB64: null,
            blobShaB64: null,
            tempSourceBuf: null,
          });
        }
      }
    }
    return { byDataHash };
  }

  async _planBatchBlob(manifest, rawPayload, tempIndex) {
    const expectedShaHex = b64ToHex32(manifest.blob_sha256, 'blob_sha256');
    if (manifest.author_kind === 'peasant') {
      const encoded = rawPayload.blob_base64;
      if (
        typeof encoded === 'string' &&
        encoded.length > 0 &&
        encoded.length <= MAX_TEMP_DATA_B64_LEN
      ) {
        const bytes = Buffer.from(encoded, 'base64');
        if (
          bytes.length > 0 &&
          bytes.length <= MAX_PEASANT_BLOB_BYTES &&
          bytes.toString('base64') === encoded &&
          sha256B64(bytes) === manifest.blob_sha256
        ) {
          // Persist scanned peasant blobs as unverified until ochain-node verifies via POST /blob/verify.
          return {
            blobBase64: encoded,
            blobSource: 'permanent',
            retainSha: expectedShaHex,
            persistSpec: { sha256: expectedShaHex, buffer: bytes, verified: false, skipIfHas: true },
          };
        }
      }
      return { blobBase64: null, blobSource: 'missing', retainSha: null, persistSpec: null };
    }

    // BP manifests always require `temp_data_hash` bound to a matching `temp_data` header.
    if (typeof manifest.temp_data_hash !== 'string' || manifest.temp_data_hash.length === 0) {
      return null;
    }
    const matched = tempIndex.byDataHash.get(manifest.temp_data_hash);
    if (!matched) {
      // BP committed to `temp_data_hash` without a matching `temp_data` header in the unit.
      return null;
    }
    const expectedTempHashHex = b64ToHex32(manifest.temp_data_hash, 'temp_data_hash');
    if (matched.hasRawData) {
      if (!matched.decoded || matched.blobShaB64 !== manifest.blob_sha256) {
        // Live `temp_data` has a valid Obyte v4 `data_hash == manifest.temp_data_hash`
        // (`1 <= data_length <= MAX_TEMP_DATA_B64_LEN`), so after 24h `purgeTempData` a cold
        // node will still see `{ data_length, data_hash }` and emit this manifest. Cache the
        // Obyte v4 JSON source preimage under `expectedTempHashHex` (protected in `retainShas`
        // for the emitted page) so live and cold nodes see identical `/events` items and
        // `ochain-node` deterministically rejects after verifying `ViewCertificate`.
        const tempPreimage =
          matched.tempSourceBuf ?? Buffer.from(`"${matched.rawB64}"`, 'utf8');
        return {
          blobBase64: null,
          blobSource: 'temp_data_invalid',
          retainSha: expectedTempHashHex,
          persistSpec: {
            sha256: expectedTempHashHex,
            buffer: tempPreimage,
            verified: false,
            skipIfHas: true,
          },
        };
      }
      const decodedBuf = matched.decoded;
      return {
        blobBase64: decodedBuf.toString('base64'),
        blobSource: 'temp_data',
        retainSha: expectedShaHex,
        persistSpec: {
          sha256: expectedShaHex,
          buffer: decodedBuf,
          verified: false,
          skipIfHas: true,
        },
      };
    }
    const cached = await this.blobStore.get?.(expectedShaHex);
    if (cached) {
      return {
        blobBase64: cached.toString('base64'),
        blobSource: 'blob_store',
        retainSha: expectedShaHex,
        persistSpec: null,
      };
    }
    const cachedTempInvalid = await this.blobStore
      .has?.(expectedTempHashHex)
      .catch(() => false);
    if (cachedTempInvalid) {
      return {
        blobBase64: null,
        blobSource: 'temp_data_invalid',
        retainSha: expectedTempHashHex,
        persistSpec: null,
      };
    }
    return { blobBase64: null, blobSource: 'missing', retainSha: null, persistSpec: null };
  }

  async _persistBatchBlobs(specs, retainShas) {
    if (!specs || specs.length === 0 || (!this.blobStore?.putMany && !this.blobStore?.put)) {
      return;
    }
    const dedup = new Map();
    for (const spec of specs) {
      const prev = dedup.get(spec.sha256);
      if (prev) {
        prev.verified = prev.verified || spec.verified;
        prev.required = prev.required || spec.required;
        prev.skipIfHas = prev.skipIfHas && spec.skipIfHas;
      } else {
        dedup.set(spec.sha256, { ...spec });
      }
    }
    const toWrite = [];
    for (const spec of dedup.values()) {
      if (spec.skipIfHas && !spec.required) {
        const alreadyCached = await this.blobStore.has?.(spec.sha256).catch(() => false);
        if (alreadyCached) continue;
      }
      toWrite.push(spec);
    }
    if (toWrite.length === 0) return;

    const anyRequired = toWrite.some(s => s.required);
    try {
      if (typeof this.blobStore.putMany === 'function') {
        await this.blobStore.putMany(toWrite, { retainSha256s: retainShas });
      } else {
        for (const spec of toWrite) {
          await this.blobStore.put(spec.sha256, spec.buffer, {
            verified: spec.verified,
            retainSha256s: retainShas,
          });
        }
      }
    } catch (err) {
      if (anyRequired) {
        throw bridgeError(
          `failed to persist required batch blob: ${err?.message || String(err)}`,
          503,
        );
      }
    }
  }

  async _scanDagEventsUncached({
    chainId,
    govAa,
    fromMci = -1,
    afterPos = null,
    limit = 100,
    includeGovState = true,
  }) {
    if (govAa && !isValidGovAaParam(govAa)) {
      throw bridgeError(`invalid gov_aa: ${govAa}`, 400);
    }
    const { stableMci, completeMci } = await this._readStabilityBoundary(fromMci);
    const obyteNowTs = Math.floor(Date.now() / 1000);
    if (completeMci <= fromMci) {
      if (afterPos != null) {
        throw bridgeError(
          `partial MCI continuation unavailable: complete_mci=${completeMci} <= from_mci=${fromMci}`,
          503,
        );
      }
      return {
        obyte_now_ts: obyteNowTs,
        stable_mci: Math.max(0, stableMci),
        next_mci: completeMci,
        event_order_version: 1,
        peasant_data_version: 1,
        batches: [],
        forces: [],
        gov_events: [],
        ...(includeGovState ? { gov_state: await this.readGovStateCached(govAa, completeMci) } : {}),
      };
    }

    const cappedToMci = afterPos != null
      ? Math.min(completeMci, fromMci + 1)
      : Math.min(completeMci, fromMci + Math.max(1, Number(limit) || 100));
    this.pruneLeases();
    const retainShas = this._activeLeaseBlobShas();

    const unitRows = await this.db.query(
      `SELECT DISTINCT u.unit, u.main_chain_index, u.timestamp,
        (SELECT mc.timestamp FROM units mc
         WHERE mc.main_chain_index = u.main_chain_index
           AND mc.is_on_main_chain = 1 AND mc.is_stable = 1 LIMIT 1) AS mc_timestamp
       FROM units u
       JOIN messages m ON m.unit = u.unit
       WHERE u.main_chain_index > ? AND u.main_chain_index <= ?
         AND u.is_stable = 1 AND u.sequence = 'good'
         AND m.app = 'data'
       ORDER BY u.main_chain_index ASC, u.unit ASC`,
      [fromMci, cappedToMci],
    );

    const requestedChain = parseChainId(chainId);
    const govByMci = await this._fetchOrderedGovEvents(govAa, requestedChain, fromMci, cappedToMci);

    const batches = [];
    const forces = [];
    const govEvents = [];
    const lastBallMciCache = new Map();
    let inlineBlobBytes = 0;
    let approxResponseBytes = 1024;
    let totalItems = 0;
    let effectiveToMci = cappedToMci;
    let hasMoreInMci = false;
    let nextAfterPos = null;

    const rowsByMci = new Map();
    for (const row of unitRows || []) {
      const mci = Number(row.main_chain_index);
      if (!rowsByMci.has(mci)) rowsByMci.set(mci, []);
      rowsByMci.get(mci).push(row);
    }
    const allMcis = [...new Set([...rowsByMci.keys(), ...govByMci.keys()])].sort((a, b) => a - b);

    let lastCompletedMci = null;
    for (const mci of allMcis) {
      const rows = rowsByMci.get(mci) || [];
      const groupGovEvents = govByMci.get(mci) || [];
      // Build canonical ordered items within `mci`: Gov (rank 0) -> Force (rank 1) -> Batch (rank 2).
      const rawForces = [];
      const rawBatches = [];

      for (const row of rows) {
        const joint = await this.readJointAsync(row.unit);
        if (!Array.isArray(joint?.unit?.messages) || !joint.unit.messages.some(m => m?.app === 'data')) {
          throw bridgeError(`stable data unit ${row.unit} is missing its joint or messages`, 503);
        }
        const authors = (joint.unit.authors || []).map(a => a.address);
        const eventTs = Number(row.mc_timestamp || row.timestamp || joint.unit.timestamp || 0);
        let unitLastBallMci = null;
        if (typeof joint.unit.last_ball_unit === 'string' && joint.unit.last_ball_unit) {
          const lbUnit = joint.unit.last_ball_unit;
          if (!lastBallMciCache.has(lbUnit)) {
            const lbRows = await this.db.query(
              'SELECT main_chain_index FROM units WHERE unit = ? AND is_stable = 1 LIMIT 1',
              [lbUnit],
            );
            const lbMci = lbRows?.[0]?.main_chain_index;
            lastBallMciCache.set(
              lbUnit,
              lbMci != null && Number.isSafeInteger(Number(lbMci)) ? Number(lbMci) : null,
            );
          }
          unitLastBallMci = lastBallMciCache.get(lbUnit);
        }
        const dataMsgs = joint.unit.messages
          .map((msg, message_index) => ({ msg, message_index }))
          .filter(({ msg }) => msg.app === 'data' && msg.payload);
        const tempMsgs = joint.unit.messages.filter(m => m.app === 'temp_data' && m.payload);
        const tempIndex = this._indexUnitTempData(tempMsgs);

        for (const { msg, message_index } of dataMsgs) {
          const p = msg.payload;
          if (requestedChain === null || parseChainId(p.chain_id) !== requestedChain) continue;
          if (p.app === BATCH_APP_TAG) {
            let manifest;
            try {
              manifest = validateBatchManifest(p);
            } catch {
              continue;
            }
            const planned = await this._planBatchBlob(manifest, p, tempIndex);
            if (!planned) continue;
            rawBatches.push({
              unit: row.unit,
              message_index,
              eventItem: {
                unit: row.unit,
                message_index,
                mci,
                timestamp: eventTs,
                ...(unitLastBallMci !== null ? { last_ball_mci: unitLastBallMci } : {}),
                authors,
                manifest,
                blob_base64: planned.blobBase64,
                blob_source: planned.blobSource,
              },
              retainSha: planned.retainSha,
              persistSpec: planned.persistSpec,
            });
          } else if (p.app === FORCE_APP_TAG) {
            let manifest;
            try {
              manifest = validateForceManifest(p);
            } catch {
              continue;
            }
            rawForces.push({
              unit: row.unit,
              message_index,
              mci,
              timestamp: eventTs,
              manifest,
            });
          }
        }
      }

      rawForces.sort((a, b) =>
        a.unit < b.unit ? -1 : a.unit > b.unit ? 1 : a.message_index - b.message_index,
      );
      rawBatches.sort((a, b) =>
        a.unit < b.unit ? -1 : a.unit > b.unit ? 1 : a.message_index - b.message_index,
      );

      const orderedGroup = [
        ...groupGovEvents.map(item => ({ kind: 'gov', item })),
        ...rawForces.map(item => ({ kind: 'force', item })),
        ...rawBatches.map(b => ({
          kind: 'batch',
          item: b.eventItem,
          retainSha: b.retainSha,
          persistSpec: b.persistSpec,
        })),
      ];

      const startIdx = mci === fromMci + 1 && afterPos != null ? afterPos + 1 : 0;
      const sliced = orderedGroup.slice(startIdx);

      if (lastCompletedMci !== null && lastCompletedMci > fromMci) {
        // Multi-MCI page: stop cleanly before `mci` if adding the whole group exceeds budgets.
        let groupInlineBytes = 0;
        let groupJsonBytes = 0;
        let peasantOverflow = false;
        const preparedBatches = [];
        const preparedForces = [];
        const preparedGov = [];
        const groupPersists = [];
        const groupRetainShas = [];
        for (const entry of sliced) {
          if (entry.kind === 'batch') {
            const b = { ...entry.item };
            if (b.blob_base64) {
              if (inlineBlobBytes + groupInlineBytes + b.blob_base64.length > MAX_INLINE_BLOB_BYTES) {
                if (b.manifest.author_kind === 'peasant') {
                  peasantOverflow = true;
                  break;
                }
                b.blob_base64 = null;
                b.blob_source = 'omitted';
              } else {
                groupInlineBytes += b.blob_base64.length;
              }
            }
            preparedBatches.push(b);
            if (entry.retainSha) groupRetainShas.push(entry.retainSha);
            if (entry.persistSpec) {
              groupPersists.push({ ...entry.persistSpec, required: b.blob_base64 === null });
            }
            groupJsonBytes += Buffer.byteLength(JSON.stringify(b)) + 2;
          } else if (entry.kind === 'force') {
            preparedForces.push(entry.item);
            groupJsonBytes += Buffer.byteLength(JSON.stringify(entry.item)) + 2;
          } else {
            preparedGov.push(entry.item);
            groupJsonBytes += Buffer.byteLength(JSON.stringify(entry.item)) + 2;
          }
        }
        if (
          peasantOverflow ||
          approxResponseBytes + groupJsonBytes > MAX_EVENTS_RESPONSE_BYTES ||
          totalItems + sliced.length > MAX_EVENTS_ITEMS_PER_PAGE
        ) {
          effectiveToMci = lastCompletedMci;
          break;
        }
        for (const sha of groupRetainShas) {
          if (!retainShas.includes(sha)) retainShas.push(sha);
        }
        await this._persistBatchBlobs(groupPersists, retainShas);
        batches.push(...preparedBatches);
        forces.push(...preparedForces);
        govEvents.push(...preparedGov);
        inlineBlobBytes += groupInlineBytes;
        approxResponseBytes += groupJsonBytes;
        totalItems += sliced.length;
        lastCompletedMci = mci;
      } else {
        // First non-empty MCI on the page: enforce strict per-item budgets with sub-MCI pagination.
        let splitAtIdx = null;
        const pagePersists = [];
        for (let rel = 0; rel < sliced.length; rel++) {
          const absIdx = startIdx + rel;
          const entry = sliced[rel];
          let itemToPush = entry.item;
          let addedInline = 0;
          if (entry.kind === 'batch' && itemToPush.blob_base64) {
            if (inlineBlobBytes + itemToPush.blob_base64.length > MAX_INLINE_BLOB_BYTES) {
              // Both BP and digest-checked Peasant blobs are persisted in local BlobStore as
              // unverified (`verified: false` until `/blob/verify`, protected in `retainShas` for
              // this page); omit inline bytes so one MCI never exceeds 64 MiB.
              itemToPush = { ...itemToPush, blob_base64: null, blob_source: 'omitted' };
            } else {
              addedInline = itemToPush.blob_base64.length;
            }
          }
          const itemBytes = Buffer.byteLength(JSON.stringify(itemToPush)) + 2;
          if (
            rel > 0 &&
            (approxResponseBytes + itemBytes > MAX_EVENTS_RESPONSE_BYTES ||
              totalItems + 1 > MAX_EVENTS_ITEMS_PER_PAGE)
          ) {
            splitAtIdx = absIdx - 1;
            break;
          }
          if (entry.kind === 'batch') {
            batches.push(itemToPush);
            if (entry.retainSha && !retainShas.includes(entry.retainSha)) {
              retainShas.push(entry.retainSha);
            }
            if (entry.persistSpec) {
              pagePersists.push({
                ...entry.persistSpec,
                required: itemToPush.blob_base64 === null,
              });
            }
          } else if (entry.kind === 'force') {
            forces.push(itemToPush);
          } else {
            govEvents.push(entry.item);
          }
          inlineBlobBytes += addedInline;
          approxResponseBytes += itemBytes;
          totalItems += 1;
        }
        await this._persistBatchBlobs(pagePersists, retainShas);
        if (splitAtIdx !== null) {
          hasMoreInMci = true;
          nextAfterPos = splitAtIdx;
          effectiveToMci = mci - 1;
          break;
        }
        lastCompletedMci = mci;
        if (afterPos != null) {
          effectiveToMci = mci;
          break;
        }
      }
    }

    return {
      obyte_now_ts: obyteNowTs,
      stable_mci: stableMci,
      next_mci: effectiveToMci,
      event_order_version: 1,
      peasant_data_version: 1,
      ...(hasMoreInMci ? { has_more: true, partial_mci: effectiveToMci + 1, next_after_pos: nextAfterPos } : {}),
      batches,
      forces,
      gov_events: govEvents,
      ...(includeGovState ? { gov_state: await this.readGovStateCached(govAa, completeMci) } : {}),
    };
  }

  async getStatus() {
    this.pruneLeases();
    const { stableMci, tipTimestamp } = await this.readLastStableTip();
    const pendingCatchupBalls = await this.readPendingCatchupBalls();
    const { usableCount, spendableTotal } = await this.readSpendableUtxos();
    const cachedBlobs = await this.blobStore.count();
    let connectedPeers = null;
    if (this.network && typeof this.network.isConnected === 'function') {
      const rawPeers = Number(this.network.isConnected());
      connectedPeers = Number.isFinite(rawPeers) && rawPeers >= 0 ? rawPeers : 0;
    }
    const hasConnectedPeers = connectedPeers === null ? true : connectedPeers > 0;
    const networkCatchingUp =
      this.network && typeof this.network.isCatchingUp === 'function'
        ? Boolean(this.network.isCatchingUp())
        : false;
    const catchingUp = Boolean(networkCatchingUp || this.eventBusCatchingUp || pendingCatchupBalls > 0);
    const nowSecs = Math.floor(this.nowMs() / 1000);
    const tipAgeSecs = tipTimestamp !== null ? Math.max(0, nowSecs - tipTimestamp) : null;
    const tipFresh = this.allowStaleTip || (tipAgeSecs !== null && tipAgeSecs <= this.maxTipAgeSecs);
    const synced = !catchingUp && hasConnectedPeers && stableMci > 0 && tipFresh;
    return {
      address: this.address,
      stable_mci: stableMci,
      connected_peers: connectedPeers,
      catching_up: catchingUp,
      tip_age_secs: tipAgeSecs,
      synced,
      usable_utxos: usableCount,
      spendable_total: spendableTotal,
      active_leases: [...this.leases.values()].filter(lease => !lease.result).length,
      cached_blobs: cachedBlobs,
    };
  }

  async drainAndClose(timeoutMs = DEFAULT_DRAIN_TIMEOUT_MS) {
    this.closing = true;
    const effectiveTimeout =
      Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_DRAIN_TIMEOUT_MS;
    const deadline = Date.now() + effectiveTimeout;
    let timedOut = false;

    while (this.activeOps.size > 0) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        timedOut = true;
        break;
      }
      const pending = [...this.activeOps, this.walletQueue];
      let timer = null;
      const settledAll = Promise.allSettled(pending).then(() => true);
      const hitDeadline = new Promise(resolve => {
        timer = setTimeout(() => resolve(false), remaining);
        timer.unref?.();
      });
      const drained = await Promise.race([settledAll, hitDeadline]);
      if (timer) clearTimeout(timer);
      if (!drained) {
        timedOut = true;
        break;
      }
    }

    if (!timedOut) {
      const remaining = deadline - Date.now();
      if (remaining > 0) {
        let timer = null;
        const queueDrained = await Promise.race([
          this.walletQueue.then(() => true, () => true),
          new Promise(resolve => {
            timer = setTimeout(() => resolve(false), remaining);
            timer.unref?.();
          }),
        ]);
        if (timer) clearTimeout(timer);
        if (!queueDrained) timedOut = true;
      } else {
        timedOut = true;
      }
    }

    this._detachEventBus();
    if (this.blobStore && typeof this.blobStore.close === 'function') {
      const closeBudgetMs = Math.min(2000, effectiveTimeout);
      let closeTimer = null;
      const closeRes = await Promise.race([
        Promise.resolve()
          .then(() => this.blobStore.close())
          .then(
            () => true,
            err => {
              console.error('BridgeCore drainAndClose: blobStore.close() failed:', err);
              return false;
            },
          ),
        new Promise(resolve => {
          closeTimer = setTimeout(() => {
            console.error(`BridgeCore drainAndClose: blobStore.close() timed out after ${closeBudgetMs}ms`);
            resolve(false);
          }, closeBudgetMs);
          closeTimer.unref?.();
        }),
      ]);
      if (closeTimer) clearTimeout(closeTimer);
      if (!closeRes) timedOut = true;
    }
    return { drained: !timedOut };
  }

  async close(timeoutMs = DEFAULT_DRAIN_TIMEOUT_MS) {
    return this.drainAndClose(timeoutMs);
  }
}

module.exports = {
  BridgeCore,
  computeFanoutOutputs,
  DEFAULT_DRAIN_TIMEOUT_MS,
  MAX_WALLET_QUEUE_DEPTH,
  DEFAULT_MAX_TIP_AGE_SECS,
};
