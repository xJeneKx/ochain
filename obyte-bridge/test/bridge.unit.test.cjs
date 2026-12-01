'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Readable } = require('node:stream');
const test = require('node:test');
const assert = require('node:assert/strict');
const { setTimeout: sleep } = require('node:timers/promises');

const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'ochain-bridge-unit-'));
fs.mkdirSync(path.join(tmpHome, 'Library', 'Application Support'), { recursive: true });
process.env.HOME = tmpHome;

const {
  BATCH_APP_TAG,
  FORCE_APP_TAG,
  sha256Hex,
  sha256B64,
  validateBatchManifest,
  validateForceManifest,
  getBase64ObjectHashV4,
  getTempDataHashB64,
} = require('../src/codec.cjs');
const { BlobStore } = require('../src/blob-store.cjs');
const { BridgeCore, computeFanoutOutputs } = require('../src/bridge-core.cjs');
const { readRequestBuffer, createBridgeServer } = require('../src/http-server.cjs');
const MUTATION_TOKEN = crypto.randomBytes(32).toString('hex');
const mutationHeaders = { 'content-type': 'application/json', 'x-ochain-bridge-token': MUTATION_TOKEN };

test.after(() => {
  fs.rmSync(tmpHome, { recursive: true, force: true });
});

test('readRequestBuffer reassembles multibyte UTF-8 split across chunks without corruption', async () => {
  const original = JSON.stringify({ msg: 'Привет 🚀 мир — Очейн тест' });
  const raw = Buffer.from(original, 'utf8');
  const chunks = [raw.subarray(0, 17), raw.subarray(17, 19), raw.subarray(19, 25), raw.subarray(25)];
  const stream = Readable.from(chunks);
  const assembled = await readRequestBuffer(stream, 1024);
  assert.equal(assembled.toString('utf8'), original);

  const oversized = Readable.from([Buffer.alloc(600), Buffer.alloc(600)]);
  await assert.rejects(() => readRequestBuffer(oversized, 1024), /exceeds limit/);
});

test('every bridge POST requires the operator secret before any mutation', async () => {
  let mutations = 0;
  const core = {
    async close() {},
    async getStatus() { return { ready: true }; },
    async prepareBatch() { mutations++; return {}; },
    async publishBatch() { mutations++; return {}; },
    async publishForce() { mutations++; return {}; },
    async ensureUtxoFanout() { mutations++; return {}; },
    async deployAA() { mutations++; return {}; },
    async triggerAA() { mutations++; return {}; },
    async requestTestnetFaucet() { mutations++; return {}; },
  };
  await assert.rejects(() => createBridgeServer({ core }), /BRIDGE_MUTATION_TOKEN/);
  const srv = await createBridgeServer({ core, mutationToken: MUTATION_TOKEN });
  try {
    for (const route of ['/batch/prepare', '/batch/publish', '/force/publish', '/fanout', '/aa/deploy', '/aa/trigger', '/testnet/faucet']) {
      for (const headers of [{}, { 'x-ochain-bridge-token': 'wrong' }]) {
        const res = await fetch(`${srv.url}${route}`, { method: 'POST', headers, body: '{}' });
        assert.equal(res.status, 403, route);
      }
    }
    assert.equal(mutations, 0);
    const read = await fetch(`${srv.url}/health`);
    assert.equal(read.status, 200);
    const allowed = await fetch(`${srv.url}/fanout`, { method: 'POST', headers: mutationHeaders, body: '{}' });
    assert.equal(allowed.status, 200);
    assert.equal(mutations, 1);
  } finally {
    await srv.close();
  }
});

test('bridge loopback URL and request parsing support IPv6', async t => {
  const core = { async close() {}, async getStatus() { return {}; } };
  let srv;
  try {
    srv = await createBridgeServer({ core, host: '::1', mutationToken: MUTATION_TOKEN });
  } catch (err) {
    if (err?.code === 'EADDRNOTAVAIL' || err?.code === 'EAFNOSUPPORT') return t.skip('IPv6 loopback unavailable');
    throw err;
  }
  try {
    assert.match(srv.url, /^http:\/\/\[::1\]:\d+$/);
    const res = await fetch(`${srv.url}/health`);
    assert.equal(res.status, 200);
  } finally {
    await srv.close();
  }
});

test('BlobStore persists zstd/binary blobs in SQLite WAL and verifies SHA-256 across reopens', async () => {
  const dbPath = path.join(tmpHome, 'blobs.sqlite');
  const payload = Buffer.from('compressed-batch-payload-\x00\x01\xff', 'binary');
  const sha = sha256Hex(payload);

  const store1 = new BlobStore(dbPath);
  await store1.init();
  await assert.rejects(() => store1.put('0'.repeat(64), payload), /mismatch/);
  await store1.put(sha, payload);
  assert.equal(await store1.has(sha), true);
  assert.equal(await store1.count(), 1);
  await store1.close();

  const store2 = new BlobStore(dbPath);
  await store2.init();
  const fetched = await store2.get(sha);
  assert.ok(fetched);
  assert.equal(Buffer.compare(fetched, payload), 0);
  await store2._run('UPDATE blobs SET bytes = ? WHERE sha256 = ?', [Buffer.from('corrupt'), sha]);
  assert.equal(await store2.get(sha), null);
  await store2.put(sha, payload);
  const repaired = await store2.get(sha);
  assert.ok(repaired);
  assert.equal(Buffer.compare(repaired, payload), 0);
  await store2.close();
});

test('computeFanoutOutputs splits UTXOs when below threshold and respects low balance', () => {
  const addr = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  assert.deepEqual(
    computeFanoutOutputs({ usableCount: 8, spendableTotal: 500000, minUtxoCount: 8, utxoAmount: 20000, address: addr }),
    [],
  );
  const plan = computeFanoutOutputs({ usableCount: 2, spendableTotal: 200000, minUtxoCount: 8, utxoAmount: 20000, address: addr });
  assert.equal(plan.length, 6);
  assert.equal(plan[0].amount, 20000);

  const capped = computeFanoutOutputs({ usableCount: 0, spendableTotal: 45000, minUtxoCount: 8, utxoAmount: 20000, address: addr });
  assert.equal(capped.length, 2);
});

test('BridgeCore enforces two-phase prepare leases with expiry & serves HTTP /blob after reopen', async () => {
  const store = new BlobStore(path.join(tmpHome, 'bridge-blobs.sqlite'));
  await store.init();
  const mockDb = {
    async query(sql) {
      if (sql.includes('MAX(main_chain_index)')) return [{ stable_mci: 42 }];
      if (sql.includes('FROM outputs')) return [{ amount: 50000 }, { amount: 50000 }];
      return [];
    },
  };
  const mockWallet = {
    async sendMultiPayment() {
      return { unit: 'MOCKUNIT123' };
    },
  };
  const core = new BridgeCore({
    db: mockDb,
    wallet: mockWallet,
    blobStore: store,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    leaseTtlMs: 60,
  });

  const blob = Buffer.from('zstd-test-bytes');
  const blobSha = sha256Hex(blob);
  const blobShaB64 = sha256B64(blob);
  const manifest = validateBatchManifest({
    app: BATCH_APP_TAG,
    chain_id: 133701,
    epoch: 1,
    view: 0,
    from_height: 1,
    to_height: 3,
    state_root: Buffer.alloc(32, 0xab).toString('base64'),
    blob_sha256: blobShaB64,
    temp_data_hash: getTempDataHashB64(blob),
    author_kind: 'bp',
    signers: 1,
    sigs: Buffer.alloc(64, 0x11).toString('base64'),
  });

  const srv = await createBridgeServer({ core, port: 0, mutationToken: MUTATION_TOKEN });
  try {
    const prep1 = await fetch(`${srv.url}/batch/prepare`, {
      method: 'POST',
      headers: mutationHeaders,
      body: JSON.stringify({ manifest, blobBase64: blob.toString('base64') }),
    }).then(r => r.json());
    assert.equal(prep1.ok, true);
    assert.ok(prep1.lease_id);

    const prepConflict = await fetch(`${srv.url}/batch/prepare`, {
      method: 'POST',
      headers: mutationHeaders,
      body: JSON.stringify({ manifest, blobBase64: blob.toString('base64') }),
    }).then(r => r.json());
    assert.equal(prepConflict.ok, false);
    assert.match(prepConflict.error, /lease conflict/);

    await sleep(80);
    const prep2 = await fetch(`${srv.url}/batch/prepare`, {
      method: 'POST',
      headers: mutationHeaders,
      body: JSON.stringify({ manifest, blobBase64: blob.toString('base64') }),
    }).then(r => r.json());
    assert.equal(prep2.ok, true);

    const fetchedBlob = await fetch(`${srv.url}/blob/${blobSha}`).then(async r => ({
      status: r.status,
      buf: Buffer.from(await r.arrayBuffer()),
    }));
    assert.equal(fetchedBlob.status, 200);
    assert.equal(Buffer.compare(fetchedBlob.buf, blob), 0);

    const forceManifest = validateForceManifest({
      app: FORCE_APP_TAG,
      chain_id: 133701,
      sender_eth: '0x1111111111111111111111111111111111111111',
      tx_hash: '0x' + 'cd'.repeat(32),
      raw_tx_b64: Buffer.from([2, 1, 2, 3]).toString('base64'),
      max_priority_fee_wei: '1000000000',
    });
    const fRes = await fetch(`${srv.url}/force/publish`, {
      method: 'POST',
      headers: mutationHeaders,
      body: JSON.stringify({ manifest: forceManifest }),
    }).then(r => r.json());
    assert.equal(fRes.ok, true);
    assert.equal(fRes.unit, 'MOCKUNIT123');
    assert.ok(getBase64ObjectHashV4(manifest));
  } finally {
    await srv.close();
  }
});

test('one prepared lease submits once across concurrent publication, timeout and retry', async () => {
  const blob = Buffer.from('leased batch');
  const manifest = {
    app: BATCH_APP_TAG, chain_id: 133701, epoch: 1, from_height: 1,
    state_root: Buffer.alloc(32, 1).toString('base64'), blob_sha256: sha256B64(blob),
    temp_data_hash: getTempDataHashB64(blob),
    signers: 1, sigs: Buffer.alloc(64, 2).toString('base64'),
  };
  const entered = Promise.withResolvers();
  const sent = Promise.withResolvers();
  let payments = 0;
  const core = new BridgeCore({
    blobStore: { async get() { return blob; }, async put() {} },
    db: { async query() { return []; } },
    wallet: { async sendMultiPayment() { payments++; entered.resolve(); return sent.promise; } },
  });
  const prep = { manifest, blobBase64: blob.toString('base64') };
  const { lease_id, lease_key, expires_at } = await core.prepareBatch(prep);
  const request = { manifest, lease_id };
  await assert.rejects(core.publishBatch({ ...request, manifest: { ...manifest, epoch: 2 } }), /mismatch/);
  const first = core.publishBatch(request);
  await entered.promise;
  core.pruneLeases(expires_at + 1);
  assert.ok(core.leases.has(lease_key));
  assert.equal((await core.prepareBatch(prep)).lease_id, lease_id);
  await assert.rejects(core.prepareBatch({ ...prep, manifest: { ...manifest, epoch: 2 } }), /lease conflict/);
  await assert.rejects(core.publishBatch({ manifest }), /requires its lease/);
  const second = core.publishBatch(request);
  sent.resolve({ unit: 'UNIT-1' });
  const result = await first;
  assert.deepEqual(await second, result);
  const retry = await core.prepareBatch(prep);
  assert.equal(retry.lease_id, lease_id);
  assert.deepEqual(await core.publishBatch({ manifest, lease_id: retry.lease_id }), result);
  assert.equal(payments, 1);
  core.pruneLeases(core.leases.get(lease_key).expiresAt + 1);
  await assert.rejects(core.publishBatch(request), /invalid or expired/);

  const fresh = await core.prepareBatch(prep);
  core.wallet.sendMultiPayment = async () => { throw new Error('wallet unavailable'); };
  await assert.rejects(core.publishBatch({ manifest, lease_id: fresh.lease_id }), /wallet unavailable/);
  assert.ok((await core.prepareBatch(prep)).lease_id);
});

test('node_modules/ocore remains strictly unmodified', () => {
  const hashFile = rel =>
    crypto.createHash('sha256').update(fs.readFileSync(path.resolve(__dirname, '../../', rel))).digest('hex');
  assert.equal(
    hashFile('node_modules/ocore/storage.js'),
    '39ee1ae61de00504a8777fe6b26c655f7eef480c7c8ce539e193a2d79ff1d2ae',
  );
  assert.equal(
    hashFile('node_modules/ocore/main_chain.js'),
    '002af87c70109b08873d7a3823122c352c32f0eb0df78785a0b2e36c38ef494b',
  );
});

test('a BP batch cannot be published without prepare, even when no lease exists', async () => {
  const blob = Buffer.from('unprepared-batch');
  const manifest = {
    app: BATCH_APP_TAG,
    chain_id: 133701,
    epoch: 1,
    from_height: 1,
    state_root: Buffer.alloc(32, 1).toString('base64'),
    blob_sha256: sha256B64(blob),
    temp_data_hash: getTempDataHashB64(blob),
    signers: 1,
    sigs: Buffer.alloc(64, 2).toString('base64'),
  };
  let payments = 0;
  const core = new BridgeCore({
    blobStore: { async get() { return blob; }, async put() {} },
    db: { async query() { return []; } },
    wallet: { async sendMultiPayment() { payments++; return { unit: 'UNIT' }; } },
  });
  await assert.rejects(
    core.publishBatch({ manifest, blobBase64: blob.toString('base64') }),
    /requires its lease/,
  );
  assert.equal(payments, 0);
});

test('BridgeCore caches gov_state per (govAa, stable_mci) across repeated scanDagEvents calls', async () => {
  const store = new BlobStore(path.join(tmpHome, 'gov-cache-blobs.sqlite'));
  await store.init();
  let currentStableMci = 42;
  const mockDb = {
    async query(sql) {
      if (sql.includes('stable_mci')) return [{ stable_mci: currentStableMci }];
      return [];
    },
  };
  const core = new BridgeCore({
    db: mockDb,
    wallet: { async sendMultiPayment() { return { unit: 'U' }; } },
    blobStore: store,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });

  let govReads = 0;
  core.readGovState = async govAa => {
    govReads += 1;
    return { aa: govAa, mci: currentStableMci };
  };

  try {
    const r1 = await core.scanDagEvents({ chainId: 133701, govAa: 'TESTAA', fromMci: 42, limit: 100 });
    const r2 = await core.scanDagEvents({ chainId: 133701, govAa: 'TESTAA', fromMci: 42, limit: 101 });
    assert.equal(govReads, 1);
    assert.deepEqual(r1.gov_state, { aa: 'TESTAA', mci: 42 });
    assert.deepEqual(r2.gov_state, { aa: 'TESTAA', mci: 42 });

    currentStableMci = 43;
    const r3 = await core.scanDagEvents({ chainId: 133701, govAa: 'TESTAA', fromMci: 42, limit: 102 });
    const r4 = await core.scanDagEvents({ chainId: 133701, govAa: 'TESTAA', fromMci: 42, limit: 103 });
    assert.equal(govReads, 2);
    assert.deepEqual(r3.gov_state, { aa: 'TESTAA', mci: 43 });
    assert.deepEqual(r4.gov_state, { aa: 'TESTAA', mci: 43 });
  } finally {
    await core.close();
  }
});

test('events opt out of gov_state without sharing the legacy response cache', async () => {
  const core = new BridgeCore({
    db: { async query(sql) { return sql.includes('stable_mci') ? [{ stable_mci: 42 }] : []; } },
    wallet: {},
    blobStore: { async close() {} },
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });
  let reads = 0;
  core.readGovState = async () => { reads++; return { checkpoint: 42 }; };
  const srv = await createBridgeServer({ core, port: 0, mutationToken: MUTATION_TOKEN });
  try {
    const base = `${srv.url}/events?chain_id=133701&gov_aa=TESTAA&from_mci=42`;
    const lean = await fetch(`${base}&include_gov_state=0`).then(r => r.json());
    assert.equal(Object.hasOwn(lean, 'gov_state'), false);
    assert.equal(reads, 0);
    const legacy = await fetch(base).then(r => r.json());
    assert.deepEqual(legacy.gov_state, { checkpoint: 42 });
    assert.equal(reads, 1);
    const leanAgain = await fetch(`${base}&include_gov_state=0`).then(r => r.json());
    assert.equal(Object.hasOwn(leanAgain, 'gov_state'), false);
    assert.equal(reads, 1);
  } finally {
    await srv.close();
  }
});

test('missing stable data joint fails scan before advancing next_mci', async () => {
  const core = new BridgeCore({
    db: { async query(sql) {
      if (sql.includes('stable_mci')) return [{ stable_mci: 10 }];
      if (sql.includes('FROM units u')) return [{ unit: 'MISSING', main_chain_index: 5 }];
      return [];
    } },
    wallet: {},
    blobStore: { async close() {} },
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });
  const srv = await createBridgeServer({ core, port: 0, mutationToken: MUTATION_TOKEN });
  try {
    for (const joint of [null, { unit: { messages: [] } }]) {
      core.readJointAsync = async () => joint;
      const response = await fetch(`${srv.url}/events?chain_id=133701&from_mci=0`);
      assert.equal(response.status, 503);
      const body = await response.json();
      assert.match(body.error, /stable data unit MISSING is missing/);
      assert.equal(Object.hasOwn(body, 'next_mci'), false);
      assert.equal(core.eventsCache.size, 0);
    }
  } finally {
    await srv.close();
  }
});

test('BridgeCore skips malformed L1 batch/force manifests and HTTP /events rejects invalid from_mci', async () => {
  const store = new BlobStore(path.join(tmpHome, 'poison-pill-blobs.sqlite'));
  await store.init();

  const validBlob = Buffer.from('valid-compressed-blob');
  const validShaB64 = sha256B64(validBlob);
  const validBatchManifest = {
    app: BATCH_APP_TAG,
    chain_id: 133701,
    epoch: 1,
    from_height: 1,
    state_root: Buffer.alloc(32, 0xaa).toString('base64'),
    blob_sha256: validShaB64,
    temp_data_hash: getTempDataHashB64(validBlob),
    signers: 1,
    sigs: Buffer.alloc(64, 0x22).toString('base64'),
  };
  const validForceManifest = {
    app: FORCE_APP_TAG,
    chain_id: 133701,
    sender_eth: '0x1111111111111111111111111111111111111111',
    tx_hash: '0x' + 'bb'.repeat(32),
    raw_tx_b64: Buffer.from([2, 1, 2, 3]).toString('base64'),
    max_priority_fee_wei: '1000000000',
  };

  const mockDb = {
    async query(sql) {
      if (sql.includes('stable_mci')) return [{ stable_mci: 10 }];
      if (sql.includes('FROM units u')) {
        return [
          { unit: 'POISON_BATCH', main_chain_index: 5, timestamp: 1700000000 },
          { unit: 'POISON_FORCE', main_chain_index: 6, timestamp: 1700000001 },
          { unit: 'VALID_UNIT', main_chain_index: 7, timestamp: 1700000002 },
        ];
      }
      return [];
    },
  };

  const core = new BridgeCore({
    db: mockDb,
    wallet: { async sendMultiPayment() { return { unit: 'U' }; } },
    blobStore: store,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });
  core.readJointAsync = async unit => {
    if (unit === 'POISON_BATCH') {
      return {
        unit: {
          timestamp: 1700000000,
          authors: [{ address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
          messages: [{ app: 'data', payload: { app: BATCH_APP_TAG, chain_id: 133701 } }],
        },
      };
    }
    if (unit === 'POISON_FORCE') {
      return {
        unit: {
          timestamp: 1700000001,
          authors: [{ address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
          messages: [{ app: 'data', payload: { app: FORCE_APP_TAG, chain_id: 133701, raw_tx_b64: '' } }],
        },
      };
    }
    if (unit === 'VALID_UNIT') {
      return {
        unit: {
          timestamp: 1700000002,
          authors: [{ address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
          messages: [
            // L1 data can use any JSON type for chain_id; only scalar identifiers belong here.
            ...[validBatchManifest, validForceManifest].flatMap(manifest =>
              [null, false, {}, [133701], { toString: 'identifier' }, 133702].map(chain_id =>
                ({ app: 'data', payload: { ...manifest, chain_id } }))),
            { app: 'data', payload: validBatchManifest },
            { app: 'temp_data', payload: { data: validBlob.toString('base64') } },
            { app: 'data', payload: validForceManifest },
          ],
        },
      };
    }
    return null;
  };

  const srv = await createBridgeServer({ core, port: 0, mutationToken: MUTATION_TOKEN });
  try {
    const events = await fetch(`${srv.url}/events?chain_id=133701&from_mci=-1&limit=100`).then(r => r.json());
    assert.equal(events.ok, true);
    assert.equal(events.batches.length, 1);
    assert.equal(events.next_mci, 10);
    assert.equal(events.batches[0].unit, 'VALID_UNIT');
    assert.equal(events.batches[0].blob_source, 'temp_data');
    assert.equal(events.forces.length, 1);
    assert.equal(events.forces[0].unit, 'VALID_UNIT');

    const badFromMci = await fetch(`${srv.url}/events?chain_id=133701&from_mci=NaN`);
    assert.equal(badFromMci.status, 400);
    const badJson = await badFromMci.json();
    assert.equal(badJson.ok, false);
    assert.match(badJson.error, /invalid from_mci/);
  } finally {
    await srv.close();
  }
});

test('validateBatchManifest omits default fields, matches Rust v4 hash vector, and enforces compact invariants', () => {
  const legacyVectorObj = {
    app: BATCH_APP_TAG,
    chain_id: 424242,
    epoch: 1,
    from_height: 67,
    state_root: Buffer.alloc(32, 0xab).toString('base64'),
    blob_sha256: Buffer.alloc(32, 0xcd).toString('base64'),
    signers: 7,
    sigs: Buffer.alloc(192, 0xef).toString('base64'),
  };
  assert.equal(getBase64ObjectHashV4(legacyVectorObj), 'zqYtoGQ5DzacqifeUZ8f8QDCz5HhBACqKWpYcebZ81Q=');

  // BP manifests without temp_data_hash are strictly rejected.
  assert.throws(() => validateBatchManifest(legacyVectorObj), /bp batch requires temp_data_hash/);
  assert.throws(
    () => validateBatchManifest({ ...legacyVectorObj, temp_data_hash: null }),
    /bp batch requires temp_data_hash/,
  );

  const manifest = validateBatchManifest({
    ...legacyVectorObj,
    view: 0,
    to_height: 67,
    author_kind: 'bp',
    temp_data_hash: Buffer.alloc(32, 0x55).toString('base64'),
  });
  assert.equal('view' in manifest, false);
  assert.equal('to_height' in manifest, false);
  assert.equal('author_kind' in manifest, false);
  assert.equal(manifest.temp_data_hash, Buffer.alloc(32, 0x55).toString('base64'));

  assert.throws(
    () =>
      validateBatchManifest({
        ...manifest,
        signers: 3,
      }),
    /invalid sigs payload/,
  );

  assert.throws(
    () =>
      validateBatchManifest({
        ...manifest,
        blob_sha256: '00'.repeat(22),
      }),
    /canonical 32-byte base64/,
  );

  for (const field of ['epoch', 'from_height', 'to_height', 'view', 'signers']) {
    for (const invalid of [true, false, null, [1], { n: 1 }]) {
      assert.throws(
        () => validateBatchManifest({ ...manifest, [field]: invalid }),
        /invalid/,
        `${field}=${JSON.stringify(invalid)}`,
      );
    }
  }

  assert.throws(
    () =>
      validateBatchManifest({
        app: BATCH_APP_TAG,
        chain_id: 424242,
        epoch: 1,
        from_height: 67,
        state_root: Buffer.alloc(32, 0xab).toString('base64'),
        blob_sha256: Buffer.alloc(32, 0xcd).toString('base64'),
        author_kind: 'peasant',
        signers: 1,
        sigs: Buffer.alloc(64, 0xef).toString('base64'),
      }),
    /peasant batch must not carry signers/,
  );

  const validPeasant = validateBatchManifest({
    app: BATCH_APP_TAG,
    chain_id: 424242,
    epoch: 1,
    from_height: 67,
    state_root: Buffer.alloc(32, 0xab).toString('base64'),
    blob_sha256: Buffer.alloc(32, 0xcd).toString('base64'),
    author_kind: 'peasant',
  });
  assert.equal(validPeasant.author_kind, 'peasant');
  assert.equal('signers' in validPeasant, false);
  assert.equal('sigs' in validPeasant, false);
});

test('SQLite completed-MCI barrier includes indirect AA triggers and replay has canonical identities', async () => {
  const sqlite3 = require('sqlite3');
  const file = path.join(tmpHome, 'dag-replay.sqlite');
  const sqlite = await new Promise((resolve, reject) => {
    const db = new sqlite3.Database(file, err => err ? reject(err) : resolve(db));
  });
  const db = { query: (sql, args = []) => new Promise((resolve, reject) =>
    sqlite.all(sql, args, (err, rows) => err ? reject(err) : resolve(rows))) };
  const exec = sql => new Promise((resolve, reject) => sqlite.exec(sql, err => err ? reject(err) : resolve()));
  const core = new BridgeCore({ db, wallet: {}, address: 'BRIDGE', blobStore: { async get() { return null; } } });
  let govReads = 0;
  core.readGovState = async () => { govReads++; return {}; };
  const force = { app: FORCE_APP_TAG, chain_id: 133701,
    sender_eth: '0x' + '11'.repeat(20), tx_hash: '0x' + 'bb'.repeat(32),
    raw_tx_b64: Buffer.from([2, 1, 2, 3]).toString('base64'), max_priority_fee_wei: '1' };
  core.readJointAsync = async () => ({ unit: { timestamp: 100, authors: [], messages: [
    { app: 'data', payload: force }, { app: 'text', payload: 'gap' }, { app: 'data', payload: force },
  ] } });
  try {
    await exec(`CREATE TABLE units (unit TEXT PRIMARY KEY, main_chain_index INTEGER, timestamp INTEGER,
      creation_date TEXT, level INTEGER, is_stable INTEGER, is_on_main_chain INTEGER, sequence TEXT);
      CREATE TABLE messages (unit TEXT, app TEXT);
      CREATE TABLE aa_triggers (mci INTEGER, unit TEXT, address TEXT, PRIMARY KEY(mci, unit, address));
      CREATE TABLE aa_responses (aa_response_id INTEGER PRIMARY KEY, mci INTEGER, trigger_address TEXT,
        aa_address TEXT, trigger_unit TEXT, response_unit TEXT UNIQUE, response TEXT, bounced INTEGER,
        UNIQUE(trigger_unit, aa_address));
      INSERT INTO units VALUES ('MC',10,100,'',10,1,1,'good'),('ROOT',8,100,'',4,1,0,'good'),
        ('CHILD',8,100,'',11,1,0,'good'),('DATA',8,100,'',5,1,0,'good'),
        ('DIRECT',8,100,'',9,1,0,'good');
      INSERT INTO messages VALUES ('DATA','data');
      INSERT INTO aa_triggers VALUES (8,'ROOT','UNRELATED_AA');`);
    const options = { chainId: 133701, govAa: 'GOV', fromMci: 7, limit: 100, includeGovState: false };
    const pending = await core._scanDagEventsUncached(options);
    assert.equal(pending.stable_mci, 10);
    assert.equal(pending.next_mci, 7);
    assert.deepEqual(pending.forces, []);
    assert.deepEqual(pending.gov_events, []);
    assert.equal(govReads, 0);
    // ocore commits all responses and the primary trigger deletion atomically.
    await exec('BEGIN');
    for (const [id, aa, trigger, response, event] of [
      [10, 'UNRELATED_AA', 'ROOT', 'CHILD', 'parent'],
      [20, 'GOV', 'CHILD', null, 'indirect'],
      [30, 'GOV', 'DIRECT', null, 'direct'],
    ]) {
      await db.query('INSERT INTO aa_responses VALUES (?,8,?,?,?,?,?,0)',
        [id, 'AUTHOR', aa, trigger, response, JSON.stringify({ responseVars: { ochain_gov: 'v1', event } })]);
    }
    await exec('DELETE FROM aa_triggers; COMMIT');
    const complete = await core._scanDagEventsUncached(options);
    assert.equal(complete.next_mci, 10);
    assert.equal(complete.event_order_version, 1);
    assert.deepEqual(complete.forces.map(f => [f.unit, f.message_index]), [['DATA', 0], ['DATA', 2]]);
    assert.deepEqual(complete.gov_events.map(e => [e.trigger_unit, e.execution_order]), [
      ['CHILD', [4, 'ROOT', 'UNRELATED_AA/GOV']], ['DIRECT', [9, 'DIRECT', 'GOV']],
    ]);
    // Simulate another local response-id allocation, including reversed ids.
    await exec('UPDATE aa_responses SET aa_response_id = aa_response_id + 100; UPDATE aa_responses SET aa_response_id = 200 - aa_response_id');
    const replay = await core._scanDagEventsUncached(options);
    const identities = page => page.gov_events.map(({ aa_response_id, ...event }) => event);
    assert.deepEqual(identities(replay), identities(complete));
    assert.equal(govReads, 0);
    await db.query('INSERT INTO aa_triggers VALUES (8,?,?)', ['ROOT', 'UNRELATED_AA']);
    await assert.rejects(core._scanDagEventsUncached({ ...options, fromMci: 8 }), /beyond completed MCI/);
  } finally {
    await new Promise((resolve, reject) => sqlite.close(err => err ? reject(err) : resolve()));
  }
});

test('only the permanent Obyte data message supplies bytes for a peasant batch', async () => {
  const bytes = Buffer.from('sample escape payload');
  const manifest = validateBatchManifest({app:BATCH_APP_TAG,chain_id:1,epoch:1,from_height:1,
    author_kind:'peasant', state_root:Buffer.alloc(32).toString('base64'),blob_sha256:sha256B64(bytes)});
  const db = {async query(sql) { return sql.includes('stable_mci') ? [{stable_mci:2}] :
    [{unit:'without',main_chain_index:1},{unit:'with',main_chain_index:2}]; }};
  const core = new BridgeCore({db,blobStore:{get(){assert.fail('escape read consulted archive');}}});
  const messages = core.buildBatchMessages(manifest, bytes);
  assert.deepEqual(messages.map(m=>m.app), ['data']);
  core.readJointAsync = async unit => ({unit:{messages:unit === 'with' ? messages :
    [{app:'data',payload:manifest},{app:'temp_data',payload:{data:bytes.toString('base64')}}]}});
  const page = await core.scanDagEvents({chainId:1,fromMci:0,includeGovState:false});
  assert.equal(page.peasant_data_version,1);
  assert.deepEqual(page.batches.map(b=>b.blob_base64),[null,bytes.toString('base64')]);
});

test('durable batch idempotency, 7->8 fanout boundary, gated test endpoints, events size cap, and v4 hash vector', async () => {
  // usableCount === minUtxoCount - 1 splits change into 2 fanout outputs
  const addr = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  const fan = computeFanoutOutputs({ usableCount: 7, spendableTotal: 500000, minUtxoCount: 8, utxoAmount: 20000, address: addr });
  assert.equal(fan.length, 2);

  // Non-BMP surrogates, UTF-16 key order, and float formatting match the Rust v4 hash vector.
  const v4Vec = { '\uE000': 1, '\u{10000}': '😀', f: 1.0, z: -0.0 };
  assert.equal(getBase64ObjectHashV4(v4Vec), 'mtFiYzdW+grA11oL4N19lOU1ZNEagO2a9Z22HkfIVBk=');

  // publishBatch idempotency persists across BridgeCore restarts.
  const store = new BlobStore(path.join(tmpHome, 'idempotent-publish.sqlite'));
  await store.init();
  let sends = 0;
  const blob = Buffer.from('idempotent-batch-bytes');
  const manifest = {
    app: BATCH_APP_TAG,
    chain_id: 133701,
    epoch: 1,
    from_height: 10,
    to_height: 11,
    state_root: Buffer.alloc(32, 3).toString('base64'),
    blob_sha256: sha256B64(blob),
    temp_data_hash: getTempDataHashB64(blob),
    signers: 1,
    sigs: Buffer.alloc(64, 4).toString('base64'),
  };
  const mockDb = { async query() { return []; } };
  const mockWallet = { async sendMultiPayment() { sends++; return { unit: 'UNIT_PERSISTED_1' }; } };

  const core1 = new BridgeCore({ db: mockDb, wallet: mockWallet, blobStore: store, address: addr });
  const prep1 = await core1.prepareBatch({ manifest, blobBase64: blob.toString('base64') });
  const pub1 = await core1.publishBatch({ manifest, lease_id: prep1.lease_id });
  assert.equal(pub1.unit, 'UNIT_PERSISTED_1');
  assert.equal(sends, 1);

  const core2 = new BridgeCore({ db: mockDb, wallet: mockWallet, blobStore: store, address: addr });
  const prep2 = await core2.prepareBatch({ manifest, blobBase64: blob.toString('base64') });
  const pub2 = await core2.publishBatch({ manifest, lease_id: prep2.lease_id });
  assert.equal(pub2.unit, 'UNIT_PERSISTED_1');
  assert.equal(pub2.duplicate, true);
  assert.equal(sends, 1);
  await store.close();

  // /aa/deploy, /aa/trigger, /testnet/faucet return 403 with valid token by default.
  const srvClosed = await createBridgeServer({
    core: {
      async close() {},
      async deployAA() { return { deployed: true }; },
      async triggerAA() { return { triggered: true }; },
      async requestTestnetFaucet() { return { requested: true }; },
    },
    mutationToken: MUTATION_TOKEN,
  });
  try {
    for (const route of ['/aa/deploy', '/aa/trigger', '/testnet/faucet']) {
      const r = await fetch(`${srvClosed.url}${route}`, { method: 'POST', headers: mutationHeaders, body: '{}' });
      assert.equal(r.status, 403, route);
    }
  } finally {
    await srvClosed.close();
  }
  const srvOpen = await createBridgeServer({
    core: {
      async close() {},
      async deployAA() { return { deployed: true }; },
      async triggerAA() { return { triggered: true }; },
      async requestTestnetFaucet() { return { requested: true }; },
    },
    mutationToken: MUTATION_TOKEN,
    enableTestEndpoints: true,
  });
  try {
    const r = await fetch(`${srvOpen.url}/aa/deploy`, { method: 'POST', headers: mutationHeaders, body: '{}' });
    assert.equal(r.status, 200);
  } finally {
    await srvOpen.close();
  }

  // Omit inline BP blobs above MAX_INLINE_BLOB_BYTES (16 MiB).
  const bigRaw = Buffer.alloc(4 * 1024 * 1024, 0x2a);
  const bigManifest = validateBatchManifest({
    app: BATCH_APP_TAG,
    chain_id: 1,
    epoch: 1,
    from_height: 1,
    state_root: Buffer.alloc(32, 5).toString('base64'),
    blob_sha256: sha256B64(bigRaw),
    temp_data_hash: getTempDataHashB64(bigRaw),
    signers: 1,
    sigs: Buffer.alloc(64, 6).toString('base64'),
  });
  const bigB64 = bigRaw.toString('base64');
  const inlineCapCore = new BridgeCore({
    db: {
      async query(sql) {
        if (sql.includes('stable_mci')) return [{ stable_mci: 5 }];
        if (sql.includes('FROM units u')) {
          return [
            { unit: 'U1', main_chain_index: 1 },
            { unit: 'U2', main_chain_index: 2 },
            { unit: 'U3', main_chain_index: 3 },
          ];
        }
        return [];
      },
    },
    blobStore: { async put() {}, async get() { return null; } },
  });
  inlineCapCore.readJointAsync = async () => ({
    unit: {
      messages: [
        { app: 'data', payload: bigManifest },
        { app: 'temp_data', payload: { data: bigB64 } },
      ],
    },
  });
  const inlineCapPage = await inlineCapCore.scanDagEvents({ chainId: 1, fromMci: 0, includeGovState: false });
  assert.equal(inlineCapPage.batches.length, 3);
  assert.equal(inlineCapPage.batches[0].blob_source, 'temp_data');
  assert.equal(inlineCapPage.batches[1].blob_source, 'temp_data');
  assert.equal(inlineCapPage.batches[2].blob_source, 'omitted');
  assert.equal(inlineCapPage.batches[2].blob_base64, null);
});

test('publishBatch recovers unit from Ocore DB after post-payment store failure and Host rejects DNS rebinding', async () => {
  const store = new BlobStore(path.join(tmpHome, 'crash-idemp.sqlite'));
  await store.init();
  const blob = Buffer.from('crash-idemp-blob');
  const manifest = validateBatchManifest({
    app: BATCH_APP_TAG,
    chain_id: 133701,
    epoch: 1,
    from_height: 55,
    state_root: Buffer.alloc(32, 9).toString('base64'),
    blob_sha256: sha256B64(blob),
    temp_data_hash: getTempDataHashB64(blob),
    signers: 1,
    sigs: Buffer.alloc(64, 7).toString('base64'),
  });
  let payments = 0;
  let storedInOcore = false;
  let failPutPublished = true;
  const origPutPublished = store.putPublishedBatch.bind(store);
  store.putPublishedBatch = async args => {
    if (failPutPublished) throw new Error('disk full');
    return origPutPublished(args);
  };
  const mockDb = {
    async query(sql) {
      if (sql.includes('FROM messages m') && storedInOcore) {
        return [{ unit: 'OCORE_UNIT_55' }];
      }
      return [];
    },
  };
  const mockWallet = {
    async sendMultiPayment() {
      payments++;
      storedInOcore = true;
      return { unit: 'OCORE_UNIT_55' };
    },
  };
  const addr = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  const core1 = new BridgeCore({ db: mockDb, wallet: mockWallet, blobStore: store, address: addr });
  const prep1 = await core1.prepareBatch({ manifest, blobBase64: blob.toString('base64'), prepare_id: 'prep-55' });
  const prep1Retry = await core1.prepareBatch({ manifest, blobBase64: blob.toString('base64'), prepare_id: 'prep-55' });
  assert.equal(prep1Retry.lease_id, prep1.lease_id);
  await assert.rejects(core1.publishBatch({ manifest, lease_id: prep1.lease_id }), /disk full/);
  assert.equal(payments, 1);

  failPutPublished = false;
  const core2 = new BridgeCore({ db: mockDb, wallet: mockWallet, blobStore: store, address: addr });
  const prep2 = await core2.prepareBatch({ manifest, blobBase64: blob.toString('base64'), prepare_id: 'prep-55' });
  const pub2 = await core2.publishBatch({ manifest, lease_id: prep2.lease_id });
  assert.equal(pub2.unit, 'OCORE_UNIT_55');
  assert.equal(pub2.duplicate, true);
  assert.equal(payments, 1);

  // BlobStore upsert must never downgrade verified=1 to verified=0.
  const sha = sha256Hex(blob);
  await store.put(sha, blob, { verified: true });
  await store.put(sha, blob, { verified: false });
  const row = await store._get('SELECT verified FROM blobs WHERE sha256 = ?', [sha]);
  assert.equal(row.verified, 1);

  const srv = await createBridgeServer({ core: core2, mutationToken: MUTATION_TOKEN });
  try {
    const http = require('node:http');
    const badHostStatus = await new Promise((resolve, reject) => {
      const req = http.request(srv.url + '/health', { headers: { Host: 'evil.example:8651' } }, res => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(badHostStatus, 403);
  } finally {
    await srv.close();
  }
  await store.close();
});

test('temp_data_hash enforces Ocore v4 temp_data binding and drops bare data-only BP manifests', async () => {
  const objectHash = require('ocore/object_hash');
  const blob = Buffer.from('temp-data-bound-compressed-batch');
  const tempHash = getTempDataHashB64(blob);
  assert.equal(tempHash, objectHash.getBase64Hash(blob.toString('base64'), true));

  const withTempHash = validateBatchManifest({
    app: BATCH_APP_TAG,
    chain_id: 1,
    epoch: 1,
    from_height: 1,
    state_root: Buffer.alloc(32, 1).toString('base64'),
    blob_sha256: sha256B64(blob),
    temp_data_hash: tempHash,
    signers: 1,
    sigs: Buffer.alloc(64, 2).toString('base64'),
  });
  const legacyNoTempHash = {
    app: BATCH_APP_TAG,
    chain_id: 1,
    epoch: 1,
    from_height: 2,
    state_root: Buffer.alloc(32, 3).toString('base64'),
    blob_sha256: sha256B64(Buffer.from('legacy-missing-blob')),
    signers: 1,
    sigs: Buffer.alloc(64, 4).toString('base64'),
  };
  assert.throws(() => validateBatchManifest(legacyNoTempHash), /bp batch requires temp_data_hash/);

  const joints = new Map([
    // Bare data-only unit with temp_data_hash and NO temp_data message -> MUST be dropped
    ['U_BARE_COMMITTED', { unit: { messages: [{ app: 'data', payload: withTempHash }] } }],
    // Bare data-only legacy unit with NO temp_data message and uncached blob -> MUST be dropped
    ['U_BARE_LEGACY', { unit: { messages: [{ app: 'data', payload: legacyNoTempHash }] } }],
    // Pruned temp_data header matching temp_data_hash -> emitted as missing for peer recovery
    [
      'U_PRUNED_VALID',
      {
        unit: {
          messages: [
            { app: 'data', payload: withTempHash },
            { app: 'temp_data', payload: { data_hash: tempHash, data_length: blob.toString('base64').length } },
          ],
        },
      },
    ],
    // Live temp_data whose data_hash matches another blob -> dropped
    [
      'U_WRONG_TEMP',
      {
        unit: {
          messages: [
            { app: 'data', payload: withTempHash },
            { app: 'temp_data', payload: { data: Buffer.from('wrong').toString('base64') } },
          ],
        },
      },
    ],
  ]);

  const core = new BridgeCore({
    db: {
      async query(sql) {
        if (sql.includes('stable_mci')) return [{ stable_mci: 4 }];
        if (sql.includes('FROM units u')) {
          return [
            { unit: 'U_BARE_COMMITTED', main_chain_index: 1 },
            { unit: 'U_BARE_LEGACY', main_chain_index: 2 },
            { unit: 'U_PRUNED_VALID', main_chain_index: 3 },
            { unit: 'U_WRONG_TEMP', main_chain_index: 4 },
          ];
        }
        return [];
      },
    },
    blobStore: { async put() {}, async get() { return null; }, async has() { return false; } },
  });
  core.readJointAsync = async unit => joints.get(unit);

  const page = await core.scanDagEvents({ chainId: 1, fromMci: 0, includeGovState: false });
  assert.equal(page.batches.length, 1);
  assert.equal(page.batches[0].unit, 'U_PRUNED_VALID');
  assert.equal(page.batches[0].blob_source, 'missing');
});

test('scanDagEvents paginates dense single-MCI bursts via after_pos without dropping items', async () => {
  const forceMessages = [];
  for (let i = 0; i < 520; i++) {
    const hexIdx = i.toString(16).padStart(64, '0');
    forceMessages.push({
      app: 'data',
      payload: validateForceManifest({
        app: FORCE_APP_TAG,
        chain_id: 1,
        sender_eth: '0x1111111111111111111111111111111111111111',
        tx_hash: `0x${hexIdx}`,
        raw_tx_b64: Buffer.from([2, i & 0xff]).toString('base64'),
        max_priority_fee_wei: '1000000000',
      }),
    });
  }
  const core = new BridgeCore({
    db: {
      async query(sql) {
        if (sql.includes('stable_mci')) return [{ stable_mci: 2 }];
        if (sql.includes('FROM units u')) return [{ unit: 'U_DENSE', main_chain_index: 1 }];
        return [];
      },
    },
    blobStore: { async close() {}, async count() { return 0; } },
  });
  core.readJointAsync = async () => ({ unit: { messages: forceMessages } });

  const srv = await createBridgeServer({ core, mutationToken: MUTATION_TOKEN });
  try {
    const p1 = await fetch(`${srv.url}/events?chain_id=1&from_mci=0&include_gov_state=0`).then(r => r.json());
    assert.equal(p1.ok, true);
    assert.equal(p1.has_more, true);
    assert.equal(p1.partial_mci, 1);
    assert.equal(p1.next_mci, 0);
    assert.equal(p1.forces.length, 512);
    assert.equal(p1.next_after_pos, 511);

    const p2 = await fetch(
      `${srv.url}/events?chain_id=1&from_mci=0&after_pos=${p1.next_after_pos}&include_gov_state=0`,
    ).then(r => r.json());
    assert.equal(p2.ok, true);
    assert.equal(Boolean(p2.has_more), false);
    assert.equal(p2.next_mci, 1);
    assert.equal(p2.forces.length, 8);
    assert.equal(p2.forces[0].manifest.tx_hash, `0x${(512).toString(16).padStart(64, '0')}`);
    assert.equal(p2.forces[7].manifest.tx_hash, `0x${(519).toString(16).padStart(64, '0')}`);
  } finally {
    await srv.close();
  }
});

test('BlobStore unverified cap, view lease supersede, force idempotency, bad-unit eviction, and aborted stream', async () => {
  const store = new BlobStore(path.join(tmpHome, 'blob-lease-force-hardening.sqlite'));
  await store.init();

  const verifiedBlob = Buffer.from('verified-pinned-blob');
  const verifiedSha = sha256Hex(verifiedBlob);
  await store.put(verifiedSha, verifiedBlob, { verified: true });

  const retainedBlob = Buffer.from('retained-unverified-blob');
  const retainedSha = sha256Hex(retainedBlob);
  await store.put(retainedSha, retainedBlob, { verified: false });

  const promotedBlob = Buffer.from('promoted-blob');
  const promotedSha = sha256Hex(promotedBlob);
  await store.put(promotedSha, promotedBlob, { verified: false });

  for (let i = 0; i < 520; i++) {
    const b = Buffer.from(`spam-unverified-${i}`);
    await store.put(sha256Hex(b), b, { verified: false, retainSha256s: [retainedSha, promotedSha] });
  }
  assert.ok(await store.has(verifiedSha), 'verified blob must never be evicted');
  assert.ok(await store.has(retainedSha), 'retained lease blob must never be evicted');

  // View supersede on idle lease + HTTP 409 on same-view conflict.
  const b0 = Buffer.from('view-0');
  const m0 = validateBatchManifest({
    app: BATCH_APP_TAG,
    chain_id: 7,
    epoch: 1,
    from_height: 1,
    state_root: Buffer.alloc(32, 1).toString('base64'),
    blob_sha256: sha256B64(b0),
    temp_data_hash: getTempDataHashB64(b0),
    signers: 1,
    sigs: Buffer.alloc(64, 1).toString('base64'),
  });
  const m1 = validateBatchManifest({
    ...m0,
    view: 1,
    state_root: Buffer.alloc(32, 2).toString('base64'),
  });

  const unitSeq = new Map([['BAD_FORCE_UNIT', 'final-bad'], ['GOOD_FORCE_UNIT', 'good']]);
  let forcePublishes = 0;
  const core = new BridgeCore({
    db: {
      async query(sql, params) {
        if (sql.includes('has_any_units')) {
          const seq = unitSeq.get(params[0]) ?? null;
          return [{ seq, has_any_units: 1 }];
        }
        return [];
      },
    },
    wallet: {
      async sendMultiPayment() {
        forcePublishes += 1;
        return { unit: forcePublishes === 1 ? 'BAD_FORCE_UNIT' : 'GOOD_FORCE_UNIT' };
      },
    },
    blobStore: store,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });

  await core.prepareBatch({ manifest: m0, blobBase64: b0.toString('base64') });
  await assert.rejects(core.prepareBatch({ manifest: m0, blobBase64: b0.toString('base64') }), err => {
    assert.equal(err.statusCode, 409);
    return true;
  });
  const superseded = await core.prepareBatch({ manifest: m1, blobBase64: b0.toString('base64') });
  assert.ok(superseded.lease_id);

  // Force idempotency + eviction of final-bad cached unit.
  const forceManifest = validateForceManifest({
    app: FORCE_APP_TAG,
    chain_id: 7,
    sender_eth: '0x2222222222222222222222222222222222222222',
    tx_hash: '0x' + 'aa'.repeat(32),
    raw_tx_b64: Buffer.from([2, 9, 9]).toString('base64'),
    max_priority_fee_wei: '1000000000',
  });
  const f1 = await core.publishForce({ manifest: forceManifest });
  assert.equal(f1.unit, 'BAD_FORCE_UNIT');
  const f2 = await core.publishForce({ manifest: forceManifest });
  assert.equal(f2.unit, 'GOOD_FORCE_UNIT');
  assert.equal(forcePublishes, 2);
  const f3 = await core.publishForce({ manifest: forceManifest });
  assert.equal(f3.unit, 'GOOD_FORCE_UNIT');
  assert.equal(f3.duplicate, true);
  assert.equal(forcePublishes, 2);

  // Oversize fee guard.
  const strictFeeCore = new BridgeCore({
    db: { async query() { return []; } },
    wallet: { async sendMultiPayment() { return { unit: 'NEVER' }; } },
    blobStore: store,
    maxUnitFeeBytes: 1,
  });
  const bigForce = validateForceManifest({
    app: FORCE_APP_TAG,
    chain_id: 7,
    sender_eth: '0x2222222222222222222222222222222222222222',
    tx_hash: '0x' + 'bb'.repeat(32),
    raw_tx_b64: Buffer.alloc(12000, 0x41).toString('base64'),
    max_priority_fee_wei: '1000000000',
  });
  await assert.rejects(strictFeeCore.publishForce({ manifest: bigForce }), /oversize_fee/);

  // POST /blob/verify + malformed IPv6 Host + aborted stream
  const srv = await createBridgeServer({ core, mutationToken: MUTATION_TOKEN });
  try {
    const vRes = await fetch(`${srv.url}/blob/verify`, {
      method: 'POST',
      headers: mutationHeaders,
      body: JSON.stringify({ sha256: promotedSha }),
    }).then(r => r.json());
    assert.equal(vRes.ok, true);
    const row = await store._get('SELECT verified FROM blobs WHERE sha256 = ?', [promotedSha]);
    assert.equal(row.verified, 1);

    const http = require('node:http');
    const badIpv6Status = await new Promise((resolve, reject) => {
      const req = http.request(srv.url + '/health', { headers: { Host: '[::1:8651' } }, res => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(badIpv6Status, 403);
  } finally {
    await srv.close();
  }

  const abortedStream = new Readable({ read() {} });
  abortedStream.complete = false;
  const bufPromise = readRequestBuffer(abortedStream, 1024);
  abortedStream.emit('aborted');
  await assert.rejects(bufPromise, /aborted/);
});

test('rejects dummy temp_data on legacy manifests, non-string data, missing purged data_length, and preserves 5592408-char boundary parity', async () => {
  const store = new BlobStore(path.join(tmpHome, 'temp-data-edge-blobs.sqlite'));
  await store.init();

  const missingShaB64 = Buffer.alloc(32, 0x99).toString('base64');
  const legacyDummyManifest = {
    app: BATCH_APP_TAG,
    chain_id: 133701,
    epoch: 1,
    from_height: 1,
    state_root: Buffer.alloc(32, 0x11).toString('base64'),
    blob_sha256: missingShaB64,
    signers: 1,
    sigs: Buffer.alloc(64, 0x22).toString('base64'),
  };

  const objectDataHash = Buffer.alloc(32, 0x77).toString('base64');
  const objectDataManifest = {
    ...legacyDummyManifest,
    from_height: 2,
    temp_data_hash: objectDataHash,
  };

  const noLenPurgedHash = Buffer.alloc(32, 0x88).toString('base64');
  const noLenPurgedManifest = {
    ...legacyDummyManifest,
    from_height: 3,
    temp_data_hash: noLenPurgedHash,
  };

  // 4,194,306 bytes encodes to exactly 5,592,408 base64 chars (no '=' padding).
  const boundaryBuf = Buffer.alloc(4_194_306, 0x5a);
  const boundaryB64 = boundaryBuf.toString('base64');
  assert.equal(boundaryB64.length, 5_592_408);
  const boundaryTdh = getTempDataHashB64(boundaryBuf);
  const boundaryManifest = {
    ...legacyDummyManifest,
    from_height: 4,
    blob_sha256: sha256B64(boundaryBuf),
    temp_data_hash: boundaryTdh,
  };

  let boundaryPurged = false;
  const mockDb = {
    async query(sql) {
      if (sql.includes('stable_mci')) return [{ stable_mci: 10 }];
      if (sql.includes('FROM units u')) {
        return [
          { unit: 'U_LEGACY_DUMMY', main_chain_index: 1, timestamp: 1700000010 },
          { unit: 'U_OBJ_DATA', main_chain_index: 2, timestamp: 1700000011 },
          { unit: 'U_NOLEN_PURGED', main_chain_index: 3, timestamp: 1700000012 },
          { unit: 'U_BOUNDARY', main_chain_index: 4, timestamp: 1700000013 },
        ];
      }
      return [];
    },
  };
  const core = new BridgeCore({
    db: mockDb,
    wallet: {},
    blobStore: store,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });
  core.readJointAsync = async unit => {
    if (unit === 'U_LEGACY_DUMMY') {
      return {
        unit: {
          timestamp: 1700000010,
          authors: [{ address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
          messages: [
            { app: 'data', payload: legacyDummyManifest },
            { app: 'temp_data', payload: { data_length: 4, data_hash: getTempDataHashB64(Buffer.from('AAA=', 'base64')), data: 'AAAA' } },
          ],
        },
      };
    }
    if (unit === 'U_OBJ_DATA') {
      return {
        unit: {
          timestamp: 1700000011,
          authors: [{ address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
          messages: [
            { app: 'data', payload: objectDataManifest },
            { app: 'temp_data', payload: { data_length: 10, data_hash: objectDataHash, data: { x: 1 } } },
          ],
        },
      };
    }
    if (unit === 'U_NOLEN_PURGED') {
      return {
        unit: {
          timestamp: 1700000012,
          authors: [{ address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
          messages: [
            { app: 'data', payload: noLenPurgedManifest },
            { app: 'temp_data', payload: { data_hash: noLenPurgedHash } },
          ],
        },
      };
    }
    if (unit === 'U_BOUNDARY') {
      return {
        unit: {
          timestamp: 1700000013,
          authors: [{ address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
          messages: [
            { app: 'data', payload: boundaryManifest },
            boundaryPurged
              ? { app: 'temp_data', payload: { data_length: boundaryB64.length, data_hash: boundaryTdh } }
              : { app: 'temp_data', payload: { data_length: boundaryB64.length, data_hash: boundaryTdh, data: boundaryB64 } },
          ],
        },
      };
    }
    return null;
  };

  try {
    const liveScan = await core._scanDagEventsUncached({ chainId: 133701, fromMci: 0, includeGovState: false });
    assert.deepEqual(liveScan.batches.map(b => b.unit), ['U_BOUNDARY']);
    assert.equal(liveScan.batches[0].blob_source, 'temp_data');

    boundaryPurged = true;
    const purgedScan = await core._scanDagEventsUncached({ chainId: 133701, fromMci: 0, includeGovState: false });
    assert.deepEqual(purgedScan.batches.map(b => b.unit), ['U_BOUNDARY']);
    assert.equal(purgedScan.batches[0].blob_source, 'blob_store');
  } finally {
    await core.close();
  }
});

test('preserves live/cold parity for Ocore-valid non-canonical or mismatched temp_data, index-only BlobStore.has, and BRIDGE_READ_TOKEN on /blob', async () => {
  const objectHash = require('ocore/object_hash');
  const objectLength = require('ocore/object_length');

  const liveStore = new BlobStore(path.join(tmpHome, 'temp-data-parity-live.sqlite'));
  await liveStore.init();

  // BlobStore.has must not call BlobStore.get or read/hash full BLOB bytes.
  const sampleBuf = Buffer.from('blobstore-index-only-check');
  const sampleSha = sha256Hex(sampleBuf);
  await liveStore.put(sampleSha, sampleBuf);
  const origGet = liveStore.get.bind(liveStore);
  liveStore.get = async () => {
    throw new Error('BlobStore.has must not delegate to BlobStore.get');
  };
  assert.equal(await liveStore.has(sampleSha), true);
  assert.equal(await liveStore.has('f'.repeat(64)), false);
  liveStore.get = origGet;

  const unknownBlobShaB64 = Buffer.alloc(32, 0xee).toString('base64');
  const baseManifest = {
    app: BATCH_APP_TAG,
    chain_id: 133701,
    epoch: 1,
    state_root: Buffer.alloc(32, 0x11).toString('base64'),
    blob_sha256: unknownBlobShaB64,
    signers: 1,
    sigs: Buffer.alloc(64, 0x22).toString('base64'),
  };

  // Case 1: non-string JSON object accepted by Ocore v4 witnesses (`data_length` & `data_hash` match).
  const objVal = { evil: 1 };
  const objTdh = objectHash.getBase64Hash(objVal, true);
  const objLen = objectLength.getLength(objVal, true);
  const mObj = { ...baseManifest, from_height: 1, temp_data_hash: objTdh };

  // Case 2: non-canonical base64 string accepted by Ocore v4 witnesses.
  const nonCanonStr = 'not*canonical*base64!';
  const nonCanonTdh = objectHash.getBase64Hash(nonCanonStr, true);
  const nonCanonLen = objectLength.getLength(nonCanonStr, true);
  const mNonCanon = { ...baseManifest, from_height: 2, temp_data_hash: nonCanonTdh };

  // Case 3: canonical base64 string whose decoded SHA-256 != manifest.blob_sha256.
  const otherB64 = Buffer.from('other-valid-bytes').toString('base64');
  const otherTdh = objectHash.getBase64Hash(otherB64, true);
  const otherLen = otherB64.length;
  const mOther = { ...baseManifest, from_height: 3, temp_data_hash: otherTdh };

  const unitRows = [
    { unit: 'U_GENUINE_OBJ', main_chain_index: 1, timestamp: 1700000101 },
    { unit: 'U_NON_CANON_B64', main_chain_index: 2, timestamp: 1700000102 },
    { unit: 'U_MISMATCHED_SHA', main_chain_index: 3, timestamp: 1700000103 },
  ];
  const mockDb = {
    async query(sql) {
      if (sql.includes('stable_mci')) return [{ stable_mci: 10 }];
      if (sql.includes('FROM units u')) return unitRows;
      return [];
    },
  };

  const makeJoint = (unit, purged) => {
    const spec =
      unit === 'U_GENUINE_OBJ'
        ? { m: mObj, len: objLen, hash: objTdh, data: objVal }
        : unit === 'U_NON_CANON_B64'
          ? { m: mNonCanon, len: nonCanonLen, hash: nonCanonTdh, data: nonCanonStr }
          : { m: mOther, len: otherLen, hash: otherTdh, data: otherB64 };
    const tdPayload = purged
      ? { data_length: spec.len, data_hash: spec.hash }
      : { data_length: spec.len, data_hash: spec.hash, data: spec.data };
    return {
      unit: {
        timestamp: 1700000100,
        authors: [{ address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
        messages: [
          { app: 'data', payload: spec.m },
          { app: 'temp_data', payload: tdPayload },
        ],
      },
    };
  };

  const liveCore = new BridgeCore({
    db: mockDb,
    wallet: {},
    blobStore: liveStore,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });
  liveCore.readJointAsync = async u => makeJoint(u, false);

  const coldStore = new BlobStore(path.join(tmpHome, 'temp-data-parity-cold.sqlite'));
  await coldStore.init();
  const coldCore = new BridgeCore({
    db: mockDb,
    wallet: {},
    blobStore: coldStore,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });
  coldCore.readJointAsync = async u => makeJoint(u, true);

  await assert.rejects(
    () => createBridgeServer({ core: liveCore, mutationToken: MUTATION_TOKEN, readToken: 'short-read-token-123' }),
    /BRIDGE_READ_TOKEN must be a 32-512/,
  );

  const readToken = crypto.randomBytes(32).toString('hex');
  const srv = await createBridgeServer({
    core: liveCore,
    mutationToken: MUTATION_TOKEN,
    readToken,
  });

  try {
    const liveScan = await liveCore._scanDagEventsUncached({
      chainId: 133701,
      fromMci: 0,
      includeGovState: false,
    });
    const coldScan = await coldCore._scanDagEventsUncached({
      chainId: 133701,
      fromMci: 0,
      includeGovState: false,
    });

    assert.deepEqual(
      liveScan.batches.map(b => b.unit),
      ['U_GENUINE_OBJ', 'U_NON_CANON_B64', 'U_MISMATCHED_SHA'],
    );
    assert.deepEqual(
      liveScan.batches.map(b => b.unit),
      coldScan.batches.map(b => b.unit),
    );
    assert.deepEqual(
      liveScan.batches.map(b => b.blob_source),
      ['temp_data_invalid', 'temp_data_invalid', 'temp_data_invalid'],
    );
    assert.deepEqual(
      coldScan.batches.map(b => b.blob_source),
      ['missing', 'missing', 'missing'],
    );

    const objHex = Buffer.from(objTdh, 'base64').toString('hex');
    const nonCanonHex = Buffer.from(nonCanonTdh, 'base64').toString('hex');
    const otherHex = Buffer.from(otherTdh, 'base64').toString('hex');
    assert.equal((await liveStore.get(objHex)).toString('utf8'), '{"evil":1}');
    assert.equal((await liveStore.get(nonCanonHex)).toString('utf8'), `"${nonCanonStr}"`);
    assert.equal((await liveStore.get(otherHex)).toString('utf8'), `"${otherB64}"`);

    // BRIDGE_READ_TOKEN gates both GET /events and GET /blob/:sha256.
    const noAuthBlob = await fetch(`${srv.url}/blob/${objHex}`);
    assert.equal(noAuthBlob.status, 403);
    const badAuthBlob = await fetch(`${srv.url}/blob/${objHex}`, {
      headers: { 'x-ochain-bridge-read-token': 'wrong' },
    });
    assert.equal(badAuthBlob.status, 403);
    const readAuthBlob = await fetch(`${srv.url}/blob/${objHex}`, {
      headers: { 'x-ochain-bridge-read-token': readToken },
    });
    assert.equal(readAuthBlob.status, 200);
    assert.equal(await readAuthBlob.text(), '{"evil":1}');
    const mutAuthBlob = await fetch(`${srv.url}/blob/${otherHex}`, {
      headers: { 'x-ochain-bridge-token': MUTATION_TOKEN },
    });
    assert.equal(mutAuthBlob.status, 200);
    assert.equal(await mutAuthBlob.text(), `"${otherB64}"`);
  } finally {
    await srv.close();
    await coldCore.close();
  }
});

test('page-scoped BlobStore retention prevents 512+ same-MCI dummy temp_data units from evicting BP preimages', async t => {
  const objectHash = require('ocore/object_hash.js');
  const objectLength = require('ocore/object_length.js');
  const { getJsonSourceString } = require('ocore/string_utils.js');
  const { getChash160 } = require('ocore/chash.js');

  const baseManifest = {
    app: 'ochain.batch.v1',
    chain_id: 133701,
    epoch: 1,
    from_height: 1,
    state_root: 'kLGE+1D02lJJL7k+a9wW2a9Z22HkfIVBklGE+1D02lI=',
    blob_sha256: crypto.createHash('sha256').update('expected-blob').digest('base64'),
    signers: 1,
    sigs: Buffer.alloc(64, 0x22).toString('base64'),
  };

  // U_000_BP carries multibyte UTF-8 + control-char JSON object in temp_data (non-string -> temp_data_invalid).
  const unicodeObj = { msg: 'привет\u0001', arr: [true, 7] };
  const unicodeSrc = getJsonSourceString(unicodeObj);
  const unicodeTdh = objectHash.getBase64Hash(unicodeObj, true);
  const unicodeLen = objectLength.getLength(unicodeObj, true);
  const unicodeHex = Buffer.from(unicodeTdh, 'base64').toString('hex');

  // Also include a valid BP batch U_001_VALID in the same MCI to ensure valid temp_data blobs are retained too.
  const validBytes = Buffer.from('valid-bp-batch-bytes', 'utf8');
  const validB64 = validBytes.toString('base64');
  const validShaB64 = crypto.createHash('sha256').update(validBytes).digest('base64');
  const validShaHex = Buffer.from(validShaB64, 'base64').toString('hex');
  const validTdh = objectHash.getBase64Hash(validB64, true);
  const validLen = objectLength.getLength(validB64, true);

  const unitRows = [
    { unit: 'U_000_BP', main_chain_index: 1, timestamp: 1700000800 },
    { unit: 'U_001_VALID', main_chain_index: 1, timestamp: 1700000800 },
  ];
  const joints = new Map();
  joints.set('U_000_BP', {
    unit: {
      timestamp: 1700000800,
      authors: [{ address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
      messages: [
        {
          app: 'temp_data',
          payload: {
            data_length: unicodeLen,
            data_hash: unicodeTdh,
            data: unicodeObj,
          },
        },
        {
          app: 'data',
          payload: { ...baseManifest, temp_data_hash: unicodeTdh },
        },
      ],
    },
  });
  joints.set('U_001_VALID', {
    unit: {
      timestamp: 1700000800,
      authors: [{ address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }],
      messages: [
        {
          app: 'temp_data',
          payload: {
            data_length: validLen,
            data_hash: validTdh,
            data: validB64,
          },
        },
        {
          app: 'data',
          payload: {
            ...baseManifest,
            from_height: 2,
            blob_sha256: validShaB64,
            temp_data_hash: validTdh,
          },
        },
      ],
    },
  });

  // Follow in the SAME MCI=1 with 600 unauthenticated 2-byte dummy BP manifests (> MAX_UNVERIFIED_BLOBS = 512).
  for (let i = 2; i < 602; i++) {
    const u = `U_${String(i).padStart(3, '0')}_SPAM`;
    const spamBytes = Buffer.from(`spam-${i}`, 'utf8');
    const spamB64 = spamBytes.toString('base64');
    const spamShaB64 = crypto.createHash('sha256').update(spamBytes).digest('base64');
    const spamTdh = objectHash.getBase64Hash(spamB64, true);
    const spamLen = objectLength.getLength(spamB64, true);
    unitRows.push({ unit: u, main_chain_index: 1, timestamp: 1700000800 });
    joints.set(u, {
      unit: {
        timestamp: 1700000800,
        authors: [{ address: getChash160(`spammer-${i}`) }],
        messages: [
          {
            app: 'temp_data',
            payload: {
              data_length: spamLen,
              data_hash: spamTdh,
              data: spamB64,
            },
          },
          {
            app: 'data',
            payload: {
              ...baseManifest,
              from_height: 100 + i,
              blob_sha256: spamShaB64,
              temp_data_hash: spamTdh,
            },
          },
        ],
      },
    });
  }

  const mockDb = {
    async query(sql) {
      if (sql.includes('stable_mci')) return [{ stable_mci: 1 }];
      if (sql.includes('FROM units u')) return unitRows;
      return [];
    },
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ochain-blob-retention-'));
  const store = new BlobStore(path.join(tmpDir, 'blobs.sqlite'));
  await store.init();
  // Pre-seed 100 older unverified blobs so subPage1's 512 items exceed MAX_UNVERIFIED_BLOBS (512)
  // and trigger FIFO eviction while `retainShas` protects all 512 items on subPage1.
  const oldShas = [];
  for (let p = 0; p < 100; p++) {
    const oldBuf = Buffer.from(`prior-unverified-${p}`, 'utf8');
    const oldSha = crypto.createHash('sha256').update(oldBuf).digest('hex');
    oldShas.push(oldSha);
    await store.put(oldSha, oldBuf, { verified: false });
  }
  const core = new BridgeCore({
    db: mockDb,
    wallet: {},
    blobStore: store,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });
  core.readJointAsync = async u => joints.get(u);

  t.after(async () => {
    await core.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const subPage1 = await core._scanDagEventsUncached({
    chainId: 133701,
    fromMci: 0,
    includeGovState: false,
  });
  assert.equal(subPage1.has_more, true);
  assert.equal(subPage1.partial_mci, 1);
  assert.equal(subPage1.batches.length, 512);
  assert.equal(subPage1.batches[0].unit, 'U_000_BP');
  assert.equal(subPage1.batches[0].blob_source, 'temp_data_invalid');
  assert.equal(subPage1.batches[1].unit, 'U_001_VALID');
  assert.equal(subPage1.batches[1].blob_source, 'temp_data');

  // Neither U_000_BP's temp_data preimage nor U_001_VALID's blob may be evicted by items 256..601!
  const storedInvalidPreimage = await store.get(unicodeHex);
  assert.ok(storedInvalidPreimage, 'U_000_BP preimage must remain in BlobStore after sub-page 1');
  assert.equal(storedInvalidPreimage.toString('utf8'), unicodeSrc);
  assert.equal(
    objectHash.getBase64Hash(JSON.parse(storedInvalidPreimage.toString('utf8')), true),
    unicodeTdh,
  );
  const storedValidBlob = await store.get(validShaHex);
  assert.ok(storedValidBlob, 'U_001_VALID blob must remain in BlobStore after sub-page 1');
  assert.deepEqual(storedValidBlob, validBytes);

  // Confirm FIFO eviction actually ran and evicted the 100 older unverified blobs.
  assert.equal(await store.has(oldShas[0]), false, 'oldest pre-seeded unverified blob must be evicted');
  assert.equal(await store.has(oldShas[99]), false, 'all 100 pre-seeded unverified blobs must be evicted');
});

test('publishBatch late error never deletes a newer lease and omitted blob persist failure fails with 503', async () => {
  const { BridgeCore } = require('../src/bridge-core.cjs');
  const { sha256B64, getTempDataHashB64 } = require('../src/codec.cjs');

  // 1. Late rejection from a timed-out inFlight publish must not delete a newer lease under the same key.
  let releaseFirst;
  const firstPromise = new Promise((_, reject) => {
    releaseFirst = reject;
  });
  let calls = 0;
  const blob1 = Buffer.from('lease-race-blob-1');
  const blob2 = Buffer.from('lease-race-blob-2');
  const core = new BridgeCore({
    db: { query: async () => [] },
    wallet: {
      sendMultiPayment: async () => {
        calls += 1;
        if (calls === 1) return firstPromise;
        return { unit: 'UNIT_SECOND_LEASE_OK' };
      },
    },
    blobStore: {
      put: async () => {},
      get: async () => blob1,
      markVerified: async () => {},
      getPublishedBatch: async () => null,
      putPublishedBatch: async () => {},
    },
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    sendTimeoutMs: 40,
  });

  const makeManifest = (view, blob) => ({
    app: 'ochain.batch.v1',
    chain_id: 133701,
    epoch: 1,
    view,
    from_height: 10,
    state_root: Buffer.alloc(32, view + 1).toString('base64'),
    blob_sha256: sha256B64(blob),
    temp_data_hash: getTempDataHashB64(blob),
    author_kind: 'bp',
    signers: 1,
    sigs: Buffer.alloc(64, 7).toString('base64'),
  });

  const m1 = makeManifest(0, blob1);
  const p1 = await core.prepareBatch({ manifest: m1, blobBase64: blob1.toString('base64') });
  const pub1 = core.publishBatch({ manifest: m1, lease_id: p1.lease_id, blobBase64: blob1.toString('base64') });

  // Wait past sendTimeoutMs: pub1 times out with HTTP 503, while lease 1 stays held until the
  // underlying wallet op truly settles (no premature eviction while sendMultiPayment runs).
  await assert.rejects(() => pub1, err => err.statusCode === 503 && /timed out/.test(err.message));
  const m2 = makeManifest(1, blob2);
  await assert.rejects(
    () => core.prepareBatch({ manifest: m2, blobBase64: blob2.toString('base64') }),
    err => err.statusCode === 409 && /lease conflict/.test(err.message),
  );

  // Once the timed-out first send settles with an error, lease 1 is released cleanly so lease 2 can be acquired.
  releaseFirst(new Error('stale first send failed'));
  await new Promise(r => setTimeout(r, 10));
  const p2 = await core.prepareBatch({ manifest: m2, blobBase64: blob2.toString('base64') });
  assert.equal(core.leases.get('batch:133701:10')?.leaseId, p2.lease_id);

  // 2. If a required blob (`temp_data_invalid` or `omitted`) fails to persist in BlobStore,
  // `_persistBatchBlobs` must fail with HTTP 503 instead of returning 200 OK with an unstored blob.
  const failingCore = new BridgeCore({
    db: { query: async () => [] },
    wallet: {},
    blobStore: {
      has: async () => false,
      putMany: async () => {
        throw new Error('SQLITE_FULL');
      },
    },
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });
  await assert.rejects(
    () =>
      failingCore._persistBatchBlobs(
        [{ sha256: 'a'.repeat(64), buffer: Buffer.from('x'), verified: true, skipIfHas: false, required: true }],
        [],
      ),
    err => err.statusCode === 503,
  );
});

test('mandatory temp_data_hash, wallet lock timeout/drain safety, unverified peasant blobs, read-token /blob/verify, catchup health, and own-unconfirmed UTXOs', async () => {
  const sqlite3 = require('sqlite3');
  const { waitForBridgeSynced } = require('../../deploy/local/init.cjs');

  // 1. scanDagEvents drops legacy BP manifest without temp_data_hash even when inline temp_data matches blob_sha256.
  const legacyBlob = Buffer.from('legacy-bp-with-temp-data');
  const legacyBpRaw = {
    app: BATCH_APP_TAG,
    chain_id: 133701,
    epoch: 1,
    from_height: 1,
    state_root: Buffer.alloc(32, 0xaa).toString('base64'),
    blob_sha256: sha256B64(legacyBlob),
    signers: 1,
    sigs: Buffer.alloc(64, 0xbb).toString('base64'),
  };
  const legacyDropStore = new BlobStore(path.join(tmpHome, 'legacy-bp-drop.sqlite'));
  await legacyDropStore.init();
  await legacyDropStore.put(sha256Hex(legacyBlob), legacyBlob, { verified: true });
  const legacyDropCore = new BridgeCore({
    db: {
      async query(sql) {
        if (sql.includes('stable_mci')) return [{ stable_mci: 2 }];
        if (sql.includes('FROM units u')) return [{ unit: 'U_LEGACY_INLINE', main_chain_index: 1 }];
        return [];
      },
    },
    wallet: {},
    blobStore: legacyDropStore,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });
  legacyDropCore.readJointAsync = async () => ({
    unit: {
      messages: [
        { app: 'data', payload: legacyBpRaw },
        { app: 'temp_data', payload: { data: legacyBlob.toString('base64') } },
      ],
    },
  });
  const legacyDropPage = await legacyDropCore._scanDagEventsUncached({ chainId: 133701, fromMci: 0, includeGovState: false });
  assert.equal(legacyDropPage.batches.length, 0);
  assert.throws(
    () => legacyDropCore.buildBatchMessages(legacyBpRaw, legacyBlob),
    err => err.statusCode === 400 && /temp_data_hash/.test(err.message),
  );
  await legacyDropCore.close();

  // 2. Timed-out sendMultiPayment still serializes walletQueue, persists putPublishedBatch,
  //    prevents duplicate send on retry, and blocks drainAndClose() until settled.
  const timeoutStore = new BlobStore(path.join(tmpHome, 'wallet-timeout.sqlite'));
  await timeoutStore.init();
  let sendEntered = Promise.withResolvers();
  let sendFinish = Promise.withResolvers();
  let concurrentSends = 0;
  let maxConcurrentSends = 0;
  let totalSends = 0;
  const timeoutBlob = Buffer.from('wallet-timeout-batch');
  const timeoutManifest = validateBatchManifest({
    app: BATCH_APP_TAG,
    chain_id: 133701,
    epoch: 1,
    from_height: 40,
    state_root: Buffer.alloc(32, 0x12).toString('base64'),
    blob_sha256: sha256B64(timeoutBlob),
    temp_data_hash: getTempDataHashB64(timeoutBlob),
    signers: 1,
    sigs: Buffer.alloc(64, 0x34).toString('base64'),
  });
  let storeClosed = false;
  const origClose = timeoutStore.close.bind(timeoutStore);
  timeoutStore.close = async () => {
    storeClosed = true;
    return origClose();
  };
  const timeoutCore = new BridgeCore({
    db: { async query() { return []; } },
    wallet: {
      async sendMultiPayment() {
        totalSends += 1;
        concurrentSends += 1;
        maxConcurrentSends = Math.max(maxConcurrentSends, concurrentSends);
        try {
          if (totalSends === 1) {
            sendEntered.resolve();
            return await sendFinish.promise;
          }
          return { unit: `UNIT_${totalSends}` };
        } finally {
          concurrentSends -= 1;
        }
      },
    },
    blobStore: timeoutStore,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    sendTimeoutMs: 35,
  });
  const timeoutPrep = await timeoutCore.prepareBatch({ manifest: timeoutManifest, blobBase64: timeoutBlob.toString('base64') });
  const timeoutPub = timeoutCore.publishBatch({ manifest: timeoutManifest, lease_id: timeoutPrep.lease_id });
  await sendEntered.promise;
  // Caller times out with 503 while sendMultiPayment is still running.
  await assert.rejects(() => timeoutPub, err => err.statusCode === 503 && /timed out/.test(err.message));

  // Once head wallet op has timed out, new wallet ops fail fast with HTTP 503
  // instead of accumulating closures on walletQueue or overlapping sendMultiPayment.
  const forceManifest = validateForceManifest({
    app: FORCE_APP_TAG,
    chain_id: 133701,
    sender_eth: '0x1111111111111111111111111111111111111111',
    tx_hash: '0x' + 'ee'.repeat(32),
    raw_tx_b64: Buffer.from([2, 1, 2, 3]).toString('base64'),
    max_priority_fee_wei: '1000',
  });
  await assert.rejects(
    () => timeoutCore.publishForce({ manifest: forceManifest }),
    err => err.statusCode === 503 && /timed out/.test(err.message),
  );

  // Initiate shutdown while op1 is still running: drainAndClose must NOT close BlobStore yet!
  const drainPromise = timeoutCore.drainAndClose();
  await sleep(15);
  assert.equal(storeClosed, false, 'drainAndClose must wait for timed-out sendMultiPayment to settle');
  assert.equal(maxConcurrentSends, 1, 'second wallet op must not overlap timed-out sendMultiPayment');

  // Now let op1 finish: it must persist published_batches BEFORE blobStore closes.
  sendFinish.resolve({ unit: 'UNIT_LATE_PERSISTED' });
  await drainPromise;
  assert.equal(storeClosed, true);
  assert.equal(maxConcurrentSends, 1);

  // Reopen BlobStore and confirm UNIT_LATE_PERSISTED was durably saved despite the 503 timeout!
  const timeoutStoreReopen = new BlobStore(path.join(tmpHome, 'wallet-timeout.sqlite'));
  await timeoutStoreReopen.init();
  const savedBatch = await timeoutStoreReopen.getPublishedBatch({
    chainId: 133701,
    fromHeight: 40,
    toHeight: 40,
    manifestHash: getBase64ObjectHashV4(timeoutManifest),
  });
  assert.equal(savedBatch?.unit, 'UNIT_LATE_PERSISTED');
  await timeoutStoreReopen.close();

  // 3. Peasant blob stored as verified=0; POST /blob/verify accepts read token,
  //    rejects unauthenticated requests, and fund-spending POST routes reject read token.
  const peasantStore = new BlobStore(path.join(tmpHome, 'peasant-unverified.sqlite'));
  await peasantStore.init();
  const peasantBytes = Buffer.from('peasant-unverified-escape-blob');
  const peasantShaHex = sha256Hex(peasantBytes);
  const peasantManifest = validateBatchManifest({
    app: BATCH_APP_TAG,
    chain_id: 133701,
    epoch: 1,
    from_height: 1,
    state_root: Buffer.alloc(32, 0x77).toString('base64'),
    blob_sha256: sha256B64(peasantBytes),
    author_kind: 'peasant',
  });
  let catchingUp = true;
  let currentMci = 0;
  let currentTipTs = Math.floor(Date.now() / 1000);
  let peerCount = 2;
  const peasantCore = new BridgeCore({
    db: {
      async query(sql) {
        if (sql.includes('stable_mci')) return [{ stable_mci: currentMci, tip_timestamp: currentTipTs }];
        if (sql.includes('FROM units u')) return [{ unit: 'U_PEASANT', main_chain_index: 1 }];
        return [];
      },
    },
    wallet: {},
    blobStore: peasantStore,
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    network: { isCatchingUp: () => catchingUp, isConnected: () => peerCount },
  });
  const peasantMsgs = peasantCore.buildBatchMessages(peasantManifest, peasantBytes);
  peasantCore.readJointAsync = async () => ({ unit: { messages: peasantMsgs } });

  currentMci = 2;
  const peasantPage = await peasantCore._scanDagEventsUncached({ chainId: 133701, fromMci: 0, includeGovState: false });
  assert.equal(peasantPage.batches.length, 1);
  assert.equal(peasantPage.batches[0].blob_source, 'permanent');
  const peasantRowBefore = await peasantStore._get('SELECT verified FROM blobs WHERE sha256 = ?', [peasantShaHex]);
  assert.equal(peasantRowBefore?.verified, 0, 'scanned peasant blob must start unverified');

  const readToken = crypto.randomBytes(32).toString('hex');
  const srvWithRead = await createBridgeServer({
    core: peasantCore,
    mutationToken: MUTATION_TOKEN,
    readToken,
  });
  try {
    // GET /health reports catching_up and synced, and waitForBridgeSynced waits until synced.
    catchingUp = true;
    currentMci = 0;
    const h1 = await fetch(`${srvWithRead.url}/health`).then(r => r.json());
    assert.equal(h1.catching_up, true);
    assert.equal(h1.synced, false);

    setTimeout(() => {
      catchingUp = false;
      currentMci = 123;
    }, 30);
    const synced = await waitForBridgeSynced({
      bridgeUrl: srvWithRead.url,
      timeoutMs: 2000,
      pollMs: 15,
    });
    assert.deepEqual(synced, { address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', stable_mci: 123 });

    // POST /blob/verify rejects missing token, accepts read token, and promotes verified=1.
    const unauthVerify = await fetch(`${srvWithRead.url}/blob/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sha256: peasantShaHex }),
    });
    assert.equal(unauthVerify.status, 403);

    const readVerify = await fetch(`${srvWithRead.url}/blob/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-ochain-bridge-read-token': readToken },
      body: JSON.stringify({ sha256: peasantShaHex }),
    });
    assert.equal(readVerify.status, 200);
    const peasantRowAfter = await peasantStore._get('SELECT verified FROM blobs WHERE sha256 = ?', [peasantShaHex]);
    assert.equal(peasantRowAfter?.verified, 1);

    // Fund-spending POST routes strictly reject read-only token.
    for (const route of ['/batch/prepare', '/batch/publish', '/force/publish', '/fanout', '/aa/trigger']) {
      const r = await fetch(`${srvWithRead.url}${route}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-ochain-bridge-read-token': readToken },
        body: '{}',
      });
      assert.equal(r.status, 403, `${route} must reject read-only token`);
    }
  } finally {
    await srvWithRead.close();
  }

  // When BRIDGE_READ_TOKEN is NOT configured, POST /blob/verify still requires BRIDGE_MUTATION_TOKEN.
  const srvNoRead = await createBridgeServer({
    core: {
      async close() {},
      blobStore: { async markVerified() {} },
    },
    mutationToken: MUTATION_TOKEN,
    readToken: '',
  });
  try {
    const noTok = await fetch(`${srvNoRead.url}/blob/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sha256: peasantShaHex }),
    });
    assert.equal(noTok.status, 403);
    const withMut = await fetch(`${srvNoRead.url}/blob/verify`, {
      method: 'POST',
      headers: mutationHeaders,
      body: JSON.stringify({ sha256: peasantShaHex }),
    });
    assert.equal(withMut.status, 200);
  } finally {
    await srvNoRead.close();
  }

  // 4. readSpendableUtxos matches spend_unconfirmed='own' (stable OR authored by own address).
  const utxoDbPath = path.join(tmpHome, 'spendable-utxo.sqlite');
  const utxoSqlite = await new Promise((resolve, reject) => {
    const db = new sqlite3.Database(utxoDbPath, err => (err ? reject(err) : resolve(db)));
  });
  const utxoDb = {
    query: (sql, args = []) =>
      new Promise((resolve, reject) => utxoSqlite.all(sql, args, (err, rows) => (err ? reject(err) : resolve(rows)))),
  };
  const utxoExec = sql =>
    new Promise((resolve, reject) => utxoSqlite.exec(sql, err => (err ? reject(err) : resolve())));
  try {
    await utxoExec(`
      CREATE TABLE units (unit TEXT PRIMARY KEY, sequence TEXT, is_stable INTEGER);
      CREATE TABLE outputs (unit TEXT, address TEXT, asset TEXT, amount INTEGER, is_spent INTEGER);
      CREATE TABLE unit_authors (unit TEXT, address TEXT);
      INSERT INTO units VALUES
        ('U_STABLE_FOREIGN', 'good', 1),
        ('U_UNCONF_OWN', 'good', 0),
        ('U_UNCONF_FOREIGN', 'good', 0),
        ('U_BAD', 'final-bad', 1);
      INSERT INTO unit_authors VALUES
        ('U_STABLE_FOREIGN', 'OTHER_ADDR'),
        ('U_UNCONF_OWN', 'MY_ADDR'),
        ('U_UNCONF_FOREIGN', 'OTHER_ADDR'),
        ('U_BAD', 'MY_ADDR');
      INSERT INTO outputs VALUES
        ('U_STABLE_FOREIGN', 'MY_ADDR', NULL, 20000, 0),
        ('U_UNCONF_OWN', 'MY_ADDR', NULL, 15000, 0),
        ('U_UNCONF_FOREIGN', 'MY_ADDR', NULL, 99999, 0),
        ('U_BAD', 'MY_ADDR', NULL, 50000, 0);
    `);
    const utxoCore = new BridgeCore({ db: utxoDb, wallet: {}, blobStore: {}, address: 'MY_ADDR' });
    const res = await utxoCore.readSpendableUtxos();
    assert.deepEqual(res, { usableCount: 2, spendableTotal: 35000, amounts: [20000, 15000] });
  } finally {
    await new Promise((resolve, reject) => utxoSqlite.close(err => (err ? reject(err) : resolve())));
  }
});

test('bounded drainAndClose, walletQueue depth cap + head-timeout fail-fast, and SIGTERM shutdown ordering/exit code', async () => {
  const { performShutdown } = require('../bin/obyte-bridge.cjs');

  // 1. walletQueue depth cap rejects ops past maxWalletQueueDepth with HTTP 503.
  const firstHold = Promise.withResolvers();
  let enteredFirst = Promise.withResolvers();
  let sendCount = 0;
  const capCore = new BridgeCore({
    db: { async query() { return []; } },
    wallet: {
      async sendMultiPayment() {
        sendCount += 1;
        if (sendCount === 1) {
          enteredFirst.resolve();
          return firstHold.promise;
        }
        return { unit: `UNIT_${sendCount}` };
      },
    },
    blobStore: { async close() {} },
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    sendTimeoutMs: 5000,
    maxWalletQueueDepth: 2,
  });
  const mkForce = idx =>
    validateForceManifest({
      app: FORCE_APP_TAG,
      chain_id: 133701,
      sender_eth: '0x1111111111111111111111111111111111111111',
      tx_hash: `0x${idx.toString(16).padStart(64, '0')}`,
      raw_tx_b64: Buffer.from([2, idx]).toString('base64'),
      max_priority_fee_wei: '1000',
    });

  const p1 = capCore.publishForce({ manifest: mkForce(1) });
  await enteredFirst.promise;
  const p2 = capCore.publishForce({ manifest: mkForce(2) });
  // Wait one tick so p2 enters _enqueueWalletOp before testing depth cap on p3.
  await sleep(10);
  await assert.rejects(
    () => capCore.publishForce({ manifest: mkForce(3) }),
    err => err.statusCode === 503 && /depth limit/.test(err.message),
  );
  firstHold.resolve({ unit: 'UNIT_1' });
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.equal(r1.unit, 'UNIT_1');
  assert.equal(r2.unit, 'UNIT_2');
  await capCore.close();

  // 2. Bounded drainAndClose(timeoutMs) returns within timeout and still closes blobStore on wedged sendMultiPayment.
  let wedgedBlobClosed = false;
  const wedgedEntered = Promise.withResolvers();
  const wedgedCore = new BridgeCore({
    db: { async query() { return []; } },
    wallet: {
      sendMultiPayment() {
        wedgedEntered.resolve();
        return new Promise(() => {}); // permanently wedged
      },
    },
    blobStore: { async close() { wedgedBlobClosed = true; } },
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    sendTimeoutMs: 5000,
  });
  const wedgedCall = wedgedCore.publishForce({ manifest: mkForce(9) });
  wedgedCall.catch(() => {});
  await wedgedEntered.promise;
  const t0 = Date.now();
  const drainRes = await wedgedCore.drainAndClose(80);
  const elapsed = Date.now() - t0;
  assert.equal(drainRes.drained, false);
  assert.equal(wedgedBlobClosed, true, 'blobStore.close() must still run after bounded drain timeout');
  assert.ok(elapsed >= 60 && elapsed < 500, `expected bounded ~80ms drain, took ${elapsed}ms`);

  // 2b. Head-timeout fail-fast still triggers for unrelated ops even when a deduplicated retry
  //     caller re-attaches to the timed-out head op; and bounded blobStore.close() cannot hang drainAndClose.
  const stuckHeadHold = Promise.withResolvers();
  const stuckHeadEntered = Promise.withResolvers();
  const dedupCore = new BridgeCore({
    db: { async query() { return []; } },
    wallet: {
      sendMultiPayment() {
        stuckHeadEntered.resolve();
        return stuckHeadHold.promise;
      },
    },
    blobStore: {
      close() {
        return new Promise(() => {}); // hung blobStore.close() must also be bounded!
      },
    },
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    sendTimeoutMs: 35,
  });
  const fHead = mkForce(21);
  const fUnrelated = mkForce(22);
  const firstHeadCall = dedupCore.publishForce({ manifest: fHead });
  await stuckHeadEntered.promise;
  await assert.rejects(() => firstHeadCall, err => err.statusCode === 503 && /timed out/.test(err.message));
  // Deduplicated retry caller attaches to the same forceInFlight handle (activeCallers becomes 1 again).
  const retrySame = dedupCore.publishForce({ manifest: fHead });
  retrySame.catch(() => {});
  // Unrelated wallet op MUST STILL fail fast with HTTP 503!
  await assert.rejects(
    () => dedupCore.publishForce({ manifest: fUnrelated }),
    err => err.statusCode === 503 && /timed out/.test(err.message),
  );
  const tClose = Date.now();
  const hungCloseRes = await dedupCore.drainAndClose(60);
  const closeElapsed = Date.now() - tClose;
  assert.equal(hungCloseRes.drained, false);
  assert.ok(closeElapsed < 500, `bounded blobStore.close must not hang drainAndClose, took ${closeElapsed}ms`);
  stuckHeadHold.resolve({ unit: 'UNIT_RELEASED' });

  // 3. performShutdown closes P2P WS connections BEFORE draining HTTP/mutex/db/kvstore, and returns forced=false.
  const order = [];
  const cleanRes = await performShutdown({
    core: { closing: false },
    network: {
      closeAllWsConnections() {
        order.push('ws_close');
      },
    },
    srv: {
      async close(opts) {
        order.push(`srv_close:${opts.httpTimeoutMs}:${opts.coreTimeoutMs}`);
      },
    },
    mutex: {
      lock(_locks, cb) {
        order.push('mutex_lock');
        cb(() => order.push('mutex_unlock'));
      },
    },
    db: {
      close(cb) {
        order.push('db_close');
        cb();
      },
    },
    kvstore: {
      close(cb) {
        order.push('kvstore_close');
        cb();
      },
    },
    killTimeoutMs: 2000,
    httpTimeoutMs: 200,
    coreTimeoutMs: 300,
    mutexTimeoutMs: 300,
    dbCloseTimeoutMs: 200,
  });
  assert.equal(cleanRes.forced, false);
  assert.deepEqual(order, [
    'ws_close',
    'srv_close:200:300',
    'mutex_lock',
    'db_close',
    'kvstore_close',
    'mutex_unlock',
  ]);

  // 4. performShutdown returns forced=true (non-zero exit code 1) when killTimeoutMs expires.
  const forcedRes = await performShutdown({
    core: { closing: false },
    network: { closeAllWsConnections() {} },
    srv: { close: () => new Promise(() => {}) },
    mutex: { lock() {} },
    db: { close() {} },
    kvstore: { close() {} },
    killTimeoutMs: 60,
  });
  assert.equal(forcedRes.forced, true, 'killTimer expiry must signal forced shutdown (exit code 1)');
});

test('getStatus and /health accurately report disconnected, stale-tip, eventBus catchup, and pending catchup_chain_balls/hash_tree_balls as synced=false', async () => {
  const { EventEmitter } = require('node:events');
  const sqlite3 = require('sqlite3');
  const { waitForBridgeSynced } = require('../../deploy/local/init.cjs');

  const dbPath = path.join(tmpHome, 'bridge-sync-health.sqlite');
  const sqlite = await new Promise((resolve, reject) => {
    const db = new sqlite3.Database(dbPath, err => (err ? reject(err) : resolve(db)));
  });
  const db = {
    query: (sql, args = []) =>
      new Promise((resolve, reject) => sqlite.all(sql, args, (err, rows) => (err ? reject(err) : resolve(rows)))),
  };
  const exec = sql =>
    new Promise((resolve, reject) => sqlite.exec(sql, err => (err ? reject(err) : resolve())));

  const nowSec = Math.floor(Date.now() / 1000);
  const eventBus = new EventEmitter();
  let peers = 0;
  let netCatchingUp = false;

  const core = new BridgeCore({
    db,
    wallet: {},
    blobStore: { async count() { return 0; }, async close() {} },
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    network: {
      isConnected: () => peers,
      isCatchingUp: () => netCatchingUp,
    },
    eventBus,
    nowMs: () => nowSec * 1000,
  });

  try {
    await exec(`
      CREATE TABLE units (unit TEXT PRIMARY KEY, main_chain_index INTEGER, timestamp INTEGER, is_stable INTEGER, is_on_main_chain INTEGER, sequence TEXT);
      CREATE TABLE outputs (unit TEXT, address TEXT, asset TEXT, amount INTEGER, is_spent INTEGER);
      CREATE TABLE unit_authors (unit TEXT, address TEXT);
      CREATE TABLE hash_tree_balls (ball TEXT PRIMARY KEY, unit TEXT);
      CREATE TABLE catchup_chain_balls (ball TEXT PRIMARY KEY);
      INSERT INTO units VALUES ('U_TIP', 500, ${nowSec - 10}, 1, 1, 'good');
    `);

    // 1. Disconnected (0 peers) -> synced MUST be false despite fresh tip and stable_mci=500.
    const sDisconnected = await core.getStatus();
    assert.equal(sDisconnected.connected_peers, 0);
    assert.equal(sDisconnected.catching_up, false);
    assert.equal(sDisconnected.tip_age_secs, 10);
    assert.equal(sDisconnected.synced, false);

    // 2. Connected peers = 2, fresh tip, no pending catchup -> synced === true!
    peers = 2;
    const sHealthy = await core.getStatus();
    assert.equal(sHealthy.connected_peers, 2);
    assert.equal(sHealthy.catching_up, false);
    assert.equal(sHealthy.tip_age_secs, 10);
    assert.equal(sHealthy.synced, true);

    // 3. Pending hash_tree_balls row -> catching_up === true, synced === false.
    await exec(`INSERT INTO hash_tree_balls VALUES ('BALL_1', 'UNIT_1');`);
    const sHashTree = await core.getStatus();
    assert.equal(sHashTree.catching_up, true);
    assert.equal(sHashTree.synced, false);
    await exec(`DELETE FROM hash_tree_balls;`);

    // 4. Pending catchup_chain_balls row -> catching_up === true, synced === false.
    await exec(`INSERT INTO catchup_chain_balls VALUES ('CHAIN_BALL_1');`);
    const sChainBalls = await core.getStatus();
    assert.equal(sChainBalls.catching_up, true);
    assert.equal(sChainBalls.synced, false);
    await exec(`DELETE FROM catchup_chain_balls;`);

    // 5. eventBus catching_up_started -> catching_up === true, synced === false; catching_up_done restores synced.
    eventBus.emit('catching_up_started');
    const sBusStart = await core.getStatus();
    assert.equal(sBusStart.catching_up, true);
    assert.equal(sBusStart.synced, false);
    eventBus.emit('catching_up_done');
    const sBusDone = await core.getStatus();
    assert.equal(sBusDone.catching_up, false);
    assert.equal(sBusDone.synced, true);

    // 5b. If Ocore emits catching_up_started and peer returns ifCurrent (never emitting catching_up_done),
    //     live new_joint while !network.isCatchingUp() clears the latch without staying stuck forever.
    eventBus.emit('catching_up_started');
    assert.equal((await core.getStatus()).catching_up, true);
    eventBus.emit('new_joint', {});
    const sAfterLiveJoint = await core.getStatus();
    assert.equal(sAfterLiveJoint.catching_up, false);
    assert.equal(sAfterLiveJoint.synced, true);

    // 6. Stale tip (> 300s old) -> synced === false (unless allowStaleTip is explicitly enabled).
    await exec(`UPDATE units SET timestamp = ${nowSec - 600} WHERE unit = 'U_TIP';`);
    const sStale = await core.getStatus();
    assert.equal(sStale.tip_age_secs, 600);
    assert.equal(sStale.synced, false);

    const staleAllowedCore = new BridgeCore({
      db,
      wallet: {},
      blobStore: { async count() { return 0; }, async close() {} },
      address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      network: { isConnected: () => 2, isCatchingUp: () => false },
      allowStaleTip: true,
      nowMs: () => nowSec * 1000,
    });
    const sStaleAllowed = await staleAllowedCore.getStatus();
    assert.equal(sStaleAllowed.synced, true);
    await staleAllowedCore.close();

    // 7. waitForBridgeSynced refuses stale/disconnected /health until synced becomes true.
    const srv = await createBridgeServer({ core, mutationToken: MUTATION_TOKEN });
    try {
      setTimeout(() => {
        exec(`UPDATE units SET timestamp = ${nowSec - 5} WHERE unit = 'U_TIP';`).catch(() => {});
      }, 35);
      const waited = await waitForBridgeSynced({
        bridgeUrl: srv.url,
        timeoutMs: 2000,
        pollMs: 15,
      });
      assert.deepEqual(waited, { address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', stable_mci: 500 });
    } finally {
      await srv.close();
    }
    assert.equal(eventBus.listenerCount('catching_up_started'), 0, 'close must detach eventBus listeners');
    assert.equal(eventBus.listenerCount('catching_up_done'), 0, 'close must detach eventBus listeners');
  } finally {
    await new Promise((resolve, reject) => sqlite.close(err => (err ? reject(err) : resolve())));
  }
});

test('computeFanoutOutputs avoids fee-drain loop when UTXOs <= utxoAmount and splits only for positive net gain', async () => {
  const addr = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

  // Post-fanout 100k wallet: [20k, 20k, 20k, 20k, 19.2k] -> usableCount=5 < 8, net gain <= 0 -> MUST NOT fan out!
  assert.deepEqual(
    computeFanoutOutputs({
      usableCount: 5,
      spendableTotal: 99200,
      amounts: [20000, 20000, 20000, 20000, 19200],
      minUtxoCount: 8,
      utxoAmount: 20000,
      address: addr,
    }),
    [],
  );

  // Fresh 100k single UTXO -> splits into 4x 20k (+ ~15k change => netGain +4).
  const firstSplit = computeFanoutOutputs({
    usableCount: 1,
    spendableTotal: 100000,
    amounts: [100000],
    minUtxoCount: 8,
    utxoAmount: 20000,
    address: addr,
  });
  assert.equal(firstSplit.length, 4);

  // Mixed [60k, 20k, 20k] -> chooses minimal split count=2 (only splits 60k -> netGain +2 with minimal inputs).
  const mixedSplit = computeFanoutOutputs({
    usableCount: 3,
    spendableTotal: 100000,
    amounts: [60000, 20000, 20000],
    minUtxoCount: 8,
    utxoAmount: 20000,
    address: addr,
  });
  assert.equal(mixedSplit.length, 2);

  // [25k, 25k, 25k] -> funding 3x 20k + 5k consumes 3 inputs (75k) and leaves 10k usable change (netGain +1) -> splits!
  const gainOne = computeFanoutOutputs({
    usableCount: 3,
    spendableTotal: 75000,
    amounts: [25000, 25000, 25000],
    minUtxoCount: 8,
    utxoAmount: 20000,
    address: addr,
  });
  assert.equal(gainOne.length, 3);

  // [22k, 22k, 22k] -> neither 2x nor 3x yields > 3 usable UTXOs (netGain 0) -> [].
  assert.deepEqual(
    computeFanoutOutputs({
      usableCount: 3,
      spendableTotal: 66000,
      amounts: [22000, 22000, 22000],
      minUtxoCount: 8,
      utxoAmount: 20000,
      address: addr,
    }),
    [],
  );

  // 9x 5k dust (usableCount = 0) -> consolidates into 2 usable 20k outputs (netGain +2).
  const dustSplit = computeFanoutOutputs({
    usableCount: 0,
    spendableTotal: 45000,
    amounts: Array(9).fill(5000),
    minUtxoCount: 8,
    utxoAmount: 20000,
    address: addr,
  });
  assert.equal(dustSplit.length, 2);

  // End-to-end _ensureUtxoFanoutUnlocked stops after 1 split instead of draining on every publish.
  let utxos = [100000];
  let sendCalls = 0;
  const fanCore = new BridgeCore({
    db: {
      async query() {
        return utxos.map(amount => ({ amount }));
      },
    },
    wallet: {
      async sendMultiPayment({ base_outputs }) {
        sendCalls += 1;
        const spent = base_outputs.reduce((a, o) => a + o.amount, 0);
        const total = utxos.reduce((a, x) => a + x, 0);
        const change = total - spent - 800;
        utxos = [...base_outputs.map(o => o.amount), ...(change > 0 ? [change] : [])];
        return { unit: `UNIT_${sendCalls}` };
      },
    },
    blobStore: { async count() { return 0; }, async close() {} },
    address: addr,
  });
  const r1 = await fanCore._ensureUtxoFanoutUnlocked();
  assert.equal(r1.fanned_out, true);
  assert.equal(sendCalls, 1);
  const r2 = await fanCore._ensureUtxoFanoutUnlocked();
  assert.equal(r2.fanned_out, false);
  assert.equal(sendCalls, 1, 'second call must not burn fees in a fanout loop');
  await fanCore.close();
});

test('normalizeTestnetEnv prevents OBYTE_TESTNET=0 / testnet=0 split-brain and blocks .env override', () => {
  const { normalizeTestnetEnv } = require('../bin/obyte-bridge.cjs');

  const e1 = { OBYTE_TESTNET: '0', testnet: '1' };
  assert.equal(normalizeTestnetEnv(e1), false);
  assert.equal(e1.testnet, '');
  assert.equal(Boolean(e1.testnet), false);
  assert.equal(Object.prototype.hasOwnProperty.call(e1, 'testnet'), true);

  const e2 = { testnet: '0' };
  assert.equal(normalizeTestnetEnv(e2), false);
  assert.equal(e2.testnet, '');

  const e3 = { testnet: 'false' };
  assert.equal(normalizeTestnetEnv(e3), false);
  assert.equal(e3.testnet, '');

  const e4 = { OBYTE_TESTNET: '1' };
  assert.equal(normalizeTestnetEnv(e4), true);
  assert.equal(e4.testnet, '1');

  const e5 = {};
  assert.equal(normalizeTestnetEnv(e5, { forceDefine: true }), false);
  assert.equal(Object.prototype.hasOwnProperty.call(e5, 'testnet'), true);
  assert.equal(e5.testnet, '');

  // Empty OBYTE_TESTNET="" (e.g. Docker Compose optional forward) falls back to legacy testnet="1".
  const e6 = { OBYTE_TESTNET: '', testnet: '1' };
  assert.equal(normalizeTestnetEnv(e6), true);
  assert.equal(e6.testnet, '1');

  assert.throws(() => normalizeTestnetEnv({ OBYTE_TESTNET: 'maybe' }), /Invalid OBYTE_TESTNET/);
  assert.throws(() => normalizeTestnetEnv({ testnet: 'yes' }), /Invalid testnet/);
});

test('performShutdown flags clean=false on drain timeout, mutex timeout, or db/kvstore close failure', async () => {
  const { performShutdown } = require('../bin/obyte-bridge.cjs');

  // 1. srv.close returns drained=false -> clean=false (exit 1).
  const rDrain = await performShutdown({
    core: { closing: false },
    network: { closeAllWsConnections() {} },
    srv: { async close() { return { drained: false }; } },
    mutex: { lock(_l, cb) { cb(() => {}); } },
    db: { close(cb) { cb(); } },
    kvstore: { close(cb) { cb(); } },
    killTimeoutMs: 2000,
  });
  assert.equal(rDrain.forced, false);
  assert.equal(rDrain.clean, false);

  // 2. Ocore mutex timeout -> clean=false.
  const rMutex = await performShutdown({
    core: { closing: false },
    network: { closeAllWsConnections() {} },
    srv: { async close() { return { drained: true }; } },
    mutex: { lock() {} },
    db: { close(cb) { cb(); } },
    kvstore: { close(cb) { cb(); } },
    killTimeoutMs: 2000,
    mutexTimeoutMs: 30,
  });
  assert.equal(rMutex.forced, false);
  assert.equal(rMutex.clean, false);

  // 3. db.close() returns error -> clean=false.
  const rDb = await performShutdown({
    core: { closing: false },
    network: { closeAllWsConnections() {} },
    srv: { async close() { return { drained: true }; } },
    mutex: { lock(_l, cb) { cb(() => {}); } },
    db: { close(cb) { cb(new Error('db busy')); } },
    kvstore: { close(cb) { cb(); } },
    killTimeoutMs: 2000,
  });
  assert.equal(rDb.forced, false);
  assert.equal(rDb.clean, false);
});

test('_scanDagEventsUncached returns 503 when partial-MCI continuation sees completeMci <= fromMci', async () => {
  const core = new BridgeCore({
    db: {
      async query(sql) {
        if (sql.includes('stable_mci')) return [{ stable_mci: 9, pending_mci: null }];
        return [];
      },
    },
    wallet: {},
    blobStore: { async count() { return 0; }, async close() {} },
    address: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  });
  await assert.rejects(
    () => core._scanDagEventsUncached({ chainId: 424242, govAa: '', fromMci: 9, afterPos: 1 }),
    err => err.statusCode === 503 && /partial MCI continuation unavailable/.test(err.message),
  );
  await core.close();
});
