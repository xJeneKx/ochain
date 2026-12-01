'use strict';

// Real local Reth execution; only the Obyte transport is a deterministic fixture.
// Build first: scripts/cargo.sh build --offline --release -p ochain-node
const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { Wallet, keccak256 } = require('../../crates/ochain-node/src/vendor/ethers-6.15.0.umd.min.js');

const ROOT = path.resolve(__dirname, '../..');
const BIN = process.env.OCHAIN_IMPORT_TEST_BIN || path.join(ROOT, 'target/release/ochain-node');
const CHAIN_ID = 616162;
const FEE_RECIPIENT = '0x4444444444444444444444444444444444444444';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function freePort() {
  const server = net.createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}

async function poll(check, description, timeout = 20000) {
  const deadline = Date.now() + timeout;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const result = await check();
      if (result) return result;
    } catch (error) { lastError = error; }
    await sleep(80);
  }
  throw new Error(`${description}: ${lastError?.message || 'condition not reached'}`);
}

async function rpc(port, method, params = []) {
  const response = await fetch(`http://127.0.0.1:${port}`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(3000),
  });
  const result = await response.json();
  if (result.error) throw new Error(`${method}: ${result.error.message}`);
  return result.result;
}

async function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, 'exit');
  child.kill('SIGTERM');
  const timer = setTimeout(() => child.kill('SIGKILL'), 5000);
  await exited;
  clearTimeout(timer);
}

test('one real two-block batch has identical cold, known and mixed import results', { timeout: 120000 }, async t => {
  assert.ok(fs.existsSync(BIN), `build ${BIN} first or set OCHAIN_IMPORT_TEST_BIN`);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ochain-import-paths-'));
  const initDir = path.join(directory, 'genesis');
  const children = [];
  const nodes = [];
  const wires = new Map();
  const released = new Set();
  const eventTimestamp = Math.floor(Date.now() / 1000);
  let prepared;
  let forceEvents = [];
  const cli = args => JSON.parse(execFileSync(BIN, args, { cwd: directory, encoding: 'utf8' }));
  const key = cli(['keygen']);
  const wallet = Wallet.createRandom();
  const secondSender = Wallet.createRandom();
  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      const channel = url.pathname.split('/')[1];
      const reply = data => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, ...data }));
      };
      if (url.pathname.endsWith('/events')) {
        const from = Number(url.searchParams.get('from_mci'));
        const tip = channel === 'producer' ? 0 : released.has(channel) ? 2 : 1;
        return reply({
          stable_mci: tip, next_mci: tip, event_order_version: 1,
          obyte_now_ts: Math.floor(Date.now() / 1000), gov_events: [],
          forces: channel !== 'producer' && from < 1 ? forceEvents : [],
          batches: released.has(channel) && from < 2 ? [{
            unit: 'TEST_BATCH_UNIT', message_index: 0, mci: 2,
            timestamp: eventTimestamp, authors: ['TEST_BP'],
            manifest: prepared.manifest, blob_base64: prepared.blobBase64,
          }] : [],
        });
      }
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks).toString() || '{}');
      if (url.pathname.endsWith('/bft/soft_block')) {
        wires.set(body.block.number, body);
        return reply({});
      }
      if (url.pathname.endsWith('/batch/prepare')) {
        prepared ||= body;
        return reply({ lease_id: 'test-lease' });
      }
      if (url.pathname.endsWith('/batch/publish')) return reply({ unit: 'TEST_BATCH_UNIT' });
      res.writeHead(404).end();
    } catch (error) {
      res.writeHead(500).end(error.message);
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const bridge = `http://127.0.0.1:${server.address().port}`;

  async function start(name, role = 'validator') {
    const port = await freePort();
    const p2p = await freePort();
    const datadir = path.join(directory, name);
    const args = [
      'run', '--role', role, '--datadir', datadir,
      '--genesis', path.join(initDir, 'genesis.json'),
      '--ochain-config', path.join(initDir, 'ochain-config.json'),
      '--http-addr', '127.0.0.1', '--http-port', String(port),
      '--p2p-addr', `127.0.0.1:${p2p}`, '--bridge-url', `${bridge}/${name}`,
    ];
    if (role === 'bp') args.push('--bft-key-hex', key.secret_hex, '--follower-peer', `${bridge}/capture`);
    const child = spawn(BIN, args, { cwd: directory, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, BRIDGE_MUTATION_TOKEN: 'isolated-fixture-mock-bridge-token', RUST_LOG: 'warn' } });
    children.push(child);
    const node = { name, child, port, p2p, datadir, log: '' };
    nodes.push(node);
    for (const stream of [child.stdout, child.stderr]) {
      stream.on('data', chunk => { node.log = (node.log + chunk.toString()).slice(-5000); });
    }
    await poll(async () => {
      if (child.exitCode !== null || child.signalCode !== null) throw new Error(`${name} exited`);
      return !(await rpc(port, 'ochain_chainStatus')).unavailable_reason;
    }, `${name} RPC startup`);
    return node;
  }

  async function outcome(node) {
    const status = await rpc(node.port, 'ochain_chainStatus');
    const block = await rpc(node.port, 'eth_getBlockByNumber', ['finalized', false]);
    const checkpoint = JSON.parse(fs.readFileSync(path.join(node.datadir, 'ochain-checkpoint.json'), 'utf8'));
    return {
      finalized_height: status.finalized_height, finalized_hash: status.finalized_hash,
      state_root: status.finalized_state_root, cursor: status.last_processed_mci,
      pending_forces: status.pending_forces, ethereum_hash: block.hash, ethereum_root: block.stateRoot,
      durable_hash: checkpoint.finalized_hash, durable_root: checkpoint.finalized_state_root,
      durable_cursor: checkpoint.last_processed_mci, durable_pending: checkpoint.pending_forces,
      partial: checkpoint.partial, checkpoint,
    };
  }

  try {
    const genesisArgs = [
      'genesis', '--chain-id', String(CHAIN_ID), '--start-mci', '0', '--gov-aa', 'TEST_AA',
      '--initial-bp-obyte', 'TEST_BP', '--fee-recipient', FEE_RECIPIENT,
      '--cosigners', key.pubkey_hex, '--batch-interval-ms', '4000', '--soft-block-ms', '100',
      '--prefund', `${wallet.address}:10000000000000000000`,
      '--prefund', `${secondSender.address}:10000000000000000000`, '--out-dir', initDir,
    ];
    fs.mkdirSync(initDir, { mode: 0o700 });
    cli(genesisArgs);
    assert.equal(fs.statSync(initDir).mode & 0o777, 0o700);
    const readPair = () => ['genesis.json', 'ochain-config.json'].map(f => fs.readFileSync(path.join(initDir, f)));
    const originalPair = readPair();
    const differentGenesis = [...genesisArgs, '--prefund', `${FEE_RECIPIENT}:17`];
    assert.throws(() => execFileSync(BIN, [...differentGenesis, '--threshold', '2'], { stdio: 'pipe' }), /invalid threshold/i);
    assert.deepEqual(readPair(), originalPair);
    assert.throws(() => execFileSync(BIN, differentGenesis, { stdio: 'pipe' }), /new or empty output directory/);
    assert.deepEqual(readPair(), originalPair);
    assert.throws(() => execFileSync(BIN, [
      'run', '--role', 'validator', '--datadir', path.join(directory, 'mismatch'),
      '--genesis', path.join(initDir, 'genesis.json'), '--ochain-config', path.join(initDir, 'ochain-config.json'),
      '--bridge-url', bridge, '--censorship-timeout-secs', '77',
    ], { stdio: 'pipe', timeout: 5000 }), /censorship timeout must match/);
    const raw = await Promise.all([0, 1, 2].map(nonce => wallet.signTransaction({
      type: 2, chainId: CHAIN_ID, nonce, gasLimit: nonce === 2 ? 29_970_000n : 21000n,
      maxFeePerGas: 4000000000n, maxPriorityFeePerGas: 1100000000n,
      value: BigInt(nonce + 1), to: FEE_RECIPIENT,
    })));
    forceEvents = [0, 1, 2].map(nonce => ({
      unit: `FORCE_${nonce}`, message_index: 0, mci: 1, timestamp: eventTimestamp,
      manifest: { app: 'ochain.force.v1', chain_id: CHAIN_ID, sender_eth: wallet.address,
        tx_hash: keccak256(raw[nonce]),
        raw_tx_b64: Buffer.from(raw[nonce].slice(2), 'hex').toString('base64'), max_priority_fee_wei: '1100000000' },
    }));
    // This valid transfer can occupy the next block but cannot fit after the
    // first force. The mandatory set must use the builder's remaining gas.
    const deferred = await secondSender.signTransaction({
      type: 2, chainId: CHAIN_ID, nonce: 0, gasLimit: 30_000_000n,
      maxFeePerGas: 4000000000n, maxPriorityFeePerGas: 1100000000n,
      to: FEE_RECIPIENT, value: 1n,
    });
    forceEvents.push({
      unit: 'FORCE_NEXT_BLOCK', message_index: 0, mci: 1, timestamp: eventTimestamp + 1,
      manifest: {
        app: 'ochain.force.v1', chain_id: CHAIN_ID, sender_eth: secondSender.address,
        tx_hash: keccak256(deferred), raw_tx_b64: Buffer.from(deferred.slice(2), 'hex').toString('base64'),
        max_priority_fee_wei: '1100000000',
      },
    });
    const producer = await start('producer', 'bp');
    for (const nonce of [0, 1]) {
      await rpc(producer.port, 'eth_sendRawTransaction', [raw[nonce]]);
      await poll(() => wires.get(nonce + 1), `capture signed soft block ${nonce + 1}`);
    }
    await poll(() => prepared, 'capture original signed batch');
    assert.equal(prepared.manifest.from_height, 1);
    assert.equal(prepared.manifest.to_height, 2, 'payload must contain both blocks');
    assert.equal(wires.size, 2);
    assert.equal(wires.get(1).block.raw_txs.length, 1);
    assert.equal(wires.get(2).block.raw_txs.length, 1);
    await stop(producer.child);

    let expected;
    for (const [name, knownBlocks] of [['cold', 0], ['known', 2], ['mixed', 1]]) {
      const reader = await start(name);
      await poll(async () => {
        const state = await rpc(reader.port, 'ochain_chainStatus');
        return state.last_processed_mci === 1 && state.pending_forces === 4;
      }, `${name} initial force state`);
      for (let height = 1; height <= knownBlocks; height++) {
        const response = await fetch(`http://127.0.0.1:${reader.p2p}/bft/soft_block`, {
          method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(wires.get(height)),
        });
        assert.equal(response.status, 200, `${name} soft block ${height}: ${await response.text()}`);
      }
      assert.equal((await rpc(reader.port, 'ochain_chainStatus')).soft_height, knownBlocks);
      // Prove which blocks are already available in the real provider before the common payload arrives.
      for (let height = 1; height <= 2; height++) {
        const header = await rpc(reader.port, 'eth_getBlockByHash', [wires.get(height).block.hash, false]);
        assert.equal(Boolean(header), height <= knownBlocks, `${name}: known header ${height}`);
      }
      released.add(name);
      await poll(async () => {
        const state = await rpc(reader.port, 'ochain_chainStatus');
        return state.finalized_height === 2 && state.last_processed_mci === 2;
      }, `${name} batch finalization`);
      const actual = await outcome(reader);
      assert.equal(actual.finalized_hash, wires.get(2).block.hash);
      assert.equal(actual.state_root, wires.get(2).block.state_root);
      assert.equal(actual.pending_forces, 2, 'future nonce and next-block transfer remain pending');
      assert.equal(actual.partial, null);
      assert.equal(actual.ethereum_hash, actual.finalized_hash);
      assert.equal(actual.ethereum_root, actual.state_root);
      if (expected) assert.deepEqual(actual, expected, `${name} must equal the cold execution result`);
      else expected = actual;
      await stop(reader.child);
      const reopened = await start(name);
      await poll(async () => (await rpc(reopened.port, 'ochain_chainStatus')).finalized_height === 2, `${name} restart`);
      assert.deepEqual(await outcome(reopened), expected, `${name} persisted result after restart`);
      await stop(reopened.child);
    }
    t.diagnostic(`All three import paths finalized height 2 at MCI 2 with two deferred forces; final hash ${expected.finalized_hash}`);
  } catch (error) {
    for (const node of nodes) t.diagnostic(`${node.name}: ${node.log.replaceAll(key.secret_hex, '[test-key]')}`);
    throw error;
  } finally {
    await Promise.all(children.map(stop));
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
