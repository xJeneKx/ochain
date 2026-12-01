'use strict';

const assert = require('node:assert/strict');
const { spawn, execFileSync } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');
const { Wallet, keccak256 } = require('../../crates/ochain-node/src/vendor/ethers-6.15.0.umd.min.js');

const binary = process.env.OCHAIN_RECOVERY_BIN || path.resolve(__dirname, '../../target/release/ochain-node');
const chain = 616161;
const recipient = '0x' + '44'.repeat(20);

async function until(check, description) {
  const end = Date.now() + 20000;
  let lastError;
  while (Date.now() < end) {
    try { if (await check()) return; } catch (error) { lastError = error; }
    await delay(75);
  }
  throw new Error(description, { cause: lastError });
}

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return 'http://127.0.0.1:' + server.address().port;
}

async function freeAddress() {
  const server = http.createServer();
  const url = await listen(server);
  await new Promise(resolve => server.close(resolve));
  return new URL(url);
}

async function rpc(node, method, params = []) {
  const response = await fetch(node.rpc, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(2000),
  });
  const body = await response.json();
  if (body.error) throw new Error(body.error.message);
  return body.result;
}

function checkpoint(node) {
  return JSON.parse(fs.readFileSync(path.join(node.dir, 'ochain-checkpoint.json')));
}

async function markers(node) {
  const blocks = await Promise.all(['latest', 'safe', 'finalized'].map(tag =>
    rpc(node, 'eth_getBlockByNumber', [tag, false])));
  return blocks.map(block => block?.hash);
}

async function expectPending(node, raw) {
  const hash = keccak256(raw);
  await until(async () => {
    const tx = await rpc(node, 'eth_getTransactionByHash', [hash]);
    return tx && tx.blockNumber === null;
  }, 'Reth pool resubmission for ' + hash);
}

test('checkpoint write fault, process loss, ancestor unwind and archive restart match the control', { timeout: 150000 }, async t => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'ochain-checkpoint-test-'));
  const cli = args => JSON.parse(execFileSync(binary, args, { cwd: base, encoding: 'utf8' }));
  const keys = cli(['keygen']);
  const sender = Wallet.createRandom();
  const init = path.join(base, 'genesis');
  const children = new Set();
  const published = new Map();
  const batches = [];

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const [channel, action] = url.pathname.slice(1).split('/');
    const json = data => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(data)); };
    if (action === 'events') {
      const tip = published.get(channel) || 0;
      const from = Number(url.searchParams.get('from_mci'));
      json({ ok: true, stable_mci: tip, next_mci: tip, batches: batches.slice(Math.max(0, from), tip),
        gov_events: [], forces: [], obyte_now_ts: Math.floor(Date.now() / 1000) });
    } else if (url.pathname.endsWith('/batch/prepare')) {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks));
      if (!batches.some(b => b.manifest.blob_sha256 === body.manifest.blob_sha256)) {
        const mci = batches.length + 1;
        batches.push({ mci, unit: 'unit-' + mci, authors: ['TEST_BP'], timestamp: Math.floor(Date.now() / 1000),
          manifest: body.manifest, blob_base64: body.blobBase64 });
      }
      json({ ok: true, lease_id: 'test' });
    } else json({ ok: true, unit: 'test-unit' });
  });
  const bridge = await listen(server);
  async function stop(node, signal = 'SIGTERM') {
    const child = node.child;
    if (child.exitCode !== null || child.signalCode) return;
    const done = once(child, 'exit');
    child.kill(signal);
    const timeout = setTimeout(() => child.kill('SIGKILL'), 5000);
    try { await done; } finally { clearTimeout(timeout); }
  }
  t.after(async () => {
    await Promise.all([...children].map(child => stop({ child })));
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(base, { recursive: true, force: true });
  });

  cli(['genesis', '--chain-id', String(chain), '--start-mci', '0', '--gov-aa', 'TEST_AA',
    '--initial-bp-obyte', 'TEST_BP', '--fee-recipient', recipient, '--cosigners', keys.pubkey_hex,
    '--soft-block-ms', '100', '--batch-interval-ms', '350', '--prefund', sender.address + ':10000000000000000000', '--out-dir', init]);

  async function start(name, role = 'validator', followers = [], ready = true, archive, p2pAddress, rpcAddress) {
    const httpUrl = rpcAddress || await freeAddress();
    const peer = p2pAddress || await freeAddress();
    const dir = path.join(base, name);
    const args = ['run', '--role', role, '--datadir', dir, '--genesis', path.join(init, 'genesis.json'),
      '--ochain-config', path.join(init, 'ochain-config.json'), '--http-addr', '127.0.0.1', '--http-port', httpUrl.port,
      '--p2p-addr', peer.host, '--bridge-url', bridge + '/' + name];
    if (archive) args.push('--archive-peer', archive);
    if (role === 'bp') args.push('--bft-key-hex', keys.secret_hex, '--vote-journal-dir', path.join(base, name + '-votes'));
    for (const follower of followers) args.push('--follower-peer', follower.peer);
    const child = spawn(binary, args, { cwd: base, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, BRIDGE_MUTATION_TOKEN: 'isolated-fixture-mock-bridge-token', RUST_LOG: 'warn' } });
    let log = '';
    for (const stream of [child.stdout, child.stderr]) stream.on('data', b => { log = (log + b).slice(-16000); });
    children.add(child);
    child.on('exit', () => children.delete(child));
    const node = { dir, rpc: httpUrl.origin, peer: peer.origin, child, log: () => log };
    await until(async () => { const s = await rpc(node, 'ochain_chainStatus'); return !ready || !s.unavailable_reason; }, name + ' startup');
    return node;
  }

  const upstream = await freeAddress();
  const gatewayUrl = await freeAddress();
  const gateway = spawn(binary, ['gateway', '--listen-addr', gatewayUrl.host, '--validator-rpc', upstream.origin],
    { cwd: base, stdio: 'ignore' });
  children.add(gateway);
  gateway.on('exit', () => children.delete(gateway));
  const health = () => fetch(gatewayUrl.origin + '/health', { signal: AbortSignal.timeout(1000) });
  await until(async () => (await health()).status === 503, 'gateway before validator');
  const control = await start('control', 'validator', [], true, undefined, undefined, upstream);
  await until(async () => (await health()).status === 200, 'gateway with ready validator');
  const subject = await start('subject');
  const unfinalized = await start('soft-only');
  const producer = await start('producer', 'bp', [control, subject, unfinalized]);
  const raws = [];
  for (let nonce = 0; nonce < 2; nonce++) {
    const raw = await sender.signTransaction({ type: 2, chainId: chain, nonce, gasLimit: 21000,
      maxFeePerGas: 4000000000n, maxPriorityFeePerGas: 1100000000n, to: recipient, value: 1n });
    raws.push(raw);
    await rpc(producer, 'eth_sendRawTransaction', [raw]);
    for (const node of [control, subject, unfinalized]) await until(async () =>
      (await rpc(node, 'ochain_chainStatus')).soft_height === nonce + 1, 'signed soft block');
    if (nonce === 0) await until(() => batches.length === 1, 'first sealed batch');
  }

  fs.chmodSync(subject.dir, 0o555);
  try {
    published.set('control', 1);
    published.set('subject', 1);
    await until(() => subject.log().toLowerCase().includes('permission'), 'injected prepare failure');
    assert.equal((await rpc(subject, 'ochain_chainStatus')).soft_height, 2);
  } finally {
    fs.chmodSync(subject.dir, 0o755);
  }
  for (const node of [subject, control]) await until(() => checkpoint(node).last_processed_mci === 1, 'cursor commit');
  assert.deepEqual(checkpoint(subject), checkpoint(control));
  const committed = checkpoint(control);
  const decodeReinjectHex = list => list.map(bytes => Buffer.from(bytes, typeof bytes === 'string' ? 'base64' : undefined).toString('hex'));
  assert.deepEqual(decodeReinjectHex(committed.reinject), [raws[1].slice(2)]);
  assert.deepEqual(await markers(subject), await markers(control));

  await Promise.all([control, subject].map(n => stop(n, 'SIGKILL')));
  await until(async () => (await health()).status === 503, 'gateway during validator restart');
  for (const name of ['control', 'subject']) {
    const restarted = await start(name, 'validator', [], true, undefined, undefined, name === 'control' ? upstream : undefined);
    if (name === 'control') await until(async () => (await health()).status === 200, 'recovered gateway');
    assert.deepEqual(checkpoint(restarted), committed);
    assert.deepEqual(await markers(restarted), Array(3).fill(committed.finalized_hash));
    await expectPending(restarted, raws[1]);
    await stop(restarted);
  }

  const genesisCheckpoint = checkpoint(unfinalized);
  assert.equal(genesisCheckpoint.finalized_height, 0);
  const beforeUnwind = await markers(unfinalized);
  assert.notEqual(beforeUnwind[0], genesisCheckpoint.finalized_hash);
  assert.equal(beforeUnwind[2], genesisCheckpoint.finalized_hash);
  await stop(unfinalized);
  const unwound = await start('soft-only');
  assert.deepEqual(await markers(unwound), Array(3).fill(genesisCheckpoint.finalized_hash));
  assert.deepEqual(checkpoint(unwound), genesisCheckpoint);
  assert.deepEqual(decodeReinjectHex(genesisCheckpoint.reinject), raws.map(raw => raw.slice(2)));
  for (const tag of ['latest', 'safe', 'finalized']) {
    assert.equal(await rpc(unwound, 'eth_getTransactionCount', [sender.address, tag]), '0x0');
  }
  for (const raw of raws) await expectPending(unwound, raw);
  await stop(unwound);

  await stop(producer);
  fs.copyFileSync(path.join(control.dir, 'ochain-checkpoint.json'), path.join(producer.dir, 'ochain-checkpoint.json'));
  published.set('producer', 1);
  const ahead = await start('producer');
  assert.deepEqual(await markers(ahead), Array(3).fill(committed.finalized_hash));
  assert.deepEqual(checkpoint(ahead), committed);

  // A cold store must expose its archive even while waiting for missing bytes.
  const digest = Buffer.from(batches[0].manifest.blob_sha256, 'base64').toString('hex');
  const coldDir = path.join(base, 'cold');
  const relative = path.join('batches', digest.slice(0, 2), digest + '.zst');
  fs.mkdirSync(path.dirname(path.join(coldDir, relative)), { recursive: true });
  fs.copyFileSync(path.join(control.dir, 'ochain-checkpoint.json'), path.join(coldDir, 'ochain-checkpoint.json'));
  fs.writeFileSync(path.join(coldDir, relative), 'corrupt copy');
  published.set('cold', 1);
  const donorAddress = await freeAddress();
  const cold = await start('cold', 'validator', [], false, donorAddress.origin);
  await until(async () => (await rpc(cold, 'ochain_chainStatus')).unavailable_reason?.includes(digest), 'missing digest status');
  // Archive listener is live throughout recovery.
  assert.equal((await fetch(cold.peer + '/archive/batch/' + '0'.repeat(64))).status, 404);
  // A legacy peer lacking its replay index can still supply the original bytes.
  const donorDir = path.join(base, 'donor');
  fs.mkdirSync(path.dirname(path.join(donorDir, relative)), { recursive: true });
  fs.copyFileSync(path.join(control.dir, relative), path.join(donorDir, relative));
  fs.writeFileSync(path.join(donorDir, 'ochain-checkpoint.json'), JSON.stringify({ ...committed, batch_units: [] }));
  const donor = await start('donor', 'validator', [], false, cold.peer, donorAddress);
  await until(async () => (await rpc(donor, 'ochain_chainStatus')).unavailable_reason?.includes('replay from genesis'), 'legacy replay diagnosis');
  await until(async () => !(await rpc(cold, 'ochain_chainStatus')).unavailable_reason, 'peer archive repair');
  assert.deepEqual(await markers(cold), Array(3).fill(committed.finalized_hash));
  assert.deepEqual(checkpoint(cold), committed);
  assert.deepEqual(fs.readFileSync(path.join(coldDir, relative)), fs.readFileSync(path.join(control.dir, relative)));

  // A valid future nonce survives the builder's empty result and becomes executable later.
  const seed = await start('gap', 'bp');
  const gapCheckpoint = path.join(seed.dir, 'ochain-checkpoint.json');
  const genesis = checkpoint(seed);
  await stop(seed);
  genesis.reinject = [Array.from(Buffer.from(raws[1].slice(2), 'hex'))];
  fs.writeFileSync(gapCheckpoint, JSON.stringify(genesis));
  const gap = await start('gap', 'bp');
  await delay(500);
  assert.equal(checkpoint(gap).reinject.length, 1);
  assert.equal((await rpc(gap, 'ochain_chainStatus')).soft_height, 0);
  await rpc(gap, 'eth_sendRawTransaction', [raws[0]]);
  await until(async () => (await rpc(gap, 'eth_getTransactionByHash', [keccak256(raws[1])]))?.blockNumber, 'queued nonce mined after predecessor');
});
