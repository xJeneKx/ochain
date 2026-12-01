'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const crypto = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const { OSCRIPT_PATH } = require('../../contracts/governance.cjs');
const protocolConstants = require('../../contracts/protocol-constants.json');
const GOV_FEE = protocolConstants.gov_operating_fee_bytes;
const gameCrypto = require('../../crates/ochain-node/src/game.js');
const ethers = require('../../crates/ochain-node/src/vendor/ethers-6.15.0.umd.min.js');
const STEPPER_ARTIFACT = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../contracts/stepper-game.json'), 'utf8'),
);

const ROOT_DIR = path.resolve(__dirname, '../..');
const BIN_PATH = path.join(ROOT_DIR, 'target/release/ochain-node');

const SENDER_PRIV = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const SENDER_ADDR = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';

const VICTIM_PRIV = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const VICTIM_ADDR = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';

const FAUCET_PRIV = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';
const FAUCET_ADDR = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC';

const BP_A_FEE_RECIPIENT = '0x1111111111111111111111111111111111111111';
const BP_B_FEE_RECIPIENT = '0x2222222222222222222222222222222222222222';
const PEASANT_FEE_RECIPIENT = '0x3333333333333333333333333333333333333333';

const PREFUND_WEI = '1000000000000000000000';
const CHAIN_ID = 133701;

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function getFreePort() {
  const srv = net.createServer();
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const { port } = srv.address();
  await new Promise(resolve => srv.close(resolve));
  return port;
}

function runCliJson(args) {
  const out = execFileSync(BIN_PATH, args, { encoding: 'utf8' });
  return JSON.parse(out.trim());
}

function signTestTx({
  privateKeyHex = SENDER_PRIV,
  nonce,
  to = '0x4444444444444444444444444444444444444444',
  valueWei = '1000000000000',
  gasLimit = 21000,
  maxFeeWei = '4000000000',
  maxPriorityFeeWei = '1500000000',
  randomDataBytes,
}) {
  const args = [
    'sign-test-tx',
    '--private-key-hex',
    privateKeyHex,
    '--chain-id',
    String(CHAIN_ID),
    '--nonce',
    String(nonce),
    '--to',
    to,
    '--value-wei',
    String(valueWei),
    '--gas-limit',
    String(gasLimit),
    '--max-fee-wei',
    String(maxFeeWei),
    '--max-priority-fee-wei',
    String(maxPriorityFeeWei),
  ];
  if (randomDataBytes !== undefined) {
    args.push('--random-data-bytes', String(randomDataBytes));
  }
  return runCliJson(args);
}

async function httpJson(url, options = {}) {
  const res = await fetch(url, options);
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch (_) {
    json = null;
  }
  return { status: res.status, text, json };
}

async function rpcCall(url, method, params = []) {
  const { status, text, json } = await httpJson(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return { status, text, json };
}

async function mustRpc(url, method, params = []) {
  const res = await rpcCall(url, method, params);
  assert.equal(res.status, 200, `${method} HTTP ${res.status}: ${res.text}`);
  assert.ok(res.json && !res.json.error, `${method} RPC error: ${res.text}`);
  return res.json.result;
}

class NodeSupervisor {
  constructor(bridgeMutationToken, forceSubmitToken) {
    this.handles = new Map();
    this.bridgeMutationToken = bridgeMutationToken;
    this.forceSubmitToken = forceSubmitToken;
  }

  spawnNode(name, args) {
    assert.ok(!this.handles.has(name), `duplicate node name ${name}`);
    const proc = spawn(BIN_PATH, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, RUST_LOG: 'info,reth=warn', BRIDGE_MUTATION_TOKEN: this.bridgeMutationToken, OCHAIN_FORCE_SUBMIT_TOKEN: this.forceSubmitToken },
    });
    const logs = [];
    const append = chunk => {
      for (const line of String(chunk).split('\n')) {
        if (!line) continue;
        logs.push(line);
        if (logs.length > 250) logs.shift();
      }
    };
    proc.stdout.on('data', append);
    proc.stderr.on('data', append);
    const entry = { name, proc, logs, exited: false, exitCode: null };
    proc.on('exit', code => {
      entry.exited = true;
      entry.exitCode = code;
    });
    this.handles.set(name, entry);
    return entry;
  }

  dumpLogs(name) {
    const e = this.handles.get(name);
    return e ? e.logs.join('\n') : '';
  }

  async stopNode(name, signal = 'SIGTERM') {
    const entry = this.handles.get(name);
    if (!entry) return;
    if (!entry.exited) {
      entry.proc.kill(signal);
      await Promise.race([
        once(entry.proc, 'exit').catch(() => {}),
        sleep(5000).then(() => {
          if (!entry.exited) entry.proc.kill('SIGKILL');
        }),
      ]);
    }
    this.handles.delete(name);
  }

  async stopAll() {
    for (const name of [...this.handles.keys()]) {
      await this.stopNode(name, 'SIGKILL');
    }
  }
}

async function waitForHttpReady(url, timeoutMs = 20000, supervisor = null, name = '') {
  const deadline = Date.now() + timeoutMs;
  let lastErr = 'not started';
  while (Date.now() < deadline) {
    if (supervisor && name) {
      const h = supervisor.handles.get(name);
      if (h && h.exited) {
        throw new Error(`Node ${name} exited (${h.exitCode}) before ready.\nLogs:\n${supervisor.dumpLogs(name)}`);
      }
    }
    try {
      const res = await rpcCall(url, 'ochain_chainStatus', []);
      if (res.status === 200 && res.json?.result && !res.json.result.unavailable_reason) {
        return res.json.result;
      }
      lastErr = `HTTP ${res.status}: ${res.text}`;
    } catch (err) {
      lastErr = err.message;
    }
    await sleep(150);
  }
  throw new Error(`Timed out waiting for ${url}: ${lastErr}\n${name && supervisor ? supervisor.dumpLogs(name) : ''}`);
}

async function waitForGatewayReady(url, timeoutMs = 20000, supervisor = null, name = '') {
  const deadline = Date.now() + timeoutMs;
  let lastErr = 'not started';
  while (Date.now() < deadline) {
    if (supervisor && name) {
      const h = supervisor.handles.get(name);
      if (h && h.exited) {
        throw new Error(`Gateway ${name} exited (${h.exitCode}).\nLogs:\n${supervisor.dumpLogs(name)}`);
      }
    }
    try {
      const { status, text } = await httpJson(`${url}/health`);
      if (status === 200) return JSON.parse(text);
      lastErr = `HTTP ${status}: ${text}`;
    } catch (err) {
      lastErr = err.message;
    }
    await sleep(150);
  }
  throw new Error(`Timed out waiting for gateway ${url}: ${lastErr}`);
}

async function pollUntil(fn, timeoutMs = 20000, intervalMs = 200, desc = 'condition') {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const val = await fn();
      if (val) return val;
    } catch (err) {
      lastErr = err;
    }
    await sleep(intervalMs);
  }
  throw new Error(`Timed out waiting for ${desc}${lastErr ? `: ${lastErr.message}` : ''}`);
}

test('Ochain full --release cluster E2E (BFT 3-of-5, 41-tx burst, failover, censorship escape, AA upgrade, temp_data purge archive sync, <500ms cold restart)', async () => {
  assert.ok(fs.existsSync(BIN_PATH), `missing release binary at ${BIN_PATH}`);
  const bridgeMutationToken = crypto.randomBytes(32).toString('hex');
  const forceSubmitToken = crypto.randomBytes(32).toString('hex');

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ochain-e2e-'));
  const prevNodeConfig = process.env.NODE_CONFIG;
  const networkPort = await getFreePort();
  const testkitCfg = {
    TESTDATA_DIR: path.join(workDir, 'testdata'),
    NETWORK_PORT: networkPort,
  };
  process.env.NODE_CONFIG = JSON.stringify({ 'aa-testkit': testkitCfg });

  const { Testkit } = require('aa-testkit');
  const { Network, Nodes } = Testkit(testkitCfg);
  const { BridgeTestNode } = require('../src/testkit-node.cjs');

  const preload = path.join(workDir, 'hub-preload.cjs');
  fs.writeFileSync(
    preload,
    `require(${JSON.stringify(require.resolve('obyte-hub/conf'))}).webServerPort = 0;\n`,
  );
  const origRunChild = Nodes.ObyteHub.prototype.runChild;
  Nodes.ObyteHub.prototype.runChild = function (dir, env) {
    return origRunChild.call(this, dir, {
      ...env,
      NODE_OPTIONS: `--require ${JSON.stringify(preload)}`,
    });
  };

  const supervisor = new NodeSupervisor(bridgeMutationToken, forceSubmitToken);
  let network;

  async function stabilizeUntil(fn, timeoutMs = 35000, desc = 'DAG stabilization + condition') {
    const deadline = Date.now() + timeoutMs;
    let lastErr = null;
    while (Date.now() < deadline) {
      try {
        await network.witnessAndStabilize();
      } catch (_) {
      }
      try {
        const res = await fn();
        if (res) return res;
      } catch (err) {
        lastErr = err;
      }
      await sleep(250);
    }
    throw new Error(`Timed out waiting for ${desc}${lastErr ? `: ${lastErr.message}` : ''}`);
  }

  try {
    network = await Network.create()
      .with.wallet({ deployer: 200e6 })
      .with.wallet({ alice: 50e6 })
      .with.agent({ governance: OSCRIPT_PATH })
      .with.custom(BridgeTestNode, { bpBridgeA: 50e6 })
      .with.custom(BridgeTestNode, { bpBridgeB: 50e6 })
      .with.custom(BridgeTestNode, { valBridge1: 50e6 })
      .with.custom(BridgeTestNode, { valBridge2: 10e6 })
      .run();

    const aa = network.agent.governance;
    const { deployer, alice } = network.wallet;
    const { bpBridgeA, bpBridgeB, valBridge1, valBridge2 } = network.custom;

    const bridgeInfoA = await bpBridgeA.request('start_http', { mutationToken: bridgeMutationToken });
    const bridgeInfoB = await bpBridgeB.request('start_http', { mutationToken: bridgeMutationToken });
    const bridgeInfoVal1 = await valBridge1.request('start_http', { mutationToken: bridgeMutationToken });

    for (const url of [bridgeInfoA.url, bridgeInfoB.url, bridgeInfoVal1.url]) {
      const fRes = await httpJson(`${url}/fanout`, { method: 'POST', headers: { 'x-ochain-bridge-token': bridgeMutationToken }, body: '{}' });
      assert.equal(fRes.status, 200, `fanout failed on ${url}: ${fRes.text}`);
    }
    await network.timetravel({ shift: '15s' });
    await network.witnessAndStabilize();
    console.log('[E2E] Bridge HTTP servers started and fanned out');

    async function triggerFromWallet(wallet, amount, data) {
      const res = await wallet.triggerAaWithData({ toAddress: aa, amount, data });
      assert.ok(res.unit, `wallet trigger failed: ${res.error}`);
      await network.witnessUntilStable(res.unit);
      const { response } = await network.getAaResponseToUnit(res.unit);
      assert.equal(response.bounced, false, `AA bounced: ${response.response?.error}`);
      return response;
    }

    async function triggerFromBridge(bridgeNode, amount, data) {
      const res = await bridgeNode.request('trigger_aa', { aa, amount, data });
      assert.ok(res.unit, 'bridge trigger missing unit');
      await network.witnessUntilStable(res.unit);
      const { response } = await network.getAaResponseToUnit(res.unit);
      assert.equal(response.bounced, false, `AA bounced: ${response.response?.error}`);
      return response;
    }

    const bpAKeys = Array.from({ length: 5 }, () => runCliJson(['keygen']));
    const bpBKey = runCliJson(['keygen']);

    const bpAPorts = [];
    for (let i = 0; i < 5; i++) {
      bpAPorts.push({ rpc: await getFreePort(), p2p: await getFreePort() });
    }
    const bpBPorts = { rpc: await getFreePort(), p2p: await getFreePort() };
    const val1Ports = { rpc: await getFreePort(), p2p: await getFreePort() };
    const val2Ports = { rpc: await getFreePort(), p2p: await getFreePort() };
    const val3Ports = { rpc: await getFreePort(), p2p: await getFreePort() };
    const gwPort = await getFreePort();
    const badGwPort = await getFreePort();

    const val1Rpc = `http://127.0.0.1:${val1Ports.rpc}`;
    const val2Rpc = `http://127.0.0.1:${val2Ports.rpc}`;
    const val3Rpc = `http://127.0.0.1:${val3Ports.rpc}`;
    const val1P2p = `http://127.0.0.1:${val1Ports.p2p}`;
    const val2P2p = `http://127.0.0.1:${val2Ports.p2p}`;
    const bpAP2pUrls = bpAPorts.map(p => `http://127.0.0.1:${p.p2p}`);
    const bpBP2pUrl = `http://127.0.0.1:${bpBPorts.p2p}`;
    const gwUrl = `http://127.0.0.1:${gwPort}`;

    console.log('[E2E] Scenario 1: Governance Setup & Gateway Isolation');
    await triggerFromBridge(bpBridgeA, GOV_FEE, {
      action: 'register_block_producer',
      evm_fee_recipient: BP_A_FEE_RECIPIENT,
      bft_quorum_threshold: 3,
      bft_cosigner_pubkeys: bpAKeys.map(k => k.pubkey_hex).join(','),
      min_gas_fee_policy: 'min_gwei=1',
    });

    await triggerFromBridge(bpBridgeB, GOV_FEE, {
      action: 'register_block_producer',
      evm_fee_recipient: BP_B_FEE_RECIPIENT,
      bft_quorum_threshold: 1,
      bft_cosigner_pubkeys: bpBKey.pubkey_hex,
      min_gas_fee_policy: 'min_gwei=2',
    });

    const initDir = path.join(workDir, 'init');
    const genesisRes = runCliJson([
      'genesis',
      '--chain-id',
      String(CHAIN_ID),
      '--gov-aa',
      aa,
      '--initial-bp-obyte',
      bridgeInfoA.address,
      '--fee-recipient',
      BP_A_FEE_RECIPIENT,
      '--threshold',
      '3',
      '--cosigners',
      bpAKeys.map(k => k.pubkey_hex).join(','),
      '--fee-policy',
      'min_gwei=1',
      '--version',
      'v1.0.0',
      '--challenge-seconds',
      '60',
      '--soft-block-ms',
      '150',
      '--batch-interval-ms',
      '700',
      '--view-timeout-ms',
      '2000',
      '--censorship-timeout-secs',
      '60',
      '--prefund',
      `${SENDER_ADDR}:${PREFUND_WEI}`,
      '--prefund',
      `${VICTIM_ADDR}:${PREFUND_WEI}`,
      '--prefund',
      `${FAUCET_ADDR}:${PREFUND_WEI}`,
      '--out-dir',
      initDir,
    ]);
    assert.equal(genesisRes.chain_id, CHAIN_ID);

    await triggerFromBridge(bpBridgeA, GOV_FEE, {
      action: 'create_chain',
      chain_id: CHAIN_ID,
      protocol_version: 'v1.0.0',
      activation_delay_seconds: 60,
      genesis_hash: genesisRes.genesis_hash,
    });

    await triggerFromWallet(alice, 500000 + GOV_FEE, { action: 'deposit_stake' });

    const genesisJsonPath = path.join(initDir, 'genesis.json');
    const cfgJsonPath = path.join(initDir, 'ochain-config.json');

    function spawnBpA(idx, extraArgs = []) {
      const peers = bpAP2pUrls.filter((_, j) => j !== idx);
      const args = [
        'run',
        '--role',
        'bp',
        '--datadir',
        path.join(workDir, `bpA-${idx}`),
        '--genesis',
        genesisJsonPath,
        '--ochain-config',
        cfgJsonPath,
        '--http-addr',
        '127.0.0.1',
        '--http-port',
        String(bpAPorts[idx].rpc),
        '--p2p-addr',
        `127.0.0.1:${bpAPorts[idx].p2p}`,
        '--bridge-url',
        bridgeInfoA.url,
        '--bft-key-hex',
        bpAKeys[idx].secret_hex,
        '--supported-version',
        'v1.0.0',
        '--follower-peer',
        val1P2p,
        '--follower-peer',
        val2P2p,
        ...peers.flatMap(p => ['--bft-peer', p]),
        ...extraArgs,
      ];
      return supervisor.spawnNode(`bpA-${idx}`, args);
    }

    for (let i = 0; i < 5; i++) {
      spawnBpA(i);
    }

    function spawnVal(name, ports, bridgeUrl, supportedVersions, extraArgs = []) {
      const args = [
        'run',
        '--role',
        'validator',
        '--datadir',
        path.join(workDir, name),
        '--genesis',
        genesisJsonPath,
        '--ochain-config',
        cfgJsonPath,
        '--http-addr',
        '127.0.0.1',
        '--http-port',
        String(ports.rpc),
        '--p2p-addr',
        `127.0.0.1:${ports.p2p}`,
        '--bridge-url',
        bridgeUrl,
        ...supportedVersions.flatMap(v => ['--supported-version', v]),
        ...extraArgs,
      ];
      return supervisor.spawnNode(name, args);
    }

    spawnVal('val1', val1Ports, bridgeInfoVal1.url, ['v1.0.0'], [
      '--enable-peasant',
      '--peasant-fee-recipient',
      PEASANT_FEE_RECIPIENT,
      ...bpAP2pUrls.flatMap(p => ['--bft-peer', p]),
      ...bpAP2pUrls.flatMap(p => ['--archive-peer', p]),
    ]);
    spawnVal('val2', val2Ports, bridgeInfoVal1.url, ['v1.0.0'], [
      ...bpAP2pUrls.flatMap(p => ['--bft-peer', p]),
      ...bpAP2pUrls.flatMap(p => ['--archive-peer', p]),
    ]);

    for (let i = 0; i < 5; i++) {
      await waitForHttpReady(`http://127.0.0.1:${bpAPorts[i].rpc}`, 20000, supervisor, `bpA-${i}`);
    }
    await waitForHttpReady(val1Rpc, 20000, supervisor, 'val1');
    await waitForHttpReady(val2Rpc, 20000, supervisor, 'val2');

    supervisor.spawnNode('gateway', [
      'gateway',
      '--listen-addr',
      `127.0.0.1:${gwPort}`,
      '--validator-rpc',
      val1Rpc,
      '--validator-rpc',
      val2Rpc,
      '--faucet-key-hex',
      FAUCET_PRIV,
      '--explorer-url',
      'http://127.0.0.1:4000',
    ]);
    const gwHealth = await waitForGatewayReady(gwUrl, 20000, supervisor, 'gateway');
    assert.equal(gwHealth.gateway?.explorer_url, 'http://127.0.0.1:4000');
    assert.equal(gwHealth.gateway?.currency_symbol, 'OCH');
    assert.equal(gwHealth.gateway?.faucet_enabled, true);

    const badGw = spawn(
      BIN_PATH,
      [
        'gateway',
        '--listen-addr',
        `127.0.0.1:${badGwPort}`,
        '--validator-rpc',
        `http://127.0.0.1:${bpAPorts[0].rpc}`,
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    let badStderr = '';
    badGw.stderr.on('data', d => {
      badStderr += String(d);
    });
    const [badCode] = await once(badGw, 'exit');
    assert.notEqual(badCode, 0, 'gateway unexpectedly started against BP RPC');
    assert.match(badStderr, /isolation violation|expected validator/i);

    console.log('[E2E] Scenario 2: 41-Tx Burst & Fee Accrual');
    const uiRes = await httpJson(gwUrl);
    assert.equal(uiRes.status, 200);
    assert.match(uiRes.text, /Ochain/i);
    assert.match(uiRes.text, /\/app\.js/);
    assert.match(uiRes.text, /\/style\.css/);
    assert.match(uiRes.text, /http:\/\/127\.0\.0\.1:4000/);

    const appJsRes = await httpJson(`${gwUrl}/app.js`);
    assert.equal(appJsRes.status, 200);
    assert.match(appJsRes.text, /wallet_addEthereumChain/);
    assert.match(appJsRes.text, /blockExplorerUrls/);
    assert.match(appJsRes.text, /\/faucet/);

    for (const filter of [{}, { blockHash: null }]) {
      const badLogs = await rpcCall(gwUrl, 'eth_getLogs', [{ ...filter, fromBlock: '0x0', toBlock: '0x900' }]);
      assert.equal(badLogs.status, 400);
      assert.equal(badLogs.json?.error?.code, -32602);
    }
    assert.deepEqual(await mustRpc(gwUrl, 'eth_getLogs', [{ blockHash: null, fromBlock: '0x0', toBlock: '0x0' }]), []);

    const forbiddenMethod = await rpcCall(gwUrl, 'admin_nodeInfo', []);
    assert.equal(forbiddenMethod.status, 400);
    assert.equal(forbiddenMethod.json?.error?.code, -32601);

    const faucetTarget = '0x9999999999999999999999999999999999999999';
    const faucetRes = await httpJson(`${gwUrl}/faucet`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: faucetTarget }),
    });
    assert.equal(faucetRes.status, 200, faucetRes.text);
    assert.equal(faucetRes.json?.ok, true);

    let txHashesS2 = [];
    for (let n = 0; n < 40; n++) {
      const signed = signTestTx({ nonce: n });
      const sentHash = await mustRpc(gwUrl, 'eth_sendRawTransaction', [signed.raw_tx_hex]);
      assert.equal(sentHash.toLowerCase(), signed.tx_hash.toLowerCase());
      txHashesS2.push(sentHash);
    }
    const bigTx = signTestTx({
      nonce: 40,
      gasLimit: 4000000,
      randomDataBytes: 75000,
    });
    assert.ok(bigTx.size_bytes > 75000);
    const bigSentHash = await mustRpc(gwUrl, 'eth_sendRawTransaction', [bigTx.raw_tx_hex]);
    txHashesS2.push(bigSentHash);

    await stabilizeUntil(async () => {
      const [s1, s2] = await Promise.all([
        mustRpc(val1Rpc, 'ochain_chainStatus', []),
        mustRpc(val2Rpc, 'ochain_chainStatus', []),
      ]);
      if (s1.finalized_height < 1 || s2.finalized_height !== s1.finalized_height) return false;
      const n1 = parseInt(await mustRpc(val1Rpc, 'eth_getTransactionCount', [SENDER_ADDR, 'latest']), 16);
      const n2 = parseInt(await mustRpc(val2Rpc, 'eth_getTransactionCount', [SENDER_ADDR, 'latest']), 16);
      const fBal = BigInt(await mustRpc(val1Rpc, 'eth_getBalance', [faucetTarget, 'latest']));
      return n1 >= 41 && n2 >= 41 && fBal > 0n ? { s1, s2 } : false;
    }, 45000, 'Scenario 2 41-tx + faucet finalization');

    const [stVal1S2, stVal2S2] = await Promise.all([
      mustRpc(val1Rpc, 'ochain_chainStatus', []),
      mustRpc(val2Rpc, 'ochain_chainStatus', []),
    ]);
    assert.equal(stVal1S2.finalized_height, stVal2S2.finalized_height);
    assert.equal(stVal1S2.finalized_hash, stVal2S2.finalized_hash);
    assert.equal(stVal1S2.finalized_state_root, stVal2S2.finalized_state_root);

    const bigReceipt = await mustRpc(val1Rpc, 'eth_getTransactionReceipt', [bigSentHash]);
    assert.equal(bigReceipt.status, '0x1', '75 KiB calldata tx failed');

    const bpAFeeBal = BigInt(await mustRpc(val1Rpc, 'eth_getBalance', [BP_A_FEE_RECIPIENT, 'latest']));
    assert.ok(bpAFeeBal > 0n, `expected BP-A fee recipient balance > 0, got ${bpAFeeBal}`);

    console.log('[E2E] Scenario 3: 3-of-5 Leader Failover');
    await supervisor.stopNode('bpA-0', 'SIGKILL');
    await supervisor.stopNode('bpA-1', 'SIGKILL');

    for (let n = 41; n <= 45; n++) {
      const signed = signTestTx({ nonce: n });
      await mustRpc(gwUrl, 'eth_sendRawTransaction', [signed.raw_tx_hex]);
    }

    await stabilizeUntil(async () => {
      const [s1, s2, bft2] = await Promise.all([
        mustRpc(val1Rpc, 'ochain_chainStatus', []),
        mustRpc(val2Rpc, 'ochain_chainStatus', []),
        httpJson(`${bpAP2pUrls[2]}/bft/status`),
      ]);
      const n1 = parseInt(await mustRpc(val1Rpc, 'eth_getTransactionCount', [SENDER_ADDR, 'latest']), 16);
      const n2 = parseInt(await mustRpc(val2Rpc, 'eth_getTransactionCount', [SENDER_ADDR, 'latest']), 16);
      return (
        bft2.json?.view >= 2 &&
        s1.finalized_height > stVal1S2.finalized_height &&
        s1.finalized_height === s1.soft_height &&
        s2.finalized_height === s2.soft_height &&
        s1.finalized_hash === s2.finalized_hash &&
        n1 >= 46 &&
        n2 >= 46
      );
    }, 45000, 'Scenario 3 3-of-5 view-change & finalization');

    console.log('[E2E] Scenario 4: Censorship Escape');
    await supervisor.stopNode('bpA-2', 'SIGTERM');
    await supervisor.stopNode('bpA-3', 'SIGTERM');
    await supervisor.stopNode('bpA-4', 'SIGTERM');

    for (let i = 0; i < 3; i++) {
      spawnBpA(i, ['--censor-sender', VICTIM_ADDR]);
      await waitForHttpReady(`http://127.0.0.1:${bpAPorts[i].rpc}`, 20000, supervisor, `bpA-${i}`);
    }

    const targetCatchupH = (await mustRpc(val1Rpc, 'ochain_chainStatus', [])).finalized_height;
    await pollUntil(async () => {
      const statuses = await Promise.all([0, 1, 2].map(i => mustRpc(`http://127.0.0.1:${bpAPorts[i].rpc}`, 'ochain_chainStatus', [])));
      return statuses.every(s => s.finalized_height >= targetCatchupH);
    }, 20000, 150, 'restarted censoring BP-A cosigners to catch up');

    const victimTx = signTestTx({
      privateKeyHex: VICTIM_PRIV,
      nonce: 0,
      maxFeeWei: '3000000000',
      maxPriorityFeeWei: '2000000000',
    });
    const unauthorizedForce = await rpcCall(val1Rpc, 'ochain_submitForce', [victimTx.raw_tx_hex, 'wrong']);
    assert.equal(unauthorizedForce.json?.error?.code, -32001);
    const forceRes = await mustRpc(val1Rpc, 'ochain_submitForce', [victimTx.raw_tx_hex, forceSubmitToken]);
    assert.ok(forceRes.unit);
    await network.witnessUntilStable(forceRes.unit);

    await pollUntil(async () => {
      const [s1, s2, sb0] = await Promise.all([
        mustRpc(val1Rpc, 'ochain_chainStatus', []),
        mustRpc(val2Rpc, 'ochain_chainStatus', []),
        mustRpc(`http://127.0.0.1:${bpAPorts[0].rpc}`, 'ochain_chainStatus', []),
      ]);
      return s1.pending_forces === 1 && s2.pending_forces === 1 && sb0.pending_forces === 1;
    }, 15000, 150, 'val1, val2 & bpA-0 to ingest force tx');

    const preCensorHeight = (await mustRpc(val1Rpc, 'ochain_chainStatus', [])).finalized_height;

    const beforeBatchesMci = (await mustRpc(val1Rpc, 'ochain_chainStatus', [])).last_processed_mci;
    const uncensoredTx = signTestTx({ nonce: 46 });
    await mustRpc(gwUrl, 'eth_sendRawTransaction', [uncensoredTx.raw_tx_hex]);

    await stabilizeUntil(async () => {
      const s1 = await mustRpc(val1Rpc, 'ochain_chainStatus', []);
      const ev = await httpJson(
        `${bridgeInfoVal1.url}/events?chain_id=${CHAIN_ID}&gov_aa=${aa}&from_mci=${beforeBatchesMci}&limit=100`,
      );
      const bpBatches = (ev.json?.batches || []).filter(b => (b.manifest?.author_kind ?? 'bp') === 'bp');
      return bpBatches.length > 0 && s1.last_processed_mci >= bpBatches[0].mci;
    }, 30000, 'censoring BP-A batch to land on Obyte & be evaluated');

    const [afterReject1, afterReject2] = await Promise.all([
      mustRpc(val1Rpc, 'ochain_chainStatus', []),
      mustRpc(val2Rpc, 'ochain_chainStatus', []),
    ]);
    assert.equal(afterReject1.finalized_height, preCensorHeight, 'val1 erroneously accepted censoring BP batch!');
    assert.equal(afterReject2.finalized_height, preCensorHeight, 'val2 erroneously accepted censoring BP batch!');
    assert.equal(afterReject1.pending_forces, 1);

    await network.timetravel({ shift: '65s' });
    await network.witnessAndStabilize();

    await stabilizeUntil(async () => {
      const [s1, s2] = await Promise.all([
        mustRpc(val1Rpc, 'ochain_chainStatus', []),
        mustRpc(val2Rpc, 'ochain_chainStatus', []),
      ]);
      if (s1.finalized_height <= preCensorHeight || s1.pending_forces !== 0) return false;
      const r1 = await mustRpc(val1Rpc, 'eth_getTransactionReceipt', [victimTx.tx_hash]);
      const r2 = await mustRpc(val2Rpc, 'eth_getTransactionReceipt', [victimTx.tx_hash]);
      return r1 && r2 && r1.status === '0x1' && r2.status === '0x1' && s1.finalized_hash === s2.finalized_hash;
    }, 45000, 'Scenario 4 Peasant block censorship escape');

    const peasantFeeBal = BigInt(await mustRpc(val1Rpc, 'eth_getBalance', [PEASANT_FEE_RECIPIENT, 'latest']));
    assert.ok(peasantFeeBal > 0n, 'expected peasant fee recipient balance > 0');

    console.log('[E2E] Scenario 5: Governance Election & v2.0.0 Upgrade');
    await supervisor.stopNode('bpA-0');
    await supervisor.stopNode('bpA-1');
    await supervisor.stopNode('bpA-2');

    await triggerFromWallet(alice, GOV_FEE, { action: 'vote', chain_id: CHAIN_ID, subject: 'block_producer', value: bridgeInfoB.address });
    await triggerFromWallet(alice, GOV_FEE, { action: 'vote', chain_id: CHAIN_ID, subject: 'protocol_version', value: 'v2.0.0' });

    await network.timetravel({ shift: '65s' });
    await network.witnessAndStabilize();

    await triggerFromWallet(alice, GOV_FEE, { action: 'activate_proposal', chain_id: CHAIN_ID, subject: 'block_producer' });
    await triggerFromWallet(alice, GOV_FEE, { action: 'activate_proposal', chain_id: CHAIN_ID, subject: 'protocol_version' });

    await pollUntil(async () => {
      const s2 = await mustRpc(val2Rpc, 'ochain_chainStatus', []);
      return s2.active_version === 'v2.0.0' && s2.version_supported === false && s2.active_bp === bridgeInfoB.address;
    }, 15000, 150, 'val2 version gate halt on v2.0.0');

    const gwHaltedHealth = await httpJson(`${gwUrl}/health`);
    assert.equal(gwHaltedHealth.status, 503, 'expected gateway /health 503 while primary lacks v2.0.0 support');

    await supervisor.stopNode('gateway');
    await supervisor.stopNode('val1');
    await supervisor.stopNode('val2');

    supervisor.spawnNode('bpB-0', [
      'run',
      '--role',
      'bp',
      '--datadir',
      path.join(workDir, 'bpB-0'),
      '--genesis',
      genesisJsonPath,
      '--ochain-config',
      cfgJsonPath,
      '--http-addr',
      '127.0.0.1',
      '--http-port',
      String(bpBPorts.rpc),
      '--p2p-addr',
      `127.0.0.1:${bpBPorts.p2p}`,
      '--bridge-url',
      bridgeInfoB.url,
      '--bft-key-hex',
      bpBKey.secret_hex,
      '--supported-version',
      'v1.0.0',
      '--supported-version',
      'v2.0.0',
      '--follower-peer',
      val1P2p,
      '--follower-peer',
      val2P2p,
      '--archive-peer',
      val1P2p,
    ]);
    await waitForHttpReady(`http://127.0.0.1:${bpBPorts.rpc}`, 20000, supervisor, 'bpB-0');

    spawnVal('val1', val1Ports, bridgeInfoVal1.url, ['v1.0.0', 'v2.0.0'], [
      '--enable-peasant',
      '--peasant-fee-recipient',
      PEASANT_FEE_RECIPIENT,
      '--bft-peer',
      bpBP2pUrl,
      '--archive-peer',
      bpBP2pUrl,
    ]);
    spawnVal('val2', val2Ports, bridgeInfoVal1.url, ['v1.0.0', 'v2.0.0'], [
      '--bft-peer',
      bpBP2pUrl,
      '--archive-peer',
      bpBP2pUrl,
    ]);
    await waitForHttpReady(val1Rpc, 20000, supervisor, 'val1');
    await waitForHttpReady(val2Rpc, 20000, supervisor, 'val2');

    await pollUntil(async () => {
      const [sb, s1, s2] = await Promise.all([
        mustRpc(`http://127.0.0.1:${bpBPorts.rpc}`, 'ochain_chainStatus', []),
        mustRpc(val1Rpc, 'ochain_chainStatus', []),
        mustRpc(val2Rpc, 'ochain_chainStatus', []),
      ]);
      return (
        sb.epoch >= 3 &&
        s1.epoch >= 3 &&
        s2.epoch >= 3 &&
        sb.finalized_height === s1.finalized_height &&
        s2.finalized_height === s1.finalized_height
      );
    }, 25000, 150, 'bpB-0, val1, val2 to catch up to epoch 3');

    const faucetNonceDeploy = parseInt(
      await mustRpc(val1Rpc, 'eth_getTransactionCount', [FAUCET_ADDR, 'latest']),
      16,
    );
    const deployTx = gameCrypto.signEip1559Tx({
      chainId: CHAIN_ID,
      nonce: faucetNonceDeploy,
      maxPriorityFeePerGas: 2_000_000_000n,
      maxFeePerGas: 4_000_000_000n,
      gasLimit: 2_500_000n,
      to: '',
      value: 0n,
      data: STEPPER_ARTIFACT.bytecode,
    }, FAUCET_PRIV);
    const deployHash = await mustRpc(val1Rpc, 'eth_sendRawTransaction', [deployTx.rawTxHex]);
    assert.equal(deployHash.toLowerCase(), deployTx.txHash.toLowerCase());
    const deployReceipt = await stabilizeUntil(async () => {
      const r = await mustRpc(val1Rpc, 'eth_getTransactionReceipt', [deployHash]);
      return r && r.status === '0x1' ? r : false;
    }, 35000, 'StepperGame contract deployment finalization');
    const gameContractAddr = deployReceipt.contractAddress;
    assert.match(gameContractAddr, /^0x[0-9a-f]{40}$/i);

    supervisor.spawnNode('gateway', [
      'gateway',
      '--listen-addr',
      `127.0.0.1:${gwPort}`,
      '--validator-rpc',
      val1Rpc,
      '--validator-rpc',
      val2Rpc,
      '--faucet-key-hex',
      FAUCET_PRIV,
      '--explorer-url',
      'http://127.0.0.1:4000',
      '--game-contract',
      gameContractAddr,
    ]);
    const gwRespawnHealth = await waitForGatewayReady(gwUrl, 20000, supervisor, 'gateway');
    assert.equal(gwRespawnHealth.gateway?.explorer_url, 'http://127.0.0.1:4000');
    assert.equal(gwRespawnHealth.gateway?.currency_symbol, 'OCH');
    assert.equal(gwRespawnHealth.gateway?.faucet_enabled, true);
    assert.equal(
      gwRespawnHealth.gateway?.game_contract?.toLowerCase(),
      gameContractAddr.toLowerCase(),
    );
    const gameJsRes = await httpJson(`${gwUrl}/game.js`);
    assert.equal(gameJsRes.status, 200);
    assert.match(gameJsRes.text, /signEip1559Tx/);

    const curSenderNonce = parseInt(await mustRpc(val1Rpc, 'eth_getTransactionCount', [SENDER_ADDR, 'latest']), 16);
    const v2HeightBefore = (await mustRpc(val1Rpc, 'ochain_chainStatus', [])).finalized_height;

    const v2Txs = [];
    for (let k = 0; k < 3; k++) {
      const signed = signTestTx({ nonce: curSenderNonce + k });
      await mustRpc(gwUrl, 'eth_sendRawTransaction', [signed.raw_tx_hex]);
      v2Txs.push(signed.tx_hash);
    }

    await stabilizeUntil(async () => {
      const [s1, s2] = await Promise.all([
        mustRpc(val1Rpc, 'ochain_chainStatus', []),
        mustRpc(val2Rpc, 'ochain_chainStatus', []),
      ]);
      if (s1.finalized_height <= v2HeightBefore || s1.finalized_hash !== s2.finalized_hash) return false;
      const receipt = await mustRpc(val1Rpc, 'eth_getTransactionReceipt', [v2Txs[2]]);
      return Boolean(receipt && receipt.status === '0x1');
    }, 45000, 'Scenario 5 BP-B v2.0.0 block finalization');

    const receiptV2 = await mustRpc(val1Rpc, 'eth_getTransactionReceipt', [v2Txs[2]]);
    const blockV2 = await mustRpc(val1Rpc, 'eth_getBlockByHash', [receiptV2.blockHash, false]);
    assert.equal(blockV2.extraData, '0x' + Buffer.from('v2.0.0').toString('hex'));

    const bpBFeeBal = BigInt(await mustRpc(val1Rpc, 'eth_getBalance', [BP_B_FEE_RECIPIENT, 'latest']));
    assert.ok(bpBFeeBal > 0n, 'expected BP-B fee recipient balance > 0');

    const runnerPriv = gameCrypto.generatePrivateKeyHex();
    const runnerAddr = gameCrypto.privateKeyToAddress(runnerPriv);
    const runnerFundRes = await httpJson(`${gwUrl}/faucet`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: runnerAddr }),
    });
    assert.equal(runnerFundRes.status, 200, runnerFundRes.text);
    await stabilizeUntil(async () => {
      const bal = BigInt(await mustRpc(gwUrl, 'eth_getBalance', [runnerAddr, 'latest']));
      return bal > 0n;
    }, 35000, 'runner wallet faucet funding');

    // Exercise the real deployed bytecode against a full, tied leaderboard.
    // The last player always passes 15 entries, regardless of the dice.
    const word = value => ethers.toBeHex(value, 32);
    const stateDiff = { [word(18)]: word(16) }; // topCount
    for (let i = 0; i < 16; i++) {
      const player = i === 15 ? runnerAddr : ethers.toBeHex(i + 1, 20);
      stateDiff[word(2 + i)] = word(BigInt(player)); // topPlayers[i]
      const slot = ethers.keccak256(ethers.concat([word(BigInt(player)), word(0)]));
      stateDiff[slot] = word(1n | (1n << 64n) | (1n << 128n) | (1n << 136n));
    }
    for (const data of [gameCrypto.encodeRollCall(), gameCrypto.encodeRollWithNameCall('Alice')]) {
      const result = await mustRpc(val1Rpc, 'eth_call', [
        { from: runnerAddr, to: gameContractAddr, gas: ethers.toQuantity(gameCrypto.ROLL_GAS_LIMIT), data },
        'latest', { [gameContractAddr]: { stateDiff } },
      ]);
      const [, newSteps] = ethers.AbiCoder.defaultAbiCoder().decode(['uint8','uint64','uint64','uint64'], result);
      assert.ok(newSteps > 1n);
    }

    const rollTx1 = gameCrypto.signEip1559Tx({
      chainId: CHAIN_ID,
      nonce: 0n,
      maxPriorityFeePerGas: 2_000_000_000n,
      maxFeePerGas: 4_000_000_000n,
      gasLimit: gameCrypto.ROLL_GAS_LIMIT,
      to: gameContractAddr,
      value: 0n,
      data: gameCrypto.encodeRollWithNameCall('Alice'),
    }, runnerPriv);
    const rollHash1 = await mustRpc(gwUrl, 'eth_sendRawTransaction', [rollTx1.rawTxHex]);

    const rollTx2 = gameCrypto.signEip1559Tx({
      chainId: CHAIN_ID,
      nonce: 1n,
      maxPriorityFeePerGas: 2_000_000_000n,
      maxFeePerGas: 4_000_000_000n,
      gasLimit: gameCrypto.ROLL_GAS_LIMIT,
      to: gameContractAddr,
      value: 0n,
      data: gameCrypto.encodeRollCall(),
    }, runnerPriv);
    const rollHash2 = await mustRpc(gwUrl, 'eth_sendRawTransaction', [rollTx2.rawTxHex]);

    const [rollRec1, rollRec2] = await stabilizeUntil(async () => {
      const [s1, s2, r1, r2] = await Promise.all([
        mustRpc(val1Rpc, 'ochain_chainStatus', []),
        mustRpc(val2Rpc, 'ochain_chainStatus', []),
        mustRpc(gwUrl, 'eth_getTransactionReceipt', [rollHash1]),
        mustRpc(gwUrl, 'eth_getTransactionReceipt', [rollHash2]),
      ]);
      if (!r1 || !r2 || r1.status !== '0x1' || r2.status !== '0x1') return false;
      const maxBlk = Math.max(parseInt(r1.blockNumber, 16), parseInt(r2.blockNumber, 16));
      return (
        s1.finalized_height >= maxBlk &&
        s1.finalized_height === s1.soft_height &&
        s2.finalized_height === s1.finalized_height &&
        s1.finalized_hash === s2.finalized_hash
      ) ? [r1, r2] : false;
    }, 35000, 'StepperGame roll transactions finalization');

    const executedRoll = await mustRpc(val1Rpc, 'eth_getTransactionByHash', [rollHash1]);
    assert.equal(executedRoll.from.toLowerCase(), runnerAddr.toLowerCase());
    assert.equal(BigInt(executedRoll.chainId), BigInt(CHAIN_ID));
    assert.equal(BigInt(executedRoll.nonce), 0n);
    assert.equal(executedRoll.input, gameCrypto.encodeRollWithNameCall('Alice'));
    const decoded1 = gameCrypto.decodeRolledLog(rollRec1.logs);
    const decoded2 = gameCrypto.decodeRolledLog(rollRec2.logs);
    assert.ok(decoded1 && decoded1.dice >= 1 && decoded1.dice <= 6);
    assert.ok(decoded2 && decoded2.dice >= 1 && decoded2.dice <= 6);
    assert.equal(decoded2.newSteps, decoded1.dice + decoded2.dice);
    assert.equal(decoded2.playerRolls, 2);

    const snapHex = await mustRpc(gwUrl, 'eth_call', [
      { to: gameContractAddr, data: gameCrypto.encodeGetSnapshotCall(runnerAddr) },
      'latest',
    ]);
    const snap = gameCrypto.decodeSnapshot(snapHex);
    assert.equal(snap.viewerSteps, decoded2.newSteps);
    assert.equal(snap.viewerRolls, 2);
    assert.equal(snap.viewerLastDice, decoded2.dice);
    assert.equal(snap.viewerName, 'Alice');
    assert.equal(snap.globalRecordSteps, decoded2.newSteps);
    assert.equal(snap.board.length, 1);
    assert.equal(snap.board[0].address.toLowerCase(), runnerAddr.toLowerCase());
    assert.equal(snap.board[0].name, 'Alice');
    assert.equal(snap.board[0].steps, decoded2.newSteps);

    console.log('[E2E] Scenario 6: temp_data Purge & Archive Catchup');
    await supervisor.stopNode('bpB-0');
    await network.witnessAndStabilize();

    const purgeRes = await valBridge2.request('purge_temp_data');
    assert.ok(purgeRes.purged > 0, `expected purged > 0, got ${purgeRes.purged}`);
    const bridgeInfoVal2 = await valBridge2.request('start_http', { mutationToken: bridgeMutationToken });

    const purgedEvents = await httpJson(
      `${bridgeInfoVal2.url}/events?chain_id=${CHAIN_ID}&gov_aa=${aa}&from_mci=-1&limit=500`,
    );
    assert.equal(purgedEvents.status, 200);
    const scanned = purgedEvents.json.batches;
    assert.ok(scanned.some(b => b.manifest.author_kind === 'peasant'), 'expected the finalized escape batch');
    assert.ok(scanned.some(b => b.manifest.author_kind !== 'peasant'), 'expected a BP batch');
    for (const bev of scanned) {
      if (bev.manifest.author_kind === 'peasant') {
        assert.equal(bev.blob_source, 'permanent');
        assert.ok(bev.blob_base64);
        continue;
      }
      assert.equal(bev.blob_source, 'missing', `expected blob_source=missing on purged unit ${bev.unit}`);
      assert.equal(bev.blob_base64, null);
      assert.equal(bev.manifest.archive_hint, undefined);
      assert.equal(bev.manifest.signer_pubkeys, undefined);
    }

    const expectedTip = await pollUntil(async () => {
      const [s1, s2] = await Promise.all([
        mustRpc(val1Rpc, 'ochain_chainStatus', []),
        mustRpc(val2Rpc, 'ochain_chainStatus', []),
      ]);
      return (
        s1.finalized_height === s1.soft_height &&
        s1.finalized_height === s2.finalized_height &&
        s1.finalized_hash === s2.finalized_hash
      ) ? s1 : false;
    }, 20000, 150, 'val1 and val2 synchronized finalized tip before val3 archive test');

    spawnVal('val3', val3Ports, bridgeInfoVal2.url, ['v1.0.0', 'v2.0.0'], [
      '--archive-peer',
      val1P2p,
    ]);
    await waitForHttpReady(val3Rpc, 20000, supervisor, 'val3');

    let lastS3 = null;
    await pollUntil(async () => {
      const s3 = await mustRpc(val3Rpc, 'ochain_chainStatus', []);
      lastS3 = s3;
      return (
        s3.finalized_height === expectedTip.finalized_height &&
        s3.finalized_hash === expectedTip.finalized_hash &&
        s3.finalized_state_root === expectedTip.finalized_state_root
      );
    }, 35000, 200, `Scenario 6 val3 archive-peer full catchup after temp_data purge (expected h=${expectedTip.finalized_height} hash=${expectedTip.finalized_hash})`).catch((err) => {
      throw new Error(`${err.message}; lastS3=${JSON.stringify(lastS3)}`);
    });

    console.log('[E2E] Abrupt validator stop immediately after archive replay');
    await supervisor.stopNode('val3', 'SIGKILL');
    spawnVal('val3', val3Ports, bridgeInfoVal2.url, ['v1.0.0', 'v2.0.0'], ['--archive-peer', val1P2p]);
    const recovered = await waitForHttpReady(val3Rpc, 20000, supervisor, 'val3');
    assert.equal(recovered.finalized_hash, expectedTip.finalized_hash);
    assert.equal(recovered.finalized_state_root, expectedTip.finalized_state_root);
    assert.equal(recovered.pending_forces, expectedTip.pending_forces);
    const engineFinal = await mustRpc(val3Rpc, 'eth_getBlockByNumber', ['finalized', false]);
    assert.equal(engineFinal.hash, recovered.finalized_hash);

    console.log('[E2E] Scenario 7: Cold Restart < 500ms');
    await supervisor.stopNode('val3', 'SIGTERM');
    spawnVal('val3', val3Ports, bridgeInfoVal2.url, ['v1.0.0', 'v2.0.0'], [
      '--archive-peer',
      val1P2p,
    ]);
    const val3Restarted = await waitForHttpReady(val3Rpc, 20000, supervisor, 'val3');
    assert.equal(val3Restarted.finalized_height, expectedTip.finalized_height);
    assert.equal(val3Restarted.finalized_hash, expectedTip.finalized_hash);
    assert.equal(val3Restarted.finalized_state_root, expectedTip.finalized_state_root);
    assert.ok(
      val3Restarted.recovery_ms < 500,
      `expected cold checkpoint recovery_ms < 500ms, got ${val3Restarted.recovery_ms}ms`,
    );
  } catch (err) {
    console.error('[E2E] TEST FAILED:', err && err.stack ? err.stack : err);
    for (const [name] of supervisor.handles) {
      const tail = supervisor.dumpLogs(name).split('\n').slice(-40).join('\n');
      if (tail) {
        console.error(`[E2E] --- tail ${name} ---\n${tail}`);
      }
    }
    throw err;
  } finally {
    await supervisor.stopAll().catch(() => {});
    if (network) {
      await network.stop().catch(() => {});
    }
    Nodes.ObyteHub.prototype.runChild = origRunChild;
    if (prevNodeConfig === undefined) delete process.env.NODE_CONFIG;
    else process.env.NODE_CONFIG = prevNodeConfig;
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
