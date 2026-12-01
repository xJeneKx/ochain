'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const gameCrypto = require('../../crates/ochain-node/src/game.js');
const ethers = require('../../crates/ochain-node/src/vendor/ethers-6.15.0.umd.min.js');

const ROOT_DIR = path.resolve(__dirname, '../..');
const BIN_PATH = path.join(ROOT_DIR, 'target/release/ochain-node');
const ARTIFACT_PATH = path.join(ROOT_DIR, 'contracts/stepper-game.json');
const GATEWAY_UI_PATH = path.join(ROOT_DIR, 'crates/ochain-node/src/gateway_ui.rs');
const GAME_JS_PATH = path.join(ROOT_DIR, 'crates/ochain-node/src/game.js');

test('StepperGame contract artifact is valid with expected selectors', () => {
  const artifact = JSON.parse(fs.readFileSync(ARTIFACT_PATH, 'utf8'));
  assert.equal(artifact.contractName, 'StepperGame');
  assert.match(artifact.bytecode, /^0x[0-9a-f]{200,}$/i);
  assert.match(artifact.deployedBytecode, /^0x[0-9a-f]{200,}$/i);
  assert.equal(artifact.selectors['roll()'], gameCrypto.selectors.roll);
  assert.equal(artifact.selectors['rollWithName(bytes32)'], gameCrypto.selectors.rollWithName);
  assert.equal(artifact.selectors['setName(bytes32)'], gameCrypto.selectors.setName);
  assert.equal(artifact.selectors['getSnapshot(address)'], gameCrypto.selectors.getSnapshot);
  assert.equal(
    artifact.selectors['event:Rolled(address,uint8,uint64,uint64,uint64)'],
    gameCrypto.selectors.rolledTopic,
  );
  const iface = new ethers.Interface(artifact.abi);
  for (const sig of ['roll()', 'rollWithName(bytes32)', 'setName(bytes32)', 'getSnapshot(address)']) {
    assert.equal(artifact.selectors[sig], iface.getFunction(sig).selector);
  }
  for (const sig of ['Rolled(address,uint8,uint64,uint64,uint64)', 'NameUpdated(address,bytes32)']) {
    assert.equal(artifact.selectors[`event:${sig}`], iface.getEvent(sig).topicHash);
  }
});

test('Keccak-256 and UTF-8 bytes32 helpers match standard vectors', () => {
  const emptyHash = gameCrypto.bytesToHex(gameCrypto.keccak256(new Uint8Array(0)));
  assert.equal(
    emptyHash,
    '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
  );

  const encoded = gameCrypto.encodeBytes32Name('Алиса #1');
  assert.match(encoded, /^0x[0-9a-f]{64}$/);
  assert.equal(gameCrypto.decodeBytes32Name(encoded), 'Алиса #1');
  assert.equal(gameCrypto.decodeBytes32Name('0x' + '0'.repeat(64)), '');

  const longName = 'Игрок_Очень_Длинное_Имя_Тест';
  const trunc = gameCrypto.decodeBytes32Name(gameCrypto.encodeBytes32Name(longName));
  assert.ok(trunc.length > 0 && !trunc.includes('\ufffd'));
});

test('bundled Ethereum signer matches addresses and raw EIP-1559 transaction fields', (t) => {
  const priv = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
  const expectedAddr = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';
  assert.equal(gameCrypto.privateKeyToAddress(priv), expectedAddr);

  const priv2 = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';
  const expectedAddr2 = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC';
  assert.equal(gameCrypto.privateKeyToAddress(priv2), expectedAddr2);

  const signed = gameCrypto.signEip1559Tx({
    chainId: 424242,
    nonce: 7,
    maxPriorityFeePerGas: 1_000_000_000n,
    maxFeePerGas: 2_500_000_000n,
    gasLimit: 185_000n,
    to: '0x4444444444444444444444444444444444444444',
    value: 0n,
    data: gameCrypto.encodeRollWithNameCall('Boss'),
  }, priv);

  assert.match(signed.rawTxHex, /^0x02[0-9a-f]+$/);
  assert.match(signed.txHash, /^0x[0-9a-f]{64}$/);
  assert.equal(
    gameCrypto.bytesToHex(gameCrypto.keccak256(gameCrypto.hexToBytes(signed.rawTxHex))),
    signed.txHash,
  );
  const decoded = ethers.Transaction.from(signed.rawTxHex);
  assert.equal(decoded.type, 2);
  assert.equal(decoded.from, expectedAddr);
  assert.equal(decoded.chainId, 424242n);
  assert.equal(decoded.nonce, 7);
  assert.equal(decoded.maxPriorityFeePerGas, 1_000_000_000n);
  assert.equal(decoded.maxFeePerGas, 2_500_000_000n);
  assert.equal(decoded.gasLimit, 185_000n);
  assert.equal(decoded.to, '0x4444444444444444444444444444444444444444');
  assert.equal(decoded.value, 0n);
  assert.equal(decoded.data, gameCrypto.encodeRollWithNameCall('Boss'));
  assert.deepEqual(decoded.accessList, []);
  assert.equal(decoded.hash, signed.txHash);

  if (fs.existsSync(BIN_PATH)) {
    const cli = JSON.parse(
      execFileSync(
        BIN_PATH,
        [
          'sign-test-tx',
          '--private-key-hex',
          priv,
          '--chain-id',
          '424242',
          '--nonce',
          '7',
          '--to',
          '0x4444444444444444444444444444444444444444',
          '--value-wei',
          '0',
          '--gas-limit',
          '185000',
          '--max-fee-wei',
          '2500000000',
          '--max-priority-fee-wei',
          '1000000000',
          '--data-hex',
          gameCrypto.encodeRollWithNameCall('Boss'),
        ],
        { encoding: 'utf8' },
      ).trim(),
    );
    assert.equal(cli.sender.toLowerCase(), expectedAddr.toLowerCase());
  } else {
    t.diagnostic('Release binary not present yet; skipped CLI cross-check');
  }
});

test('offline browser bundle exposes the same signer under strict external-script loading', () => {
  const source = [
    'crates/ochain-node/src/vendor/ethers-6.15.0.umd.min.js',
    'crates/ochain-node/src/game-contract.js',
    'crates/ochain-node/src/game.js',
  ].map(file => fs.readFileSync(path.join(ROOT_DIR, file), 'utf8')).join('\n');
  const context = { TextEncoder, TextDecoder, Uint8Array, crypto: globalThis.crypto };
  context.window = context;
  context.globalThis = context;
  vm.runInNewContext(source, context, { timeout: 10000 });
  assert.equal(context.ethers.version, '6.15.0');
  assert.equal(context.__OCHAIN_GAME_CRYPTO__.selectors.roll, gameCrypto.selectors.roll);
  assert.equal(
    context.__OCHAIN_GAME_CRYPTO__.privateKeyToAddress('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'),
    '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266',
  );
  assert.match(source, /ochain-demo-wallet-\$\{cid\}/);
});

test('decodeRolledLog and decodeSnapshot decode ABI words properly', () => {
  const playerTopic = '0x' + 'f39fd6e51aad88f6f4ce6ab8827279cfffb92266'.padStart(64, '0');
  const w = (val) => BigInt(val).toString(16).padStart(64, '0');
  const log = {
    topics: [gameCrypto.selectors.rolledTopic, playerTopic],
    data: '0x' + w(6) + w(42) + w(9) + w(100),
  };
  assert.deepEqual(gameCrypto.decodeRolledLog([log]), {
    dice: 6,
    newSteps: 42,
    playerRolls: 9,
    recordSteps: 100,
  });

  const words = new Array(91).fill('0'.repeat(64));
  const aliceAddrWord = '1111111111111111111111111111111111111111'.padStart(64, '0');
  const aliceNameWord = gameCrypto.encodeBytes32Name('Alice').slice(2);
  words[0] = w(42);
  words[1] = w(9);
  words[2] = w(6);
  words[3] = aliceNameWord;
  words[4] = w(100);
  words[5] = aliceAddrWord;
  words[6] = aliceNameWord;
  words[7] = w(3);
  words[8] = w(25);
  words[9] = w(110);
  words[10] = w(1);
  words[11] = aliceAddrWord;
  words[27] = w(100);
  words[43] = w(20);
  words[59] = w(5);
  words[75] = aliceNameWord;

  const snap = gameCrypto.decodeSnapshot('0x' + words.join(''));
  assert.equal(snap.viewerSteps, 42);
  assert.equal(snap.viewerRolls, 9);
  assert.equal(snap.viewerLastDice, 6);
  assert.equal(snap.viewerName, 'Alice');
  assert.equal(snap.globalRecordSteps, 100);
  assert.equal(snap.totalPlayersCount, 3);
  assert.equal(snap.globalTotalRolls, 25);
  assert.equal(snap.globalTotalSteps, 110);
  assert.equal(snap.board.length, 1);
  assert.equal(snap.board[0].steps, 100);
  assert.equal(snap.board[0].name, 'Alice');
});

test('Gateway UI HTML and client scripts strictly satisfy CSP without inline styles or images', () => {
  const uiSrc = fs.readFileSync(GATEWAY_UI_PATH, 'utf8');
  const gameJs = fs.readFileSync(GAME_JS_PATH, 'utf8');
  assert.ok(!uiSrc.includes('.style.'), 'gateway_ui.rs must not mutate element.style under strict CSP');
  assert.ok(!gameJs.includes('.style.'), 'game.js must not mutate element.style under strict CSP');
  assert.ok(!gameJs.includes("setAttribute('style'"), 'game.js must not set style attributes under strict CSP');
  assert.ok(!uiSrc.includes('<img'), 'gateway_ui.rs must not emit <img> tags (blocked by img-src none)');
  assert.ok(!uiSrc.includes('Last die'), 'gateway_ui.rs must use "Last roll" wording instead of "Last die"');
  assert.ok(!gameJs.includes('Last die'), 'game.js must use "Last roll" wording instead of "Last die"');
  assert.ok(uiSrc.includes('button:hover:where('), 'base button hover must use :where() so tab/button variants keep specificity');
  assert.ok(!gameJs.includes('—') && !gameJs.includes('–'), 'avoid em-dashes and spaced en-dashes in UI copy');
});

test('runner wallet preserves legacy keys and refuses inaccessible or damaged storage', () => {
  const privHex = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
  const address = gameCrypto.privateKeyToAddress(privHex);
  for (const record of [{ privHex, address, name: 'Alice' }, { privHex, name: 'Alice' }]) {
    const raw = JSON.stringify(record);
    const wallet = gameCrypto.loadOrCreateWallet(424242, {
      getItem() { return raw; }, setItem() { assert.fail('legacy wallet must not be rewritten'); },
    });
    assert.equal(wallet.address, address);
    assert.equal(wallet.privHex, privHex);
    assert.equal(wallet.savedName, 'Alice');
  }
  for (const raw of ['', '{broken', 'null', '{}', JSON.stringify({ privHex: '0x' + '00'.repeat(32) }),
    JSON.stringify({ privHex, address: '0x' + '11'.repeat(20) })]) {
    assert.throws(() => gameCrypto.loadOrCreateWallet(424242, {
      getItem() { return raw; }, setItem() { assert.fail('damaged wallet must not be overwritten'); },
    }), /saved runner wallet is damaged/);
  }
  assert.throws(() => gameCrypto.loadOrCreateWallet(424242, {
    getItem() { throw new Error('SecurityError'); }, setItem() { assert.fail('unread wallet must not be overwritten'); },
  }), /Cannot read/);
  assert.throws(() => gameCrypto.loadOrCreateWallet(424242, {
    getItem() { return null; }, setItem() { throw new Error('QuotaExceededError'); },
  }), /Cannot save/);
  assert.throws(() => gameCrypto.loadOrCreateWallet(424242, {
    getItem() { return null; }, setItem() {},
  }), /Cannot save/);
  let saved = null;
  const storage = { getItem() { return saved; }, setItem(key, value) { saved = value; } };
  const created = gameCrypto.loadOrCreateWallet(424242, storage);
  assert.equal(created.address, JSON.parse(saved).address);
  assert.deepEqual(gameCrypto.loadOrCreateWallet(424242, storage), created);
});

test('runner wallet creation uses an exclusive lock and keeps existing wallets usable without Web Locks', async () => {
  let stored = null;
  let writes = 0;
  const storage = {
    getItem() { return stored; },
    setItem(_key, value) { writes++; stored = value; },
  };
  let tail = Promise.resolve();
  const locks = { request(name, options, callback) {
    assert.equal(name, 'ochain-demo-wallet-424242');
    assert.equal(options.mode, 'exclusive');
    const result = tail.then(callback);
    tail = result.then(() => {}, () => {});
    return result;
  } };
  const [a, b] = await Promise.all([
    gameCrypto.loadOrCreateWalletLocked(424242, storage, locks),
    gameCrypto.loadOrCreateWalletLocked(424242, storage, locks),
  ]);
  assert.equal(a.address, b.address);
  assert.equal(writes, 1);
  assert.equal((await gameCrypto.loadOrCreateWalletLocked(424242, storage, null)).address, a.address);
  stored = null;
  await assert.rejects(() => gameCrypto.loadOrCreateWalletLocked(424242, storage, null), /Cannot safely create/);
  assert.equal(writes, 1);
});

test('decodeRolledLog filters events by game contract address when provided', () => {
  const w = (val) => BigInt(val).toString(16).padStart(64, '0');
  const legitimate = '0x2222222222222222222222222222222222222222';
  const spoof = '0x9999999999999999999999999999999999999999';
  const spoofLog = {
    address: spoof,
    topics: [gameCrypto.selectors.rolledTopic],
    data: '0x' + w(6) + w(999) + w(1) + w(999),
  };
  const realLog = {
    address: legitimate.toUpperCase().replace('0X', '0x'),
    topics: [gameCrypto.selectors.rolledTopic],
    data: '0x' + w(3) + w(15) + w(2) + w(50),
  };
  assert.equal(gameCrypto.decodeRolledLog([spoofLog], legitimate), null);
  assert.deepEqual(gameCrypto.decodeRolledLog([spoofLog, realLog], legitimate), {
    dice: 3,
    newSteps: 15,
    playerRolls: 2,
    recordSteps: 50,
  });
});

test('roll fee ceiling, ethers.Interface uint64 precision, and exported helper surface', () => {
  assert.equal(Object.hasOwn(gameCrypto, 'encodeSetNameCall'), false);
  assert.equal(typeof gameCrypto.selectors.setName, 'string');
  assert.equal(gameCrypto.MAX_ROLL_FEE_PER_GAS_WEI, 50_000_000_000n);
  assert.deepEqual(gameCrypto.computeRollFeeEnvelope(1_000_000_000n), {
    maxPriorityFeePerGas: 1_000_000_000n,
    maxFeePerGas: 3_000_000_000n,
  });
  assert.throws(
    () => gameCrypto.computeRollFeeEnvelope(50_000_000_000n),
    /Network gas fee is temporarily too high/
  );

  // Values above Number.MAX_SAFE_INTEGER (2^53 - 1) preserve exact BigInt precision via ethers.Interface.
  const hugeUint64 = (1n << 60n) + 777n;
  const w = (val) => BigInt(val).toString(16).padStart(64, '0');
  const words = new Array(91).fill('0'.repeat(64));
  words[0] = w(hugeUint64);
  const snap = gameCrypto.decodeSnapshot('0x' + words.join(''));
  assert.equal(snap.viewerSteps, hugeUint64);
});

test('decodeBytes32Name strips C1 control chars and Unicode BiDi format characters', () => {
  const toBytes32 = (str) => {
    const raw = Buffer.from(str, 'utf8');
    assert.ok(raw.length <= 32, 'test fixture must fit in bytes32');
    const padded = Buffer.alloc(32);
    raw.copy(padded);
    return '0x' + padded.toString('hex');
  };
  assert.equal(gameCrypto.decodeBytes32Name(toBytes32('Al\u0080\u0085\u009fice')), 'Alice');
  assert.equal(gameCrypto.decodeBytes32Name(toBytes32('Bo\u202e\u202a\u2066\u2069\u200e\u200fb1')), 'Bob1');
});

test('runWithCrossTabLock serializes tasks via localStorage lease fallback when Web Locks unavailable', async () => {
  const store = new Map();
  const storage = {
    getItem(k) { return store.has(k) ? store.get(k) : null; },
    setItem(k, v) { store.set(k, String(v)); },
    removeItem(k) { store.delete(k); },
  };
  let active = 0;
  let maxActive = 0;
  const order = [];
  const task = (id) => gameCrypto.runWithCrossTabLock(
    'ochain-demo-roll-424242',
    async () => {
      active += 1;
      maxActive = Math.max(maxActive, active);
      order.push(`start-${id}`);
      await new Promise((r) => setTimeout(r, 35));
      order.push(`end-${id}`);
      active -= 1;
      return id;
    },
    { locks: null, storage, leaseMs: 5000, waitTimeoutMs: 2000, verifyDelayMs: 5, pollIntervalMs: 10 },
  );

  const [r1, r2] = await Promise.all([task(1), task(2)]);
  assert.deepEqual([r1, r2], [1, 2]);
  assert.equal(maxActive, 1, 'tasks must execute mutually exclusively');
  assert.equal(store.size, 0, 'lease key must be cleaned up after completion');
  assert.ok(
    (order[0] === 'start-1' && order[1] === 'end-1' && order[2] === 'start-2' && order[3] === 'end-2')
      || (order[0] === 'start-2' && order[1] === 'end-2' && order[2] === 'start-1' && order[3] === 'end-1'),
    `unexpected execution order: ${order.join(', ')}`,
  );

  // Expired stale lease is reclaimed cleanly.
  storage.setItem('ochain-demo-roll-424242-lease', JSON.stringify({ owner: 'dead-tab', expiresAt: Date.now() - 1000 }));
  const reclaimed = await gameCrypto.runWithCrossTabLock(
    'ochain-demo-roll-424242',
    async () => 'ok',
    { locks: null, storage, leaseMs: 5000, waitTimeoutMs: 1000, verifyDelayMs: 5, pollIntervalMs: 10 },
  );
  assert.equal(reclaimed, 'ok');
  assert.equal(store.size, 0);
});

test('URL sanitization, nonce query discipline, soft-revert UI, and faucet hint', () => {
  assert.equal(gameCrypto.sanitizeHttpOrigin('https://explorer.example.com///'), 'https://explorer.example.com');
  assert.equal(gameCrypto.sanitizeHttpOrigin('http://127.0.0.1:4000'), 'http://127.0.0.1:4000');
  assert.equal(gameCrypto.sanitizeHttpOrigin('javascript:alert(1)'), '');
  assert.equal(gameCrypto.sanitizeHttpOrigin('data:text/html,hi'), '');
  assert.equal(gameCrypto.sanitizeHttpOrigin('https://ok.example/\r\nX-Inject: 1'), '');

  const gameJs = fs.readFileSync(GAME_JS_PATH, 'utf8');
  assert.ok(!gameJs.includes('cachedNonce !== null && !globalScope.navigator?.locks'), 'inverted cachedNonce branch must be removed');
  assert.ok(gameJs.includes("submittedHash.toLowerCase() !== signed.txHash.toLowerCase()"), 'must verify submittedHash against signed.txHash');
  assert.ok(gameJs.includes("msg.includes('nonce') || msg.includes('replacement')"), 'replacement error must re-query pending nonce');
  assert.match(gameJs, /runWithRollLock\(chainId,\s*async\s*\(\)\s*=>\s*\{\s*await ensureFunded\(\)/, 'ensureFunded must run inside runWithRollLock');

  const uiSrc = fs.readFileSync(GATEWAY_UI_PATH, 'utf8');
  assert.ok(uiSrc.includes('OCHAIN_FAUCET_KEY_HEX'), 'disabled faucet hint must reference OCHAIN_FAUCET_KEY_HEX');
  assert.ok(uiSrc.includes('--faucet-key-file'), 'disabled faucet hint must reference --faucet-key-file');
  assert.ok(!uiSrc.includes('--faucet-key-hex'), 'disabled faucet hint must not advertise --faucet-key-hex');
  assert.ok(uiSrc.includes('Preliminary execution failed. Waiting for finality.'), 'TX_APP_JS must flag soft-reverted receipts immediately');
});

test('replacement transaction underpriced bumps fees when pending nonce is unchanged, and keeps fees when nonce advances', async () => {
  const privHex = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
  const wallet = { privHex, address: gameCrypto.privateKeyToAddress(privHex) };
  const to = '0x4444444444444444444444444444444444444444';
  const data = gameCrypto.encodeRollCall();

  // Case 1: pending nonce stays 7 on 'replacement transaction underpriced' -> MUST bump BOTH fees by >=25%.
  const sentSameNonce = [];
  let nonceReads1 = 0;
  const res1 = await gameCrypto.submitSignedTxWithRetry({
    chainId: 424242,
    wallet,
    to,
    data,
    gasPriceWei: 1_000_000_000n,
    rpcSingle: async (method, params) => {
      if (method === 'eth_getTransactionCount') {
        nonceReads1 += 1;
        return '0x7';
      }
      if (method === 'eth_gasPrice') return '0x3b9aca00';
      if (method === 'eth_sendRawTransaction') {
        const tx = ethers.Transaction.from(params[0]);
        sentSameNonce.push(tx);
        if (sentSameNonce.length === 1) {
          throw new Error('replacement transaction underpriced');
        }
        return tx.hash;
      }
      throw new Error(`unexpected method: ${method}`);
    },
  });
  assert.equal(nonceReads1, 2);
  assert.equal(sentSameNonce.length, 2);
  assert.equal(sentSameNonce[0].nonce, 7);
  assert.equal(sentSameNonce[1].nonce, 7);
  assert.ok(
    sentSameNonce[1].maxPriorityFeePerGas >= (sentSameNonce[0].maxPriorityFeePerGas * 125n) / 100n + 1n,
    'priority fee must be bumped by >=25%',
  );
  assert.ok(
    sentSameNonce[1].maxFeePerGas >= (sentSameNonce[0].maxFeePerGas * 125n) / 100n + 1n,
    'maxFeePerGas must be bumped by >=25%',
  );
  assert.equal(res1.submittedHash, sentSameNonce[1].hash);

  // Case 2: pending nonce advances 7 -> 8 on 'replacement transaction underpriced' -> keep fees unchanged.
  const sentNewNonce = [];
  let nonceReads2 = 0;
  const res2 = await gameCrypto.submitSignedTxWithRetry({
    chainId: 424242,
    wallet,
    to,
    data,
    gasPriceWei: 1_000_000_000n,
    rpcSingle: async (method, params) => {
      if (method === 'eth_getTransactionCount') {
        nonceReads2 += 1;
        return nonceReads2 === 1 ? '0x7' : '0x8';
      }
      if (method === 'eth_sendRawTransaction') {
        const tx = ethers.Transaction.from(params[0]);
        sentNewNonce.push(tx);
        if (sentNewNonce.length === 1) {
          throw new Error('replacement transaction underpriced');
        }
        return tx.hash;
      }
      throw new Error(`unexpected method: ${method}`);
    },
  });
  assert.equal(sentNewNonce.length, 2);
  assert.equal(sentNewNonce[0].nonce, 7);
  assert.equal(sentNewNonce[1].nonce, 8);
  assert.equal(sentNewNonce[1].maxPriorityFeePerGas, sentNewNonce[0].maxPriorityFeePerGas);
  assert.equal(sentNewNonce[1].maxFeePerGas, sentNewNonce[0].maxFeePerGas);
  assert.equal(res2.submittedHash, sentNewNonce[1].hash);
});

test('cross-tab lease default TTL is 10s (< 20s wait timeout) and pagehide releases lease without leaking listeners', async () => {
  const gameJs = fs.readFileSync(GAME_JS_PATH, 'utf8');
  assert.match(gameJs, /leaseMs\s*=\s*10_000/, 'default leaseMs must be 10_000 (< 20_000 waitTimeoutMs)');
  assert.match(gameJs, /waitTimeoutMs\s*=\s*20_000/, 'default waitTimeoutMs must remain 20_000');

  const store = new Map();
  const storage = {
    getItem(k) { return store.has(k) ? store.get(k) : null; },
    setItem(k, v) { store.set(k, String(v)); },
    removeItem(k) { store.delete(k); },
  };
  const listeners = new Map();
  const fakeWindow = {
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    dispatchEvent(type) {
      for (const fn of [...(listeners.get(type) || [])]) fn();
    },
  };

  let leaseDurationObserved = 0;
  let leaseRemovedOnPageHide = false;
  await gameCrypto.runWithCrossTabLock(
    'ochain-demo-roll-424242',
    async () => {
      const raw = JSON.parse(storage.getItem('ochain-demo-roll-424242-lease'));
      leaseDurationObserved = raw.expiresAt - Date.now();
      assert.equal(listeners.get('pagehide')?.size, 1, 'pagehide listener must be registered while lock held');
      fakeWindow.dispatchEvent('pagehide');
      leaseRemovedOnPageHide = storage.getItem('ochain-demo-roll-424242-lease') === null;
    },
    { locks: null, storage, eventTarget: fakeWindow, verifyDelayMs: 5, pollIntervalMs: 10 },
  );
  assert.ok(
    leaseDurationObserved > 5000 && leaseDurationObserved <= 10_100,
    `expected default ~10s lease TTL, got ${leaseDurationObserved}ms`,
  );
  assert.equal(leaseRemovedOnPageHide, true, 'pagehide must release owned lease immediately');
  assert.equal(listeners.get('pagehide')?.size, 0, 'pagehide listener must be removed in finally');

  // Orphaned lease with remaining TTL < waitTimeoutMs is reclaimed on the very first attempt.
  storage.setItem('ochain-demo-roll-424242-lease', JSON.stringify({ owner: 'crashed-tab', expiresAt: Date.now() + 60 }));
  const reclaimed = await gameCrypto.runWithCrossTabLock(
    'ochain-demo-roll-424242',
    async () => 'reclaimed',
    { locks: null, storage, eventTarget: fakeWindow, leaseMs: 100, waitTimeoutMs: 500, verifyDelayMs: 5, pollIntervalMs: 15 },
  );
  assert.equal(reclaimed, 'reclaimed');
  assert.equal(store.size, 0);
});
