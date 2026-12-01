'use strict';

// From a clean checkout: npm install; scripts/cargo.sh build -p ochain-node;
// npm run test:browser. Playwright Chromium or a system Chrome must be installed.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { chromium } = require('playwright-core');
const ethers = require('../../crates/ochain-node/src/vendor/ethers-6.15.0.umd.min.js');

const ROOT = path.resolve(__dirname, '../..');
const GATEWAY_BIN = process.env.OCHAIN_GATEWAY_BIN || path.join(ROOT, 'target/debug/ochain-node');
const CHROME_BIN = process.env.OCHAIN_CHROME_BIN || [
  chromium.executablePath(),
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
].find(candidate => fs.existsSync(candidate));
const CONTRACT = '0x4444444444444444444444444444444444444444';
const PRIVATE_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const SENDER = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';
const BLOCK_HASH = '0x' + 'ab'.repeat(32);
const UNIT = Buffer.alloc(32, 7).toString('base64');
const word = value => BigInt(value).toString(16).padStart(64, '0');

async function freePort() {
  const server = net.createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}

async function waitForGateway(url, child) {
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw new Error(`gateway exited with ${child.exitCode}`);
    try {
      const response = await fetch(`${url}/health`, { signal: AbortSignal.timeout(500) });
      if (response.ok) return;
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error('gateway did not start within 10 seconds');
}

function snapshot(rolled) {
  const words = new Array(91).fill('0'.repeat(64));
  if (rolled) {
    words[0] = word(6);
    words[1] = word(1);
    words[2] = word(6);
    words[4] = word(6);
    words[5] = SENDER.slice(2).toLowerCase().padStart(64, '0');
    words[7] = word(1);
    words[8] = word(1);
    words[9] = word(6);
    words[10] = word(1);
    words[11] = words[5];
    words[27] = word(6);
    words[43] = word(1);
    words[59] = word(6);
  }
  return '0x' + words.join('');
}

test('actual gateway CSP permits offline roll, receipt, and Obyte finality in Chromium', { timeout: 45000 }, async () => {
  assert.ok(fs.existsSync(GATEWAY_BIN), `build ${GATEWAY_BIN} first`);
  assert.ok(CHROME_BIN && fs.existsSync(CHROME_BIN),
    'Chromium executable missing; install Playwright Chromium or set OCHAIN_CHROME_BIN');
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'ochain-game-browser-'));
  let submitted = null;
  let rawTx = null;
  let gateway;
  let context;
  let gatewayLog = '';
  const status = {
    role: 'validator', chain_id: 424242, epoch: 1, view: 0,
    soft_height: 11, soft_hash: BLOCK_HASH,
    finalized_height: 11, finalized_hash: BLOCK_HASH,
    finalized_state_root: '0x' + '01'.repeat(32),
    last_processed_mci: 10, active_bp: 'TEST',
    fee_recipient: '0x1111111111111111111111111111111111111111',
    active_version: 'v1.0.0', version_supported: true, pending_forces: 0,
    recovery_ms: 1, obyte_now_ts: 1000, last_valid_bp_obyte_ts: 1000,
  };
  const stub = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    let payload;
    try { payload = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
    catch { res.writeHead(400).end(); return; }
    const answer = call => {
      let result = null;
      switch (call.method) {
        case 'ochain_chainStatus': result = status; break;
        case 'eth_chainId': result = '0x67932'; break;
        case 'eth_blockNumber': result = '0xb'; break;
        case 'eth_getBalance': result = '0x16345785d8a0000'; break;
        case 'eth_getTransactionCount': result = submitted ? '0x1' : '0x0'; break;
        case 'eth_gasPrice': result = '0x3b9aca00'; break;
        case 'eth_getCode': result = '0x6080'; break;
        case 'eth_getBlockByNumber': result = { number: '0xb', hash: BLOCK_HASH }; break;
        case 'eth_call': result = snapshot(Boolean(submitted)); break;
        case 'eth_sendRawTransaction': {
          rawTx = ethers.Transaction.from(call.params[0]);
          submitted = rawTx.hash;
          result = submitted;
          break;
        }
        case 'eth_getTransactionReceipt':
          if (submitted && String(call.params[0]).toLowerCase() === submitted.toLowerCase()) {
            result = {
              transactionHash: submitted, status: '0x1', blockNumber: '0xb', blockHash: BLOCK_HASH,
              logs: [{
                address: CONTRACT,
                topics: ['0x368136905b5907b5deac85de493da9002f4e4ef470474c9aedce1107f3bcf132'],
                data: '0x' + word(6) + word(6) + word(1) + word(6),
              }],
            };
          }
          break;
        case 'ochain_blockUnit': result = UNIT; break;
        default: result = null;
      }
      return { jsonrpc: '2.0', id: call.id, result };
    };
    const reply = Array.isArray(payload) ? payload.map(answer) : answer(payload);
    const body = JSON.stringify(reply);
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
    res.end(body);
  });
  await new Promise(resolve => stub.listen(0, '127.0.0.1', resolve));
  try {
    const gatewayPort = await freePort();
    const base = `http://127.0.0.1:${gatewayPort}`;
    gateway = spawn(GATEWAY_BIN, [
      'gateway', '--listen-addr', `127.0.0.1:${gatewayPort}`,
      '--validator-rpc', `http://127.0.0.1:${stub.address().port}`,
      '--game-contract', CONTRACT,
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    gateway.stderr.on('data', chunk => { gatewayLog += chunk.toString(); });
    await waitForGateway(base, gateway);

    const expectedGameJs = [
      'crates/ochain-node/src/vendor/ethers-6.15.0.umd.min.js',
      'crates/ochain-node/src/game-contract.js',
      'crates/ochain-node/src/game.js',
    ].map(file => fs.readFileSync(path.join(ROOT, file), 'utf8')).join('\n');
    const servedGameJs = await fetch(`${base}/game.js`).then(r => r.text());
    assert.equal(servedGameJs, expectedGameJs, 'gateway binary must embed current game assets');
    assert.equal(servedGameJs.includes('.style.'), false);
    assert.equal(servedGameJs.includes("setAttribute('style'"), false);

    context = await chromium.launchPersistentContext(profile, {
      executablePath: CHROME_BIN, headless: true,
      args: ['--no-sandbox', '--disable-background-networking'],
    });
    await context.addInitScript(({ key, address }) => {
      localStorage.setItem('ochain-demo-wallet-424242', JSON.stringify({ privHex: key, address, name: '' }));
    }, { key: PRIVATE_KEY, address: SENDER });
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => {
      if (message.type() === 'error') errors.push(message.text());
    });
    const rootResponse = await page.goto(`${base}/#demo`, { waitUntil: 'domcontentloaded' });
    const csp = rootResponse.headers()['content-security-policy'];
    assert.match(csp, /script-src 'self'/);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    await page.waitForFunction(address => document.querySelector('#runner-address')?.textContent === address, SENDER);
    await page.locator('#roll-btn').click();
    await page.waitForFunction(() => document.querySelector('#roll-sub')?.textContent?.includes('Finalized on Obyte'), null, { timeout: 12000 });
    assert.equal(await page.locator('#game-tx-hash').textContent(), submitted);
    assert.equal(await page.locator('#roll-result').textContent(), 'Rolled 6');
    assert.equal(await page.locator('#player-steps').textContent(), '6');
    assert.equal(await page.locator('#game-obyte-explorer').isVisible(), true);
    assert.equal(rawTx.from, SENDER);
    assert.equal(rawTx.chainId, 424242n);
    assert.equal(rawTx.gasLimit, require('../../crates/ochain-node/src/game.js').ROLL_GAS_LIMIT);
    assert.equal(rawTx.to, CONTRACT);
    assert.ok(rawTx.data.startsWith('0xcd5e3c5d'));
    assert.deepEqual(errors.filter(error => /Content Security Policy|Refused to|Uncaught|TypeError/.test(error)), []);
  } finally {
    if (context) await context.close();
    if (gateway && gateway.exitCode === null && gateway.signalCode === null) {
      await new Promise(resolve => {
        gateway.once('exit', resolve);
        gateway.kill('SIGTERM');
      });
    }
    await new Promise(resolve => stub.close(resolve));
    fs.rmSync(profile, { recursive: true, force: true });
    if (gateway?.exitCode && gateway.exitCode !== 0) process.stderr.write(gatewayLog);
  }
});

test('runner wallet storage failures and concurrent tabs preserve one saved address in Chromium', { timeout: 60000 }, async () => {
  assert.ok(CHROME_BIN, 'Chromium executable required');
  const bundle = [
    'crates/ochain-node/src/vendor/ethers-6.15.0.umd.min.js',
    'crates/ochain-node/src/game-contract.js',
    'crates/ochain-node/src/game.js',
  ].map(file => fs.readFileSync(path.join(ROOT, file), 'utf8')).join('\n');
  // Load actual client assets independently of the Rust build; only RPC and markup are fixtures.
  const html = `<!doctype html><div id="app" data-config='{"game_contract":"${CONTRACT}"}'>
    <div id="gateway-tablist"><button id="demo-tab" role="tab">Demo</button></div>
    <section id="demo-panel" class="tab-panel"><span id="runner-address"></span>
    <span id="game-status"></span></section></div><script src="/game.js"></script>`;
  let healthGate = null;
  const server = http.createServer(async (req, res) => {
    if (req.url === '/game.js') {
      res.writeHead(200, { 'content-type': 'text/javascript' }).end(bundle);
    } else if (req.url === '/health') {
      if (healthGate) await healthGate();
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ status: { chain_id: 424242 } }));
    } else if (req.url === '/rpc') {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const calls = JSON.parse(Buffer.concat(chunks));
      const reply = call => ({ jsonrpc: '2.0', id: call.id, result: call.method === 'eth_call' ? '0x' : '0x0' });
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(Array.isArray(calls) ? calls.map(reply) : reply(calls)));
    } else {
      res.writeHead(200, { 'content-type': 'text/html', 'content-security-policy': "default-src 'self'; script-src 'self'" }).end(html);
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  let browser;
  const legacy = JSON.stringify({ privHex: PRIVATE_KEY, address: SENDER, name: 'Legacy' });
  const scenarios = [
    { name: 'legacy', raw: legacy },
    { name: 'legacy-without-address', raw: JSON.stringify({ privHex: PRIVATE_KEY, name: 'Legacy' }) },
    { name: 'empty', raw: null },
    { name: 'damaged-json', raw: '{broken', error: 'damaged' },
    { name: 'wrong-address', raw: JSON.stringify({ privHex: PRIVATE_KEY, address: CONTRACT }), error: 'damaged' },
    { name: 'read-denied', raw: legacy, error: 'Cannot read' },
    { name: 'write-denied', raw: null, error: 'Cannot save' },
    { name: 'write-not-retained', raw: null, error: 'Cannot save' },
  ];
  try {
    browser = await chromium.launch({ executablePath: CHROME_BIN, headless: true });
    for (const scenario of scenarios) {
      const context = await browser.newContext();
      try {
        await context.addInitScript(scenario => {
          const key = 'ochain-demo-wallet-424242';
          const read = Storage.prototype.getItem;
          const write = Storage.prototype.setItem;
          if (!sessionStorage.getItem('seeded')) {
            if (scenario.raw !== null) write.call(localStorage, key, scenario.raw);
            sessionStorage.setItem('seeded', '1');
          }
          window.inspectWallet = () => read.call(localStorage, key);
          window.walletWrites = 0;
          Storage.prototype.getItem = function (name) {
            if (this === localStorage && name === key && scenario.name === 'read-denied') throw new DOMException('denied', 'SecurityError');
            return read.call(this, name);
          };
          Storage.prototype.setItem = function (name, value) {
            if (this === localStorage && name === key) {
              window.walletWrites++;
              if (scenario.name === 'write-denied') throw new DOMException('full', 'QuotaExceededError');
              if (scenario.name === 'write-not-retained') return;
              if (document.querySelector('#runner-address')?.textContent) throw new Error('Address displayed before persistence');
            }
            return write.call(this, name, value);
          };
        }, scenario);
        const page = await context.newPage();
        const errors = [];
        page.on('pageerror', error => errors.push(error.message));
        await page.goto(`http://127.0.0.1:${server.address().port}/#demo`);
        let original = null;
        for (let open = 0; open < 2; open++) {
          if (open) await page.reload();
          if (scenario.error) {
            await page.waitForFunction(error => document.querySelector('#game-status')?.textContent.includes(error), scenario.error);
            assert.equal(await page.locator('#runner-address').textContent(), '', scenario.name);
            assert.equal(await page.evaluate(() => window.inspectWallet()), scenario.raw, scenario.name);
            if (!scenario.name.startsWith('write-')) assert.equal(await page.evaluate(() => window.walletWrites), 0);
          } else {
            await page.waitForFunction(() => /^0x[0-9a-f]{40}$/i.test(document.querySelector('#runner-address')?.textContent));
            const stored = await page.evaluate(() => window.inspectWallet());
            const parsed = JSON.parse(stored);
            const displayed = await page.locator('#runner-address').textContent();
            assert.equal(displayed, ethers.computeAddress(parsed.privHex));
            if (scenario.raw !== null) {
              assert.equal(stored, scenario.raw);
              assert.equal(displayed, SENDER);
            }
            if (original !== null) assert.equal(stored, original, 'reload must reuse the same key');
            original = stored;
          }
        }
        assert.deepEqual(errors, [], scenario.name);
      } finally { await context.close(); }
    }
    for (const disableWebLocks of [false, true]) {
      const context = await browser.newContext();
      try {
        await context.addInitScript(disableWebLocks => {
          if (disableWebLocks) Object.defineProperty(navigator, 'locks', { value: undefined });
          const write = Storage.prototype.setItem;
          window.walletWrites = 0;
          Storage.prototype.setItem = function (key, value) {
            if (this === localStorage && key === 'ochain-demo-wallet-424242') window.walletWrites++;
            return write.call(this, key, value);
          };
        }, disableWebLocks);
        let arrived = 0;
        let release;
        const bothArrived = new Promise(resolve => { release = resolve; });
        healthGate = async () => {
          if (++arrived === 2) release();
          await bothArrived;
        };
        const pages = await Promise.all([context.newPage(), context.newPage()]);
        await Promise.all(pages.map(page => page.goto(`http://127.0.0.1:${server.address().port}/#demo`)));
        assert.equal(arrived, 2, 'both tabs resolve the chain ID at the same time');
        healthGate = null;
        await Promise.all(pages.map(page => page.waitForFunction(() => /^0x[0-9a-f]{40}$/i.test(document.querySelector('#runner-address')?.textContent))));
        const entries = await Promise.all(pages.map(page => page.evaluate(() => ({
          stored: localStorage.getItem('ochain-demo-wallet-424242'),
          displayed: document.querySelector('#runner-address').textContent,
          writes: window.walletWrites,
        }))));
        assert.equal(entries[0].stored, entries[1].stored);
        assert.equal(entries[0].displayed, entries[1].displayed);
        assert.equal(entries[0].displayed, ethers.computeAddress(JSON.parse(entries[0].stored).privHex));
        assert.equal(entries[0].writes + entries[1].writes, 1, 'only one tab creates the wallet');
      } finally {
        healthGate = null;
        await context.close();
      }
    }
  } finally {
    if (browser) await browser.close();
    await new Promise(resolve => server.close(resolve));
  }
});
