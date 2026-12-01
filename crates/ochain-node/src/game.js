'use strict';
((globalScope) => {
  // Ethers 6.15.0 is bundled into /game.js by render_game_js for offline use.
  const eth = typeof module !== 'undefined' && module.exports
    ? require('./vendor/ethers-6.15.0.umd.min.js')
    : globalScope.ethers;
  const selectors = typeof module !== 'undefined' && module.exports
    ? require('./game-contract.js')
    : globalScope.__OCHAIN_GAME_SELECTORS__;
  const contractAbi = selectors?.abi || globalScope.__OCHAIN_GAME_ABI__;
  if (!eth || !selectors || !contractAbi) throw new Error('Game Ethereum assets are missing');

  const gameIface = new eth.Interface(contractAbi);
  const rolledFragment = gameIface.getEvent('Rolled');
  const TEXT_ENC = new TextEncoder();
  const TEXT_DEC = new TextDecoder('utf-8', { fatal: false });
  const MAX_SAFE_BI = BigInt(Number.MAX_SAFE_INTEGER);

  function keccak256(input) {
    const bytes = typeof input === 'string' ? TEXT_ENC.encode(input) : input;
    return eth.getBytes(eth.keccak256(bytes));
  }

  function bytesToHex(bytes, prefix = true) {
    const hex = eth.hexlify(bytes);
    return prefix ? hex : hex.slice(2);
  }

  function hexToBytes(hexStr) {
    return eth.getBytes(String(hexStr || '').trim());
  }

  function toChecksumAddress(addr) {
    if (!/^0x[0-9a-f]{40}$/i.test(String(addr))) return addr;
    return eth.getAddress(addr);
  }

  function privateKeyToAddress(priv) {
    return eth.computeAddress(priv instanceof Uint8Array ? eth.hexlify(priv) : priv);
  }

  function generatePrivateKeyHex() {
    for (let i = 0; i < 16; i++) {
      const privHex = eth.hexlify(globalScope.crypto.getRandomValues(new Uint8Array(32)));
      try {
        new eth.SigningKey(privHex);
        return privHex;
      } catch {}
    }
    throw new Error('Could not generate valid secp256k1 key');
  }

  function signEip1559Tx(tx, priv) {
    const transaction = eth.Transaction.from({
      type: 2,
      chainId: BigInt(tx.chainId),
      nonce: tx.nonce ?? 0,
      maxPriorityFeePerGas: BigInt(tx.maxPriorityFeePerGas),
      maxFeePerGas: BigInt(tx.maxFeePerGas),
      gasLimit: BigInt(tx.gasLimit),
      to: tx.to || null,
      value: BigInt(tx.value ?? 0),
      data: tx.data || '0x',
      accessList: [],
    });
    const keyHex = priv instanceof Uint8Array ? eth.hexlify(priv) : priv;
    transaction.signature = new eth.SigningKey(keyHex).sign(transaction.unsignedHash);
    return { rawTxHex: transaction.serialized, txHash: transaction.hash };
  }

  // A roll can move through all 16 leaderboard slots. Its dice and storage
  // writes depend on gasleft() and on the board at inclusion, even after an estimate.
  const ROLL_GAS_LIMIT = 450_000n;
  const MAX_ROLL_FEE_PER_GAS_WEI = 50_000_000_000n;
  const SEL_ROLL = selectors['roll()'];
  const SEL_ROLL_WITH_NAME = selectors['rollWithName(bytes32)'];
  const SEL_SET_NAME = selectors['setName(bytes32)'];
  const SEL_GET_SNAPSHOT = selectors['getSnapshot(address)'];
  const TOPIC_ROLLED = selectors['event:Rolled(address,uint8,uint64,uint64,uint64)'];

  function toSafeUint(val) {
    const b = BigInt(val);
    return b <= MAX_SAFE_BI ? Number(b) : b;
  }

  function encodeBytes32Name(rawName) {
    const trimmed = String(rawName || '').trim();
    const out = new Uint8Array(32);
    let written = 0;
    for (const ch of trimmed) {
      const bytes = TEXT_ENC.encode(ch);
      if (written + bytes.length > 24) break;
      out.set(bytes, written);
      written += bytes.length;
    }
    return bytesToHex(out);
  }

  function decodeBytes32Name(hexVal) {
    if (!hexVal) return '';
    const bytes = hexToBytes(hexVal);
    let end = bytes.length;
    while (end > 0 && bytes[end - 1] === 0) end -= 1;
    if (end === 0) return '';
    return TEXT_DEC.decode(bytes.slice(0, end))
      .replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '')
      .trim();
  }

  function encodeRollCall() {
    return gameIface.encodeFunctionData('roll', []);
  }

  function encodeRollWithNameCall(name) {
    return gameIface.encodeFunctionData('rollWithName', [encodeBytes32Name(name)]);
  }

  function encodeGetSnapshotCall(viewerAddr) {
    const addr = viewerAddr && /^0x[0-9a-f]{40}$/i.test(String(viewerAddr))
      ? viewerAddr
      : eth.ZeroAddress;
    return gameIface.encodeFunctionData('getSnapshot', [addr]);
  }

  function decodeSnapshot(resultHex) {
    const rawHex = String(resultHex || '');
    const normalized = rawHex.startsWith('0x') || rawHex.startsWith('0X') ? rawHex : '0x' + rawHex;
    if (normalized.length < 2 + 91 * 64) {
      throw new Error('Unexpected snapshot response length');
    }
    const decoded = gameIface.decodeFunctionResult('getSnapshot', normalized);
    const boardLen = Math.min(16, Number(BigInt(decoded.boardLen)));
    const board = [];
    for (let i = 0; i < boardLen; i++) {
      const nameHex = String(decoded.boardNames[i]).toLowerCase();
      board.push({
        rank: i + 1,
        address: toChecksumAddress(decoded.boardAddrs[i]),
        steps: toSafeUint(decoded.boardSteps[i]),
        rolls: toSafeUint(decoded.boardRolls[i]),
        lastDice: Number(BigInt(decoded.boardLastDice[i])),
        nameHex,
        name: decodeBytes32Name(nameHex),
      });
    }
    const viewerNameHex = String(decoded.viewerName).toLowerCase();
    const recordNameHex = String(decoded.globalRecordName).toLowerCase();
    return {
      viewerSteps: toSafeUint(decoded.viewerSteps),
      viewerRolls: toSafeUint(decoded.viewerRolls),
      viewerLastDice: Number(BigInt(decoded.viewerLastDice)),
      viewerNameHex,
      viewerName: decodeBytes32Name(viewerNameHex),
      globalRecordSteps: toSafeUint(decoded.globalRecordSteps),
      globalRecordHolder: toChecksumAddress(decoded.globalRecordHolder),
      globalRecordName: decodeBytes32Name(recordNameHex),
      totalPlayersCount: toSafeUint(decoded.totalPlayersCount),
      globalTotalRolls: toSafeUint(decoded.globalTotalRolls),
      globalTotalSteps: toSafeUint(decoded.globalTotalSteps),
      board,
    };
  }

  function decodeRolledLog(logs, contractAddress = null) {
    if (!Array.isArray(logs)) return null;
    const targetAddr = typeof contractAddress === 'string' && contractAddress
      ? contractAddress.toLowerCase()
      : null;
    for (let i = 0; i < logs.length; i++) {
      const log = logs[i];
      if (targetAddr && String(log?.address || '').toLowerCase() !== targetAddr) continue;
      const topics = log?.topics;
      if (!Array.isArray(topics) || topics.length === 0) continue;
      if (String(topics[0]).toLowerCase() !== TOPIC_ROLLED) continue;
      try {
        const parsed = topics.length >= 2
          ? gameIface.decodeEventLog(rolledFragment, log.data, topics)
          : gameIface.decodeEventLog(rolledFragment, log.data);
        return {
          dice: Number(BigInt(parsed.dice)),
          newSteps: toSafeUint(parsed.newSteps),
          playerRolls: toSafeUint(parsed.playerRolls),
          recordSteps: toSafeUint(parsed.recordSteps),
        };
      } catch {
        continue;
      }
    }
    return null;
  }

  function computeRollFeeEnvelope(gasPriceWei, minPriorityWei = 1_000_000_000n, minMaxFeeWei = 2_500_000_000n) {
    const gp = BigInt(gasPriceWei);
    const prio = BigInt(minPriorityWei);
    if (gp > MAX_ROLL_FEE_PER_GAS_WEI || prio > MAX_ROLL_FEE_PER_GAS_WEI) {
      throw new Error('Network gas fee is temporarily too high. Wait a moment and retry.');
    }
    const dynamicMax = gp * 2n + prio;
    const floor = BigInt(minMaxFeeWei);
    const maxFee = dynamicMax > floor ? dynamicMax : floor;
    if (maxFee > MAX_ROLL_FEE_PER_GAS_WEI) {
      throw new Error('Network gas fee is temporarily too high. Wait a moment and retry.');
    }
    return { maxPriorityFeePerGas: prio, maxFeePerGas: maxFee };
  }

  function loadOrCreateWallet(cid, storage = globalScope.localStorage, allowCreate = true) {
    const storageKey = `ochain-demo-wallet-${cid}`;
    let raw;
    try {
      raw = storage.getItem(storageKey);
    } catch {
      throw new Error('Cannot read the saved runner wallet. Restore browser storage access and retry.');
    }
    if (raw !== null) {
      try {
        const saved = JSON.parse(raw);
        if (!saved || typeof saved.privHex !== 'string' || !/^0x[0-9a-f]{64}$/i.test(saved.privHex)) {
          throw new Error('Invalid saved key');
        }
        const address = privateKeyToAddress(saved.privHex);
        if (Object.hasOwn(saved, 'address') &&
            (typeof saved.address !== 'string' || saved.address.toLowerCase() !== address.toLowerCase())) {
          throw new Error('Saved address does not match key');
        }
        return { storageKey, privHex: saved.privHex, address, savedName: typeof saved.name === 'string' ? saved.name : '' };
      } catch {
        throw new Error('The saved runner wallet is damaged. Its stored data has been preserved; restore your wallet backup.');
      }
    }
    if (!allowCreate) throw new Error('Cannot safely create a runner wallet. Enable browser storage and retry.');
    // An inaccessible or damaged record must never be replaced with a new key.
    const privHex = generatePrivateKeyHex();
    const address = privateKeyToAddress(privHex);
    const encoded = JSON.stringify({ privHex, address, name: '' });
    try {
      storage.setItem(storageKey, encoded);
      if (storage.getItem(storageKey) !== encoded) throw new Error('Wallet write was not retained');
    } catch {
      throw new Error('Cannot save the runner wallet. Enable browser storage before using this wallet.');
    }
    return { storageKey, privHex, address, savedName: '' };
  }

  async function loadOrCreateWalletLocked(cid, storage = globalScope.localStorage, locks = globalScope.navigator?.locks) {
    if (locks?.request) {
      // Every tab re-reads storage after obtaining the same origin-wide lock.
      return locks.request(`ochain-demo-wallet-${cid}`, { mode: 'exclusive' }, () => loadOrCreateWallet(cid, storage));
    }
    // Readwrite transactions on the same object store run serially across tabs,
    // including HTTP origins where Web Locks are unavailable.
    if (!globalScope.indexedDB) return loadOrCreateWallet(cid, storage, false);
    try {
      const open = globalScope.indexedDB.open('ochain-demo-wallet-locks', 1);
      const db = await new Promise((resolve, reject) => {
        open.onupgradeneeded = () => open.result.createObjectStore('wallets');
        open.onsuccess = () => resolve(open.result);
        open.onerror = () => reject(open.error || new Error('IndexedDB open failed'));
      });
      try {
        return await new Promise((resolve, reject) => {
          const tx = db.transaction('wallets', 'readwrite');
          const read = tx.objectStore('wallets').get(cid);
          let wallet, failure;
          read.onsuccess = () => {
            try { wallet = loadOrCreateWallet(cid, storage); }
            catch (error) { failure = error; tx.abort(); }
          };
          tx.oncomplete = () => resolve(wallet);
          tx.onabort = () => reject(failure || tx.error);
        });
      } finally { db.close(); }
    } catch {
      return loadOrCreateWallet(cid, storage, false);
    }
  }

  function sanitizeHttpOrigin(raw) {
    if (typeof raw !== 'string') return '';
    const trimmed = raw.trim().replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(trimmed) || /[\u0000-\u001f\u007f]/.test(trimmed)) {
      return '';
    }
    return trimmed;
  }

  function makeLeaseToken() {
    if (globalScope.crypto?.getRandomValues) {
      return bytesToHex(globalScope.crypto.getRandomValues(new Uint8Array(12)), false);
    }
    return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
  }

  async function runWithCrossTabLock(
    lockName,
    fn,
    {
      locks = globalScope.navigator?.locks,
      storage = undefined,
      eventTarget = globalScope,
      leaseMs = 10_000,
      waitTimeoutMs = 20_000,
      verifyDelayMs = 20,
      pollIntervalMs = 50,
    } = {},
  ) {
    if (locks?.request) {
      return locks.request(lockName, { mode: 'exclusive' }, fn);
    }
    let resolvedStorage = storage;
    if (resolvedStorage === undefined) {
      try {
        resolvedStorage = globalScope.localStorage;
      } catch {
        resolvedStorage = null;
      }
    }
    if (!resolvedStorage || typeof resolvedStorage.getItem !== 'function' || typeof resolvedStorage.setItem !== 'function') {
      return fn();
    }

    const storageKey = `${lockName}-lease`;
    const owner = makeLeaseToken();
    const deadline = Date.now() + waitTimeoutMs;
    let acquired = false;

    const readLease = () => {
      try {
        const raw = resolvedStorage.getItem(storageKey);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed.owner !== 'string' || typeof parsed.expiresAt !== 'number') {
          return null;
        }
        return parsed;
      } catch {
        return null;
      }
    };

    const releaseLease = () => {
      try {
        const current = readLease();
        if (current && current.owner === owner && typeof resolvedStorage.removeItem === 'function') {
          resolvedStorage.removeItem(storageKey);
        }
      } catch (_err) {
        // Ignore storage errors during best-effort lease cleanup.
      }
    };

    while (Date.now() < deadline) {
      const current = readLease();
      const now = Date.now();
      if (!current || current.expiresAt <= now) {
        try {
          resolvedStorage.setItem(storageKey, JSON.stringify({ owner, expiresAt: now + leaseMs }));
        } catch {
          return fn();
        }
        if (verifyDelayMs > 0) {
          await new Promise((r) => setTimeout(r, verifyDelayMs));
        }
        const confirmed = readLease();
        if (confirmed && confirmed.owner === owner) {
          acquired = true;
          break;
        }
      }
      await new Promise((r) => setTimeout(r, pollIntervalMs));
    }

    if (!acquired) {
      throw new Error('Another tab is currently rolling. Please try again.');
    }

    const renewMs = Math.max(1000, Math.floor(leaseMs / 3));
    const heartbeat = setInterval(() => {
      try {
        const current = readLease();
        if (current && current.owner === owner) {
          resolvedStorage.setItem(storageKey, JSON.stringify({ owner, expiresAt: Date.now() + leaseMs }));
        }
      } catch (_err) {
        // Ignore transient storage errors during lease renewal.
      }
    }, renewMs);
    if (typeof heartbeat?.unref === 'function') heartbeat.unref();

    const onPageHide = () => {
      releaseLease();
    };
    const canListen = eventTarget
      && typeof eventTarget.addEventListener === 'function'
      && typeof eventTarget.removeEventListener === 'function';
    if (canListen) {
      eventTarget.addEventListener('pagehide', onPageHide);
    }

    try {
      return await fn();
    } finally {
      clearInterval(heartbeat);
      if (canListen) {
        eventTarget.removeEventListener('pagehide', onPageHide);
      }
      releaseLease();
    }
  }

  async function submitSignedTxWithRetry({
    chainId,
    wallet,
    to,
    data,
    gasLimit = ROLL_GAS_LIMIT,
    gasPriceWei,
    rpcSingle,
    onGasPriceUpdate = null,
    nowMs = () => (typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now()),
  }) {
    let currentGasPriceWei = BigInt(gasPriceWei);
    let nonce = BigInt(await rpcSingle('eth_getTransactionCount', [wallet.address, 'pending']));

    const initialFees = computeRollFeeEnvelope(currentGasPriceWei);
    let sentMaxPriority = initialFees.maxPriorityFeePerGas;
    let sentMaxFee = initialFees.maxFeePerGas;

    const buildSigned = (n, p, f) => signEip1559Tx({
      chainId,
      nonce: n,
      maxPriorityFeePerGas: p,
      maxFeePerGas: f,
      gasLimit,
      to,
      value: 0n,
      data,
    }, wallet.privHex);

    let signed = buildSigned(nonce, sentMaxPriority, sentMaxFee);
    const t0 = nowMs();

    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const submittedHash = await rpcSingle('eth_sendRawTransaction', [signed.rawTxHex]);
        if (typeof submittedHash !== 'string' || submittedHash.toLowerCase() !== signed.txHash.toLowerCase()) {
          throw new Error('RPC returned mismatched transaction hash.');
        }
        return { submittedHash, t0, nonce, maxPriorityFeePerGas: sentMaxPriority, maxFeePerGas: sentMaxFee };
      } catch (err) {
        const msg = String(err?.message || '').toLowerCase();
        if (attempt === 0 && (msg.includes('nonce') || msg.includes('replacement') || msg.includes('underpriced') || msg.includes('fee too low'))) {
          let nonceChanged = false;
          if (msg.includes('nonce') || msg.includes('replacement')) {
            const nextNonce = BigInt(await rpcSingle('eth_getTransactionCount', [wallet.address, 'pending']));
            nonceChanged = nextNonce !== nonce;
            nonce = nextNonce;
          }
          if (!nonceChanged && (msg.includes('underpriced') || msg.includes('fee too low') || msg.includes('replacement'))) {
            const freshGasHex = await rpcSingle('eth_gasPrice', []).catch(() => null);
            if (typeof freshGasHex === 'string' && /^0x[0-9a-f]+$/i.test(freshGasHex)) {
              currentGasPriceWei = BigInt(freshGasHex);
              if (typeof onGasPriceUpdate === 'function') {
                onGasPriceUpdate(currentGasPriceWei);
              }
            }
            const bumpedPrio = (sentMaxPriority * 125n) / 100n + 1n;
            const bumpedMax = (sentMaxFee * 125n) / 100n + 1n;
            const nextFees = computeRollFeeEnvelope(currentGasPriceWei, bumpedPrio, bumpedMax);
            sentMaxPriority = nextFees.maxPriorityFeePerGas;
            sentMaxFee = nextFees.maxFeePerGas;
          }
          signed = buildSigned(nonce, sentMaxPriority, sentMaxFee);
          continue;
        }
        throw err;
      }
    }
    throw new Error('Roll transaction submission failed.');
  }

  const cryptoExports = {
    ROLL_GAS_LIMIT,
    MAX_ROLL_FEE_PER_GAS_WEI,
    computeRollFeeEnvelope,
    keccak256,
    bytesToHex,
    hexToBytes,
    toChecksumAddress,
    privateKeyToAddress,
    generatePrivateKeyHex,
    loadOrCreateWallet,
    loadOrCreateWalletLocked,
    runWithCrossTabLock,
    submitSignedTxWithRetry,
    sanitizeHttpOrigin,
    signEip1559Tx,
    encodeBytes32Name,
    decodeBytes32Name,
    encodeRollCall,
    encodeRollWithNameCall,
    encodeGetSnapshotCall,
    decodeSnapshot,
    decodeRolledLog,
    selectors: {
      roll: SEL_ROLL,
      rollWithName: SEL_ROLL_WITH_NAME,
      setName: SEL_SET_NAME,
      getSnapshot: SEL_GET_SNAPSHOT,
      rolledTopic: TOPIC_ROLLED,
    },
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = cryptoExports;
  }
  if (typeof globalScope !== 'undefined') {
    globalScope.__OCHAIN_GAME_CRYPTO__ = cryptoExports;
  }

  if (typeof document === 'undefined') return;

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const appEl = document.getElementById('app');
  if (!appEl) return;

  const sharedCommon = globalScope.__OCHAIN_GATEWAY_COMMON__;
  const pageClient = sharedCommon
    ? sharedCommon.getOrCreatePageClient(appEl, document.getElementById('block-explorer-url'))
    : null;
  const cfg = pageClient ? pageClient.cfg : JSON.parse(appEl.dataset?.config || '{}');
  const rpcUrl = pageClient
    ? pageClient.rpcUrl
    : (sanitizeHttpOrigin(cfg.public_rpc_url) || new URL('/rpc', window.location.origin).href);
  const explorerOrigin = sanitizeHttpOrigin(pageClient ? pageClient.explorerOrigin : cfg.explorer_url);
  const obyteExplorerOrigin = sanitizeHttpOrigin(
    pageClient ? pageClient.obyteExplorerOrigin : cfg.obyte_explorer_url
  ) || 'https://explorer.obyte.org';
  const symbol = pageClient ? pageClient.symbol : (cfg.currency_symbol || 'OCH');
  const gameContract = cfg.game_contract && /^0x[0-9a-f]{40}$/i.test(cfg.game_contract)
    ? toChecksumAddress(cfg.game_contract)
    : null;

  const tablist = document.getElementById('gateway-tablist');
  const tabs = tablist ? Array.from(tablist.querySelectorAll('[role="tab"]')) : [];
  const panels = Array.from(document.querySelectorAll('.tab-panel'));
  const hasNativeFocusGroup = Object.hasOwn(HTMLElement.prototype, 'focusGroup');

  function setPanelVisibility(panel, active) {
    if (active) {
      panel.removeAttribute('hidden');
      const hasFocusable = panel.querySelector('a, button, input, [tabindex="0"]');
      if (hasFocusable) panel.removeAttribute('tabindex');
      else panel.setAttribute('tabindex', '0');
    } else {
      panel.hidden = 'until-found';
      panel.removeAttribute('tabindex');
    }
  }

  function selectTab(targetTab, { updateHash = false, focusTab = false } = {}) {
    if (!targetTab) return;
    const targetPanelId = targetTab.id.replace(/-tab$/, '-panel');
    for (const tab of tabs) {
      const selected = tab === targetTab;
      tab.setAttribute('aria-selected', String(selected));
      tab.toggleAttribute('focusgroupstart', selected);
      if (!hasNativeFocusGroup) {
        tab.tabIndex = selected ? 0 : -1;
      }
    }
    for (const panel of panels) {
      setPanelVisibility(panel, panel.id === targetPanelId);
    }
    if (typeof targetTab.scrollIntoView === 'function') {
      try {
        targetTab.scrollIntoView({ block: 'nearest', inline: 'nearest', container: 'nearest' });
      } catch {
        targetTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      }
    }
    if (updateHash) {
      const nextHash = targetTab.id === 'demo-tab' ? '#demo' : '#faucet';
      if (window.location.hash !== nextHash) {
        history.replaceState(null, '', nextHash);
      }
    }
    if (focusTab) targetTab.focus();
    if (targetTab.id === 'demo-tab') {
      void initDemoOnce();
    }
  }

  if (tabs.length) {
    for (const tab of tabs) {
      tab.addEventListener('click', () => {
        selectTab(tab, { updateHash: true });
      });
    }
    tablist.addEventListener('keydown', (event) => {
      const currentIdx = tabs.indexOf(document.activeElement);
      if (currentIdx === -1) return;
      let nextIdx = -1;
      if (event.key === 'ArrowRight') nextIdx = (currentIdx + 1) % tabs.length;
      else if (event.key === 'ArrowLeft') nextIdx = (currentIdx - 1 + tabs.length) % tabs.length;
      else if (event.key === 'Home') nextIdx = 0;
      else if (event.key === 'End') nextIdx = tabs.length - 1;
      if (nextIdx !== -1) {
        event.preventDefault();
        selectTab(tabs[nextIdx], { focusTab: true, updateHash: true });
      }
    });
    for (const panel of panels) {
      panel.addEventListener('beforematch', () => {
        const tab = document.getElementById(panel.id.replace(/-panel$/, '-tab'));
        if (tab) selectTab(tab);
      });
    }
  }

  const demoPanel = document.getElementById('demo-panel');
  if (!demoPanel) return;

  const contractAddrEl = document.getElementById('game-contract-addr');
  const contractLinkEl = document.getElementById('game-contract-link');
  const playerStepsEl = document.getElementById('player-steps');
  const playerRollsEl = document.getElementById('player-rolls');
  const recordStepsEl = document.getElementById('record-steps');
  const recordHolderEl = document.getElementById('record-holder');
  const lastLatencyEl = document.getElementById('last-latency');
  const lastBlockEl = document.getElementById('last-block');
  const diceSvgEl = document.getElementById('dice-svg');
  const rollResultEl = document.getElementById('roll-result');
  const rollSubEl = document.getElementById('roll-sub');
  const trackSvgEl = document.getElementById('track-svg');
  const trackCellsEl = document.getElementById('track-cells');
  const trackPawnEl = document.getElementById('track-pawn');
  const playerNameInput = document.getElementById('player-name');
  const rollBtn = document.getElementById('roll-btn');
  const gameStatusEl = document.getElementById('game-status');
  const gameTxRowEl = document.getElementById('game-tx-row');
  const gameTxHashEl = document.getElementById('game-tx-hash');
  const gameEvmExplorerEl = document.getElementById('game-evm-explorer');
  const gameObyteExplorerEl = document.getElementById('game-obyte-explorer');
  const runnerAddrEl = document.getElementById('runner-address');
  const runnerBalanceEl = document.getElementById('runner-balance');
  const runnerExplorerEl = document.getElementById('runner-explorer');
  const networkTotalsEl = document.getElementById('network-totals');
  const leaderboardBodyEl = document.getElementById('leaderboard-body');

  const rollBtnDefaultText = rollBtn ? rollBtn.textContent : 'Roll dice';
  const allowMotionMq = window.matchMedia('(prefers-reduced-motion: no-preference)');
  const CELL_PITCH = 74;
  const CELL_WIDTH = 66;
  const CELL_HEIGHT = 68;
  const TRACK_BASE_Y = 20;
  const PAWN_VIEW_X = 256;

  let initPromise = null;
  let chainId = null;
  let wallet = null;
  let cachedBalanceWei = 0n;
  let cachedGasPriceWei = 1_000_000_000n;
  let hasContractCode = false;
  let onChainNameHex = '0x' + '0'.repeat(64);
  let nameEditedByUser = false;
  let currentSteps = 0;
  let currentRecordSteps = 0;
  let animatedStep = 0;
  let animRafId = 0;
  let isRolling = false;
  let hasInitialSync = false;
  let syncGeneration = 0;
  let lastRollMeta = null;
  let latestBoard = [];
  let finalityTimer = null;
  let finalityTargetHash = '';
  let refreshTimer = null;

  function shortAddr(addr) {
    if (!addr || addr.length < 12) return addr || '';
    return addr.slice(0, 6) + '…' + addr.slice(-4);
  }

  function formatWeiShort(wei) {
    if (pageClient) return pageClient.formatWei(wei, 4);
    const s = BigInt(wei).toString().padStart(19, '0');
    const frac = s.slice(-18, -14).replace(/0+$/, '');
    return s.slice(0, -18) + (frac ? '.' + frac : '') + ' ' + symbol;
  }

  function formatRollSubText(dice, latencyMs, phaseLabel) {
    return `+${dice} ${dice === 1 ? 'step' : 'steps'} · ${latencyMs} ms · ${phaseLabel}`;
  }

  function setGameStatus(text, failed = false) {
    if (!gameStatusEl) return;
    gameStatusEl.textContent = text;
    gameStatusEl.dataset.failed = String(failed);
    gameStatusEl.hidden = !text;
  }

  async function rpcBatch(calls) {
    if (pageClient) return pageClient.rpcBatch(calls, 10000);
    const payload = calls.map((c, idx) => ({
      jsonrpc: '2.0',
      id: idx + 1,
      method: c.method,
      params: c.params || [],
    }));
    const resp = await fetch(rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(10000),
    });
    const parsed = await resp.json().catch(() => null);
    if (!resp.ok || !Array.isArray(parsed)) {
      throw new Error('RPC unavailable');
    }
    const byId = new Map(parsed.map((item) => [item.id, item]));
    return calls.map((_, idx) => {
      const item = byId.get(idx + 1);
      if (!item) throw new Error('Incomplete RPC batch reply');
      if (item.error) throw new Error(item.error.message || 'RPC error');
      return item.result;
    });
  }

  async function rpcSingle(method, params = []) {
    if (pageClient) return pageClient.rpcSingle(method, params, 10000);
    const resp = await fetch(rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(10000),
    });
    const val = await resp.json().catch(() => null);
    if (!resp.ok || !val) throw new Error('RPC unavailable');
    if (val.error) throw new Error(val.error.message || 'RPC error');
    return val.result;
  }

  async function resolveChainId() {
    if (chainId !== null) return chainId;
    if (pageClient) {
      chainId = await pageClient.resolveChainId();
      return chainId;
    }
    try {
      const h = await fetch('/health', { cache: 'no-store', signal: AbortSignal.timeout(5000) });
      const data = await h.json().catch(() => null);
      if (data?.status?.chain_id !== undefined) {
        chainId = Number(data.status.chain_id);
        return chainId;
      }
    } catch {}
    const hex = await rpcSingle('eth_chainId', []);
    chainId = Number(BigInt(hex));
    return chainId;
  }

  async function fetchObyteFinalityStatus(hash) {
    if (pageClient) return pageClient.fetchObyteFinality(hash);
    try {
      const resp = await fetch('/ochain/obyte-finality/' + hash, {
        cache: 'no-store',
        signal: AbortSignal.timeout(5000),
      });
      return resp.ok ? await resp.json().catch(() => null) : null;
    } catch {
      return null;
    }
  }

  function saveWalletName(name) {
    if (!wallet) return;
    wallet.savedName = name;
    try {
      localStorage.setItem(`${wallet.storageKey}-name-${wallet.address}`, name);
    } catch {}
  }

  function svgEl(tag, attrs = {}) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      el.setAttribute(k, String(v));
    }
    return el;
  }

  function renderTrackAt(cameraStep, pawnStep) {
    if (!trackCellsEl || !trackPawnEl) return;
    const activeCell = Math.round(Number(pawnStep));
    const cam = Number(cameraStep);
    const minCell = Math.max(0, Math.floor(cam) - 4);
    const maxCell = minCell + 13;
    const frag = document.createDocumentFragment();

    for (let idx = minCell; idx <= maxCell; idx++) {
      const cellX = PAWN_VIEW_X + (idx - cam) * CELL_PITCH - (CELL_WIDTH / 2);
      const isMilestone = idx > 0 && idx % 10 === 0;
      const isCurrent = idx === activeCell;
      const isTrail = idx < activeCell;
      const isRecord = currentRecordSteps > 0 && idx === Number(currentRecordSteps);

      const classes = ['track-cell'];
      if (isTrail) classes.push('is-trail');
      if (isCurrent) classes.push('is-current');
      if (isRecord) classes.push('is-record');

      const g = svgEl('g', {
        class: classes.join(' '),
        transform: `translate(${cellX.toFixed(2)}, ${TRACK_BASE_Y})`,
      });
      g.append(svgEl('rect', {
        class: 'cell-box',
        x: 0,
        y: 0,
        width: CELL_WIDTH,
        height: CELL_HEIGHT,
        rx: 12,
      }));

      if (!isCurrent) {
        if (isRecord) {
          g.append(svgEl('path', {
            class: 'cell-record-flag',
            d: 'M 33 16 L 39 23 L 33 30 L 27 23 Z',
          }));
        } else if (isTrail) {
          g.append(svgEl('circle', {
            class: 'cell-step-dot',
            cx: 33,
            cy: 23,
            r: 3.25,
          }));
        } else if (isMilestone) {
          g.append(svgEl('circle', {
            class: 'cell-milestone-dot',
            cx: 33,
            cy: 23,
            r: 3.25,
          }));
        }
      }

      const numText = svgEl('text', {
        class: 'cell-num',
        x: 33,
        y: 54,
        'text-anchor': 'middle',
      });
      numText.textContent = String(idx);
      g.append(numText);
      frag.append(g);
    }

    trackCellsEl.replaceChildren(frag);

    const pNum = Number(pawnStep);
    const pawnX = PAWN_VIEW_X + (pNum - cam) * CELL_PITCH;
    const stepFrac = pNum - Math.floor(pNum);
    const hopY = Math.sin(stepFrac * Math.PI) * 11;
    const pawnY = TRACK_BASE_Y + 23 - hopY;
    trackPawnEl.setAttribute('transform', `translate(${pawnX.toFixed(2)}, ${pawnY.toFixed(2)})`);
  }

  function animateTrackTo(targetStep) {
    const target = Number(targetStep);
    if (animRafId) {
      cancelAnimationFrame(animRafId);
      animRafId = 0;
    }
    if (!allowMotionMq.matches || Math.abs(target - animatedStep) < 0.01) {
      animatedStep = target;
      renderTrackAt(target, target);
      return;
    }
    const startStep = animatedStep;
    const dist = Math.abs(target - startStep);
    const duration = Math.min(720, 220 + dist * 65);
    const startTime = performance.now();

    function tick(now) {
      const t = Math.min(1, (now - startTime) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      animatedStep = startStep + (target - startStep) * eased;
      renderTrackAt(animatedStep, animatedStep);
      if (t < 1) {
        animRafId = requestAnimationFrame(tick);
      } else {
        animRafId = 0;
        animatedStep = target;
        renderTrackAt(target, target);
      }
    }
    animRafId = requestAnimationFrame(tick);
  }

  function renderLeaderboard(board, selfAddr) {
    if (!leaderboardBodyEl) return;
    if (!board.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 5;
      td.className = 'muted-cell';
      td.textContent = 'No rolls recorded yet. Press Roll dice to set the first record.';
      tr.append(td);
      leaderboardBodyEl.replaceChildren(tr);
      return;
    }

    const frag = document.createDocumentFragment();
    for (const row of board) {
      const isSelf = selfAddr && row.address.toLowerCase() === selfAddr.toLowerCase();
      const tr = document.createElement('tr');
      if (isSelf) tr.className = 'is-self';

      const rankTh = document.createElement('th');
      rankTh.scope = 'row';
      rankTh.className = 'tabular';
      rankTh.textContent = '#' + row.rank + (isSelf ? ' (you)' : '');

      const runnerTd = document.createElement('td');
      const displayName = row.name || shortAddr(row.address);
      const nameSpan = document.createElement('span');
      nameSpan.className = 'runner-name';
      nameSpan.textContent = displayName;
      runnerTd.append(nameSpan);
      if (row.name) {
        const addrCode = document.createElement('code');
        addrCode.className = 'runner-subaddr';
        addrCode.textContent = ' ' + shortAddr(row.address);
        runnerTd.append(addrCode);
      }

      const stepsTd = document.createElement('td');
      stepsTd.className = 'num tabular';
      stepsTd.textContent = String(row.steps);

      const rollsTd = document.createElement('td');
      rollsTd.className = 'num tabular';
      rollsTd.textContent = String(row.rolls);

      const diceTd = document.createElement('td');
      diceTd.className = 'num tabular';
      diceTd.textContent = row.lastDice ? String(row.lastDice) : '0';

      tr.append(rankTh, runnerTd, stepsTd, rollsTd, diceTd);
      frag.append(tr);
    }
    leaderboardBodyEl.replaceChildren(frag);
  }

  function updatePlayerStatsDom(steps, rolls, recordSteps) {
    if (playerStepsEl) playerStepsEl.textContent = String(steps);
    if (playerRollsEl) {
      playerRollsEl.textContent = `${rolls} ${Number(rolls) === 1 ? 'roll' : 'rolls'}`;
    }
    if (recordStepsEl) recordStepsEl.textContent = String(recordSteps);
  }

  function applySnapshot(snap) {
    currentSteps = snap.viewerSteps;
    currentRecordSteps = snap.globalRecordSteps;
    onChainNameHex = snap.viewerNameHex;
    latestBoard = snap.board;

    updatePlayerStatsDom(snap.viewerSteps, snap.viewerRolls, snap.globalRecordSteps);
    if (recordHolderEl) {
      if (Number(snap.globalRecordSteps) > 0) {
        const label = snap.globalRecordName || shortAddr(snap.globalRecordHolder);
        recordHolderEl.textContent = label;
      } else {
        recordHolderEl.textContent = 'No rolls yet';
      }
    }

    if (playerNameInput && !nameEditedByUser && !playerNameInput.value && snap.viewerName) {
      playerNameInput.value = snap.viewerName;
    }

    if (diceSvgEl && snap.viewerLastDice >= 1 && snap.viewerLastDice <= 6 && !isRolling) {
      diceSvgEl.dataset.face = String(snap.viewerLastDice);
      if (rollResultEl && (!rollResultEl.dataset.live || BigInt(rollResultEl.dataset.rolls || '0') < BigInt(snap.viewerRolls))) {
        rollResultEl.textContent = `Last roll: ${snap.viewerLastDice}`;
        if (rollSubEl && rollResultEl.dataset.live) {
          rollSubEl.textContent = `+${snap.viewerLastDice} ${snap.viewerLastDice === 1 ? 'step' : 'steps'} · On-chain synced`;
          lastRollMeta = null;
        }
        rollResultEl.dataset.rolls = String(snap.viewerRolls);
        if (gameStatusEl?.textContent === 'Timed out waiting for block inclusion.') {
          setGameStatus('');
        }
      }
    }

    if (trackSvgEl) {
      trackSvgEl.setAttribute(
        'aria-label',
        `Infinite stepper track, runner on step ${currentSteps}, global record ${currentRecordSteps}`
      );
    }

    if (!isRolling) {
      if (Math.abs(animatedStep - Number(currentSteps)) > 0.01) {
        animateTrackTo(currentSteps);
      } else if (!animRafId) {
        renderTrackAt(currentSteps, currentSteps);
      }
    }

    if (networkTotalsEl) {
      const p = snap.totalPlayersCount;
      const r = snap.globalTotalRolls;
      const s = snap.globalTotalSteps;
      networkTotalsEl.textContent =
        `${p} ${Number(p) === 1 ? 'player' : 'players'} · ${r} ${Number(r) === 1 ? 'roll' : 'rolls'} · ${s} total steps`;
    }
    renderLeaderboard(latestBoard, wallet?.address);
  }

  async function syncChainState(allowDuringRoll = false) {
    if (!wallet || !gameContract) return;
    const reqGen = ++syncGeneration;
    const calls = [
      { method: 'eth_getBalance', params: [wallet.address, 'latest'] },
      { method: 'eth_call', params: [{ to: gameContract, data: encodeGetSnapshotCall(wallet.address) }, 'latest'] },
      { method: 'eth_gasPrice', params: [] },
    ];
    if (!hasContractCode) {
      calls.push({ method: 'eth_getCode', params: [gameContract, 'latest'] });
    }
    const replies = await rpcBatch(calls);
    if ((!allowDuringRoll && isRolling) || reqGen !== syncGeneration) {
      return;
    }
    const [balHex, snapHex, gasPriceHex, codeHex] = replies;
    if (!hasContractCode) {
      hasContractCode = typeof codeHex === 'string' && codeHex !== '0x' && codeHex.length > 2;
    }
    cachedBalanceWei = BigInt(balHex || '0x0');
    if (typeof gasPriceHex === 'string' && /^0x[0-9a-f]+$/i.test(gasPriceHex)) {
      cachedGasPriceWei = BigInt(gasPriceHex);
    }
    if (runnerBalanceEl) runnerBalanceEl.textContent = formatWeiShort(cachedBalanceWei);
    if (hasContractCode && snapHex && snapHex !== '0x') {
      applySnapshot(decodeSnapshot(snapHex));
    }
    hasInitialSync = true;
  }

  function showGameTxLinks(hash) {
    if (!/^0x[0-9a-f]{64}$/i.test(hash)) return;
    clearTimeout(finalityTimer);
    finalityTargetHash = '';
    if (gameObyteExplorerEl) {
      gameObyteExplorerEl.hidden = true;
      gameObyteExplorerEl.removeAttribute('href');
    }
    if (gameTxHashEl) gameTxHashEl.textContent = hash;
    if (gameTxRowEl) gameTxRowEl.hidden = false;
    if (gameEvmExplorerEl) {
      gameEvmExplorerEl.href = explorerOrigin && /^https?:\/\//i.test(explorerOrigin)
        ? `${explorerOrigin}/tx/${hash}`
        : `/tx/${hash}`;
      gameEvmExplorerEl.hidden = false;
    }
  }

  async function watchObyteFinality(hash) {
    clearTimeout(finalityTimer);
    finalityTargetHash = hash;
    if (!gameObyteExplorerEl) return;
    gameObyteExplorerEl.hidden = true;

    const poll = async (attempt) => {
      if (finalityTargetHash !== hash || attempt > 120) return;
      const data = await fetchObyteFinalityStatus(hash);
      if (finalityTargetHash !== hash) return;
      if (data?.phase === 'finalized') {
        if (typeof data.unit === 'string' && /^[A-Za-z0-9+/]{43}=$/.test(data.unit) && /^https?:\/\//i.test(obyteExplorerOrigin)) {
          gameObyteExplorerEl.href = `${obyteExplorerOrigin}/#${encodeURIComponent(data.unit)}`;
          gameObyteExplorerEl.hidden = false;
        }
        if (rollSubEl && lastRollMeta && lastRollMeta.hash === hash) {
          rollSubEl.textContent = formatRollSubText(
            lastRollMeta.dice,
            lastRollMeta.latencyMs,
            'Finalized on Obyte'
          );
        }
        return;
      }
      finalityTimer = setTimeout(() => void poll(attempt + 1), 2500);
    };
    finalityTimer = setTimeout(() => void poll(0), 2500);
  }

  async function waitForReceipt(txHash, timeoutMs = 15000) {
    const start = performance.now();
    await new Promise((r) => setTimeout(r, 110));
    while (performance.now() - start < timeoutMs) {
      try {
        const receipt = await rpcSingle('eth_getTransactionReceipt', [txHash]);
        if (receipt && receipt.blockNumber) return receipt;
      } catch {}
      const elapsed = performance.now() - start;
      await new Promise((r) => setTimeout(r, elapsed < 1200 ? 90 : 220));
    }
    throw new Error('Timed out waiting for block inclusion.');
  }

  async function ensureFunded() {
    const feeEnv = computeRollFeeEnvelope(cachedGasPriceWei);
    const estimatedMinWei = ROLL_GAS_LIMIT * feeEnv.maxFeePerGas;
    const requiredMinWei = estimatedMinWei > 5_000_000_000_000_000n
      ? estimatedMinWei
      : 5_000_000_000_000_000n;
    if (cachedBalanceWei >= requiredMinWei) return;
    const latestBal = BigInt(await rpcSingle('eth_getBalance', [wallet.address, 'latest']));
    cachedBalanceWei = latestBal;
    if (runnerBalanceEl) runnerBalanceEl.textContent = formatWeiShort(cachedBalanceWei);
    if (cachedBalanceWei >= requiredMinWei) return;

    setGameStatus('Funding runner wallet from faucet once for gasless clicks…');
    const resp = await fetch('/faucet', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ address: wallet.address }),
      signal: AbortSignal.timeout(12000),
    });
    const data = await resp.json().catch(() => null);
    if (!resp.ok || !data?.ok) {
      if (resp.status === 429) {
        throw new Error('Faucet cooldown active. Wait a few seconds and click Roll dice again, or send 0.005 ' + symbol + ' to the runner address.');
      }
      throw new Error(data?.error || 'Could not fund runner wallet.');
    }

    const receipt = await waitForReceipt(data.tx_hash, 15000);
    if (receipt.status !== '0x1') {
      throw new Error('Faucet funding transaction failed.');
    }
    await syncChainState(true);
    const postFeeEnv = computeRollFeeEnvelope(cachedGasPriceWei);
    const postEstimatedMinWei = ROLL_GAS_LIMIT * postFeeEnv.maxFeePerGas;
    const postRequiredMinWei = postEstimatedMinWei > 5_000_000_000_000_000n
      ? postEstimatedMinWei
      : 5_000_000_000_000_000n;
    if (cachedBalanceWei < postRequiredMinWei) {
      const recheckedBal = BigInt(await rpcSingle('eth_getBalance', [wallet.address, 'latest']));
      cachedBalanceWei = recheckedBal;
      if (runnerBalanceEl) runnerBalanceEl.textContent = formatWeiShort(cachedBalanceWei);
      if (cachedBalanceWei < postRequiredMinWei) {
        throw new Error('Runner wallet balance is still too low after funding. Please retry.');
      }
    }
    setGameStatus('');
  }

  async function runWithRollLock(cid, fn) {
    return runWithCrossTabLock(`ochain-demo-roll-${cid}`, fn);
  }

  async function submitSignedRollWithRetry(calldata) {
    return submitSignedTxWithRetry({
      chainId,
      wallet,
      to: gameContract,
      data: calldata,
      gasLimit: ROLL_GAS_LIMIT,
      gasPriceWei: cachedGasPriceWei,
      rpcSingle,
      onGasPriceUpdate: (nextGasPrice) => {
        cachedGasPriceWei = nextGasPrice;
      },
    });
  }

  function renderConfirmedRoll(rolled, submittedHash, latencyMs, blockNum) {
    if (diceSvgEl) {
      diceSvgEl.dataset.rolling = 'false';
      if (rolled.dice >= 1 && rolled.dice <= 6) {
        diceSvgEl.dataset.face = String(rolled.dice);
      }
    }

    currentSteps = rolled.newSteps;
    currentRecordSteps = rolled.recordSteps;
    lastRollMeta = { hash: submittedHash, dice: rolled.dice, latencyMs };

    if (rollResultEl) {
      rollResultEl.textContent = `Rolled ${rolled.dice}`;
      rollResultEl.dataset.live = '1';
      rollResultEl.dataset.rolls = String(rolled.playerRolls);
    }
    if (rollSubEl) {
      rollSubEl.textContent = formatRollSubText(rolled.dice, latencyMs, 'Soft-confirmed');
    }
    updatePlayerStatsDom(rolled.newSteps, rolled.playerRolls, rolled.recordSteps);
    animateTrackTo(rolled.newSteps);

    if (lastLatencyEl) lastLatencyEl.textContent = `${latencyMs} ms`;
    if (lastBlockEl) lastBlockEl.textContent = `Block #${blockNum}`;
  }

  async function handleRollClick() {
    if (!gameContract) {
      setGameStatus('Game contract is not configured on this gateway.', true);
      return;
    }
    if (isRolling) return;
    isRolling = true;
    syncGeneration += 1;
    rollBtn.disabled = true;
    rollBtn.textContent = 'Rolling…';
    setGameStatus('');

    if (diceSvgEl) {
      diceSvgEl.dataset.rolling = 'true';
    }

    try {
      await initDemoOnce();
      if (!wallet) {
        throw new Error('Could not initialize runner wallet. Check RPC connection and try again.');
      }
      if (!hasInitialSync) {
        await syncChainState(true);
      }
      if (!hasContractCode) {
        const code = await rpcSingle('eth_getCode', [gameContract, 'latest']);
        hasContractCode = typeof code === 'string' && code !== '0x' && code.length > 2;
        if (!hasContractCode) {
          throw new Error('Game contract has no deployed bytecode on this network.');
        }
      }
      const desiredName = playerNameInput ? playerNameInput.value.trim() : '';
      saveWalletName(desiredName);
      const desiredHex = encodeBytes32Name(desiredName).toLowerCase();
      const needsNameUpdate = desiredHex !== onChainNameHex.toLowerCase();
      const calldata = needsNameUpdate
        ? encodeRollWithNameCall(desiredName)
        : encodeRollCall();

      const { submittedHash, t0 } = await runWithRollLock(chainId, async () => {
        await ensureFunded();
        return submitSignedRollWithRetry(calldata);
      });
      showGameTxLinks(submittedHash);

      const receipt = await waitForReceipt(submittedHash, 15000);
      const latencyMs = Math.max(1, Math.round(performance.now() - t0));

      if (receipt.status !== '0x1') {
        throw new Error('Contract roll transaction reverted.');
      }

      const rolled = decodeRolledLog(receipt.logs, gameContract);
      if (!rolled) {
        throw new Error('Game transaction completed without a valid Rolled event.');
      }
      const blockNum = receipt.blockNumber ? Number(BigInt(receipt.blockNumber)) : 0;

      renderConfirmedRoll(rolled, submittedHash, latencyMs, blockNum);
      void watchObyteFinality(submittedHash);
      await syncChainState(true).catch(() => {});
    } catch (err) {
      if (diceSvgEl) diceSvgEl.dataset.rolling = 'false';
      setGameStatus(err?.message || 'Roll failed.', true);
      void syncChainState(true).catch(() => {});
    } finally {
      isRolling = false;
      if (rollBtn) {
        rollBtn.disabled = false;
        rollBtn.textContent = rollBtnDefaultText;
      }
    }
  }

  async function initDemoOnce() {
    if (wallet) {
      await syncChainState(isRolling).catch(() => {});
      return;
    }
    if (initPromise) return initPromise;

    initPromise = (async () => {
      renderTrackAt(0, 0);

      if (contractAddrEl) {
        contractAddrEl.textContent = gameContract || 'Not configured';
      }
      if (contractLinkEl) {
        if (gameContract && explorerOrigin && /^https?:\/\//i.test(explorerOrigin)) {
          contractLinkEl.href = `${explorerOrigin}/address/${gameContract}`;
          contractLinkEl.hidden = false;
        } else {
          contractLinkEl.hidden = true;
        }
      }

      if (!gameContract) {
        if (rollBtn) rollBtn.disabled = true;
        return;
      }

      try {
        const cid = await resolveChainId();
        wallet = await loadOrCreateWalletLocked(cid);
        if (runnerAddrEl) runnerAddrEl.textContent = wallet.address;
        if (runnerExplorerEl) {
          if (explorerOrigin && /^https?:\/\//i.test(explorerOrigin)) {
            runnerExplorerEl.href = `${explorerOrigin}/address/${wallet.address}`;
            runnerExplorerEl.hidden = false;
          } else {
            runnerExplorerEl.hidden = true;
          }
        }
        try {
          wallet.savedName = localStorage.getItem(`${wallet.storageKey}-name-${wallet.address}`) ?? wallet.savedName;
        } catch {}
        if (playerNameInput && !nameEditedByUser && !playerNameInput.value && wallet.savedName) {
          playerNameInput.value = wallet.savedName;
        }
        await syncChainState(isRolling);
      } catch (err) {
        setGameStatus(err?.message || 'Could not load game state.', true);
      }

      clearInterval(refreshTimer);
      refreshTimer = setInterval(() => {
        if (!demoPanel.hidden && !isRolling && document.visibilityState === 'visible') {
          void syncChainState(false).catch(() => {});
        }
      }, 8000);
    })().finally(() => {
      if (!wallet && gameContract) initPromise = null;
    });

    return initPromise;
  }

  if (playerNameInput) {
    playerNameInput.addEventListener('input', () => {
      nameEditedByUser = true;
      saveWalletName(playerNameInput.value.trim());
    });
  }

  if (rollBtn) {
    rollBtn.addEventListener('click', () => {
      void handleRollClick();
    });
  }

  function syncTabFromHash() {
    if (window.location.hash === '#demo') {
      const demoTab = document.getElementById('demo-tab');
      if (demoTab) selectTab(demoTab, { focusTab: false, updateHash: false });
    } else if (window.location.hash === '#faucet') {
      const faucetTab = document.getElementById('faucet-tab');
      if (faucetTab) selectTab(faucetTab, { focusTab: false, updateHash: false });
    }
  }

  syncTabFromHash();
  window.addEventListener('hashchange', syncTabFromHash);
})(typeof globalThis !== 'undefined' ? globalThis : window);
