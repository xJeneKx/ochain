'use strict';

const fs = require('node:fs');
const path = require('node:path');

function parseTestnetFlag(raw, name) {
  if (raw === undefined) return null;
  const trimmed = String(raw).trim().toLowerCase();
  if (trimmed === '') return null;
  if (trimmed === '1' || trimmed === 'true') return true;
  if (trimmed === '0' || trimmed === 'false') return false;
  throw new Error(`Invalid ${name} value: ${JSON.stringify(raw)} (expected 1/0/true/false)`);
}

// Normalize `env.testnet` BEFORE loading `ocore/constants.js` so `OBYTE_TESTNET=0` /
// `testnet=0` never causes testnet/mainnet split-brain (`!!'0' === true` in Ocore) and always
// defines `testnet` as an own property to prevent `.env` from silently flipping the network mode.
function normalizeTestnetEnv(env = process.env, { forceDefine = true } = {}) {
  const hasObyteTestnet = Object.prototype.hasOwnProperty.call(env, 'OBYTE_TESTNET') && env.OBYTE_TESTNET !== undefined;
  const hasTestnet = Object.prototype.hasOwnProperty.call(env, 'testnet') && env.testnet !== undefined;
  if (!hasObyteTestnet && !hasTestnet && !forceDefine) {
    return false;
  }
  const obyteFlag = hasObyteTestnet ? parseTestnetFlag(env.OBYTE_TESTNET, 'OBYTE_TESTNET') : null;
  const legacyFlag = hasTestnet ? parseTestnetFlag(env.testnet, 'testnet') : null;
  const isTestnet = obyteFlag !== null ? obyteFlag : Boolean(legacyFlag);
  env.testnet = isTestnet ? '1' : '';
  return isTestnet;
}

// Set Ocore env flags BEFORE requiring any module that transitively loads `ocore/constants.js`.
if (process.env.OBYTE_HOME) {
  process.env.HOME = path.resolve(process.env.OBYTE_HOME);
}
normalizeTestnetEnv(process.env, { forceDefine: require.main === module });

const {
  validateMutationToken,
  validateReadToken,
  normalizeLoopbackHost,
  createBridgeServer,
} = require('../src/http-server.cjs');

async function main() {
  process.umask(0o077);
  const mutationToken = validateMutationToken(process.env.BRIDGE_MUTATION_TOKEN);
  const readToken =
    typeof process.env.BRIDGE_READ_TOKEN === 'string' && process.env.BRIDGE_READ_TOKEN.length > 0
      ? validateReadToken(process.env.BRIDGE_READ_TOKEN)
      : '';
  const host = normalizeLoopbackHost(process.env.BRIDGE_HOST || '127.0.0.1');
  const port = Number(process.env.BRIDGE_PORT || '8651');
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid BRIDGE_PORT: ${process.env.BRIDGE_PORT}`);
  }

  const desktop = require('ocore/desktop_app');
  if (process.env.OBYTE_DATA_DIR) {
    const resolvedDataDir = path.resolve(process.env.OBYTE_DATA_DIR);
    fs.mkdirSync(resolvedDataDir, { recursive: true, mode: 0o700 });
    desktop.getAppDataDir = () => resolvedDataDir;
  }

  const constants = require('ocore/constants');
  const conf = require('ocore/conf');
  conf.hub = process.env.OBYTE_HUB || (constants.bTestnet ? 'obyte.org/bb-test' : 'obyte.org/bb');
  conf.WS_PROTOCOL = process.env.OBYTE_WS_PROTOCOL || 'wss://';
  conf.explicitStart = true;
  conf.bLight = false;
  conf.storage = 'sqlite';
  conf.bSingleAddress = true;
  conf.bStaticChangeAddress = true;
  conf.bNoPassphrase = true;
  conf.bServeAsHub = false;
  conf.port = null;
  conf.spend_unconfirmed = 'own';
  const envMaxFeeRatio = Number(process.env.OBYTE_MAX_FEE_RATIO || '1000');
  conf.max_fee_ratio = Number.isFinite(envMaxFeeRatio) && envMaxFeeRatio > 0 ? envMaxFeeRatio : 1000;
  conf.logToSTDOUT = process.env.OBYTE_LOG_STDOUT !== '0';

  const eventBus = require('ocore/event_bus');
  const mutex = require('ocore/mutex');
  const db = require('ocore/db');
  const kvstore = require('ocore/kvstore');
  await db.query("DELETE FROM peers WHERE peer IN ('wss://', 'ws://', '')").catch(() => {});
  const network = require('ocore/network');

  // Track catchup events BEFORE network.start() so startup catchup is never missed.
  let initialCatchingUp = false;
  const onStartupCatchupStarted = () => {
    initialCatchingUp = true;
  };
  const onStartupCatchupDone = () => {
    initialCatchingUp = false;
  };
  const onStartupNewJoint = () => {
    if (typeof network.isCatchingUp !== 'function' || !network.isCatchingUp()) {
      initialCatchingUp = false;
    }
  };
  eventBus.on('catching_up_started', onStartupCatchupStarted);
  eventBus.on('catching_up_done', onStartupCatchupDone);
  eventBus.on('new_joint', onStartupNewJoint);

  await network.start();

  const walletReady = new Promise(resolve => {
    eventBus.once('headless_wallet_ready', resolve);
  });

  const wallet = require('headless-obyte');
  const { BlobStore } = require('../src/blob-store.cjs');
  const { BridgeCore } = require('../src/bridge-core.cjs');

  await walletReady;

  const appDir = desktop.getAppDataDir();
  fs.mkdirSync(appDir, { recursive: true, mode: 0o700 });
  const address = await wallet.readFirstAddress();
  const blobDbPath = process.env.BRIDGE_BLOB_DB
    ? path.resolve(process.env.BRIDGE_BLOB_DB)
    : path.join(appDir, 'ochain-blob-archive.sqlite');
  fs.mkdirSync(path.dirname(blobDbPath), { recursive: true, mode: 0o700 });
  const blobStore = new BlobStore(blobDbPath);
  await blobStore.init();

  const core = new BridgeCore({
    db,
    wallet,
    blobStore,
    address,
    network,
    eventBus,
    initialCatchingUp,
    allowStaleTip: process.env.OBYTE_ALLOW_STALE_TIP === '1',
  });
  eventBus.removeListener('catching_up_started', onStartupCatchupStarted);
  eventBus.removeListener('catching_up_done', onStartupCatchupDone);
  eventBus.removeListener('new_joint', onStartupNewJoint);

  const srv = await createBridgeServer({ core, host, port, mutationToken, readToken });
  console.log(JSON.stringify({ ready: true, url: srv.url, address, app_dir: appDir, blob_db: blobDbPath }));

  let shuttingDown = false;
  const shutdown = async sig => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.error(`obyte-bridge stopping on ${sig}`);
    try {
      const { forced, clean } = await performShutdown({
        core,
        srv,
        network,
        mutex,
        db,
        kvstore,
      });
      process.exit(forced || !clean ? 1 : 0);
    } catch (err) {
      console.error('obyte-bridge shutdown failed:', err);
      process.exit(1);
    }
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

async function performShutdown({
  core,
  srv,
  network,
  mutex,
  db,
  kvstore,
  killTimeoutMs = 15000,
  httpTimeoutMs = 3000,
  coreTimeoutMs = 4000,
  mutexTimeoutMs = 4000,
  dbCloseTimeoutMs = 2000,
}) {
  const closeWithTimeout = (fn, label) =>
    new Promise(resolve => {
      let done = false;
      let timer = setTimeout(() => {
        if (!done) {
          done = true;
          console.error(`obyte-bridge shutdown: ${label} timed out after ${dbCloseTimeoutMs}ms`);
          resolve(false);
        }
      }, dbCloseTimeoutMs);
      timer.unref?.();
      try {
        fn(err => {
          if (!done) {
            done = true;
            clearTimeout(timer);
            if (err) {
              console.error(`obyte-bridge shutdown: ${label} failed:`, err);
              resolve(false);
            } else {
              resolve(true);
            }
          }
        });
      } catch (err) {
        if (!done) {
          done = true;
          clearTimeout(timer);
          console.error(`obyte-bridge shutdown: ${label} threw:`, err);
          resolve(false);
        }
      }
    });

  let killTimer = null;
  let forced = false;
  let clean = true;
  await Promise.race([
    (async () => {
      // Mark bridge closing and drop incoming P2P WebSocket connections FIRST so
      // incoming joints stop contending for Ocore's `handleJoint` mutex during shutdown.
      if (core) core.closing = true;
      if (network && typeof network.closeAllWsConnections === 'function') {
        await Promise.resolve()
          .then(() => network.closeAllWsConnections())
          .catch(err => {
            clean = false;
            console.error(err);
          });
      }
      if (srv && typeof srv.close === 'function') {
        try {
          const closeRes = await srv.close({ httpTimeoutMs, coreTimeoutMs });
          if (closeRes && closeRes.drained === false) {
            clean = false;
          }
        } catch (err) {
          clean = false;
          console.error(err);
        }
      } else if (core && typeof core.drainAndClose === 'function') {
        try {
          const drainRes = await core.drainAndClose(coreTimeoutMs);
          if (drainRes && drainRes.drained === false) {
            clean = false;
          }
        } catch (err) {
          clean = false;
          console.error(err);
        }
      }
      const unlock = await new Promise(resolve => {
        let settled = false;
        const guardTimer = setTimeout(() => {
          if (!settled) {
            settled = true;
            resolve(null);
          }
        }, mutexTimeoutMs);
        guardTimer.unref?.();
        mutex.lock(['handleJoint', 'write', 'aa_triggers'], fn => {
          if (settled) {
            // Mutex granted after timeout: release immediately so we do not hold it forever.
            fn();
            return;
          }
          settled = true;
          clearTimeout(guardTimer);
          resolve(fn);
        });
      });
      if (typeof unlock === 'function') {
        try {
          if (db && typeof db.close === 'function') {
            const dbClosed = await closeWithTimeout(cb => db.close(cb), 'db.close()');
            if (!dbClosed) clean = false;
          }
          if (kvstore && typeof kvstore.close === 'function') {
            const kvClosed = await closeWithTimeout(cb => kvstore.close(cb), 'kvstore.close()');
            if (!kvClosed) clean = false;
          }
        } finally {
          unlock();
        }
      } else {
        clean = false;
        console.error(
          `obyte-bridge shutdown: Ocore mutex did not drain within ${mutexTimeoutMs}ms; skipping db.close()`,
        );
      }
    })(),
    new Promise(resolve => {
      killTimer = setTimeout(() => {
        forced = true;
        clean = false;
        console.error(`obyte-bridge shutdown: forced exit after ${killTimeoutMs}ms`);
        resolve();
      }, killTimeoutMs);
      killTimer.unref?.();
    }),
  ]);
  if (killTimer) clearTimeout(killTimer);
  return { forced, clean };
}

module.exports = { performShutdown, normalizeTestnetEnv };

if (require.main === module) {
  main().catch(err => {
    console.error(err);
    process.exit(1);
  });
}
