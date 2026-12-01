'use strict';

const fs = require('node:fs');
const { execFileSync } = require('node:child_process');
const { setTimeout: sleep } = require('node:timers/promises');
const { getGovernanceAAAddress } = require('../../contracts/governance.cjs');

const DEFAULT_BRIDGE_URL = 'http://127.0.0.1:8651';
const DEFAULT_SYNC_TIMEOUT_MS = 15 * 60 * 1000;
const DEFAULT_POLL_MS = 3000;

async function waitForBridgeSynced({
  bridgeUrl = process.env.BRIDGE_URL || DEFAULT_BRIDGE_URL,
  timeoutMs = Number(process.env.OCHAIN_INIT_SYNC_TIMEOUT_MS || DEFAULT_SYNC_TIMEOUT_MS),
  pollMs = Number(process.env.OCHAIN_INIT_POLL_MS || DEFAULT_POLL_MS),
} = {}) {
  const effectiveTimeoutMs = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_SYNC_TIMEOUT_MS;
  const effectivePollMs = Number.isFinite(pollMs) && pollMs > 0 ? pollMs : DEFAULT_POLL_MS;
  const healthUrl = `${bridgeUrl.replace(/\/+$/, '')}/health`;
  const deadline = Date.now() + effectiveTimeoutMs;
  let lastLoggedState = '';
  let lastLogAt = 0;
  let lastSnapshot = null;

  while (true) {
    try {
      const res = await fetch(healthUrl, { signal: AbortSignal.timeout(5000) });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      lastSnapshot = data;
      const stableMci = Number(data?.stable_mci);
      const catchingUp = data?.catching_up !== false;
      const isSynced = data?.synced === true;
      const connectedPeers = data?.connected_peers;
      const hasPeers =
        connectedPeers === undefined ||
        connectedPeers === null ||
        (Number.isFinite(Number(connectedPeers)) && Number(connectedPeers) > 0);
      const tipAgeSecs = data?.tip_age_secs;
      const address = typeof data?.address === 'string' ? data.address : '';
      if (
        !catchingUp &&
        isSynced &&
        hasPeers &&
        Number.isSafeInteger(stableMci) &&
        stableMci > 0 &&
        address.length > 0
      ) {
        console.log(
          `[init] Obyte bridge synced (address=${address}, stable_mci=${stableMci}, connected_peers=${connectedPeers ?? 'n/a'}, tip_age_secs=${tipAgeSecs ?? 'n/a'})`,
        );
        return { address, stable_mci: stableMci };
      }
      const stateKey = `${catchingUp}:${isSynced}:${connectedPeers ?? 'n/a'}:${Number.isFinite(stableMci) ? stableMci : 0}:${Boolean(address)}`;
      const now = Date.now();
      if (stateKey !== lastLoggedState || now - lastLogAt >= 15000) {
        console.log(
          `[init] waiting for Obyte bridge catchup (synced=${isSynced}, catching_up=${catchingUp}, connected_peers=${connectedPeers ?? 'n/a'}, tip_age_secs=${tipAgeSecs ?? 'n/a'}, stable_mci=${Number.isFinite(stableMci) ? stableMci : 0}, has_address=${Boolean(address)})`,
        );
        lastLoggedState = stateKey;
        lastLogAt = now;
      }
    } catch (err) {
      const now = Date.now();
      if (now - lastLogAt >= 15000) {
        console.log(`[init] waiting for Obyte bridge health (${err?.message || err})`);
        lastLogAt = now;
      }
    }

    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error(
        `Timed out after ${effectiveTimeoutMs}ms waiting for Obyte bridge catchup (last snapshot: ${JSON.stringify(lastSnapshot)})`,
      );
    }
    await sleep(Math.min(effectivePollMs, remaining));
  }
}

async function init() {
  const dir = '/var/lib/ochain/chain';
  if (fs.existsSync(dir + '/genesis.json') && fs.existsSync(dir + '/ochain-config.json')) return;
  const { address, stable_mci } = await waitForBridgeSynced();
  const { pubkey_hex } = JSON.parse(execFileSync('ochain-node', ['keygen'], { encoding: 'utf8' }));
  execFileSync('ochain-node', [
    'genesis', '--chain-id', '133701', '--start-mci', String(stable_mci),
    '--gov-aa', await getGovernanceAAAddress(),
    '--initial-bp-obyte', address, '--cosigners', pubkey_hex,
    '--fee-recipient', '0x1111111111111111111111111111111111111111', '--out-dir', dir,
  ], { stdio: 'inherit' });
}

if (require.main === module) {
  init().catch(err => { console.error(err); process.exitCode = 1; });
}

module.exports = { waitForBridgeSynced, init };
