'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert/strict');
const { once } = require('node:events');

const { OSCRIPT_PATH } = require('../../contracts/governance.cjs');
const protocolConstants = require('../../contracts/protocol-constants.json');
const FEE = protocolConstants.gov_operating_fee_bytes;

async function getFreePort() {
  const srv = net.createServer();
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const { port } = srv.address();
  await new Promise(resolve => srv.close(resolve));
  return port;
}

function fakeCosigners(count, seed) {
  return Array.from({ length: count }, (_, i) =>
    crypto.createHash('sha256').update(`${seed}-${i}`).digest('hex'),
  ).join(',');
}

test('Unified Multi-Sidechain Governance AA lifecycle (direct voting, challenge, update_active_producer_profile, upgrade, safe withdraw)', async () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ochain-aa-live-'));
  const prevNodeConfig = process.env.NODE_CONFIG;
  const networkPort = await getFreePort();
  const testkitCfg = {
    TESTDATA_DIR: path.join(workDir, 'testdata'),
    NETWORK_PORT: networkPort,
  };
  process.env.NODE_CONFIG = JSON.stringify({ 'aa-testkit': testkitCfg });

  const { Testkit } = require('aa-testkit');
  const { Network, Nodes } = Testkit(testkitCfg);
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

  let network;
  try {
    network = await Network.create()
      .with.wallet({ deployer: 100e6 })
      .with.wallet({ bpA: 10e6 })
      .with.wallet({ bpB: 10e6 })
      .with.wallet({ alice: 10e6 })
      .with.wallet({ bob: 10e6 })
      .with.agent({ governance: OSCRIPT_PATH })
      .run();

    const aa = network.agent.governance;
    const { deployer, bpA, bpB, alice, bob } = network.wallet;
    const bpAAddr = await bpA.getAddress();
    const bpBAddr = await bpB.getAddress();
    const aliceAddr = await alice.getAddress();
    const cosignersA = fakeCosigners(5, 'bpA');
    const cosignersB = fakeCosigners(10, 'bpB-max');
    const cosignersB2 = fakeCosigners(5, 'bpB-rotated');
    const cosignersB3 = fakeCosigners(5, 'bpB-partial');
    // Use an all-decimal-digit genesis hash to prove Oscript never auto-coerces it to a JSON number!
    const gh1 = '11'.repeat(32);
    const gh2 = 'bb'.repeat(32);

    async function trigger(wallet, amount, data) {
      const res = await wallet.triggerAaWithData({ toAddress: aa, amount, data });
      assert.ok(res.unit, `trigger failed: ${res.error}`);
      await network.witnessUntilStable(res.unit);
      const { response } = await network.getAaResponseToUnit(res.unit);
      return response;
    }

    // Invalid optional fields (0 / "" / omitted threshold with >1 cosigner) must bounce.
    const badMissingThresh = await trigger(bpA, FEE, {
      action: 'register_block_producer',
      evm_fee_recipient: '0x1111111111111111111111111111111111111111',
      bft_cosigner_pubkeys: cosignersA,
    });
    assert.equal(badMissingThresh.bounced, true);

    const badEmptyPolicy = await trigger(bpA, FEE, {
      action: 'register_block_producer',
      evm_fee_recipient: '0x1111111111111111111111111111111111111111',
      bft_quorum_threshold: 3,
      bft_cosigner_pubkeys: cosignersA,
      min_gas_fee_policy: '',
    });
    assert.equal(badEmptyPolicy.bounced, true);

    const regA = await trigger(bpA, FEE, {
      action: 'register_block_producer',
      evm_fee_recipient: '0x1111111111111111111111111111111111111111',
      bft_quorum_threshold: 3,
      bft_cosigner_pubkeys: cosignersA,
      min_gas_fee_policy: 'min_gwei=1',
    });
    assert.equal(regA.bounced, false, regA.response?.error);
    assert.equal(regA.response.responseVars.event, 'register_block_producer');

    // Exercise maximum-size producer profile (10 cosigners, 15-char fee policy).
    const regB = await trigger(bpB, FEE, {
      action: 'register_block_producer',
      evm_fee_recipient: '0x2222222222222222222222222222222222222222',
      bft_quorum_threshold: 7,
      bft_cosigner_pubkeys: cosignersB,
      min_gas_fee_policy: 'min_gwei=999999',
    });
    assert.equal(regB.bounced, false, regB.response?.error);

    // Unregistered caller, empty protocol_version, or missing genesis_hash bounces on create_chain.
    const badChain = await trigger(alice, FEE, {
      action: 'create_chain',
      chain_id: 133701,
      genesis_hash: `0x${gh1}`,
      protocol_version: 'v1.0.0',
      activation_delay_seconds: 30,
    });
    assert.equal(badChain.bounced, true);

    const badEmptyVerChain = await trigger(bpA, FEE, {
      action: 'create_chain',
      chain_id: 133701,
      genesis_hash: `0x${gh1}`,
      protocol_version: '',
      activation_delay_seconds: 30,
    });
    assert.equal(badEmptyVerChain.bounced, true);

    const missingGhChain = await trigger(bpA, FEE, {
      action: 'create_chain',
      chain_id: 133701,
      protocol_version: 'v1.0.0',
      activation_delay_seconds: 30,
    });
    assert.equal(missingGhChain.bounced, true);

    const c1 = await trigger(bpA, FEE, {
      action: 'create_chain',
      chain_id: 133701,
      genesis_hash: `0x${gh1}`,
      protocol_version: 'v1.0.0',
      activation_delay_seconds: 30,
    });
    assert.equal(c1.bounced, false, c1.response?.error);
    assert.equal(c1.response.responseVars.active_block_producer, bpAAddr);
    assert.equal(c1.response.responseVars.genesis_hash, `0x${gh1}`);
    assert.equal(c1.response.responseVars.epoch, 1);

    const c2 = await trigger(bpA, FEE, {
      action: 'create_chain',
      chain_id: 133702,
      genesis_hash: gh2,
      protocol_version: 'v1.0.0',
      activation_delay_seconds: 30,
    });
    assert.equal(c2.bounced, false, c2.response?.error);

    // 1-byte stake deposit below MIN_STAKE bounces.
    const dustDep = await trigger(alice, FEE + 1, { action: 'deposit_stake' });
    assert.equal(dustDep.bounced, true);

    const depAlice = await trigger(alice, 100000 + FEE, { action: 'deposit_stake' });
    assert.equal(depAlice.bounced, false, depAlice.response?.error);
    assert.equal(depAlice.response.responseVars.stake, 100000);

    // 127 x 88-byte unspendable dust outputs (11,176 < bounce_fees.base = 12,000)
    // are below bounce_fees, and multi-output base triggers to the same AA are rejected.
    const dustOutputs = Array.from({ length: 127 }, () => ({ address: aa, amount: 88 }));
    const dustUnitRes = await deployer.sendMulti({
      base_outputs: dustOutputs,
      messages: [{ app: 'data', payload: { action: 'deposit_stake' } }],
    });
    assert.match(String(dustUnitRes.error), /bounce fees/i);

    const multiOutRes = await deployer.sendMulti({
      base_outputs: [
        { address: aa, amount: 88 },
        { address: aa, amount: FEE + 10000 },
      ],
      messages: [{ app: 'data', payload: { action: 'deposit_stake' } }],
    });
    assert.match(String(multiOutRes.error), /more than 1 output to the same AA/i);

    const vA1 = await trigger(alice, FEE, { action: 'vote', chain_id: 133701, subject: 'block_producer', value: bpAAddr });
    const vA2 = await trigger(alice, FEE, { action: 'vote', chain_id: 133702, subject: 'block_producer', value: bpAAddr });
    assert.equal(vA1.bounced, false, vA1.response?.error);
    assert.equal(vA2.bounced, false, vA2.response?.error);

    const vBad = await trigger(alice, FEE, { action: 'vote', chain_id: 133701, subject: 'block_producer', value: aliceAddr });
    assert.equal(vBad.bounced, true);

    // Unstaked caller cannot vote; removed propose_change action bounces as unknown action.
    const unstakedVote = await trigger(deployer, FEE, { action: 'vote', chain_id: 133701, subject: 'block_producer', value: bpBAddr });
    assert.equal(unstakedVote.bounced, true);
    const removedPropose = await trigger(alice, FEE, { action: 'propose_change', chain_id: 133701, subject: 'block_producer', value: bpBAddr });
    assert.equal(removedPropose.bounced, true);

    // Direct voting: Bob's winning vote for bpB (160k vs 100k) immediately starts the challenge period!
    const depBob = await trigger(bob, 160000 + FEE, { action: 'deposit_stake' });
    assert.equal(depBob.bounced, false);
    const vB = await trigger(bob, FEE, { action: 'vote', chain_id: 133701, subject: 'block_producer', value: bpBAddr });
    assert.equal(vB.bounced, false, vB.response?.error);
    assert.equal(vB.response.responseVars.proposed_value, bpBAddr);
    assert.equal(
      vB.response.responseVars.activation_expires_at - vB.response.responseVars.activation_allowed_at,
      protocolConstants.gov_proposal_activation_window_seconds,
    );

    const earlyAct = await trigger(bob, FEE, { action: 'activate_proposal', chain_id: 133701, subject: 'block_producer' });
    assert.equal(earlyAct.bounced, true);

    // Alice tops up her incumbent vote via deposit_stake past Bob's proposal (200k vs 160k).
    // This MUST automatically clear pending_proposal_133701_producer and frozen_proposal_profile_133701_producer!
    const topAlice = await trigger(alice, 100000 + FEE, { action: 'deposit_stake' });
    assert.equal(topAlice.bounced, false, topAlice.response?.error);
    assert.equal(topAlice.response.responseVars.stake, 200000);
    assert.equal(topAlice.response.responseVars.updated_votes, 2);

    const genesisNode = await network.getGenesisNode().ready();
    {
      const { vars } = await genesisNode.readAAStateVars(aa);
      assert.equal(vars['pending_proposal_133701_producer'], undefined);
      assert.equal(vars['frozen_proposal_profile_133701_producer'], undefined);
    }

    // Explicit cancel_proposal now bounces because deposit_stake already auto-cleared the defeated proposal.
    const cancelAlreadyCleared = await trigger(alice, FEE, { action: 'cancel_proposal', chain_id: 133701, subject: 'block_producer' });
    assert.equal(cancelAlreadyCleared.bounced, true);

    // Verify flash-deposit bypass is impossible: even after waiting > activation_delay_seconds (35s)
    // and Bob flash-depositing +100k (260k > Alice's 200k), activate_proposal MUST bounce!
    const ttFlash = await network.timetravel({ shift: '35s' });
    assert.ok(!ttFlash.error, ttFlash.error);
    const flashBob = await trigger(bob, 100000 + FEE, { action: 'deposit_stake' });
    assert.equal(flashBob.bounced, false, flashBob.response?.error);
    const flashAct = await trigger(bob, FEE, { action: 'activate_proposal', chain_id: 133701, subject: 'block_producer' });
    assert.equal(flashAct.bounced, true);
    const flashErr = typeof flashAct.response?.error === 'string'
      ? flashAct.response.error
      : JSON.stringify(flashAct.response?.error);
    assert.match(flashErr, /no pending proposal/i);

    // Bob can immediately withdraw his extra 100k stake (no pointless 1s lock) back down to 160k.
    const wdBobFlash = await trigger(bob, FEE, { action: 'withdraw_stake', amount: 100000 });
    assert.equal(wdBobFlash.bounced, false, wdBobFlash.response?.error);

    // Exercise remove_vote, then switch Alice to bpB and vote v2.0.0 — direct voting starts BOTH proposals immediately!
    const rmVote = await trigger(alice, FEE, { action: 'remove_vote', chain_id: 133702, subject: 'block_producer' });
    assert.equal(rmVote.bounced, false, rmVote.response?.error);
    assert.equal(rmVote.response.responseVars.removed_value, bpAAddr);

    const sw = await trigger(alice, FEE, { action: 'vote', chain_id: 133701, subject: 'block_producer', value: bpBAddr });
    const verVote = await trigger(alice, FEE, { action: 'vote', chain_id: 133701, subject: 'protocol_version', value: 'v2.0.0' });
    assert.equal(sw.bounced, false, sw.response?.error);
    assert.equal(sw.response.responseVars.proposed_value, bpBAddr);
    assert.equal(verVote.bounced, false, verVote.response?.error);
    assert.equal(verVote.response.responseVars.proposed_value, 'v2.0.0');

    // Bait-and-switch protection: bpB updates its global profile AFTER voting started the challenge,
    // and even if a supporter re-votes bpB, activate_proposal MUST activate the frozen snapshot!
    const baitReg = await trigger(bpB, FEE, {
      action: 'register_block_producer',
      evm_fee_recipient: '0x9999999999999999999999999999999999999999',
      bft_quorum_threshold: 1,
      bft_cosigner_pubkeys: cosignersB2.split(',')[0],
      min_gas_fee_policy: 'min_gwei=9',
    });
    assert.equal(baitReg.bounced, false, baitReg.response?.error);
    const revoteDuringChallenge = await trigger(bob, FEE, { action: 'vote', chain_id: 133701, subject: 'block_producer', value: bpBAddr });
    assert.equal(revoteDuringChallenge.bounced, false, revoteDuringChallenge.response?.error);
    assert.equal(revoteDuringChallenge.response.responseVars.proposed_value, undefined);

    const tt = await network.timetravel({ shift: '35s' });
    assert.ok(!tt.error, tt.error);

    const actBp = await trigger(deployer, FEE, { action: 'activate_proposal', chain_id: 133701, subject: 'block_producer' });
    assert.equal(actBp.bounced, false, actBp.response?.error);
    assert.equal(actBp.response.responseVars.event, 'activate_proposal');
    assert.equal(actBp.response.responseVars.genesis_hash, `0x${gh1}`);
    assert.equal(actBp.response.responseVars.active_block_producer, bpBAddr);
    assert.equal(actBp.response.responseVars.evm_fee_recipient, '0x2222222222222222222222222222222222222222');
    assert.equal(actBp.response.responseVars.bft_quorum_threshold, 7);
    assert.equal(actBp.response.responseVars.bft_cosigner_pubkeys, cosignersB);
    assert.equal(actBp.response.responseVars.min_gas_fee_policy, 'min_gwei=999999');
    assert.equal(actBp.response.responseVars.epoch, 2);

    // Only active BP can call update_active_producer_profile, bumping epoch to 3,
    // partial inline updates inherit omitted fields from active_producer_profile_133701 (never downgrading quorum!),
    // empty update syncs from global profile, and subsequent protocol_version upgrade preserves active keys!
    const badUpd = await trigger(bpA, FEE, { action: 'update_active_producer_profile', chain_id: 133701 });
    assert.equal(badUpd.bounced, true);

    const updMeta = await trigger(bpB, FEE, {
      action: 'update_active_producer_profile',
      chain_id: 133701,
      evm_fee_recipient: '0x2222222222222222222222222222222222222222',
      bft_quorum_threshold: 3,
      bft_cosigner_pubkeys: cosignersB2,
      min_gas_fee_policy: 'min_gwei=5',
    });
    assert.equal(updMeta.bounced, false, updMeta.response?.error);
    assert.equal(updMeta.response.responseVars.event, 'update_active_producer_profile');
    assert.equal(updMeta.response.responseVars.genesis_hash, `0x${gh1}`);
    assert.equal(updMeta.response.responseVars.epoch, 3);
    assert.equal(updMeta.response.responseVars.bft_cosigner_pubkeys, cosignersB2);
    assert.equal(updMeta.response.responseVars.min_gas_fee_policy, 'min_gwei=5');

    // Partial inline update (only rotating cosigner keys) must keep threshold=3, fee_policy, fee_recipient!
    const partialUpd = await trigger(bpB, FEE, {
      action: 'update_active_producer_profile',
      chain_id: 133701,
      bft_cosigner_pubkeys: cosignersB3,
    });
    assert.equal(partialUpd.bounced, false, partialUpd.response?.error);
    assert.equal(partialUpd.response.responseVars.epoch, 4);
    assert.equal(partialUpd.response.responseVars.bft_quorum_threshold, 3);
    assert.equal(partialUpd.response.responseVars.bft_cosigner_pubkeys, cosignersB3);
    assert.equal(partialUpd.response.responseVars.min_gas_fee_policy, 'min_gwei=5');

    const actVer = await trigger(deployer, FEE, { action: 'activate_proposal', chain_id: 133701, subject: 'protocol_version' });
    assert.equal(actVer.bounced, false, actVer.response?.error);
    assert.equal(actVer.response.responseVars.genesis_hash, `0x${gh1}`);
    assert.equal(actVer.response.responseVars.active_protocol_version, 'v2.0.0');
    assert.equal(actVer.response.responseVars.epoch, 5);
    assert.equal(actVer.response.responseVars.bft_quorum_threshold, 3);
    assert.equal(actVer.response.responseVars.bft_cosigner_pubkeys, cosignersB3);
    assert.equal(actVer.response.responseVars.min_gas_fee_policy, 'min_gwei=5');

    // Empty update_active_producer_profile syncs from bpB's global profile (set earlier by baitReg).
    const syncGlobal = await trigger(bpB, FEE, { action: 'update_active_producer_profile', chain_id: 133701 });
    assert.equal(syncGlobal.bounced, false, syncGlobal.response?.error);
    assert.equal(syncGlobal.response.responseVars.epoch, 6);
    assert.equal(syncGlobal.response.responseVars.evm_fee_recipient, '0x9999999999999999999999999999999999999999');
    assert.equal(syncGlobal.response.responseVars.min_gas_fee_policy, 'min_gwei=9');

    const wdPart = await trigger(alice, FEE, { action: 'withdraw_stake', amount: 50000 });
    assert.equal(wdPart.bounced, false, wdPart.response?.error);
    assert.equal(wdPart.response.responseVars.stake, 150000);
    assert.equal(wdPart.response.responseVars.staker, aliceAddr);

    // Partial withdraw leaving < MIN_STAKE bounces.
    const wdLeaveDust = await trigger(alice, FEE, { action: 'withdraw_stake', amount: 145000 });
    assert.equal(wdLeaveDust.bounced, true);

    const wdFull = await trigger(alice, FEE, { action: 'withdraw_stake', amount: 150000 });
    assert.equal(wdFull.bounced, false, wdFull.response?.error);
    assert.equal(wdFull.response.responseVars.stake, 0);

    const { vars } = await genesisNode.readAAStateVars(aa);
    assert.equal(vars[`stake_${aliceAddr}`], 0);
    assert.equal(vars[`votes_${aliceAddr}`], undefined);
    assert.equal(vars['frozen_proposal_profile_133701_producer'], undefined);
    assert.equal(vars['pending_proposal_133701_producer'], undefined);
    assert.equal(vars['active_producer_profile_133701'].evm_fee_recipient, '0x9999999999999999999999999999999999999999');
    assert.equal(vars[`vote_weight_133701_producer_${bpBAddr}`], 160000);
    assert.equal(vars[`vote_weight_133702_producer_${bpAAddr}`], 0);
  } finally {
    Nodes.ObyteHub.prototype.runChild = origRunChild;
    if (network) await network.stop();
    if (prevNodeConfig === undefined) delete process.env.NODE_CONFIG;
    else process.env.NODE_CONFIG = prevNodeConfig;
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test('Governance AA security invariants: proposal auto-clear/overtake/expiry, per-chain profile isolation, and 1->N quorum threshold', async () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ochain-aa-sec-'));
  const prevNodeConfig = process.env.NODE_CONFIG;
  const networkPort = await getFreePort();
  const testkitCfg = {
    TESTDATA_DIR: path.join(workDir, 'testdata'),
    NETWORK_PORT: networkPort,
  };
  process.env.NODE_CONFIG = JSON.stringify({ 'aa-testkit': testkitCfg });

  const { Testkit } = require('aa-testkit');
  const { Network, Nodes } = Testkit(testkitCfg);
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

  let network;
  try {
    network = await Network.create()
      .with.wallet({ bpA: 10e6 })
      .with.wallet({ bpB: 10e6 })
      .with.wallet({ bpC: 10e6 })
      .with.wallet({ alice: 10e6 })
      .with.wallet({ bob: 10e6 })
      .with.agent({ governance: OSCRIPT_PATH })
      .run();

    const aa = network.agent.governance;
    const { bpA, bpB, bpC, alice, bob } = network.wallet;
    const bpAAddr = await bpA.getAddress();
    const bpBAddr = await bpB.getAddress();
    const bpCAddr = await bpC.getAddress();
    const cosignerA1 = fakeCosigners(1, 'sec-bpA-1');
    const cosignersA3 = fakeCosigners(3, 'sec-bpA-3');
    const cosignerB1 = fakeCosigners(1, 'sec-bpB-1');
    const cosignerC1 = fakeCosigners(1, 'sec-bpC-1');
    const gh1 = 'aa'.repeat(32);
    const gh2 = 'cc'.repeat(32);

    async function trigger(wallet, amount, data) {
      const res = await wallet.triggerAaWithData({ toAddress: aa, amount, data });
      assert.ok(res.unit, `trigger failed: ${res.error}`);
      await network.witnessUntilStable(res.unit);
      const { response } = await network.getAaResponseToUnit(res.unit);
      return response;
    }

    const genesisNode = await network.getGenesisNode().ready();

    // Unknown action without chain_id bounces with 'unknown action'.
    const unknownNoChain = await trigger(bpA, FEE, { action: 'no_such_action' });
    assert.equal(unknownNoChain.bounced, true);
    const unknownErr = typeof unknownNoChain.response?.error === 'string'
      ? unknownNoChain.response.error
      : JSON.stringify(unknownNoChain.response?.error);
    assert.match(unknownErr, /unknown action/i);

    const regA = await trigger(bpA, FEE, {
      action: 'register_block_producer',
      evm_fee_recipient: '0x1111111111111111111111111111111111111111',
      bft_quorum_threshold: 1,
      bft_cosigner_pubkeys: cosignerA1,
      min_gas_fee_policy: 'min_gwei=1',
    });
    assert.equal(regA.bounced, false, regA.response?.error);

    const regB = await trigger(bpB, FEE, {
      action: 'register_block_producer',
      evm_fee_recipient: '0x2222222222222222222222222222222222222222',
      bft_quorum_threshold: 1,
      bft_cosigner_pubkeys: cosignerB1,
      min_gas_fee_policy: 'min_gwei=1',
    });
    assert.equal(regB.bounced, false, regB.response?.error);

    const regC = await trigger(bpC, FEE, {
      action: 'register_block_producer',
      evm_fee_recipient: '0x4444444444444444444444444444444444444444',
      bft_quorum_threshold: 1,
      bft_cosigner_pubkeys: cosignerC1,
      min_gas_fee_policy: 'min_gwei=2',
    });
    assert.equal(regC.bounced, false, regC.response?.error);

    // Create two chains with bpA as initial BP (all-zero genesis_hash must bounce).
    const zeroGhChain = await trigger(bpA, FEE, {
      action: 'create_chain',
      chain_id: 233701,
      genesis_hash: `0x${'00'.repeat(32)}`,
      protocol_version: 'v1.0.0',
      activation_delay_seconds: 30,
    });
    assert.equal(zeroGhChain.bounced, true);

    const c1 = await trigger(bpA, FEE, {
      action: 'create_chain',
      chain_id: 233701,
      genesis_hash: `0x${gh1}`,
      protocol_version: 'v1.0.0',
      activation_delay_seconds: 30,
    });
    assert.equal(c1.bounced, false, c1.response?.error);
    const c2 = await trigger(bpA, FEE, {
      action: 'create_chain',
      chain_id: 233702,
      genesis_hash: `0x${gh2}`,
      protocol_version: 'v1.0.0',
      activation_delay_seconds: 30,
    });
    assert.equal(c2.bounced, false, c2.response?.error);

    // Partial update expanding 1 -> 3 cosigners without explicit bft_quorum_threshold must bounce!
    const badExpand = await trigger(bpA, FEE, {
      action: 'update_active_producer_profile',
      chain_id: 233701,
      bft_cosigner_pubkeys: cosignersA3,
    });
    assert.equal(badExpand.bounced, true);

    // Providing explicit bft_quorum_threshold succeeds.
    const goodExpand = await trigger(bpA, FEE, {
      action: 'update_active_producer_profile',
      chain_id: 233701,
      bft_cosigner_pubkeys: cosignersA3,
      bft_quorum_threshold: 2,
      evm_fee_recipient: '0x3333333333333333333333333333333333333333',
      min_gas_fee_policy: 'min_gwei=7',
    });
    assert.equal(goodExpand.bounced, false, goodExpand.response?.error);
    assert.equal(goodExpand.response.responseVars.bft_quorum_threshold, 2);

    // Per-chain update on 233701 must NOT overwrite global block_producer_profile_<bpA> or chain 233702.
    {
      const { vars } = await genesisNode.readAAStateVars(aa);
      assert.equal(vars[`block_producer_profile_${bpAAddr}`].evm_fee_recipient, '0x1111111111111111111111111111111111111111');
      assert.equal(vars[`block_producer_profile_${bpAAddr}`].bft_quorum_threshold, 1);
      assert.equal(vars[`block_producer_profile_${bpAAddr}`].min_gas_fee_policy, 'min_gwei=1');
      assert.equal(vars['active_producer_profile_233702'].evm_fee_recipient, '0x1111111111111111111111111111111111111111');
      assert.equal(vars['active_producer_profile_233701'].evm_fee_recipient, '0x3333333333333333333333333333333333333333');
    }

    // Dust-plant-and-withdraw auto-clears: Alice votes bpB (20k > 0 -> pending starts),
    // partial withdraw (10k) keeps pending alive with lead=10k, full withdraw (10k) auto-clears pending + frozen!
    const depAlice = await trigger(alice, 20000 + FEE, { action: 'deposit_stake' });
    assert.equal(depAlice.bounced, false, depAlice.response?.error);
    const vAliceBpB = await trigger(alice, FEE, { action: 'vote', chain_id: 233701, subject: 'block_producer', value: bpBAddr });
    assert.equal(vAliceBpB.bounced, false, vAliceBpB.response?.error);
    assert.equal(vAliceBpB.response.responseVars.proposed_value, bpBAddr);

    const wdHalf = await trigger(alice, FEE, { action: 'withdraw_stake', amount: 10000 });
    assert.equal(wdHalf.bounced, false, wdHalf.response?.error);
    {
      const { vars } = await genesisNode.readAAStateVars(aa);
      assert.equal(vars['pending_proposal_233701_producer'].lead, 10000);
      assert.ok(vars['frozen_proposal_profile_233701_producer']);
    }

    const wdRest = await trigger(alice, FEE, { action: 'withdraw_stake', amount: 10000 });
    assert.equal(wdRest.bounced, false, wdRest.response?.error);
    {
      const { vars } = await genesisNode.readAAStateVars(aa);
      assert.equal(vars['pending_proposal_233701_producer'], undefined);
      assert.equal(vars['frozen_proposal_profile_233701_producer'], undefined);
    }

    // Auto-clear on opposing vote AND minority incumbent top-up must NOT grief-cancel a winning proposal,
    // while incumbent top-up that ties/outvotes MUST auto-clear pending_proposal and frozen_proposal_profile!
    const depBob = await trigger(bob, 40000 + FEE, { action: 'deposit_stake' });
    assert.equal(depBob.bounced, false, depBob.response?.error);
    const vBob = await trigger(bob, FEE, { action: 'vote', chain_id: 233701, subject: 'block_producer', value: bpBAddr });
    assert.equal(vBob.bounced, false, vBob.response?.error);
    assert.equal(vBob.response.responseVars.proposed_value, bpBAddr);

    // Alice deposits 10k and votes for incumbent bpA (10k < 40k): Bob's proposal stays active!
    const depAlice2 = await trigger(alice, 10000 + FEE, { action: 'deposit_stake' });
    assert.equal(depAlice2.bounced, false, depAlice2.response?.error);
    const vAliceIncumbent = await trigger(alice, FEE, { action: 'vote', chain_id: 233701, subject: 'block_producer', value: bpAAddr });
    assert.equal(vAliceIncumbent.bounced, false, vAliceIncumbent.response?.error);
    // Alice tops up +10k (20k < 40k): minority incumbent deposit_stake MUST NOT cancel Bob's winning proposal!
    const topAliceMinority = await trigger(alice, 10000 + FEE, { action: 'deposit_stake' });
    assert.equal(topAliceMinority.bounced, false, topAliceMinority.response?.error);
    {
      const { vars } = await genesisNode.readAAStateVars(aa);
      assert.ok(vars['pending_proposal_233701_producer'], 'minority deposit_stake must not cancel winning proposal');
      assert.equal(vars['pending_proposal_233701_producer'].lead, 20000);
      assert.ok(vars['frozen_proposal_profile_233701_producer']);
    }
    // Alice tops up +20k (40k == 40k exact tie): MUST auto-clear pending_proposal AND frozen_proposal_profile!
    const topAliceTie = await trigger(alice, 20000 + FEE, { action: 'deposit_stake' });
    assert.equal(topAliceTie.bounced, false, topAliceTie.response?.error);
    {
      const { vars } = await genesisNode.readAAStateVars(aa);
      assert.equal(vars['pending_proposal_233701_producer'], undefined);
      assert.equal(vars['frozen_proposal_profile_233701_producer'], undefined);
    }

    // Challenger overtake via direct vote: Alice tops up to 50k on bpA (still outvoting Bob's 40k on bpB),
    // then switches to bpC (50k > 40k bpB and > 0 bpA), starting bpC's pending_proposal with frozen bpC profile.
    const topAlice50 = await trigger(alice, 10000 + FEE, { action: 'deposit_stake' });
    assert.equal(topAlice50.bounced, false, topAlice50.response?.error);
    // Re-vote bpB while Bob (40k) < Alice (50k on bpA): must NOT start proposal.
    const revoteLosing = await trigger(bob, FEE, { action: 'vote', chain_id: 233701, subject: 'block_producer', value: bpBAddr });
    assert.equal(revoteLosing.bounced, false, revoteLosing.response?.error);
    assert.equal(revoteLosing.response.responseVars.proposed_value, undefined);

    // Alice switches from bpA to bpC (50k vs 0 incumbent, > 40k bpB) -> starts bpC pending_proposal!
    const switchToC = await trigger(alice, FEE, { action: 'vote', chain_id: 233701, subject: 'block_producer', value: bpCAddr });
    assert.equal(switchToC.bounced, false, switchToC.response?.error);
    assert.equal(switchToC.response.responseVars.proposed_value, bpCAddr);
    // Bob tops up +20k (60k > 50k bpC) and re-votes bpB -> bpB overtakes bpC!
    const topBob60 = await trigger(bob, 20000 + FEE, { action: 'deposit_stake' });
    assert.equal(topBob60.bounced, false, topBob60.response?.error);
    const overtakeB = await trigger(bob, FEE, { action: 'vote', chain_id: 233701, subject: 'block_producer', value: bpBAddr });
    assert.equal(overtakeB.bounced, false, overtakeB.response?.error);
    assert.equal(overtakeB.response.responseVars.proposed_value, bpBAddr);
    {
      const { vars } = await genesisNode.readAAStateVars(aa);
      assert.equal(vars['pending_proposal_233701_producer'].proposed_value, bpBAddr);
      assert.equal(vars['pending_proposal_233701_producer'].lead, 60000);
      assert.equal(vars['frozen_proposal_profile_233701_producer'].evm_fee_recipient, '0x2222222222222222222222222222222222222222');
    }

    // Proposal activation window expiry + cancel_proposal on expired winning proposal + direct re-vote refresh!
    const vVer = await trigger(alice, FEE, { action: 'vote', chain_id: 233701, subject: 'protocol_version', value: 'v2.0.0' });
    assert.equal(vVer.bounced, false, vVer.response?.error);
    assert.equal(vVer.response.responseVars.proposed_value, 'v2.0.0');
    assert.equal(
      vVer.response.responseVars.activation_expires_at - vVer.response.responseVars.activation_allowed_at,
      protocolConstants.gov_proposal_activation_window_seconds,
    );

    // Advance past activation_delay_seconds (30s) + activation window (7d = 604800s).
    const ttExpire = await network.timetravel({ shift: '8d' });
    assert.ok(!ttExpire.error, ttExpire.error);

    const actExpired = await trigger(alice, FEE, { action: 'activate_proposal', chain_id: 233701, subject: 'protocol_version' });
    assert.equal(actExpired.bounced, true);

    // Even though v2.0.0 still has winning votes, cancel_proposal succeeds because the window expired!
    const cancelExpired = await trigger(bob, FEE, { action: 'cancel_proposal', chain_id: 233701, subject: 'protocol_version' });
    assert.equal(cancelExpired.bounced, false, cancelExpired.response?.error);
    assert.equal(cancelExpired.response.responseVars.cancelled_value, 'v2.0.0');

    // Re-voting v2.0.0 after expiry starts a fresh activation window!
    const vVerFresh = await trigger(alice, FEE, { action: 'vote', chain_id: 233701, subject: 'protocol_version', value: 'v2.0.0' });
    assert.equal(vVerFresh.bounced, false, vVerFresh.response?.error);
    assert.equal(vVerFresh.response.responseVars.proposed_value, 'v2.0.0');
    await network.timetravel({ shift: '35s' });
    const actFresh = await trigger(alice, FEE, { action: 'activate_proposal', chain_id: 233701, subject: 'protocol_version' });
    assert.equal(actFresh.bounced, false, actFresh.response?.error);
    assert.equal(actFresh.response.responseVars.active_protocol_version, 'v2.0.0');
  } finally {
    Nodes.ObyteHub.prototype.runChild = origRunChild;
    if (network) await network.stop();
    if (prevNodeConfig === undefined) delete process.env.NODE_CONFIG;
    else process.env.NODE_CONFIG = prevNodeConfig;
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
