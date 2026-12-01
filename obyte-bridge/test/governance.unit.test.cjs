'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert/strict');

const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'ochain-gov-unit-'));
fs.mkdirSync(path.join(tmpHome, 'Library', 'Application Support'), { recursive: true });
process.env.HOME = tmpHome;

const aaValidation = require('ocore/aa_validation');
const constants = require('ocore/constants');
const protocolConstants = require('../../contracts/protocol-constants.json');
const {
  parseGovernanceDefinition,
  parseOscriptWithAddress,
  getGovernanceAAAddress,
  loadGovernanceOscript,
} = require('../../contracts/governance.cjs');

test.after(() => {
  fs.rmSync(tmpHome, { recursive: true, force: true });
});

test('governance.oscript parses cleanly via ocore/formula/parse_ojson and matches protocol-constants.json', async () => {
  const src = loadGovernanceOscript();
  assert.ok(src.includes('register_block_producer'));
  assert.ok(src.includes('update_active_producer_profile'));
  assert.ok(src.includes('create_chain'));
  assert.ok(src.includes('cancel_proposal'));
  assert.ok(src.includes('activate_proposal'));
  assert.ok(!src.includes('propose_change'));
  assert.ok(!src.includes('initial_block_producer'));
  assert.ok(!src.includes('stake_lock_timestamp'));
  assert.ok(!src.includes('batch_archive_url'));
  assert.ok(!src.includes('unit[trigger.unit]'));
  assert.ok(src.includes(`$OPERATING_FEE_BYTES = ${protocolConstants.gov_operating_fee_bytes};`));
  assert.ok(src.includes(`$MIN_STAKE_BYTES = ${protocolConstants.gov_min_stake_bytes};`));
  assert.ok(src.includes(`$MAX_CHAIN_ID = ${protocolConstants.max_chain_id};`));
  assert.ok(src.includes(`$MAX_ACTIVE_VOTES_PER_WALLET = ${protocolConstants.gov_max_locks};`));
  assert.ok(src.includes(`$MAX_COSIGNERS = ${protocolConstants.max_gov_cosigners};`));
  assert.ok(src.includes(`$MAX_PROTOCOL_VERSION_LENGTH = ${protocolConstants.gov_max_version_len};`));
  assert.ok(src.includes(`$MAX_ACTIVATION_DELAY_SECONDS = ${protocolConstants.gov_max_challenge_seconds};`));
  assert.ok(src.includes(`$PROPOSAL_ACTIVATION_WINDOW_SECONDS = ${protocolConstants.gov_proposal_activation_window_seconds};`));
  assert.ok(src.includes('foreach($caller_votes, $MAX_ACTIVE_VOTES_PER_WALLET'));

  const maxPendingProposal = {
    proposed_value: 'A'.repeat(32),
    proposed_at: 9999999999,
    expires_at: 9999999999 + protocolConstants.gov_max_challenge_seconds + protocolConstants.gov_proposal_activation_window_seconds,
    lead: 999999999999999,
    signs: { ['A'.repeat(32)]: 1, ['B'.repeat(32)]: -1 },
  };
  assert.ok(
    JSON.stringify(maxPendingProposal).length <= constants.MAX_STATE_VAR_VALUE_LENGTH,
    `max pending proposal exceeds ${constants.MAX_STATE_VAR_VALUE_LENGTH} bytes`,
  );

  // Verify worst-case JSON lengths of state-var objects stay strictly within Obyte's 1024-byte limit.
  const maxProfile = {
    evm_fee_recipient: `0x${'a'.repeat(40)}`,
    bft_quorum_threshold: protocolConstants.max_gov_cosigners,
    bft_cosigner_pubkeys: Array.from({ length: protocolConstants.max_gov_cosigners }, () => 'f'.repeat(64)).join(','),
    min_gas_fee_policy: `min_gwei=${protocolConstants.max_fee_policy_gwei}`,
    updated_at: 9999999999,
  };
  assert.ok(
    JSON.stringify(maxProfile).length <= constants.MAX_STATE_VAR_VALUE_LENGTH,
    `max block producer profile exceeds ${constants.MAX_STATE_VAR_VALUE_LENGTH} bytes`,
  );
  const maxVotes = {};
  for (let i = 0; i < protocolConstants.gov_max_locks; i++) {
    maxVotes[`${protocolConstants.max_chain_id - i}_producer`] = 'A'.repeat(32);
  }
  assert.ok(
    JSON.stringify(maxVotes).length <= constants.MAX_STATE_VAR_VALUE_LENGTH,
    `max votes map exceeds ${constants.MAX_STATE_VAR_VALUE_LENGTH} bytes`,
  );

  const def = await parseGovernanceDefinition();
  assert.equal(def[0], 'autonomous agent');
  assert.equal(def[1].bounce_fees.base, protocolConstants.gov_bounce_fee_bytes);

  const addr = await getGovernanceAAAddress();
  assert.match(addr, /^[A-Z2-7]{32}$/);
  const parsed = await parseOscriptWithAddress(src);
  assert.equal(parsed.address, addr);
});

test('governance AA definition passes ocore aa_validation within complexity & ops budgets', async () => {
  const def = await parseGovernanceDefinition();
  const readGetterProps = (_aa, _func, cb) => cb(null);
  const evalMci = Math.max(constants.v4UpgradeMci, constants.pemCurvesFixMci || 0) + 1000;
  const err = await new Promise(resolve => {
    aaValidation.validateAADefinition(def, readGetterProps, evalMci, resolve);
  });
  assert.equal(err, null, `AA validation failed: ${err}`);
});
