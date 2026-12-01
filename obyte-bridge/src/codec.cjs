'use strict';

const crypto = require('node:crypto');
const objectHash = require('ocore/object_hash');
const PROTO = require('../../contracts/protocol-constants.json');

const BATCH_APP_TAG = PROTO.batch_app_tag;
const FORCE_APP_TAG = PROTO.force_app_tag;
const MAX_CHAIN_ID = PROTO.max_chain_id;
const MAX_BATCH_BLOB_BYTES = PROTO.max_batch_blob_bytes;
const MAX_PEASANT_BLOB_BYTES = PROTO.max_peasant_blob_bytes;
const MAX_FORCE_RAW_TX_BYTES = PROTO.max_force_raw_tx_bytes;
const MAX_PERMANENT_L1_UNIT_BYTES = PROTO.max_permanent_l1_unit_bytes;
const MAX_L1_UNIT_FEE_BYTES = PROTO.max_l1_unit_fee_bytes;
const GOV_OPERATING_FEE_BYTES = PROTO.gov_operating_fee_bytes;

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function sha256B64(buf) {
  return crypto.createHash('sha256').update(buf).digest('base64');
}

function isSha256Hex(val) {
  return typeof val === 'string' && /^[0-9a-f]{64}$/.test(val);
}

function decodeB64_32(val, fieldName) {
  if (typeof val !== 'string' || val.length !== 44) {
    throw new Error(`${fieldName} must be 44-char base64`);
  }
  const buf = Buffer.from(val, 'base64');
  if (buf.length !== 32 || buf.toString('base64') !== val) {
    throw new Error(`${fieldName} must be canonical 32-byte base64`);
  }
  return buf;
}

function b64ToHex32(val, fieldName) {
  return decodeB64_32(val, fieldName).toString('hex');
}

function popcount32(n) {
  let x = n >>> 0;
  x = x - ((x >>> 1) & 0x55555555);
  x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
  return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

function normalizeHex32(val, fieldName) {
  if (typeof val !== 'string') throw new Error(`${fieldName} must be string`);
  const s = val.startsWith('0x') ? val.slice(2).toLowerCase() : val.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(s)) throw new Error(`${fieldName} must be 32-byte hex`);
  return `0x${s}`;
}

function normalizeEthAddress(val, fieldName) {
  if (typeof val !== 'string') throw new Error(`${fieldName} must be string`);
  const lower = val.toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(lower)) throw new Error(`${fieldName} must be 20-byte 0x hex address`);
  return lower;
}

function isValidAaAddress(aa) {
  return typeof aa === 'string' && /^[A-Z2-7]{32}$/.test(aa);
}

function isValidGovAaParam(govAa) {
  return typeof govAa === 'string' && /^[A-Za-z0-9]{1,64}$/.test(govAa);
}

function parseChainId(value) {
  if (typeof value !== 'number' && typeof value !== 'string') return null;
  if (typeof value === 'string' && !/^[1-9][0-9]*$/.test(value)) return null;
  const id = Number(value);
  return Number.isSafeInteger(id) && id >= 1 && id <= MAX_CHAIN_ID ? id : null;
}

function scalarInteger(value, fieldName) {
  if (typeof value === 'string') {
    if (!/^(0|[1-9][0-9]*)$/.test(value)) {
      throw new Error(`invalid ${fieldName}`);
    }
    const n = Number(value);
    if (!Number.isSafeInteger(n)) throw new Error(`invalid ${fieldName}`);
    return n;
  }
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`invalid ${fieldName}`);
  }
  return value;
}

function validateBatchManifest(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('batch manifest must be object');
  }
  if (raw.app !== BATCH_APP_TAG) {
    throw new Error(`invalid batch manifest app: ${raw.app}`);
  }
  const chain_id = parseChainId(raw.chain_id);
  const epoch = scalarInteger(raw.epoch, 'epoch');
  const view = raw.view === undefined ? 0 : scalarInteger(raw.view, 'view');
  const from_height = scalarInteger(raw.from_height, 'from_height');
  const to_height = raw.to_height === undefined
    ? from_height
    : scalarInteger(raw.to_height, 'to_height');
  if (chain_id === null) throw new Error('invalid chain_id');
  if (from_height < 1) throw new Error('invalid from_height');
  if (to_height < from_height) throw new Error('invalid to_height');
  decodeB64_32(raw.state_root, 'state_root');
  decodeB64_32(raw.blob_sha256, 'blob_sha256');
  const author_kind = raw.author_kind === undefined ? 'bp' : raw.author_kind;
  if (author_kind !== 'bp' && author_kind !== 'peasant') {
    throw new Error('invalid author_kind');
  }

  const manifest = {
    app: BATCH_APP_TAG,
    chain_id,
    epoch,
    from_height,
    state_root: raw.state_root,
    blob_sha256: raw.blob_sha256,
  };
  if (view > 0) {
    manifest.view = view;
  }
  if (to_height > from_height) {
    manifest.to_height = to_height;
  }

  if (author_kind === 'bp') {
    if (raw.temp_data_hash === undefined || raw.temp_data_hash === null) {
      throw new Error('bp batch requires temp_data_hash');
    }
    decodeB64_32(raw.temp_data_hash, 'temp_data_hash');
    manifest.temp_data_hash = raw.temp_data_hash;
    const signers = scalarInteger(raw.signers, 'signers');
    if (signers < 1 || signers > 0xffffffff) {
      throw new Error('invalid signers bitmask');
    }
    const sigCount = popcount32(signers);
    if (typeof raw.sigs !== 'string' || raw.sigs.length === 0) {
      throw new Error('invalid sigs');
    }
    const sigBuf = Buffer.from(raw.sigs, 'base64');
    if (sigBuf.length !== sigCount * 64 || sigBuf.toString('base64') !== raw.sigs) {
      throw new Error('invalid sigs payload');
    }
    manifest.signers = signers;
    manifest.sigs = raw.sigs;
  } else {
    if (view !== 0) throw new Error('peasant batch view must be 0');
    if (raw.temp_data_hash !== undefined) {
      throw new Error('peasant batch must not carry temp_data_hash');
    }
    if (raw.signers !== undefined && raw.signers !== 0) {
      throw new Error('peasant batch must not carry signers');
    }
    if (raw.sigs !== undefined && raw.sigs !== '') {
      throw new Error('peasant batch must not carry sigs');
    }
    manifest.author_kind = 'peasant';
  }
  return manifest;
}

function validateForceManifest(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('force manifest must be object');
  }
  if (raw.app !== FORCE_APP_TAG) {
    throw new Error(`invalid force manifest app: ${raw.app}`);
  }
  const chain_id = parseChainId(raw.chain_id);
  if (chain_id === null) throw new Error('invalid chain_id');
  const sender_eth = normalizeEthAddress(raw.sender_eth, 'sender_eth');
  const tx_hash = normalizeHex32(raw.tx_hash, 'tx_hash');
  if (typeof raw.raw_tx_b64 !== 'string' || raw.raw_tx_b64.length === 0) {
    throw new Error('raw_tx_b64 required');
  }
  const maxB64Len = Math.ceil(MAX_FORCE_RAW_TX_BYTES / 3) * 4;
  if (raw.raw_tx_b64.length > maxB64Len) {
    throw new Error(`raw_tx length out of bounds: exceeds ${MAX_FORCE_RAW_TX_BYTES}`);
  }
  const rawBuf = Buffer.from(raw.raw_tx_b64, 'base64');
  if (
    rawBuf.length === 0 ||
    rawBuf.length > MAX_FORCE_RAW_TX_BYTES ||
    rawBuf.toString('base64') !== raw.raw_tx_b64
  ) {
    throw new Error(`raw_tx invalid or out of bounds: ${rawBuf.length}`);
  }
  const max_priority_fee_wei = String(raw.max_priority_fee_wei ?? '0');
  if (!/^[0-9]{1,39}$/.test(max_priority_fee_wei)) {
    throw new Error('invalid max_priority_fee_wei');
  }
  return {
    app: FORCE_APP_TAG,
    chain_id,
    sender_eth,
    tx_hash,
    raw_tx_b64: rawBuf.toString('base64'),
    max_priority_fee_wei,
  };
}

function getBase64ObjectHashV4(obj) {
  return objectHash.getBase64Hash(obj, true);
}

function getTempDataHashB64(blobBuf) {
  const b64 = typeof blobBuf === 'string' ? blobBuf : blobBuf.toString('base64');
  return getBase64ObjectHashV4(b64);
}

function buildInlineDataMessage(payload) {
  return {
    app: 'data',
    payload_location: 'inline',
    payload_hash: getBase64ObjectHashV4(payload),
    payload,
  };
}

module.exports = {
  BATCH_APP_TAG,
  FORCE_APP_TAG,
  MAX_CHAIN_ID,
  MAX_BATCH_BLOB_BYTES,
  MAX_PEASANT_BLOB_BYTES,
  MAX_FORCE_RAW_TX_BYTES,
  MAX_PERMANENT_L1_UNIT_BYTES,
  MAX_L1_UNIT_FEE_BYTES,
  GOV_OPERATING_FEE_BYTES,
  sha256Hex,
  sha256B64,
  isSha256Hex,
  b64ToHex32,
  isValidAaAddress,
  isValidGovAaParam,
  parseChainId,
  validateBatchManifest,
  validateForceManifest,
  getBase64ObjectHashV4,
  getTempDataHashB64,
  buildInlineDataMessage,
};
