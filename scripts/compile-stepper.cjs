#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const ethers = require('../crates/ochain-node/src/vendor/ethers-6.15.0.umd.min.js');

const ROOT = path.resolve(__dirname, '..');
const SOL_PATH = path.join(ROOT, 'contracts', 'StepperGame.sol');
const OUT_PATH = path.join(ROOT, 'contracts', 'stepper-game.json');
const EXPECTED_SOLC_VERSION = '0.8.28';

function assertSolcVersion(versionText, sourceLabel) {
  if (!/\b0\.8\.28(?:\+|$|\s)/.test(String(versionText || ''))) {
    throw new Error(
      `Unsupported solc compiler version from ${sourceLabel}: expected ${EXPECTED_SOLC_VERSION}, got ${JSON.stringify(versionText)}`
    );
  }
}

function tryLoadLocalSolcJs() {
  const candidates = ['solc'];
  const npxCacheRoot = path.join(os.homedir(), '.npm', '_npx');
  try {
    if (fs.existsSync(npxCacheRoot)) {
      for (const entry of fs.readdirSync(npxCacheRoot)) {
        const candidate = path.join(npxCacheRoot, entry, 'node_modules', 'solc');
        if (fs.existsSync(path.join(candidate, 'package.json'))) {
          candidates.push(candidate);
        }
      }
    }
  } catch {}
  for (const modPath of candidates) {
    try {
      const solcJs = require(modPath);
      if (solcJs && typeof solcJs.compile === 'function' && typeof solcJs.version === 'function') {
        const ver = solcJs.version();
        if (/\b0\.8\.28(?:\+|$|\s)/.test(ver)) {
          return {
            versionOut: ver,
            compileStandardJson(inputJson) {
              return solcJs.compile(inputJson);
            },
          };
        }
      }
    } catch {}
  }
  return null;
}

function resolveSolcBackend() {
  const cliCandidates = process.env.SOLC_BIN
    ? [[process.env.SOLC_BIN, []]]
    : [
        ['solc', []],
        ['solcjs', []],
        ['npx', ['--no-install', 'solc']],
        ['npx', ['--no-install', 'solcjs']],
      ];

  for (const [cmd, baseArgs] of cliCandidates) {
    try {
      const versionOut = execFileSync(cmd, [...baseArgs, '--version'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      assertSolcVersion(versionOut, cmd);
      return {
        versionOut,
        compileStandardJson(inputJson) {
          return execFileSync(cmd, [...baseArgs, '--standard-json'], {
            input: inputJson,
            encoding: 'utf8',
            maxBuffer: 16 * 1024 * 1024,
          });
        },
      };
    } catch (err) {
      if (process.env.SOLC_BIN) throw err;
    }
  }

  const localJs = tryLoadLocalSolcJs();
  if (localJs) return localJs;

  throw new Error(
    `solc ${EXPECTED_SOLC_VERSION} not found locally; install solc@${EXPECTED_SOLC_VERSION} or set SOLC_BIN (unpinned npx -y downloads are disabled)`
  );
}

function main() {
  const source = fs.readFileSync(SOL_PATH, 'utf8');
  const solcInput = {
    language: 'Solidity',
    sources: {
      'StepperGame.sol': {
        content: source,
      },
    },
    settings: {
      viaIR: true,
      optimizer: {
        enabled: true,
        runs: 200,
      },
      evmVersion: 'cancun',
      outputSelection: {
        '*': {
          '*': [
            'abi',
            'evm.bytecode.object',
            'evm.deployedBytecode.object',
            'evm.methodIdentifiers',
          ],
        },
      },
    },
  };

  const backend = resolveSolcBackend();
  assertSolcVersion(backend.versionOut, 'resolved solc');
  const rawOut = backend.compileStandardJson(JSON.stringify(solcInput));

  const jsonStart = rawOut.indexOf('{');
  if (jsonStart < 0) {
    throw new Error(`solc produced non-JSON output: ${rawOut.slice(0, 200)}`);
  }
  const parsed = JSON.parse(rawOut.slice(jsonStart));
  const errors = (parsed.errors || []).filter((e) => e.severity === 'error');
  if (errors.length > 0) {
    for (const err of errors) {
      console.error(err.formattedMessage || err.message);
    }
    process.exit(1);
  }
  const warnings = (parsed.errors || []).filter((e) => e.severity !== 'error');
  for (const w of warnings) {
    console.warn(w.formattedMessage || w.message);
  }

  const contract = parsed.contracts?.['StepperGame.sol']?.StepperGame;
  if (!contract) {
    throw new Error('Missing StepperGame output from solc');
  }

  const bytecodeHex = '0x' + (contract.evm?.bytecode?.object || '');
  const deployedHex = '0x' + (contract.evm?.deployedBytecode?.object || '');
  if (!/^0x[0-9a-f]{200,}$/i.test(bytecodeHex)) {
    throw new Error(`Unexpected bytecode length: ${bytecodeHex.length}`);
  }

  const methodIds = contract.evm?.methodIdentifiers || {};
  const expectedFns = [
    'roll()',
    'rollWithName(bytes32)',
    'setName(bytes32)',
    'getSnapshot(address)',
  ];
  const selectors = {};
  for (const sig of expectedFns) {
    const solcSel = methodIds[sig];
    if (!solcSel) {
      throw new Error(`Missing solc method identifier for ${sig}`);
    }
    const localSel = ethers.id(sig).slice(2, 10);
    if (localSel !== solcSel) {
      throw new Error(`Keccak selector mismatch for ${sig}: local=${localSel} solc=${solcSel}`);
    }
    selectors[sig] = '0x' + solcSel;
  }

  const iface = new ethers.Interface(contract.abi);
  const rolledSig = 'Rolled(address,uint8,uint64,uint64,uint64)';
  const nameUpdatedSig = 'NameUpdated(address,bytes32)';
  const rolledEvent = iface.getEvent('Rolled');
  const nameUpdatedEvent = iface.getEvent('NameUpdated');
  if (
    !rolledEvent ||
    rolledEvent.format('sighash') !== rolledSig ||
    !nameUpdatedEvent ||
    nameUpdatedEvent.format('sighash') !== nameUpdatedSig
  ) {
    throw new Error('Unexpected StepperGame event ABI');
  }

  const compactAbiNames = new Set([
    'roll',
    'rollWithName',
    'setName',
    'getSnapshot',
    'Rolled',
    'NameUpdated',
  ]);
  const compactAbi = contract.abi.filter((entry) => compactAbiNames.has(entry.name));

  const artifact = {
    contractName: 'StepperGame',
    compilerVersion: backend.versionOut,
    evmVersion: 'cancun',
    viaIR: true,
    optimizer: { enabled: true, runs: 200 },
    abi: contract.abi,
    bytecode: bytecodeHex,
    deployedBytecode: deployedHex,
    selectors: {
      ...selectors,
      [`event:${rolledSig}`]: rolledEvent.topicHash,
      [`event:${nameUpdatedSig}`]: nameUpdatedEvent.topicHash,
    },
  };

  fs.writeFileSync(OUT_PATH, JSON.stringify(artifact, null, 2) + '\n', 'utf8');
  const selectorsPath = path.join(ROOT, 'crates', 'ochain-node', 'src', 'game-contract.js');
  fs.writeFileSync(
    selectorsPath,
    `'use strict';\n((scope) => {\n  const selectors = ${JSON.stringify(artifact.selectors, null, 2)};\n  const abi = ${JSON.stringify(compactAbi)};\n  Object.defineProperty(selectors, 'abi', { value: abi, enumerable: false });\n  if (typeof module !== 'undefined' && module.exports) module.exports = selectors;\n  scope.__OCHAIN_GAME_SELECTORS__ = selectors;\n  scope.__OCHAIN_GAME_ABI__ = abi;\n})(typeof globalThis !== 'undefined' ? globalThis : this);\n`,
    'utf8'
  );
  console.log(
    `Compiled StepperGame (${bytecodeHex.length / 2 - 1} init bytes, ${deployedHex.length / 2 - 1} runtime bytes) -> ${OUT_PATH}`
  );
  console.log('Selectors:', artifact.selectors);
}

main();
