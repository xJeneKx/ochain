'use strict';

const fs = require('node:fs');
const path = require('node:path');
const parseOjson = require('ocore/formula/parse_ojson');
const objectHash = require('ocore/object_hash');

const OSCRIPT_PATH = path.join(__dirname, 'governance.oscript');

function loadGovernanceOscript() {
  return fs.readFileSync(OSCRIPT_PATH, 'utf8');
}

function parseOscriptDefinition(source) {
  if (typeof source !== 'string' || source.length === 0) {
    return Promise.reject(new Error('oscript required'));
  }
  return new Promise((resolve, reject) => {
    parseOjson.parse(source, (err, definition) => {
      if (err) reject(new Error(String(err)));
      else resolve(definition);
    });
  });
}

async function parseOscriptWithAddress(source) {
  const definition = await parseOscriptDefinition(source);
  if (!Array.isArray(definition) || definition[0] !== 'autonomous agent') {
    throw new Error('definition must be an autonomous agent');
  }
  return {
    definition,
    address: objectHash.getChash160(definition),
  };
}

function parseGovernanceDefinition() {
  return parseOscriptDefinition(loadGovernanceOscript());
}

async function getGovernanceAAAddress() {
  const { address } = await parseOscriptWithAddress(loadGovernanceOscript());
  return address;
}

module.exports = {
  OSCRIPT_PATH,
  loadGovernanceOscript,
  parseOscriptDefinition,
  parseOscriptWithAddress,
  parseGovernanceDefinition,
  getGovernanceAAAddress,
};
