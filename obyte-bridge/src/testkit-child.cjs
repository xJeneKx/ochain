'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { Custom } = require('aa-testkit').Testkit();

class BridgeTestChild extends Custom.Child {
  async start() {
    const conf = require('ocore/conf');
    Object.assign(conf, {
      WS_PROTOCOL: 'ws://',
      appendLogfile: true,
      bSingleAddress: true,
      spend_unconfirmed: 'all',
      max_fee_ratio: Infinity,
    });
    const desktop = require('ocore/desktop_app');
    const constants = require('ocore/constants');
    constants.GENESIS_UNIT = this.genesisUnit;
    constants.COUNT_WITNESSES = this.initialWitnesses.length;
    constants.MAJORITY_OF_WITNESSES = Math.floor(this.initialWitnesses.length / 2) + 1;

    const witnesses = require('ocore/my_witnesses');
    const originalInsert = witnesses.insertWitnesses;
    if (fs.existsSync(path.join(desktop.getAppDataDir(), 'keys.json'))) {
      witnesses.insertWitnesses = () => {};
    }
    try {
      super.start();
    } finally {
      witnesses.insertWitnesses = originalInsert;
    }
  }

  run() {
    this.queue = Promise.resolve();
    this.bridge = null;
  }

  handleCustomCommand(request) {
    this.queue = this.queue.then(async () => {
      try {
        const result = await this.execute(request);
        this.sendCustomMessage({ id: request.id, ok: true, result });
      } catch (err) {
        this.sendCustomMessage({
          id: request.id,
          ok: false,
          error: String(err && err.message ? err.message : err),
        });
      }
    });
  }

  async execute(req) {
    if (req.op === 'start_http') {
      if (this.bridge) return { url: this.bridge.url, address: this.bridge.address };
      const { createBridgeServer } = require('./http-server.cjs');
      const { BridgeCore } = require('./bridge-core.cjs');
      const { BlobStore } = require('./blob-store.cjs');
      const db = require('ocore/db');
      const wallet = require('headless-obyte');
      const desktop = require('ocore/desktop_app');
      const storePath = path.join(desktop.getAppDataDir(), 'ochain-blob-archive.sqlite');
      const blobStore = new BlobStore(storePath);
      await blobStore.init();
      const address = await wallet.readFirstAddress();
      const core = new BridgeCore({ db, wallet, blobStore, address });
      this.bridge = await createBridgeServer({
        core,
        port: req.port || 0,
        mutationToken: req.mutationToken,
        enableTestEndpoints: true,
      });
      this.bridge.address = address;
      return { url: this.bridge.url, address };
    }
    if (req.op === 'stop_http') {
      if (this.bridge) {
        await this.bridge.close();
        this.bridge = null;
      }
      return { stopped: true };
    }
    if (req.op === 'purge_temp_data') {
      const db = require('ocore/db');
      const kvstore = require('ocore/kvstore');
      const storage = require('ocore/storage');
      const rows = await db.query(
        "SELECT DISTINCT unit FROM messages WHERE app = 'temp_data'",
      );
      let purged = 0;
      for (const { unit } of rows || []) {
        const joint = await new Promise(resolve => {
          storage.readJoint(db, unit, {
            ifFound: j => resolve(j),
            ifNotFound: () => resolve(null),
          });
        });
        if (!joint || !joint.unit) continue;
        let touched = false;
        for (const msg of joint.unit.messages || []) {
          if (msg.app === 'temp_data' && msg.payload && 'data' in msg.payload) {
            delete msg.payload.data;
            touched = true;
          }
        }
        if (touched) {
          await new Promise((resolve, reject) => {
            kvstore.put(`j\n${unit}`, JSON.stringify(joint), err => (err ? reject(err) : resolve()));
          });
          purged++;
        }
      }
      return { purged };
    }
    if (req.op === 'trigger_aa') {
      const wallet = require('headless-obyte');
      const objectHash = require('ocore/object_hash');
      const address = await wallet.readFirstAddress();
      const { unit } = await wallet.sendMultiPayment({
        paying_addresses: [address],
        change_address: address,
        base_outputs: [{ address: req.aa, amount: req.amount }],
        spend_unconfirmed: 'own',
        max_fee_ratio: Infinity,
        messages: [
          {
            app: 'data',
            payload_location: 'inline',
            payload_hash: objectHash.getBase64Hash(req.data, true),
            payload: req.data,
          },
        ],
      });
      return { unit, address };
    }
    if (req.op === 'status') {
      const wallet = require('headless-obyte');
      const address = await wallet.readFirstAddress();
      return { address };
    }
    throw new Error(`Unknown child op: ${req.op}`);
  }
}

const child = new BridgeTestChild();
child.start();
