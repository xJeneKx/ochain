'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const { Custom } = require('aa-testkit').Testkit();

class BridgeTestNode extends Custom.Node {
  childPath() {
    return path.join(__dirname, 'testkit-child.cjs');
  }

  async ready() {
    if (this.isReady) return this;
    return new Promise((resolve, reject) => {
      const child = this.child;
      const cleanup = () => {
        clearTimeout(timer);
        this.removeListener('child_ready', done);
        child.removeListener('exit', exited);
      };
      const done = () => {
        cleanup();
        resolve(this);
      };
      const exited = code => {
        cleanup();
        reject(new Error(`BridgeTestNode exited early with code ${code}`));
      };
      const timer = setTimeout(() => {
        cleanup();
        reject(new Error('BridgeTestNode startup timed out'));
      }, 30000);
      this.once('child_ready', done);
      child.once('exit', exited);
    });
  }

  async stop() {
    if (this.child.exitCode !== null || this.child.signalCode !== null) return this;
    return super.stop();
  }

  handleCustomMessage(reply) {
    this.emit('reply-' + reply.id, reply);
  }

  request(op, parameters = {}) {
    const id = crypto.randomUUID();
    return new Promise((resolve, reject) => {
      const child = this.child;
      const cleanup = () => {
        clearTimeout(timer);
        this.removeListener('reply-' + id, done);
        child.removeListener('exit', exited);
      };
      const done = reply => {
        cleanup();
        if (reply.ok) resolve(reply.result);
        else reject(new Error(reply.error));
      };
      const exited = code => {
        cleanup();
        reject(new Error(`BridgeTestNode exited (${code}) during ${op}`));
      };
      const timer = setTimeout(() => {
        cleanup();
        reject(new Error(`BridgeTestNode request timed out: ${op}`));
      }, 30000);
      this.once('reply-' + id, done);
      child.once('exit', exited);
      this.sendCustomCommand({ id, op, ...parameters });
    });
  }
}

module.exports = { BridgeTestNode };
