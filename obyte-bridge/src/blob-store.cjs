'use strict';

const fs = require('node:fs');
const path = require('node:path');
const sqlite3 = require('sqlite3');
const { isSha256Hex, sha256Hex } = require('./codec.cjs');

const MAX_UNVERIFIED_BLOBS = 512;

class BlobStore {
  constructor(dbPath) {
    this.dbPath = dbPath;
    this.db = null;
    this._writeChain = Promise.resolve();
  }

  async init() {
    if (this.db) return;
    fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    this.db = await new Promise((resolve, reject) => {
      const db = new sqlite3.Database(this.dbPath, err => {
        if (err) reject(err);
        else resolve(db);
      });
    });
    await this._exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;');
    await this._exec(`
      CREATE TABLE IF NOT EXISTS blobs (
        sha256 TEXT PRIMARY KEY,
        bytes BLOB NOT NULL,
        byte_len INTEGER NOT NULL,
        verified INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS published_batches (
        chain_id INTEGER NOT NULL,
        from_height INTEGER NOT NULL,
        to_height INTEGER NOT NULL,
        manifest_hash TEXT NOT NULL,
        blob_sha256 TEXT NOT NULL,
        unit TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (chain_id, from_height, to_height, manifest_hash)
      );
      CREATE TABLE IF NOT EXISTS published_forces (
        chain_id INTEGER NOT NULL,
        tx_hash TEXT NOT NULL,
        unit TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (chain_id, tx_hash)
      );
    `);
    const cols = await this._all('PRAGMA table_info(blobs)');
    if (!cols.some(c => c.name === 'verified')) {
      await this._exec('ALTER TABLE blobs ADD COLUMN verified INTEGER NOT NULL DEFAULT 1;');
    }
    await this._exec(
      'CREATE INDEX IF NOT EXISTS idx_blobs_unverified_created ON blobs (verified, created_at);',
    );
  }

  _ensureOpen() {
    if (!this.db) {
      const err = new Error('BlobStore is closed');
      err.statusCode = 503;
      throw err;
    }
  }

  _withWriteLock(fn) {
    const next = this._writeChain.then(fn, fn);
    this._writeChain = next.catch(() => {});
    return next;
  }

  _all(sql, params = []) {
    this._ensureOpen();
    return new Promise((resolve, reject) => {
      this.db.all(sql, params, (err, rows) => {
        if (err) reject(err);
        else resolve(rows || []);
      });
    });
  }

  _exec(sql) {
    this._ensureOpen();
    return new Promise((resolve, reject) => {
      this.db.exec(sql, err => (err ? reject(err) : resolve()));
    });
  }

  _run(sql, params = []) {
    this._ensureOpen();
    return new Promise((resolve, reject) => {
      this.db.run(sql, params, function (err) {
        if (err) reject(err);
        else resolve({ lastID: this.lastID, changes: this.changes });
      });
    });
  }

  _get(sql, params = []) {
    this._ensureOpen();
    return new Promise((resolve, reject) => {
      this.db.get(sql, params, (err, row) => {
        if (err) reject(err);
        else resolve(row || null);
      });
    });
  }

  async put(expectedSha256, buffer, { verified = true, retainSha256s = [] } = {}) {
    await this.putMany([{ sha256: expectedSha256, buffer, verified }], { retainSha256s });
    return expectedSha256;
  }

  async putMany(entries, { retainSha256s = [] } = {}) {
    if (!Array.isArray(entries) || entries.length === 0) return [];
    const prepared = [];
    let hasUnverified = false;
    for (const entry of entries) {
      const { sha256: expectedSha256, buffer, verified = true } = entry;
      if (!isSha256Hex(expectedSha256)) {
        throw new Error(`invalid sha256 hex: ${expectedSha256}`);
      }
      const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
      const actual = sha256Hex(buf);
      if (actual !== expectedSha256) {
        throw new Error(`blob sha256 mismatch: expected ${expectedSha256}, got ${actual}`);
      }
      if (!verified) hasUnverified = true;
      prepared.push({ expectedSha256, buf, verified: verified ? 1 : 0 });
    }
    return this._withWriteLock(async () => {
      this._ensureOpen();
      const now = Math.floor(Date.now() / 1000);
      await this._exec('BEGIN IMMEDIATE');
      try {
        for (const item of prepared) {
          await this._run(
            `INSERT INTO blobs (sha256, bytes, byte_len, verified, created_at)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(sha256) DO UPDATE SET
               bytes = excluded.bytes,
               byte_len = excluded.byte_len,
               verified = MAX(blobs.verified, excluded.verified),
               created_at = excluded.created_at`,
            [item.expectedSha256, item.buf, item.buf.length, item.verified, now],
          );
        }
        if (hasUnverified) {
          const protectedShas = Array.isArray(retainSha256s)
            ? retainSha256s.filter(isSha256Hex)
            : [];
          if (protectedShas.length > 0) {
            const placeholders = protectedShas.map(() => '?').join(',');
            await this._run(
              `DELETE FROM blobs
               WHERE verified = 0
                 AND sha256 NOT IN (${placeholders})
                 AND sha256 NOT IN (
                   SELECT sha256 FROM blobs WHERE verified = 0 ORDER BY created_at DESC, rowid DESC LIMIT ?
                 )`,
              [...protectedShas, MAX_UNVERIFIED_BLOBS],
            );
          } else {
            await this._run(
              `DELETE FROM blobs
               WHERE verified = 0
                 AND sha256 NOT IN (
                   SELECT sha256 FROM blobs WHERE verified = 0 ORDER BY created_at DESC, rowid DESC LIMIT ?
                 )`,
              [MAX_UNVERIFIED_BLOBS],
            );
          }
        }
        await this._exec('COMMIT');
      } catch (err) {
        await this._exec('ROLLBACK').catch(() => {});
        throw err;
      }
      return prepared.map(p => p.expectedSha256);
    });
  }

  async markVerified(sha256) {
    if (!isSha256Hex(sha256)) return;
    return this._withWriteLock(() =>
      this._run('UPDATE blobs SET verified = 1 WHERE sha256 = ?', [sha256]),
    );
  }

  async get(sha256) {
    if (!isSha256Hex(sha256) || !this.db) return null;
    const row = await this._get('SELECT bytes FROM blobs WHERE sha256 = ?', [sha256]);
    if (!row) return null;
    const buf = Buffer.isBuffer(row.bytes) ? row.bytes : Buffer.from(row.bytes);
    if (sha256Hex(buf) !== sha256) return null;
    return buf;
  }

  async has(sha256) {
    if (!isSha256Hex(sha256) || !this.db) return false;
    const row = await this._get('SELECT 1 AS ok FROM blobs WHERE sha256 = ? LIMIT 1', [sha256]);
    return Boolean(row);
  }

  async getPublishedBatch({ chainId, fromHeight, toHeight, manifestHash }) {
    if (!manifestHash || !this.db) return null;
    return this._get(
      'SELECT chain_id, from_height, to_height, manifest_hash, blob_sha256, unit, created_at FROM published_batches WHERE chain_id = ? AND from_height = ? AND to_height = ? AND manifest_hash = ?',
      [chainId, fromHeight, toHeight, manifestHash],
    );
  }

  async putPublishedBatch({ chainId, fromHeight, toHeight, manifestHash, blobSha256, unit }) {
    const now = Math.floor(Date.now() / 1000);
    return this._withWriteLock(() =>
      this._run(
        `INSERT INTO published_batches (chain_id, from_height, to_height, manifest_hash, blob_sha256, unit, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(chain_id, from_height, to_height, manifest_hash) DO UPDATE SET
           blob_sha256 = excluded.blob_sha256,
           unit = excluded.unit,
           created_at = excluded.created_at`,
        [chainId, fromHeight, toHeight, manifestHash, blobSha256, unit, now],
      ),
    );
  }

  async deletePublishedBatch({ chainId, fromHeight, toHeight, manifestHash }) {
    if (!manifestHash || !this.db) return;
    return this._withWriteLock(() =>
      this._run(
        'DELETE FROM published_batches WHERE chain_id = ? AND from_height = ? AND to_height = ? AND manifest_hash = ?',
        [chainId, fromHeight, toHeight, manifestHash],
      ),
    );
  }

  async getPublishedForce({ chainId, txHash }) {
    if (!txHash || !this.db) return null;
    return this._get(
      'SELECT chain_id, tx_hash, unit, created_at FROM published_forces WHERE chain_id = ? AND tx_hash = ?',
      [chainId, txHash],
    );
  }

  async putPublishedForce({ chainId, txHash, unit }) {
    const now = Math.floor(Date.now() / 1000);
    return this._withWriteLock(() =>
      this._run(
        `INSERT INTO published_forces (chain_id, tx_hash, unit, created_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(chain_id, tx_hash) DO UPDATE SET
           unit = excluded.unit,
           created_at = excluded.created_at`,
        [chainId, txHash, unit, now],
      ),
    );
  }

  async deletePublishedForce({ chainId, txHash }) {
    if (!txHash || !this.db) return;
    return this._withWriteLock(() =>
      this._run('DELETE FROM published_forces WHERE chain_id = ? AND tx_hash = ?', [chainId, txHash]),
    );
  }

  async count() {
    const row = await this._get('SELECT COUNT(*) AS cnt FROM blobs');
    return row ? Number(row.cnt) : 0;
  }

  async close() {
    await this._writeChain.catch(() => {});
    if (!this.db) return;
    const db = this.db;
    this.db = null;
    await new Promise((resolve, reject) => {
      db.close(err => (err ? reject(err) : resolve()));
    });
  }
}

module.exports = { BlobStore };
