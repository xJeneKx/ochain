'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const { URL } = require('node:url');
const { isSha256Hex, isValidGovAaParam, parseChainId } = require('./codec.cjs');

const MAX_HTTP_BODY_BYTES = 8 * 1024 * 1024;

function validateSecret(token, envName) {
  if (typeof token !== 'string' || !/^[\x21-\x7e]{32,512}$/.test(token)) {
    throw new Error(`${envName} must be a 32-512 character ASCII secret`);
  }
  return token;
}

function validateMutationToken(mutationToken) {
  return validateSecret(mutationToken, 'BRIDGE_MUTATION_TOKEN');
}

function validateReadToken(readToken) {
  return validateSecret(readToken, 'BRIDGE_READ_TOKEN');
}

function normalizeLoopbackHost(host = '127.0.0.1') {
  const normalized = typeof host === 'string' ? host.trim().toLowerCase() : '';
  if (normalized === '127.0.0.1') return '127.0.0.1';
  if (normalized === 'localhost') return 'localhost';
  if (normalized === '::1' || normalized === '[::1]') return '::1';
  throw new Error(`obyte-bridge must bind loopback only, got: ${host}`);
}

function isAllowedHostHeader(rawHeader, normalizedBindHost) {
  if (!rawHeader) return true;
  const trimmed = rawHeader.trim().toLowerCase();
  if (!trimmed) return true;
  let hostname;
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    if (end < 0) return false;
    const tail = trimmed.slice(end + 1);
    if (tail && !/^:\d{1,5}$/.test(tail)) return false;
    hostname = trimmed.slice(0, end + 1);
  } else if (trimmed === '::1') {
    hostname = '::1';
  } else {
    if (trimmed.includes(']')) return false;
    hostname = trimmed.replace(/:\d{1,5}$/, '');
    if (hostname.includes(':')) return false;
  }
  return (
    hostname === '127.0.0.1' ||
    hostname === 'localhost' ||
    hostname === '[::1]' ||
    hostname === '::1' ||
    hostname === normalizedBindHost
  );
}

function readRequestBuffer(req, maxBytes = MAX_HTTP_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let done = false;
    const fail = err => {
      if (!done) {
        done = true;
        reject(err);
      }
    };
    req.on('data', chunk => {
      if (done) return;
      total += chunk.length;
      if (total > maxBytes) {
        fail(new Error(`request body exceeds limit (${maxBytes} bytes)`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!done) {
        done = true;
        resolve(Buffer.concat(chunks));
      }
    });
    req.on('aborted', () => {
      fail(new Error('request stream aborted before end'));
    });
    req.on('close', () => {
      if (!done && !req.complete) {
        fail(new Error('request connection closed before end'));
      }
    });
    req.on('error', fail);
  });
}

async function readJsonBody(req, maxBytes = MAX_HTTP_BODY_BYTES) {
  const buf = await readRequestBuffer(req, maxBytes);
  if (buf.length === 0) return {};
  return JSON.parse(buf.toString('utf8'));
}

function sendJson(res, status, payload) {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
}

function verifySecretToken(received, expectedHash) {
  return (
    typeof received === 'string' &&
    received.length <= 512 &&
    crypto.timingSafeEqual(crypto.createHash('sha256').update(received).digest(), expectedHash)
  );
}

async function createBridgeServer({
  core,
  host = '127.0.0.1',
  port = 0,
  mutationToken,
  readToken = process.env.BRIDGE_READ_TOKEN || '',
  enableTestEndpoints = process.env.BRIDGE_ENABLE_TEST_ENDPOINTS === '1',
}) {
  const bindHost = normalizeLoopbackHost(host);
  validateMutationToken(mutationToken);
  const expectedTokenHash = crypto.createHash('sha256').update(mutationToken).digest();
  let expectedReadTokenHash = null;
  if (readToken !== undefined && readToken !== null && readToken !== '') {
    validateReadToken(readToken);
    expectedReadTokenHash = crypto.createHash('sha256').update(readToken).digest();
  }

  function isAuthorizedRead(req) {
    if (!expectedReadTokenHash) return true;
    const readHdr = req.headers['x-ochain-bridge-read-token'];
    const mutHdr = req.headers['x-ochain-bridge-token'];
    return (
      verifySecretToken(readHdr, expectedReadTokenHash) ||
      verifySecretToken(mutHdr, expectedTokenHash)
    );
  }

  function isAuthorizedVerify(req) {
    const mutHdr = req.headers['x-ochain-bridge-token'];
    if (verifySecretToken(mutHdr, expectedTokenHash)) return true;
    if (expectedReadTokenHash) {
      const readHdr = req.headers['x-ochain-bridge-read-token'];
      if (verifySecretToken(readHdr, expectedReadTokenHash)) return true;
    }
    return false;
  }

  const postRoutes = new Map([
    ['/batch/prepare', { readBody: true, run: body => core.prepareBatch(body) }],
    ['/batch/publish', { readBody: true, run: body => core.publishBatch(body) }],
    ['/force/publish', { readBody: true, run: body => core.publishForce(body) }],
    ['/fanout', { readBody: false, run: () => core.ensureUtxoFanout() }],
    [
      '/blob/verify',
      {
        allowReadToken: true,
        readBody: true,
        run: async body => {
          const sha256 = typeof body?.sha256 === 'string' ? body.sha256.toLowerCase() : '';
          if (!isSha256Hex(sha256)) {
            const err = new Error('invalid sha256');
            err.statusCode = 400;
            throw err;
          }
          await core.blobStore?.markVerified?.(sha256);
          return { sha256, verified: true };
        },
      },
    ],
    ['/aa/deploy', { testOnly: true, readBody: true, run: body => core.deployAA(body) }],
    ['/aa/trigger', { testOnly: true, readBody: true, run: body => core.triggerAA(body) }],
    ['/testnet/faucet', { testOnly: true, readBody: true, run: body => core.requestTestnetFaucet(body) }],
  ]);

  const server = http.createServer(async (req, res) => {
    try {
      const rawHostHeader = typeof req.headers.host === 'string' ? req.headers.host : '';
      if (!isAllowedHostHeader(rawHostHeader, bindHost)) {
        return sendJson(res, 403, { ok: false, error: 'forbidden host header' });
      }

      const url = new URL(req.url || '/', `http://${bindHost === '::1' ? '[::1]' : bindHost}`);

      if (req.method === 'POST') {
        const route = postRoutes.get(url.pathname);
        const authorized = route?.allowReadToken
          ? isAuthorizedVerify(req)
          : verifySecretToken(req.headers['x-ochain-bridge-token'], expectedTokenHash);
        if (!authorized) {
          return sendJson(res, 403, {
            ok: false,
            error: route?.allowReadToken
              ? 'bridge verify authentication required'
              : 'bridge mutation authentication required',
          });
        }
        if (!route) {
          return sendJson(res, 404, { ok: false, error: 'not found' });
        }
        if (route.testOnly && !enableTestEndpoints) {
          return sendJson(res, 403, { ok: false, error: 'test endpoints disabled' });
        }
        const body = route.readBody ? await readJsonBody(req) : undefined;
        if (!route.readBody) req.resume();
        const out = await route.run(body);
        return sendJson(res, 200, { ok: true, ...out });
      }

      if (req.method === 'GET' && url.pathname === '/health') {
        const status = await core.getStatus();
        return sendJson(res, 200, { ok: true, ...status });
      }

      if (req.method === 'GET' && url.pathname === '/events') {
        if (!isAuthorizedRead(req)) {
          return sendJson(res, 403, { ok: false, error: 'bridge read authentication required' });
        }
        const chainId = parseChainId(url.searchParams.get('chain_id') || '');
        const govAa = url.searchParams.get('gov_aa') || '';
        const rawFromMci = url.searchParams.get('from_mci');
        if (rawFromMci !== null && !/^(-1|0|[1-9][0-9]*)$/.test(rawFromMci)) {
          return sendJson(res, 400, { ok: false, error: 'invalid from_mci' });
        }
        const fromMci = rawFromMci === null ? -1 : Number(rawFromMci);
        const rawAfterPos = url.searchParams.get('after_pos');
        const rawLimit = Number(url.searchParams.get('limit') || '100');
        const includeGovState = url.searchParams.get('include_gov_state') !== '0';

        if (chainId === null) {
          return sendJson(res, 400, { ok: false, error: 'invalid chain_id' });
        }
        if (govAa && !isValidGovAaParam(govAa)) {
          return sendJson(res, 400, { ok: false, error: 'invalid gov_aa' });
        }
        if (!Number.isSafeInteger(fromMci) || fromMci < -1) {
          return sendJson(res, 400, { ok: false, error: 'invalid from_mci' });
        }
        let afterPos = null;
        if (rawAfterPos !== null && rawAfterPos !== '') {
          if (!/^(0|[1-9][0-9]*)$/.test(rawAfterPos)) {
            return sendJson(res, 400, { ok: false, error: 'invalid after_pos' });
          }
          const parsedAfter = Number(rawAfterPos);
          if (!Number.isSafeInteger(parsedAfter) || parsedAfter < 0) {
            return sendJson(res, 400, { ok: false, error: 'invalid after_pos' });
          }
          afterPos = parsedAfter;
        }
        const limit = Number.isFinite(rawLimit) ? Math.min(500, Math.max(1, Math.trunc(rawLimit))) : 100;
        try {
          const data = await core.scanDagEvents({
            chainId,
            govAa,
            fromMci,
            afterPos,
            limit,
            includeGovState,
          });
          return sendJson(res, 200, { ok: true, ...data });
        } catch (err) {
          const status =
            Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600
              ? err.statusCode
              : 503;
          return sendJson(res, status, { ok: false, error: String(err.message || err) });
        }
      }

      if (req.method === 'GET' && url.pathname.startsWith('/blob/')) {
        if (!isAuthorizedRead(req)) {
          return sendJson(res, 403, { ok: false, error: 'bridge read authentication required' });
        }
        const sha = url.pathname.slice('/blob/'.length);
        const buf = await core.blobStore.get(sha);
        if (!buf) return sendJson(res, 404, { ok: false, error: 'blob not found' });
        res.writeHead(200, {
          'content-type': 'application/octet-stream',
          'content-length': buf.length,
        });
        return res.end(buf);
      }

      return sendJson(res, 404, { ok: false, error: 'not found' });
    } catch (err) {
      const status =
        Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600
          ? err.statusCode
          : 400;
      return sendJson(res, status, {
        ok: false,
        error: String(err && err.message ? err.message : err),
      });
    }
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;

  await new Promise((resolve, reject) => {
    const onError = err => {
      server.removeListener('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.removeListener('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, bindHost);
  });

  const addr = server.address();
  return {
    server,
    url: `http://${bindHost === '::1' ? '[::1]' : bindHost}:${addr.port}`,
    port: addr.port,
    async close({ httpTimeoutMs = 4000, coreTimeoutMs = 6000 } = {}) {
      const effectiveHttpTimeout =
        Number.isFinite(httpTimeoutMs) && httpTimeoutMs > 0 ? httpTimeoutMs : 4000;
      server.closeIdleConnections?.();
      const closed = new Promise(resolve => server.close(() => resolve(true)));
      let drainTimer = null;
      const timedOut = new Promise(resolve => {
        drainTimer = setTimeout(() => resolve(false), effectiveHttpTimeout);
        drainTimer.unref?.();
      });
      const drained = await Promise.race([closed, timedOut]);
      if (drainTimer) clearTimeout(drainTimer);
      if (!drained) {
        server.closeAllConnections?.();
        await closed;
      }
      const coreRes = await core.close(coreTimeoutMs);
      return { drained: Boolean(drained && (coreRes?.drained ?? true)) };
    },
  };
}

module.exports = {
  validateMutationToken,
  validateReadToken,
  normalizeLoopbackHost,
  readRequestBuffer,
  createBridgeServer,
};
