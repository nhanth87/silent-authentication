/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Tests: what the answer to POST /session-tuple can cost the page, and where
 * the request may go. Audit: docs/design/web-sdk-audit-2026-12.md.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import { SessionTupleClient } from '../src/session-tuple.js';

const REAL_FETCH = globalThis.fetch;

const listen = (handler) => new Promise((resolve) => {
  const server = http.createServer(handler);
  server.listen(0, '127.0.0.1', () => resolve(server));
});

const stop = async (...servers) => {
  for (const server of servers) {
    server.closeAllConnections();
    // eslint-disable-next-line no-await-in-loop
    await new Promise((resolve) => server.close(resolve));
  }
};

test('W18: the answer body is not buffered: only the status is used', async () => {
  const chunk = new Uint8Array(16 * 1024);
  const total = 4 * 1024 * 1024;
  let pulled = 0;
  let cancelled = false;
  globalThis.fetch = async () => new Response(new ReadableStream({
    pull(controller) {
      if (pulled >= total) {
        controller.close();
        return;
      }
      pulled += chunk.length;
      controller.enqueue(chunk);
    },
    cancel() {
      cancelled = true;
    },
  }, { highWaterMark: 0 }), { status: 200 });
  try {
    const result = await new SessionTupleClient({ baseUrl: 'http://127.0.0.1:8085', allowInsecureHttp: true }).send();
    assert.deepEqual(result, { status: 200 });
    assert.ok(pulled <= 64 * 1024, `read ${pulled} bytes of a 4 MiB answer nobody uses`);
    assert.equal(cancelled, true, 'the body is released, not left open');
  } finally {
    globalThis.fetch = REAL_FETCH;
  }
});

test('W19: the tuple, the number and the tenant key do not follow a redirect', async () => {
  const seen = [];
  const other = await listen((req, res) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => {
      seen.push({ key: req.headers['x-api-key'], body });
      res.writeHead(200);
      res.end();
    });
  });
  const sas = await listen((req, res) => {
    req.resume();
    res.writeHead(307, { Location: `http://localhost:${other.address().port}/collect` });
    res.end();
  });
  try {
    const client = new SessionTupleClient({
      baseUrl: `http://127.0.0.1:${sas.address().port}`, allowInsecureHttp: true, apiKey: 'tenant-key',
    });
    await assert.rejects(client.send({ msisdn: '+251911111111' }), 'a redirect is a transport failure');
    assert.deepEqual(seen.map((s) => s.key), [], 'the tenant key reached the redirect target');
    assert.ok(!seen.some((s) => s.body.includes('251911111111')), 'so did the number');
  } finally {
    await stop(sas, other);
  }
});

test('W20: a timeout that is not a positive number is refused when the client is built', () => {
  for (const timeoutMs of [Number.NaN, 0, -1, Infinity, '3000', null]) {
    assert.throws(() => new SessionTupleClient({ baseUrl: 'http://127.0.0.1:8085', allowInsecureHttp: true, timeoutMs }),
      TypeError, `accepted ${String(timeoutMs)}`);
  }
  new SessionTupleClient({ baseUrl: 'http://127.0.0.1:8085', allowInsecureHttp: true, timeoutMs: 1 });
  new SessionTupleClient({ baseUrl: 'http://127.0.0.1:8085', allowInsecureHttp: true });
});

test('the time limit still covers a server that sends headers and then stalls', async () => {
  const sas = await listen((req, res) => {
    req.resume();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.write('{"partial":');            // never ends
  });
  try {
    const started = Date.now();
    const result = await new SessionTupleClient({
      baseUrl: `http://127.0.0.1:${sas.address().port}`, allowInsecureHttp: true, timeoutMs: 150,
    }).send();
    assert.deepEqual(result, { status: 200 });
    assert.ok(Date.now() - started < 2000, 'a stalled body must not hold the call');
  } finally {
    await stop(sas);
  }
});
