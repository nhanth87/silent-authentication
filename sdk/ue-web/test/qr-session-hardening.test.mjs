/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Tests: what a hostile or broken server, or a scanned code, can make the
 * desktop half of the hand-off say or do. Audit: docs/design/web-sdk-audit-2026-12.md.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { QrSessionClient, parsePayload } from '../src/qr-session.js';

const ID = '3f2504e0-4f89-11d3-9a0c-0305e82c3301';
const OTHER = '11111111-2222-3333-4444-555555555555';
const BASE = 'http://127.0.0.1:8085';
const REAL_FETCH = globalThis.fetch;

const client = (extra = {}) => new QrSessionClient({ baseUrl: BASE, allowInsecureHttp: true, authorization: 'Bearer lab', ...extra });

/** Answers each call with a real Response, the last one repeating. */
function answers(list) {
  const calls = [];
  let i = 0;
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    const next = list[Math.min(i, list.length - 1)];
    i += 1;
    return typeof next === 'function' ? next() : new Response(next.body, { status: next.status ?? 200 });
  };
  return calls;
}

test('W3: a refused payload is never echoed in the message', () => {
  const scanned = 'WIFI:T:WPA;S:home;P:correct-horse-battery;;';
  try {
    parsePayload(scanned);
  } catch (e) {
    assert.ok(e instanceof TypeError);
    assert.ok(!e.message.includes('correct-horse-battery'), 'the scanned text stays out of logs');
    return;
  }
  throw new Error('expected a refusal');
});

test('W8: an oversized answer is not read to the end and is no verdict', async () => {
  const chunk = new Uint8Array(16 * 1024).fill(0x20);
  const total = 4 * 1024 * 1024;
  let pulled = 0;
  let cancelled = false;
  answers([() => new Response(new ReadableStream({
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
  }, { highWaterMark: 0 }), { status: 200 })]);

  const status = await client().status(ID);

  assert.ok(pulled <= 128 * 1024, `read ${pulled} bytes of a 4 MiB answer`);
  assert.equal(cancelled, true, 'the rest of the body is cancelled, not left to drain');
  assert.equal(status.state, 'UNKNOWN');
  assert.equal(status.approved, false);
});

test('W9: an answer that is not 2xx is no verdict, whatever its body says', async () => {
  const approving = `{"sessionId":"${ID}","state":"RESOLVED","devicePhoneNumberVerified":true}`;
  for (const http of [401, 404, 500, 302]) {
    answers([{ status: http, body: approving }]);
    // eslint-disable-next-line no-await-in-loop
    const status = await client().status(ID);
    assert.equal(status.approved, false, `HTTP ${http} approved a login`);
    assert.equal(status.state, 'UNKNOWN');
    assert.equal(status.httpStatus, http);
  }
  answers([{ status: 500, body: `{"sessionId":"${ID}","qrPayload":"silentauth://qr-session/${ID}"}` }]);
  await assert.rejects(() => client().create(), /usable session id/);
});

test('W10: only a JSON true approves; a string, a number or a repeated member does not', async () => {
  const bodies = [
    '{"state":"RESOLVED","devicePhoneNumberVerified":"true"}',
    '{"state":"RESOLVED","devicePhoneNumberVerified":1}',
    '{"devicePhoneNumberVerified":false,"state":"RESOLVED","devicePhoneNumberVerified":true}',
    '{"state":"EXPIRED","state":"RESOLVED","devicePhoneNumberVerified":true}',
  ];
  for (const body of bodies) {
    answers([{ body }]);
    // eslint-disable-next-line no-await-in-loop
    const status = await client().status(ID);
    assert.equal(status.approved, false, `approved on ${body}`);
  }
  answers([{ body: '{"state":"RESOLVED","devicePhoneNumberVerified":true}' }]);
  assert.equal((await client().status(ID)).approved, true, 'the contract answer still approves');
});

test('W11: an answer about another session is no verdict for this one', async () => {
  answers([{ body: `{"sessionId":"${OTHER}","state":"RESOLVED","devicePhoneNumberVerified":true}` }]);
  const status = await client().status(ID);
  assert.equal(status.approved, false, 'the verdict of another session approved this one');
  assert.equal(status.state, 'UNKNOWN');
  assert.equal(status.sessionId, null);
  answers([{ body: `{"sessionId":"${ID.toUpperCase()}","state":"RESOLVED","devicePhoneNumberVerified":true}` }]);
  assert.equal((await client().status(ID)).approved, true, 'the same id in another case is the same session');
});

test('W12: create only hands the bank a payload that names its own session', async () => {
  const hostile = [
    `https://evil.example/login/${ID}`,
    `javascript:alert(1)//${ID}`,
    `silentauth://qr-session/${OTHER}`,
    `silentauth://qr-session/${ID}?next=https://evil.example`,
    42,
  ];
  for (const qrPayload of hostile) {
    answers([{ body: JSON.stringify({ sessionId: ID, qrPayload, expiresInSeconds: 120 }) }]);
    // eslint-disable-next-line no-await-in-loop
    await assert.rejects(() => client().create(), /usable QR payload/, `accepted ${qrPayload}`);
  }
  answers([{ body: JSON.stringify({ sessionId: ID, expiresInSeconds: 120 }) }]);
  assert.equal((await client().create()).qrPayload, `silentauth://qr-session/${ID}`,
    'an absent payload is the canonical one');
});

test('W13: reason and decision are codes or nothing', async () => {
  answers([{ body: JSON.stringify({
    state: 'RESOLVED',
    devicePhoneNumberVerified: false,
    fallbackReason: '<img src=x onerror=alert(document.cookie)>',
    decision: 'no binding for +251911111111',
  }) }]);
  const status = await client().status(ID);
  assert.equal(status.fallbackReason, null, 'markup from the server reached the page');
  assert.equal(status.decision, null, 'a sentence from the server reached the page');
  answers([{ body: '{"state":"RESOLVED","devicePhoneNumberVerified":false,'
    + '"fallbackReason":"SIM_SWAP_SUSPECT","decision":"FALLBACK"}' }]);
  const coded = await client().status(ID);
  assert.equal(coded.fallbackReason, 'SIM_SWAP_SUSPECT');
  assert.equal(coded.decision, 'FALLBACK');
});

test('W14: the remaining time is a number of seconds or -1, never NaN', async () => {
  answers([{ body: `{"state":"PENDING","expiresInSeconds":"soon"}` }]);
  assert.equal((await client().status(ID)).expiresInSeconds, -1);
  answers([{ body: `{"sessionId":"${ID}","expiresInSeconds":"soon"}` }]);
  assert.equal((await client().create()).expiresInSeconds, -1);
  answers([{ body: `{"state":"PENDING","expiresInSeconds":87}` }]);
  assert.equal((await client().status(ID)).expiresInSeconds, 87);
});

test('W15: poll refuses limits that would never end it', async () => {
  const calls = answers([{ body: '{"state":"PENDING"}' }]);
  for (const bad of [
    { deadlineMs: Number.NaN }, { deadlineMs: Infinity }, { deadlineMs: -1 }, { deadlineMs: '120000' },
    { intervalMs: Number.NaN }, { intervalMs: -5 }, { intervalMs: Infinity },
  ]) {
    // eslint-disable-next-line no-await-in-loop
    await assert.rejects(() => client().poll(ID, bad), TypeError, `accepted ${JSON.stringify(bad)}`);
  }
  assert.equal(calls.length, 0, 'nothing is requested with unusable limits');
});

test('W15: poll stops on an answer that cannot become a verdict', async () => {
  for (const http of [401, 403, 404]) {
    const calls = answers([{ status: http, body: '{"status":404,"code":"NOT_FOUND","message":"gone"}' }]);
    // eslint-disable-next-line no-await-in-loop
    const status = await client().poll(ID, { intervalMs: 1, deadlineMs: 300 });
    assert.equal(calls.length, 1, `asked ${calls.length} times after HTTP ${http}`);
    assert.equal(status.approved, false);
    assert.equal(status.httpStatus, http);
  }
});

test('poll keeps going through a busy or failing server, and ends at the deadline', async () => {
  const calls = answers([
    { status: 503, body: 'busy' }, { status: 429, body: '{}' },
    { body: '{"state":"RESOLVED","devicePhoneNumberVerified":true}' },
  ]);
  const status = await client().poll(ID, { intervalMs: 1, deadlineMs: 2000 });
  assert.equal(status.approved, true);
  assert.equal(calls.length, 3);

  answers([{ body: '{"state":"PENDING"}' }]);
  const started = Date.now();
  const late = await client().poll(ID, { intervalMs: 5000, deadlineMs: 60 });
  assert.equal(late.approved, false);
  assert.ok(Date.now() - started < 1500, 'the pause between polls must not outlive the deadline');
});

test('W16: the per-request timeout covers the body, and a timeout is no verdict', async () => {
  let cancelled = false;
  answers([() => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('{"state":"RESOLVED","devicePhoneNumberVerified":true'));
    },
    cancel() {
      cancelled = true;
    },
  }), { status: 200 })]);
  const started = Date.now();
  const status = await client({ timeoutMs: 80 }).status(ID);
  assert.ok(Date.now() - started < 2000, 'a body that never ends must not hold the call');
  assert.equal(status.approved, false);
  assert.equal(status.state, 'UNKNOWN');
  assert.equal(cancelled, true);
});

test('a client refuses a timeout that is not a positive number', () => {
  assert.throws(() => client({ timeoutMs: Number.NaN }), TypeError);
  assert.throws(() => client({ timeoutMs: 0 }), TypeError);
  assert.throws(() => client({ timeoutMs: '3000' }), TypeError);
});

test('W17: the bearer and the tenant key do not follow a redirect to another origin', async () => {
  const http = await import('node:http');
  const seen = [];
  const listen = (handler) => new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
  const other = await listen((req, res) => {
    seen.push({ key: req.headers['x-api-key'], auth: req.headers.authorization });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(`{"sessionId":"${ID}","state":"RESOLVED","devicePhoneNumberVerified":true}`);
  });
  const sas = await listen((req, res) => {
    res.writeHead(307, { Location: `http://localhost:${other.address().port}${req.url}` });
    res.end();
  });
  globalThis.fetch = REAL_FETCH;
  try {
    const qr = new QrSessionClient({
      baseUrl: `http://127.0.0.1:${sas.address().port}`, allowInsecureHttp: true, authorization: 'Bearer nv-token', apiKey: 'tenant-key',
    });
    let outcome;
    try {
      outcome = await qr.status(ID);
    } catch (transport) {
      outcome = null;
    }
    assert.deepEqual(seen, [], 'the request was replayed to the redirect target');
    assert.equal(outcome, null, 'a redirect is a transport failure, not an answer');
  } finally {
    for (const server of [sas, other]) {
      server.closeAllConnections();
      // eslint-disable-next-line no-await-in-loop
      await new Promise((resolve) => server.close(resolve));
    }
  }
});
