/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Tests: QR hand-off relay mitigations on the desktop side (initiator context,
 * binding code), the transport rules of the QR and tuple clients (https only),
 * cancellation, the poll floor and the back-off on 429 / 503, and the
 * `./server` entry point.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { QrSessionClient } from '../src/qr-session.js';
import { SessionTupleClient } from '../src/session-tuple.js';

const ID = '3f2504e0-4f89-11d3-9a0c-0305e82c3301';
const BASE = 'https://sas.example.et';
const REAL_FETCH = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = REAL_FETCH;
});

/** Answers each call with a Response built from the list, the last one repeating. */
function answers(list) {
  const calls = [];
  let i = 0;
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init, at: Date.now() });
    const next = list[Math.min(i, list.length - 1)];
    i += 1;
    return new Response(next.body ?? '', { status: next.status ?? 200, headers: next.headers ?? {} });
  };
  return calls;
}

const qr = (extra = {}) => new QrSessionClient({ baseUrl: BASE, authorization: 'Bearer nv', ...extra });
const created = (extra = {}) => JSON.stringify({ sessionId: ID, qrPayload: `silentauth://qr-session/${ID}`,
  expiresInSeconds: 120, ...extra });

// ------------------------------------------------------------------ Q3 create

test('Q3: create sends the initiator the bank describes', async () => {
  const calls = answers([{ status: 201, body: created() }]);
  await qr({ phoneNumber: '+251911111111' })
    .create({ initiator: { device: 'Chrome on Windows', location: 'Addis Ababa' } });
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    phoneNumber: '+251911111111', initiator: { device: 'Chrome on Windows', location: 'Addis Ababa' },
  });
  await qr().create({ initiator: { device: 'Firefox' } });
  assert.deepEqual(JSON.parse(calls[1].init.body), { initiator: { device: 'Firefox' } });
  await qr().create();
  assert.deepEqual(JSON.parse(calls[2].init.body), {}, 'no initiator, none sent');
});

test('Q3: an initiator outside the rules is refused before any request', async () => {
  const calls = answers([{ body: created() }]);
  for (const initiator of [
    { device: '' }, { device: 'x'.repeat(65) }, { device: 'Chrome\u0007' }, { location: 'line\nbreak' },
    { device: '<b>Chrome</b>' }, { device: 'a>b' }, { device: 7 }, { device: 'ok', extra: 'no' }, 'Chrome',
    [], { location: '\u202Eswodni' },
  ]) {
    // eslint-disable-next-line no-await-in-loop
    await assert.rejects(() => qr().create({ initiator }), TypeError, `accepted ${JSON.stringify(initiator)}`);
  }
  assert.equal(calls.length, 0);
  // 64 characters counted as code points: 64 emoji are 128 UTF-16 units and pass.
  await qr().create({ initiator: { device: '\u{1F4BB}'.repeat(64) } });
  assert.equal(calls.length, 1);
});

test('Q3: create returns the binding code the server sends, and refuses anything but two digits', async () => {
  answers([{ status: 201, body: created({ bindingCode: '07' }) }]);
  assert.equal((await qr().create()).bindingCode, '07');
  answers([{ status: 201, body: created() }]);
  assert.equal((await qr().create()).bindingCode, null, 'mode off: no code');
  for (const bindingCode of ['7', '007', 'ab', 7, '١٢', true, '']) {
    answers([{ status: 201, body: created({ bindingCode }) }]);
    // eslint-disable-next-line no-await-in-loop
    await assert.rejects(() => qr().create(), /binding code/, `accepted ${JSON.stringify(bindingCode)}`);
  }
});

test('Q3: the status read never reports a binding code', async () => {
  answers([{ body: JSON.stringify({ sessionId: ID, state: 'PENDING', bindingCode: '07' }) }]);
  const status = await qr().status(ID);
  assert.equal('bindingCode' in status, false);
});

// ------------------------------------------------------------------ Q4 https

test('Q4: both clients refuse a plain http base URL unless the lab switch is on', () => {
  assert.throws(() => qr({ baseUrl: 'http://sas.example.et' }), /https/);
  assert.throws(() => new SessionTupleClient({ baseUrl: 'http://sas.example.et' }), /https/);
  qr({ baseUrl: 'http://127.0.0.1:8085', allowInsecureHttp: true });
  new SessionTupleClient({ baseUrl: 'http://127.0.0.1:8085', allowInsecureHttp: true });
});

test('Q4: a base URL with a query, a fragment or userinfo is refused even in the lab', () => {
  for (const baseUrl of ['https://sas.example.et/?next=x', 'https://sas.example.et#f', 'https://u:p@sas.example.et',
    'https://sas.example.et?', 'ftp://sas.example.et', '/relative', 'sas.example.et', 'javascript:alert(1)']) {
    assert.throws(() => qr({ baseUrl, allowInsecureHttp: true }), TypeError, baseUrl);
    assert.throws(() => new SessionTupleClient({ baseUrl, allowInsecureHttp: true }), TypeError, baseUrl);
  }
});

// ------------------------------------------------------------- Q6 cancellation

test('Q6: an aborted signal stops status, poll and send before any request', async () => {
  const calls = answers([{ body: '{"state":"PENDING"}' }]);
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(() => qr().status(ID, { signal: controller.signal }), { name: 'AbortError' });
  await assert.rejects(() => qr().poll(ID, { signal: controller.signal }), { name: 'AbortError' });
  await assert.rejects(() => new SessionTupleClient({ baseUrl: BASE }).send({ signal: controller.signal }),
    { name: 'AbortError' });
  assert.equal(calls.length, 0);
});

test('Q6: aborting ends a poll during its pause', async () => {
  answers([{ body: '{"state":"PENDING"}' }]);
  const controller = new AbortController();
  const started = Date.now();
  setTimeout(() => controller.abort(), 100);
  await assert.rejects(() => qr().poll(ID, { intervalMs: 10000, deadlineMs: 60000, signal: controller.signal }),
    { name: 'AbortError' });
  assert.ok(Date.now() - started < 2000, 'the pause outlived the abort');
});

test('Q6: the signal reaches the request itself', async () => {
  // A server that never answers: only the caller's abort can end the request.
  globalThis.fetch = (url, init) => new Promise((resolve, reject) => {
    init.signal.addEventListener('abort', () => reject(init.signal.reason), { once: true });
  });
  for (const call of [
    (signal) => qr({ timeoutMs: 60000 }).status(ID, { signal }),
    (signal) => new SessionTupleClient({ baseUrl: BASE, timeoutMs: 60000 }).send({ signal }),
  ]) {
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 50);
    const started = Date.now();
    // eslint-disable-next-line no-await-in-loop
    await assert.rejects(() => call(controller.signal), { name: 'AbortError' });
    assert.ok(Date.now() - started < 2000);
  }
});

// ------------------------------------------------------- Q6 floor and back-off

test('Q6: the poll interval has a floor of 250 ms', async () => {
  const calls = answers([{ body: '{"state":"PENDING"}' }]);
  await qr().poll(ID, { intervalMs: 0, deadlineMs: 600 });
  assert.ok(calls.length <= 4, `polled ${calls.length} times in 600 ms`);
  // The last pause may be cut at the deadline; the others keep the floor.
  for (let i = 1; i < calls.length - 1; i += 1) {
    assert.ok(calls[i].at - calls[i - 1].at >= 240, `pause ${calls[i].at - calls[i - 1].at} ms`);
  }
});

test('Q6: a 429 or 503 with Retry-After is honoured', async () => {
  for (const status of [429, 503]) {
    const calls = answers([
      { status, headers: { 'Retry-After': '1' } },
      { body: '{"state":"RESOLVED","devicePhoneNumberVerified":true}' },
    ]);
    // eslint-disable-next-line no-await-in-loop
    const result = await qr().poll(ID, { intervalMs: 250, deadlineMs: 5000 });
    assert.equal(result.approved, true);
    assert.ok(calls[1].at - calls[0].at >= 950, `HTTP ${status}: waited ${calls[1].at - calls[0].at} ms`);
  }
});

test('Q6: Retry-After is capped by the deadline', async () => {
  const calls = answers([{ status: 429, headers: { 'Retry-After': '3600' } }]);
  const started = Date.now();
  const result = await qr().poll(ID, { intervalMs: 250, deadlineMs: 400 });
  assert.ok(Date.now() - started < 1500, 'waited past the deadline');
  assert.equal(result.httpStatus, 429);
  assert.equal(result.approved, false);
  assert.ok(calls.length <= 2);
});

test('Q6: without Retry-After a 429 or 503 backs off', async () => {
  const calls = answers([{ status: 503 }]);
  await qr().poll(ID, { intervalMs: 250, deadlineMs: 1600 });
  // 250 ms floor doubled each time: 250, 500, 1000 → at most 4 requests in 1.6 s.
  assert.ok(calls.length <= 4, `asked ${calls.length} times`);
  assert.ok(calls[2].at - calls[1].at >= 450, 'the second pause is longer than the first');
});

// ------------------------------------------------- Q6 monotonic poll deadline

test('Q6: a wall-clock step does not move the poll deadline', async () => {
  const calls = answers([{ body: '{"state":"PENDING"}' }]);
  const realNow = Date.now;
  let stepped = false;
  // The device clock is set from the network one hour ahead, right after the
  // first poll.
  globalThis.Date.now = () => realNow() + (stepped ? 3600000 : 0);
  try {
    setTimeout(() => { stepped = true; }, 20);
    await qr().poll(ID, { intervalMs: 250, deadlineMs: 700 });
  } finally {
    globalThis.Date.now = realNow;
  }
  assert.ok(calls.length >= 3, `the step ended the poll after ${calls.length} request(s)`);
});

test('Q6: the poll deadline is read from the clock seam', async () => {
  const calls = answers([{ body: '{"state":"PENDING"}' }]);
  let now = 1000;
  const clock = () => now;
  setTimeout(() => { now += 10_000_000; }, 100);
  const started = Date.now();
  await qr({ clock }).poll(ID, { intervalMs: 250, deadlineMs: 60000 });
  assert.ok(Date.now() - started < 2000, 'the seam did not end the poll');
  assert.ok(calls.length >= 1 && calls.length <= 3);
  assert.throws(() => qr({ clock: 'soon' }), TypeError);
});

// ------------------------------------------------------------------ Q7 entry

test('Q7: ./server re-exports the server-side clients; the package is 0.5.0', async () => {
  const server = await import('../src/server.js');
  assert.equal(server.QrSessionClient, QrSessionClient);
  assert.equal(server.SessionTupleClient, SessionTupleClient);
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(pkg.version, '0.5.0');
  assert.deepEqual(pkg.exports['./server'], { types: './src/server.d.ts', default: './src/server.js' });
  for (const kept of ['.', './qr-session', './number-verification', './hand-off', './digital-credential', './silent-login']) {
    assert.ok(pkg.exports[kept], `entry point ${kept} must stay`);
  }
});
