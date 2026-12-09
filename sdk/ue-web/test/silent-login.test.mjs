/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Tests: silentLogin — SIM-based (operator token through the bank backend)
 * first, the network-based navigation as the fallback, and what never leaks.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  DEFAULT_SIM_BUDGET_MS, NetworkError, SilentLoginError, SilentLoginMode, SilentLoginPath,
  SimReason, silentLogin,
} from '../src/silent-login.js';

const AUTHORIZE = 'https://sas.example.et/authorize?response_type=code&client_id=bank'
  + '&redirect_uri=https%3A%2F%2Fbank.example%2Fcb&scope=openid%20number-verification%3Averify'
  + '&state=s1&nonce=n1&code_challenge=Q2hhbGxlbmdl&code_challenge_method=S256&prompt=none';

const TOKEN = 'tk-SECRET-0123456789abcdef';

const cellular = { connection: { type: 'cellular', effectiveType: '4g' } };
const wifi = { connection: { type: 'wifi' } };

/** A location that records where the page would go. */
function fakeLocation() {
  const visited = [];
  return {
    visited,
    assign: (u) => visited.push(['assign', u]),
    replace: (u) => visited.push(['replace', u]),
  };
}

/** A bank backend adapter that records its calls. */
function fakeBackend(options = {}) {
  const {
    url = AUTHORIZE, tokenError = null, startError = null,
  } = options;
  // `answer: undefined` is a case of its own (the backend said unusable).
  const answer = 'answer' in options ? options.answer : true;
  const calls = { withOperatorToken: [], startNetworkLogin: 0 };
  return {
    calls,
    async withOperatorToken(token) {
      calls.withOperatorToken.push(token);
      if (tokenError) throw tokenError;
      return typeof answer === 'function' ? answer(token) : answer;
    },
    async startNetworkLogin() {
      calls.startNetworkLogin += 1;
      if (startError) throw startError;
      return url;
    },
  };
}

/** A token source that records its calls and answers with `answer`. */
function fakeSource(answer) {
  const calls = [];
  const source = (arg) => {
    calls.push(arg);
    return typeof answer === 'function' ? answer(arg) : Promise.resolve(answer);
  };
  source.calls = calls;
  return source;
}

const never = () => new Promise(() => {});

function run({ location = fakeLocation(), authorization = {}, ...options }) {
  return {
    location,
    promise: silentLogin({
      ...options,
      authorization: { navigator: cellular, location, ...authorization },
    }),
  };
}

async function refused(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  throw new Error('expected a refusal');
}

// ------------------------------------------------------------------ constants

test('the contract strings are exact', () => {
  assert.deepEqual({ ...SilentLoginMode }, {
    SIM_THEN_NETWORK: 'SIM_THEN_NETWORK', NETWORK_ONLY: 'NETWORK_ONLY', SIM_ONLY: 'SIM_ONLY',
  });
  assert.deepEqual({ ...SilentLoginPath }, { SIM_BASED: 'SIM_BASED', NETWORK: 'NETWORK' });
  assert.deepEqual(Object.values(SimReason).sort(), [
    'no_token', 'no_token_source', 'token_source_failed', 'token_source_timeout', 'token_unusable',
  ]);
  assert.equal(NetworkError.CELLULAR_UNAVAILABLE, 'cellular_unavailable');
  assert.equal(DEFAULT_SIM_BUDGET_MS, 10000);
  assert.ok(Object.isFrozen(SilentLoginMode) && Object.isFrozen(SimReason));
});

// ------------------------------------------------------------------ S2: v2 succeeds

test('SIM_THEN_NETWORK: a usable token ends on the SIM-based path, v1 never starts', async () => {
  const backend = fakeBackend({ answer: { verified: true } });
  const source = fakeSource(`  ${TOKEN}\n`);
  const { promise, location } = run({ operatorTokenSource: source, backend });
  const result = await promise;
  assert.equal(result.path, 'SIM_BASED');
  assert.deepEqual(result.answer, { verified: true });
  assert.equal(result.simReason, null);
  assert.deepEqual(backend.calls.withOperatorToken, [TOKEN], 'the trimmed token goes to the backend');
  assert.equal(backend.calls.startNetworkLogin, 0);
  assert.deepEqual(location.visited, []);
  assert.equal(source.calls.length, 1);
  assert.ok(source.calls[0].signal instanceof AbortSignal, 'the source gets a signal');
});

test('a usable token whose verdict is false is the answer, not a reason to try v1', async () => {
  const backend = fakeBackend({ answer: false });
  const { promise, location } = run({ operatorTokenSource: fakeSource(TOKEN), backend });
  const result = await promise;
  assert.equal(result.path, 'SIM_BASED');
  assert.equal(result.answer, false);
  assert.equal(backend.calls.startNetworkLogin, 0);
  assert.deepEqual(location.visited, []);
});

test('the default mode is SIM_THEN_NETWORK', async () => {
  const backend = fakeBackend();
  const { promise } = run({ operatorTokenSource: fakeSource(TOKEN), backend });
  assert.equal((await promise).path, 'SIM_BASED');
});

// ------------------------------------------------------------------ S2: v2 reasons, then v1

async function fallsBack(sourceOrNull, expectedReason, backendOptions = {}, extra = {}) {
  const backend = fakeBackend(backendOptions);
  const { promise, location } = run({
    operatorTokenSource: sourceOrNull, backend, ...extra,
  });
  const result = await promise;
  assert.deepEqual(result, { path: 'NETWORK', navigated: true, simReason: expectedReason });
  assert.equal(backend.calls.startNetworkLogin, 1);
  assert.deepEqual(location.visited, [['assign', AUTHORIZE]], 'v1 is the plain navigation');
  return backend;
}

test('no token source: v1 runs with simReason no_token_source', async () => {
  const backend = await fallsBack(undefined, 'no_token_source');
  assert.deepEqual(backend.calls.withOperatorToken, []);
  await fallsBack(null, 'no_token_source');
});

test('the source returned nothing, blank or not a string: no_token', async () => {
  for (const nothing of [null, undefined, '', '   ', 42, { token: TOKEN }]) {
    const backend = await fallsBack(fakeSource(nothing), 'no_token');
    assert.deepEqual(backend.calls.withOperatorToken, [], `nothing reaches the backend for ${String(nothing)}`);
  }
});

test('the source threw or rejected: token_source_failed', async () => {
  await fallsBack(() => { throw new Error(`boom ${TOKEN}`); }, 'token_source_failed');
  await fallsBack(fakeSource(() => Promise.reject(new Error('no entitlement'))), 'token_source_failed');
});

test('the source ran past the budget: token_source_timeout, and its signal is aborted', async () => {
  const source = fakeSource(never);
  await fallsBack(source, 'token_source_timeout', {}, { simBudgetMs: 20 });
  assert.equal(source.calls[0].signal.aborted, true);
});

test('a source that honours its signal and rejects at the budget is still a timeout', async () => {
  const source = fakeSource(({ signal }) => new Promise((_, reject) => {
    signal.addEventListener('abort', () => reject(signal.reason));
  }));
  await fallsBack(source, 'token_source_timeout', {}, { simBudgetMs: 20 });
});

test('a token that arrives after the budget is dropped', async () => {
  let late;
  const source = fakeSource(() => new Promise((resolve) => { late = resolve; }));
  const backend = await fallsBack(source, 'token_source_timeout', {}, { simBudgetMs: 10 });
  late(TOKEN);
  await new Promise((r) => setTimeout(r, 5));
  assert.deepEqual(backend.calls.withOperatorToken, []);
});

test('the backend said unusable (null or undefined): token_unusable, then v1', async () => {
  for (const unusable of [null, undefined]) {
    const backend = await fallsBack(fakeSource(TOKEN), 'token_unusable', { answer: unusable });
    assert.deepEqual(backend.calls.withOperatorToken, [TOKEN]);
  }
});

test('the budget timer is cleared once the source answered', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const source = fakeSource(TOKEN);
  const { promise } = run({ operatorTokenSource: source, backend: fakeBackend(), simBudgetMs: 1000 });
  assert.equal((await promise).path, 'SIM_BASED');
  t.mock.timers.tick(5000);
  assert.equal(source.calls[0].signal.aborted, false, 'no timer fired after the call ended');
});

test('the default budget is 10 s', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const source = fakeSource(never);
  const backend = fakeBackend();
  const { promise } = run({ operatorTokenSource: source, backend });
  await new Promise(setImmediate);
  t.mock.timers.tick(9999);
  await new Promise(setImmediate);
  assert.equal(source.calls[0].signal.aborted, false);
  t.mock.timers.tick(1);
  const result = await promise;
  assert.equal(result.simReason, 'token_source_timeout');
});

// ------------------------------------------------------------------ v1 failure: both reasons

test('v1 refused after v2: SilentLoginError carries both reasons, nothing navigated', async () => {
  const backend = fakeBackend({ answer: null });
  const { promise, location } = run({
    operatorTokenSource: fakeSource(TOKEN), backend, authorization: { navigator: wifi },
  });
  const e = await refused(promise);
  assert.ok(e instanceof SilentLoginError);
  assert.equal(e.simReason, 'token_unusable');
  assert.equal(e.networkError, 'cellular_unavailable');
  assert.equal(e.code, 'SILENT_LOGIN_FAILED');
  assert.deepEqual(location.visited, []);
});

test('require-cellular on an unknown bearer is cellular_unavailable too', async () => {
  const { promise } = run({
    backend: fakeBackend(),
    authorization: { navigator: {}, bearerPolicy: 'require-cellular' },
  });
  const e = await refused(promise);
  assert.equal(e.simReason, 'no_token_source');
  assert.equal(e.networkError, 'cellular_unavailable');
});

test('a request the backend built wrong is invalid_authorization_request, never navigated', async () => {
  for (const url of [AUTHORIZE.replace('prompt=none', 'prompt=login'), '', null, 42]) {
    const { promise, location } = run({ backend: fakeBackend({ url }) });
    const e = await refused(promise);
    assert.ok(e instanceof SilentLoginError);
    assert.equal(e.networkError, 'invalid_authorization_request');
    assert.deepEqual(location.visited, []);
  }
});

test('a navigation that throws is navigation_failed', async () => {
  const location = { assign() { throw new Error('blocked'); } };
  const { promise } = run({ backend: fakeBackend(), location });
  const e = await refused(promise);
  assert.equal(e.networkError, 'navigation_failed');
  assert.equal(e.simReason, 'no_token_source');
});

// ------------------------------------------------------------------ modes

test('NETWORK_ONLY never calls the source and reports no SIM reason', async () => {
  const source = fakeSource(TOKEN);
  const backend = fakeBackend();
  const { promise, location } = run({ mode: 'NETWORK_ONLY', operatorTokenSource: source, backend });
  assert.deepEqual(await promise, { path: 'NETWORK', navigated: true, simReason: null });
  assert.equal(source.calls.length, 0);
  assert.deepEqual(backend.calls.withOperatorToken, []);
  assert.deepEqual(location.visited, [['assign', AUTHORIZE]]);

  const failed = run({
    mode: 'NETWORK_ONLY', operatorTokenSource: source, backend, authorization: { navigator: wifi },
  });
  const e = await refused(failed.promise);
  assert.equal(e.simReason, null);
  assert.equal(e.networkError, 'cellular_unavailable');
  assert.equal(source.calls.length, 0);
});

test('NETWORK_ONLY needs no withOperatorToken on the backend', async () => {
  const location = fakeLocation();
  const result = await silentLogin({
    mode: 'NETWORK_ONLY',
    backend: { startNetworkLogin: async () => AUTHORIZE },
    authorization: { navigator: cellular, location },
  });
  assert.equal(result.path, 'NETWORK');
});

test('SIM_ONLY never runs v1: each v2 reason is an error with no network error', async () => {
  const cases = [
    [undefined, {}, 'no_token_source'],
    [fakeSource(null), {}, 'no_token'],
    [fakeSource(() => Promise.reject(new Error('x'))), {}, 'token_source_failed'],
    [fakeSource(never), {}, 'token_source_timeout'],
    [fakeSource(TOKEN), { answer: null }, 'token_unusable'],
  ];
  for (const [source, backendOptions, reason] of cases) {
    const backend = fakeBackend(backendOptions);
    const { promise, location } = run({
      mode: 'SIM_ONLY', operatorTokenSource: source, backend, simBudgetMs: 20,
    });
    const e = await refused(promise);
    assert.ok(e instanceof SilentLoginError, reason);
    assert.equal(e.simReason, reason);
    assert.equal(e.networkError, null);
    assert.equal(backend.calls.startNetworkLogin, 0);
    assert.deepEqual(location.visited, []);
  }
});

test('SIM_ONLY success needs no startNetworkLogin on the backend', async () => {
  const result = await silentLogin({
    mode: 'SIM_ONLY',
    operatorTokenSource: async () => TOKEN,
    backend: { withOperatorToken: async () => 'yes' },
  });
  assert.deepEqual(result, { path: 'SIM_BASED', answer: 'yes', simReason: null });
});

// ------------------------------------------------------------------ S4: backend errors propagate

test('a backend failure on the token path ends the call: no fallback', async () => {
  const down = new Error('bank backend unreachable');
  const backend = fakeBackend({ tokenError: down });
  const { promise, location } = run({ operatorTokenSource: fakeSource(TOKEN), backend });
  const e = await refused(promise);
  assert.equal(e, down, 'the same error, not wrapped');
  assert.equal(backend.calls.startNetworkLogin, 0);
  assert.deepEqual(location.visited, []);
});

test('a backend failure when starting v1 ends the call with that error', async () => {
  const down = new Error('bank backend unreachable');
  const { promise, location } = run({ backend: fakeBackend({ startError: down }) });
  assert.equal(await refused(promise), down);
  assert.deepEqual(location.visited, []);
});

// ------------------------------------------------------------------ S5 / S6: nothing leaks

test('the token never reaches the navigation URL, the error or its JSON', async () => {
  const backend = fakeBackend({ answer: null });
  const location = fakeLocation();
  const ok = await silentLogin({
    operatorTokenSource: fakeSource(TOKEN), backend,
    authorization: { navigator: cellular, location },
  });
  assert.equal(ok.path, 'NETWORK');
  for (const [, url] of location.visited) {
    assert.ok(!url.includes(TOKEN) && !url.includes('operatortoken'), 'no token in the URL');
    assert.ok(!url.includes('login_hint'), 'v1 never carries a login_hint');
  }
  assert.ok(!JSON.stringify(ok).includes(TOKEN));

  const failed = run({
    operatorTokenSource: fakeSource(TOKEN), backend, authorization: { navigator: wifi },
  });
  const e = await refused(failed.promise);
  for (const text of [e.message, String(e), JSON.stringify(e), e.stack]) {
    assert.ok(!text.includes(TOKEN), 'no token in the error');
  }
  const thrown = run({
    operatorTokenSource: () => { throw new Error(`source said ${TOKEN}`); },
    backend: fakeBackend(),
    mode: 'SIM_ONLY',
  });
  const e2 = await refused(thrown.promise);
  assert.ok(!`${e2.message}${JSON.stringify(e2)}${e2.stack}`.includes(TOKEN));
  assert.equal(e2.cause, undefined, 'the source error is not carried along');
});

test('authorization options must not carry an operator token of their own (v1 only)', async () => {
  const source = fakeSource(TOKEN);
  const backend = fakeBackend();
  const { promise, location } = run({
    operatorTokenSource: source, backend, authorization: { operatorToken: TOKEN },
  });
  const e = await refused(promise);
  assert.ok(e instanceof TypeError);
  assert.ok(!e.message.includes(TOKEN));
  assert.equal(source.calls.length, 0);
  assert.equal(backend.calls.startNetworkLogin, 0);
  assert.deepEqual(location.visited, []);
});

// ------------------------------------------------------------------ abort and configuration

test('the caller aborting during v2 rejects with its reason, and v1 never starts', async () => {
  const controller = new AbortController();
  const source = fakeSource(never);
  const backend = fakeBackend();
  const { promise, location } = run({
    operatorTokenSource: source, backend, signal: controller.signal, simBudgetMs: 5000,
  });
  await new Promise(setImmediate);
  const reason = new Error('user left');
  controller.abort(reason);
  assert.equal(await refused(promise), reason);
  assert.equal(source.calls[0].signal.aborted, true, 'the source sees the abort');
  assert.equal(backend.calls.startNetworkLogin, 0);
  assert.deepEqual(location.visited, []);
});

test('an already aborted signal: nothing is called', async () => {
  const controller = new AbortController();
  controller.abort();
  const source = fakeSource(TOKEN);
  const backend = fakeBackend();
  const { promise, location } = run({
    operatorTokenSource: source, backend, signal: controller.signal,
  });
  const e = await refused(promise);
  assert.equal(e.name, 'AbortError');
  assert.equal(source.calls.length, 0);
  assert.equal(backend.calls.startNetworkLogin, 0);
  assert.deepEqual(location.visited, []);
});

test('an abort while the backend builds the v1 request stops before the navigation', async () => {
  const controller = new AbortController();
  const location = fakeLocation();
  const backend = {
    async startNetworkLogin() {
      controller.abort();
      return AUTHORIZE;
    },
  };
  const e = await refused(silentLogin({
    mode: 'NETWORK_ONLY', backend, signal: controller.signal,
    authorization: { navigator: cellular, location },
  }));
  assert.equal(e.name, 'AbortError');
  assert.deepEqual(location.visited, []);
});

test('a broken configuration is a TypeError before anything runs', async () => {
  const source = fakeSource(TOKEN);
  const backend = fakeBackend();
  const bad = [
    undefined,
    null,
    { backend, mode: 'SIM_FIRST' },
    { backend, simBudgetMs: 0 },
    { backend, simBudgetMs: -1 },
    { backend, simBudgetMs: Number.NaN },
    { backend, simBudgetMs: '10000' },
    { backend, simBudgetMs: 2 ** 31 },
    { backend: null },
    { backend: { startNetworkLogin: backend.startNetworkLogin } },
    { backend: { withOperatorToken: backend.withOperatorToken } },
    { backend: { startNetworkLogin: backend.startNetworkLogin }, mode: 'SIM_ONLY' },
    { backend: { withOperatorToken: backend.withOperatorToken }, mode: 'NETWORK_ONLY' },
    { backend, operatorTokenSource: TOKEN },
    { backend, authorization: 'cellular' },
    { backend, authorization: { bearerPolicy: 'prefer-cellular' } },
    { backend, signal: 'abort' },
  ];
  for (const options of bad) {
    const e = await refused(silentLogin(options === undefined ? undefined : {
      operatorTokenSource: source, ...options,
    }));
    assert.ok(e instanceof TypeError, `${JSON.stringify(options)}: ${e && e.message}`);
  }
  assert.equal(source.calls.length, 0);
  assert.deepEqual(backend.calls, { withOperatorToken: [], startNetworkLogin: 0 });
});

test('SilentLoginError: codes only, unknown text is not echoed', () => {
  const e = new SilentLoginError('token_unusable', 'access_denied');
  assert.equal(e.name, 'SilentLoginError');
  assert.equal(e.code, 'SILENT_LOGIN_FAILED');
  assert.match(e.message, /token_unusable/);
  assert.match(e.message, /access_denied/);
  const skipped = new SilentLoginError(null, 'cellular_unavailable');
  assert.equal(skipped.simReason, null);
  assert.match(skipped.message, /skipped/);
  const odd = new SilentLoginError(`tel:+251911000000 ${TOKEN}`, 'a sentence with spaces');
  assert.equal(odd.simReason, 'unknown_error');
  assert.equal(odd.networkError, 'unknown_error');
  assert.ok(!odd.message.includes(TOKEN) && !odd.message.includes('251911'));
});
