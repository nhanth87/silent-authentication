/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Tests: hardening of the authorization path (audit 2026-12 proposals) — URL
 * shape, callback matching, issuer, state on errors, the operator-token
 * switch, and clearing the callback from the address bar.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import * as nv from '../src/number-verification.js';

const { AuthorizationError, AuthMethod, parseAuthorizeUrl, parseAuthorizationCallback, startAuthorization } = nv;

const OK = 'https://sas.example.et/authorize?response_type=code&client_id=bank'
  + '&redirect_uri=https%3A%2F%2Fbank.example%2Fcb&scope=openid%20number-verification%3Averify'
  + '&state=s1&nonce=n1&code_challenge=Q2hhbGxlbmdl&code_challenge_method=S256&prompt=none';
const CB = 'https://bank.example/cb';
const ISS = 'https://sas.example.et';

const refusal = (url, state = 's1', options = undefined) => {
  try {
    parseAuthorizationCallback(url, state, options);
  } catch (e) {
    assert.ok(e instanceof AuthorizationError, `an AuthorizationError, got ${e && e.name}: ${e && e.message}`);
    return e;
  }
  return assert.fail('the callback was accepted');
};

// ---- H2 (Web P3): no userinfo, no fragment ----------------------------------

test('H2: userinfo and a fragment are refused in the URL and in redirect_uri', () => {
  const bad = [
    OK.replace('https://', 'https://alice:pw@'),
    `${OK}#frag`,
    OK.replace('https%3A%2F%2Fbank.example%2Fcb', 'https%3A%2F%2Falice%40bank.example%2Fcb'),
    OK.replace('https%3A%2F%2Fbank.example%2Fcb', 'https%3A%2F%2Fbank.example%2Fcb%23frag'),
  ];
  for (const url of bad) {
    assert.throws(() => parseAuthorizeUrl(url), (e) => e instanceof TypeError
      && /userinfo|fragment/.test(e.message) && !e.message.includes('alice'), url);
  }
});

test('H2: nothing is navigated for a URL with userinfo', () => {
  const visited = [];
  assert.throws(() => startAuthorization(OK.replace('https://', 'https://alice:pw@'), {
    navigator: {}, location: { assign: (u) => visited.push(u) },
  }), TypeError);
  assert.deepEqual(visited, []);
});

// ---- H3 (Web P4): callback matching ------------------------------------------

test('H3: redirectUri matches by scheme, host, effective port and exact path', () => {
  const ok = (cb, expected = CB) => parseAuthorizationCallback(`${cb}?code=c-1&state=s1`, 's1',
    { redirectUri: expected });
  assert.equal(ok('https://bank.example:443/cb').code, 'c-1', 'default port');
  assert.equal(ok('HTTPS://BANK.EXAMPLE/cb').code, 'c-1', 'letter case of scheme and host');
  assert.equal(ok('https://bank.example/cb', 'https://bank.example:443/cb').code, 'c-1');
  assert.equal(ok('http://bank.example:80/cb', 'http://bank.example/cb').code, 'c-1');
  for (const other of ['https://bank.example:8443/cb', 'https://bank.example/cb2', 'https://bank.example/CB',
    'https://other.example/cb', 'http://bank.example/cb', 'http://bank.example:443/cb']) {
    const e = refusal(`${other}?code=c-1&state=s1`, 's1', { redirectUri: CB });
    assert.equal(e.error, 'invalid_response', other);
  }
});

test('H3: without redirectUri the callback address is not compared', () => {
  // guards unchanged behaviour
  assert.equal(parseAuthorizationCallback('https://anywhere.example/x?code=c-1&state=s1', 's1').code, 'c-1');
});

test('H3: a redirectUri that is not an absolute URL is a TypeError', () => {
  assert.throws(() => parseAuthorizationCallback(`${CB}?code=c-1&state=s1`, 's1', { redirectUri: '/cb' }),
    TypeError);
});

// ---- H4 (P6): expected issuer -----------------------------------------------

test('H4: with expectedIssuer a callback without iss is refused', () => {
  assert.equal(refusal(`${CB}?code=c-1&state=s1`, 's1', { expectedIssuer: ISS }).error, 'invalid_issuer');
  assert.equal(refusal(`${CB}?error=access_denied&state=s1`, 's1', { expectedIssuer: ISS }).error,
    'invalid_issuer');
});

test('H4: without expectedIssuer an iss is ignored', () => {
  // guards unchanged behaviour
  const r = parseAuthorizationCallback(`${CB}?code=c-1&state=s1&iss=${encodeURIComponent('https://x.example')}`,
    's1');
  assert.equal(r.code, 'c-1');
});

// ---- H5 (Web P9): state on an error callback ------------------------------

test('H5: an error callback without state, or with another, is a state mismatch', () => {
  assert.equal(refusal(`${CB}?error=access_denied`).error, 'invalid_state');
  assert.equal(refusal(`${CB}?error=access_denied&state=other`).error, 'invalid_state');
  assert.equal(refusal(`${CB}?error=access_denied&state=s1`, '').error, 'invalid_state');
});

test('H5: an error callback for this request keeps the server\'s code', () => {
  // guards unchanged behaviour
  assert.equal(refusal(`${CB}?error=login_required&state=s1`).error, 'login_required');
});

// ---- H8 (Web P5): operator token ------------------------------------------

test('H8: a refused device token is a distinct outcome on the token path', () => {
  const e = refusal(`${CB}?error=invalid_request&state=s1`, 's1', { method: AuthMethod.OPERATOR_TOKEN });
  assert.equal(e.error, 'operator_token_not_accepted');
  assert.equal(refusal(`${CB}?error=invalid_request&state=s1`).error, 'invalid_request',
    'the network path reports the server\'s code as is');
  assert.equal(refusal(`${CB}?error=invalid_request&state=s1`, 's1', { method: AuthMethod.NETWORK }).error,
    'invalid_request');
});

test('H8: the token path replaces the history entry; the network path does not', () => {
  const assigned = [];
  const replaced = [];
  const loc = { assign: (u) => assigned.push(u), replace: (u) => replaced.push(u) };
  startAuthorization(OK, { navigator: { connection: { type: 'wifi' } }, location: loc, operatorToken: 'tk-1' });
  assert.equal(replaced.length, 1, 'location.replace: the token never becomes a history entry');
  assert.equal(assigned.length, 0);
  startAuthorization(OK, { navigator: { connection: { type: 'cellular', effectiveType: '4g' } }, location: loc });
  assert.equal(assigned.length, 1, 'the network path keeps location.assign');
});

test('H8: a location without replace still navigates the token path', () => {
  // guards unchanged behaviour for a caller that passes only assign
  const assigned = [];
  startAuthorization(OK, { navigator: {}, location: { assign: (u) => assigned.push(u) }, operatorToken: 'tk-1' });
  assert.equal(assigned.length, 1);
});

// ---- H13 (Web P10): clear the callback from the address bar -----------------

test('H13: clearCallbackFromHistory removes the response and keeps the rest', () => {
  const calls = [];
  const history = { state: { k: 1 }, replaceState: (...a) => calls.push(a) };
  const location = { href: `${CB}?lang=am&code=c-1&state=s1&iss=${encodeURIComponent(ISS)}#top` };
  const left = nv.clearCallbackFromHistory({ location, history });
  assert.equal(left, '/cb?lang=am#top');
  assert.deepEqual(calls, [[{ k: 1 }, '', '/cb?lang=am#top']]);
});

test('H13: error parameters are removed too, and a bare callback leaves the path', () => {
  const calls = [];
  const history = { state: null, replaceState: (...a) => calls.push(a) };
  const location = { href: `${CB}?error=access_denied&error_description=x&error_uri=y&state=s1` };
  assert.equal(nv.clearCallbackFromHistory({ location, history }), '/cb');
  assert.deepEqual(calls, [[null, '', '/cb']]);
});

test('H13: without a history to edit it is a TypeError, and the parser stays pure', () => {
  assert.throws(() => nv.clearCallbackFromHistory({ location: { href: CB }, history: {} }), TypeError);
  const calls = [];
  globalThis.history = { state: null, replaceState: (...a) => calls.push(a) };
  try {
    parseAuthorizationCallback(`${CB}?code=c-1&state=s1`, 's1');
    assert.deepEqual(calls, [], 'parsing never edits the history');
  } finally {
    delete globalThis.history;
  }
});
