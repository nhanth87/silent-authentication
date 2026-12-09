/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Tests: what a hostile callback URL or a broken authorization request can put
 * into an error, a log line or the page. Audit: docs/design/web-sdk-audit-2026-12.md.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { inspect } from 'node:util';

import {
  AuthorizationError, SimCredentialUnsupportedError, parseAuthorizeUrl, parseAuthorizationCallback,
  queryParams, requestSimCredential,
} from '../src/number-verification.js';

const OK = 'https://sas.example.et/authorize?response_type=code&client_id=bank'
  + '&redirect_uri=https%3A%2F%2Fbank.example%2Fcb&scope=openid%20number-verification%3Averify'
  + '&state=s1&nonce=n1&code_challenge=Q2hhbGxlbmdl&code_challenge_method=S256&prompt=none';
const CB = 'https://bank.example/cb';
const ISS = 'https://sas.example.et';

const rule = (url, opts) => {
  try {
    parseAuthorizeUrl(url, opts);
  } catch (e) {
    assert.ok(e instanceof TypeError, `a TypeError, got ${e && e.name}: ${e && e.message}`);
    return e.message;
  }
  throw new Error('expected a refusal');
};

const refusal = (url, ...rest) => {
  const [state, options] = rest.length === 0 ? ['s1'] : rest;
  try {
    parseAuthorizationCallback(url, state, options);
  } catch (e) {
    assert.ok(e instanceof AuthorizationError, `an AuthorizationError, got ${e && e.name}`);
    return e;
  }
  throw new Error('expected a refusal');
};

test('W1: a redirect error that is not a code never reaches the message', () => {
  const text = 'subscriber +251911111111 has no binding';
  const e = refusal(`${CB}?error=${encodeURIComponent(text)}&state=s1`);
  assert.ok(!e.message.includes('251911111111'), 'free text from the URL is not a code');
  assert.ok(!e.error.includes('251911111111'), 'nor is it the error code');
  assert.equal(e.error, 'invalid_response');
});

test('W1: an empty redirect error is an invalid response', () => {
  assert.equal(refusal(`${CB}?error=&state=s1`).error, 'invalid_response');
});

test('a well-formed redirect error is kept as is', () => {
  assert.equal(refusal(`${CB}?error=access_denied&state=s1`).error, 'access_denied');
  assert.equal(refusal(`${CB}?error=temporarily_unavailable&state=s1`).retryLater, true);
});

test('W2: the server description is not printed or serialised with the error', () => {
  const e = refusal(`${CB}?error=access_denied&error_description=no%20binding%20for%20%2B251911111111&state=s1`);
  assert.equal(e.description, 'no binding for +251911111111', 'still readable on purpose');
  assert.ok(!JSON.stringify(e).includes('251911111111'), 'JSON.stringify(error) is a log line');
  assert.ok(!inspect(e).includes('251911111111'), 'so is console.log(error)');
  assert.ok(!String(e.stack).includes('251911111111'));
});

test('W2: a description is bounded and holds no control characters', () => {
  const long = refusal(`${CB}?error=access_denied&error_description=${'a'.repeat(5000)}&state=s1`);
  assert.ok(long.description.length <= 256, `kept ${long.description.length} characters`);
  const ctl = refusal(`${CB}?error=access_denied&error_description=line1%0D%0Aline2%1B%5B31m&state=s1`);
  assert.ok(!/[\u0000-\u001f\u007f]/.test(ctl.description), 'no CR, LF or escape reaches a log');
});

test('W4: a blank expected state never matches', () => {
  assert.equal(refusal(`${CB}?code=c-1&state=`, '').error, 'invalid_state');
  assert.equal(refusal(`${CB}?code=c-1`, '').error, 'invalid_state');
  assert.equal(refusal(`${CB}?code=c-1&state=%20`, ' ').error, 'invalid_state');
  assert.equal(refusal(`${CB}?code=c-1&state=s1`, undefined).error, 'invalid_state');
  assert.equal(refusal(`${CB}?code=c-1&state=s1`, null).error, 'invalid_state');
});

test('W5: a repeated or malformed parameter is refused without echoing URL text', () => {
  const key = 'operatortoken%3Asecret-token-value';
  const msg = rule(`${OK}&${key}=1&${key}=2`);
  assert.ok(!msg.includes('secret-token-value'), `the message echoed a parameter name: ${msg}`);
  assert.match(rule(`${OK}&state=s2`), /repeated: state/, 'a known name is still named');
  assert.match(rule(`${OK}&x=%E0%A4%A`), /malformed/, 'bad percent-encoding is a rule, not a URIError');
  assert.throws(() => queryParams('?a=%'), TypeError);
});

test('W6: redirect_uri must be a place a browser can safely return to', () => {
  const withRedirect = (uri) => OK.replace('https%3A%2F%2Fbank.example%2Fcb', encodeURIComponent(uri));
  assert.match(rule(withRedirect('javascript:alert(document.domain)')), /redirect_uri/);
  assert.match(rule(withRedirect('data:text/html,<script>alert(1)</script>')), /redirect_uri/);
  assert.match(rule(withRedirect('http://bank.example/cb')), /redirect_uri must use https/);
  parseAuthorizeUrl(withRedirect('http://127.0.0.1:8080/cb').replace('https://', 'http://'),
    { allowInsecureHttp: true });
});

test('W7: iss is compared when the page knows the issuer (RFC 9207)', () => {
  const ok = parseAuthorizationCallback(`${CB}?code=c-1&state=s1&iss=${encodeURIComponent(ISS)}`,
    's1', { expectedIssuer: ISS });
  assert.deepEqual(ok, { code: 'c-1', state: 's1' });
  const foreign = `${CB}?code=c-1&state=s1&iss=${encodeURIComponent('https://evil.example')}`;
  assert.equal(refusal(foreign, 's1', { expectedIssuer: ISS }).error, 'invalid_issuer');
  // Simple string comparison: no normalisation (RFC 9207 section 2.4).
  const slash = `${CB}?code=c-1&state=s1&iss=${encodeURIComponent(`${ISS}/`)}`;
  assert.equal(refusal(slash, 's1', { expectedIssuer: ISS }).error, 'invalid_issuer');
  // Missing: refused once the page knows the issuer (H4, 2026-12-10: the same
  // rule as Android and iOS); requireIssuer is kept and changes nothing.
  assert.equal(refusal(`${CB}?code=c-1&state=s1`, 's1', { expectedIssuer: ISS }).error, 'invalid_issuer');
  assert.equal(refusal(`${CB}?code=c-1&state=s1`, 's1',
    { expectedIssuer: ISS, requireIssuer: true }).error, 'invalid_issuer');
  assert.throws(() => parseAuthorizationCallback(`${CB}?code=c-1&state=s1`, 's1',
    { requireIssuer: true }), TypeError);
});

test('W7: an error from another issuer is not this server\'s error', () => {
  const forged = `${CB}?error=temporarily_unavailable&error_description=try%20again%20soon&state=s1`
    + `&iss=${encodeURIComponent('https://evil.example')}`;
  const e = refusal(forged, 's1', { expectedIssuer: ISS });
  assert.equal(e.error, 'invalid_issuer');
  assert.equal(e.retryLater, false);
  assert.ok(!String(e.description).includes('try again'), 'nor is its text this server\'s text');
});

test('without an expected issuer the callback is read as before', () => {
  assert.deepEqual(parseAuthorizationCallback(`${CB}?code=c-1&state=s1&iss=${encodeURIComponent(ISS)}`, 's1'),
    { code: 'c-1', state: 's1' });
});

// ---------------------------------------------------------------- Digital Credentials API

const PROTOCOL = 'openid4vp-v1-unsigned';
const browser = (allows = () => true) => {
  function DigitalCredential() {}
  DigitalCredential.userAgentAllowsProtocol = allows;
  return { DigitalCredential, isSecureContext: true };
};
const answering = (answer) => {
  const asked = [];
  return { asked, get: async (o) => { asked.push(o); return answer; } };
};

test('W21: request data must be an object, as the API defines it', async () => {
  const credentials = answering({ protocol: PROTOCOL, data: {} });
  for (const data of ['{"nonce":"n"}', 7, null, true]) {
    // eslint-disable-next-line no-await-in-loop
    await assert.rejects(requestSimCredential({
      requests: [{ protocol: PROTOCOL, data }], credentials, globals: browser(),
    }), TypeError, `accepted data ${JSON.stringify(data)}`);
  }
  assert.equal(credentials.asked.length, 0, 'the OS sheet is not opened for a malformed request');
});

test('W22: an answer in a protocol nobody asked for is not a credential', async () => {
  const credentials = answering({ protocol: 'org-iso-mdoc', data: { response: 'x' } });
  await assert.rejects(requestSimCredential({
    requests: [{ protocol: PROTOCOL, data: { nonce: 'n' } }], credentials, globals: browser(),
  }), SimCredentialUnsupportedError);
});

test('W22: answer data that is not an object is not a credential', async () => {
  for (const data of ['eyJ...', 5, null, ['x']]) {
    const credentials = answering({ protocol: PROTOCOL, data });
    // eslint-disable-next-line no-await-in-loop
    await assert.rejects(requestSimCredential({
      requests: [{ protocol: PROTOCOL, data: { nonce: 'n' } }], credentials, globals: browser(),
    }), SimCredentialUnsupportedError, `accepted answer data ${JSON.stringify(data)}`);
  }
});

test('W23: a protocol the browser does not allow is refused before any sheet is shown', async () => {
  const credentials = answering({ protocol: PROTOCOL, data: {} });
  await assert.rejects(requestSimCredential({
    requests: [{ protocol: PROTOCOL, data: { nonce: 'n' } }], credentials, globals: browser(() => false),
  }), SimCredentialUnsupportedError);
  assert.equal(credentials.asked.length, 0, 'credentials.get was called for a protocol the browser refuses');
  // Only the allowed requests are handed over.
  const mixed = answering({ protocol: PROTOCOL, data: { vp_token: {} } });
  await requestSimCredential({
    requests: [{ protocol: 'org-iso-mdoc', data: {} }, { protocol: PROTOCOL, data: { nonce: 'n' } }],
    credentials: mixed,
    globals: browser((p) => p === PROTOCOL),
  });
  assert.deepEqual(mixed.asked[0].digital.requests.map((r) => r.protocol), [PROTOCOL]);
});

test('the answer is handed back as received, and no message carries it', async () => {
  const data = { vp_token: { agg: ['secret-sd-jwt~kb'] } };
  const credentials = answering({ protocol: PROTOCOL, data });
  const r = await requestSimCredential({
    requests: [{ protocol: PROTOCOL, data: { nonce: 'n' } }], credentials, globals: browser(),
  });
  assert.equal(r.data, data, 'the same object: nothing is parsed or copied');
  assert.equal(r.protocol, PROTOCOL);
});

test('W26: a log line of the parsed request holds no query: no hint, no state, no challenge', () => {
  const parsed = parseAuthorizeUrl(`${OK}&login_hint=tel%3A%2B251911111111`);
  const line = JSON.stringify({ event: 'authorize', parsed });
  assert.ok(!line.includes('251911111111'), `the login hint was serialised: ${line}`);
  assert.ok(!line.includes('Q2hhbGxlbmdl') && !line.includes('s1'), 'nor the challenge or the state');
  assert.deepEqual(JSON.parse(line).parsed, {
    authorizationEndpoint: 'https://sas.example.et/authorize',
    redirectUri: 'https://bank.example/cb',
    hasLoginHint: true,
  });
  // The object itself is unchanged: same members, still usable.
  assert.deepEqual(Object.keys(parsed), ['url', 'state', 'redirectUri', 'hasLoginHint']);
  assert.equal({ ...parsed }.url, parsed.url);
});

test('W26: credentials in the authority never reach that log line', () => {
  // Since H2 (audit P3, 2026-12-10) a URL with credentials is refused at parse,
  // so it cannot reach a log line; the refusal does not echo them either.
  const withUser = OK.replace('https://sas.example.et', 'https://user:secret@sas.example.et');
  assert.throws(() => parseAuthorizeUrl(withUser),
    (e) => e instanceof TypeError && /userinfo/.test(e.message) && !e.message.includes('secret'));
});
