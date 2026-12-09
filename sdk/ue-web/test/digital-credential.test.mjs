/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Tests: the two documents of the SIM-based path through the Digital
 * Credentials API. Shapes from the CAMARA NV r4.2 "Operator Token Acquisition"
 * guide (Steps 1.3, 1.4, 2) and the Android "Implement phone number
 * verification" page; rules as in the Android SDK's DigitalCredentialTest.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inspect } from 'node:util';

import {
  CREDENTIAL_FORMAT, DIGITAL_CREDENTIAL_PROTOCOL, DigitalCredentialError, INVALID_CREDENTIAL_REQUEST,
  INVALID_RESPONSE, digitalCredentialRequest, simCredentialToken,
} from '../src/digital-credential.js';
import { requestSimCredential } from '../src/number-verification.js';

const AGG = 'agg-7f3c';
const JWT = 'eyJhbGciOiJFUzI1NiIsIng1YyI6WyJNSUlCIl19.eyJub25jZSI6Im4tMSJ9.c2ln';
const VCT = 'number-verification/device-phone-number/ts43';
const SD_JWT = 'eyJpc3N1ZXIiOjF9.eyJ2Y3QiOjF9.c2ln~eyJrYiI6MX0.eyJhdWQiOjF9.c2ln';

const credential = (over = {}) => ({
  id: AGG,
  format: 'dc-authorization+sd-jwt',
  meta: { vct_values: [VCT], credential_authorization_jwt: JWT },
  ...over,
});
const request = (over = {}) => ({
  response_type: 'vp_token',
  response_mode: 'dc_api',
  nonce: 'n-1',
  dcql_query: { credentials: [credential()] },
  ...over,
});
const answer = (vpToken) => ({ protocol: 'openid4vp-v1-unsigned', data: { vp_token: vpToken } });

const refusedRequest = (input, options) => {
  try {
    digitalCredentialRequest(input, options);
  } catch (e) {
    assert.ok(e instanceof DigitalCredentialError, `a DigitalCredentialError, got ${e && e.name}: ${e && e.message}`);
    assert.equal(e.error, INVALID_CREDENTIAL_REQUEST);
    return e.message;
  }
  throw new Error('expected a refusal');
};
const refusedAnswer = (input, ...rest) => {
  try {
    simCredentialToken(input, rest.length === 0 ? AGG : rest[0]);
  } catch (e) {
    assert.ok(e instanceof DigitalCredentialError, `a DigitalCredentialError, got ${e && e.name}: ${e && e.message}`);
    return e;
  }
  throw new Error('expected a refusal');
};

test('the fixed names are the ones of the guide', () => {
  assert.equal(DIGITAL_CREDENTIAL_PROTOCOL, 'openid4vp-v1-unsigned');
  assert.equal(CREDENTIAL_FORMAT, 'dc-authorization+sd-jwt');
});

test('a credential object is wrapped into the request of the guide', () => {
  const dc = digitalCredentialRequest(JSON.stringify(credential()), { nonce: 'n-1' });
  assert.equal(dc.eligible, true);
  assert.equal(dc.aggregatorId, AGG);
  assert.deepEqual(dc.vctValues, [VCT]);
  assert.equal(dc.responseMode, 'dc_api');
  assert.deepEqual(dc.requests, [{
    protocol: 'openid4vp-v1-unsigned',
    data: {
      response_type: 'vp_token',
      response_mode: 'dc_api',
      nonce: 'n-1',
      dcql_query: { credentials: [credential()] },
    },
  }]);
  assert.equal(dc.error, null);
  assert.deepEqual(dc.fallbackOptions, []);
});

test('an object the page already parsed is accepted like its text', () => {
  const fromObject = digitalCredentialRequest(credential(), { nonce: 'n-1' });
  const fromText = digitalCredentialRequest(JSON.stringify(credential()), { nonce: 'n-1' });
  assert.deepEqual(fromObject.requests, fromText.requests);
});

test('optional DCQL claims and unknown members travel unchanged', () => {
  const withHints = credential({
    claims: [{ path: ['carrier_hint'], values: ['310250'] }, { path: ['subscription_hint'], values: [1] }],
    future_member: { a: [1, 2, 3] },
  });
  const dc = digitalCredentialRequest(withHints, { nonce: 'n-1' });
  assert.deepEqual(dc.requests[0].data.dcql_query.credentials[0], withHints);
});

test('a request the backend built is wrapped as it is, and its nonce is compared', () => {
  const dc = digitalCredentialRequest(request(), { nonce: 'n-1' });
  assert.deepEqual(dc.requests, [{ protocol: 'openid4vp-v1-unsigned', data: request() }]);
  assert.equal(digitalCredentialRequest(request()).aggregatorId, AGG, 'the nonce is optional here');
  assert.match(refusedRequest(request(), { nonce: 'other' }), /nonce is not the one/);
  assert.match(refusedRequest(request({ nonce: '' })), /no nonce/);
});

test('an envelope is checked and passed on whole', () => {
  const envelope = {
    requests: [
      { protocol: 'org-iso-mdoc', data: { deviceRequest: 'x' } },
      { protocol: 'openid4vp-v1-unsigned', data: request() },
    ],
  };
  const dc = digitalCredentialRequest(JSON.stringify(envelope), { nonce: 'n-1' });
  assert.deepEqual(dc.requests, envelope.requests);
  assert.equal(dc.aggregatorId, AGG);
  assert.match(refusedRequest({ requests: [envelope.requests[0]] }), /no request with protocol/);
  assert.match(refusedRequest({ requests: [envelope.requests[1], envelope.requests[1]] }), /more than one/);
  assert.match(refusedRequest({ requests: [{ protocol: 'openid4vp-v1-unsigned' }] }), /no data object/);
  assert.match(refusedRequest({ requests: 'x' }), /no request with protocol/);
});

test('both response modes of OpenID4VP are accepted, nothing else', () => {
  assert.equal(digitalCredentialRequest(request({ response_mode: 'dc_api.jwt' })).responseMode, 'dc_api.jwt');
  assert.match(refusedRequest(request({ response_mode: 'direct_post' })), /response_mode/);
  assert.match(refusedRequest(request({ response_mode: undefined })), /response_mode/);
  assert.match(refusedRequest(request({ response_type: 'code' })), /response_type/);
});

test('every rule of the credential object', () => {
  assert.match(refusedRequest(credential({ format: 'dc+sd-jwt' }), { nonce: 'n' }), /format/);
  assert.match(refusedRequest(credential({ id: '' }), { nonce: 'n' }), /id/);
  assert.match(refusedRequest(credential({ id: 7 }), { nonce: 'n' }), /id/);
  assert.match(refusedRequest(credential({ meta: undefined }), { nonce: 'n' }), /meta/);
  assert.match(refusedRequest(credential({ meta: { vct_values: [], credential_authorization_jwt: JWT } }),
    { nonce: 'n' }), /vct_values/);
  assert.match(refusedRequest(credential({ meta: { vct_values: [''], credential_authorization_jwt: JWT } }),
    { nonce: 'n' }), /vct_values/);
  assert.match(refusedRequest(credential({ meta: { vct_values: 'x', credential_authorization_jwt: JWT } }),
    { nonce: 'n' }), /vct_values/);
  assert.match(refusedRequest(credential({ meta: { vct_values: [VCT] } }), { nonce: 'n' }), /credential_authorization_jwt/);
  assert.match(refusedRequest(credential()), /nonce is required/);
  assert.match(refusedRequest(credential(), { nonce: ' ' }), /nonce is required/);
  assert.match(refusedRequest(credential(), { nonce: 5 }), /nonce must be a string/);
});

test('a request without a TS.43 credential, or with a broken one, is refused', () => {
  const other = { id: 'x', format: 'mso_mdoc', meta: {} };
  assert.match(refusedRequest(request({ dcql_query: { credentials: [other] } })), /carries no/);
  assert.match(refusedRequest(request({ dcql_query: { credentials: [] } })), /carries no/);
  assert.match(refusedRequest(request({ dcql_query: {} })), /carries no/);
  assert.match(refusedRequest(request({ dcql_query: { credentials: ['x'] } })), /not a JSON object/);
  assert.match(refusedRequest(request({ dcql_query: { credentials: [other, credential({ id: '' })] } })), /id/);
  const two = request({ dcql_query: { credentials: [other, credential(), credential({ id: 'second' })] } });
  assert.equal(digitalCredentialRequest(two).aggregatorId, AGG, 'the first TS.43 credential names the answer');
});

test('the fallback answer is a result, not an error, and never a request', () => {
  const dc = digitalCredentialRequest({
    error: 'carrier_not_supported',
    error_description: 'None of the provided carrier IDs are eligible for +251911111111.',
    fallback_options: ['sms_otp', 'totp', 'call the helpdesk please', 7],
  });
  assert.equal(dc.eligible, false);
  assert.equal(dc.requests, null);
  assert.equal(dc.aggregatorId, null);
  assert.equal(dc.error, 'carrier_not_supported');
  assert.deepEqual(dc.fallbackOptions, ['sms_otp', 'totp'], 'an option is a method name, not a sentence');
  assert.match(dc.errorDescription, /None of the provided/);
  assert.ok(!JSON.stringify(dc).includes('251911111111'), 'the description is not serialised');
  assert.ok(!inspect(dc).includes('251911111111'), 'nor printed');
});

test('an error member wins over a credential in the same answer', () => {
  const dc = digitalCredentialRequest({ ...credential(), error: 'carrier_not_supported' }, { nonce: 'n-1' });
  assert.equal(dc.eligible, false);
  assert.equal(dc.requests, null);
  assert.equal(digitalCredentialRequest({ error: 'free text, not a code' }).error, INVALID_RESPONSE);
  assert.equal(digitalCredentialRequest({ error: null }).eligible, false);
});

test('unreadable Aggregator answers are refused without echoing them', () => {
  for (const bad of ['', 'not json', '[]', '"text"', '{"id":"a","id":"b"}', `${JSON.stringify(credential())}x`,
    null, undefined, 7, [credential()]]) {
    assert.match(refusedRequest(bad, { nonce: 'n-1' }), /not one JSON object/);
  }
  const msg = refusedRequest(`{"credential_authorization_jwt":"${JWT}" oops`, { nonce: 'n-1' });
  assert.ok(!msg.includes('eyJ'), 'no part of the answer in the message');
  const cyclic = {};
  cyclic.self = cyclic;
  assert.match(refusedRequest(cyclic, { nonce: 'n-1' }), /not one JSON object/);
});

test('a log line of the request holds ids and codes, not the JWT or the nonce', () => {
  const dc = digitalCredentialRequest(credential(), { nonce: 'nonce-secret-1' });
  const line = JSON.stringify(dc);
  assert.ok(!line.includes(JWT) && !line.includes('nonce-secret-1'), line);
  assert.deepEqual(JSON.parse(line), {
    eligible: true, aggregatorId: AGG, vctValues: [VCT], responseMode: 'dc_api', error: null, fallbackOptions: [],
  });
  assert.ok(Object.isFrozen(dc));
});

test('the SD-JWT is taken from data.vp_token[id][0], untouched', () => {
  assert.equal(simCredentialToken(answer({ [AGG]: [SD_JWT] }), AGG), SD_JWT);
  assert.equal(simCredentialToken(JSON.stringify(answer({ [AGG]: [SD_JWT] })), AGG), SD_JWT);
  const odd = ` ${SD_JWT}~\n`;
  assert.equal(simCredentialToken(answer({ [AGG]: [odd, 'second'] }), AGG), odd, 'not trimmed, first element only');
});

test('a DigitalCredential with accessors on its prototype is read like a plain object', () => {
  class DigitalCredential {
    get protocol() { return 'openid4vp-v1-unsigned'; }

    get data() { return { vp_token: { [AGG]: [SD_JWT] } }; }
  }
  assert.equal(simCredentialToken(new DigitalCredential(), AGG), SD_JWT);
});

test('every way the answer can be wrong is invalid_response, and no message carries the token', () => {
  const cases = [
    [{ protocol: 'org-iso-mdoc', data: { vp_token: { [AGG]: [SD_JWT] } } }, /protocol must be/],
    [{ protocol: 'openid4vp-v1-unsigned' }, /no data object/],
    [{ protocol: 'openid4vp-v1-unsigned', data: 'x' }, /no data object/],
    [answer(SD_JWT), /vp_token must be a JSON object/],
    [answer([SD_JWT]), /vp_token must be a JSON object/],
    [answer({ other: [SD_JWT] }), /no array for the aggregator id/],
    [answer({ [AGG]: SD_JWT }), /no array for the aggregator id/],
    [answer({ [AGG]: [] }), /is empty/],
    [answer({ [AGG]: [''] }), /not a non-empty string/],
    [answer({ [AGG]: [{ token: SD_JWT }] }), /not a non-empty string/],
    [answer({ [AGG]: [null, SD_JWT] }), /not a non-empty string/],
    ['{"protocol":"openid4vp-v1-unsigned","data":{"vp_token":{}},"data":{}}', /not one JSON object/],
    ['nonsense', /not one JSON object/],
    [null, /not one JSON object/],
  ];
  for (const [input, rule] of cases) {
    const e = refusedAnswer(input);
    assert.equal(e.error, INVALID_RESPONSE);
    assert.match(e.message, rule);
    assert.ok(!e.message.includes(SD_JWT) && !inspect(e).includes(SD_JWT), 'the token is in no message');
  }
  assert.match(refusedAnswer(answer({ [AGG]: [SD_JWT] }), '').message, /aggregator id of the request/);
  assert.match(refusedAnswer(answer({ [AGG]: [SD_JWT] }), undefined).message, /aggregator id of the request/);
});

test('no inherited property stands in for the entry asked for', () => {
  for (const id of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
    assert.match(refusedAnswer(answer({ [AGG]: [SD_JWT] }), id).message, /no array for the aggregator id/);
  }
  const text = `{"protocol":"openid4vp-v1-unsigned","data":{"vp_token":{"__proto__":["${SD_JWT}"]}}}`;
  assert.equal(simCredentialToken(text, '__proto__'), SD_JWT, 'an own member of that name is data');
});

test('the OS error object is a refusal even beside a token', () => {
  const e = refusedAnswer({
    protocol: 'openid4vp-v1-unsigned',
    data: { error: 'server_error', error_description: 'TS.43 failed for +251911111111', vp_token: { [AGG]: [SD_JWT] } },
  });
  assert.equal(e.error, 'server_error');
  assert.equal(e.description, 'TS.43 failed for +251911111111');
  assert.ok(!e.message.includes('251911111111') && !JSON.stringify(e).includes('251911111111'));
  assert.equal(refusedAnswer({ protocol: 'openid4vp-v1-unsigned', data: { error: 'invalid_request' } }).error,
    'invalid_request');
  assert.equal(refusedAnswer({ protocol: 'openid4vp-v1-unsigned', data: { error: 'a whole sentence' } }).error,
    INVALID_RESPONSE);
  assert.equal(refusedAnswer({ protocol: 'openid4vp-v1-unsigned', data: { error: null } }).error, INVALID_RESPONSE);
});

test('an encrypted answer has no token for the page: it goes to the backend whole', () => {
  const e = refusedAnswer({ protocol: 'openid4vp-v1-unsigned', data: { response: 'eyJhbGciOiJFQ0RILUVTIn0..x.y.z' } });
  assert.equal(e.error, INVALID_RESPONSE);
  assert.match(e.message, /encrypted/);
  assert.ok(!e.message.includes('eyJ'));
});

test('end to end with requestSimCredential: request, OS sheet, token', async () => {
  const dc = digitalCredentialRequest(credential(), { nonce: 'n-1' });
  let asked;
  function DigitalCredential() {}
  DigitalCredential.userAgentAllowsProtocol = (p) => p === 'openid4vp-v1-unsigned';
  const got = await requestSimCredential({
    requests: dc.requests,
    credentials: { get: async (o) => { asked = o; return answer({ [AGG]: [SD_JWT] }); } },
    globals: { DigitalCredential, isSecureContext: true },
  });
  assert.deepEqual(asked.digital.requests, dc.requests);
  assert.equal(simCredentialToken(got, dc.aggregatorId), SD_JWT);
  await assert.rejects(requestSimCredential({
    requests: digitalCredentialRequest({ error: 'carrier_not_supported' }).requests,
    credentials: { get: async () => { throw new Error('the sheet must not open for a fallback'); } },
    globals: { DigitalCredential, isSecureContext: true },
  }), TypeError);
});

test('DigitalCredentialError: code, rule, no free text', () => {
  const e = new DigitalCredentialError('server_error', null, 'line1\r\nline2');
  assert.equal(e.name, 'DigitalCredentialError');
  assert.equal(e.code, 'DIGITAL_CREDENTIAL_REFUSED');
  assert.equal(e.description, 'line1line2');
  assert.ok(e instanceof Error);
  assert.equal(new DigitalCredentialError('not a code').error, INVALID_RESPONSE);
});
