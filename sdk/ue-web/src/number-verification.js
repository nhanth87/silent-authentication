/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * CAMARA Number Verification v2, browser side. ES2020, zero deps.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import {
  ERROR_CODE, cleanDescription, constantTimeEquals, nonBlank,
} from './safe-text.js';
import {
  AccessTech, CellularUnavailableError, detectAccessTech, isCellular,
} from './session-tuple.js';
import { isJsonObject } from './strict-json.js';

/**
 * Browser side of CAMARA Number Verification v2.
 *
 * What a web page can and cannot do, stated exactly:
 *
 * - It **cannot pin traffic to the radio**. The OS routes the request; on a phone
 *   with Wi-Fi up it leaves over Wi-Fi. `navigator.connection` is an
 *   observation, never a control, and a connection type is reported only by
 *   Chromium on Android and on ChromeOS (see `detectAccessTech`).
 * - It **can** run the OIDC authorization request with `prompt=none` as a
 *   navigation of the window the SDK runs in. On a phone whose default route
 *   is the mobile network, the operator sees the cellular source address and
 *   answers with a code — no page, no OTP. The page does not learn which route
 *   the request took: the operator's answer is the only evidence.
 * - It **cannot** read a SIM token. `navigator.getSimToken()` does not exist in
 *   any browser. The OS route that does exist is the W3C Digital Credentials API
 *   (`navigator.credentials.get({ digital })`), where the OS answers a request
 *   the bank backend built; it needs a user gesture and shows an OS sheet, so
 *   it is SIM-based but not silent. See `./digital-credential.js`.
 * - On a desktop (no SIM) the answer is the QR hand-off in `./qr-session.js`.
 *
 * The page never redeems the code: the bank backend does, with
 * `private_key_jwt` and the PKCE verifier only it holds, and then calls
 * `POST /number-verification/v2/verify`. That answer is the only verdict.
 *
 * Nothing here logs. Error messages carry rule names and OAuth error codes only,
 * never the URL, the code, a token or a phone number.
 */

const OPERATOR_TOKEN_PREFIX = 'operatortoken:';

/** How the request authenticates the subscriber. */
export const AuthMethod = Object.freeze({
  NETWORK: 'NETWORK',
  OPERATOR_TOKEN: 'OPERATOR_TOKEN',
});

/**
 * The authorization server refused, or answered in a way the page cannot use.
 * Always a fallback signal (OTP / passkey); never a partial success.
 *
 * `message` carries the error code only. `description` is the text of the
 * `error_description` parameter: it comes from the URL of the callback page,
 * which anyone can type, so it is cut to 256 printable ASCII characters and is
 * a non-enumerable property — `JSON.stringify(error)`, `console.log(error)`
 * and loggers that copy an error's own properties do not print it. Read it on
 * purpose; show it with `textContent`, never `innerHTML`.
 */
export class AuthorizationError extends Error {
  constructor(error, description = null, status = 0) {
    const code = typeof error === 'string' && ERROR_CODE.test(error) ? error : 'unknown_error';
    const http = Number.isInteger(status) && status > 0 ? status : 0;
    super(`authorization refused: ${code}`
      + (http ? ` (HTTP ${http})` : '') + ' - fall back to OTP, never proceed');
    this.name = 'AuthorizationError';
    this.code = 'AUTHORIZATION_REFUSED';
    this.error = code;
    Object.defineProperty(this, 'description', {
      value: cleanDescription(description), enumerable: false, writable: false, configurable: false,
    });
    this.status = http;
  }

  /** True for the errors a later attempt may cure. */
  get retryLater() {
    return this.error === 'temporarily_unavailable' || this.error === 'server_error';
  }
}

/** The browser offers no OS route to a SIM credential. */
export class SimCredentialUnsupportedError extends Error {
  constructor(reason) {
    super(`SIM-based credential unavailable in this browser: ${reason}`
      + ' - use the QR hand-off or fall back to OTP');
    this.name = 'SimCredentialUnsupportedError';
    this.code = 'SIM_CREDENTIAL_UNSUPPORTED';
  }
}

function fail(rule) {
  throw new TypeError(rule);
}

/**
 * Parameter names the SDK will print in a refusal. Any other name is text from
 * the URL and stays out of the message.
 */
const KNOWN_PARAMETERS = new Set([
  'response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce', 'prompt',
  'code_challenge', 'code_challenge_method', 'login_hint', 'code', 'error',
  'error_description', 'error_uri', 'iss',
]);

/**
 * Query parameters; a repeated one is refused, never resolved.
 *
 * @throws {TypeError} for a repeated parameter or malformed percent-encoding.
 *   The message names the parameter only when it is one of the OAuth names
 *   above; it never carries a value.
 */
export function queryParams(search) {
  const out = new Map();
  const raw = (typeof search === 'string' ? search : '').replace(/^\?/, '');
  if (raw === '') return out;
  const decode = (s) => {
    try {
      return decodeURIComponent(s.replace(/\+/g, ' '));
    } catch {
      return fail('query is malformed: bad percent-encoding');
    }
  };
  for (const pair of raw.split('&')) {
    if (pair === '') continue;
    const eq = pair.indexOf('=');
    const key = decode(eq < 0 ? pair : pair.slice(0, eq));
    const value = eq < 0 ? '' : decode(pair.slice(eq + 1));
    if (out.has(key)) {
      fail(KNOWN_PARAMETERS.has(key) ? `parameter repeated: ${key}` : 'parameter repeated');
    }
    out.set(key, value);
  }
  return out;
}

/**
 * Checks the authorization request the bank backend built. The page never
 * builds it: the backend owns client_id, state, nonce and the PKCE verifier.
 *
 * Rules: https (http only with the lab switch); response_type=code; PKCE S256
 * with a challenge; prompt=none (Number Verification shows no page); state,
 * scope, client_id and an absolute redirect_uri; no parameter repeated; no
 * userinfo and no fragment in the URL or in redirect_uri (a sender must not
 * put userinfo in an http(s) URI, RFC 9110 §4.2.4; a redirection endpoint
 * carries no fragment, RFC 6749 §3.1.2).
 *
 * redirect_uri is where the browser lands with the code, so it follows the same
 * transport rule as the request: https, or http with the lab switch (RFC 9700
 * §2.6: an authorization response must not travel unencrypted). That also
 * refuses `javascript:`, `data:` and every other scheme a page must never
 * navigate to. A native app that needs a private-use scheme (RFC 8252 §7.1)
 * uses the Android or iOS SDK, not this one.
 *
 * @param {string} authorizeUrl
 * @param {{allowInsecureHttp?: boolean}} [options]
 * @returns {{url: URL, state: string, redirectUri: URL, hasLoginHint: boolean}}
 *   `JSON.stringify` of the result prints the two endpoints without query,
 *   fragment or credentials, and `hasLoginHint` — nothing else
 * @throws {TypeError} naming the first rule broken (never echoing the URL)
 */
export function parseAuthorizeUrl(authorizeUrl, { allowInsecureHttp = false } = {}) {
  if (!nonBlank(authorizeUrl)) fail('authorization URL is empty');
  let url;
  try {
    url = new URL(authorizeUrl.trim());
  } catch {
    fail('authorization URL must be absolute');
  }
  requireTransport(url, allowInsecureHttp, 'authorization URL');
  requireNoUserinfoOrFragment(url, authorizeUrl.trim(), 'authorization URL');
  const p = queryParams(url.search);
  if (p.get('response_type') !== 'code') fail('response_type must be code');
  if (!nonBlank(p.get('client_id'))) fail('client_id is missing');
  if (!nonBlank(p.get('scope'))) fail('scope is missing');
  if (!nonBlank(p.get('state'))) fail('state is missing');
  if (p.get('code_challenge_method') !== 'S256' || !nonBlank(p.get('code_challenge'))) {
    fail('PKCE code_challenge with code_challenge_method=S256 is required');
  }
  if (p.get('prompt') !== 'none') {
    fail('prompt=none is required: Number Verification must not show any page');
  }
  if (!nonBlank(p.get('redirect_uri'))) fail('redirect_uri is missing');
  let redirectUri;
  try {
    redirectUri = new URL(p.get('redirect_uri'));
  } catch {
    fail('redirect_uri must be absolute');
  }
  requireTransport(redirectUri, allowInsecureHttp, 'redirect_uri');
  requireNoUserinfoOrFragment(redirectUri, p.get('redirect_uri'), 'redirect_uri');
  const parsed = {
    url, state: p.get('state'), redirectUri, hasLoginHint: p.has('login_hint'),
  };
  // What a log line gets: where the request goes, not what it carries. The
  // query can hold a login_hint (a number or an operator token), the authority
  // can hold credentials.
  Object.defineProperty(parsed, 'toJSON', {
    value: () => ({
      authorizationEndpoint: `${url.origin}${url.pathname}`,
      redirectUri: `${redirectUri.origin}${redirectUri.pathname}`,
      hasLoginHint: parsed.hasLoginHint,
    }),
    enumerable: false,
  });
  return parsed;
}

// `URL.hash` is '' for an empty fragment ("…#"), so the raw text is checked
// too: outside the fragment a '#' must be percent-encoded.
function requireNoUserinfoOrFragment(url, raw, what) {
  if (url.username !== '' || url.password !== '') fail(`${what} must not carry userinfo`);
  if (url.hash !== '' || String(raw).includes('#')) fail(`${what} must not carry a fragment`);
}

function requireTransport(url, allowInsecureHttp, what) {
  if (url.protocol === 'https:') return;
  if (url.protocol === 'http:' && allowInsecureHttp) return;
  fail(`${what} must use https`);
}

/**
 * The same request with login_hint=operatortoken:<token> — the SIM-based path.
 * Refused when the backend already chose a hint.
 *
 * @deprecated The device-carried operator token puts a credential into a URL —
 *   and, in a browser, into a history entry (RFC 9700 §4.3) — and is not a
 *   CAMARA NV r4.2 form. Have the bank backend present the token instead (CIBA
 *   `login_hint` or the JWT bearer grant; `sdk/bank-backend`). A gateway that
 *   refuses it answers `invalid_request`, which `parseAuthorizationCallback`
 *   reports as `operator_token_not_accepted` when told the method.
 *
 * The token is a bare TS.43 temporary token for the operator's authorization
 * server. It is not the SD-JWT of the Digital Credentials path
 * (`./digital-credential.js`), which only an Aggregator can open.
 *
 * @param {{url: URL, hasLoginHint: boolean}} parsed from `parseAuthorizeUrl`
 * @param {string} token
 * @returns {string} the URL to navigate to
 * @throws {TypeError} for an empty token or a request that already has a hint
 */
export function withOperatorToken(parsed, token) {
  if (!nonBlank(token)) fail('operator token is empty');
  if (parsed.hasLoginHint) fail('the request already carries a login_hint');
  const url = new URL(parsed.url.href);
  const hint = `login_hint=${encodeURIComponent(OPERATOR_TOKEN_PREFIX + token.trim())}`;
  url.search = url.search ? `${url.search}&${hint}` : `?${hint}`;
  return url.href;
}

/**
 * Starts the silent authorization by navigating the window the SDK runs in
 * (`location.assign`). Run it in the top-level page: inside a frame it
 * navigates the frame.
 *
 * Decision, before anything leaves the page:
 *   operatorToken given        → SIM-based: navigate with the token as login hint
 *   browser reports Wi-Fi/fixed → throw CellularUnavailableError (no request sent)
 *   cellular, or unknown       → network-based: navigate as is; the operator
 *                                 fails closed (error=access_denied) when the
 *                                 address is not its own
 * `bearerPolicy: 'require-cellular'` also refuses an unknown bearer.
 *
 * The token path navigates with `location.replace` when the location has it,
 * so the URL carrying the token does not stay behind as a history entry; the
 * network path keeps `location.assign`.
 *
 * @param {string} authorizeUrl from the bank backend
 * @param {object} [options]
 * @param {string|null} [options.operatorToken] GSMA TS.43 token, single use.
 *   **Deprecated**: see `withOperatorToken`; behaviour unchanged.
 * @param {'refuse-non-cellular'|'require-cellular'} [options.bearerPolicy]
 * @param {boolean} [options.allowInsecureHttp] lab only
 * @param {Navigator} [options.navigator] probe override (tests)
 * @param {{assign(url: string): void, replace?(url: string): void}} [options.location]
 *   navigation target (tests)
 * @returns {{method: string, accessTech: string}}
 * @throws {TypeError} for a request that breaks a rule of `parseAuthorizeUrl`,
 *   an unknown bearerPolicy, or no location to navigate — nothing is sent
 * @throws {CellularUnavailableError} when the bearer policy refuses — nothing is sent
 */
export function startAuthorization(authorizeUrl, {
  operatorToken = null,
  bearerPolicy = 'refuse-non-cellular',
  allowInsecureHttp = false,
  navigator: nav = globalThis.navigator,
  location: loc = globalThis.location,
} = {}) {
  if (bearerPolicy !== 'refuse-non-cellular' && bearerPolicy !== 'require-cellular') {
    fail('bearerPolicy must be refuse-non-cellular or require-cellular');
  }
  const parsed = parseAuthorizeUrl(authorizeUrl, { allowInsecureHttp });
  if (!loc || typeof loc.assign !== 'function') fail('no location to navigate');
  const accessTech = detectAccessTech(nav);
  if (nonBlank(operatorToken)) {
    const target = withOperatorToken(parsed, operatorToken);
    if (typeof loc.replace === 'function') loc.replace(target);
    else loc.assign(target);
    return { method: AuthMethod.OPERATOR_TOKEN, accessTech };
  }
  const refused = bearerPolicy === 'require-cellular'
    ? !isCellular(accessTech)
    : accessTech === AccessTech.WIFI || accessTech === AccessTech.FIXED;
  if (refused) {
    throw new CellularUnavailableError(accessTech);
  }
  loc.assign(parsed.url.href);
  return { method: AuthMethod.NETWORK, accessTech };
}

/**
 * Reads the redirect the authorization server sent the browser back with, on
 * the bank's callback page.
 *
 * Order of the checks: the query must parse (no repeated parameter); the
 * callback address, when the page passes `redirectUri`; the issuer, when the
 * page knows it; the state; then an OAuth error or the code. The state is
 * compared in constant time, on an error too (RFC 6749 §4.1.2.1 echoes it on
 * the error response), and a blank expected state never matches.
 *
 * Issuer (RFC 9207 §2.4). With `expectedIssuer`, the callback must carry an
 * `iss` parameter equal to it character for character — no URL normalisation —
 * on a success and on an error alike; a missing or different `iss` is
 * `invalid_issuer`. This is the same rule as the Android and iOS SDKs. Pass it
 * when the server's metadata says
 * `authorization_response_iss_parameter_supported: true` (the Restlink gateway
 * does). Without `expectedIssuer` the parameter is not looked at.
 *
 * Callback address. With `redirectUri` (the request's `redirect_uri`), the
 * callback must be at it: same scheme and host (letter case ignored), same
 * effective port (a default port, http 80 / https 443, equals none — RFC 9110
 * §4.2.3), same path exactly. Anything else is `invalid_response`.
 *
 * @param {string} callbackUrl usually `location.href` on the redirect_uri page
 * @param {string} expectedState the state the backend put in the request
 * @param {object} [options]
 * @param {string} [options.expectedIssuer] the issuer identifier of the
 *   authorization server the request went to
 * @param {boolean} [options.requireIssuer] **deprecated**: `expectedIssuer`
 *   alone now refuses a callback without `iss`. Still accepted; still a
 *   TypeError without `expectedIssuer`.
 * @param {string|URL} [options.redirectUri] the request's redirect_uri
 * @param {string} [options.method] the `method` `startAuthorization` returned;
 *   with `OPERATOR_TOKEN`, an `invalid_request` is reported as
 *   `operator_token_not_accepted` — the gateway no longer takes the
 *   device-carried token (fall back; the backend may present it itself)
 * @returns {{code: string, state: string}} hand `code` to the backend at once
 * @throws {AuthorizationError} for an OAuth error, a missing code, a foreign
 *   state (`invalid_state`), a foreign or missing issuer (`invalid_issuer`), a
 *   callback that is not at `redirectUri` (`invalid_response`), or a refused
 *   device token (`operator_token_not_accepted`)
 * @throws {TypeError} when `requireIssuer` is set without `expectedIssuer`, or
 *   `redirectUri` is not an absolute URL
 */
export function parseAuthorizationCallback(callbackUrl, expectedState, {
  expectedIssuer = null,
  requireIssuer = false,
  redirectUri = null,
  method = null,
} = {}) {
  const knowsIssuer = nonBlank(expectedIssuer);
  if (requireIssuer && !knowsIssuer) fail('requireIssuer needs expectedIssuer');
  let expectedAt = null;
  if (redirectUri !== null && redirectUri !== undefined) {
    try {
      expectedAt = new URL(String(redirectUri));
    } catch {
      fail('redirectUri must be an absolute URL');
    }
  }
  let callback;
  let params;
  try {
    callback = new URL(callbackUrl);
    params = queryParams(callback.search);
  } catch {
    throw new AuthorizationError('invalid_response', 'the callback URL is malformed');
  }
  if (expectedAt && !sameEndpoint(expectedAt, callback)) {
    throw new AuthorizationError('invalid_response', 'the callback is not at the redirect_uri of this request');
  }
  // RFC 9207 §2.4: the decoded iss is compared with the expected issuer by
  // simple string comparison; a mismatch is rejected and the code unused. A
  // client that knows its server sends iss rejects a response without it.
  if (knowsIssuer && params.get('iss') !== expectedIssuer) {
    throw new AuthorizationError('invalid_issuer',
      'the callback does not come from the authorization server of this request');
  }
  // A page that lost its state (empty storage) must not match a callback
  // that carries none: that is the forged callback the state exists to stop.
  // An error for another request says nothing about this one either.
  if (!nonBlank(expectedState) || !constantTimeEquals(expectedState, params.get('state'))) {
    throw new AuthorizationError('invalid_state', 'the callback state does not match this request');
  }
  if (params.has('error')) {
    // The code goes into the message, which pages log. Anyone can type a
    // callback URL, so text that is not a code is reported as an unusable
    // answer. Still a refusal either way.
    const error = params.get('error');
    const known = ERROR_CODE.test(error) ? error : 'invalid_response';
    // Contract C2: a gateway that no longer takes the device-carried token
    // answers invalid_request on that path.
    throw new AuthorizationError(
      known === 'invalid_request' && method === AuthMethod.OPERATOR_TOKEN
        ? OPERATOR_TOKEN_NOT_ACCEPTED : known,
      params.get('error_description') || null);
  }
  const code = params.get('code');
  if (!nonBlank(code)) {
    throw new AuthorizationError('invalid_response', 'the callback carries no code');
  }
  return { code, state: params.get('state') };
}

/** The refusal of a gateway that no longer takes the device-carried operator token. */
export const OPERATOR_TOKEN_NOT_ACCEPTED = 'operator_token_not_accepted';

// RFC 9110 §4.2.1 (http: 80) and §4.2.2 (https: 443). The URL parser already
// drops a default port and lowers the scheme and host; this states the rule.
function effectivePort(u) {
  if (u.port !== '') return u.port;
  if (u.protocol === 'https:') return '443';
  if (u.protocol === 'http:') return '80';
  return null;
}

function sameEndpoint(expected, actual) {
  const port = effectivePort(actual);
  return port !== null
    && expected.protocol === actual.protocol
    && expected.hostname.toLowerCase() === actual.hostname.toLowerCase()
    && effectivePort(expected) === port
    && actual.username === '' && actual.password === ''
    && (expected.pathname || '/') === (actual.pathname || '/');
}

/** The OAuth response parameters `clearCallbackFromHistory` removes. */
const RESPONSE_PARAMETERS = ['code', 'state', 'iss', 'error', 'error_description', 'error_uri'];

/**
 * Removes the authorization response (`code`, `state`, `iss`, `error`,
 * `error_description`, `error_uri`) from the address bar and from the current
 * history entry, with `history.replaceState`, once the page has read it
 * (RFC 9700 §4.3.1: the code would otherwise stay in the browser history).
 * Other query parameters and the fragment stay. Call it after
 * `parseAuthorizationCallback`, whatever that returned; the parser itself
 * never touches the page.
 *
 * @param {object} [options]
 * @param {{href: string}} [options.location] default `globalThis.location`
 * @param {{state: unknown, replaceState(state: unknown, unused: string, url: string): void}}
 *   [options.history] default `globalThis.history`
 * @returns {string} the path, query and fragment left in the address bar
 * @throws {TypeError} when there is no location or no `history.replaceState`
 */
export function clearCallbackFromHistory({
  location: loc = globalThis.location,
  history: hist = globalThis.history,
} = {}) {
  if (!loc || typeof loc.href !== 'string') fail('no location to clear');
  if (!hist || typeof hist.replaceState !== 'function') fail('no history.replaceState to clear with');
  const url = new URL(loc.href);
  const kept = url.search.replace(/^\?/, '').split('&').filter((pair) => {
    if (pair === '') return false;
    const eq = pair.indexOf('=');
    let name;
    try {
      name = decodeURIComponent((eq < 0 ? pair : pair.slice(0, eq)).replace(/\+/g, ' '));
    } catch {
      return false;
    }
    return !RESPONSE_PARAMETERS.includes(name);
  });
  const left = `${url.pathname}${kept.length ? `?${kept.join('&')}` : ''}${url.hash}`;
  hist.replaceState(hist.state, '', left);
  return left;
}

/**
 * Asks the OS for a SIM-based phone-number credential through the W3C Digital
 * Credentials API, and returns the answer for the bank backend to verify.
 *
 * The backend builds `requests` (use `digitalCredentialRequest` from
 * `./digital-credential.js` to check the Aggregator's answer and wrap it) and
 * verifies the response; the page only carries both. Must run inside a user
 * gesture in a secure context — the browser shows an OS sheet, so this path is
 * SIM-based but not silent.
 *
 * Checked before anything is shown (W3C Digital Credentials, the
 * `DigitalCredentialGetRequest` dictionary: `protocol` a string, `data` an
 * object): every request has both. When the browser offers
 * `DigitalCredential.userAgentAllowsProtocol`, requests in a protocol it does
 * not allow are left out, and with none left the call is refused without a
 * sheet. Checked on the answer: its `protocol` is one that was asked for and
 * its `data` is an object. `data` is handed back as received — not copied, not
 * parsed, not logged.
 *
 * The browser's own rejections pass through unchanged: `NotAllowedError` (no
 * user gesture, the user dismissed the sheet, a request is already open),
 * `AbortError` (the signal), `TypeError` (the browser refused the request).
 * Each of them is a fallback, never an approval.
 *
 * @param {object} options
 * @param {Array<{protocol: string, data: object}>} options.requests from the backend
 * @param {AbortSignal} [options.signal]
 * @param {CredentialsContainer} [options.credentials] override (tests)
 * @param {object} [options.globals] feature-detection scope (tests)
 * @returns {Promise<{protocol: string, data: object}>}
 * @throws {TypeError} when `requests` is not a non-empty array of {protocol, data}
 * @throws {SimCredentialUnsupportedError} when the browser has no such route,
 *   allows none of the protocols, or answers with something that is not a
 *   credential in a protocol that was asked for
 */
export async function requestSimCredential({
  requests,
  signal = undefined,
  credentials = globalThis.navigator && globalThis.navigator.credentials,
  globals = globalThis,
} = {}) {
  if (!Array.isArray(requests) || requests.length === 0
    || !requests.every((r) => r && nonBlank(r.protocol) && isJsonObject(r.data))) {
    fail('requests must be a non-empty array of {protocol, data} from the backend');
  }
  if (globals.isSecureContext === false) {
    throw new SimCredentialUnsupportedError('not a secure context');
  }
  if (typeof globals.DigitalCredential !== 'function'
    || !credentials || typeof credentials.get !== 'function') {
    throw new SimCredentialUnsupportedError('Digital Credentials API not available');
  }
  let allowed = requests;
  if (typeof globals.DigitalCredential.userAgentAllowsProtocol === 'function') {
    allowed = requests.filter((r) => globals.DigitalCredential.userAgentAllowsProtocol(r.protocol) === true);
    if (allowed.length === 0) {
      throw new SimCredentialUnsupportedError('the browser allows none of the requested protocols');
    }
  }
  const credential = await credentials.get({ digital: { requests: allowed }, signal });
  if (!credential || !nonBlank(credential.protocol) || !isJsonObject(credential.data)) {
    throw new SimCredentialUnsupportedError('the OS returned no digital credential');
  }
  if (!allowed.some((r) => r.protocol === credential.protocol)) {
    throw new SimCredentialUnsupportedError('the OS answered in a protocol that was not requested');
  }
  return { protocol: credential.protocol, data: credential.data };
}
