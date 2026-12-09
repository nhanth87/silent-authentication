/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * SIM-based Number Verification through the Digital Credentials API: the two
 * documents the page carries. ES2020, zero deps. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import {
  cleanDescription, constantTimeEquals, isCode, nonBlank,
} from './safe-text.js';
import { isJsonObject, own, parseStrictJson } from './strict-json.js';

/**
 * Where these two functions sit.
 *
 *   page ──► backend ──► Aggregator      POST /openid4vp/credentials {scope, nonce, …}
 *        ◄── credential object, or {error, fallback_options}
 *   page ──► digitalCredentialRequest(answer, { nonce })
 *            ├─ fallback   ─► eligible === false: take OTP, the user saw nothing
 *            └─ credential ─► requests
 *   page ──► requestSimCredential({ requests })   OS sheet, inside a user gesture
 *   page ──► simCredentialToken(credential, aggregatorId)   the SD-JWT, opaque
 *   page ──► backend ──► Aggregator /token         assertion with sub = "vp_token:" + SD-JWT
 *
 * Shapes: CAMARA Number Verification r4.2, "Operator Token Acquisition"
 * companion guide, Steps 1.3, 1.4 and 2; Android Developers, "Implement phone
 * number verification" (both in docs/research/literature). The checks are the
 * ones the Android SDK makes (`DigitalCredentialRequest`,
 * `DigitalCredentialResponse`).
 *
 * What a page must know before relying on this path:
 *
 * - The guide's code is for an Android app. For the web it says only that the
 *   same request goes through `navigator.credentials.get`. Nothing here has
 *   been run in a browser.
 * - The W3C Digital Credentials draft of 4 December 2026 (§6.5, §6.6) tells a
 *   browser to refuse an OpenID4VP request whose `response_mode` is not
 *   `dc_api.jwt`, and to refuse an answer that carries `vp_token` in the
 *   clear. The guide uses `response_mode: "dc_api"` and reads
 *   `data.vp_token`. A browser that follows that draft will therefore reject
 *   the guide's request. Both modes are accepted here (OpenID4VP 1.0,
 *   Appendix A.2, defines both); with `dc_api.jwt` the answer is
 *   `data.response`, encrypted to the backend, and the page forwards the whole
 *   `data` object instead of calling `simCredentialToken`.
 * - A page cannot read carrier ids, so the eligibility pre-check of the
 *   guide's Step 1.1 is not available to it.
 * - The SD-JWT goes to the bank's backend and from there to the Aggregator. It
 *   is not the operator token of `startAuthorization({ operatorToken })`:
 *   that login hint is a bare TS.43 token redeemed by the operator's
 *   authorization server, which cannot open an SD-JWT.
 */

/** Protocol identifier of a Digital Credentials API request for phone number verification. */
export const DIGITAL_CREDENTIAL_PROTOCOL = 'openid4vp-v1-unsigned';
/** The only credential format of the TS.43 operator token. */
export const CREDENTIAL_FORMAT = 'dc-authorization+sd-jwt';

// Fixed values of the OpenID4VP request (companion guide, "Constructing the
// OpenID4VP request"; OpenID4VP 1.0 Appendix A.2 for the encrypted mode).
const RESPONSE_TYPE = 'vp_token';
const RESPONSE_MODE = 'dc_api';
const RESPONSE_MODE_ENCRYPTED = 'dc_api.jwt';

/** SDK-side code: the Aggregator's answer cannot be used. */
export const INVALID_CREDENTIAL_REQUEST = 'invalid_credential_request';
/** SDK-side code: the OS answer cannot be used. */
export const INVALID_RESPONSE = 'invalid_response';

/**
 * The SIM-based path cannot go on: the Aggregator's answer is not a credential
 * request the page may hand to the OS, or the OS answer does not carry the
 * SD-JWT where it must be. A fallback signal, like `AuthorizationError`.
 *
 * `error` is `invalid_credential_request` or `invalid_response` (SDK-side), or
 * the code the OS reported in the OpenID4VP error object (`invalid_request`,
 * `server_error`). `message` carries the code and, for an SDK-side refusal,
 * the name of the broken rule; never the SD-JWT, the authorization JWT, the
 * nonce or text the other side chose. That text is `description`, cut to 256
 * printable characters and non-enumerable, so loggers do not print it.
 */
export class DigitalCredentialError extends Error {
  /**
   * @param {string} error a code; anything else becomes `invalid_response`
   * @param {string|null} [rule] text written in this SDK, never input
   * @param {string|null} [description] the other side's text
   */
  constructor(error, rule = null, description = null) {
    const code = isCode(error) ? error : INVALID_RESPONSE;
    super(`digital credential unavailable: ${code}${rule ? ` (${rule})` : ''}`
      + ' - fall back to OTP, never proceed');
    this.name = 'DigitalCredentialError';
    this.code = 'DIGITAL_CREDENTIAL_REFUSED';
    this.error = code;
    Object.defineProperty(this, 'description', {
      value: cleanDescription(description), enumerable: false, writable: false, configurable: false,
    });
  }
}

const refuseRequest = (rule) => {
  throw new DigitalCredentialError(INVALID_CREDENTIAL_REQUEST, rule);
};
const refuseResponse = (rule) => {
  throw new DigitalCredentialError(INVALID_RESPONSE, rule);
};

/**
 * One JSON object out of text or out of an object the page already parsed.
 * An object is re-read through its JSON text, so the limits (256 KiB, 32
 * levels) apply to it too and the result is plain data.
 */
function jsonObject(input, refuse, what) {
  let text = input;
  if (typeof input !== 'string') {
    if (!isJsonObject(input)) refuse(`${what} is not one JSON object`);
    try {
      text = JSON.stringify(input);
    } catch {
      refuse(`${what} is not one JSON object`);
    }
  }
  let parsed;
  try {
    parsed = parseStrictJson(text);
  } catch {
    refuse(`${what} is not one JSON object`);
  }
  if (!isJsonObject(parsed)) refuse(`${what} is not one JSON object`);
  return parsed;
}

const stringAt = (object, name) => {
  const v = own(object, name);
  return typeof v === 'string' ? v : undefined;
};
const objectAt = (object, name) => {
  const v = own(object, name);
  return isJsonObject(v) ? v : undefined;
};
const arrayAt = (object, name) => {
  const v = own(object, name);
  return Array.isArray(v) ? v : undefined;
};

/** Companion guide Step 1.3, eligible path: the DCQL credential object. */
function checkCredential(credential, vctOut) {
  if (stringAt(credential, 'format') !== CREDENTIAL_FORMAT) {
    refuseRequest(`the credential format must be ${CREDENTIAL_FORMAT}`);
  }
  const id = stringAt(credential, 'id');
  if (!nonBlank(id)) refuseRequest('the credential id must be a non-empty string');
  const meta = objectAt(credential, 'meta');
  if (!meta) refuseRequest('the credential has no meta object');
  const vct = arrayAt(meta, 'vct_values');
  if (!vct || vct.length === 0) refuseRequest('vct_values must be a non-empty array');
  for (const value of vct) {
    if (!nonBlank(value)) refuseRequest('vct_values must hold non-empty strings');
    vctOut.push(value);
  }
  if (!nonBlank(stringAt(meta, 'credential_authorization_jwt'))) {
    refuseRequest('credential_authorization_jwt must be a non-empty string');
  }
  return id;
}

/** Checks an OpenID4VP request; returns the id of its first TS.43 credential. */
function checkRequest(request, expectedNonce, vctOut) {
  if (!request) refuseRequest('the request has no data object');
  if (stringAt(request, 'response_type') !== RESPONSE_TYPE) {
    refuseRequest(`response_type must be ${RESPONSE_TYPE}`);
  }
  const mode = stringAt(request, 'response_mode');
  if (mode !== RESPONSE_MODE && mode !== RESPONSE_MODE_ENCRYPTED) {
    refuseRequest(`response_mode must be ${RESPONSE_MODE} or ${RESPONSE_MODE_ENCRYPTED}`);
  }
  const nonce = stringAt(request, 'nonce');
  if (!nonBlank(nonce)) refuseRequest('the request has no nonce');
  if (expectedNonce !== null && !constantTimeEquals(expectedNonce, nonce)) {
    refuseRequest('the request nonce is not the one the page sent');
  }
  const credentials = arrayAt(objectAt(request, 'dcql_query'), 'credentials');
  let first = null;
  for (const credential of credentials || []) {
    if (!isJsonObject(credential)) refuseRequest('a credential is not a JSON object');
    // Other credential types may ride in the same request; only the TS.43
    // one is this SDK's to check.
    if (stringAt(credential, 'format') === CREDENTIAL_FORMAT) {
      const id = checkCredential(credential, first === null ? vctOut : []);
      if (first === null) first = id;
    }
  }
  if (first === null) refuseRequest(`the request carries no ${CREDENTIAL_FORMAT} credential`);
  return { id: first, mode };
}

/** The one request of the envelope that speaks the phone number verification protocol. */
function phoneNumberRequest(requests) {
  let found = null;
  for (const request of requests || []) {
    if (isJsonObject(request) && stringAt(request, 'protocol') === DIGITAL_CREDENTIAL_PROTOCOL) {
      if (found !== null) refuseRequest(`more than one request with protocol ${DIGITAL_CREDENTIAL_PROTOCOL}`);
      found = request;
    }
  }
  if (found === null) refuseRequest(`no request with protocol ${DIGITAL_CREDENTIAL_PROTOCOL}`);
  return found;
}

function result(fields, description) {
  const out = { ...fields };
  Object.defineProperty(out, 'errorDescription', { value: description, enumerable: false });
  // What a log line gets: ids and codes, not the authorization JWT or the nonce.
  Object.defineProperty(out, 'toJSON', {
    value: () => ({
      eligible: fields.eligible,
      aggregatorId: fields.aggregatorId,
      vctValues: fields.vctValues,
      responseMode: fields.responseMode,
      error: fields.error,
      fallbackOptions: fields.fallbackOptions,
    }),
    enumerable: false,
  });
  return Object.freeze(out);
}

/**
 * Turns the Aggregator's answer into the `requests` for
 * `requestSimCredential` / `navigator.credentials.get({ digital: { requests } })`.
 *
 * Accepted, whichever the backend passes on, as JSON text or as an object:
 * 1. the DCQL *credential object* the Aggregator returns (`id`, `format`,
 *    `meta`) — wrapped here into the OpenID4VP request with `nonce` and
 *    `response_mode: "dc_api"`, as the guide builds it;
 * 2. an *OpenID4VP request* the backend already built (`response_type`,
 *    `response_mode`, `nonce`, `dcql_query`) — wrapped as it is;
 * 3. the complete *envelope* (`requests`) — checked and passed on unchanged.
 *
 * Checked for every TS.43 credential: `format` is `dc-authorization+sd-jwt`,
 * `id` is a non-empty string, `meta.vct_values` is a non-empty array of
 * non-empty strings, `meta.credential_authorization_jwt` is a non-empty
 * string. For a request: `response_type` is `vp_token`, `response_mode` is
 * `dc_api` or `dc_api.jwt`, a `nonce` is present. The authorization JWT is not
 * opened: the OS verifies its signature and chain, the Aggregator its nonce.
 *
 * Fail closed: an answer with an `error` member is a fallback even when it also
 * carries a credential. Anything else that is not exactly one of the three
 * shapes throws. In both cases there is nothing to hand to the OS, so no sheet
 * is shown.
 *
 * @param {string|object} aggregatorAnswer the Aggregator's answer as the backend passed it on
 * @param {object} [options]
 * @param {string|null} [options.nonce] the nonce the page (or its backend) sent
 *   to the Aggregator. Required for a bare credential object; for a request or
 *   an envelope, a given value must equal the one inside.
 * @returns {Readonly<{eligible: boolean,
 *   requests: Array<{protocol: string, data: object}>|null,
 *   aggregatorId: string|null, vctValues: string[], responseMode: string|null,
 *   error: string|null, errorDescription: string|null, fallbackOptions: string[]}>}
 *   `errorDescription` is non-enumerable; `JSON.stringify` of the result
 *   prints ids and codes only.
 * @throws {DigitalCredentialError} `invalid_credential_request`: the answer is
 *   neither a credential request nor a fallback — fall back, show nothing
 */
export function digitalCredentialRequest(aggregatorAnswer, { nonce = null } = {}) {
  const root = jsonObject(aggregatorAnswer, refuseRequest, 'the Aggregator answer');
  if (nonce !== null && typeof nonce !== 'string') refuseRequest('the nonce must be a string');
  if (own(root, 'error') !== undefined) {
    // Companion guide Step 1.3, fallback path: error, fallback_options.
    const error = stringAt(root, 'error');
    const options = (arrayAt(root, 'fallback_options') || []).filter(isCode);
    return result({
      eligible: false,
      requests: null,
      aggregatorId: null,
      vctValues: [],
      responseMode: null,
      error: isCode(error) ? error : INVALID_RESPONSE,
      fallbackOptions: options,
    }, cleanDescription(stringAt(root, 'error_description')));
  }
  const vct = [];
  let requests;
  let checked;
  if (own(root, 'requests') !== undefined) {
    const request = phoneNumberRequest(arrayAt(root, 'requests'));
    checked = checkRequest(objectAt(request, 'data'), nonce, vct);
    requests = root.requests;
  } else if (own(root, 'dcql_query') !== undefined) {
    checked = checkRequest(root, nonce, vct);
    requests = [{ protocol: DIGITAL_CREDENTIAL_PROTOCOL, data: root }];
  } else {
    const id = checkCredential(root, vct);
    if (!nonBlank(nonce)) refuseRequest('a nonce is required to build the request');
    checked = { id, mode: RESPONSE_MODE };
    requests = [{
      protocol: DIGITAL_CREDENTIAL_PROTOCOL,
      data: {
        response_type: RESPONSE_TYPE,
        response_mode: RESPONSE_MODE,
        nonce,
        dcql_query: { credentials: [root] },
      },
    }];
  }
  return result({
    eligible: true,
    requests,
    aggregatorId: checked.id,
    vctValues: vct,
    responseMode: checked.mode,
    error: null,
    fallbackOptions: [],
  }, null);
}

/**
 * Takes the operator token out of the answer of the Digital Credentials API:
 *
 *   { "protocol": "openid4vp-v1-unsigned",
 *     "data": { "vp_token": { "<aggregator-id>": [ "<SD-JWT>" ] } } }
 *
 * The token is `data.vp_token[aggregatorId][0]`, with the `aggregatorId` of
 * the request (companion guide, Step 2, "OpenID4VP response shape").
 *
 * Strict: exactly that shape, or a `DigitalCredentialError`. Another
 * `protocol`, no entry for the id, an empty array, an element that is not a
 * non-empty string, a token that is not inside an array are all refusals. An
 * `error` in `data` (the OS reports `invalid_request` or `server_error`) is a
 * refusal even when a token is present. No other entry of `vp_token` is ever
 * used in place of the one asked for, and no inherited property is read.
 *
 * Opaque: the SD-JWT is returned exactly as received — not trimmed, not split,
 * not decoded. The page cannot read it and must not try: the Aggregator
 * verifies a hash over these characters. It is single use and short lived:
 * send it to the backend at once, do not store it, do not log it.
 *
 * An encrypted answer (`data.response`, from a `dc_api.jwt` request) has no
 * `vp_token` to read and is refused here: send `data` to the backend as it is.
 *
 * @param {string|object} credential what `requestSimCredential` resolved with
 *   (`{protocol, data}`), a `DigitalCredential`, or the same as JSON text
 * @param {string} aggregatorId the credential `id` of the request
 *   (`digitalCredentialRequest(...).aggregatorId`)
 * @returns {string} the SD-JWT, untouched — for the backend only
 * @throws {DigitalCredentialError} `invalid_response` when the shape is not
 *   exact, or the OS error code; the message carries no token
 */
export function simCredentialToken(credential, aggregatorId) {
  if (!nonBlank(aggregatorId)) refuseResponse('the aggregator id of the request is required');
  let source = credential;
  if (isJsonObject(credential)) {
    // A DigitalCredential keeps protocol and data on its prototype: copy the two.
    source = { protocol: credential.protocol, data: credential.data };
  }
  const root = jsonObject(source, refuseResponse, 'the credential');
  if (stringAt(root, 'protocol') !== DIGITAL_CREDENTIAL_PROTOCOL) {
    refuseResponse(`protocol must be ${DIGITAL_CREDENTIAL_PROTOCOL}`);
  }
  const data = objectAt(root, 'data');
  if (!data) refuseResponse('the credential has no data object');
  if (own(data, 'error') !== undefined) {
    // OpenID4VP error object from the OS: a refusal whatever else is there.
    throw new DigitalCredentialError(stringAt(data, 'error'), null, stringAt(data, 'error_description'));
  }
  if (own(data, 'vp_token') === undefined && own(data, 'response') !== undefined) {
    refuseResponse('the answer is encrypted (data.response): send data to the backend as it is');
  }
  const vpToken = objectAt(data, 'vp_token');
  if (!vpToken) refuseResponse('vp_token must be a JSON object');
  const presentations = arrayAt(vpToken, aggregatorId);
  if (!presentations) refuseResponse('vp_token has no array for the aggregator id');
  if (presentations.length === 0) refuseResponse('the vp_token array for the aggregator id is empty');
  const first = presentations[0];
  if (typeof first !== 'string' || first === '') {
    refuseResponse('the vp_token entry is not a non-empty string');
  }
  return first;
}
