/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Browser side of the desktop → phone QR hand-off. ES2020, zero deps.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { QrState } from './qr-session-state.js';
import { isJsonObject, own, parseStrictJson } from './strict-json.js';
import { isDisplayableText } from './safe-text.js';
import { checkedBaseUrl, linkedSignal, throwIfAborted } from './session-tuple.js';

export { QrState };

/**
 * Desktop half of the CAMARA NV v2 QR hand-off: the bank opens the session and
 * polls for the verdict, while the **phone** does the claiming.
 *
 * Why this split is the whole point. A desktop has no SIM, so the cellular
 * IP-match path cannot help the person sitting at it — the address the browser
 * sends is a LAN or VPN address no PGW ever assigned. The phone does have the
 * SIM, and on Android it can bind a socket to the cellular `Network`. So the
 * bank shows a QR code, the phone scans it, and this class waits.
 *
 * A browser therefore **cannot** claim a session. `claim` is deliberately not
 * exposed here: a page that pretended to prove a number would be exactly the
 * phishing hole this product exists to close. The web SDK's job is to open the
 * session and report the server's verdict — nothing more.
 *
 * Fail-closed: `approved` is true only for a JSON `true` on a `RESOLVED`
 * session, in a 2xx answer about the session that was asked for. A pending,
 * expired, refused, oversized or unreadable answer is not consent, and a bank
 * must treat it that way.
 *
 * Where it runs. `authorization` is an access token and `apiKey` is the
 * tenant's key. Both are sent from wherever this class runs, and a page's
 * script and network traffic are readable by the person using the browser.
 * Run it on the bank's server (Node 18+ has `fetch`), or behind an endpoint of
 * the bank that adds the two credentials; a key written into a page is a
 * published key.
 */

const DEFAULT_TIMEOUT_MS = 3000;

/**
 * The most the SDK reads of one answer. The SAS answers are a few hundred
 * bytes; anything larger is not a verdict and is not buffered. Same limit as
 * the Android SDK (`QrSessionClient.MAX_BODY`).
 */
export const MAX_BODY_BYTES = 64 * 1024;

/** What a reason or a decision looks like: a code, never a sentence or markup. */
const CODE = /^[A-Za-z0-9_.-]{1,64}$/;

const CANONICAL_SCHEME = 'silentauth://qr-session/';

/**
 * Shortest pause between two polls. A bank page polls for one user; faster
 * than four times a second only loads the gateway.
 */
export const MIN_POLL_INTERVAL_MS = 250;

/** Longest pause of the back-off on 429 / 503 without a usable Retry-After. */
export const MAX_BACKOFF_MS = 30000;

/** The binding code of the create answer: exactly two decimal digits (contract C4). */
const BINDING_CODE = /^[0-9]{2}$/;

/**
 * Retry-After in its delay-seconds form, `1*DIGIT` (RFC 9110 section 10.2.3),
 * as whole seconds; null for the HTTP-date form, a missing or an unusable
 * value. RFC 6585 section 4 lets a 429 carry it; RFC 9110 names 503.
 */
function retryAfterSeconds(header) {
  if (typeof header !== 'string') return null;
  const value = header.trim();
  if (!/^[0-9]{1,9}$/.test(value)) return null;
  return Number(value);
}

/**
 * The initiator the bank describes, as it goes on the wire, or null for none.
 * `device` and `location` are each optional, 1 to 64 characters, with no
 * control character and no `<` `>` (contract C3; `isDisplayableText`).
 */
function initiatorOf(initiator) {
  if (initiator === null || initiator === undefined) return null;
  if (typeof initiator !== 'object' || Array.isArray(initiator)) {
    throw new TypeError('initiator must be an object with device and/or location');
  }
  const out = {};
  for (const key of Object.keys(initiator)) {
    if (key !== 'device' && key !== 'location') {
      throw new TypeError('initiator takes device and location only');
    }
    const value = initiator[key];
    if (value !== null && value !== undefined) {
      if (!isDisplayableText(value)) {
        // The text is not repeated: it describes a person's machine.
        throw new TypeError(`initiator.${key} must be 1 to 64 printable characters without < or >`);
      }
      out[key] = value;
    }
  }
  return Object.keys(out).length === 0 ? null : out;
}

/**
 * Milliseconds from a monotonic clock: `performance.now()` where it exists
 * (High Resolution Time: it does not follow changes of the system clock),
 * else `Date.now()`. A phone or a server sets its wall clock from the network
 * at any moment; a deadline read from it can jump by hours either way.
 */
function monotonicNow() {
  const perf = globalThis.performance;
  return perf && typeof perf.now === 'function' ? perf.now() : Date.now();
}

/** A pause that ends early, with the signal's reason, when `signal` aborts. */
function pause(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal && signal.aborted) {
      reject(signal.reason);
      return;
    }
    let onAbort = null;
    const timer = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    if (signal) {
      onAbort = () => {
        clearTimeout(timer);
        reject(signal.reason);
      };
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

/** Trims one trailing slash (keeps a bare origin intact). */
export function trimTrailingSlash(baseUrl) {
  return baseUrl && baseUrl.length > 1 && baseUrl.endsWith('/')
    ? baseUrl.slice(0, -1)
    : baseUrl;
}

/**
 * Extracts the session id from a scanned/rendered QR payload.
 *
 * Accepts the canonical `silentauth://qr-session/<id>` and a bare UUID, because
 * a bank may render either. This string authorises the claim, so anything else
 * throws rather than being parsed hopefully.
 *
 * @param {string|null|undefined} scanned
 * @returns {string}
 * @throws {TypeError} when the payload is not a session reference
 */
export function parsePayload(scanned) {
  if (typeof scanned !== 'string') {
    throw new TypeError('empty QR payload');
  }
  let value = scanned.trim();
  if (value === '') {
    throw new TypeError('empty QR payload');
  }
  const scheme = CANONICAL_SCHEME;
  if (value.toLowerCase().startsWith(scheme)) {
    value = value.slice(scheme.length);
  } else {
    const slash = value.lastIndexOf('/');
    if (slash >= 0 && slash < value.length - 1) {
      value = value.slice(slash + 1);
    }
  }
  const query = value.indexOf('?');
  if (query >= 0) {
    value = value.slice(0, query);
  }
  if (!isSessionId(value)) {
    // The camera reads whatever is in front of it; none of it goes into a message.
    throw new TypeError('not a silent-auth QR payload');
  }
  return value;
}

/** A session id is a UUID; nothing else may be claimed. */
export function isSessionId(value) {
  if (typeof value !== 'string' || value.length !== 36) {
    return false;
  }
  const dashes = new Set([8, 13, 18, 23]);
  for (let i = 0; i < 36; i += 1) {
    const c = value[i];
    if (dashes.has(i)) {
      if (c !== '-') return false;
    } else if (!/[0-9a-fA-F]/.test(c)) {
      return false;
    }
  }
  return true;
}

/**
 * The one flat JSON object in `payload`, or null.
 *
 * Null for anything else: text that is not JSON, a value that is not an
 * object, a member named twice, a nested object or an array, more than 256 KiB.
 */
function flatObject(payload) {
  let parsed;
  try {
    parsed = parseStrictJson(payload);
  } catch {
    return null;
  }
  if (!isJsonObject(parsed)) return null;
  for (const value of Object.values(parsed)) {
    if (value !== null && typeof value === 'object') return null;   // nested: out of scope
  }
  return parsed;
}

/**
 * Flat scalar fields of a JSON object, as strings.
 *
 * Deliberately tiny and unforgiving: anything that is not a single-level object
 * of scalars comes back empty, so an unreadable answer reads as "no verdict"
 * rather than as a half-parsed approval. A member named twice is unreadable.
 *
 * The values are strings, so `true` and `"true"` look the same here. The
 * client does not decide on this function: it reads the typed value.
 */
export function parseFlat(payload) {
  const fields = {};
  const parsed = flatObject(payload);
  if (parsed === null) return fields;
  for (const [key, value] of Object.entries(parsed)) {
    Object.defineProperty(fields, key, {
      value: value === null ? null : String(value),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return fields;
}

function stateOf(raw) {
  if (typeof raw !== 'string') {
    return QrState.UNKNOWN;
  }
  const upper = raw.trim().toUpperCase();
  return Object.values(QrState).includes(upper) ? upper : QrState.UNKNOWN;
}

/** A JSON boolean or null. `"true"`, `1` and an absent member are not `true`. */
function boolOf(object, key) {
  const raw = own(object, key);
  return raw === true || raw === false ? raw : null;
}

/** A code the server sent, or null for anything that is not a code. */
function codeOf(object, key) {
  const raw = own(object, key);
  return typeof raw === 'string' && CODE.test(raw) ? raw : null;
}

/** Whole seconds, or -1 when the server did not say a usable number. */
function secondsOf(object) {
  const raw = own(object, 'expiresInSeconds');
  return typeof raw === 'number' && Number.isFinite(raw) && raw >= 0 ? Math.trunc(raw) : -1;
}

function positiveMs(value, name) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new TypeError(`${name} must be a positive number of milliseconds`);
  }
  return value;
}

/**
 * Reads at most MAX_BODY_BYTES of the answer as UTF-8 text.
 *
 * Null - "no verdict" - for a longer answer, for bytes that are not UTF-8, and
 * when the time limit passes before the body ends. The rest of an abandoned
 * body is cancelled, not drained. The wait is raced against `signal` here, so
 * the limit holds for the body whether or not the `fetch` in use ties the
 * body to the signal.
 */
async function readBounded(response, signal) {
  const body = response.body;
  if (!body || typeof body.getReader !== 'function') {
    // No stream to bound (a polyfill): the size is checked after the fact.
    const text = typeof response.text === 'function' ? await response.text().catch(() => null) : null;
    return typeof text === 'string' && text.length <= MAX_BODY_BYTES ? text : null;
  }
  const reader = body.getReader();
  const aborted = new Promise((resolve) => {
    if (signal.aborted) resolve(null);
    else signal.addEventListener('abort', () => resolve(null), { once: true });
  });
  const chunks = [];
  let total = 0;
  let complete = false;
  try {
    for (;;) {
      // eslint-disable-next-line no-await-in-loop
      const step = await Promise.race([reader.read(), aborted]);
      if (step === null) return null;            // time limit
      if (step.done) {
        complete = true;
        break;
      }
      total += step.value.byteLength;
      if (total > MAX_BODY_BYTES) return null;
      chunks.push(step.value);
    }
  } catch {
    return null;                                 // the body failed mid-way
  } finally {
    if (!complete) reader.cancel().catch(() => {});
  }
  const bytes = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, at);
    at += chunk.byteLength;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Desktop half of the hand-off: opens the session and polls for the verdict.
 *
 * @param {object} options
 * @param {string} options.baseUrl        SAS base URL.
 * @param {string} options.authorization  single-use NV bearer (the bank session).
 * @param {string} [options.apiKey]       sent as X-Api-Key when non-blank.
 * @param {string} [options.phoneNumber]  E.164 to prove; omit for the discovery
 *        variant, where the phone states which number it wants proven.
 * @param {number} [options.timeoutMs]    limit for one request, headers and
 *        body together; default 3000 ms.
 * @param {(error: unknown) => void} [options.onError]
 * @param {boolean} [options.allowInsecureHttp] accept an `http:` baseUrl -
 *        lab only, never in a release build.
 * @param {() => number} [options.clock] monotonic milliseconds for the poll
 *        deadline; default `performance.now()`, else `Date.now()`. A seam for
 *        tests.
 * @throws {TypeError} for a missing baseUrl or authorization, a baseUrl the
 *         transport rules refuse (not https, or with userinfo, a query or a
 *         fragment), a timeout that is not a positive number, or a clock that
 *         is not a function
 */
export class QrSessionClient {
  constructor({
    baseUrl,
    authorization,
    apiKey = null,
    phoneNumber = null,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    onError = null,
    allowInsecureHttp = false,
    clock = monotonicNow,
  }) {
    if (typeof clock !== 'function') {
      throw new TypeError('clock must be a function returning milliseconds');
    }
    this.clock = clock;
    if (!baseUrl) {
      throw new TypeError('baseUrl is required');
    }
    if (!authorization) {
      throw new TypeError('authorization is required to open a QR session');
    }
    this.baseUrl = checkedBaseUrl(baseUrl, allowInsecureHttp);
    this.authorization = authorization;
    this.apiKey = apiKey;
    this.phoneNumber = phoneNumber;
    this.timeoutMs = positiveMs(timeoutMs, 'timeoutMs');
    this.onError = onError;
  }

  /**
   * Opens the hand-off and returns what the bank renders.
   *
   * `qrPayload` is what ends up in front of the customer's camera, so the
   * server's value is used only when it is `silentauth://qr-session/<the id of
   * this session>` and nothing else. A payload that points anywhere else is a
   * refusal, not something to render.
   *
   * `initiator` describes the desktop request the bank sees, e.g.
   * `{device: 'Chrome on Windows', location: 'Addis Ababa'}`; the phone shows
   * it to the user before claiming (RFC 10027 section 6.1.16). Fill it from the
   * request, never from user input.
   *
   * `bindingCode` is the two-digit code the desktop shows next to the QR image
   * (never inside it) when the gateway asks for one; the user types it on the
   * phone (RFC 10027 section 6.1.17). null when the gateway sends none.
   *
   * @param {{initiator?: {device?: string|null, location?: string|null}|null}} [options]
   * @returns {Promise<{sessionId: string, qrPayload: string, expiresInSeconds: number,
   *   bindingCode: string|null}>}
   * @throws {TypeError} for an initiator outside the rules - before any request
   * @throws {Error} when the answer is not 2xx, is unreadable, or carries no
   *         usable session id, QR payload or binding code; the transport error
   *         otherwise
   */
  async create({ initiator = null } = {}) {
    const body = {};
    if (this.phoneNumber) {
      body.phoneNumber = this.phoneNumber;
    }
    const described = initiatorOf(initiator);
    if (described !== null) {
      body.initiator = described;
    }
    const { object } = await this.answer('POST', '/qr-session/v1', body);
    const sessionId = own(object, 'sessionId');
    if (typeof sessionId !== 'string' || !isSessionId(sessionId)) {
      throw new Error('server did not return a usable session id');
    }
    const canonical = `${CANONICAL_SCHEME}${sessionId}`;
    const sent = own(object, 'qrPayload');
    if (sent !== undefined && sent !== null
      && (typeof sent !== 'string' || sent.toLowerCase() !== canonical.toLowerCase())) {
      throw new Error('server did not return a usable QR payload');
    }
    const code = own(object, 'bindingCode');
    if (code !== undefined && code !== null && (typeof code !== 'string' || !BINDING_CODE.test(code))) {
      throw new Error('server did not return a usable binding code');
    }
    return {
      sessionId,
      qrPayload: typeof sent === 'string' ? sent : canonical,
      expiresInSeconds: secondsOf(object),
      bindingCode: typeof code === 'string' ? code : null,
    };
  }

  /**
   * Reads the verdict the phone produced.
   *
   * No verdict (`state: UNKNOWN`, `approved: false`) when the answer is not
   * 2xx, is not one flat JSON object, is longer than 64 KiB, did not arrive in
   * time, or names another session. `fallbackReason` and `decision` are the
   * server's codes, or null when what the server sent is not a code.
   * `retryAfterSeconds` is the delay-seconds Retry-After of a 429 or 503,
   * else null. A binding code is never part of it.
   *
   * @param {string} sessionId
   * @param {{signal?: AbortSignal|null}} [options] `signal` cancels the request
   * @returns {Promise<{sessionId: string|null, state: string,
   *   devicePhoneNumberVerified: boolean|null, fallbackReason: string|null,
   *   decision: string|null, expiresInSeconds: number, approved: boolean,
   *   httpStatus: number, retryAfterSeconds: number|null}>}
   * @throws {TypeError} when `sessionId` is not a session id (before any request)
   * @throws {Error} the transport failure: no connection, a redirect, no
   *         answer headers within the time limit, or the caller's abort
   */
  async status(sessionId, { signal = null } = {}) {
    if (!isSessionId(sessionId)) {
      throw new TypeError('not a silent-auth session id');
    }
    throwIfAborted(signal);
    const answer = await this.answer('GET', `/qr-session/v1/${sessionId}`, null, signal);
    let { object } = answer;
    const echoed = own(object, 'sessionId');
    const named = typeof echoed === 'string' && echoed.toLowerCase() === sessionId.toLowerCase();
    if (echoed !== undefined && echoed !== null && !named) {
      object = null;                 // an answer about another session
    }
    const state = stateOf(own(object, 'state'));
    const verified = boolOf(object, 'devicePhoneNumberVerified');
    return {
      sessionId: named ? echoed : null,
      state,
      devicePhoneNumberVerified: verified,
      fallbackReason: codeOf(object, 'fallbackReason'),
      decision: codeOf(object, 'decision'),
      expiresInSeconds: secondsOf(object),
      approved: verified === true && state === QrState.RESOLVED,
      httpStatus: answer.httpStatus,
      retryAfterSeconds: answer.httpStatus === 429 || answer.httpStatus === 503
        ? retryAfterSeconds(answer.retryAfter) : null,
    };
  }

  /**
   * Polls until the session resolves, expires, cannot resolve any more, or the
   * deadline passes.
   *
   * Resolves on the first terminal answer: `RESOLVED`, `EXPIRED`, or a 4xx
   * other than 408 and 429 (the session is gone or the credentials are
   * refused: asking again cannot change that). The deadline resolves with
   * whatever was last seen rather than throwing, because a bank still has to
   * render *not authenticated*. The pause between two polls never runs past
   * the deadline. A transport failure rejects with that failure.
   *
   * The pause is at least MIN_POLL_INTERVAL_MS (250 ms), whatever `intervalMs`
   * says. After a 429 or 503 the next pause honours a delay-seconds
   * Retry-After, or else doubles with each busy answer in a row (up to
   * MAX_BACKOFF_MS); either is cut at the deadline. `signal` ends the poll -
   * also in the middle of a pause - with the signal's reason.
   *
   * @param {string} sessionId
   * @param {object} [options]
   * @param {number} [options.intervalMs] default 1500 ms; a number >= 0.
   * @param {number} [options.deadlineMs] default 120000 ms; a number > 0.
   * @param {(status: object) => void} [options.onTick] progress hook.
   * @param {AbortSignal|null} [options.signal] cancels the poll.
   * @throws {TypeError} for a limit that is not a finite number in range, or a
   *         bad session id - before any request
   * @throws {Error} the transport failure of the poll that met it, or the
   *         caller's abort
   */
  async poll(sessionId, {
    intervalMs = 1500, deadlineMs = 120000, onTick = null, signal = null,
  } = {}) {
    if (typeof intervalMs !== 'number' || !Number.isFinite(intervalMs) || intervalMs < 0) {
      throw new TypeError('intervalMs must be a number of milliseconds, 0 or more');
    }
    positiveMs(deadlineMs, 'deadlineMs');
    if (!isSessionId(sessionId)) {
      throw new TypeError('not a silent-auth session id');
    }
    throwIfAborted(signal);
    const interval = Math.max(intervalMs, MIN_POLL_INTERVAL_MS);
    const deadline = this.clock() + deadlineMs;
    let busyInARow = 0;
    for (;;) {
      // eslint-disable-next-line no-await-in-loop
      const current = await this.status(sessionId, { signal });
      if (typeof onTick === 'function') {
        onTick(current);
      }
      const http = current.httpStatus;
      const hopeless = http >= 400 && http < 500 && http !== 408 && http !== 429;
      const remaining = deadline - this.clock();
      if (current.state === QrState.RESOLVED
        || current.state === QrState.EXPIRED
        || hopeless
        || remaining <= 0) {
        return current;
      }
      let wait = interval;
      if (http === 429 || http === 503) {
        busyInARow += 1;
        wait = current.retryAfterSeconds !== null
          ? Math.max(interval, current.retryAfterSeconds * 1000)
          : Math.min(interval * 2 ** Math.min(busyInARow - 1, 16), MAX_BACKOFF_MS);
      } else {
        busyInARow = 0;
      }
      // eslint-disable-next-line no-await-in-loop
      await pause(Math.min(wait, remaining), signal);
    }
  }

  /** Request headers: the bearer always, X-Api-Key only when configured. */
  headers() {
    const headers = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      Authorization: this.authorization,
    };
    if (this.apiKey && this.apiKey.trim() !== '') {
      headers['X-Api-Key'] = this.apiKey;
    }
    return headers;
  }

  /**
   * One request. Resolves with the HTTP status and the answer as one flat JSON
   * object, or `object: null` when there is no usable answer (not 2xx,
   * oversized, late, not UTF-8, not one flat object, a member named twice).
   *
   * A redirect is a transport failure: the request carries the bearer and the
   * tenant key, and neither is sent on to wherever a `Location` points.
   *
   * `retryAfter` is the raw Retry-After header, or null. `signal` cancels the
   * request.
   *
   * @returns {Promise<{httpStatus: number, object: object|null, retryAfter: string|null}>}
   * @throws {Error} the transport failure, after `onError` has seen it
   */
  async answer(method, path, body, signal = null) {
    const linked = linkedSignal(signal, this.timeoutMs);
    try {
      const response = await fetch(this.baseUrl + path, {
        method,
        headers: this.headers(),
        body: body === null ? undefined : JSON.stringify(body),
        signal: linked.signal,
        redirect: 'error',
        cache: 'no-store',
      });
      const httpStatus = Number.isInteger(response.status) ? response.status : 0;
      const retryAfter = response.headers && typeof response.headers.get === 'function'
        ? response.headers.get('Retry-After') : null;
      if (httpStatus < 200 || httpStatus > 299) {
        // Not an answer to the question asked. Its body is not read.
        if (response.body && typeof response.body.cancel === 'function') {
          response.body.cancel().catch(() => {});
        }
        return { httpStatus, object: null, retryAfter };
      }
      const text = await readBounded(response, linked.signal);
      return { httpStatus, object: text === null ? null : flatObject(text), retryAfter };
    } catch (error) {
      if (typeof this.onError === 'function') {
        try {
          this.onError(error);
        } catch (listenerFailure) {
          // a listener must not mask the transport error
        }
      }
      throw error;
    } finally {
      linked.release();
    }
  }

  /**
   * The flat fields of a usable answer as strings, `{}` otherwise. Kept for
   * callers of earlier versions; `create`, `status` and `poll` use `answer`.
   *
   * @returns {Promise<Record<string, string|null>>}
   * @throws {Error} the transport failure, after `onError` has seen it
   */
  async exchange(method, path, body) {
    const { object } = await this.answer(method, path, body);
    const fields = {};
    if (object === null) return fields;
    for (const [key, value] of Object.entries(object)) {
      Object.defineProperty(fields, key, {
        value: value === null ? null : String(value),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return fields;
  }
}
