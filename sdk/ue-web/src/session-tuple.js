/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Browser-side session-tuple poster for SAS /session-tuple. ES2020, zero deps.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

const DEFAULT_TIMEOUT_MS = 3000;

/**
 * Access technologies the SAS understands. Names mirror
 * `et.restlink.sas.model.AccessTech`.
 */
export const AccessTech = Object.freeze({
  GS_2G3G: 'GS_2G3G',
  LTE: 'LTE',
  NR: 'NR',
  WIFI: 'WIFI',
  FIXED: 'FIXED',
  UNKNOWN: 'UNKNOWN',
});

/** True only for a cellular 2G/3G/4G/5G bearer. */
export function isCellular(accessTech) {
  return accessTech === AccessTech.GS_2G3G
    || accessTech === AccessTech.LTE
    || accessTech === AccessTech.NR;
}

/**
 * Best-effort bearer label from the Network Information API (a WICG draft
 * report, not a W3C standard: https://wicg.github.io/netinfo/).
 *
 * What the page can honestly say, and what it cannot:
 *
 * - It cannot choose the bearer. The OS routes the request; on a phone attached
 *   to both Wi-Fi and a mobile network the page normally leaves over Wi-Fi.
 * - `connection.type` is the user agent's statement about the connection it is
 *   using ("cellular", "wifi", "ethernet", ...). Where it exists it says which
 *   kind of link the device has, not whose network it is: a laptop behind a
 *   phone hotspot reports Wi-Fi, and a phone on another operator's SIM reports
 *   cellular. It is reported by Chromium on Android (Chrome, WebView, Opera,
 *   Samsung Internet) and on ChromeOS; not by Safari or any browser on iOS,
 *   not by Firefox, not by Chrome or Edge on a desktop (MDN
 *   browser-compat-data, read 2026-12-09). There the answer is UNKNOWN.
 * - `connection.effectiveType` is computed from recently measured round-trip
 *   time and throughput (netinfo, "Effective connection types"). It is not a
 *   radio reading: a slow LTE cell reads "3g", a fast HSPA cell reads "4g".
 *   The LTE / GS_2G3G split below is therefore a label for the SAS logs, not a
 *   fact about the radio, and NR is never claimed.
 * - Any script in the page can replace `navigator.connection`. The value is a
 *   declaration by the device. The SAS treats it as advisory: it can only
 *   make the SAS refuse (WIFI / FIXED), it never raises assurance.
 *
 * So the result is an *observation*, never a control - which is why the default
 * answer is UNKNOWN and why `requireCellular` fails closed instead of guessing.
 *
 * @param {Navigator|undefined} nav environment to probe (injectable for tests)
 * @returns {string} one of AccessTech
 */
export function detectAccessTech(nav = globalThis.navigator) {
  const conn = nav && nav.connection;
  if (!conn || typeof conn !== 'object') {
    return AccessTech.UNKNOWN;
  }
  const type = typeof conn.type === 'string' ? conn.type.toLowerCase() : '';
  if (type === 'wifi') return AccessTech.WIFI;
  if (type === 'ethernet') return AccessTech.FIXED;
  if (type === 'cellular') {
    // `effectiveType` is a throughput estimate, not a radio reading: "4g" means
    // "measured fast", so it must never be reported as NR. LTE is the highest
    // label used, and it can be wrong in both directions (see above).
    const eff = typeof conn.effectiveType === 'string' ? conn.effectiveType.toLowerCase() : '';
    return eff === '4g' ? AccessTech.LTE : AccessTech.GS_2G3G;
  }
  // 'none', 'bluetooth', 'wimax', 'other', 'unknown', or no API at all.
  return AccessTech.UNKNOWN;
}

/**
 * Thrown when a cellular bearer was demanded but the browser could not confirm
 * one. The app must fall back to OTP/passkey — never retry over Wi-Fi.
 */
export class CellularUnavailableError extends Error {
  constructor(observed) {
    super(`silent auth needs a cellular bearer, browser reports ${observed}`
      + ' - fall back to OTP; a web page cannot pin traffic to the radio');
    this.name = 'CellularUnavailableError';
    this.code = 'CELLULAR_UNAVAILABLE';
    this.observed = observed;
  }
}

/**
 * Trims one trailing slash (keeps bare origins intact).
 */
export function trimTrailingSlash(baseUrl) {
  return baseUrl && baseUrl.length > 1 && baseUrl.endsWith('/')
    ? baseUrl.slice(0, -1)
    : baseUrl;
}

/**
 * The base URL, without one trailing slash, when the transport rules allow it:
 * an absolute `https` URL with a host (RFC 3986 section 3), or `http` with the
 * lab switch; never userinfo, a query or a fragment, which could carry a
 * credential or change the request the SDK builds. The URL is not repeated in
 * the message: a configuration may have put a password in it.
 *
 * Shared by `SessionTupleClient` and `QrSessionClient`, whose requests carry
 * the tenant key, the number or an access token.
 *
 * @param {string} baseUrl
 * @param {boolean} [allowInsecureHttp] accept `http:` - lab only
 * @returns {string}
 * @throws {TypeError} for anything else
 */
export function checkedBaseUrl(baseUrl, allowInsecureHttp = false) {
  if (typeof baseUrl !== 'string' || baseUrl.trim() === '') {
    throw new TypeError('baseUrl is required');
  }
  let url;
  try {
    url = new URL(baseUrl);
  } catch {
    throw new TypeError('baseUrl must be an absolute https URL');
  }
  if (url.protocol === 'http:' && !allowInsecureHttp) {
    throw new TypeError('baseUrl must use https (http only with allowInsecureHttp, lab only)');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new TypeError('baseUrl must use https');
  }
  if (!url.hostname) {
    throw new TypeError('baseUrl has no host');
  }
  if (url.username || url.password || baseUrl.includes('@') || baseUrl.includes('?') || baseUrl.includes('#')) {
    throw new TypeError('baseUrl must not carry userinfo, a query or a fragment');
  }
  return trimTrailingSlash(baseUrl);
}

/**
 * Rejects at once when `signal` is already aborted, with its reason.
 * @param {AbortSignal|null|undefined} signal
 */
export function throwIfAborted(signal) {
  if (signal && signal.aborted) {
    throw signal.reason !== undefined ? signal.reason : abortError();
  }
}

/** An AbortError where `DOMException` exists, else an Error of that name. */
function abortError() {
  if (typeof DOMException === 'function') return new DOMException('aborted', 'AbortError');
  const error = new Error('aborted');
  error.name = 'AbortError';
  return error;
}

/**
 * A signal that aborts after `timeoutMs` or when `signal` aborts, whichever
 * comes first, and the `release` to call when the request is over. (Written
 * out rather than `AbortSignal.any`, which Node 18 lacks.)
 *
 * @returns {{signal: AbortSignal, release: () => void}}
 */
export function linkedSignal(signal, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onAbort = () => controller.abort(signal.reason);
  if (signal) signal.addEventListener('abort', onAbort, { once: true });
  return {
    signal: controller.signal,
    release() {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
    },
  };
}

/**
 * Builds the /session-tuple body, omitting null fields.
 */
export function sessionTupleBody(snapshot) {
  const body = {};
  if (snapshot.srcIp != null) {
    body.srcIp = snapshot.srcIp;
  }
  if (snapshot.srcPort != null) {
    body.srcPort = snapshot.srcPort;
  }
  body.ts = snapshot.ts;
  if (snapshot.msisdn != null) {
    body.msisdn = snapshot.msisdn;
  }
  if (snapshot.imsi != null) {
    body.imsi = snapshot.imsi;
  }
  if (snapshot.accessTech != null && snapshot.accessTech !== AccessTech.UNKNOWN) {
    body.accessTech = snapshot.accessTech;
  }
  return body;
}

/**
 * Posts the device session tuple to the SAS POST /session-tuple endpoint.
 * Browsers cannot observe the real CGNAT IP/port, so snapshots carry ts plus
 * an optional app-supplied msisdn. Contains no authentication logic; approval
 * always happens server-side (fail-closed FSM in the SAS).
 */
export class SessionTupleClient {
  /**
   * @param {object} options
   * @param {string} options.baseUrl SAS base URL.
   * @param {string} [options.apiKey] sent as X-Api-Key when non-blank. A key
   *        written into a page is readable by everyone who loads the page.
   * @param {(error: unknown) => void} [options.onError] transport-failure hook.
   * @param {number} [options.timeoutMs] overall timeout, default 3000 ms; a
   *        positive finite number.
   * @param {boolean} [options.requireCellular] refuse to post when the browser
   *        cannot confirm a cellular bearer (default false = lab behaviour).
   * @param {Navigator} [options.navigator] probe override for tests.
   * @param {boolean} [options.allowInsecureHttp] accept an `http:` baseUrl -
   *        lab only, never in a release build.
   * @throws {TypeError} for a missing baseUrl, one the transport rules refuse
   *         (not https, or with userinfo, a query or a fragment), or an
   *         unusable timeout
   */
  constructor({
    baseUrl,
    apiKey = null,
    onError = null,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    requireCellular = false,
    navigator: nav = globalThis.navigator,
    allowInsecureHttp = false,
  }) {
    if (!baseUrl) {
      throw new TypeError('baseUrl is required');
    }
    this.baseUrl = checkedBaseUrl(baseUrl, allowInsecureHttp);
    this.apiKey = apiKey;
    this.onError = onError;
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new TypeError('timeoutMs must be a positive number of milliseconds');
    }
    this.timeoutMs = timeoutMs;
    this.requireCellular = requireCellular;
    this.navigator = nav;
  }

  /** Bearer observed at call time (never cached — radios change mid-session). */
  accessTech() {
    return detectAccessTech(this.navigator);
  }

  /**
   * Sends the tuple; resolves {status} or throws on network failure/timeout.
   *
   * Only the status line is used. The body of the answer is released unread,
   * and a redirect is a transport failure: the request carries the tenant key
   * and may carry the number, and neither is sent on to wherever a `Location`
   * points.
   *
   * `signal` cancels the request; an already aborted signal rejects with its
   * reason before anything is sent.
   *
   * @param {{msisdn?: string|null, signal?: AbortSignal|null}} [options]
   * @returns {Promise<{status: number}>}
   * @throws {CellularUnavailableError} when requireCellular is set and the
   *         browser is not on a cellular bearer — before any request is sent.
   * @throws {Error} the transport failure (no connection, a redirect, the time
   *         limit, the caller's abort), after `onError` has seen it
   */
  async send({ msisdn = null, signal = null } = {}) {
    throwIfAborted(signal);
    const accessTech = this.accessTech();
    if (this.requireCellular && !isCellular(accessTech)) {
      throw new CellularUnavailableError(accessTech);
    }
    const snapshot = {
      srcIp: null, srcPort: null, ts: Date.now(), msisdn, imsi: null, accessTech,
    };
    const linked = linkedSignal(signal, this.timeoutMs);
    try {
      const response = await fetch(this.baseUrl + '/session-tuple', {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify(sessionTupleBody(snapshot)),
        signal: linked.signal,
        redirect: 'error',
        cache: 'no-store',
      });
      if (response.body && typeof response.body.cancel === 'function') {
        response.body.cancel().catch(() => {});
      }
      return { status: response.status };
    } catch (error) {
      if (typeof this.onError === 'function') {
        try {
          this.onError(error);
        } catch (listenerFailure) {
          // listener must not mask the transport error
        }
      }
      throw error;
    } finally {
      linked.release();
    }
  }

  /**
   * Request headers: Content-Type always; X-Api-Key only when configured.
   *
   * The bearer label travels in the body (`accessTech`) only. The other SDKs
   * mirror it in an `X-Sas-Access-Tech` header; this one does not: from another
   * origin a browser sends a request header only if the server's CORS policy
   * allows it, and the body already carries the value.
   */
  headers() {
    const headers = { 'Content-Type': 'application/json' };
    if (this.apiKey && this.apiKey.trim() !== '') {
      headers['X-Api-Key'] = this.apiKey;
    }
    return headers;
  }
}
