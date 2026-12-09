/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * SIM-based first, network-based as the fallback. ES2020, zero deps.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { startAuthorization } from './number-verification.js';
import { ERROR_CODE, nonBlank } from './safe-text.js';
import { CellularUnavailableError, linkedSignal, throwIfAborted } from './session-tuple.js';

/**
 * One sign-in, two routes, in a fixed order.
 *
 * - **SIM-based (v2).** An operator token — a GSMA TS.43 temporary token the
 *   operator's entitlement server issued — comes from a source the app
 *   supplies (for example a page inside an operator or bank webview that can
 *   ask for one). The page hands it to the **bank backend**, which presents it
 *   to the gateway itself: the JWT bearer grant with `sub=operatortoken:<token>`
 *   or CIBA with `login_hint=operatortoken:<token>` (`sdk/bank-backend`,
 *   `NumberVerificationBackend.verifyWithOperatorToken`). The token never goes
 *   into a URL: the deprecated `login_hint=operatortoken:` on `/authorize`
 *   (`withOperatorToken` in `./number-verification.js`) is not used here.
 * - **Network-based (v1), the fallback.** The silent `prompt=none`
 *   authorization request the backend builds, run as a navigation of this
 *   window by `startAuthorization`. The page leaves; the callback page ends
 *   the sign-in with `parseAuthorizationCallback` and the bank's own endpoint.
 *
 * Only the conditions listed in `SimReason` move the call from v2 to v1. A
 * token the backend could redeem and whose verdict is "not this number" is the
 * bank's answer, not a reason to try another route. A failure of the backend
 * itself (the bank is unreachable) ends the call: v1 would reach the same
 * backend and fail the same way.
 *
 * Nothing here logs. Errors carry codes only — never the token, the
 * authorization URL, a code or a state.
 */

/** Which routes run, in which order. */
export const SilentLoginMode = Object.freeze({
  SIM_THEN_NETWORK: 'SIM_THEN_NETWORK',
  NETWORK_ONLY: 'NETWORK_ONLY',
  SIM_ONLY: 'SIM_ONLY',
});

/** The route that ended the call. */
export const SilentLoginPath = Object.freeze({
  SIM_BASED: 'SIM_BASED',
  NETWORK: 'NETWORK',
});

/** Why the SIM-based route was not used. The same strings on every SDK. */
export const SimReason = Object.freeze({
  NO_TOKEN_SOURCE: 'no_token_source',
  NO_TOKEN: 'no_token',
  TOKEN_SOURCE_FAILED: 'token_source_failed',
  TOKEN_SOURCE_TIMEOUT: 'token_source_timeout',
  TOKEN_UNUSABLE: 'token_unusable',
});

/** Why the network-based route could not start on this page. */
export const NetworkError = Object.freeze({
  /** The bearer policy refused: the browser reports Wi-Fi or a fixed line. */
  CELLULAR_UNAVAILABLE: 'cellular_unavailable',
  /** The request the backend built breaks a rule of `parseAuthorizeUrl`. */
  INVALID_AUTHORIZATION_REQUEST: 'invalid_authorization_request',
  /** The browser refused the navigation itself. */
  NAVIGATION_FAILED: 'navigation_failed',
});

/**
 * Default time the token source gets. On the web the source runs in the page
 * and the user stays there, so the shorter budget of the contract applies
 * (the iOS App Clip route, where the user leaves the app, uses 60 s).
 */
export const DEFAULT_SIM_BUDGET_MS = 10000;

// setTimeout keeps its delay as a signed 32-bit value: Node turns a longer
// delay into 1 ms (TimeoutOverflowWarning), which would make a long budget an
// immediate timeout.
const MAX_BUDGET_MS = 2 ** 31 - 1;

const MODES = new Set(Object.values(SilentLoginMode));
const SIM_REASONS = new Set(Object.values(SimReason));

const codeOrNull = (value, known) => {
  if (value === null || value === undefined) return null;
  if (known ? known.has(value) : (typeof value === 'string' && ERROR_CODE.test(value))) return value;
  return 'unknown_error';
};

/**
 * Every route that was tried failed. The page falls back (QR hand-off on a
 * computer, OTP or passkey otherwise) — never proceeds.
 *
 * `simReason` is the `SimReason` of the SIM-based route, or null when the mode
 * skipped it; `networkError` is the `NetworkError` code of the network-based
 * route, or null when the mode skipped it. A value that is not a known reason
 * or an error code is kept as `unknown_error`, so free text never reaches the
 * message.
 */
export class SilentLoginError extends Error {
  constructor(simReason, networkError) {
    const sim = codeOrNull(simReason, SIM_REASONS);
    const network = codeOrNull(networkError, null);
    super(`silent login failed: SIM-based ${sim || 'skipped'}, network-based ${network || 'skipped'}`
      + ' - fall back, never proceed');
    this.name = 'SilentLoginError';
    this.code = 'SILENT_LOGIN_FAILED';
    this.simReason = sim;
    this.networkError = network;
  }
}

function fail(rule) {
  throw new TypeError(rule);
}

const isFunction = (f) => typeof f === 'function';

function checkedOptions(options) {
  if (!options || typeof options !== 'object') fail('options are required');
  const {
    mode = SilentLoginMode.SIM_THEN_NETWORK,
    operatorTokenSource = null,
    backend,
    simBudgetMs = DEFAULT_SIM_BUDGET_MS,
    authorization = {},
    signal = undefined,
  } = options;
  if (!MODES.has(mode)) fail('mode must be SIM_THEN_NETWORK, NETWORK_ONLY or SIM_ONLY');
  const runsSim = mode !== SilentLoginMode.NETWORK_ONLY;
  const runsNetwork = mode !== SilentLoginMode.SIM_ONLY;
  if (!backend || typeof backend !== 'object') fail('backend is required');
  if (runsSim && !isFunction(backend.withOperatorToken)) {
    fail('backend.withOperatorToken must be a function');
  }
  if (runsNetwork && !isFunction(backend.startNetworkLogin)) {
    fail('backend.startNetworkLogin must be a function');
  }
  if (operatorTokenSource !== null && !isFunction(operatorTokenSource)) {
    fail('operatorTokenSource must be a function or null');
  }
  if (typeof simBudgetMs !== 'number' || !Number.isFinite(simBudgetMs)
    || simBudgetMs <= 0 || simBudgetMs > MAX_BUDGET_MS) {
    fail(`simBudgetMs must be a number of milliseconds in 1..${MAX_BUDGET_MS}`);
  }
  if (!authorization || typeof authorization !== 'object') fail('authorization must be an object');
  // Contract S6: the network-based route is v1 only. A token here would go
  // into the URL as the deprecated login_hint — exactly what this flow avoids.
  if (authorization.operatorToken !== null && authorization.operatorToken !== undefined) {
    fail('authorization must not carry an operatorToken: the SIM-based route goes through the backend');
  }
  // Checked here too, so a configuration mistake is not reported as a
  // network-based failure after the SIM-based route already ran.
  const { bearerPolicy = 'refuse-non-cellular' } = authorization;
  if (bearerPolicy !== 'refuse-non-cellular' && bearerPolicy !== 'require-cellular') {
    fail('authorization.bearerPolicy must be refuse-non-cellular or require-cellular');
  }
  if (signal !== undefined && signal !== null
    && (typeof signal !== 'object' || typeof signal.aborted !== 'boolean'
      || !isFunction(signal.addEventListener))) {
    fail('signal must be an AbortSignal');
  }
  return {
    mode, operatorTokenSource, backend, simBudgetMs, authorization, signal: signal || undefined,
    runsSim, runsNetwork,
  };
}

const STOPPED = Symbol('stopped');

/**
 * Asks the source for a token within the budget. Resolves `{token}` or
 * `{reason}`; rejects only when the caller aborted. The budget timer is always
 * cleared. A source that ignores its signal is not waited for: its late
 * answer is dropped, a late rejection is absorbed by the race.
 */
async function fetchToken(source, budgetMs, signal) {
  if (source === null) return { reason: SimReason.NO_TOKEN_SOURCE };
  const linked = linkedSignal(signal, budgetMs);
  try {
    const stopped = new Promise((resolve) => {
      linked.signal.addEventListener('abort', () => resolve(STOPPED), { once: true });
    });
    let answer;
    try {
      answer = await Promise.race([
        Promise.resolve().then(() => source({ signal: linked.signal })),
        stopped,
      ]);
    } catch {
      throwIfAborted(signal);
      return { reason: linked.signal.aborted ? SimReason.TOKEN_SOURCE_TIMEOUT : SimReason.TOKEN_SOURCE_FAILED };
    }
    throwIfAborted(signal);
    if (answer === STOPPED || linked.signal.aborted) return { reason: SimReason.TOKEN_SOURCE_TIMEOUT };
    if (!nonBlank(answer)) return { reason: SimReason.NO_TOKEN };
    return { token: answer.trim() };
  } finally {
    linked.release();
  }
}

function networkErrorOf(error) {
  if (error instanceof CellularUnavailableError) return NetworkError.CELLULAR_UNAVAILABLE;
  // startAuthorization throws TypeError, naming a rule, for a request that
  // breaks parseAuthorizeUrl or when there is no location; nothing was sent.
  if (error instanceof TypeError) return NetworkError.INVALID_AUTHORIZATION_REQUEST;
  return NetworkError.NAVIGATION_FAILED;
}

/**
 * Signs the user in: SIM-based first, network-based as the fallback.
 *
 * Order (`SIM_THEN_NETWORK`, the default): a source is configured → it answers
 * within `simBudgetMs` → with a non-blank token → `backend.withOperatorToken`
 * answers something other than null/undefined ⇒ `{path: 'SIM_BASED', answer}`.
 * Any of these conditions failing records its `SimReason` and runs the
 * network-based route: `backend.startNetworkLogin()` builds the authorization
 * request and `startAuthorization(url, authorization)` navigates this window;
 * the promise resolves `{path: 'NETWORK', navigated: true, simReason}` just
 * before the page leaves. `NETWORK_ONLY` skips the SIM-based route (the source
 * is never called); `SIM_ONLY` never navigates.
 *
 * The source is called as `operatorTokenSource({signal})`; the signal aborts at
 * the budget or when the caller's `signal` aborts.
 *
 * @param {object} options
 * @param {'SIM_THEN_NETWORK'|'NETWORK_ONLY'|'SIM_ONLY'} [options.mode]
 * @param {(({signal}: {signal: AbortSignal}) => Promise<string|null>)|null} [options.operatorTokenSource]
 * @param {{withOperatorToken(token: string): Promise<unknown>,
 *   startNetworkLogin(): Promise<string>}} options.backend the app's adapter
 *   to its bank backend
 * @param {number} [options.simBudgetMs] default 10000
 * @param {object} [options.authorization] options of `startAuthorization`
 *   (bearerPolicy, allowInsecureHttp, navigator, location); no operatorToken
 * @param {AbortSignal} [options.signal]
 * @returns {Promise<{path: 'SIM_BASED', answer: unknown, simReason: null}
 *   | {path: 'NETWORK', navigated: true, simReason: string|null}>}
 * @throws {TypeError} for a broken configuration — nothing is called
 * @throws {SilentLoginError} when every route the mode allows failed
 */
export async function silentLogin(options) {
  const o = checkedOptions(options);
  throwIfAborted(o.signal);
  let simReason = null;
  if (o.runsSim) {
    const fetched = await fetchToken(o.operatorTokenSource, o.simBudgetMs, o.signal);
    if (fetched.token !== undefined) {
      // Contract S4: an error here is the bank's transport failing; it ends
      // the call as it is.
      const answer = await o.backend.withOperatorToken(fetched.token);
      if (answer !== null && answer !== undefined) {
        return { path: SilentLoginPath.SIM_BASED, answer, simReason: null };
      }
      simReason = SimReason.TOKEN_UNUSABLE;
    } else {
      simReason = fetched.reason;
    }
    if (!o.runsNetwork) throw new SilentLoginError(simReason, null);
  }
  throwIfAborted(o.signal);
  const authorizeUrl = await o.backend.startNetworkLogin();
  throwIfAborted(o.signal);
  try {
    startAuthorization(authorizeUrl, { ...o.authorization, operatorToken: null });
  } catch (error) {
    throw new SilentLoginError(simReason, networkErrorOf(error));
  }
  return { path: SilentLoginPath.NETWORK, navigated: true, simReason };
}
