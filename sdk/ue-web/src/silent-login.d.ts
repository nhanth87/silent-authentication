/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Type declarations for silentLogin: SIM-based first, network-based fallback.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import type { StartAuthorizationOptions } from './number-verification.js';

export declare const SilentLoginMode: Readonly<{
  SIM_THEN_NETWORK: 'SIM_THEN_NETWORK';
  NETWORK_ONLY: 'NETWORK_ONLY';
  SIM_ONLY: 'SIM_ONLY';
}>;

export type SilentLoginModeName = 'SIM_THEN_NETWORK' | 'NETWORK_ONLY' | 'SIM_ONLY';

export declare const SilentLoginPath: Readonly<{
  SIM_BASED: 'SIM_BASED';
  NETWORK: 'NETWORK';
}>;

export declare const SimReason: Readonly<{
  NO_TOKEN_SOURCE: 'no_token_source';
  NO_TOKEN: 'no_token';
  TOKEN_SOURCE_FAILED: 'token_source_failed';
  TOKEN_SOURCE_TIMEOUT: 'token_source_timeout';
  TOKEN_UNUSABLE: 'token_unusable';
}>;

export type SimReasonCode =
  | 'no_token_source'
  | 'no_token'
  | 'token_source_failed'
  | 'token_source_timeout'
  | 'token_unusable';

export declare const NetworkError: Readonly<{
  CELLULAR_UNAVAILABLE: 'cellular_unavailable';
  INVALID_AUTHORIZATION_REQUEST: 'invalid_authorization_request';
  NAVIGATION_FAILED: 'navigation_failed';
}>;

/** Default budget of the token source, in milliseconds (10 s). */
export declare const DEFAULT_SIM_BUDGET_MS: number;

/**
 * Every route the mode allows failed: fall back (QR on a computer, OTP or
 * passkey otherwise), never proceed. Codes only; a value that is not a known
 * code is kept as `unknown_error`.
 */
export declare class SilentLoginError extends Error {
  constructor(simReason: string | null, networkError: string | null);
  readonly name: 'SilentLoginError';
  readonly code: 'SILENT_LOGIN_FAILED';
  /** Why the SIM-based route was not used; null when the mode skipped it. */
  readonly simReason: SimReasonCode | 'unknown_error' | null;
  /** Why the network-based route could not start; null when the mode skipped it. */
  readonly networkError: string | null;
}

/**
 * Supplies a GSMA TS.43 temporary token, or null when it has none. The signal
 * aborts at the budget or when the caller's signal aborts.
 */
export type OperatorTokenSource = (context: { signal: AbortSignal }) => Promise<string | null> | string | null;

/** The app's adapter to its bank backend. */
export interface SilentLoginBackend<T> {
  /**
   * The bank backend presents the token to the gateway (JWT bearer or CIBA)
   * and answers with the bank's verdict. null/undefined = the token could not
   * be redeemed (expired, used, refused) — the only answer that falls back.
   * Throws when the backend cannot be reached: the call ends with that error.
   * Needed unless the mode is NETWORK_ONLY.
   */
  withOperatorToken?(token: string): Promise<T | null | undefined>;
  /**
   * The authorization request the backend built (PKCE S256, state,
   * prompt=none). Needed unless the mode is SIM_ONLY.
   */
  startNetworkLogin?(): Promise<string>;
}

export interface SilentLoginOptions<T> {
  /** Default 'SIM_THEN_NETWORK'. */
  mode?: SilentLoginModeName;
  operatorTokenSource?: OperatorTokenSource | null;
  backend: SilentLoginBackend<T>;
  /** Budget of the token source, 1..2^31-1 ms. Default 10000. */
  simBudgetMs?: number;
  /** Options of `startAuthorization` for the network-based route; never an operatorToken. */
  authorization?: Omit<StartAuthorizationOptions, 'operatorToken'> & { operatorToken?: null };
  signal?: AbortSignal;
}

export type SilentLoginResult<T> =
  | { path: 'SIM_BASED'; answer: T; simReason: null }
  | { path: 'NETWORK'; navigated: true; simReason: SimReasonCode | null };

/**
 * Signs the user in: SIM-based first (the operator token goes to the bank
 * backend, never into a URL), the silent network-based navigation as the
 * fallback. A NETWORK result is resolved just before the page leaves; the
 * callback page ends the sign-in.
 *
 * @throws {TypeError} for a broken configuration — nothing is called
 * @throws {SilentLoginError} when every route the mode allows failed
 */
export declare function silentLogin<T = unknown>(options: SilentLoginOptions<T>): Promise<SilentLoginResult<T>>;
