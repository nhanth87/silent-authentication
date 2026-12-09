/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Type declarations for the CAMARA Number Verification v2 browser module.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

export declare const AuthMethod: Readonly<{
  NETWORK: 'NETWORK';
  OPERATOR_TOKEN: 'OPERATOR_TOKEN';
}>;

export type AuthMethodName = 'NETWORK' | 'OPERATOR_TOKEN';

export declare class AuthorizationError extends Error {
  constructor(error: string, description?: string | null, status?: number);
  readonly name: 'AuthorizationError';
  readonly code: 'AUTHORIZATION_REFUSED';
  /**
   * OAuth error code (RFC 6749 §4.1.2.1) or an SDK-side code: `invalid_response`,
   * `invalid_state`, `invalid_issuer`, `operator_token_not_accepted`,
   * `unknown_error`. Always a short token.
   */
  readonly error: string;
  /**
   * Text of `error_description`, at most 256 printable ASCII characters. It
   * comes from the callback URL, which anyone can type. Non-enumerable, so
   * `JSON.stringify(error)` and loggers do not print it; show it as text,
   * never as markup.
   */
  readonly description: string | null;
  /** HTTP status of a direct error answer, 0 for a redirected one. */
  readonly status: number;
  readonly retryLater: boolean;
}

export declare class SimCredentialUnsupportedError extends Error {
  constructor(reason: string);
  readonly name: 'SimCredentialUnsupportedError';
  readonly code: 'SIM_CREDENTIAL_UNSUPPORTED';
}

export interface ParsedAuthorizeUrl {
  url: URL;
  state: string;
  redirectUri: URL;
  hasLoginHint: boolean;
}

/**
 * Query parameters; a repeated one is refused, never resolved.
 *
 * @throws {TypeError} for a repeated parameter or malformed percent-encoding
 */
export declare function queryParams(search: string): Map<string, string>;

/**
 * Checks the authorization request the bank backend built: https,
 * response_type=code, PKCE S256, prompt=none, state, scope, client_id, an
 * https redirect_uri, no parameter repeated (http only with the lab switch),
 * no userinfo and no fragment in the URL or in redirect_uri.
 *
 * @throws {TypeError} naming the first rule broken (never echoing the URL)
 */
export declare function parseAuthorizeUrl(
  authorizeUrl: string,
  options?: { allowInsecureHttp?: boolean },
): ParsedAuthorizeUrl;

/**
 * The same request with login_hint=operatortoken:<token>.
 *
 * @deprecated The device-carried operator token puts a credential into a URL
 *   and a history entry, and is not a CAMARA NV r4.2 form. Have the bank
 *   backend present it (CIBA `login_hint` or the JWT bearer grant;
 *   `sdk/bank-backend`). A refusing gateway is reported as
 *   `operator_token_not_accepted` by `parseAuthorizationCallback` with
 *   `method: 'OPERATOR_TOKEN'`.
 * @throws {TypeError} for an empty token or a request that already has a hint
 */
export declare function withOperatorToken(parsed: ParsedAuthorizeUrl, token: string): string;

export interface StartAuthorizationOptions {
  /**
   * GSMA TS.43 operator token (single use); selects the SIM-based path, which
   * navigates with `location.replace` when the location has it.
   *
   * @deprecated see `withOperatorToken`; behaviour unchanged.
   */
  operatorToken?: string | null;
  /** Default 'refuse-non-cellular'; 'require-cellular' also refuses an unknown bearer. */
  bearerPolicy?: 'refuse-non-cellular' | 'require-cellular';
  /** Lab only. */
  allowInsecureHttp?: boolean;
  navigator?: Navigator;
  location?: { assign(url: string): void; replace?(url: string): void };
}

/**
 * Starts the silent authorization by navigating the window the SDK runs in.
 *
 * @throws {TypeError} for a request that breaks a rule of `parseAuthorizeUrl`,
 *   an unknown bearerPolicy, or no location to navigate — nothing is sent
 * @throws {CellularUnavailableError} when the bearer policy refuses — nothing is sent
 */
export declare function startAuthorization(
  authorizeUrl: string,
  options?: StartAuthorizationOptions,
): { method: AuthMethodName; accessTech: string };

export interface AuthorizationCallbackOptions {
  /**
   * Issuer identifier of the authorization server the request went to. When
   * given, the callback must carry an `iss` parameter equal to it exactly
   * (RFC 9207 §2.4); missing or different is `invalid_issuer`.
   */
  expectedIssuer?: string | null;
  /**
   * Refuse a callback without `iss`; needs `expectedIssuer`. Default false.
   *
   * @deprecated `expectedIssuer` alone now refuses a callback without `iss`.
   */
  requireIssuer?: boolean;
  /**
   * The request's `redirect_uri`. When given, the callback must be at it: same
   * scheme and host (case ignored), same effective port, same path; else
   * `invalid_response`.
   */
  redirectUri?: string | URL | null;
  /**
   * The `method` `startAuthorization` returned. With `'OPERATOR_TOKEN'`, an
   * `invalid_request` is reported as `operator_token_not_accepted`.
   */
  method?: AuthMethodName | null;
}

/**
 * Reads the redirect on the bank's callback page.
 *
 * @throws {AuthorizationError} for an OAuth error, a missing code, a foreign
 *   state (`invalid_state`, on an error callback too), a foreign or missing
 *   issuer (`invalid_issuer`), a callback not at `redirectUri`
 *   (`invalid_response`) or a refused device token (`operator_token_not_accepted`)
 * @throws {TypeError} when `requireIssuer` is set without `expectedIssuer`, or
 *   `redirectUri` is not an absolute URL
 */
export declare function parseAuthorizationCallback(
  callbackUrl: string,
  expectedState: string,
  options?: AuthorizationCallbackOptions,
): { code: string; state: string };

/** The refusal of a gateway that no longer takes the device-carried operator token. */
export declare const OPERATOR_TOKEN_NOT_ACCEPTED: 'operator_token_not_accepted';

/**
 * Removes `code`, `state`, `iss`, `error`, `error_description` and `error_uri`
 * from the address bar and the current history entry (`history.replaceState`)
 * once the page has read the callback. Other parameters and the fragment stay.
 *
 * @returns the path, query and fragment left in the address bar
 * @throws {TypeError} when there is no location or no `history.replaceState`
 */
export declare function clearCallbackFromHistory(options?: {
  location?: { href: string };
  history?: { state: unknown; replaceState(state: unknown, unused: string, url: string): void };
}): string;

/** One request of the Digital Credentials API: `protocol` a string, `data` an object. */
export interface DigitalCredentialRequest {
  protocol: string;
  data: object;
}

/**
 * Asks the OS for a SIM-based credential through the Digital Credentials API.
 * The browser's own rejections (`NotAllowedError`, `AbortError`, `TypeError`)
 * pass through unchanged; each is a fallback.
 *
 * @throws {TypeError} when `requests` is not a non-empty array of {protocol, data}
 * @throws {SimCredentialUnsupportedError} when the browser has no such route,
 *   allows none of the protocols, or answers with something that is not a
 *   credential in a protocol that was asked for
 */
export declare function requestSimCredential(options: {
  requests: DigitalCredentialRequest[];
  signal?: AbortSignal;
  credentials?: { get(options: unknown): Promise<unknown> };
  globals?: object;
}): Promise<{ protocol: string; data: object }>;
