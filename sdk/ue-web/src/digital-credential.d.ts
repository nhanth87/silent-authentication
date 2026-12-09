/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Type declarations for the Digital Credentials helpers (SIM-based path).
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

/** Protocol identifier of a Digital Credentials API request for phone number verification. */
export declare const DIGITAL_CREDENTIAL_PROTOCOL: 'openid4vp-v1-unsigned';
/** The only credential format of the TS.43 operator token. */
export declare const CREDENTIAL_FORMAT: 'dc-authorization+sd-jwt';
/** SDK-side code: the Aggregator's answer cannot be used. */
export declare const INVALID_CREDENTIAL_REQUEST: 'invalid_credential_request';
/** SDK-side code: the OS answer cannot be used. */
export declare const INVALID_RESPONSE: 'invalid_response';

/**
 * The SIM-based path cannot go on. A fallback signal: take the OTP / passkey
 * path. The message carries a code and a rule name, never a token.
 */
export declare class DigitalCredentialError extends Error {
  constructor(error: string, rule?: string | null, description?: string | null);
  readonly name: 'DigitalCredentialError';
  readonly code: 'DIGITAL_CREDENTIAL_REFUSED';
  /**
   * `invalid_credential_request` or `invalid_response` (SDK-side), or the code
   * the OS reported (`invalid_request`, `server_error`).
   */
  readonly error: string;
  /** The other side's text, at most 256 printable characters; non-enumerable. */
  readonly description: string | null;
}

/** What `digitalCredentialRequest` returns. Frozen. */
export interface DigitalCredentialRequestResult {
  /** True when there is a request to hand to the OS. */
  readonly eligible: boolean;
  /** For `requestSimCredential({ requests })`; null for a fallback. */
  readonly requests: Array<{ protocol: string; data: object }> | null;
  /** The credential `id` the Aggregator chose: the key of the SD-JWT in the answer. */
  readonly aggregatorId: string | null;
  /** The requested credential types. */
  readonly vctValues: string[];
  /** `dc_api` (answer in the clear) or `dc_api.jwt` (encrypted answer); null for a fallback. */
  readonly responseMode: 'dc_api' | 'dc_api.jwt' | null;
  /** The Aggregator's error code for a fallback, e.g. `carrier_not_supported`. */
  readonly error: string | null;
  /** The Aggregator's `error_description`; non-enumerable. Do not log or show it. */
  readonly errorDescription: string | null;
  /** The alternatives the Aggregator named, e.g. `sms_otp`, `totp`. */
  readonly fallbackOptions: string[];
  /** Ids and codes only: what a log line gets. */
  toJSON(): object;
}

/**
 * Turns the Aggregator's answer (a credential object, an OpenID4VP request or
 * a complete envelope; JSON text or an object) into the `requests` for the
 * Digital Credentials API, or into the Aggregator's fallback.
 *
 * @throws {DigitalCredentialError} `invalid_credential_request`: the answer is
 *   neither a credential request nor a fallback — fall back, show nothing
 */
export declare function digitalCredentialRequest(
  aggregatorAnswer: string | object,
  options?: { nonce?: string | null },
): DigitalCredentialRequestResult;

/**
 * The SD-JWT at `data.vp_token[aggregatorId][0]`, exactly as received. For the
 * backend only: never parse it, store it or log it.
 *
 * @throws {DigitalCredentialError} `invalid_response` when the shape is not
 *   exact, or the OS error code; the message carries no token
 */
export declare function simCredentialToken(credential: string | object, aggregatorId: string): string;
