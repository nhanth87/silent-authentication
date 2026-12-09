/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import type { AccessTech } from './session-tuple.js';
import { QrState } from './qr-session-state.js';

/**
 * Lifecycle of a desktop → phone QR hand-off, as the server reports it: both
 * the object of names (`QrState.RESOLVED`) and the type of its values.
 */
export { QrState };

/** The most bytes read of one answer; a longer answer is no verdict. */
export declare const MAX_BODY_BYTES: number;

/** Shortest pause between two polls: 250 ms, whatever `intervalMs` says. */
export declare const MIN_POLL_INTERVAL_MS: number;

/** Longest pause of the back-off on 429 / 503 without a usable Retry-After. */
export declare const MAX_BACKOFF_MS: number;

/**
 * The desktop request as the bank describes it; the phone shows it before it
 * claims. Each member 1 to 64 characters, no control character, no `<` `>`.
 */
export interface QrInitiator {
  /** E.g. "Chrome on Windows". */
  device?: string | null;
  /** E.g. "Addis Ababa". */
  location?: string | null;
}

export interface QrCreateOptions {
  /** Filled from the desktop request, never from user input. */
  initiator?: QrInitiator | null;
}

export interface QrStatusOptions {
  /** Cancels the request; an aborted signal rejects before anything is sent. */
  signal?: AbortSignal | null;
}

/** What the bank renders after opening the hand-off. */
export interface QrCreateResponse {
  /** Opaque id; the phone sends it back on claim. */
  sessionId: string;
  /**
   * The exact string to encode as a QR image: always
   * `silentauth://qr-session/<sessionId>`.
   */
  qrPayload: string;
  /** Remaining budget in whole seconds, or -1 when the server did not say. */
  expiresInSeconds: number;
  /**
   * Two decimal digits the desktop shows next to the QR image (never inside
   * it) for the user to type on the phone; null when the gateway sends none.
   */
  bindingCode: string | null;
}

/**
 * The verdict of one hand-off.
 *
 * `devicePhoneNumberVerified` is `null` while pending — deliberately distinct
 * from `false`, so a bank cannot mistake "not answered yet" for "answered no".
 */
export interface QrStatus {
  /** The id the server echoed, when it is the one asked for; else null. */
  sessionId: string | null;
  state: QrState;
  devicePhoneNumberVerified: boolean | null;
  /** A code from the server, or null when what it sent is not a code. */
  fallbackReason: string | null;
  /** A code from the server, or null when what it sent is not a code. */
  decision: string | null;
  expiresInSeconds: number;
  /** True only for a JSON `true` on a `RESOLVED` session in a 2xx answer. */
  approved: boolean;
  /** HTTP status of the answer; anything but 2xx is no verdict. */
  httpStatus: number;
  /** Delay-seconds Retry-After of a 429 or 503, else null. */
  retryAfterSeconds: number | null;
}

export interface QrSessionClientOptions {
  /** SAS base URL, e.g. `https://api.operator.com`. */
  baseUrl: string;
  /** Single-use NV bearer authenticating the bank session. */
  authorization: string;
  /** Sent as `X-Api-Key` when non-blank. Not for a page: see the class note. */
  apiKey?: string | null;
  /** E.164 to prove; omit for the discovery variant. */
  phoneNumber?: string | null;
  /** Limit for one request, headers and body together, in ms; default 3000. */
  timeoutMs?: number;
  /** Transport-failure hook. */
  onError?: ((error: unknown) => void) | null;
  /** Accept an `http:` baseUrl - lab only, never in a release build. */
  allowInsecureHttp?: boolean;
  /** Monotonic milliseconds for the poll deadline; default `performance.now()`. */
  clock?: () => number;
}

export interface PollOptions {
  /** Delay between polls in ms, default 1500; a finite number, 0 or more. */
  intervalMs?: number;
  /** Give up after this long in ms, default 120000; a finite number above 0. */
  deadlineMs?: number;
  /** Progress hook, called with every status. */
  onTick?: ((status: QrStatus) => void) | null;
  /** Ends the poll, also during a pause, with the signal's reason. */
  signal?: AbortSignal | null;
}

/** One answer: the HTTP status and the flat JSON object, or null when unusable. */
export interface QrAnswer {
  httpStatus: number;
  object: Record<string, string | number | boolean | null> | null;
  /** The raw Retry-After header, or null. */
  retryAfter: string | null;
}

/**
 * Desktop half of the CAMARA NV v2 QR hand-off.
 *
 * A browser cannot claim a session — it has no SIM and cannot bind a socket to
 * a radio. This class therefore only opens the session and reports the phone's
 * verdict.
 *
 * It sends an access token and the tenant key. Run it on the bank's server, or
 * behind an endpoint of the bank that adds them: a key written into a page is
 * a published key.
 *
 * @throws {TypeError} for a missing baseUrl or authorization, a baseUrl the
 *         transport rules refuse (not https, or with userinfo, a query or a
 *         fragment), a timeout that is not a positive number, or a clock that
 *         is not a function
 */
export declare class QrSessionClient {
  constructor(options: QrSessionClientOptions);

  /**
   * Opens the hand-off.
   *
   * @throws {TypeError} for an initiator outside the rules - before any request
   * @throws {Error} when the answer is not 2xx, is unreadable, or carries no
   *         usable session id, QR payload or binding code; the transport error
   *         otherwise
   */
  create(options?: QrCreateOptions): Promise<QrCreateResponse>;

  /**
   * Reads the verdict once.
   *
   * @throws {TypeError} when `sessionId` is not a session id (before any request)
   * @throws {Error} the transport failure: no connection, a redirect, no
   *         answer headers within the time limit, or the caller's abort
   */
  status(sessionId: string, options?: QrStatusOptions): Promise<QrStatus>;

  /**
   * Polls until resolved, expired, refused with a 4xx other than 408 / 429, or
   * the deadline passes. The deadline is read from a monotonic clock. Pauses
   * are at least 250 ms; after a 429 / 503 they honour Retry-After or back off.
   *
   * @throws {TypeError} for a limit that is not a finite number in range, or a
   *         bad session id - before any request
   * @throws {Error} the transport failure of the poll that met it, or the
   *         caller's abort
   */
  poll(sessionId: string, options?: PollOptions): Promise<QrStatus>;

  /** Request headers: the bearer always, X-Api-Key only when configured. */
  headers(): Record<string, string>;

  /**
   * One request; a redirect is a transport failure.
   *
   * @throws {Error} the transport failure, after `onError` has seen it
   */
  answer(method: string, path: string, body: unknown, signal?: AbortSignal | null): Promise<QrAnswer>;

  /**
   * The flat fields of a usable answer as strings, `{}` otherwise.
   *
   * @throws {Error} the transport failure, after `onError` has seen it
   */
  exchange(method: string, path: string, body: unknown): Promise<Record<string, string | null>>;
}

/**
 * Extracts the session id from a scanned/rendered QR payload.
 *
 * @throws {TypeError} when the payload is not a session reference
 */
export declare function parsePayload(scanned: string | null | undefined): string;

/** True when the value is a well-formed UUID. */
export declare function isSessionId(value: unknown): value is string;

/** Flat scalar fields of a JSON object as strings; `{}` when unreadable, nested or ambiguous. */
export declare function parseFlat(payload: string): Record<string, string | null>;

/** Trims one trailing slash from a base URL. */
export declare function trimTrailingSlash(baseUrl: string): string;

/**
 * Re-exported for callers that classify the bearer before opening a session.
 * Kept although it names a value of another module as a type (Web audit P14):
 * removing a declaration is not an additive change.
 */
export type { AccessTech };
