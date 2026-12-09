/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Type declarations for the `./server` entry point.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

/**
 * The clients that carry an access token or a tenant key, for the bank's
 * server. The old entry points keep exporting the same classes.
 */
export { QrSessionClient, QrState, MIN_POLL_INTERVAL_MS, MAX_BACKOFF_MS } from './qr-session.js';
export type {
  QrCreateOptions, QrCreateResponse, QrInitiator, QrStatus, QrStatusOptions, QrSessionClientOptions, PollOptions,
} from './qr-session.js';
export { SessionTupleClient, AccessTech } from './session-tuple.js';
export type { SessionTupleClientOptions, SessionTupleSendOptions, SessionTupleSendResult } from './session-tuple.js';
