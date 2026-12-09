/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Type declarations for the hand-off lifecycle states.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

/**
 * Lifecycle of a desktop → phone QR hand-off, as the server reports it.
 *
 * `UNKNOWN` exists because a bank must have a value to render when the answer
 * could not be read: an unreadable response is not `PENDING`, and certainly
 * never `RESOLVED`.
 */
export declare const QrState: Readonly<{
  PENDING: 'PENDING';
  RESOLVED: 'RESOLVED';
  EXPIRED: 'EXPIRED';
  UNKNOWN: 'UNKNOWN';
}>;

export type QrState = (typeof QrState)[keyof typeof QrState];
