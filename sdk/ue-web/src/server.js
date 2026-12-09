/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Entry point `./server`: the clients that carry an access token or a tenant
 * key. ES2020, zero deps. R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

/*
 * Import these from `@restlink/ue-sdk-web/server` in the bank's server code
 * (Node 18+). A page bundle that imports only the page entry points
 * (`./number-verification`, `./hand-off`, `./digital-credential`) cannot pull
 * them in by accident: `QrSessionClient.create` sends the NV access token and
 * the tenant key, and `SessionTupleClient` with `apiKey` sends the key, and a
 * key written into a page is a published key.
 *
 * The old entry points (`.` and `./qr-session`) keep exporting the same classes.
 */

export { QrSessionClient, QrState, MIN_POLL_INTERVAL_MS, MAX_BACKOFF_MS } from './qr-session.js';
export { SessionTupleClient, AccessTech } from './session-tuple.js';
