/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Type declarations for the session-tuple poster.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

export interface SessionTupleClientOptions {
    /** SAS base URL; a single trailing slash is trimmed. */
    baseUrl: string;
    /**
     * Sent as X-Api-Key only when non-blank. A key written into a page is
     * readable by everyone who loads the page.
     */
    apiKey?: string | null;
    /** Invoked on transport failure/timeout before the promise rejects. */
    onError?: ((error: unknown) => void) | null;
    /** Overall timeout in ms (default 3000); a positive finite number. */
    timeoutMs?: number;
    /**
     * Refuse to send at all unless the browser can confirm a cellular bearer.
     * Default false (lab). A page cannot pin traffic to the radio, so this can
     * only fail closed — never force 4G/5G.
     */
    requireCellular?: boolean;
    /** Navigator probe override, mainly for tests. */
    navigator?: Navigator | undefined;
    /** Accept an `http:` baseUrl - lab only, never in a release build. */
    allowInsecureHttp?: boolean;
}

export interface SessionTupleSendOptions {
    /** Optional app-supplied MSISDN; omitted from the body when absent. */
    msisdn?: string | null;
    /** Cancels the request; an aborted signal rejects before anything is sent. */
    signal?: AbortSignal | null;
}

/**
 * The base URL without one trailing slash, when it is absolute `https` (or
 * `http` with the lab switch) with a host and no userinfo, query or fragment.
 *
 * @throws {TypeError} for anything else
 */
export declare function checkedBaseUrl(baseUrl: string, allowInsecureHttp?: boolean): string;

/** Throws the signal's reason when it is already aborted. */
export declare function throwIfAborted(signal: AbortSignal | null | undefined): void;

/** A signal aborted by a timeout or by `signal`; call `release` when done. */
export declare function linkedSignal(signal: AbortSignal | null | undefined, timeoutMs: number): {
    signal: AbortSignal;
    release: () => void;
};

export interface SessionTupleSendResult {
    status: number;
}

/** Access technologies the SAS understands (mirrors et.restlink.sas.model.AccessTech). */
export declare const AccessTech: {
    readonly GS_2G3G: 'GS_2G3G';
    readonly LTE: 'LTE';
    readonly NR: 'NR';
    readonly WIFI: 'WIFI';
    readonly FIXED: 'FIXED';
    readonly UNKNOWN: 'UNKNOWN';
};

export type AccessTechName = (typeof AccessTech)[keyof typeof AccessTech];

/** True only for a cellular 2G/3G/4G/5G bearer. */
export declare function isCellular(accessTech: string): boolean;

/**
 * Best-effort bearer label from navigator.connection: an observation by the
 * page, never a control and never evidence. UNKNOWN wherever the browser does
 * not report a connection type (Safari, Firefox, desktop Chrome). LTE and
 * GS_2G3G are told apart by a throughput estimate, not by the radio.
 */
export declare function detectAccessTech(nav?: Navigator | undefined): AccessTechName;

/** Thrown by send() when requireCellular is set and no cellular bearer is visible. */
export declare class CellularUnavailableError extends Error {
    constructor(observed: string);
    readonly name: 'CellularUnavailableError';
    readonly code: 'CELLULAR_UNAVAILABLE';
    readonly observed: AccessTechName;
}

export declare function trimTrailingSlash(baseUrl: string): string;

export declare function sessionTupleBody(snapshot: {
    srcIp?: string | null;
    srcPort?: number | null;
    ts: number;
    msisdn?: string | null;
    imsi?: string | null;
    accessTech?: string | null;
}): Record<string, unknown>;

export declare class SessionTupleClient {
    /**
     * @throws {TypeError} for a missing baseUrl, one the transport rules refuse
     *         (not https, or with userinfo, a query or a fragment), or an
     *         unusable timeout
     */
    constructor(options: SessionTupleClientOptions);
    /** Bearer observed right now (never cached). */
    accessTech(): AccessTechName;
    /**
     * Only the status is used: the answer body is released unread, and a
     * redirect is a transport failure.
     *
     * @throws {CellularUnavailableError} when requireCellular is set and the
     *         browser is not on a cellular bearer — before any request is sent
     * @throws {Error} the transport failure (no connection, a redirect, the
     *         time limit, the caller's abort), after onError has seen it
     */
    send(options?: SessionTupleSendOptions): Promise<SessionTupleSendResult>;
    /** Content-Type always; X-Api-Key only when configured. */
    headers(): Record<string, string>;
}
