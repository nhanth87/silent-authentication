/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Type declarations for the strict JSON reader (internal).
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

/** The most characters read. */
export declare const MAX_JSON_CHARS: number;
/** The deepest nesting read. */
export declare const MAX_JSON_DEPTH: number;

/** The text is not one well-formed, unambiguous JSON value within the limits. */
export declare class StrictJsonError extends Error {
  constructor(rule: string);
  readonly name: 'StrictJsonError';
  readonly code: 'JSON_REFUSED';
}

/**
 * Reads one JSON value; refuses a repeated member name, text around the value,
 * and input beyond the limits.
 *
 * @throws {StrictJsonError} naming the rule broken, never echoing the text
 */
export declare function parseStrictJson(
  text: string,
  limits?: { maxChars?: number; maxDepth?: number },
): unknown;

/** True for a JSON object: not null, not an array. */
export declare function isJsonObject(v: unknown): v is Record<string, unknown>;

/** Own property or undefined: never a value inherited from Object.prototype. */
export declare function own(object: unknown, name: string): unknown;
