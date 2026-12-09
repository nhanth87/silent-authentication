/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Type declarations for the text rules shared by the modules (internal).
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

/** What the SDK accepts as an error code: 1 to 64 of letters, digits, `_`, `.`, `-`. */
export declare const ERROR_CODE: RegExp;

/** True for a string that is a code. */
export declare function isCode(value: unknown): value is string;

/** The longest description kept. */
export declare const MAX_DESCRIPTION_CHARS: number;

/** At most 256 printable ASCII characters, or null when nothing is left. */
export declare function cleanDescription(text: unknown): string | null;

/** String equality whose duration does not depend on where the strings differ. */
export declare function constantTimeEquals(a: unknown, b: unknown): boolean;

/** Longest initiator text: 64 characters (code points). */
export declare const MAX_INITIATOR_CHARS: number;

/**
 * True for 1 to 64 code points with no control, lone-surrogate, line-separator
 * or bidirectional-formatting character and no `<` or `>`.
 */
export declare function isDisplayableText(value: unknown): value is string;

/** True for a string with something other than whitespace in it. */
export declare function nonBlank(s: unknown): s is string;
