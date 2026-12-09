/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * What text from the other side may reach a message or a page. ES2020, zero deps.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

/**
 * What the SDK accepts as an error *code*: a short token. Every code registered
 * for the authorization endpoint fits it (RFC 6749 §4.1.2.1 lists them); a
 * sentence does not, and a sentence may name the subscriber. Same rule as the
 * Android SDK (`AuthorizeUrl.ERROR_CODE`).
 */
export const ERROR_CODE = /^[A-Za-z0-9_.-]{1,64}$/;

/** True for a string that is a code. */
export function isCode(value) {
  return typeof value === 'string' && ERROR_CODE.test(value);
}

/**
 * The longest description kept. The text is for a developer reading one
 * answer, not a payload: anyone can type a callback URL of any length.
 */
export const MAX_DESCRIPTION_CHARS = 256;

/**
 * Keeps the printable ASCII that RFC 6749 §4.1.2.1 allows in
 * `error_description` (%x20-21 / %x23-5B / %x5D-7E) and drops the rest, so a
 * description cannot start a new log line or carry terminal escapes. The
 * result may still contain `<` and `>`: render it as text, never as markup.
 *
 * @returns {string|null} at most 256 characters, or null when nothing is left
 */
export function cleanDescription(text) {
  if (typeof text !== 'string') return null;
  const kept = text.replace(/[^\x20\x21\x23-\x5B\x5D-\x7E]/g, '').slice(0, MAX_DESCRIPTION_CHARS);
  return kept === '' ? null : kept;
}

/** String equality whose duration does not depend on where the strings differ. */
export function constantTimeEquals(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/** Longest initiator text: the gateway's own limit (1..64 characters). */
export const MAX_INITIATOR_CHARS = 64;

/**
 * Control characters (Cc), lone surrogates (Cs), line and paragraph
 * separators, the bidirectional formatting characters (ALM, LRM, RLM, the
 * embeddings, overrides and isolates: they can make a text read as something
 * else) and `<` `>`.
 */
const NOT_DISPLAYABLE = /[\p{Cc}\p{Cs}\u2028\u2029\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069<>]/u;

/**
 * True for text a person may be shown as the description of a sign-in: 1 to
 * 64 code points, none of them in `NOT_DISPLAYABLE`. The gateway refuses
 * control characters and angle brackets in the QR `initiator` (contract C3);
 * this is the same rule plus what could reorder or break the line. Same rule
 * as the Android and iOS SDKs.
 */
export function isDisplayableText(value) {
  if (typeof value !== 'string') return false;
  const count = Array.from(value).length;
  return count >= 1 && count <= MAX_INITIATOR_CHARS && !NOT_DISPLAYABLE.test(value);
}

/** True for a string with something other than whitespace in it. */
export function nonBlank(s) {
  return typeof s === 'string' && s.trim() !== '';
}
