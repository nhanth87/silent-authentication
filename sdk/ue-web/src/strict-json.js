/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * A JSON reader that refuses what JSON.parse resolves silently. ES2020, zero deps.
 * R&D only — never production.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

/**
 * Why not `JSON.parse` alone. It accepts an object that names a member twice
 * and keeps the last one, so `{"devicePhoneNumberVerified":false,
 * "devicePhoneNumberVerified":true}` reads as an approval, and two parties that
 * read the same text can disagree about what it says. This reader gives one
 * answer or none. It refuses:
 *
 * - a member name repeated inside one object;
 * - anything before or after the one value;
 * - more than `maxChars` characters or `maxDepth` levels of nesting;
 * - input that is not a string.
 *
 * Same limits and the same rules as the Android SDK's reader
 * (`sdk/ue-android/.../JsonTree.java`). String and number tokens are handed to
 * `JSON.parse` one at a time, so their escapes and their syntax are the
 * platform's, not a second implementation.
 *
 * Objects come back as ordinary objects whose members are own properties, also
 * for a member named `__proto__`.
 */

/** The most characters read. Answers handled here are a few kilobytes. */
export const MAX_JSON_CHARS = 256 * 1024;
/** The deepest nesting read. */
export const MAX_JSON_DEPTH = 32;

/** The text is not one well-formed, unambiguous JSON value within the limits. */
export class StrictJsonError extends Error {
  /** @param {string} rule which rule was broken; never a part of the input */
  constructor(rule) {
    super(`unreadable JSON: ${rule}`);
    this.name = 'StrictJsonError';
    this.code = 'JSON_REFUSED';
  }
}

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

/**
 * @param {string} text
 * @param {{maxChars?: number, maxDepth?: number}} [limits]
 * @returns {unknown} the value
 * @throws {StrictJsonError} naming the rule broken, never echoing the text
 */
export function parseStrictJson(text, { maxChars = MAX_JSON_CHARS, maxDepth = MAX_JSON_DEPTH } = {}) {
  if (typeof text !== 'string') throw new StrictJsonError('not a string');
  if (text.length > maxChars) throw new StrictJsonError('too long');
  let i = 0;

  const refuse = (rule) => {
    throw new StrictJsonError(rule);
  };
  const skip = () => {
    while (i < text.length) {
      const c = text.charCodeAt(i);
      if (c !== 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) break;
      i += 1;
    }
  };
  const string = () => {
    const start = i;
    i += 1;
    while (i < text.length) {
      const c = text[i];
      if (c === '\\') {
        i += 2;
      } else if (c === '"') {
        i += 1;
        try {
          return JSON.parse(text.slice(start, i));
        } catch {
          return refuse('malformed string');
        }
      } else {
        i += 1;
      }
    }
    return refuse('unterminated string');
  };
  const literal = (word, value) => {
    if (!text.startsWith(word, i)) refuse('unexpected token');
    i += word.length;
    return value;
  };
  const value = (depth) => {
    if (depth > maxDepth) refuse('nested too deep');
    skip();
    if (i >= text.length) refuse('cut off');
    const c = text[i];
    if (c === '{') {
      i += 1;
      const out = {};
      const seen = new Set();
      skip();
      if (text[i] === '}') {
        i += 1;
        return out;
      }
      for (;;) {
        skip();
        if (text[i] !== '"') refuse(i >= text.length ? 'cut off' : 'member name expected');
        const name = string();
        if (seen.has(name)) refuse('member repeated');
        seen.add(name);
        skip();
        if (text[i] !== ':') refuse(i >= text.length ? 'cut off' : 'colon expected');
        i += 1;
        const member = value(depth + 1);
        // defineProperty: a member named __proto__ becomes data, not a prototype.
        Object.defineProperty(out, name, {
          value: member, enumerable: true, writable: true, configurable: true,
        });
        skip();
        if (text[i] === ',') {
          i += 1;
        } else if (text[i] === '}') {
          i += 1;
          return out;
        } else {
          refuse(i >= text.length ? 'cut off' : 'comma or closing brace expected');
        }
      }
    }
    if (c === '[') {
      i += 1;
      const out = [];
      skip();
      if (text[i] === ']') {
        i += 1;
        return out;
      }
      for (;;) {
        out.push(value(depth + 1));
        skip();
        if (text[i] === ',') {
          i += 1;
        } else if (text[i] === ']') {
          i += 1;
          return out;
        } else {
          refuse(i >= text.length ? 'cut off' : 'comma or closing bracket expected');
        }
      }
    }
    if (c === '"') return string();
    if (c === 't') return literal('true', true);
    if (c === 'f') return literal('false', false);
    if (c === 'n') return literal('null', null);
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(text);
    if (!m) return refuse('unexpected token');
    i += m[0].length;
    return Number(m[0]);
  };

  const result = value(0);
  skip();
  if (i !== text.length) refuse('text after the value');
  return result;
}

/** True for a JSON object: not null, not an array. */
export function isJsonObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Own property or undefined: never a value inherited from Object.prototype. */
export function own(object, name) {
  return isJsonObject(object) && Object.prototype.hasOwnProperty.call(object, name)
    ? object[name]
    : undefined;
}
