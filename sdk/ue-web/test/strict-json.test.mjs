/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Tests: the JSON reader that gives one answer or none.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  MAX_JSON_CHARS, MAX_JSON_DEPTH, StrictJsonError, isJsonObject, own, parseStrictJson,
} from '../src/strict-json.js';

const refused = (text, limits) => {
  try {
    parseStrictJson(text, limits);
  } catch (e) {
    assert.ok(e instanceof StrictJsonError, `a StrictJsonError, got ${e && e.name}: ${e && e.message}`);
    return e.message;
  }
  throw new Error('expected a refusal');
};

test('reads what JSON.parse reads, for well-formed text', () => {
  const samples = [
    '{}', '[]', ' { "a" : 1 , "b" : [ true , false , null ] } ', '"x\\n\\u00e9\\"y"',
    '-0.5e+3', '0', '[[[{"k":{"deep":[1,2,{"z":"\\\\"}]}}]]]', '{"":""}', '\t\n\r {"a":"b"}\n',
  ];
  for (const s of samples) {
    assert.deepEqual(parseStrictJson(s), JSON.parse(s), s);
  }
});

test('a repeated member is refused, at any level', () => {
  assert.match(refused('{"devicePhoneNumberVerified":false,"devicePhoneNumberVerified":true}'), /repeated/);
  assert.match(refused('{"a":{"b":1,"b":2}}'), /repeated/);
  assert.match(refused('[{"a":1,"\\u0061":2}]'), /repeated/, 'an escaped name is the same name');
  assert.deepEqual(parseStrictJson('[{"a":1},{"a":2}]'), [{ a: 1 }, { a: 2 }]);
});

test('truncated, trailing or malformed text is refused', () => {
  for (const s of ['', '   ', '{', '{"a"', '{"a":', '{"a":1', '{"a":1,', '[1,', '"abc', '{"a":1}x',
    '{"a":1}{"b":2}', '{a:1}', "{'a':1}", '[1,]', '{"a":1,}', '01', '1.', '.5', '+1', 'tru', 'NaN',
    'undefined', '{"a":"\\x"}', '{"a":"line\nbreak"}', '[1 2]', '{"a" 1}']) {
    refused(s);
    assert.throws(() => JSON.parse(s), SyntaxError, `JSON.parse refuses it too: ${s}`);
  }
});

test('size and depth limits', () => {
  assert.equal(MAX_JSON_CHARS, 256 * 1024);
  assert.equal(MAX_JSON_DEPTH, 32);
  assert.match(refused(`"${'a'.repeat(MAX_JSON_CHARS)}"`), /too long/);
  assert.match(refused(`${'['.repeat(40)}${']'.repeat(40)}`), /too deep/);
  parseStrictJson(`${'['.repeat(32)}${']'.repeat(32)}`);
  assert.match(refused('[[1]]', { maxDepth: 1 }), /too deep/);
  assert.match(refused('[1,2,3]', { maxChars: 3 }), /too long/);
});

test('input that is not a string is refused, and the text never reaches the message', () => {
  assert.match(refused(undefined), /not a string/);
  assert.match(refused({ a: 1 }), /not a string/);
  const msg = refused('{"token":"secret-value" "x"}');
  assert.ok(!msg.includes('secret-value'));
});

test('__proto__ is data, and own() never reads the prototype', () => {
  const v = parseStrictJson('{"__proto__":{"approved":true},"a":1}');
  assert.equal(Object.getPrototypeOf(v), Object.prototype);
  assert.equal(v.approved, undefined);
  assert.equal({}.approved, undefined, 'nothing leaked onto Object.prototype');
  assert.deepEqual(own(v, '__proto__'), { approved: true });
  assert.equal(own({}, 'toString'), undefined);
  assert.equal(own(null, 'a'), undefined);
  assert.equal(isJsonObject([]), false);
  assert.equal(isJsonObject(null), false);
  assert.equal(isJsonObject({}), true);
});
