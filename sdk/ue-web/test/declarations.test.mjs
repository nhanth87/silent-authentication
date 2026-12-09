/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Tests: every .js module has a hand-written .d.ts that says the same thing —
 * the same exports, of the same kind, with the same parameters, the same
 * optional parameters and the same documented error classes.
 *
 * There is no build step and no TypeScript compiler here, so this reads the
 * declaration text. It is deliberately strict about form: one declaration per
 * export, `@throws {Class}` tags on both sides.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const SRC = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src');
const PACKAGE = JSON.parse(readFileSync(path.join(SRC, '..', 'package.json'), 'utf8'));
const MODULES = readdirSync(SRC).filter((f) => f.endsWith('.js')).sort();

/**
 * Parameters the JavaScript defaults (`= {}`) only so that a missing argument
 * is reported as a rule broken, not as a destructuring crash. The types
 * require them. Listed here so the difference is a decision, not an accident.
 */
const REQUIRED_IN_TYPES_ONLY = new Set([
  'hand-off.js handOffLink #2',
  'hand-off.js presentHandOff #1',
  'hand-off.js appClipBannerTag #1',
  'number-verification.js requestSimCredential #1',
]);

// ------------------------------------------------------------------ text helpers

/** Splits at top-level commas; brackets, braces, angle brackets and quotes nest. */
function splitTopLevel(text) {
  const parts = [];
  let depth = 0;
  let quote = null;
  let current = '';
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (quote) {
      current += c;
      if (c === '\\') {
        current += text[i + 1];
        i += 1;
      } else if (c === quote) {
        quote = null;
      }
    } else if (c === '\'' || c === '"' || c === '`') {
      quote = c;
      current += c;
    } else if (c === '(' || c === '{' || c === '[' || c === '<') {
      depth += 1;
      current += c;
    } else if (c === ')' || c === '}' || c === ']' || (c === '>' && text[i - 1] !== '=')) {
      depth -= 1;
      current += c;
    } else if (c === ',' && depth === 0) {
      parts.push(current);
      current = '';
    } else {
      current += c;
    }
  }
  if (current.trim() !== '') parts.push(current);
  return parts.map((p) => p.trim()).filter((p) => p !== '');
}

/** The text between the parenthesis at `open` and its match. */
function parenthesised(text, open) {
  let depth = 0;
  let quote = null;
  for (let i = open; i < text.length; i += 1) {
    const c = text[i];
    if (quote) {
      if (c === '\\') i += 1;
      else if (c === quote) quote = null;
    } else if (c === '\'' || c === '"' || c === '`') {
      quote = c;
    } else if (c === '(') {
      depth += 1;
    } else if (c === ')') {
      depth -= 1;
      if (depth === 0) return text.slice(open + 1, i);
    }
  }
  throw new Error('unbalanced parentheses');
}

/** Index of the first top-level `needle` in `text`, or -1. */
function topLevelIndex(text, needle) {
  let depth = 0;
  let quote = null;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (quote) {
      if (c === '\\') i += 1;
      else if (c === quote) quote = null;
    } else if (c === '\'' || c === '"' || c === '`') quote = c;
    else if (c === '(' || c === '{' || c === '[' || c === '<') depth += 1;
    else if (c === ')' || c === '}' || c === ']' || (c === '>' && text[i - 1] !== '=')) depth -= 1;
    else if (depth === 0 && text.startsWith(needle, i)) return i;
  }
  return -1;
}

/** true = optional, per parameter, of a JavaScript function. */
function jsOptionality(fn, what) {
  const source = Function.prototype.toString.call(fn);
  let open;
  if (what === 'constructor') {
    const at = source.search(/\bconstructor\s*\(/);
    if (at < 0) return [];
    open = source.indexOf('(', at);
  } else {
    open = source.indexOf('(');
  }
  return splitTopLevel(parenthesised(source, open))
    .map((p) => p.startsWith('...') || topLevelIndex(p, '=') >= 0);
}

/** true = optional, per parameter, of a declared signature `(a: T, b?: U)`. */
function dtsOptionality(parameters) {
  return splitTopLevel(parameters).map((p) => {
    if (p.startsWith('...')) return true;
    const colon = topLevelIndex(p, ':');
    return (colon < 0 ? p : p.slice(0, colon)).trim().endsWith('?');
  });
}

const throwsOf = (doc) => [...new Set([...(doc || '').matchAll(/@throws\s*\{([^}]+)\}/g)]
  .flatMap((m) => m[1].split('|').map((s) => s.trim())))].sort();

/** The JSDoc block that ends right before `index`, or ''. */
function docBefore(text, index) {
  const head = text.slice(0, index);
  const m = head.match(/\/\*\*(?:(?!\*\/)[\s\S])*\*\/\s*$/);
  return m ? m[0] : '';
}

/** The `{ ... }` body starting at the first brace at or after `from`. */
function braceBody(text, from) {
  const open = text.indexOf('{', from);
  let depth = 0;
  for (let i = open; i < text.length; i += 1) {
    if (text[i] === '{') depth += 1;
    else if (text[i] === '}') {
      depth -= 1;
      if (depth === 0) return { body: text.slice(open + 1, i), start: open + 1 };
    }
  }
  throw new Error('unbalanced braces');
}

/** Blanks out comments, keeping every offset, so code is not found inside prose. */
function withoutComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (c) => c.replace(/[^\n]/g, ' '));
}

// ------------------------------------------------------------------ reading a .d.ts

function readDeclarations(file) {
  return parseDeclarations(readFileSync(file, 'utf8'), path.basename(file));
}

function parseDeclarations(text, label) {
  const code = withoutComments(text);
  const values = new Map();
  const types = new Set();
  for (const m of code.matchAll(/^export\s+(?:declare\s+)?(const|function|class)\s+([A-Za-z_$][\w$]*)/gm)) {
    const [, kind, name] = m;
    assert.ok(!values.has(name), `${label} declares ${name} twice (overloads are not used here)`);
    const entry = { kind, doc: docBefore(text, m.index) };
    if (kind === 'function') {
      entry.parameters = parenthesised(code, code.indexOf('(', m.index));
    }
    if (kind === 'class') {
      const { body, start } = braceBody(code, m.index);
      entry.methods = new Map();
      entry.getters = new Set();
      entry.constructorParameters = null;
      for (const member of body.matchAll(/^\s*(?:(?:readonly|static|get)\s+)*([A-Za-z_$][\w$]*)\s*(\(|\?:|:)/gm)) {
        const name2 = member[1];
        const at = start + member.index;
        if (member[2] !== '(') {
          entry.getters.add(name2);
        } else if (/\bget\s+[A-Za-z_$][\w$]*\s*\($/.test(member[0])) {
          entry.getters.add(name2);
        } else {
          const parameters = parenthesised(code, code.indexOf('(', at));
          const doc = docBefore(text, at + member[0].length - member[0].trimStart().length);
          if (name2 === 'constructor') {
            entry.constructorParameters = parameters;
            entry.constructorDoc = doc;
          } else {
            entry.methods.set(name2, { parameters, doc });
          }
        }
      }
    }
    values.set(name, entry);
  }
  for (const m of code.matchAll(/^export\s*\{([^}]*)\}/gm)) {
    for (const name of m[1].split(',').map((s) => s.trim().split(/\s+as\s+/).pop()).filter(Boolean)) {
      if (!values.has(name)) values.set(name, { kind: 'reexport', doc: '' });
    }
  }
  for (const m of code.matchAll(/^export\s+(?:declare\s+)?(?:interface|type)\s+([A-Za-z_$][\w$]*)/gm)) {
    types.add(m[1]);
  }
  return { values, types };
}

// ------------------------------------------------------------------ reading a .js

function jsDocs(file) {
  const text = readFileSync(file, 'utf8');
  const code = withoutComments(text);
  const docs = new Map();
  for (const m of code.matchAll(/^export\s+(?:async\s+)?(?:function|class|const)\s+([A-Za-z_$][\w$]*)/gm)) {
    docs.set(m[1], docBefore(text, m.index));
  }
  for (const m of code.matchAll(/^export\s+class\s+([A-Za-z_$][\w$]*)/gm)) {
    const { body, start } = braceBody(code, m.index);
    for (const member of body.matchAll(/^ {2}(?:async\s+|get\s+)?([A-Za-z_$][\w$]*)\s*\(/gm)) {
      const at = start + member.index + (member[0].length - member[0].trimStart().length);
      docs.set(`${m[1]}.${member[1]}`, docBefore(text, at));
    }
  }
  return docs;
}

/** Names exported without a declaration, and names declared without an export. */
function difference(runtime, values) {
  return {
    missing: Object.keys(runtime).filter((name) => !values.has(name)),
    phantom: [...values.keys()].filter((name) => !(name in runtime)),
  };
}

const kindOf = (value) => {
  if (typeof value !== 'function') return 'const';
  return /^class\b/.test(Function.prototype.toString.call(value)) ? 'class' : 'function';
};

function sameParameters(label, jsOptional, declared, moduleName, name) {
  const dts = dtsOptionality(declared);
  assert.equal(dts.length, jsOptional.length,
    `${label}: the declaration has ${dts.length} parameter(s), the code has ${jsOptional.length}`);
  jsOptional.forEach((optional, i) => {
    if (REQUIRED_IN_TYPES_ONLY.has(`${moduleName} ${name} #${i + 1}`)) {
      assert.equal(dts[i], false, `${label}: parameter ${i + 1} is listed as required in the types`);
      assert.equal(optional, true, `${label}: parameter ${i + 1} no longer needs its exception`);
      return;
    }
    assert.equal(dts[i], optional,
      `${label}: parameter ${i + 1} is ${optional ? 'optional' : 'required'} in the code `
      + `and ${dts[i] ? 'optional' : 'required'} in the declaration`);
  });
}

// ------------------------------------------------------------------ the tests

test('every module has a declaration file, and the package exports pair them', () => {
  for (const module of MODULES) {
    assert.ok(existsSync(path.join(SRC, module.replace(/\.js$/, '.d.ts'))), `${module} has no .d.ts`);
  }
  for (const [entry, target] of Object.entries(PACKAGE.exports)) {
    assert.equal(target.types, target.default.replace(/\.js$/, '.d.ts'), `${entry}: types and default differ`);
    assert.ok(existsSync(path.join(SRC, '..', target.default)), `${entry}: ${target.default} is missing`);
    assert.ok(existsSync(path.join(SRC, '..', target.types)), `${entry}: ${target.types} is missing`);
  }
  assert.equal(PACKAGE.types, PACKAGE.main.replace(/\.js$/, '.d.ts'));
});

for (const module of MODULES) {
  const jsFile = path.join(SRC, module);
  const dtsFile = jsFile.replace(/\.js$/, '.d.ts');

  test(`${module}: exports and declarations are the same set, of the same kind`, async (t) => {
    if (!existsSync(dtsFile)) {
      assert.fail(`${module} has no .d.ts`);
    }
    const runtime = await import(pathToFileURL(jsFile).href);
    const { values, types } = readDeclarations(dtsFile);
    const { missing, phantom } = difference(runtime, values);
    assert.deepEqual(missing, [], `exported by ${module} but not declared`);
    assert.deepEqual(phantom, [], `declared as a value but not exported by ${module}`);
    for (const [name, declared] of values) {
      if (declared.kind !== 'reexport') {
        assert.equal(declared.kind, kindOf(runtime[name]), `${module} ${name}: kind`);
      }
    }
    t.diagnostic(`${module}: ${values.size} value export(s) declared, ${types.size} type-only`);
  });

  test(`${module}: parameters, optional parameters and members match`, async () => {
    if (!existsSync(dtsFile)) {
      assert.fail(`${module} has no .d.ts`);
    }
    const runtime = await import(pathToFileURL(jsFile).href);
    const { values } = readDeclarations(dtsFile);
    for (const [name, declared] of values) {
      const value = runtime[name];
      if (declared.kind === 'function') {
        sameParameters(`${module} ${name}()`, jsOptionality(value), declared.parameters, module, name);
      }
      if (declared.kind === 'class') {
        const proto = value.prototype;
        const own = Object.getOwnPropertyNames(proto).filter((n) => n !== 'constructor' && !n.startsWith('_'));
        const methods = own.filter((n) => typeof Object.getOwnPropertyDescriptor(proto, n).value === 'function');
        const getters = own.filter((n) => typeof Object.getOwnPropertyDescriptor(proto, n).get === 'function');
        assert.deepEqual(methods.filter((m) => !declared.methods.has(m)), [],
          `${module} ${name}: methods without a declaration`);
        assert.deepEqual([...declared.methods.keys()].filter((m) => !methods.includes(m)), [],
          `${module} ${name}: declared methods that do not exist`);
        assert.deepEqual(getters.filter((g) => !declared.getters.has(g)), [],
          `${module} ${name}: getters without a declaration`);
        for (const method of methods) {
          sameParameters(`${module} ${name}.${method}()`, jsOptionality(proto[method]),
            declared.methods.get(method).parameters, module, `${name}.${method}`);
        }
        const hasConstructor = /\bconstructor\s*\(/.test(Function.prototype.toString.call(value));
        assert.equal(declared.constructorParameters !== null, hasConstructor,
          `${module} ${name}: a constructor is ${hasConstructor ? 'written but not declared' : 'declared but inherited'}`);
        if (hasConstructor) {
          sameParameters(`${module} new ${name}()`, jsOptionality(value, 'constructor'),
            declared.constructorParameters, module, `new ${name}`);
        }
      }
    }
  });

  test(`${module}: the error classes named with @throws are the same on both sides`, async () => {
    if (!existsSync(dtsFile)) {
      assert.fail(`${module} has no .d.ts`);
    }
    const runtime = await import(pathToFileURL(jsFile).href);
    const { values } = readDeclarations(dtsFile);
    const docs = jsDocs(jsFile);
    for (const [name, declared] of values) {
      if (declared.kind === 'function') {
        assert.deepEqual(throwsOf(declared.doc), throwsOf(docs.get(name)), `${module} ${name}(): @throws`);
      }
      if (declared.kind === 'class') {
        const js = throwsOf(`${docs.get(name) || ''}${docs.get(`${name}.constructor`) || ''}`);
        assert.deepEqual(throwsOf(`${declared.doc}${declared.constructorDoc || ''}`), js,
          `${module} new ${name}(): @throws`);
        for (const [method, m] of declared.methods) {
          assert.deepEqual(throwsOf(m.doc), throwsOf(docs.get(`${name}.${method}`)),
            `${module} ${name}.${method}(): @throws`);
        }
      }
    }
    assert.ok(runtime);
  });
}

test('the reader itself: it sees a missing, a phantom and a mismatched declaration', () => {
  const declared = parseDeclarations(`
    /** @throws {TypeError} when x */
    export declare function kept(a: string, options?: { deep?: (e: unknown) => void }): void;
    export declare function phantom(): void;
    export declare const LIMIT: number;
    export interface OnlyAType { a: string }
    export type AlsoOnlyAType = 'a' | 'b';
    // export declare function commentedOut(): void;
    export declare class Thing extends Error {
      /** @throws {RangeError} never */
      constructor(reason: string);
      readonly code: 'X';
      run(times?: number): Promise<void>;
    }
    export { Moved } from './elsewhere.js';
  `.replace(/^ {4}/gm, ''), 'sample.d.ts');
  class Thing extends Error {
    constructor(reason) { super(reason); }

    run(times = 1) { return times; }

    extra() {}
  }
  const runtime = {
    kept(a, { deep = null } = {}) { return [a, deep]; }, LIMIT: 3, Thing, Moved: 1, undeclared() {},
  };
  assert.deepEqual(difference(runtime, declared.values), { missing: ['undeclared'], phantom: ['phantom'] });
  assert.deepEqual([...declared.types].sort(), ['AlsoOnlyAType', 'OnlyAType']);
  assert.ok(!declared.values.has('commentedOut'), 'a declaration inside a comment is not a declaration');
  assert.equal(declared.values.get('kept').kind, 'function');
  assert.deepEqual(throwsOf(declared.values.get('kept').doc), ['TypeError']);
  assert.deepEqual(dtsOptionality(declared.values.get('kept').parameters), [false, true]);
  assert.deepEqual(jsOptionality(runtime.kept), [false, true]);
  const thing = declared.values.get('Thing');
  assert.equal(thing.kind, 'class');
  assert.deepEqual([...thing.methods.keys()], ['run']);
  assert.deepEqual(throwsOf(thing.constructorDoc), ['RangeError']);
  assert.deepEqual(dtsOptionality(thing.constructorParameters), [false]);
  assert.deepEqual(Object.getOwnPropertyNames(Thing.prototype).filter((n) => !thing.methods.has(n)),
    ['constructor', 'extra'], 'a method without a declaration is visible');
  assert.throws(() => sameParameters('sample', [false, false], 'a: string, b?: string', 'sample.js', 'f'),
    /parameter 2 is required in the code and optional in the declaration/);
  assert.throws(() => sameParameters('sample', [false], 'a: string, b: string', 'sample.js', 'f'),
    /the declaration has 2 parameter\(s\), the code has 1/);
  assert.throws(() => parseDeclarations('export declare function a(): void;\nexport declare function a(x: string): void;', 'd'),
    /declares a twice/);

  assert.deepEqual(dtsOptionality('a: string, b?: { c?: number }, ...rest: unknown[]'), [false, true, true]);
  assert.deepEqual(dtsOptionality('options: { onError?: (e: unknown) => void; n?: number }'), [false]);
  assert.deepEqual(dtsOptionality(''), []);
  // eslint-disable-next-line no-unused-vars
  assert.deepEqual(jsOptionality(function f(a, { b = '(' } = {}, c = [1, 2], ...d) {}), [false, true, true, true]);
  assert.deepEqual(jsOptionality(class { constructor({ a, b = null }) { this.a = a; this.b = b; } }, 'constructor'),
    [false]);
  assert.deepEqual(throwsOf('/** @throws {TypeError} x\n * @throws {AuthorizationError|TypeError} y */'),
    ['AuthorizationError', 'TypeError']);
  assert.equal(kindOf(class A {}), 'class');
  assert.equal(kindOf(() => 1), 'function');
  assert.equal(kindOf(Object.freeze({})), 'const');
});
