/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Tests: what the hand-off link and the App Clip banner tag can carry into a
 * page. Audit: docs/design/web-sdk-audit-2026-12.md.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  appClipBannerTag, detectPlatform, handOffLink, presentHandOff,
} from '../src/hand-off.js';

const ID = '3f2504e0-4f89-11d3-9a0c-0305e82c3301';
const BASE = 'https://clip.bank.example/s';

/** Characters that end an attribute value, a tag or a script string. */
const BREAKOUT = /["'<>`\\\s]/;

test('W24: the link holds no character that can break out of an attribute or a script string', () => {
  const quoted = "https://clip.bank.example/s'onmouseover='alert(document.domain)";
  let link = null;
  try {
    link = handOffLink(ID, { linkBase: quoted });
  } catch (e) {
    assert.ok(e instanceof TypeError);
    assert.ok(!e.message.includes('alert'), 'the base is not echoed');
  }
  assert.equal(link, null, `a base with a quote produced ${link}`);
});

test('whatever base is accepted, the link is plain https text ending in the id', () => {
  const bases = [
    BASE, `${BASE}/`, 'https://clip.bank.example', 'https://clip.bank.example:8443/a/b',
    'https://clip.bank.example/s/../t', 'https://clip.bank.example/a b', 'https://clip.bank.example/"><script>',
    'https://clip.bank.example/s?', 'https://clip.bank.example/s#', 'https://clip.bank.example\\s',
    'https://clip.bank.example/s\n/x', 'https://CLIP.bank.example/S', 'https:clip.bank.example/s',
    'https://clip.bank.example/%3Cscript%3E', 'https://clip.bank.example/a&b=c', 'https://clip.bank.example/{x}`y`',
  ];
  for (const linkBase of bases) {
    let link;
    try {
      link = handOffLink(ID, { linkBase });
    } catch (e) {
      assert.ok(e instanceof TypeError, `${linkBase}: ${e}`);
      continue;                                   // refused is fine
    }
    assert.ok(!BREAKOUT.test(link), `${JSON.stringify(linkBase)} produced ${link}`);
    assert.ok(link.startsWith('https://clip.bank.example'), link);
    assert.ok(link.endsWith(`/${ID}`), link);
    assert.ok(!link.includes('?') && !link.includes('#'), link);
    assert.equal(new URL(link).protocol, 'https:');
  }
});

test('a base on another scheme, or that is not a URL, never yields a link', () => {
  for (const linkBase of ['javascript:alert(1)//', 'data:text/html,x', 'http://clip.bank.example/s', 'ftp://x/y',
    '//clip.bank.example/s', '/s', '', null, undefined, 42, {}, 'https://', 'https://u@clip.bank.example/s']) {
    assert.throws(() => handOffLink(ID, { linkBase }), TypeError, `accepted ${String(linkBase)}`);
  }
});

test('only a session id goes into the path', () => {
  for (const id of ['../../admin', `${ID}/../x`, `${ID}?x=1`, `${ID}#f`, ` ${ID}`, `${ID}\n`, '', null, undefined,
    ID.replace(/-/g, ''), `${ID}0`, '<script>alert(1)</script>']) {
    assert.throws(() => handOffLink(id, { linkBase: BASE }), TypeError, `accepted ${String(id)}`);
    assert.throws(() => presentHandOff({ sessionId: id, linkBase: BASE }), TypeError);
  }
});

test('the banner tag is built from digits and a bundle id only', () => {
  const good = appClipBannerTag({ appStoreId: '123456789', appClipBundleId: 'et.bank.app.Clip' });
  assert.equal((good.match(/[<>"]/g) || []).join(''), '<"""">', 'one tag, two quoted attribute values');
  const bad = [
    { appStoreId: '123"', appClipBundleId: 'et.bank.Clip' },
    { appStoreId: '123\n', appClipBundleId: 'et.bank.Clip' },
    { appStoreId: ' 123', appClipBundleId: 'et.bank.Clip' },
    { appStoreId: 123, appClipBundleId: 'et.bank.Clip' },
    { appStoreId: '1'.repeat(16), appClipBundleId: 'et.bank.Clip' },
    { appStoreId: '123', appClipBundleId: 'et.bank.Clip\n' },
    { appStoreId: '123', appClipBundleId: 'et.bank.Clip, app-argument=https://evil.example' },
    { appStoreId: '123', appClipBundleId: 'et.bank.Clip"><script>alert(1)</script>' },
    { appStoreId: '123', appClipBundleId: "et.bank.Clip' onload='x" },
    { appStoreId: '123', appClipBundleId: 'nodots' },
    { appStoreId: '123', appClipBundleId: 'et..Clip' },
    { appStoreId: '123' },
    {},
  ];
  for (const options of bad) {
    assert.throws(() => appClipBannerTag(options), TypeError, `accepted ${JSON.stringify(options)}`);
  }
  assert.throws(() => appClipBannerTag(), TypeError);
});

test('platform detection reads strings only and never throws', () => {
  for (const nav of [null, undefined, {}, { userAgent: 42 }, { userAgent: null, maxTouchPoints: 'x' },
    { userAgent: 'Mozilla/5.0 (Macintosh)', maxTouchPoints: Number.NaN }]) {
    assert.equal(detectPlatform(nav), 'desktop');
  }
});
