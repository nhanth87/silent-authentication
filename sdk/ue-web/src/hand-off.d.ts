/*
 * Silent Auth UE SDK (Web) — Restlink (Ethiopia).
 * Type declarations for the hand-off presentation helpers.
 *
 * Copyright (c) 2026 Tran Nhan (nhanth87). All rights reserved.
 */

export declare const HandOffKind: Readonly<{ QR: 'qr'; LINK: 'link' }>;
export declare const Platform: Readonly<{ IOS: 'ios'; ANDROID: 'android'; DESKTOP: 'desktop' }>;

/** Best-effort platform of the page, from the user agent string: a hint for the UI, nothing more. */
export declare function detectPlatform(nav?: Navigator): 'ios' | 'android' | 'desktop';

/**
 * The link the phone opens: `<linkBase>/<sessionId>`.
 *
 * @throws {TypeError} for a non-https base, a base with query/fragment, or a bad id
 */
export declare function handOffLink(sessionId: string, options: { linkBase: string }): string;

/**
 * What to show the user for this session on this device.
 *
 * @throws {TypeError} as `handOffLink` does
 */
export declare function presentHandOff(options: {
  sessionId: string;
  linkBase: string;
  navigator?: Navigator;
}): { kind: 'qr' | 'link'; platform: 'ios' | 'android' | 'desktop'; url: string };

/**
 * The Smart App Banner tag for the page served at the hand-off link.
 *
 * @throws {TypeError} for an id that is not all digits or a bundle id that is
 *   not letters, digits, hyphens and dots — nothing else can reach the markup
 */
export declare function appClipBannerTag(options: {
  appStoreId: string;
  appClipBundleId: string;
}): string;
