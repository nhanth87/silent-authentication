# Web SDK audit — CAMARA r4.2, network-based and SIM-based (2026-12)

Module: `sdk/ue-web` (`@restlink/ue-sdk-web`, ES2020 modules, hand-written `.d.ts`,
no dependency, no build step). Audited at commit `3fa6afe`; the fixes and additions
described here are in the same change as this document. Companion of
[`android-sdk-audit-2026-12.md`](android-sdk-audit-2026-12.md): same structure, and
section 4 maps every Android defect D1…D13 to its web counterpart.

**What this audit is and is not.** It is a source review plus `node --test` runs against
fakes and against local `node:http` servers. **No browser was used.** Every statement
about how a browser behaves is marked with the document it comes from, or as *browser
test* (section 11). Where the only evidence is Node's `fetch`, the text says so.

Sources. "Lit." means `docs/research/literature/`. The last five are not in that folder:
they were read from the publisher on 2026-12-09 for this audit and should be added to it
(section 10).

| Short name | File or address |
|---|---|
| NV r4.2 | Lit. `2026-camara-number-verification-r4.2-v2.1.1.yaml` |
| ICM r4.2 | Lit. `2026-camara-icm-r4.2-security-interoperability.md` |
| OT guide | Lit. `2026-camara-number-verification-r4.2-operator-token-acquisition.md` |
| Android PNV | Lit. `2026-android-phone-number-verification-implement.txt` |
| OpenID4VP | Lit. `2025-openid4vp-1_0.html` (Appendix A.2, A.3) |
| RFC 9700 / RFC 8252 / RFC 10027 | Lit. `2025-ietf-rfc9700-…`, `2017-ietf-rfc8252-…`, `2026-ietf-rfc10027-…` |
| Chromium HTTP guide | Lit. `2026-chromium-ask-before-http-adoption-guide.md` |
| Lit. README | Lit. `README.md` (index #19, #23, #38, #46 and "Top findings" 9, 14, 15) |
| Owner list | `docs/request-sdk-camara-v2-upgrade.md` |
| RFC 6749 | `https://www.rfc-editor.org/rfc/rfc6749.txt` (§4.1.2, §4.1.2.1) |
| RFC 9207 | `https://www.rfc-editor.org/rfc/rfc9207.txt` (§2, §2.4, §3) |
| W3C DC draft | `https://www.w3.org/TR/digital-credentials/`, Working Draft of 4 December 2026 |
| Netinfo | `https://wicg.github.io/netinfo/`, WICG draft report ("CG-DRAFT"), not a W3C standard |
| MDN compat data | `mdn/browser-compat-data`, `api/NetworkInformation.json` and `api/DigitalCredential.json`, `main` on 2026-12-09 |

Code references are `file.js:line` in `sdk/ue-web/src/`, after the change.

## 1. Result

| | Count | Where |
|---|---|---|
| Defects found and fixed, each with a test seen failing first | 23 | section 3 |
| Hardening and additive API (no existing signature changed) | 3 changes, 1 new public module | sections 3.1, 8 |
| Proposals **not** made (they change behaviour or need a decision) | 14 | section 6 |
| Things a page SDK cannot do | 10 | section 7 |
| One conflict between two specifications that only a browser run can settle | 1 | section 8 |
| Tests in the module | 43 → 138 | `(cd sdk/ue-web && node --test)` |

The request check and the bearer decision were sound in their main line: a malformed
request never navigates, Wi-Fi without a token is refused before anything leaves the
page, the state is compared in constant time, and nothing in the page means "verified".
The defects were of four kinds:

1. **Text from the other side in places that get logged or rendered** (the callback
   URL, the server's answer, a scanned code) — the same family as Android D1, D7.
2. **The QR client believed too much**: any HTTP status, a quoted `"true"`, a member
   named twice, another session's verdict, any QR payload, a body of any size.
3. **Credentials following a redirect**: Node's `fetch` replayed `X-Api-Key`, and the
   subscriber's number, to the host a `307` named.
4. **Declarations that did not match the code**: one module had no `.d.ts`, public
   methods and constructors were undeclared, no error class was documented.

Two findings are bigger than a defect and are not fixable in this package: the README
told integrators to put the tenant API key into a page (section 7), and the SIM-based
shapes of the CAMARA guide contradict the current W3C draft for browsers (section 8).

## 2. Topic by topic

Status: **OK** compliant as found · **Wn** defect, fixed (section 3) · **Pn** proposal,
not made (section 6) · **Cn** cannot be done in a page (section 7) · **Bn** needs a
browser (section 11).

| Topic | Finding | Evidence | Status |
|---|---|---|---|
| Bearer selection | None is possible. The request is a navigation of the window; the OS routes it. | `number-verification.js:275,284` | C1, B1 |
| Bearer observation | `navigator.connection.type`, where the browser has it; `UNKNOWN` elsewhere. The comments claimed more than the API gives (section 5). | `session-tuple.js:62-79` | section 5, P1 |
| Refusal before sending | Wi-Fi / ethernet without a token throws before `location.assign`; `require-cellular` also refuses `UNKNOWN`. | `number-verification.js:278-283`, tests `Wi-Fi without a token…`, `unknown bearer…` | OK |
| URL validation: transport | https; http only with `allowInsecureHttp`. Any other scheme is refused, so the SDK never navigates to `javascript:` or `data:`. | `number-verification.js:171,208-212` | OK |
| URL validation: `prompt=none` | Required (NV r4.2 says *should*; kept stricter, as on Android). | `number-verification.js:180` | OK |
| URL validation: PKCE S256 | Required with a non-blank challenge; length and alphabet not checked (RFC 7636 §4.2). | `number-verification.js:177` | OK, P2 |
| URL validation: `state`, `scope`, `client_id` | Required, non-blank; `scope` content not inspected. | `number-verification.js:174-176` | OK, P2 |
| URL validation: `redirect_uri` | Required and absolute — but any scheme passed, `javascript:` included, and `http:` outside the lab. | `number-verification.js:190` | W6 |
| URL validation: repeated parameter | Refused. The refusal echoed the parameter *name*, which is text from the URL; malformed percent-encoding escaped as a `URIError`, not the documented `TypeError`. | `number-verification.js:117-139` | W5 |
| What the parsed request prints | `JSON.stringify(parsed)` printed the whole URL: `login_hint` (a number or a token), state, challenge, userinfo. | `number-verification.js:197-204` | W26, P3 |
| `login_hint` | Added only when the page passes `operatorToken` and the backend set none. The token then sits in a URL, in the history entry and in the operator's access log. | `number-verification.js:227-235,275` | OK, P5 |
| Navigation target | `location.assign` on the window the SDK runs in. The comment said "top-level navigation"; inside a frame it navigates the frame. | `number-verification.js:261-286` | OK (comment corrected), B2 |
| Redirect chain | Followed by the browser: the SDK sees no hop, counts none and cannot refuse an https → http step. From Chrome 154 the browser asks the user before a public plain-HTTP navigation, a redirect step included (Chromium HTTP guide; Lit. README finding 14). | — | C3, B3 |
| Timeouts on the navigation | None possible: the page is gone once it navigates. | — | C3 |
| Callback: repeated parameter | Refused (`invalid_response`). | `number-verification.js:323-327` | OK |
| Callback: state | Constant-time compare — but `''` matched a callback with an empty or absent `state`. | `number-verification.js:349` | W4, P9 |
| Callback: error mapping | `error` → `AuthorizationError.error`. The value went into `.error` and `.message` as received; an empty value became `unknown_error`. | `number-verification.js:335-342` | W1 |
| Callback: `error_description` | Kept off `message`, as documented — but it was an enumerable own property of any length, so `JSON.stringify(error)`, Node's `console.log(error)` and structured loggers printed it, control characters included. | `number-verification.js:74-76`, `safe-text.js:36-40` | W2 |
| Callback: `iss` | Not looked at. RFC 9700 §2.1 names the `iss` parameter (RFC 9207) as a mix-up defence. | `number-verification.js:328-334` | W7 (added) |
| Callback: code in history / referrer | The code stays in the address bar and the history entry until the page replaces it (RFC 9700 §4.3.1); a third-party resource on the callback page would receive it in `Referer` (§4.2). The SDK does not touch history. | README "The callback", "Security notes" | P10 |
| Digital Credentials: request | Passed through. `data` of any type was accepted although the API defines it as an object (W3C DC draft, `DigitalCredentialGetRequest`). | `number-verification.js:396-399` | W21 |
| Digital Credentials: answer | Returned as received — also when its `protocol` was one nobody asked for or its `data` was not an object. | `number-verification.js:414-420` | W22 |
| Digital Credentials: shapes of the guide | Not implemented: the page had to build the envelope and dig out the token by hand. | `digital-credential.js` | section 8 |
| QR client: session id in the path | `status()` already refused anything but a UUID before building the URL; `poll()` goes through it; `handOffLink` checks too. | `qr-session.js:342-344`, `hand-off.js:71` | OK |
| QR client: HTTP status | Ignored. A `401`, `404` or `500` whose body said `RESOLVED` / `true` was an approval. | `qr-session.js:451-458` | W9 |
| QR client: body size | `response.text()` without limit. | `qr-session.js:206-253` | W8 |
| QR client: typed values | Every scalar was turned into a string first, so `"true"` was `true`; `JSON.parse` kept the last of two members of one name. | `qr-session.js:173-176`, `strict-json.js:111` | W10 |
| QR client: which session | The answer's `sessionId` was returned but not compared with the one asked for. | `qr-session.js:346-351` | W11 |
| QR client: what the bank renders | `qrPayload` from the server went to the bank's QR renderer unchecked. | `qr-session.js:309-317` | W12 |
| QR client: server text | `fallbackReason` and `decision` were handed to the page as received. | `qr-session.js:179-182` | W13 |
| QR client: numbers | `expiresInSeconds` could be `NaN`. | `qr-session.js:185-188` | W14 |
| QR client: polling | A non-finite deadline never ended; a `401` or `404` was polled until the deadline (223 requests in 300 ms in the test); the pause could run past the deadline. No cancel. | `qr-session.js:386-413` | W15, P7, P8 |
| Timeouts cover the body | Yes, with a real `fetch`: aborting the signal ends the body read (test `the time limit still covers a server that sends headers and then stalls` passed before any change). The QR client now also races the read against the signal itself. | `qr-session.js:216-227`, `session-tuple.js:197-216` | OK, W16 (hardening) |
| Timeout values | `timeoutMs: NaN` or `0` aborted every request at once. | `qr-session.js:190-195`, `session-tuple.js:162-164` | W20 |
| Redirects of the API calls | Followed by `fetch`. Observed with Node 26: on a `307` to another origin `Authorization` was dropped, `X-Api-Key` and the request body (the number) were sent on. | `qr-session.js:448`, `session-tuple.js:206` | W17, W19, B4 |
| Session tuple: answer body | Drained into memory although only the status is used. | `session-tuple.js:209-211` | W18 |
| Session tuple: header | The comment promised `X-Sas-Access-Tech`; no such header is sent (only the body field). The comment was wrong, the behaviour is kept. | `session-tuple.js:228-241` | OK (comment corrected), section 10 |
| Scanned payload | `parsePayload` put the scanned text into the exception message. | `qr-session.js:95-97` | W3 |
| Hand-off link | https only, bank origin + path + session id, no query / fragment / userinfo. A single quote in the base path survived into the link (the URL parser percent-encodes `"`, `<`, `>`, backtick and space in a path, not `'`). | `hand-off.js:70-88` | W24 |
| App Clip banner tag | Built from `[0-9]{1,15}` and a dotted bundle id; no other character can reach the markup. | `hand-off.js:117-126` | OK |
| Open redirect | None found: the SDK navigates only to the validated https authorization URL, and builds links only from the bank's own base and a UUID. | tests in `hand-off-hardening.test.mjs` | OK |
| DOM | The SDK never writes to the DOM (`rg -n "innerHTML\|document\.\|insertAdjacent" sdk/ue-web/src` → one hit, in a comment). What it returns to a page that may render it is now a code, a URL of fixed shape, or bounded printable text. | — | OK |
| What is logged | Nothing: `rg -n "console\." sdk/ue-web/src` → one hit, in a comment. | — | OK |
| Messages | Rule names and codes only, after W1, W3, W5. Transport errors are the platform's own (`TypeError: fetch failed`, `AbortError`); what a browser puts into them was not checked. | section 3 | W1, W3, W5, B5 |
| Credentials in a page | The README example put the tenant API key and an access token into browser code. Lit. README #23 (CCS 2026) measured this as the most common defect of web sign-on integrations. | `qr-session.js:34-39`, README | C5 |
| CORS | Neither binary configures CORS (`rg -in "cors\|Access-Control" sas-host/src/main sas-ecs-host/src/main/resources sas-api/src/main/java` → no hit apart from `corsac`, the name of the Diameter stack). A page on another origin cannot call `/session-tuple` or `/qr-session/v1` with a JSON body and custom headers. | — | C6, B6 |
| `.d.ts` against `.js` | `qr-session-state.js` had no declaration and `QrState` was unreachable through the package exports; `QrSessionClient.headers()` / `.exchange()` and two error-class constructors were undeclared; no declaration documented an error class. | `test/declarations.test.mjs` | W25, section 9 |

## 3. Defects fixed

Each has a test that failed before the fix; the failure text is the one observed. Test
files are in `sdk/ue-web/test/`; `nv-h` is `number-verification-hardening.test.mjs`,
`qr-h` is `qr-session-hardening.test.mjs`, `st-h` is `session-tuple-hardening.test.mjs`,
`ho-h` is `hand-off-hardening.test.mjs`.

| # | Defect | Why it matters | Fix | Test and the red message |
|---|---|---|---|---|
| W1 | The callback's `error` parameter became `.error` and part of `.message` as received; an empty one became `unknown_error`. | The message is what pages log, and anyone can type a callback URL. | A value that is not `[A-Za-z0-9_.-]{1,64}` is `invalid_response` (the Android rule). `number-verification.js:335-342`, `safe-text.js:15` | nv-h `W1: a redirect error that is not a code…` — "free text from the URL is not a code"; `W1: an empty redirect error…` — "'unknown_error' !== 'invalid_response'" |
| W2 | `AuthorizationError.description` was an enumerable property of unbounded length. | The class comment promised that logging the error does not log free text. `JSON.stringify(error)` and Node's `console.log(error)` did. CR / LF and escape sequences passed. | Non-enumerable; 256 characters of the printable ASCII RFC 6749 §4.1.2.1 allows. `number-verification.js:74-76`, `safe-text.js:26-40` | nv-h `W2: the server description is not printed…` — "JSON.stringify(error) is a log line"; `W2: a description is bounded…` — "kept 5000 characters" |
| W3 | `parsePayload` put the scanned text into the exception message. | The camera reads whatever is in front of it. Android D7. | Message without the text. `qr-session.js:95-97` | qr-h `W3: a refused payload is never echoed…` — "the scanned text stays out of logs" |
| W4 | `parseAuthorizationCallback(url, '')` accepted a callback with an empty or absent `state`. | A page that lost its stored state passes `''`; then the forged callback the state exists to stop is accepted. | A blank expected state never matches. `number-verification.js:349` | nv-h `W4: a blank expected state never matches` — "expected a refusal" |
| W5 | `parameter repeated: <name>` echoed a parameter name from the URL; bad percent-encoding threw `URIError`. | URL text in a message; an exception class the documented `catch` does not expect. | The name is printed only when it is one of 15 OAuth names; `TypeError('query is malformed…')`. `number-verification.js:104-139` | nv-h `W5: a repeated or malformed parameter…` — "the message echoed a parameter name: parameter repeated: operatortoken:secret-token-value" |
| W6 | `redirect_uri` of any scheme was accepted. | `javascript:` and `data:` parse as absolute URLs. An `http:` callback carries the code in clear (RFC 9700 §2.6). | Same transport rule as the request: https, http only with the lab switch. `number-verification.js:190` | nv-h `W6: redirect_uri must be a place…` — "expected a refusal" |
| W8 | The QR client read the answer without limit. | Memory, from one response. Android D11. | 64 KiB, read from the stream; the rest is cancelled; a longer answer is "no verdict". `qr-session.js:49,206-253` | qr-h `W8: an oversized answer…` — "read 4194304 bytes of a 4 MiB answer" |
| W9 | The HTTP status was ignored. | The gateway answers a verdict with 200 only and errors with a CAMARA error object (`QrSessionResource.java:502-527,594-599`); a proxy's 5xx page or a 401 must not be parsed for a verdict. | Not 2xx → no answer; the body is not read. `qr-session.js:451-458` | qr-h `W9: an answer that is not 2xx…` — "HTTP 401 approved a login" |
| W10 | `"devicePhoneNumberVerified":"true"` approved; with a member named twice the last one won. | The contract field is a boolean (`QrSessionRequests.StatusResponse`). An answer two readers can understand differently is not an answer. | Typed read: only JSON `true`; a strict reader refuses repeated members. `qr-session.js:125-137,173-176`, `strict-json.js` | qr-h `W10: only a JSON true approves…` — "approved on {"state":"RESOLVED","devicePhoneNumberVerified":"true"}" |
| W11 | An answer naming another session approved the session asked for. | A mixed-up or cached answer becomes a login. | A different `sessionId` → no verdict (an absent one is accepted, as before). `qr-session.js:346-351` | qr-h `W11: an answer about another session…` — "the verdict of another session approved this one" |
| W12 | `create()` returned the server's `qrPayload` unchecked. | It is what the bank draws as a QR code or a link. A wrong value sends the customer's camera to another site with the bank's page as the frame. | Only `silentauth://qr-session/<this id>`; anything else is an error. `qr-session.js:309-317` | qr-h `W12: create only hands the bank…` — "accepted https://evil.example/login/3f2504e0-…" |
| W13 | `fallbackReason` and `decision` were returned as received. | A page that renders them renders the server's text. | A code or `null`. `qr-session.js:179-182` | qr-h `W13: reason and decision are codes or nothing` — "markup from the server reached the page" |
| W14 | `expiresInSeconds` was `Number(anything)`. | `NaN` in a countdown; the type says "‑1 when the server did not say". | A finite number ≥ 0, else ‑1. `qr-session.js:185-188` | qr-h `W14: the remaining time…` — "Expected values to be strictly equal" (the value was `NaN`, the expected one ‑1) |
| W15 | `poll`: `deadlineMs: NaN` never ended; a `401` / `404` was asked again until the deadline; the pause ran past the deadline. | A loop with dead credentials is a request storm (the README says "never retry-storm"); the login page waits longer than it was told to. | Limits validated before any request; a 4xx other than 408 / 429 ends the poll; the pause is `min(interval, time left)`. `qr-session.js:386-413` | qr-h `W15: poll refuses limits…` — "test timed out after 20000ms"; `W15: poll stops…` — "asked 223 times after HTTP 401"; `poll keeps going…` — "the pause between polls must not outlive the deadline" |
| W17 | The QR client followed redirects. | Observed with two `node:http` servers: the tenant key reached the redirect target. | `redirect: 'error'`: a redirect is a transport failure. `qr-session.js:448` | qr-h `W17: the bearer and the tenant key…` — "the request was replayed to the redirect target … key: 'tenant-key'" |
| W18 | `send()` buffered the whole answer to discard it. | Only the status is used. | The body is cancelled. `session-tuple.js:209-211` | st-h `W18: the answer body is not buffered…` — "read 4194304 bytes of a 4 MiB answer nobody uses" |
| W19 | The tuple poster followed redirects. | A `307` replays the body: the number and the key went to the other origin. | `redirect: 'error'`. `session-tuple.js:206` | st-h `W19: the tuple, the number and the tenant key…` — "Missing expected rejection: a redirect is a transport failure" |
| W20 | `timeoutMs` was not validated in either client. | `NaN`, `0`, a string: every request aborted at once, with no hint why. | `TypeError` when the client is built. `qr-session.js:190-195,286`, `session-tuple.js:162-164` | st-h `W20: a timeout that is not a positive number…` — "accepted NaN"; qr-h `a client refuses a timeout…` — "Missing expected exception (TypeError)" |
| W21 | `requestSimCredential` accepted request `data` of any type. | The API defines `data` as an object; a JSON string is the most likely integration mistake, and the OS sheet must not open for a request that will be refused. | `data` must be an object, before anything is shown. `number-verification.js:396-399` | nv-h `W21: request data must be an object…` — "accepted data "{\"nonce\":\"n\"}"" |
| W22 | Any answer with a `protocol` and a `data` was returned. | An answer in a protocol nobody asked for, or a string where the object should be, is not a credential. | The protocol must be one that was requested and `data` an object. `number-verification.js:414-420` | nv-h `W22: an answer in a protocol nobody asked for…`, `W22: answer data that is not an object…` — "Missing expected rejection (SimCredentialUnsupportedError)" |
| W24 | A single quote in `linkBase`'s path survived into the hand-off link. | The link goes into `href`s and templates; in a single-quoted attribute or script string a quote ends the value. The base is the bank's own configuration, so this is defence in depth. | A link with a quote, an angle bracket, a backslash or white space is refused. `hand-off.js:84-86` | ho-h `W24: the link holds no character…` — "a base with a quote produced https://clip.bank.example/s'onmouseover='alert(document.domain)/3f25…" |
| W25 | Declarations did not match the code (section 9). | A TypeScript consumer could not import `QrState`, could not call two public methods, and saw no error class. | Eight `.d.ts` files, one per module; a test compares them with the code. | `declarations.test.mjs` — e.g. "qr-session-state.js has no .d.ts", "QrSessionClient: methods without a declaration + 'headers'", "CellularUnavailableError: a constructor is written but not declared", "handOffLink(): @throws" |
| W26 | `JSON.stringify(parseAuthorizeUrl(…))` printed the complete URL. | It holds `login_hint` (a phone number or a token), the state and the challenge; with userinfo, a credential. Android D4. | `toJSON()` on the result: the two endpoints without query, fragment or userinfo, and `hasLoginHint`. `number-verification.js:197-204` | nv-h `W26: a log line of the parsed request…` — "the login hint was serialised: {…login_hint=tel%3A%2B2519…"; `W26: credentials in the authority…` |

### 3.1 Not defects: hardening and additions made in the same change

| # | Change | Why it is not listed as a defect | Test |
|---|---|---|---|
| W7 | `parseAuthorizationCallback(url, state, { expectedIssuer, requireIssuer })`. With `expectedIssuer`, an `iss` parameter must equal it by plain string comparison, on a success and on an error; another issuer is `invalid_issuer`. Without `iss` the callback is accepted unless `requireIssuer` (RFC 9207 §2.4: a client must reject a missing `iss` only from a server known to send it). `number-verification.js:316-334` | New, optional input; without it nothing changes (test `without an expected issuer the callback is read as before` passed before). | nv-h `W7: iss is compared…`, `W7: an error from another issuer…` (red: feature absent) |
| W16 | The QR client races each body read against the abort signal. | With a real `fetch` the timeout already ended the body read. The test is red only against a `fetch` whose body ignores the signal (a polyfill, a mock): "test timed out after 20000ms". | qr-h `W16: the per-request timeout covers the body…` |
| W23 | `requestSimCredential` leaves out requests whose protocol `DigitalCredential.userAgentAllowsProtocol` rejects, and refuses without a sheet when none is left (W3C DC draft §2.2). | New use of an API the previous code did not know. | nv-h `W23: a protocol the browser does not allow…` |
| — | `@restlink/ue-sdk-web/digital-credential` (section 8); `QrState` and `MAX_BODY_BYTES` exported from `qr-session.js`; `httpStatus` in the status; `QrSessionClient.answer()`. | Additive. | `digital-credential.test.mjs` (21 tests), `strict-json.test.mjs` (6) |

Tests added that passed before any change (they pin behaviour that was right and
untested): nv-h `a well-formed redirect error is kept as is`, `without an expected issuer
the callback is read as before`, `the answer is handed back as received…`; st-h `the time
limit still covers a server that sends headers and then stalls`; ho-h `whatever base is
accepted, the link is plain https text…`, `a base on another scheme…`, `only a session id
goes into the path`, `the banner tag is built from digits and a bundle id only`,
`platform detection reads strings only…`.

The tests of the two new modules were written after the code, so they had nothing to be
red against. They were checked the other way round: twelve single checks were removed
from the sources one at a time (the `error` branch of the token reader, the repeated
member rule, the nonce comparison, own-property lookup, the 64 KiB limit, …) and the
suite failed for each of the twelve.

Behaviour visible to a caller after these fixes: `redirect_uri` must be https outside
the lab; a `""` expected state is refused; a redirect on `/qr-session` or
`/session-tuple` rejects instead of being followed; `create()` rejects a foreign
`qrPayload`; `poll()` rejects unusable limits and ends early on a 4xx;
`fallbackReason` / `decision` are `null` when they are not codes; `expiresInSeconds` is
‑1 instead of `NaN` and no longer accepts a quoted number; `timeoutMs` must be a positive
number; `AuthorizationError.description` is non-enumerable and bounded;
`requestSimCredential` needs object `data`. No export was removed and no signature
changed.

## 4. Parity with the Android audit (D1…D13)

"Same" means the same defect existed in the web code. "Different shape" means the cause
is the same but a browser gives it another form. Every row was checked in the source;
none is inferred from the Android result.

| Android | What it was there | In the web SDK | Result |
|---|---|---|---|
| D1 | Redirect `error` copied into the exception message | Same, and worse: the value was also `.error`, the field apps switch on. | **W1** fixed. Related: W2 (the description), W5 (parameter names) |
| D2 | A redirect to a URL the SDK will not load threw an unchecked exception | Different shape. The browser follows the hops; the SDK sees none (C3). The matching fault was the wrong exception class on malformed input: `URIError` instead of the documented `TypeError`. | **W5** fixed; C3, B3 |
| D3 | The read timeout bounded one read, not the body | Not present with a real `fetch`: one `AbortController` covers headers and body, and a test that stalls the body passed before any change. The navigation itself has no timeout and cannot have one. | OK; **W16** hardening; C3 |
| D4 | `toString()` printed userinfo | Different shape: there is no `toString`, but `JSON.stringify` of the parsed request printed the whole URL. | **W26** fixed; P3 for refusing userinfo |
| D5 | An interrupt was swallowed and the retry ran | Different shape. Nothing retries. `requestSimCredential` passes its `AbortSignal` on. `poll()` cannot be cancelled; its deadline bounds it. | OK; P7 |
| D6 | The wait for cellular was outside the budget | Not applicable: a page cannot ask for a bearer, so there is no wait. | C1 |
| D7 | Scanned QR text in the exception message | Same. | **W3** fixed |
| D8 | Session id put into the URL path unchecked | Not present: `status()` refused a non-UUID before building the URL, `poll()` goes through it, `handOffLink` checks too. Pinned by ho-h `only a session id goes into the path`. | OK |
| D9 | `disconnect()` only on success | Different shape: `fetch` has no connection handle. The matching resource is the unread body, which was drained (`session-tuple`) or read to the end (`qr-session`). | **W8**, **W18** fixed: abandoned bodies are cancelled |
| D10 | A `Connector` returning `null` gave a `NullPointerException`; the full URL in a message | No connector. No SDK message carries a URL (checked by reading every `throw` in `src/`). | OK; B5 for the platform's own messages |
| D11 | The QR client read the answer without limit | Same, in both clients. | **W8**, **W18** fixed |
| D12 | A truncated JSON object was half-parsed into an approval | Not present for truncation (`JSON.parse` refuses it). The same family was present: a repeated member and a quoted boolean were read as an approval. | **W10** fixed |
| D13 | A VPN over mobile data was declared as cellular | Cannot be fixed: the page cannot see a VPN, and what `connection.type` reports under one was not checked. The declaration is advisory on the server. | C2, B7; section 5 |

Three faults of the same family as W9 and W10 are still in the **Android** client; they
are outside this task's files (section 10): `QrSessionClient.exchange` parses the body of
a 4xx / 5xx answer for a verdict (`QrSessionClient.java:297`), `Flat.bool` accepts a
quoted `"true"` in any letter case (`:497-509`), and `Flat.of` keeps the last of two
members of one name (`fields.put`).

## 5. What the page can honestly claim about its bearer

The network-based path proves one thing: the operator saw the request arrive from an
address it had assigned to a subscriber. The page contributes nothing to that proof. It
can only decide whether to try, and label what it saw.

### 5.1 What `navigator.connection` is

| Fact | Source |
|---|---|
| The API is a WICG draft report, not a W3C standard. | Netinfo, document status |
| `type` is "the connection type that the user agent is using": `bluetooth`, `cellular`, `ethernet`, `mixed`, `none`, `other`, `unknown`, `wifi`, `wimax`. The draft describes it in terms of the first network hop. | Netinfo, "Connection types", "Underlying connection technology" |
| `type` is reported by Chrome for Android (38+), Android WebView (50+), Opera for Android, Samsung Internet, and by desktop Chrome on ChromeOS only. Not by Safari or any iOS browser, not by Firefox (removed in 32 on desktop, 99 on Android), not by Chrome or Edge on Windows / macOS / Linux. | MDN compat data, `NetworkInformation.type` |
| `effectiveType` is "determined using a combination of recently observed rtt and downlink values". The draft's table gives `3g` a minimum round-trip time of 270 ms and a maximum downlink of 700 kbit/s, and `4g` no bound at all. Nothing in the definition refers to the connection type. | Netinfo, "Effective connection types", "effectiveType attribute" |
| The object is ordinary script-visible state: any script in the page, or an extension, can replace it. | language semantics; nothing in the draft protects it |

### 5.2 What follows

| The page may say | The page may not say |
|---|---|
| "This browser reports the device's connection as cellular / Wi-Fi / ethernet." (Chromium on Android and ChromeOS only) | "This request left over the mobile network." With two networks up the OS chooses; `mixed` exists for that reason. |
| "This browser does not report a connection type." (`UNKNOWN` — every other browser) | "The device is not on mobile data." A laptop behind a phone hotspot reports Wi-Fi, or nothing, while its address is the phone's. |
| "Recent throughput looked like the draft's `4g` row." | "The radio is LTE", "is 2G/3G", "is 5G". A slow LTE cell reads `3g`; a fast HSPA cell reads `4g`. |
| | Anything about a VPN, a proxy, a relay, the SIM, dual SIM, roaming, or the source port the operator sees. |

Consequences that are easy to miss:

1. **The default policy passes every desktop browser.** `refuse-non-cellular` stops only
   a positive `wifi` / `ethernet`, and desktop browsers report nothing. A laptop tethered
   to someone's phone therefore runs the network-based flow, and the operator sees that
   phone's address (Lit. README finding 9: a tethered device can ride the subscriber's
   line). The SDK cannot tell; the defence is the server's and the bank's (step-up for
   desktop sessions, or `bearerPolicy: 'require-cellular'`, which also refuses every
   iPhone). P11.
2. **`require-cellular` works in one browser family.** It refuses `UNKNOWN`, which is
   Safari, Firefox and every desktop browser.
3. **The LTE label can be a guess upward.** `docs/design/cellular-bearer-login.md` §2
   says the SDKs never guess upward and gives the reason (a wrong LTE claim routes to
   S6a and misses). On the web, `cellular` + `effectiveType: 4g` → `LTE` is such a guess
   whenever a 3G cell measures fast. The mapping is unchanged in this audit because the
   value is pinned by tests, by `scripts/sdk-e2e/nv2-web-e2e.mjs` and by that document;
   P1.
4. **The label is a declaration, never evidence.** This matches docs/design/design-invariants.md §4 ("Bearer"):
   device-declared `accessTech` is advisory and never raises assurance.

### 5.3 Statements checked

Every sentence about the bearer in `sdk/ue-web/src/*.js`, `*.d.ts` and `README.md` was
compared with 5.1.

| Where | It said | Verdict | Now |
|---|---|---|---|
| `session-tuple.js`, `detectAccessTech` comment | "`navigator.connection` (Chromium/Android only; absent in Safari and Firefox)" | Imprecise: the object exists in desktop Chromium without `type`; Firefox for Android had `type` until 99. | Rewritten with the list from MDN compat data and the four limits of 5.1 (`session-tuple.js:31-61`) |
| same, inline comment | "LTE is the strongest claim a browser may make" | Misleading: it is not a claim about the radio at all. | "LTE is the highest label used, and it can be wrong in both directions" (`:71-73`) |
| `session-tuple.js`, `headers()` comment | "X-Sas-Access-Tech only when the bearer is actually known" | False: no such header is sent. | Says the label travels in the body only (`:228-234`) |
| `number-verification.js`, module comment | "`navigator.connection` (Chromium only) is an observation, never a control" | Right; too wide ("Chromium" includes desktop, which reports no type). | Narrowed (`:22-25`) |
| same | "as a top-level navigation" | True only when the SDK runs in the top-level page. | "a navigation of the window the SDK runs in" (`:26-30`, `:236-238`) |
| same | "On a phone whose bearer is cellular, the operator sees the cellular source address" | True when the mobile network is the default route and nothing sits in between. | "whose default route is the mobile network … the page does not learn which route the request took" |
| `README.md` | "`requireCellular` reads `navigator.connection.type` (Chromium; absent in Safari and Firefox)" | Imprecise, as above. | Table in "Over the mobile network" |
| `README.md` | "the strongest cellular claim a browser may make is `LTE` — never `NR`" | As above. | Row `effectiveType === '4g'` of that table |
| `README.md` | "Anything the API cannot see is `UNKNOWN` and therefore refused." | Right, with `requireCellular`. The consequence was not stated. | Stated: every browser except Chromium on Android and ChromeOS |
| `session-tuple.d.ts` | "Best-effort bearer classification … (observation only)" | Right. | Extended with the `UNKNOWN` and throughput notes |
| `CellularUnavailableError` message | "browser reports X … a web page cannot pin traffic to the radio" | Right. | Unchanged |
| `qr-session.js`, module comment | "A desktop has no SIM … the address the browser sends is a LAN or VPN address no PGW ever assigned" | Right in general; wrong for a tethered laptop, whose public address is the phone's. That case is the reason for consequence 1. | Unchanged in code; recorded here |

## 6. Proposals — not made, because they change behaviour or need a decision

| # | Proposal | Why not now | Evidence |
|---|---|---|---|
| P1 | Stop deriving `LTE` from `effectiveType`: declare `GS_2G3G` for every `cellular`, or add a generation-less value to the SAS vocabulary. | Changes the declared value; pinned by tests, the e2e script, gate H22 and `cellular-bearer-login.md` §2. | Netinfo, "Effective connection types"; section 5.2 |
| P2 | Require `nonce`, `openid` in `scope`, and a well-formed `code_challenge` (43–128 unreserved characters). | Same reason as Android P3: ICM r4.2 makes these "should". | RFC 7636 §4.2 |
| P3 | Refuse userinfo and a fragment in the authorization URL and in `redirect_uri`. | Same reason as Android P4. W26 already keeps them out of log lines. | `number-verification.js:163-206` |
| P4 | Let the page pass its `redirect_uri` and compare the callback URL's origin and path with it. | New input; the callback page is by construction at its own address. Android P5. | RFC 9700 §2.1 |
| P5 | Stop carrying the operator token in the query (Android P12). Web-specific cost: the URL is also a history entry. Short of the protocol change, navigate with `location.replace` on the token path. | Protocol decision shared by the gateway and three SDKs; `replace` changes what the Back button does. | `number-verification.js:227-235,275`; RFC 9700 §4.3 |
| P6 | `QrSessionClient` and `SessionTupleClient` accept any scheme and any query in `baseUrl`. Require https with a lab switch, as the authorization URL does. | Would break the lab scripts and tests on `http://127.0.0.1`. Android P8. | `qr-session.js:282`, `session-tuple.js:159` |
| P7 | A `signal` option for `poll()`, `status()` and `send()`. | New option. The deadline bounds the poll today. Android D5 is the reason to want it. | `qr-session.js:386` |
| P8 | A lower bound for the poll interval and a back-off on 429 / 503. | Needs a number nobody has decided; the existing test polls at 1 ms. | `qr-session.js:387-389` |
| P9 | Check `state` on an error callback as well. RFC 6749 §4.1.2.1 puts `state` on the error response when the request carried one. | Both outcomes are refusals, so nothing is approved either way; the Android SDK reports the server's error without the check, and whether the gateway always echoes `state` on errors should be confirmed first. | `number-verification.js:335-349` |
| P10 | A helper that removes the code from the address bar and the history entry once read, and `response_mode=form_post` on the server. | The README now shows `history.replaceState`; doing it inside the parser would be a side effect in a pure function. | RFC 9700 §4.3.1 |
| P11 | Decide what desktop browsers may do on the network-based path (section 5.2, consequence 1). | A stricter default refuses every iPhone; a looser one is today's. Owner's call, with the bank's step-up policy. | Lit. README finding 9 |
| P12 | Agree one `response_mode` with the Aggregator for the web, and give the gateway a `vp_token:` grant if it is ever to play the Aggregator. | Section 8; outside this package. | W3C DC draft §6.5, §6.6 |
| P13 | Ship the server-side clients (`QrSessionClient`, the `apiKey` option of `SessionTupleClient`) under a separate entry point so a bundler cannot pull them into a page by accident. | Moves exports; this change is additive only. | section 7, C5 |
| P14 | Remove the type-only `AccessTech` re-export from `qr-session.d.ts` (it names a value of another module as a type), and raise the package version (still `0.3.0`). | Removing a declaration is not additive; the version is the owner's. | `qr-session.d.ts`, `package.json` |

## 7. What a page SDK cannot do

| # | Cannot | Because | Where it lives instead |
|---|---|---|---|
| C1 | Choose the bearer or wait for one | No interface API in a browser (owner list; `cellular-bearer-login.md`). | Native SDKs; QR hand-off |
| C2 | See which route a request took, a VPN, a proxy or relay, the SIM, a second SIM, roaming, the translated source port | Not exposed. iCloud Private Relay is reported to break the network-based path (Lit. README finding 13). | The operator's answer; open item P-H8 for the port |
| C3 | Follow, count, time or stop the hops of the authorization navigation, or refuse an https → http hop | The browser follows redirects of a navigation; the page that started it is gone. | Operator and bank: https on every hop (Lit. README finding 14); the bank's own page timeout before it navigates |
| C4 | Prove to the operator that the user agreed, or which site started the request | A `prompt=none` navigation can be started by any page of a registered client. Lit. README #23 names this as the first trust defect of web sign-on. | The authorization server: registered confidential client, exact `redirect_uri`, PKCE, consent — and no endpoint that returns a number to an unauthenticated caller |
| C5 | Keep a credential | Page script and page traffic are readable by the person at the browser. Lit. README #23: 69.4% of measured sites exposed developer credentials. | `QrSessionClient` and any `apiKey` run on the bank's server. The class comment and the README now say so; the README example used to show the opposite |
| C6 | Call the SAS from another origin | The gateway configures no CORS; a JSON POST with custom headers needs a preflight the server does not answer (Fetch standard, not re-read for this audit). | Same-origin proxy at the bank, or the bank's server |
| C7 | Read carrier ids, run TS.43 / EAP-AKA, read a SIM token | No web API. The guide's Step 1.1 is Android code. | The OS, through the Digital Credentials API |
| C8 | Verify the Aggregator's authorization JWT or the SD-JWT | No JOSE code, and not the page's job (OT guide §5.1, §8). | OS / Aggregator |
| C9 | Use the Digital Credentials API silently, in Firefox, or inside an Android WebView or an iOS in-app web view | The draft requires transient user activation; MDN compat data lists Chrome 141+, Safari 26+, no Firefox, no WebView. | Native SDK inside apps; OTP elsewhere |
| C10 | Prove any browser behaviour | The tests run on Node. | Section 11 |

**QR hand-off and RFC 10027.** Lit. README finding 15 asks for the hand-off to be checked
against RFC 10027 §6.1. That check belongs in `docs/design/camara-qr-handoff.md`; this is
only the part the web half touches. §6.1.2 short-lived codes and §6.1.3 one-time codes
are the server's (120 s, single claim). §6.1.4 unique codes: the id is a UUID and the
SDK now refuses to render anything but `silentauth://qr-session/<that id>` (W12).
§6.1.15 "authenticate then initiate": `create()` needs the bank session's bearer and the
tenant key, which is why it must not run in a page (C5). §6.1.1 proximity: nothing in the
web half establishes that the phone that claims is near the desktop that shows the code;
whether the design needs it is a question for that design note.

## 8. SIM-based on the web — what was added, and one conflict

Standard path (OT guide Steps 1–3): the backend gets a credential from the Aggregator,
the OS shows a consent sheet and returns an SD-JWT under
`data.vp_token["<aggregator-id>"][0]`, the backend exchanges it. The guide's code is
Kotlin; for the web its Appendix A says only that the app front end calls
`navigator.credentials.get` where Android calls `CredentialManager.getCredential`.

| Added (ES2020, tested on Node) | Does | Source |
|---|---|---|
| `digitalCredentialRequest(answer, { nonce })` | Builds `{"requests":[{"protocol":"openid4vp-v1-unsigned","data":{…}}]}`; checks `format`, `id`, `vct_values`, `credential_authorization_jwt`, `response_type`, `response_mode`, `nonce`; accepts the credential object, an OpenID4VP request, or a full envelope, as text or object; maps `{error, fallback_options}` to a result with `eligible === false`. | OT guide Steps 1.3, 1.4, 2; Android PNV |
| `simCredentialToken(credential, aggregatorId)` | Strict extraction of `data.vp_token[id][0]`; the OS error object becomes a typed refusal; own properties only; the token is returned untouched. | OT guide Step 2; Android PNV error object |
| `DigitalCredentialError` | One catch for the fallback; code and rule name in the message, never a token; the other side's text bounded and non-enumerable. | — |
| `requestSimCredential` (existing) | W21, W22, W23 above. | W3C DC draft, `DigitalCredentialGetRequest`, §2.2 |
| `strict-json.js` (internal) | Refuses repeated members, text around the value, more than 256 KiB or 32 levels. | Same rules as Android `JsonTree` |

Differences from the Android helpers, all forced by the platform:

- The browser API takes objects, not JSON text, so there is no "byte for byte" embedding:
  the Aggregator's object is passed as parsed. Text input goes through the strict reader;
  an object the page already parsed is re-read through its JSON text so the same limits
  apply, but a repeated member in the original text is then already lost.
- `response_mode` may be `dc_api` **or** `dc_api.jwt` (Android accepts `dc_api` only).
  See the conflict below.
- The result of `digitalCredentialRequest` is a frozen object, not a class;
  `JSON.stringify` of it prints ids and codes, not the authorization JWT or the nonce.

**The conflict.** Two documents this audit opened disagree, and only a browser can say
which one a page meets:

| | Says |
|---|---|
| OT guide Step 1.4 and Step 2; Android PNV | The request has `response_mode: "dc_api"`; the answer is `data.vp_token["<id>"][0]`, an SD-JWT in the clear (its sensitive part is encrypted inside). |
| OpenID4VP 1.0, Appendix A.2 | `dc_api` when the response is not encrypted, `dc_api.jwt` when it is; then the answer carries `response`, an encrypted JWT. Both are valid. |
| W3C DC draft of 4 December 2026, §6.5 "Validate request data" | For `openid4vp-v1-unsigned` (and the signed forms) the user agent returns failure when `response_mode` is not `dc_api.jwt`. |
| same, §6.6 "Validate response data" | For those protocols the user agent returns failure when `data` has an own property `vp_token`, or has neither `response` nor `error`. |

Read together: a browser that implements the December draft refuses the guide's request
before any sheet is shown, and would refuse the guide's answer too. The guide's shape
then works only through Android's `CredentialManager`, i.e. in a native app. Whether
Chrome 141+ and Safari 26+ enforce §6.5 today was **not** tested (B9).

What the code does about it: nothing is guessed. The contract of this task asks for the
guide's shapes, so a bare credential object is wrapped with `dc_api`, as the guide
builds it. A request the backend built with `dc_api.jwt` passes the same checks, the
result says which mode it carries (`responseMode`), and for an encrypted answer
`simCredentialToken` refuses with the rule "the answer is encrypted (data.response):
send data to the backend as it is". The decision — which mode the Aggregator issues for
web callers, and who decrypts — is P12.

Where the token goes is the same as on Android (that audit, section 6): to the bank's
backend and from there to an Aggregator. The gateway has no `vp_token` grant, and the
SD-JWT must not be passed as `operatorToken` to `startAuthorization`: that login hint is
a bare TS.43 token. The comments of `digital-credential.js` and `withOperatorToken` say
so.

## 9. Declarations (`.d.ts`) against the code

Found at `3fa6afe`:

| Mismatch | Effect |
|---|---|
| `qr-session-state.js` had no `.d.ts`, and is not in the package `exports`. `qr-session.d.ts` declared `QrState` as a type only. | A consumer could not import the `QrState` values at all. Now re-exported from `qr-session.js` and declared as value and type. |
| `QrSessionClient.headers()` and `.exchange()` exist and were not declared. | Callable from JavaScript, an error in TypeScript. |
| `CellularUnavailableError` and `SimCredentialUnsupportedError` take a constructor argument that was not declared. | `new CellularUnavailableError('WIFI')` did not type-check. |
| `QrSessionClientOptions.onError` and `PollOptions.onTick` did not allow `null`, the JavaScript default. | Passing the documented default was a type error. |
| `requestSimCredential`: `data: unknown` in, `data: unknown` out. | Hid W21 / W22 from the type checker. |
| No declaration carried `@throws`; four JavaScript functions and five methods that throw had none either. | The error classes were not part of the documented surface. |

`test/declarations.test.mjs` (26 tests) now fails when: a module has no `.d.ts`; the
package `exports` pair a `.js` with another `.d.ts`; a runtime export has no value
declaration, or a value declaration has no runtime export; the kind differs (`const`,
`function`, `class`); a function, method or constructor differs in its number of
parameters or in which are optional; a public method or getter is undeclared, or a
declared method does not exist; the `@throws {Class}` tags of a function, method or
class differ between the two files. Four parameters are optional in the code only so
that a missing argument is reported as a rule; the types require them, and the test
lists these four by name. The reader is itself tested on a synthetic declaration with
one missing, one phantom and two mismatched entries.

It reads text; it is not a type checker. As a one-off, outside the test suite, a
consumer file using every export was compiled with `tsc` 5.9.3 `--strict` against the
eight `.d.ts` files: no error, and six deliberately wrong calls marked
`@ts-expect-error` were each rejected.

On first run 22 of the 26 tests failed. Ten of those were this change's own doing: nine
for the three modules it had just added without declarations, one for a mistake in the
reader's own test. The other twelve were in the five modules that existed before, and
are the table above — except that the export test of `qr-session.js` failed only for
the two names this change had added to it.

## 10. Changes needed in files this task does not own

None is required for the fixes.

| File | Change | Why |
|---|---|---|
| `sdk/ue-android/…/QrSessionClient.java` | Treat a non-2xx answer as no verdict; accept only a bare `true` / `false`; refuse a repeated member. | Section 4, last paragraph: W9 and W10 exist there |
| `sdk/ue-android/…/AuthorizeUrl.java` (`query`) | Do not put the repeated parameter's name into the message. | W5; the name is text from the URL |
| `sas-api/…/oauth/AuthorizeResource.java`, discovery document | Send `iss` on authorization responses, success and error, and publish `authorization_response_iss_parameter_supported`. | RFC 9207 §2, §3. `rg -n "iss=\|authorization_response_iss" sas-api/src/main/java/et/restlink/sas/oauth` → one hit, a comment on the access token's `iss` claim; nothing on the authorization response. So `requireIssuer` cannot be used against the gateway today |
| `sas-host` configuration | Decide: CORS for `/session-tuple` (and which headers), or document that browsers reach the SAS only through the bank. | C6 |
| `docs/design/cellular-bearer-login.md` §2, §3 | The web SDK does not send `X-Sas-Access-Tech`; "never guess upward" does not hold for the web's LTE label. | Section 5.2, 5.3; P1 |
| `docs/design/camara-qr-handoff.md` | Say where the desktop half runs (the bank's server); record the RFC 10027 §6.1 check, proximity included. | C5; section 7 |
| `docs/design/camara-nv2-device-sdk.md`, `sdk/README.md` | Link to this audit; list `@restlink/ue-sdk-web/digital-credential`. | — |
| `docs/research/literature/` | Add the five sources read from the network (table at the top), the W3C DC draft first: index #46 lists it as "link only". | The conflict of section 8 rests on it |
| `scripts/sdk-e2e/nv2-web-e2e.mjs` | No change needed: it uses an https `redirect_uri`, checks `access_denied` and does not touch the QR client. Worth adding once the gateway sends `iss`: one case with `expectedIssuer`; and one case with a forged `state`. | Read, not run (it needs both packaged dists) |
| `docs/BUILD.md`, task baselines | `ue-web` test count 43 → 138. | — |

## 11. Browser test list (none of this is proven yet)

| # | Test | Expect |
|---|---|---|
| B1 | Android Chrome, Wi-Fi + mobile data on: `startAuthorization` without a token | `CellularUnavailableError` (the browser reports Wi-Fi); nothing sent |
| B2 | The same call from inside an `<iframe>` | The frame navigates, not the page; record what the operator's server sees and whether the callback page loads in the frame |
| B3 | An authorization server that redirects through one plain-HTTP hop, Chrome 154+ | The browser's warning before the hop; record what the callback page receives if the user goes back |
| B4 | `QrSessionClient` / `SessionTupleClient` from a page, server answers `307` to another origin | The promise rejects; the second origin logs no request (confirms W17 / W19 outside Node) |
| B5 | Force a DNS failure, a TLS failure and a timeout in Chrome, Safari, Firefox | The rejection's `message` holds no query string and no header value |
| B6 | `SessionTupleClient.send` from a page on another origin than the SAS | Blocked by the browser until the SAS answers the preflight; record the console text |
| B7 | Android Chrome on mobile data with a VPN on; then tethered through another phone | Record `connection.type` in each case |
| B8 | iOS Safari on mobile data, with and without iCloud Private Relay | `UNKNOWN`; without relay the operator answers with a code, with relay `access_denied` |
| B9 | `requestSimCredential` in Chrome 141+ on Android with a guide-shaped request (`dc_api`), then with `dc_api.jwt` | Which of the two the browser accepts; for the accepted one, the exact shape of `credential.data` (section 8) |
| B10 | The same in Safari 26+, and inside an Android WebView and an iOS in-app web view | Safari: as B9. Web views: `SimCredentialUnsupportedError` ("Digital Credentials API not available") |
| B11 | `requestSimCredential` outside a click handler; then dismiss the sheet; then abort the signal | `NotAllowedError`, `NotAllowedError`, `AbortError` — each reaches the page's `catch` |
| B12 | Desktop Chrome and Firefox: `detectAccessTech()` | `UNKNOWN` |
| B13 | Callback page: `parseAuthorizationCallback(location.href, …)`, then `history.replaceState` | The code is gone from the address bar and from the Back entry |
| B14 | A strict Content-Security-Policy with Trusted Types on the bank page, all modules loaded | No violation: the SDK creates no markup and no script |

## Proposals implemented (2026-12-10) — authorization path

`number-verification.js` and its `.d.ts`; additive API only. Tests:
`test/authorization-hardening.test.mjs` (15 tests; 11 failed before the change, 4 guard
unchanged behaviour and passed before — one of them, "without a history to edit it is a
TypeError", passed only because the helper did not exist yet).

| P | Done | Test (red before the fix) |
|---|---|---|
| P3 | `parseAuthorizeUrl` refuses userinfo and a fragment in the URL and in `redirect_uri` (RFC 9110 §4.2.4; RFC 6749 §3.1.2). An empty fragment (`…#`) is caught on the raw text, since `URL.hash` is `''` for it. Nothing is navigated. | "H2: userinfo and a fragment are refused…", "H2: nothing is navigated…" |
| P4 | `parseAuthorizationCallback(…, { redirectUri })`: the callback must be at it — scheme + host (case ignored) + effective port (RFC 9110 §4.2.1–§4.2.3) + exact path; else `invalid_response`. A `redirectUri` that is not absolute is a `TypeError`. Without it, unchanged. | "H3: redirectUri matches by scheme, host, effective port and exact path" |
| P6 (Android) | `expectedIssuer` keeps its name; its meaning is aligned with Android and iOS: the callback must carry `iss` equal to it (RFC 9207 §2.4), so a missing `iss` is now `invalid_issuer` without `requireIssuer`. `requireIssuer` is kept, marked deprecated, and changes nothing (still a `TypeError` without `expectedIssuer`). | "H4: with expectedIssuer a callback without iss is refused" |
| P9 | `state` is checked before the OAuth error: an error callback without this request's state is `invalid_state`. The gateway echoes `state` on every error redirect (`AuthorizeResource.redirectError`). | "H5: an error callback without state, or with another, is a state mismatch" |
| P5 | `withOperatorToken` and the `operatorToken` option are `@deprecated` (JSDoc and `.d.ts`), pointing to CIBA / JWT bearer in `sdk/bank-backend`. The token path navigates with `location.replace` when the location has it (a location with `assign` only still works). `parseAuthorizationCallback(…, { method })`: with `OPERATOR_TOKEN`, `invalid_request` is `operator_token_not_accepted` (contract C2); also exported as `OPERATOR_TOKEN_NOT_ACCEPTED`. | "H8: a refused device token is a distinct outcome…", "H8: the token path replaces the history entry…" |
| P10 | `clearCallbackFromHistory({ location, history })`: removes `code`, `state`, `iss`, `error`, `error_description`, `error_uri` from the address bar and the history entry with `history.replaceState` (RFC 9700 §4.3.1), keeping other parameters and the fragment. The parser stays pure; the README example uses the helper. | "H13: clearCallbackFromHistory removes the response…", "H13: error parameters are removed too…" |

Changed existing tests (`number-verification-hardening.test.mjs`): "W7: iss is compared…"
accepted a callback without `iss` when `expectedIssuer` was set — it now expects
`invalid_issuer`; "W26: credentials in the authority never reach that log line" parsed a URL
with credentials — it now expects the refusal, which does not echo them.

Not applicable to this package (the items exist for Android and iOS only): the https → http
hop, two `Location` headers and the redirect host allow-list (the browser follows redirects;
the page never sees them), the monotonic budget and the bounded token source
(`number-verification.js` has no budget and no token source: the page receives the token as a
string). The one wall-clock budget in the package is `QrSessionClient.poll` in
`qr-session.js`, which belongs to another task: moving it to `performance.now()` is listed as
a change needed there.

Totals: `node --test` — 153 tests, 153 pass (was 138).

Decided not to do now:

- **P1** (stop deriving `LTE` from `effectiveType`): pinned by gate H22 and an owner decision.
- **P2** (require `nonce`, `openid`, a well-formed challenge): same reason as Android P3.
- **P11** (desktop browsers on the network path) and **P12** (`response_mode` with the
  Aggregator): owner / Aggregator decisions.
- P6–P8, P13, P14 are outside this task.

## Proposals implemented (2026-12-10) — QR hand-off and tuple clients

Scope: `qr-session.js`, `session-tuple.js`, `safe-text.js`, a new `server.js`, and
`package.json`, together with the gateway's QR relay mitigations (RFC 10027 §6.1.16,
§6.1.17). Tests: `test/qr-hand-off-rules.test.mjs` (16, written first; 13 of the first 14
failed before the change, e.g. "polled 341 times in 600 ms", "Missing expected exception"
for an `http:` base URL, "Cannot find module …/src/server.js"; the two monotonic-clock
tests failed with "the step ended the poll after 2 request(s)" and a 60 s run; the
status-read test only guards behaviour that did not change). The declarations test
covers `server.js` (3 more checks).

| Proposal | Done | Where |
|---|---|---|
| P6 https base URL | Yes. `checkedBaseUrl` (exported from `session-tuple.js`): absolute `https:` with a host; `http:` only with `allowInsecureHttp: true`; userinfo, a query or a fragment refused in every mode. `TypeError` from both constructors. Unit tests on `http://127.0.0.1` pass the switch; `scripts/sdk-e2e/nv2-web-e2e.mjs` does not construct either client, so it needed no change. | `session-tuple.js` |
| P7 `signal` | Yes. `status(id, {signal})`, `poll(id, {signal})`, `SessionTupleClient.send({signal})`; an aborted signal rejects with its reason before any request; the poll's pause ends at once on abort. The caller's signal and the per-request timeout are joined by hand (`linkedSignal`; `AbortSignal.any` is not in Node 18). | `qr-session.js`, `session-tuple.js` |
| P8 poll floor and back-off | Yes. Floor 250 ms (`MIN_POLL_INTERVAL_MS`). After a 429 or 503: a delay-seconds `Retry-After` (RFC 9110 §10.2.3; RFC 6585 §4 for 429) is honoured, else the pause doubles per busy answer in a row up to 30 s (`MAX_BACKOFF_MS`); both are cut at the deadline. `status()` reports `retryAfterSeconds`. The HTTP-date form is ignored (back-off instead). | `QrSessionClient.poll` |
| Monotonic poll deadline (coordinator, same reason as Android P7) | Yes. The deadline is read from `performance.now()` where it exists, else `Date.now()`; `clock` constructor option is the seam. A one-hour step of `Date.now` during a poll no longer ends it. | `QrSessionClient.poll` |
| P13 server entry point | Yes. `./server` (`src/server.js` / `.d.ts`) re-exports `QrSessionClient`, `QrState`, `MIN_POLL_INTERVAL_MS`, `MAX_BACKOFF_MS`, `SessionTupleClient`, `AccessTech`. Additive: `.` and `./qr-session` are unchanged. | `package.json`, `src/server.js` |
| P14 version / type-only re-export | Version raised 0.3.0 → 0.4.0. The type-only `AccessTech` re-export in `qr-session.d.ts` is **kept**: removing a declaration is not additive. It is now documented in place. | `package.json`, `qr-session.d.ts` |
| Initiator and binding code (new, contracts C3, C4) | `create({initiator})` validates `device` / `location` (1-64 code points; no Cc, Cs, line separators, bidi controls, `<` `>`; no other member) before sending; the answer's `bindingCode` is returned when it is two digits, `null` when absent, and any other value refuses the answer. `status()` never reports a code. | `QrSessionClient.create`, `safe-text.js isDisplayableText` |

Not done, and why:

- Phone-side `initiation()` / binding-code claim: a browser cannot claim (it has no
  SIM and cannot pin a socket), so the phone-side items live in the Android and iOS SDKs.
- `create({signal})`: the task named `poll`, `status` and `send`; the create request is
  bounded by `timeoutMs` as before.
- The client-side initiator rule is stricter than the gateway's C3 input rule (it also
  refuses bidi controls and separators). The gateway should apply the same rule, or a
  bank could open sessions the phones refuse to describe.

Evidence: `node --test` — 157 tests, 157 pass (was 138).

## SIM-based first, network fallback: `silentLogin` (2026-12-09)

Owner decision of 2026-12-09: every device SDK tries the SIM-based route (v2) first and
falls back to the network-based route (v1). Scope here: a new module `silent-login.js` /
`.d.ts`, exported as `./silent-login`; `package.json` 0.4.0 → 0.5.0. Nothing else in the
package changed: `startAuthorization`, `parseAuthorizationCallback` and the deprecated
`withOperatorToken` behave as before.

**What it does.** `silentLogin({mode, operatorTokenSource, backend, simBudgetMs,
authorization, signal})`:

- v2: the source (an async function the page supplies) is asked for a GSMA TS.43
  temporary token within `simBudgetMs` (default 10 s), raced against a signal joined from
  the caller's signal and the budget (`linkedSignal`); the timer is always cleared. A
  non-blank token goes to `backend.withOperatorToken(token)`: the bank backend presents
  it to the gateway (JWT bearer `sub=operatortoken:<token>` or CIBA
  `login_hint=operatortoken:<token>`, contract B1, `sdk/bank-backend`) and answers with its verdict. `null`/`undefined` means the token could not
  be redeemed. A false verdict is an answer, not a fallback.
- v1: `backend.startNetworkLogin()` returns the request the bank built and
  `startAuthorization(url, authorization)` navigates; the call resolves
  `{path: 'NETWORK', navigated: true, simReason}` just before the page leaves. The
  callback page is unchanged.
- Reasons for moving to v1 (exact strings, shared with the Android and iOS SDKs):
  `no_token_source`, `no_token`, `token_source_failed`, `token_source_timeout`,
  `token_unusable`. Nothing else moves the call: a backend exception (the bank is
  unreachable) and the caller's abort end it as they are.
- All routes failed: `SilentLoginError {simReason, networkError}`, codes only.
  `networkError` on the web is one of `cellular_unavailable`,
  `invalid_authorization_request`, `navigation_failed`; an operator refusal
  (`access_denied`) still arrives on the callback page, after the navigation.

**Fail closed and privacy.** The token never enters a URL: the orchestrator passes
`operatorToken: null` to `startAuthorization` and refuses (`TypeError`) an
`authorization.operatorToken`, so the deprecated `/authorize` hint cannot be reached
through it. The source's own error is dropped (not kept as `cause`), because a source
may put anything in its message. Error messages and `JSON.stringify` of results and
errors carry codes only; an unknown code given to `SilentLoginError` becomes
`unknown_error`. A configuration mistake (unknown mode, a backend method the mode needs
missing, a budget outside 1..2^31-1 ms — Node's `setTimeout` turns a longer delay into
1 ms (`TimeoutOverflowWarning`, seen on Node 26) — or an unknown `bearerPolicy`) is a
`TypeError` before the source or the backend is called, so it is never reported as a network-based failure after v2 ran.

**What a page can honestly claim.** A plain browser has no operator token to offer
(section 7, C7: no web API reads a SIM token; the Digital Credentials answer is an
Aggregator's SD-JWT, not a TS.43 token). The v2 route is therefore only reachable when
the page runs in a container that supplies a source — an operator or bank app's webview
with a native bridge. Everywhere else `silentLogin` reports `no_token_source` and runs
v1, which keeps the limits of section 5: the page cannot pin the radio and does not learn
the route its request took.

**Decisions the contract left open (web only).**

- Result shape: the SIM-based result also carries `simReason: null`, so every result has
  the three fields of contract S3; the NETWORK result has no `answer` (the verdict is
  produced on the callback page).
- `networkError` codes for the failures that happen before the page leaves are new and
  web-specific: `invalid_authorization_request` (a `TypeError` from `startAuthorization`)
  and `navigation_failed` (any other exception of the navigation).
- The source is called as `source({signal})` and may also return a plain string; a
  non-string answer counts as `no_token`. A token is trimmed before it reaches the
  backend, as `withOperatorToken` already did.

Tests: `test/silent-login.test.mjs`, 30 tests, written first and run against a stub that
exported empty constants (30 of 30 failed, e.g. "Expected values to be strictly
deep-equal: + {} - {NETWORK_ONLY: …}"); the unknown-`bearerPolicy` row was added later
and failed ("TypeError expected") before the check was added. The declarations test
covers `silent-login.js` (4 more checks; they failed until the `.d.ts` and the package
entry existed). Mock timers prove the default 10 s budget and that no timer survives a
finished call. Evidence: `node --test` — 205 tests; 204 pass. The one failure is
`Q7` in `test/qr-hand-off-rules.test.mjs`, which pins the package version at 0.4.0
(see the list below); with that assertion updated to 0.5.0 all 205 pass.

**Changes needed in files this task does not own.**

- `test/qr-hand-off-rules.test.mjs`, test `Q7`: expect version `0.5.0` (title and
  assertion), and add `'./silent-login'` to the list of entry points that must stay.
- `sdk/ue-web/README.md`, the import table at the top and Step 0 ("Package … 0.4.0"):
  add `@restlink/ue-sdk-web/silent-login` and raise the version.
- No browser run yet: add to section 11 a webview run with a bridge source (v2 →
  `SIM_BASED`) and a plain mobile browser run (→ `no_token_source` → v1).
