# Android device SDK audit — CAMARA r4.2, network-based and SIM-based (2026-12)

Module: `sdk/ue-android` (`et.restlink:ue-sdk-android`, Java 8 bytecode, no runtime
dependency, compiled without `android.jar`). Audited at commit `44fcaa7`; the fixes and
additions described here are in the same change as this document.

**What this audit is and is not.** It is a source review plus JVM tests against fakes.
No handset was used: every statement about how Android behaves is marked either with
the document it comes from or as *device test* (section 8). The SDK has not met a real
radio yet; section 8 is the list to run first.

Sources, all under `docs/research/literature/` unless a path is given:

| Short name | File |
|---|---|
| NV r4.2 | `2026-camara-number-verification-r4.2-v2.1.1.yaml` |
| ICM r4.2 | `2026-camara-icm-r4.2-security-interoperability.md` |
| OT guide | `2026-camara-number-verification-r4.2-operator-token-acquisition.md` |
| Android PNV | `2026-android-phone-number-verification-implement.txt` |
| RFC 7636 / RFC 9700 | `2015-ietf-rfc7636-pkce.txt` / `2025-ietf-rfc9700-oauth-security-bcp.txt` |
| Lit. README | `README.md` (index #16, #17, #18, #21 and "Top findings") |
| Owner list | `docs/request-sdk-camara-v2-upgrade.md` |

Code references are `File.java:line` in
`sdk/ue-android/src/main/java/et/restlink/uesdk/android/`, after the change.

## 1. Result

| | Count | Where |
|---|---|---|
| Defects found and fixed, each with a test seen failing first | 13 | section 3 |
| Additive API for the SIM-based path (no existing signature changed) | 4 public classes | section 6 |
| Hardening proposals **not** made (they change behaviour) | 15 | section 4 |
| Things a zero-dependency jar cannot do | 8 | section 5 |
| Tests in the module | 91 → 148 | `mvn -o -f sdk/pom.xml test` |

The network-based path was sound in its main line: the request leaves on a requested
cellular `Network`, redirects stay on it, the callback is released on every path, and
nothing on the device means "verified". The defects were at the edges: what a hostile
or broken server can put into an exception message, an unchecked exception that
escapes the app's fallback, time limits that were not limits, and the older
QR / session-tuple clients, which had not had the same care.

## 2. Topic by topic

Status: **OK** compliant as found · **Dn** defect, fixed (section 3) · **Pn** proposal,
not made (section 4) · **Tn** needs a handset (section 8).

| Topic | Finding | Evidence | Status |
|---|---|---|---|
| Cellular selection with Wi-Fi up | `requestNetwork(TRANSPORT_CELLULAR + NET_CAPABILITY_INTERNET)`; every hop opened with `Network.openConnection(URL)`; `bindProcessToNetwork` never used. Matches the owner list ("select correct cellular network when Wi-Fi is also active") and Lit. README #18 (a request can bring cellular up beside the default network). | `CellularNetworkRequest.java:82-87`, `CellularBearer.java:225` | OK, T1 |
| Capability check | The request names transport and capability, so the granted network satisfies both by construction. The older lookup path (`CellularBearer.bind`) checked cellular + internet but accepted a VPN that runs over cellular. | `CellularBearer.java:338-353` | D13 |
| `requestNetwork` lifecycle: callback always unregistered | Unregistered on timeout, on a lost network, on a radio below the requirement, on interrupt, and by `CellularBearer.close()`, which `NumberVerification` calls in `finally`. A refused request (`SecurityException`, too many requests) registers nothing. | `CellularNetworkRequest.java:88-113`, `NumberVerification.java:174` | OK |
| Bounded number of outstanding requests | One per `authorize()` call, released before it returns. The platform limit is 100 per app and exceeding it throws (Lit. README #18); the throw is caught and reported as "no cellular". Test: 150 calls on mixed outcomes leave none registered. | `CellularNetworkRequest.java:88`, test `manyCallsLeaveNoRequestBehind` | OK |
| `requestNetwork` timeout | Two-argument `requestNetwork` plus a latch (works on API 24). The wait was not counted in the whole-call budget. | `CellularNetworkRequest.java:161`, `NumberVerification.java:155` | D6 |
| Dual SIM | The request has no subscription: Android grants the *default data* SIM. If the user typed the other SIM's number, the verdict is a correct "false" (Lit. README finding 11). An app can supply its own `Network` through `bearerSource`. The README's dual-SIM hint names an API this audit could not confirm (`README.md:232`). | `NumberVerification.java:405` (`bearerSource`), `CellularBearer.java:191` | P9, T5 |
| VPN | A socket bound to the requested cellular `Network` is expected to bypass a VPN, or to be blocked when the VPN is in lockdown mode; both end in the server's verdict or an `IOException`, never in a silent reroute. Not verified here. The lookup path mis-declared a VPN as cellular. | — | D13, T6 |
| Private DNS | Resolution happens on the requested network (`Network.openConnection`). A strict private-DNS host that is unreachable over cellular gives `UnknownHostException` → retry → `IOException`. Not verified. | `CellularBearer.java:225` | T7 |
| IPv6-only / 464XLAT | Nothing in the SDK depends on the address family. Whether the operator can resolve the subscriber from a /64 or from a translator address is a resolver question (Lit. README #21, secondary source). | — | T8 |
| Roaming | No roaming check. Home-routed roaming is expected to work, local breakout to fail at the server (Lit. README #21, secondary). The SDK reports the server's `access_denied`. | — | P10, T9 |
| Data Saver / background | Android may block a cellular-bound request outside the foreground (Lit. README #21, secondary). The SDK cannot see app state; run on a user action. | — | T10 |
| TLS | `HttpsURLConnection` with the platform trust store and hostname verifier; the SDK installs no `TrustManager` and no `HostnameVerifier`. Meets "HTTP/TLS connection with certificate validation" (owner list). No pinning. | `NumberVerification.java:292-313` | OK, P13 |
| Lab `http` switch | `allowInsecureHttpForLab(true)`; default off; checked on the first URL and on every hop. | `AuthorizeUrl.java:208-217`, `NumberVerification.java:208,225` | OK, P1 |
| Redirects: limit | 10 by default (0–20), then `too_many_redirects`. Vonage's SDKs use the same 10 (Lit. README #17). | `NumberVerification.java:207,237` | OK |
| Redirects: cross-host | Followed. An Aggregator's `/authorize` redirects to the operator's, so a same-host rule would break the flow; carriers differ in the number of hops (Twilio, #16). | `NumberVerification.java:207-234` | OK, P2 |
| Redirects: https → http | Refused unless the lab switch is on. It was refused with an `IllegalArgumentException`, which the app's `catch (IOException)` fallback does not catch. With the lab switch on, a downgrade is followed. | `NumberVerification.java:225-231` | D2, P1 |
| Redirects: leaving the cellular `Network` | Every hop goes through the same `Connector`; `setInstanceFollowRedirects(false)`, so the platform never follows on its own. | `NumberVerification.java:292-300` | OK |
| Redirects: other schemes (`intent:`, `ftp:`, app links) | Never loaded. Same exception problem as the downgrade. | `NumberVerification.java:225` | D2 |
| URL validation: `prompt=none` | Required. NV r4.2 says the consumer *should* send it and the provider implies it (yaml lines 50–51), so the SDK is stricter than the API text. Kept: without it a page could come back. | `AuthorizeUrl.java:97` | OK |
| URL validation: PKCE S256 | Required. ICM r4.2 only *recommends* PKCE ("Cross-Site Request Forgery Protection"); the SDK is stricter. Kept. The challenge is not checked for length or alphabet (RFC 7636 §4.2: 43–128 unreserved characters). | `AuthorizeUrl.java:94-96` | OK, P3 |
| URL validation: `state` | Required, non-blank. | `AuthorizeUrl.java:93` | OK |
| URL validation: `nonce` | Not required. ICM r4.2 asks for `state` and `nonce` handling only when PKCE is not used; the SDK requires PKCE. | — | OK, P3 |
| URL validation: `scope` | Required, non-blank; content not inspected (ICM r4.2 "Missing openid scope": clients *should* send `openid`). | `AuthorizeUrl.java:92` | OK, P3 |
| URL validation: `redirect_uri` | Required and absolute; a repeated parameter is refused. Userinfo and fragment are accepted. | `AuthorizeUrl.java:100-107,234` | OK, P4 |
| No `login_hint` injected unless asked | Added only when an `OperatorTokenSource` is configured, cellular failed or was denied, and the backend set no hint. | `NumberVerification.java:169,177`, `AuthorizeUrl.java:136-141` | OK |
| State check on the callback | Constant-time compare before the code is returned. The redirect is recognised by scheme + authority + path equal to `redirect_uri` (RFC 9700 §2.1 asks servers for exact matching, so a conforming server sends exactly that). | `AuthorizeUrl.java:156-161,192` | OK, P5 |
| OAuth error mapping | Redirect `error` → `AuthorizationException.error()`; a JSON error body → its `error`; a 2xx page → `interaction_required`; 5xx → `server_error`. The redirect `error` was copied into the message unfiltered. | `AuthorizeUrl.java:179-187`, `NumberVerification.java:242-251` | D1 |
| Timeouts | 5 s to bring cellular up, 5 s connect / 5 s read per hop, 15 s whole call. The whole-call limit did not hold against a slow body, and did not include the cellular wait. | `NumberVerification.java:148,155,303-304,322-339` | D3, D6, P7, P14 |
| Retries | One retry per hop on a transport error, never on an OAuth answer. A thread interrupt was swallowed and the retry went ahead. | `NumberVerification.java:271-290,358-365` | D5 |
| Thread safety | `NumberVerification`, `AuthorizeUrl`, the results and the new SIM-based classes are immutable. `CellularBearer.closed` is a plain field: closing from one thread while another opens is not defined. One bearer per call, so `authorize()` is not affected. | `CellularBearer.java:87` | OK, P11 |
| What is logged | Nothing: no logger is imported in `src/main`. | `rg -n "Logger\|System\.(out\|err)\|printStackTrace" sdk/ue-android/src/main` → no hit | OK |
| Exception messages / `toString` | Rule names and codes only. Leaks found: server text in `AuthorizationException`, userinfo in `AuthorizeUrl.toString()`, the scanned QR text in `parsePayload`, the request URL in the QR / tuple clients' messages. Transport exceptions are the platform's own (host name at most; the query is not in them on the JVM — *device test* for Android's messages). | section 3 | D1, D4, D7, D10, T12 |
| Process on a non-default network | `Network.openConnection` binds the one socket, whatever the process default is. The operator-token path uses `url.openConnection()` and therefore follows the process's default or bound network; that path does not depend on the bearer. `detectAccessTech` describes the default network only and is advisory. | `CellularBearer.java:223-225` | OK, T11 |
| Body size | Authorization answers are read up to 8 KiB. The QR client read without limit. | `NumberVerification.java:93`, `QrSessionClient.java:115,307-324` | D11 |

## 3. Defects fixed

Each has a test that failed before the fix; the failure text is the one observed.

| # | Defect | Why it matters | Fix | Test (class.method) and the red message |
|---|---|---|---|---|
| D1 | The redirect's `error` parameter went into the exception message as received. Only the JSON path filtered it. | The message is what apps log. A server can put a sentence there, including the number. The class comment promised "the message carries only the error code". | A value that is not a short token (`[A-Za-z0-9_.-]{1,64}`, the rule already used for JSON bodies) is reported as `invalid_response`; an empty value too. `AuthorizeUrl.java:58,179-187` | `AuthorizeUrlTest.redirectErrorThatIsNotACodeNeverReachesTheMessage` — "free text from the server is not a code ==> expected: <false> but was: <true>"; `…emptyRedirectErrorIsAnInvalidResponse` — "expected: <invalid_response> but was: <>" |
| D2 | A redirect to a URL the SDK will not load (`http` outside the lab, `ftp:`, `intent:`) threw `IllegalArgumentException`. | Unchecked, and documented as "the backend built a bad request". The server chose the hop. An app that catches `IOException` to fall back crashes instead. | `AuthorizationException("invalid_response")` with the hop's status; the hop is still never loaded. `NumberVerification.java:225-231` | `NumberVerificationTest.redirectToANonHttpHopIsARefusalNotACrash` — "Unexpected exception type thrown, expected: <…AuthorizationException> but was: <java.lang.IllegalArgumentException>" |
| D3 | The read timeout bounds one read, not a body. A server sending a byte now and then held the call far past the 15 s budget (8 KiB at one byte per 4.9 s is about 11 hours). | The app's fallback never starts; the cellular request stays registered meanwhile. | The deadline is checked between reads; a redirect's body is no longer read at all. `NumberVerification.java:308-310,322-342` | `NumberVerificationTest.aBodyThatDripsCannotOutliveTheBudget` — "the whole-call budget must end a slow body, got …AuthorizationException: authorization refused: invalid_request (HTTP 400)" after 3.0 s with a 600 ms budget |
| D4 | `AuthorizeUrl.toString()` printed the raw authority, userinfo included. | `https://user:secret@host/…` puts a credential into a log line. | Host and port only. `AuthorizeUrl.java:200-205` | `AuthorizeUrlTest.toStringNeverCarriesUserinfo` — "userinfo is a credential ==> expected: <false> but was: <true>" |
| D5 | An interrupt during the retry pause was swallowed and the next attempt ran. | Interrupt is the only way to cancel a blocking call. | `InterruptedIOException`, interrupt flag left set. `NumberVerification.java:356-365` | `NumberVerificationTest.anInterruptedCallStopsInsteadOfRetrying` — "Expected java.io.InterruptedIOException to be thrown, but nothing was thrown." |
| D6 | The wait for cellular (5 s) was outside the whole-call budget. | `budgetMs(800)` still waited 5 s. | The wait is `min(cellularTimeoutMs, budgetMs)`. `NumberVerification.java:154-155` | `NumberVerificationTest.waitingForCellularIsInsideTheBudget` — "asked the platform to wait 5000 ms of an 800 ms call" |
| D7 | `QrSessionClient.parsePayload` put the scanned text into the exception message. | The camera reads whatever is in front of it: another app's link, a Wi-Fi password. | Message without the text. `QrSessionClient.java:157-161` | `QrSessionClientTest.aRefusedPayloadIsNeverEchoedInTheMessage` — "the scanned text stays out of logs ==> expected: <false> but was: <true>" |
| D8 | `claim()` and `status()` put `sessionId` into the URL path unchecked. Only `parsePayload` checked for a UUID. | An id such as `../../session-tuple?x=` turns the request — which carries the tenant API key and leaves on the cellular bearer — into a request for another resource. | Both refuse anything but a UUID before a URL is built. `QrSessionClient.java:196,216,226-235` | `…statusRefusesAnIdThatIsNotAUuidBeforeAnyRequest` — "Expected java.io.IOException to be thrown, but nothing was thrown."; `…claimRefusesAnIdThatIsNotAUuidBeforeAnyRequest` — "the id is a path segment: nothing else may be requested ==> expected: <true> but was: <false>" |
| D9 | `QrSessionClient` and `SessionTupleClient` called `disconnect()` only on success. | A failed exchange left the socket to the garbage collector; on a pinned bearer that also holds the radio. | `try/finally`. `QrSessionClient.java:276-303`, `SessionTupleClient.java:80-109` | `QrSessionClientTest.theConnectionIsReleasedWhenTheExchangeFails` — "a failed exchange must not leave a socket behind ==> expected: <1> but was: <0>"; `SessionTupleClientTest.theConnectionIsReleasedWhenThePostFails` — same text for "post" |
| D10 | A `Connector` returning `null` gave a `NullPointerException`; the "not HTTP" message carried the full URL (session id included). | Unchecked exception past the fallback. | `IOException` with a fixed message. `QrSessionClient.java:272-274`, `SessionTupleClient.java:76-78` | `…aConnectorThatReturnsNothingIsATransportFailure` (both classes) — "Unexpected exception type thrown, expected: <java.io.IOException> but was: <java.lang.NullPointerException>" |
| D11 | `QrSessionClient` read the answer without limit. | Memory exhaustion from one response. | 64 KiB cap; a longer answer is "no verdict". `QrSessionClient.java:115,305-325` | `…anOversizedAnswerIsNotReadToTheEndAndIsNoVerdict` — "read 4194306 bytes of a 4 MiB answer" |
| D12 | The flat JSON reader returned the fields read so far when the object was cut off; the comment said "truncated: refuse". | `{"devicePhoneNumberVerified":true,"state":"RESOLVED"` without the closing brace read as an approval. | Empty result. `QrSessionClient.java:380-383` | `…aTruncatedObjectIsNoVerdict` — "no closing brace: refuse, do not half-parse ==> expected: <null> but was: <true>" |
| D13 | `CellularBearer.bind` and `detectAccessTech` treated a VPN running over mobile data as a cellular bearer. | The socket leaves through the tunnel; the SDK declared "cellular" to the SAS for an address the operator did not assign. The server would refuse, but the device's declaration must not be false. That Android lists a VPN's underlying transports on the VPN network is taken from the platform reference and was **not** re-read for this audit; the check is harmless if it is wrong. | A network with the VPN transport is not an operator bearer. `CellularBearer.java:62-63,338-353,391` | `CellularBearerTest.aVpnOverCellularIsNotTheOperatorBearer` — "Expected …CellularUnavailableException to be thrown, but nothing was thrown." |

Tests added that passed before any change (they pin behaviour that was right and
untested): `AuthorizeUrlTest.toStringKeepsAnExplicitPort`,
`…wellFormedRedirectErrorIsKeptAsIs`; `CellularBearerTest.aPlainCellularDefaultNetworkBinds`,
`…aVpnOverWifiIsStillNamedWifi`, `…aCellularNetworkWithoutInternetIsNotUsable`;
`CellularNetworkRequestTest.anInterruptedWaitFailsClosedAndUnregisters`,
`…aNetworkLostBeforeItIsUsedFailsClosedAndUnregisters`, `…manyCallsLeaveNoRequestBehind`;
`NumberVerificationTest.theNetworkRequestIsReleasedWhateverTheOutcome`.

Behaviour visible to an app after these fixes: three `IllegalArgumentException` /
`NullPointerException` cases are now `IOException`s; an interrupt cancels;
`claim()` / `status()` refuse an id that `parsePayload` would have refused. No public
signature changed.

## 4. Proposals — not made, because they change behaviour

| # | Proposal | Why not now | Evidence |
|---|---|---|---|
| P1 | Never follow https → http, even with the lab switch; let the lab switch cover only an `http` first URL. | Changes what the lab accepts; the lab scripts are not owned by this task. | `NumberVerification.java:225` |
| P2 | Optional host allow-list for redirect hops (`allowedRedirectHosts`). | A default list would reject a conforming Aggregator → operator chain. Useful once the pilot's hosts are known. | Twilio #16: carriers differ in hops |
| P3 | Require `nonce`, `openid` in `scope`, and a well-formed `code_challenge`. | ICM r4.2 makes PKCE and `openid` "should"; a conforming consumer could be refused. | ICM r4.2 "Cross-Site Request Forgery Protection", "Missing openid scope"; RFC 7636 §4.2 |
| P4 | Refuse userinfo and a fragment in the authorization URL and in `redirect_uri`. | Stricter input rule; no known backend sends either, so low risk — owner's call. | `AuthorizeUrl.java:75-108` |
| P5 | Treat any `Location` that carries `code` and this request's `state` as the callback, or compare `redirect_uri` after normalising the default port. Today `https://bank/cb` vs `https://bank:443/cb` is not recognised: the SDK loads the bank's callback over cellular (the code reaches only the bank's own host) and reports `interaction_required`. | Changes which answers are accepted. | `AuthorizeUrl.java:156-161`; RFC 9700 §2.1 |
| P6 | Let the backend pass the expected issuer and compare an `iss` parameter on the callback. | New input; mix-up defence is the backend's duty first. | RFC 9700 §4.4 |
| P7 | Use a monotonic clock for deadlines. `System.currentTimeMillis()` can step when the radio attaches and the clock is set from the network. | No defect observed; needs a clock seam to prove. Small. | `NumberVerification.java:148` |
| P8 | `QrSessionClient` and `SessionTupleClient` send the API key, the MSISDN and an operator token to whatever scheme the base URL has. Require https with a lab switch, as `NumberVerification` does. | Would break the lab scripts that use `http://127.0.0.1`. | `QrSessionClient.java:205`, `SessionTupleClient.java:74` |
| P9 | Offer subscription selection inside the SDK for dual SIM (a network specifier for a chosen `subId`). | Needs API names checked against `android.jar` and a handset; the seam (`bearerSource`) exists. | Lit. README finding 11 |
| P10 | Optional "not roaming" requirement. | A new requirement value; whether roamers are home-routed is an operator fact not yet known. | Lit. README #21 |
| P11 | Make `CellularBearer.close()` / `open()` safe across threads. | No deterministic failing test; one bearer per call today. | `CellularBearer.java:87,241-253` |
| P12 | Stop carrying the operator token in the query (`login_hint=operatortoken:`) from the device. NV r4.2 defines the SIM-based forms as CIBA or JWT-bearer from the *backend* (yaml lines 38–43); for the Authorization Code flow ICM r4.2 says a server may ignore `login_hint`. The device-driven form is a Restlink variant: it works against this gateway only, and it puts a credential into a URL (RFC 9700 §4.3 discusses credentials in URLs). | Protocol decision for the owner; the gateway and three SDKs share it. | `AuthorizeUrl.java:136-150`, `sas-api/…/oauth/AuthorizeResource.java:47,149` |
| P13 | Optional certificate pins for the authorization hosts. | Operational cost (pin rotation) is the owner's to accept. Possible with `javax.net.ssl` alone. | owner list: "certificate validation" |
| P14 | The header phase of a hop is bounded by the read timeout, not by the budget: the worst overrun is one read timeout. Ending it earlier needs a watchdog thread, which the SDK deliberately does not start. | Design rule "the SDK starts no thread". | `NumberVerification.java:301-307` |
| P15 | Cookies: `HttpURLConnection` uses the app's process-wide `CookieHandler`, if any. The SDK neither isolates nor provides one; a redirect chain that needs a cookie between hops works only if the app installed a handler, and then the cookies outlive the call. | Needs a decision on which behaviour operators need. | `NumberVerification.java:292-313` |

## 5. What a zero-dependency jar cannot do

| Cannot | Because | Where it lives instead |
|---|---|---|
| Call the Digital Credentials API | Needs `androidx.credentials`, Google Play services and an `Activity`. | App code; ~20 lines in `sdk/ue-android/README.md` |
| Run TS.43 / EAP-AKA itself | `getIccAuthentication` needs carrier privileges; on stock Android the TS.43 client is Android Telephony (Lit. README finding 1). | The OS, through the Digital Credentials API |
| Verify the Aggregator's authorization JWT or the SD-JWT | No JOSE code, and not the device's job: the OS checks the first, the Aggregator the second (OT guide §5.1, §8). | OS / Aggregator |
| Attest the device or the app (Play Integrity) | A Play services API. | App + Aggregator (OT guide §8) |
| Declare permissions or ship R8 rules | A jar has no manifest. The app declares `ACCESS_NETWORK_STATE`, `CHANGE_NETWORK_STATE`, `INTERNET`. No keep rule is needed: reflection targets framework classes only. | App manifest |
| See the translated (post-CGNAT) source port | Not observable on the device. | Open item P-H8 in `sas-host/TODO.md` |
| Know whether the app is in the foreground, or under Doze / Data Saver | No lifecycle API without `android.jar` and a component. | App: call on a user action |
| Prove any platform behaviour | Compiled against three stubs; tests run on fakes. | Section 8 |

## 6. SIM-based on Android — what was added, and where the token goes

Android's standard path (OT guide Steps 1–3; Android PNV): the app reads carrier ids,
the backend gets a credential from the Aggregator, the OS shows a consent sheet and
returns an SD-JWT under `data.vp_token["<aggregator-id>"][0]`, the backend exchanges it.

| Added (all pure Java, Java 8, tested on the JVM) | Does | Source |
|---|---|---|
| `CarrierIds.active(Object context)` → `List<Integer>` | Carrier id per active SIM by reflection, with the API-level branches of the guide; empty list on any failure; never throws. | OT guide Step 1.1, §7 |
| `DigitalCredentialRequest.fromAggregator(json, nonce)` | Builds `{"requests":[{"protocol":"openid4vp-v1-unsigned","data":{…}}]}`; checks `format`, `id`, `vct_values`, `credential_authorization_jwt`; accepts the credential object, an OpenID4VP request, or a full envelope; embeds the Aggregator's text byte for byte; maps `{error, fallback_options}` to a result with `eligible() == false`. | OT guide Steps 1.3, 1.4, 2; Android PNV "Create the OpenID4VP request" |
| `DigitalCredentialResponse.sdJwt(credentialJson, aggregatorId)` (and `parse`) | Strict extraction; the OS error object (`invalid_request`, `server_error`) becomes a typed refusal; the token is returned untouched and redacted in `toString()`. | OT guide Step 2; Android PNV response and error object |
| `DigitalCredentialException` (an `IOException`) | One catch for the fallback; message carries a code and a rule name, never a token. | — |
| `JsonTree` (package-private) | Strict reader for the two nested documents: refuses repeated members, trailing text, deep or large input. | RFC 8259 grammar |

**Why there is no `OperatorTokenSource` adapter.** It would be wrong, not merely
missing:

| | OT guide (Android standard) | This repo's device-driven variant |
|---|---|---|
| What the device holds | SD-JWT: Issuer JWT + Binding JWT; the carrier's `temp_token` is inside a JWE only the Aggregator can open (Step 2, §5.2) | the bare TS.43 temporary token |
| Who presents it | the **backend**, in a signed JWT-bearer assertion with `sub = "vp_token:<SD-JWT>"` to the Aggregator's `/token` (Step 3) | the **device**, as `login_hint=operatortoken:<token>` on `/authorize` |
| Who redeems | Aggregator decrypts, then sends `operatortoken:<temp_token>` to the operator (§5.3) | the operator's authorization server directly |

What the Restlink gateway accepts today (`rg -n "operatortoken|vp_token" sas-api/src/main/java`):
`login_hint=operatortoken:<tk>` on `/authorize` (`oauth/AuthorizeResource.java:47,149`),
on CIBA (`oauth/BcAuthorizeResource.java:33`), and `sub = operatortoken:<token>` or
`tel:` on the JWT-bearer grant (`oauth/TokenResource.java:303`). There is **no**
`vp_token` hit: the gateway plays the operator's part (it redeems a bare token) and has
no Aggregator part (it cannot open an SD-JWT). So the SD-JWT must go to the bank's
backend and from there to an Aggregator. Returning it from `OperatorTokenSource.fetch()`
would send it as `operatortoken:` to a server that cannot read it, in a URL. The class
comment of `DigitalCredentialResponse` and the README say the same.

Notes for whoever integrates:

- **Not silent.** The OS consent sheet cannot be suppressed (OT guide Step 1.4). The
  user picks the SIM; routing follows the token's `carrier_hint`, not the carrier ids.
- **Prerequisites that are not code**: a Play-certified device with current Play
  services, Android 10+ (Android PNV); the Aggregator whitelisted with Google for each
  operator (OT guide Appendix B.1); an operator entitlement server Android Telephony can
  reach (Lit. README finding 2 lists Google's requirements on it — the repo's `/ts43`
  does not speak those wire names yet).
- **A disagreement between the two sources**: Android PNV tells the app to add
  `READ_PHONE_STATE` for `getSimCarrierId()`; the OT guide (§7) says no permission is
  needed. `CarrierIds` asks for nothing and returns an empty list if the platform
  refuses. *Device test* T13.
- **One API level to check**: the guide calls `SubscriptionManager.getSubscriptionId(slot)`
  from API 29. If a handset between API 29 and 33 does not have that static method,
  `CarrierIds` reports only the default SIM's carrier (the call Android PNV makes) rather
  than nothing. *Device test* T14; fixing it properly needs `android.jar` to check names.
- The app-generated `nonce` is single use; the SDK checks only that a request carries
  one (and that it equals the app's when given). The Aggregator verifies it.

## 7. Changes needed in files this task does not own

None is required for the fixes. For the proposals: P1 and P8 need the lab scripts under
`scripts/` to keep working (`http://127.0.0.1`); P12 touches `sas-api` and the iOS and
Web SDKs; a `vp_token:` grant, if the gateway is ever to act as an Aggregator, is new
work in `sas-api/…/oauth/TokenResource.java`. `docs/design/camara-nv2-device-sdk.md`
should link to this audit and to the new README section.

## 8. Handset test list (none of this is proven yet)

| # | Test | Expect |
|---|---|---|
| T1 | Wi-Fi connected + mobile data on: `authorize()` | request leaves over cellular (operator sees the PGW address); Wi-Fi stays the default route for the rest of the app |
| T2 | Mobile data off / airplane mode / Wi-Fi only | `CellularUnavailableException` within 5 s; no request sent |
| T3 | Cellular only | same as T1 |
| T4 | 200 calls in a row, mixed outcomes | no `TooManyRequestsException`; mobile data indicator returns to idle |
| T5 | Dual SIM, data on SIM 2, number of SIM 1 typed | `devicePhoneNumberVerified: false`, not an error |
| T6 | Always-on VPN, with and without "block connections without VPN" | without: cellular request works; with: `IOException`, never a request through the tunnel |
| T7 | Private DNS strict mode with an unreachable resolver | `IOException` after the retry |
| T8 | IPv6-only APN | whatever the operator's resolver decides; record the source address the server saw |
| T9 | Roaming SIM | server verdict or `access_denied`; no hang |
| T10 | Call from the background with Data Saver on | failure within the budget |
| T11 | App that called `bindProcessToNetwork(wifi)` | T1 still holds |
| T12 | Force a TLS failure and a DNS failure | exception messages contain no query string |
| T13 | `CarrierIds.active` with no permission granted, API 28 / 29 / 30+ | non-empty on a SIM Android knows; no `SecurityException` in logcat |
| T14 | `CarrierIds.active` on a dual-SIM phone, API 29–33 | two ids; if one, see section 6 |
| T15 | Digital Credentials flow on a Play-certified phone with a whitelisted Aggregator | consent sheet; `DigitalCredentialResponse.sdJwt` returns a string; cancel → `GetCredentialCancellationException` |
| T16 | Interrupt the worker thread during `authorize()` | returns promptly with an `IOException`; request unregistered |

## 9. Parity fixes after the Web audit (2026-12-09)

The Web SDK audit (`web-sdk-audit-2026-12.md`, defects W5, W9, W10, W11 and its
section 10) found four faults of the same family still in this SDK. Each let something
other than an explicit, well-formed 2xx answer about this session be read as a verdict,
or let text from a URL reach a message. All four were present and are fixed; the Web
SDK's fixed code is the reference (`sdk/ue-web/src/qr-session.js`, `strict-json.js`,
`number-verification.js`). No public signature changed; Java 8 and zero dependencies as
before. Tests are in `QrSessionClientTest` and `AuthorizeUrlTest`; each failed before its
fix, and the text is the failure observed.

| # | Defect | Fix | Test and the red message |
|---|---|---|---|
| A1 (W9) | `exchange` read the body of any answer; for 4xx / 5xx it read the error stream and parsed it. A `401` or `500` carrying `{"state":"RESOLVED","devicePhoneNumberVerified":true}` was an approval. | An answer that is not 2xx is no answer: its body is not read, and `state` is `UNKNOWN`, `verified` null, `fallbackReason` and `decision` null. `QrSessionClient.java:323-330` | `anAnswerThatIsNot2xxIsNoVerdict` — "HTTP 199 approved a login" (the first of 11 statuses tried, 401 and 500 among them); `theBodyOfAnAnswerThatIsNot2xxIsNotRead` — "an error page is not an answer: none of it is buffered ==> expected: <0> but was: <65537>" |
| A2 (W10) | `Flat` kept every scalar as text, so `"true"` in any letter case was `true`; `fields.put` kept the last of two members of one name; text after the first closing brace and stray commas were skipped. | `Flat` reads through `JsonTree` (RFC 8259, already in this jar) and keeps the JSON type: `bool` answers for the literals `true` / `false` only, `string` for a string only, `number` for a whole number of 0 or more only. A member named twice, text around the object, or a nested value makes the whole answer unreadable. `QrSessionClient.java:391-448` | `onlyTheJsonLiteralTrueApproves` — "devicePhoneNumberVerified:\"true\" approved a login"; `aMemberNamedTwiceIsNoVerdict` — "the last of two members of one name approved a login"; `textAroundTheObjectIsNoVerdict` — "text after the object ==> expected: <null> but was: <true>" |
| A3 (W11) | The answer's `sessionId` was handed to the caller but never compared with the session claimed or polled. | `forSession`: an answer that names another session, or whose id is not a string, is no answer — verdict, reason and id are all dropped. An absent or `null` id is accepted, as in the Web SDK; the comparison ignores letter case. `QrSessionClient.java:210,228,247-262` | `theVerdictOfAnotherSessionIsNoVerdict` — "the verdict of another session approved this one" |
| A4 (W5) | `AuthorizeUrl.query` threw `parameter repeated: <name>`. The name is text from the URL. | The message is `parameter repeated`, with no name and no value. `AuthorizeUrl.java:220-240` | `AuthorizeUrlTest.aRepeatedParameterIsRefusedWithoutItsName` — "the message echoed a parameter name: parameter repeated: +251911000001" |

Two more tests guard behaviour that did not change and passed before the fixes:
`anApprovalInA2xxAnswerForThisSessionIsRead` and `anAnswerThatNamesNoSessionIsReadAsBefore`.

Not present here:

- Bad percent-encoding reaching a message (the second half of W5). `AuthorizeUrl.parse`
  and `complete` hand `query` the raw query of a `java.net.URI`, and `URI` has already
  refused a malformed escape with the SDK's own fixed message (`AuthorizeUrl.java:80-84`);
  `complete` also replaces any `IllegalArgumentException` (`AuthorizeUrl.java:173-178`).
- W12 (`qrPayload` handed to a renderer): this SDK is the phone half and never opens a
  session.

Decisions taken, to be confirmed:

- A4 prints no parameter name at all. The Web SDK prints the name when it is one of 15
  OAuth names; the rule for this task was "a rule name only".
- A3 accepts an answer without a `sessionId`, as the Web SDK does. The gateway always
  sends one (`QrSessionRequests.ClaimResponse`, `StatusResponse`), so requiring it would
  be compatible and stricter; it would have to change in the three SDKs together.
- `fallbackReason` and `decision` are still handed on as the server wrote them when they
  are strings. The Web SDK also demands the shape of a code (`[A-Za-z0-9_.-]{1,64}`);
  that was not one of the four points.
- `expiresInSeconds` is now `-1` for a quoted number, a fraction or a negative value.

Evidence: `mvn -o -f sdk/pom.xml package` — ue-android `Tests run: 157, Failures: 0,
Errors: 0, Skipped: 0` (was 148), bank-backend `Tests run: 11`, `BUILD SUCCESS`; entries
starting with `android/` in `ue-sdk-android-0.1.0-SNAPSHOT.jar`: 0.

## Proposals implemented (2026-12-10) — authorization path

Authorization path of `NumberVerification` / `AuthorizeUrl`. Java 8, zero dependencies,
additive API only; no thread started. Tests: `AuthorizationHardeningTest` (23 tests; the 15
that cover a change failed before it, the other 8 guard behaviour that did not change and
passed before). Red messages are quoted from the run before the fix.

| P | Done | Where | Test (red message before the fix) |
|---|---|---|---|
| P1 | The lab switch admits an `http` first URL and `http` → `http` hops only. A hop from https to http is `invalid_response` and is not loaded. | `NumberVerification.follow` | `anHttpsChainNeverStepsDownToHttpEvenInTheLab` — "Expected AuthorizationException to be thrown, but nothing was thrown." |
| P2 | `Builder.allowedRedirectHosts(String...)`, no default: a hop to an unlisted host (exact, case ignored) is `invalid_response` and not loaded. | `NumberVerification.follow` | `aHopToAHostOutsideTheAllowListIsNotLoaded` — "nothing was thrown" |
| P4 | Userinfo and a fragment in the authorization URL and in `redirect_uri` are an `IllegalArgumentException` before any network (RFC 9110 §4.2.4; RFC 6749 §3.1.2). A redirect hop with userinfo is `invalid_response`. | `AuthorizeUrl.parse`, `follow` | `userinfoAndFragmentAreRefusedBeforeAnyNetwork` — "expected IllegalArgumentException but was AuthorizationException" |
| P5 | The callback is matched on scheme + host (case ignored) + effective port (https 443, http 80, RFC 9110 §4.2.1–§4.2.3) + exact path. | `AuthorizeUrl.isRedirect` | `theCallbackIsRecognisedAfterDefaultPortNormalisation` — "default port ==> expected: <true> but was: <false>"; `aCallbackWithADefaultPortIsCaughtNotLoaded` — "UnknownHost bank.example" (the callback was loaded) |
| P6 | `Builder.expectedIssuer(String)`: when set, the callback (success and error) must carry `iss` equal to it (RFC 9207 §2.4, simple string comparison); missing or different is `AuthorizationException.INVALID_ISSUER`, checked before `state` and before the result. Not set: `iss` ignored. | `AuthorizeUrl.complete` | `aMissingIssuerIsRefusedWhenOneIsExpected`, `anotherIssuerIsRefusedBySimpleStringComparison` — "nothing was thrown"; `anErrorCallbackFromAnotherIssuerIsAnIssuerRefusal` — "expected: <invalid_issuer> but was: <access_denied>" |
| Web P9 | `state` is checked on an error redirect too: missing or different is `invalid_state`. | `AuthorizeUrl.complete` | `anErrorCallbackWithoutStateIsAStateMismatch`, `…WithAnotherState…` — "expected: <invalid_state> but was: <access_denied>" |
| P7 | Budgets run on `System.nanoTime()` through a package-private clock seam (`SdkClock`); the seam was first added reading the wall clock, the tests were run red, then the budget moved to the monotonic clock. | `SdkClock`, `NumberVerification` | `aWallClockStepDoesNotEndTheCall` — "SocketTimeout number verification budget exhausted"; `theBudgetRunsOnTheMonotonicClock` — "Expected SocketTimeoutException, nothing was thrown" |
| P17 | `OperatorTokenSource.fetch()` cannot be interrupted (no thread of its own); when it returns after the budget the call ends with `SocketTimeoutException` and nothing is sent. | `NumberVerification.authorize` | `aTokenThatArrivesAfterTheBudgetSendsNothing` — red only because of P7 (the fake source moves the monotonic clock); once P7 was fixed, `get()`'s own budget check already refused, so the explicit check is defence in depth. |
| P12 | `Builder.operatorTokens` and `AuthorizeUrl.withOperatorToken` are `@Deprecated` (javadoc points to CIBA / JWT bearer in `sdk/bank-backend`). Behaviour unchanged, except: `invalid_request` on the token path is `AuthorizationException.OPERATOR_TOKEN_NOT_ACCEPTED` (contract C2). | `NumberVerification.authorize` | `aGatewayThatRefusesTheDeviceTokenIsADistinctOutcome` — "expected: <operator_token_not_accepted> but was: <invalid_request>" |
| P23 | An answer with two different `Location` fields is `invalid_response` (RFC 9110 §5.3); the same value twice is one Location. | `NumberVerification.singleLocation` | `twoDifferentLocationHeadersAreRefused` — "nothing was thrown" |

Changed existing test: `AuthorizeUrlTest.toStringNeverCarriesUserinfo` parsed a URL with
userinfo to check `toString`; such a URL is now refused, so the test became
`userinfoIsRefusedAndNeverEchoed` (the refusal names the rule and not the credential).

Totals: `mvn -o -f sdk/pom.xml test` — ue-android `Tests run: 180, Failures: 0, Errors: 0`
(was 157), bank-backend 11; `android/` entries in the jar: 0.

Decided not to do now:

- **P3** (require `nonce`, `openid`, a well-formed challenge): would refuse conforming
  consumers; ICM r4.2 makes them "should".
- **P9** (dual-SIM selection inside the SDK): needs API names checked on `android.jar` and a
  handset; the `bearerSource` seam stays the way.
- **P10** ("not roaming"): whether roamers are home-routed is an operator fact not known yet.
- **P13** (certificate pins): rotation cost is the owner's to accept.
- **P14** (end the header phase at the budget): needs a watchdog thread; the SDK starts none.
- **P15** (cookies): unchanged and now documented in the README — the SDK keeps none of its
  own; `HttpURLConnection` uses the app's `CookieHandler` if the app installed one.
- P8 and P11 are outside this task.

Open: the C2 server switch (`sas.oauth.authorize.operatortoken-hint-enabled`) and C1 (`iss`
on every redirect) are made by another task; until both land, the distinct outcome and an
`expectedIssuer` configured against this gateway cannot be seen end to end.

**Review note (coordinator, 2026-12-10).** The first version of H3 compared host and effective port only,
and a scheme without a default port (`effectivePort == -1`) never matched: a `redirect_uri` with a
private-use scheme of a native app (RFC 8252 §7.1, e.g. `com.bank.app://callback`), recognised before by
its authority, stopped being caught. Such a scheme is now compared by its authority as written (letter case
ignored); test `aPrivateUseSchemeCallbackIsStillRecognised`, seen red first. Same fix on iOS
(`testAPrivateUseSchemeCallbackIsStillRecognised`).

## Proposals implemented (2026-12-10) — QR hand-off and tuple clients

Scope: `QrSessionClient` and `SessionTupleClient` only, together with the gateway's QR
relay mitigations (RFC 10027 §6.1.16 request initiation verification, §6.1.17 binding
with out-of-band data). Tests: `QrHandOffRulesTest` (14, all written first; 11 failed
against an API skeleton, e.g. "https://sas.example.et/?next=x ==> Expected
java.io.IOException to be thrown, but nothing was thrown", "expected:
<{"accessTech":"LTE","bindingCode":"07"}> but was: <{"accessTech":"LTE"}>"; the other
three only guard behaviour that did not change or passed against the skeleton).

| Proposal | Done | Where |
|---|---|---|
| P8 https for the QR and tuple clients | Yes. `https` required; `http` only with `allowInsecureHttp` (new three-argument constructors `QrSessionClient(int, int, boolean)`, `SessionTupleClient(int, int, boolean)`); userinfo, a query or a fragment refused in every mode. An `IOException` before any connection, without the URL in the message. The unit tests that used `http://127.0.0.1` pass the switch. The lab scripts needed no change: none of them uses these two clients. | `SessionTupleClient.checkedBaseUrl` |
| Redirects (iOS P19, same on Android) | Yes. `setInstanceFollowRedirects(false)` on every request of both clients; a 3xx is an `IOException`, never a verdict or a status. `QrSessionClientTest.anAnswerThatIsNot2xxIsNoVerdict` read 301/302 as "no verdict"; it now expects the error. | `QrSessionClient.send`, `SessionTupleClient.post` |
| Initiation read (new, contract C3) | `initiation(baseUrl, sessionId, connector)` → `Initiation` (createdAt, expiresInSeconds, bindingCodeRequired, initiatorDevice, initiatorLocation). Only a 200 about this session id, strict JSON; RFC 3339 `createdAt` (§5.6, hand-written: `java.time` needs API 26); strings 1-64 code points without Cc, line/paragraph separators, bidi controls, `<` `>`. 404 → `NoSuchSessionException`; anything else → `IOException`. | `QrSessionClient.initiation`, `readInitiation` |
| Binding code (new, contract C4) | `claim(..., apiKey, bindingCode)` overload; exactly two ASCII digits, else `IOException` before any request; sent as body member `bindingCode`. | `QrSessionClient.claim` |

Not done, and why:

- `create()` with an initiator: the Android SDK has no create (the phone only claims);
  the desktop side is the Web SDK.
- Polling floor, back-off and a monotonic deadline: the Android QR client does not poll
  (`status` is one read), so nothing applies. P7 (monotonic clock in `NumberVerification`)
  is not in this change's files.
- The initiator rule refuses bidirectional-formatting characters, which the gateway's
  C3 input rule ("no control characters, no `<` `>`") may accept. A session whose
  initiator carries one cannot be confirmed on the phone (fail closed); the gateway
  should refuse them at create time too.

## SilentLogin: SIM-based first, network fallback (2026-12-09)

Owner decision of 2026-12-09: the device SDKs support both Number Verification paths and
try the SIM-based one (v2) first. On Android this is the new `SilentLogin` orchestrator
(`sdk/ue-android/.../SilentLogin.java`, Java 8, no thread of its own); on the bank side
`NumberVerificationBackend.verifyWithOperatorToken` (`sdk/bank-backend`).

What it does:

- v2: the app's `OperatorTokenSource` supplies a GSMA TS.43 temporary token; `SilentLogin`
  hands it to the app's backend adapter (`Backend.withOperatorToken`), and the bank backend
  presents it with the JWT bearer grant (`sub=operatortoken:<token>`) and calls `/verify`. The device never sends the token to
  the gateway, so the deprecated `login_hint=operatortoken:` on `/authorize` (section 6) is
  not used by this flow.
- v1: `Backend.startNetworkLogin` → `NumberVerification.authorize` over the cellular bearer
  → `Backend.completeNetworkLogin`. The inner `NumberVerification` is built without a token
  source, so it cannot fall into the deprecated URL path.
- Fallback from v2 to v1 only on the five reason codes `no_token_source`, `no_token`,
  `token_source_failed`, `token_source_timeout`, `token_unusable`. A usable token whose
  verification is `false` is the answer (path `SIM_BASED`), never a reason to retry over
  the network. A bank-backend `IOException` ends the call as is.
- v2 budget 10 s by default (`simBudgetMs`). The source is synchronous and the SDK starts
  no thread, so it cannot stop a slow source; it measures the call with `System.nanoTime`
  (through `SdkClock`) and drops a token returned after the budget.
- Bank side: `verifyWithOperatorToken` returns `null` ("unusable") only when the token
  grant is refused with a 4xx OAuth error (an invalid grant assertion is `invalid_grant`,
  RFC 7523 §3.1; the gateway's `TokenResource` answers it for an invalid, expired or spent
  operator token); a 5xx, a refused `/verify` or a transport error is thrown.

Tests: `SilentLoginTest` 22 (written first; the first run failed to compile with
"package SilentLogin does not exist"), `NumberVerificationBackendTest` +4 (first run:
"cannot find symbol" for `verifyWithOperatorToken`). End to end, `scripts/sdk-nv2-e2e.sh`
cases F (lab operator token → `SIM_BASED`, `/verify` true, the network login never started)
and G (garbage token → `token_unusable` → network login on the cell bearer → `NETWORK`,
true), against the packaged dists: ALL OK.

Decisions the shared contract left open:

- v1 error codes set by the SDK (OAuth errors pass through): `cellular_unavailable`,
  `timeout` (`SocketTimeoutException`), `interrupted`, `network_error` (other transport
  failures), `invalid_authorize_url` (the backend's URL breaks an `AuthorizeUrl` rule; a
  `SilentLoginException`, not an `IllegalArgumentException`), `no_answer`
  (`completeNetworkLogin` returned null — never read as an answer).
- A source that throws a `RuntimeException` is `token_source_failed`, like an
  `IOException`. A token is passed to the backend exactly as the source returned it (not
  trimmed); only a null or all-whitespace token is `no_token`.
- `verifyWithOperatorToken` treats every 4xx from the token endpoint as "unusable",
  `invalid_client` and `invalid_dpop_proof` included: the device then runs v1, whose
  `complete` hits the same client error and surfaces it to the bank.

Still open: a real operator token source on a handset (carrier privileges, section 6).
Update 2026-12-10: the reference login backend serves `POST /api/login/operator-token`, and
`Ts43TokenSource` (next dated section) is the token source for an app that holds carrier privileges.

## Ts43TokenSource: a real v2 source (2026-12-10)

Owner decision of 2026-12-09: SIM-based (v2) first needs a real source of the TS.43
temporary token, production-grade, unit-tested, run end to end in the lab, with a device
test list for what only hardware proves. Added (all `sdk/ue-android`, Java 8, no
dependency, no thread, no logging):

- `IccAuthenticator` — the SIM seam: `subscriberId()` and one `authenticate(RAND, AUTN)`
  per Challenge, answering `success(RES, CK, IK)`, `synchronisationFailure(AUTS)`,
  `authenticationRejected()`, or throwing. `toString()` names the outcome only; `wipe()`.
- `TelephonyIccAuthenticator` — `TelephonyManager` by reflection (`createForSubscriptionId`
  for a chosen SIM): `getIccAuthentication(APPTYPE_USIM = 2, AUTHTYPE_EAP_AKA = 129, …)`
  (constants from the Android reference page, read from the framework at run time) with
  the command data and the 'DB' / 'DC' answers of 3GPP TS 31.102 V17.18.0 §7.1.2.1; a
  null answer is Authentication-Reject; a `SecurityException` is an `IOException` naming
  the missing carrier privilege.
- `Ts43TokenSource` — the TS.43 v13.0 client: round 1 `GET ?EAP_ID=0<IMSI>@<realm>` with
  the Table 4 parameters (2.8.1 Figure 2), relay POSTs under the session cookie, the
  XML `TOKEN` (2.9), then `AcquireTemporaryToken` (6.4.6, 6.5.7 Table 48, Table 38
  `OperationResult`). EAP-AKA peer written from RFC 4187: §8.1 attribute format, §9.3
  order (AT_RAND/AT_AUTN to the card first, then keys and AT_MAC), §9.4 (AT_RES only
  after AT_MAC verified), §9.5, §9.6, §9.9/§10.20, §10.13 AT_CHECKCODE over the
  AKA-Identity rounds, §7 + Appendix A key generator (SHA-1 compression written out, FIPS
  186-2 published vector in the tests), Notification with the P bit as the §10.19 codes
  use it. AuthToken kept in memory per IMSI (2.8.5); 511 → one full EAP-AKA again.

Outcome → `SilentLogin` code: token → v2 tried; `null` (no SIM, foreign SIM, 403,
EAP-Failure, card rejected AUTN, `OperationResult` ≠ 1) → `no_token`; `IOException`
(transport, 3xx/400/405/406/5xx, malformed answer, server AT_MAC or AT_CHECKCODE wrong,
card failure, no carrier privilege) → `token_source_failed`. Both fall back to v1.

Tests, each seen failing first against a skeleton (`fetch()` threw "not implemented"):
`Ts43TokenSourceTest` 20 (17 red; `malformedRelayJson…`, `aDocumentWithoutAuthentication…`
and `serviceUnavailableAndRedirects…` passed against the skeleton because it threw an
`IOException` anyway — they guard the error mapping only), `TelephonyIccAuthenticatorTest`
11 (8 red; the malformed-answer, no-telephony and `toString` tests passed against the
skeleton), `MilenageCardTest` 2 (a test helper: TS 35.208 sets 1, 3, 4). ue-android: 251
tests. End to end, `scripts/android-ts43-e2e.sh` against the packaged dists, the HLR
simulator (MAP SAI, MILENAGE) and the reference login backend: H `SIM_BASED`, I wrong K →
`no_token` → `NETWORK`, J resync → `SIM_BASED`; ALL PASS, 4 vectors issued.

Decisions the task left open:

- A null from `getIccAuthentication` is Authentication-Reject, not an error: the platform
  folds the card's '98 62' into null, and either way nothing authenticates.
- A refused server (AT_MAC, AT_CHECKCODE) is `token_source_failed`, not `no_token`: the
  peer sends AKA-Client-Error and then throws whatever the server answers.
- A failing card: AKA-Client-Error is sent best effort, then the card's `IOException`.
- `vers=0` (the client holds no configuration); no `GID1`; `User-Agent` is
  `PRD-TS43 term-<vendor>/<model> OS-Android/<release>` (2.2.1, no client product).
- The XML document is read by a scanner, not the DOM factory (Android's refuses the
  hardening features); a DTD or entity declaration is refused.
- `TemporaryTokenExpiry` must be present but is not parsed (`java.time` needs API 26); the
  gateway checks expiry and single use.

Still unproven on hardware: the twelve items of the README's device test list
("A real v2 source: Ts43TokenSource").
