# Silent Auth UE SDK (iOS)

Swift Package `UESDK` — **CAMARA Number Verification v2** on iOS (silent
authorization over `NWConnection` pinned to cellular, TS.43 operator-token path,
QR claim) plus the older device-side poster for the Silent Auth SAS
`POST /session-tuple` endpoint. `URLSession` with a 3 s request/resource
timeout. Devices cannot observe the real CGNAT IP/port, so the body carries
`ts` plus an optional app-supplied `msisdn`; nulls are omitted
(`encodeIfPresent`). No authentication logic — approval happens server-side.

## Usage guide: Number Verification and SIM Swap, network-based (v1) and SIM-based (v2)

Two parties take part in every flow. This SDK runs on the phone. The bank's server runs
[`../bank-backend`](../bank-backend/README.md) and makes every CAMARA call. The verdict is the
answer the **backend** gets from the operator. The app never sees a phone number, an IMSI, a token
or a verdict it could be fooled into trusting.

| | Number Verification v2 (`/verify`, `/device-phone-number`) | SIM Swap v2 (`/check`, `/retrieve-date`) |
|---|---|---|
| **v1 network-based**: the operator recognises the line from the mobile-data connection | device: `NumberVerification.authorize(_:)` over the cellular interface; backend: `start` → `complete` → `verify` | backend only: `clientCredentials` → `simSwapCheck(token, number, maxAge)` |
| **v2 SIM-based**: the SIM proves the line (GSMA TS.43), works on Wi-Fi | device: a TS.43 token only from an operator deliverable (see below); backend: `ciba` / `jwtBearer` with `operatortoken:` (or the Aggregator) → `verify` | same as v1: SIM Swap needs no device step |

### Step 0: configure once

```java
// backend (Java 25): sdk/bank-backend
NumberVerificationBackend nv = new NumberVerificationBackend(new NumberVerificationBackend.Config(
        "https://sas.example.et/authorize", "https://sas.example.et/token",
        "https://sas.example.et/bc-authorize", "https://sas.example.et/camara",
        "bank-a", "https://bank.example.et/cb",            // client_id and registered redirect_uri
        "dpv:FraudPreventionAndDetection", Jose.fromPrivateJwk(vault.read("nv-client-key")),
        null,                                               // DPoP key, or null for Bearer
        Duration.ofSeconds(5)));
```

```swift
// app (iOS 14+): no entitlement or permission is needed for the cellular path
var configuration = NumberVerification.Configuration()
configuration.requirement = .cellular                       // or .cellular4GPlus
configuration.expectedIssuer = "https://sas.example.et"     // the gateway's discovery "issuer"
let nv = NumberVerification(configuration: configuration)
```

### v1: Number Verification (network-based, silent)

```swift
// 1. backend: var started = nv.start(userSessionId, null);   → started.authorizeUrl() to the app
// 2. app: an NWConnection pinned to .cellular carries every hop, even when Wi-Fi is up
do {
    let result = try await nv.authorize(authorizeURLFromBackend)
    try await backend.send(code: result.code, state: result.state)   // at once; never log it
} catch {
    fallBack(from: error)                                   // see "When it fails" below
}
// 3. backend: var done = nv.complete(code, state);          // state is taken once
//             boolean ok = nv.verify(done.token(), claimedE164);   // or verifyHashed(...)
```

Cancelling the `Task` stops the call: no further hop is sent. The package has been built and tested
on Linux only, where the `NWConnection` path is compiled out. **Build and test it with Apple's SDK on
an iPhone before shipping.**

### v1: SIM Swap

SIM Swap is a question the backend asks about a number it already knows, usually the number it
just verified, so the phone does nothing:

```java
AccessToken t = nv.clientCredentials(NumberVerificationBackend.SCOPE_SIM_SWAP_CHECK);  // 2-legged
boolean swapped = nv.simSwapCheck(t, verifiedE164, 240);    // changed within the last 240 h?
// or: SimSwapDate d = nv.simSwapRetrieveDate(
//         nv.clientCredentials(NumberVerificationBackend.SCOPE_SIM_SWAP_RETRIEVE_DATE), verifiedE164);
//     d.latestSimChange() may be null: no change known within d.monitoredPeriod() days
```

A token is good for **one** CAMARA call, so take a new one per call. To bind SIM Swap to the
line itself instead (3-legged), run the v1 device step with
`nv.start(session, null, NumberVerificationBackend.SCOPE_SIM_SWAP_CHECK)` and call
`simSwapCheck(token, maxAge)` without a number.

### v2: Number Verification (SIM-based, for Wi-Fi)

**An iOS app cannot get a SIM-based token by itself.** CoreTelephony has no call that runs EAP-AKA
or returns a TS.43 token. What exists is an operator deliverable: an operator app with Apple
carrier entitlements (iOS 18.6+, App Clip, deep link back), which is not silent. See
[SIM-based verification on iOS](#sim-based-verification-on-ios-what-an-app-can-and-cannot-do).
When the operator hands your app a TS.43 temporary token, send it to your backend, never into a URL:

```java
// backend, with the bare TS.43 temporary token (single use)
AccessToken t = nv.jwtBearer("operatortoken:" + temporaryToken, NumberVerificationBackend.SCOPE_VERIFY);
// or CIBA: nv.ciba("operatortoken:" + temporaryToken, NumberVerificationBackend.SCOPE_VERIFY)
boolean ok = nv.verify(t, claimedE164);
```

`Configuration.operatorTokens` (the SDK putting `login_hint=operatortoken:` into the URL) is
**deprecated**, and the production gateway refuses it: the SDK reports
`AuthorizationError.operatorTokenNotAccepted`. Present the token from the backend instead.

### v2: SIM Swap

There is nothing SIM-based to add. After a v2 verification, the backend runs the
[v1 SIM Swap](#v1-sim-swap) call with the verified number. The temporary token is single use and
has already been spent on `/verify`.

### When it fails (every thrown error means "fall back")

| What you get | Meaning | Next step |
|---|---|---|
| `CellularBearer.Unavailable` | no usable cellular path (data off, no SIM, Wi-Fi only, generation too old) | v2 if available, else OTP / passkey |
| `AuthorizationError` `access_denied` / `login_required` | the operator did not recognise the line (iCloud Private Relay, VPN, other SIM) | v2 or OTP. Do not retry the same way |
| `AuthorizationError` `invalid_state` / `invalid_issuer` / `invalid_response` | the redirect is not this request's answer | OTP; report it, it may be an attack |
| `operator_token_not_accepted` | the deprecated device-token path is closed | present the token from the backend |
| `TransportError` / timeout | network trouble within the 15 s budget | OTP |
| backend `verify` = `false` | the line is not the claimed number | OTP. Not proof of fraud on its own |
| backend `simSwapCheck` = `true` | the SIM changed recently | step-up or refuse high-value actions |

### Desktop login by QR (phone confirms)

The desktop shows a QR code and a two-digit binding code. The phone first reads where the sign-in
started (`QrSessionClient.initiation(sasBaseUrl:sessionId:apiKey:)`) and asks the user "was this you?". It then claims with the
code the user typed. See [Desktop → phone QR hand-off](#desktop--phone-qr-hand-off-camara-nv-v2)
below. In production the binding code is mandatory. Without the bank app installed, an App Clip
can do the claim ([App Clip](#app-clip-no-bank-app-installed)).

## CAMARA Number Verification v2 (reference)

The device half of NV v2: carry the bank backend's OIDC authorization request
(`prompt=none`, PKCE S256) over the **cellular interface** and hand the code back.
The backend redeems it and calls `POST /number-verification/v2/verify`, and that
answer is the verdict. Design and evidence:
[`../../docs/design/camara-nv2-device-sdk.md`](../../docs/design/camara-nv2-device-sdk.md).

```swift
var configuration = NumberVerification.Configuration()
configuration.requirement = .cellular              // or .cellular4GPlus
configuration.expectedIssuer = "https://sas.example.et"   // optional: RFC 9207 iss check
do {
    let result = try await NumberVerification(configuration: configuration)
        .authorize(authorizeURLFromBackend)
    try await backend.send(code: result.code, state: result.state)   // never log it
} catch {
    // CellularBearer.Unavailable / AuthorizationError / transport: OTP or passkey
}
```

**How the request is pinned.** `URLSession` cannot pin an interface:
`URLSessionConfiguration` has no `requiredInterfaceType`. A BSD `bind()` to a fixed
local address cannot work either, because the cellular address comes from the PGW
and changes. `CellularHTTPClient` sends each hop over **`NWConnection`** with
`NWParameters.requiredInterfaceType = .cellular` and
`prohibitedInterfaceTypes = [.wifi, .wiredEthernet]`. TLS uses Network.framework
defaults (system trust, SNI) with a TLS 1.2 floor. If there is no cellular path the
connection goes `.waiting` and the SDK stops at once (`TransportError.cellularUnavailable`).
It then uses the operator token if one is configured, and otherwise throws
`CellularBearer.Unavailable`.

The request is validated first (https, `response_type=code`, PKCE `S256`,
`prompt=none`, `state`, `scope`, `client_id`, absolute `redirect_uri`, no repeated
parameter). Redirects are followed on the same interface (max 10), the
`redirect_uri` is caught and never loaded, and `state` is checked in constant time.
Timeouts: 5 s per hop, one retry on a transport error, 15 s total.

Cancelling the `Task` that runs `authorize` stops it: no further hop or retry is
sent and the connection in flight is cancelled.

Privacy: nothing is logged. Descriptions are safe to log: `AuthorizationResult`
redacts the code, `AuthorizeURL` prints scheme, host and port only, `HTTPHead`
prints the status, `TupleSnapshot` says which fields are set, and
`AuthorizationError.error` is always a short code (a redirect whose `error` is free
text is reported as `invalid_response`). `AuthorizationError.serverDescription` is
the server's own text; log it only if you mean to.

Audit of this SDK against CAMARA r4.2 and against the Android SDK, with the list of
tests still to run on a handset:
[`../../docs/design/ios-sdk-audit-2026-12.md`](../../docs/design/ios-sdk-audit-2026-12.md).

### SIM-based verification on iOS: what an app can and cannot do

CAMARA Number Verification r4.2 lets the *backend* present a GSMA TS.43 temporary
token (CIBA `login_hint=operatortoken:…` or a JWT-bearer assertion) and says that
how the app gets that token is out of scope of the API. On iOS, today:

| | |
|---|---|
| **A third-party app cannot get the token by itself.** | Apple's CoreTelephony reference lists no call that runs EAP-AKA against the SIM, talks to an entitlement server, or returns a TS.43 / operator token. CAMARA's own guide for obtaining the token is scoped to Android. |
| **What exists is an operator deliverable.** | The one published iOS implementation (Aduna) needs iOS 18.6 or later, an **operator** app holding Apple carrier entitlements, and an App Clip inside that app; the bank's app opens the operator's link, the user leaves the app, and control comes back through a deep link. It is not silent. |
| **What this SDK offers.** | The seam only: `OperatorTokenSource`. If the operator gives your app a token by some channel, return it there and the SDK sends it as `login_hint=operatortoken:…` to the Restlink gateway, which accepts that form. Nothing in this package obtains a token, and nothing should be added until an operator names the channel. |
| **What to build on meanwhile.** | The network-based path above, with OTP / passkey as the fallback. Expect it to fail, by design, on Wi-Fi-only devices, with mobile data off, behind iCloud Private Relay or a VPN, and when the number typed belongs to the other SIM. |

Sources and the exact wording of each claim are in section 6 of the audit.

### Hardening of the authorization path (2026-12-10)

- **No downgrade.** `allowInsecureHTTPForLab` admits an `http` first URL and `http` →
  `http` hops only; once a chain is on https a hop to `http` is refused
  (`invalid_response`) and not loaded.
- **Request shape.** Userinfo and a fragment in the authorization URL or in
  `redirect_uri` throw `AuthorizeURL.Invalid` before anything is sent; a redirect hop
  with userinfo is `invalid_response`.
- **Callback matching.** Scheme and host (letter case ignored), effective port and path
  must match `redirect_uri`: `https://bank/cb` and `https://bank:443/cb` are the same
  callback; another path, host or port is not.
- **Issuer.** `Configuration.expectedIssuer`: the callback, success and error, must carry
  `iss` equal to it (RFC 9207 §2.4, simple string comparison); missing or different is
  `AuthorizationError.invalidIssuer` and the code is never returned. Not set: ignored.
- **State on errors.** An error redirect without this request's `state` is
  `invalid_state`.
- **Clock and budget.** The budget runs on `DispatchTime` (system uptime), so a
  wall-clock step neither ends nor stretches a call. The `OperatorTokenSource` is raced
  against what is left of the budget: on expiry its task is cancelled, nothing is sent,
  and the call ends with `TransportError.timedOut`. The default-route probe (up to
  0.25 s) runs on a global queue, raced against the budget, so it no longer blocks the
  caller's task; when the budget ends first the bearer is reported as `.unknown`.
- **Operator token (deprecated).** `Configuration.operatorTokens` and
  `AuthorizeURL.withOperatorToken(_:)` are deprecated: the token belongs on the bank
  backend (CIBA `login_hint` or the JWT bearer grant, `sdk/bank-backend`). Behaviour is
  unchanged, except that a gateway answering that path with `invalid_request` is
  reported as `AuthorizationError.operatorTokenNotAccepted`: fall back.
- **One Location.** An answer with two different `Location` headers is refused
  (`invalid_response`; `HTTPHead.ambiguousLocation`).
- **Reflection.** `AuthorizationResult` is `CustomReflectable`: `Mirror` and `dump()`
  show `<redacted>` for the code, as `description` already did.
- **Host allow-list.** `Configuration.allowedRedirectHosts` (no default): every redirect
  hop must go to a listed host (exact, letter case ignored), or `invalid_response` and
  the hop is not loaded. Not set: any host, as before.

## SPM usage (session tuple, pre-v2)

```swift
// Package.swift
.package(name: "UESDK", path: "../sdk/ue-ios")   // path to this directory
// target dependency: .product(name: "UESDK", package: "UESDK")
```

```swift
import UESDK

let client = SessionTupleClient(
    baseUrl: "https://sas.example.et", // HTTPS in production
    apiKey: "bank-tenant-key")         // X-Api-Key, optional
let status = try await client.send(msisdn: "+251911111111")
if status != 200 {
    // non-fatal for login: SAS falls back to OTP/TOTP path
}
```

Request produced:

```
POST /session-tuple
Content-Type: application/json
X-Api-Key: <key>

{"ts":1724200000000,"msisdn":"+251911111111"}
```

## Logging in over the mobile network (4G/5G)

**The part the CAMARA blog posts get wrong.** `URLSessionConfiguration` has **no**
`requiredInterfaceType` — its only interface-related properties are
`allowsCellularAccess`, `allowsExpensiveNetworkAccess`,
`allowsConstrainedNetworkAccess` and `allowsUltraConstrainedNetworkAccess`, and
those *permit* cellular rather than *prefer* it. The
`requiredInterfaceType` / `prohibitedInterfaceTypes` API is on **`NWParameters`**
(Network.framework) and binds `NWConnection` sockets, not `URLSession` tasks. So
this SDK does the two things iOS actually allows:

```swift
// 1) Observe the bearer and fail closed when it is not cellular.
let bearer = CellularBearer()                     // NWPathMonitor + CoreTelephony
guard (try? bearer.check(.cellular4GPlus)) != nil else {
    return loginWithOtp()                          // never send a Wi-Fi tuple
}

// 2) Post the tuple with a configuration that will not stall on cellular.
let client = SessionTupleClient(
    baseUrl: sasBaseUrl, apiKey: apiKey, timeout: 3,
    configuration: CellularBearer.cellularSessionConfiguration(timeout: 3),
    bearer: bearer, requirement: .cellular4GPlus)

let status = try await client.send(msisdn: claimedMsisdn)   // throws .Unavailable
```

`allowsExpensiveNetworkAccess` / `allowsConstrainedNetworkAccess` matter: iOS
counts the radio as an expensive/constrained interface, so under Low Data Mode a
plain session can *defer* the call and the 3 s SAS budget becomes a timeout.

**If you truly must pin the socket** (iOS 14+), open it yourself:

```swift
let params = NWParameters.tcp
params.requiredInterfaceType = .cellular          // NWParameters, NOT URLSession
params.prohibitedInterfaceTypes = [.wifi]
let conn = NWConnection(to: .hostPort(host: host, port: portNumber), using: params)
```

…then speak HTTP/1.1 over it (TLS via `NWParameters(tls:)`) — which is why it is
not the default here: hand-rolled HTTP on a login path is a worse risk than the
Wi-Fi it avoids. Two further iOS realities to design around:

- **Redirect flow**: `ASWebAuthenticationSession` / a `SFSafariViewController`
  tab is another process; nothing in your app can force its route. Use the
  one-shot / direct-API flow when you need the bearer to be yours.
- **iCloud Private Relay** rewrites the egress address to an Apple relay IP,
  which the PGW cannot map to a subscriber; enterprise configs disable the
  relay for the app. Wi-Fi Assist can also silently move you *off* cellular.
- **Dual SIM**: the request leaves on the line that carries data. If the user
  typed the other line's number the verdict is a correct `false`. The SDK
  declares the radio of the data line (`dataServiceIdentifier`), not the best
  radio of the two; it cannot choose the line.
- **VPN**: a default path that runs through a tunnel over mobile data is not
  declared as a cellular bearer (`CellularBearer.accessTech()` answers
  `UNKNOWN`), and a path that may also use Wi-Fi is named `WIFI`.

`NETWORK_TYPE_IWLAN` / Wi-Fi calling is reported as `WIFI`, and an unread radio
stays `GS_2G3G` (MAP-verifiable) — the SDK never guesses `LTE`/`NR`.

## Test


```bash
swift test   # requires the Swift toolchain (macOS/Linux)

# Linux CI without a local toolchain (verified 2026-12-10: 125 run, 3 skipped, 0 failures):
docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp -v "$PWD":/w -w /w swift:5.10-jammy swift test
```

What the Linux run does and does not prove:

- `URLSession` comes from `FoundationNetworking`; the unpinned exchanges
  (`BoundedSession`) are the same code on both platforms. 3 tests that pin Apple's
  `JSONEncoder` key order are skipped.
- The request/response logic of the pinned client (`HTTPExchange`: timeout, answer
  limit, release of the connection, cancellation) runs against a scripted
  connection.
- **`CellularHTTPClient`, its `NWConnection` adapter, the `NWPathMonitor` probe and
  the CoreTelephony read are compiled out** (`#if canImport`). They have never been
  built with Apple's SDK from this repository. Run `swift build` and `swift test` on
  macOS and the device list in the audit before relying on them.

## Notes

- **ATS/HTTPS:** App Transport Security blocks cleartext HTTP for `URLSession`
  only. Apple's documentation states that it does not apply to the Network
  framework, so the cellular-pinned QR claim (`CellularHTTPClient`) would send
  an `http://` base URL in clear, API key included. Since 2026-12-10
  `NumberVerification`, `QrSessionClient` and `SessionTupleClient` all refuse
  `http` unless `allowInsecureHTTPForLab` is set (audit, P8; see "Transport
  rules" below).
- `QrSessionClient.claim` / `status` accept only a UUID as `sessionId`
  (`InvalidPayload` otherwise), keep at most 64 KiB of an answer - a longer one
  reads as "no verdict" - and honour `QrSessionClient(timeout:)` on every path.
- `SessionTupleClient` with a base URL that is not a URL throws
  `URLError(.badURL)` from `send`, and one the transport rules refuse throws
  `QrSessionClient.UnusableBaseURL`; it does not stop the app.
- A failed/missing tuple is expected on Wi-Fi/no-binding devices; treat as
  "fall back", never retry-storm the endpoint.
- Privacy: pass `msisdn` only if your app owns it; keep it off any UI per
  project privacy rule.


## Desktop → phone QR hand-off (CAMARA NV v2)

A desktop login has no SIM, so the IP-match path cannot help the person sitting
at it. The bank renders a QR code; the phone scans it and claims the session.

```swift
// The claim blocks; call it from a Task, not the main actor's synchronous path.
let qr = QrSessionClient()
let sessionId = try QrSessionClient.parsePayload(scanned)   // refuses anything not a UUID

let verdict = try await qr.claim(
    sasBaseUrl: "https://sas.example.et",
    sessionId: sessionId,
    bearer: CellularBearer(),          // observed bearer, reported on refusal
    requirement: .cellular,
    operatorToken: nil                 // GSMA TS.43 temporary token, Wi-Fi variant
)

if verdict.approved {
    // the bank may complete the desktop login
} else {
    // verdict.fallbackReason is set — fall back to OTP / passkey / push
}
```

iOS cannot pin a `URLSession` to an interface: `requiredInterfaceType` lives on
`NWParameters`, not `URLSessionConfiguration`. Since 2026-10-14 the claim is
therefore sent through `CellularHTTPClient` (`NWConnection`,
`requiredInterfaceType = .cellular`). It leaves on cellular **even while Wi-Fi is
the default route**, or it throws `CellularBearer.Unavailable`. Pass
`QrSessionClient(transport: nil)` to get the old observe-and-fail-closed gate.

### Before the claim: "was this you?" (2026-12-10)

A QR code can be relayed: an attacker opens the session on their own desktop
and gets the victim to scan it (RFC 10027 §4). Two checks close most of that
gap, and both need the app:

```swift
let started: QrSessionClient.Initiation
do {
    // No API key: the id is enough. Nothing changes on the server.
    started = try await qr.initiation(sasBaseUrl: "https://sas.example.et", sessionId: sessionId)
} catch is QrSessionClient.NoSuchSession {
    return showExpired()           // unknown, expired or already claimed: do not claim
}                                  // any other error: do not claim either

// Ask the user, as plain text:
//   "Sign-in to <your service> on <started.initiatorDevice ?? …>
//    near <started.initiatorLocation ?? …> at <started.createdAt> — was this you?"
// "No" means: do not claim. Offer "report this" instead.
guard userConfirmed else { return }

let typed = started.bindingCodeRequired ? await askForTheTwoDigits() : nil
let verdict = try await qr.claim(sasBaseUrl: "https://sas.example.et", sessionId: sessionId,
                                 bearer: CellularBearer(), bindingCode: typed)
```

- `initiation` reads only a 200 answer about this very session, as strict JSON
  (no member twice); `createdAt` must be RFC 3339, `expiresInSeconds` a whole
  number, `bindingCodeRequired` a boolean; `initiatorDevice` /
  `initiatorLocation` are nil or 1-64 characters with no control,
  line-separator or bidirectional-formatting character and no `<` `>`. A 404 is
  `NoSuchSession`; every other answer is `UnusableInitiation`, never a default.
- The binding code is **typed by the user** from the desktop screen. Never read
  it from the QR (it is not there). `claim` throws `InvalidBindingCode` for
  anything but exactly two ASCII digits, before sending. A wrong or missing code
  consumes the session; the verdict is `verified == false`, reason
  `BINDING_CODE_MISMATCH` — start a new sign-in.

### Transport rules of `QrSessionClient` and `SessionTupleClient` (2026-12-10)

- The base URL must be `https://`; plain `http://` only with
  `allowInsecureHTTPForLab: true` (both initialisers; lab only). A base URL with
  a query, a fragment or userinfo is refused in every mode
  (`QrSessionClient.UnusableBaseURL`, before any request). ATS does not cover the
  pinned claim, so this check is the only one.
- Redirects are never followed: the `URLSession` delegate answers nil to
  `willPerformHTTPRedirection`, and a 3xx answer is an error, never a verdict or
  a status. The pinned path writes HTTP/1.1 itself and follows nothing.

## App Clip (no bank app installed)

An App Clip runs the native, cellular-pinned code above without the user
installing the bank app. App Clip rules checked against Apple's documentation:

- Network.framework and `URLSession` are allowed, but BSD/POSIX sockets are not.
- CoreTelephony is allowed, except eSIM provisioning.
- There is no background work.
- `identifierForVendor` is empty.
- Face ID is not available; Touch ID via LocalAuthentication is.
- Size limit: 10 MB (iOS 15), 15 MB (iOS 16), 100 MB (iOS 17+, digital invocations only).
  This SDK is a few hundred KB with no dependencies.

How the session reaches the App Clip:

| User is on | The bank shows | iOS hands the App Clip |
|---|---|---|
| a desktop | a QR code of `https://clip.bank.example/s/<session id>` | that URL, after the camera scan + one tap on the card |
| the iPhone itself (cannot scan its own screen) | the same link as a button / Safari App Clip card (`appClipBannerTag()` in `ue-sdk-web`) | that URL, after one tap on the card |

```swift
// SwiftUI App Clip
.onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
    Task {
        do {
            let invocation = try AppClipInvocation.parse(activity, allowedHosts: ["clip.bank.example"])
            let verdict = try await QrSessionClient().claim(
                sasBaseUrl: "https://sas.example.et", sessionId: invocation.sessionId,
                bearer: CellularBearer())
            // show done / fallback; the bank page polls the verdict
        } catch {
            // AppClipInvocation.Refused, CellularBearer.Unavailable, …: fallback
        }
    }
}
```

`AppClipInvocation` accepts only `https` on the bank's listed hosts, with the session
UUID in the last path segment or `?session=` / `?s=`. A look-alike domain or an
ambiguous URL is refused.

Two iOS behaviours to plan for:

- From the App Library or Spotlight, iOS relaunches with the **previous** URL. That
  session is already claimed or expired, so the claim comes back not approved.
- From a notification or the App Switcher there is no URL at all. Start again from
  the bank's page.

iOS never opens an App Clip silently: one tap on the card is always required.

Not yet proven: an App Clip build on a real device. Still to do on the bank side:
App Clip target, `appclips:` Associated Domains, AASA file, App Clip experience in
App Store Connect. Still to do on the server: show who is asking before the claim
(anti-hijack).

Design and verification: `docs/design/camara-qr-handoff.md`.

## License

Dual-licensed — **pick exactly one** (full terms: [`LICENSE.md`](../../LICENSE.md)).

`SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Silent-Auth-Operator-1.0`

| Edition | Terms |
|---|---|
| **Community** | **AGPL-3.0-or-later** — free to use, modify and redistribute; copyleft, and AGPL §13 also bites when you host it as a service. No SLA, no support, no warranty, no trademark rights in Restlink. |
| **Operator** | **Proprietary, owner-held.** Production rights without copyleft, private builds, **a permissive (Apache-2.0/MIT) SDK option** for apps that cannot carry AGPL, L1/L2 SLA and integration engineering. Terms per deployment via Restlink. |

The lab / dev profile of this component accepts plain HTTP and mock transports on purpose. Neither license changes that: **do not ship it** — see `harness/preflight_prod.py`.

Copyright © 2026 Tran Nhan.
