# iOS device SDK audit — CAMARA r4.2, in step with the Android SDK (2026-12)

Module: `sdk/ue-ios` (Swift package `UESDK`, iOS 14+, no dependency, App Clip ready).
Audited at commit `3fa6afe`; the fixes described here are in the same change as this
document. Companion: [`android-sdk-audit-2026-12.md`](android-sdk-audit-2026-12.md) —
its defects D1…D13 are the checklist for section 4.

**What this audit is and is not.** It is a source review plus tests run on **Linux**
(`swift:5.10-jammy` in Docker). No Mac and no iPhone were used. On Linux everything
under `#if canImport(Network)` and `#if canImport(CoreTelephony)` is compiled out, so:

| Part | How far it was checked |
|---|---|
| Request rules, redirect handling, state check, QR and tuple clients, JSON reading, request head, answer parsing | compiled and tested on Linux |
| The request/response exchange of the pinned client (`HTTPExchange`: timeout, answer limit, cancellation, release of the connection) | compiled and tested on Linux against a scripted connection — this logic was inside the Network-only block before this change and had no test |
| `CellularHTTPClient.send`, `NetworkWireConnection` (the `NWConnection` adapter), `CellularBearer.probe` (`NWPathMonitor`), `CellularBearer.radioTech` (CoreTelephony) | **never compiled with Apple's SDK**, here or before. Typechecked once with Swift 5.10 against hand-written stand-ins for the Network and CoreTelephony declarations (a scratch package, not in the repository; for the CoreTelephony block the `os(iOS)` condition was lifted in the scratch copy). That check catches type errors against the declarations as written in Apple's reference; it proves nothing about behaviour |
| Anything about how iOS behaves | from the document named next to the statement, or marked *device test* (section 9) |

Sources. "Lit." = `docs/research/literature/` (main checkout).

| Short name | What was opened |
|---|---|
| NV r4.2 | Lit. `2026-camara-number-verification-r4.2-v2.1.1.yaml`, section "The Authentication Request" |
| OT guide | Lit. `2026-camara-number-verification-r4.2-operator-token-acquisition.md`: header table and outline |
| Lit. README | Lit. `README.md`: index #15, #16, #17, #18, #21, "Top findings" 5, 11, 13, "Not found / could not access" |
| Vonage / Twilio | Lit. `2026-vonage-silent-authentication-best-practices.txt`, `2026-twilio-best-practices-silent-network-auth.txt`, `2026-twilio-using-wifi-for-silent-network-auth.txt` |
| Apple reference | developer.apple.com reference pages, read 2026-12-09 in their JSON form: `CTTelephonyNetworkInfo.dataServiceIdentifier`, `.serviceCurrentRadioAccessTechnology`, `NWParameters.requiredInterfaceType`, `NWConnection.State.waiting`, `NWConnection.stateUpdateHandler`, `.receive`, `.cancel`, `SendCompletion.contentProcessed`, `NWInterface.InterfaceType.other`, `NWPath.usesInterfaceType`, `NWPathMonitor.currentPath`, `sec_protocol_options_set_min_tls_protocol_version`, the CoreTelephony framework index, `CTSubscriber`, `CTSubscriber.carrierToken`, `NSAppTransportSecurity`, "Preventing Insecure Network Connections" |
| Aduna | github.com/adunaglobal: organisation page, READMEs of `nv2-asp-ios-aduna-sdk` and `cac-ios-aduna-sdk`, read 2026-12-09 (source-available licence: nothing copied) |
| Owner list | `docs/request-sdk-camara-v2-upgrade.md` |
| Design | `docs/design/camara-nv2-device-sdk.md` (§6b App Clip), `docs/design/design-invariants.md` §4 |

Code references are `File.swift:line` in `sdk/ue-ios/Sources/UESDK/`, after the change.

## 1. Result

| | Count | Where |
|---|---|---|
| Defects found and fixed, each with a test seen failing first | 13 (I1…I13; I13 is a build error, shown by a failing build, not by a test) | section 3 |
| Android defects D1…D13: present on iOS and fixed / not present / not applicable | 9 / 3 / 1 | section 4 |
| New public declarations (no existing one changed or removed) | 6: `description` and `debugDescription` on three types | section 3, I4 |
| Hardening proposals **not** made (they change behaviour) | 22 (24 rows; Android's P11 and P14 do not apply on iOS) | section 5 |
| Things this package cannot do | 9 | section 7 |
| Tests in the module (Linux) | 57 → 95 executed, 3 skipped on both sides, 0 failures | `swift test` in Docker |

The main line of the network-based path reads sound: the request is validated before
a byte leaves, each hop is opened with `requiredInterfaceType = .cellular`, the
redirect to `redirect_uri` is caught and never loaded, `state` is compared in constant
time, and nothing on the device means "verified". As on Android, the defects were at
the edges — what a server or a scanned code can put into a description, what a
cancelled task still does, and the older QR / session-tuple clients.

Two findings have no Android counterpart and matter more than the rest:

1. **The package did not compile for Apple platforms** (I13). `CellularBearer.probe`
   unwrapped `NWPathMonitor.currentPath` as an optional; Apple's reference declares it
   `NWPath`. Swift rejects that, so no iOS build of this SDK can have existed. The
   repository's own notes say the Network path was never compiled
   (`camara-nv2-device-sdk.md` "Not verified here"); this is the first concrete
   consequence. The line is fixed, but **the first macOS build may find more**.
2. **App Transport Security does not cover the pinned path.** Apple states that ATS
   "doesn't apply to calls your app makes to lower-level networking interfaces like the
   Network framework". The SDK's README said ATS blocks cleartext by default; for
   `CellularHTTPClient` nothing does, except `NumberVerification`'s own https rule.
   `QrSessionClient` has no such rule (P8). The README is corrected; the behaviour is
   a proposal because the Android SDK has the same open point.

## 2. Topic by topic

Status: **OK** compliant as found · **In** defect, fixed (section 3) · **Pn** proposal,
not made (section 5) · **Tn** needs a device (section 9).

| Topic | Finding | Evidence | Status |
|---|---|---|---|
| Cellular selection with Wi-Fi up | Every hop is an `NWConnection` with `requiredInterfaceType = .cellular` and `prohibitedInterfaceTypes = [.wifi, .wiredEthernet]`. `requiredInterfaceType` is a property of `NWParameters` (Apple reference, iOS 12+), not of `URLSessionConfiguration`. | `CellularHTTPClient.swift:375` | OK, T1 |
| No cellular path | The connection reports `.waiting`; the SDK stops at once and reports `cellularUnavailable`. Apple describes `.waiting` as "waiting for a network path change" with a non-fatal error — it is also the state of a refused connection or a failed name lookup, which the SDK therefore reports as "no cellular" too. | `CellularHTTPClient.swift:294-303` | OK, P16, T2 |
| Connection always released | `finish` cancels the connection on success, error, timeout and — after this change — task cancellation. Proven on Linux against a scripted connection. A request the SDK refuses to write created a connection object first; the order is now reversed (not testable here). | `CellularHTTPClient.swift:322-330,365` | I3 |
| Whole-hop time limit | One timer per exchange covers connect, TLS, request, head and body. A body that drips cannot outlive it (test `testABodyThatDripsCannotOutliveTheTimeout`). Better than Android's per-read timeout. | `CellularHTTPClient.swift:272` | OK |
| Whole-call budget | 15 s; each hop gets `min(perHopTimeout, time left)`, the retry pause is inside it. The app's `OperatorTokenSource` is awaited without a limit. The default-route probe blocks up to 0.25 s outside it. | `NumberVerification.swift:83,176-197,110` | OK, P17, P21 |
| Cancellation | No hop or retry checked for cancellation, and the pinned exchange had no cancellation handler: a cancelled `authorize` went on for up to 10 hops and could return a code. | `NumberVerification.swift:181,195`, `CellularHTTPClient.swift:277` | I3 |
| Dual SIM | The connection leaves on the line that carries data; the SDK cannot choose. The declared radio was the best of *all* lines, not the data line's. | `AccessTech.swift:78`, `CellularBearer.swift:210-218` | I11, P9, T5 |
| VPN | Pinned path: whether a connection that requires the cellular interface bypasses a tunnel is not documented in what was read. Observe path: a tunnel over mobile data was declared as cellular. | `CellularBearer.swift:196-205` | I12, T6 |
| iCloud Private Relay | Reported to break network-based verification (Lit. README #17). Whether it touches a connection that requires the cellular interface was not found in any source read. Either way the server answers `access_denied` or `false`; the SDK reports it. | — | T7 |
| Low Data Mode, Wi-Fi Assist, per-app mobile-data switch | Not handled and not observed by the SDK. `CTCellularData` ("whether the app can access cellular data", Apple index) could feed a pre-check. | — | P24, T8 |
| IPv6-only / NAT64 | Nothing in the SDK depends on the address family. A resolver question (Lit. README #21, secondary source). | — | T9 |
| Roaming | No check; the SDK reports the server's answer. | — | P10, T10 |
| TLS | Network.framework defaults (system trust, SNI from the host) with a TLS 1.2 floor through `sec_protocol_options_set_min_tls_protocol_version` (iOS 13+ per Apple reference; the package floor is iOS 14). No trust override anywhere. No pinning. | `CellularHTTPClient.swift:367-370` | OK, P13 |
| Lab `http` switch | `allowInsecureHTTPForLab`, default off, checked on the first URL and on every hop. ATS is not a second line of defence on this path (section 1). | `AuthorizeURL.swift:134-140`, `NumberVerification.swift:146` | OK, P1 |
| Redirects: limit | 10 by default, then `too_many_redirects`. Vonage uses 10 (Lit. README #17). | `NumberVerification.swift:126,155` | OK |
| Redirects: cross-host | Followed; an Aggregator redirects to the operator. | `NumberVerification.swift:122-156` | OK, P2 |
| Redirects: to a URL the SDK will not load | Refused, but as `AuthorizeURL.Invalid` — the error that means "the backend built a bad request". A hop with no host was "followed". | `NumberVerification.swift:146-149` | I2 |
| Redirects: leaving the cellular interface | Every hop goes through the same transport with the same `cellularOnly`; nothing follows redirects on its own (the SDK writes HTTP/1.1 itself). | `NumberVerification.swift:129` | OK |
| URL validation | https, `response_type=code`, `client_id`, `scope`, `state`, PKCE `S256` with a challenge, `prompt=none`, absolute `redirect_uri`, no repeated parameter. Stricter than NV r4.2, which says the consumer *should* send `prompt=none`. Kept. | `AuthorizeURL.swift:41-73` | OK, P3, P4 |
| No `login_hint` injected unless asked | Only when an `OperatorTokenSource` is configured, cellular failed or was denied, and the backend set no hint. | `NumberVerification.swift:98-117` | OK, P12 |
| State check | Constant-time, before the code is returned. Redirect recognised by scheme + host + port + path. | `AuthorizeURL.swift:95-103,126` | OK, P5 |
| OAuth error mapping | Redirect `error` → `AuthorizationError.error`; JSON body → its `error` (already filtered); 2xx page → `interaction_required`; 5xx → `server_error`. The redirect `error` was passed on unfiltered. | `AuthorizeURL.swift:114-122`, `NumberVerification.swift:158-172` | I1 |
| What is logged | Nothing: no `print`, `NSLog`, `os_log`, `Logger`, `dump` in `Sources/`. | `rg -n "os_log\|Logger\|print\(\|NSLog\|dump\(" sdk/ue-ios/Sources` → no hit | OK |
| Descriptions | Swift prints every stored property of a struct that has no `description`. `AuthorizeURL` (the whole query, userinfo), `HTTPHead` (the `Location` with the code, the body) and `TupleSnapshot` (MSISDN, IMSI) had none. `InvalidPayload` printed the scanned text. | section 3 | I4, I5, P22 |
| Request head | CR, LF and `:` were refused in header names and values; other control characters and spaces were not, and the `Host` line was written from the percent-decoded host. | `CellularHTTPClient.swift:92-97,105-111` | I10 |
| Answer size, pinned path | 64 KiB per exchange, 8 KiB of body kept. | `CellularHTTPClient.swift:74-75,312` | OK |
| Answer size, unpinned path | `URLSession.data(for:)` buffered whatever the server sent, in the QR client and in the tuple client (which only needs the status). | `BoundedSession.swift`, `QrSessionClient.swift:57,302-322`, `SessionTupleClient.swift:56` | I7 |
| QR session id | `parsePayload` demanded a UUID; `claim` and `status` put any string into the path. | `QrSessionClient.swift:201,282` | I6 |
| QR time limit | `QrSessionClient(timeout:)` applied to the pinned claim only; the unpinned exchanges used a constant 5 s. | `QrSessionClient.swift:305` | I8 |
| JSON verdict | `JSONSerialization`, top-level object of scalars only; a cut-off document does not parse, so it is no verdict. | `QrSessionClient.swift:378-413` | OK, P18, P20 |
| Tuple client construction | A base URL that is not a URL stopped the app (`preconditionFailure`, with the URL in the crash text). | `SessionTupleClient.swift:49,71` | I9 |
| Cookies | The pinned client sends and keeps none. A redirect chain that needs a cookie between hops does not work on iOS; on Android it works only if the app installed a `CookieHandler`. | `CellularHTTPClient.swift:79-116` | P15 |
| App Clip | `AppClipInvocation` accepts https on listed hosts, no userinfo, default port, one unambiguous UUID. Unchanged. | `AppClipInvocation.swift` | OK, T14 |

## 3. Defects fixed

Each has a test that failed before the fix; the text is the failure observed. Test
classes are in `sdk/ue-ios/Tests/UESDKTests/`: **A** = `AuditHardeningTests`,
**B** = `BoundedExchangeTests`, **W** = `WireAndRadioTests`.

| # | Defect | Why it matters | Fix | Test and the red message |
|---|---|---|---|---|
| I1 | The redirect's `error` parameter became `AuthorizationError.error` as received; `description` prints that field. | A server can put a sentence there, the number included; the type's comment promised codes only. | A value that is not `[A-Za-z0-9_.-]{1,64}` (the rule already used for JSON bodies), or is empty, is reported as `invalid_response`. `AuthorizeURL.swift:114-122,152-161` | A.`testRedirectErrorThatIsNotACodeNeverReachesTheDescription` — `("Optional("subscriber +251911111111 is not ours")") is not equal to ("Optional("invalid_response")")`; A.`testEmptyRedirectErrorIsAnInvalidResponse` — `"unknown_error"` is not equal to `"invalid_response"` |
| I2 | A redirect to `http` outside the lab, to another scheme, or to a URL without a host threw `AuthorizeURL.Invalid`; the host-less hop was handed to the transport. | `Invalid` is documented as "the backend built a request the device refuses". The server chose the hop; an app that treats `Invalid` as a programming error reports the wrong party. | `AuthorizationError("invalid_response")` with the hop's status; the hop is never loaded. `NumberVerification.swift:142-149`, `AuthorizeURL.swift:144-147` | A.`testRedirectToAHopTheSdkWillNotLoadIsARefusalNotABackendFault` — "the server chose this hop; the backend's request was fine (http://sas.example.et/authorize/next)"; for `https:///no-host`: `("11") is not equal to ("1") - the hop is never loaded` |
| I3 | Cancelling the task did not stop the call. No check between hops or retries; the pinned exchange kept its connection until the hop timeout. | Cancelling is the only way an app can stop an `async` call. The call went on sending requests and could return a code nobody waited for. | `Task.checkCancellation()` before every attempt, `CancellationError` never retried; the exchange cancels its connection from a cancellation handler and opens none when already cancelled. `NumberVerification.swift:181,195`, `CellularHTTPClient.swift:257-281,322-330` | A.`testACancelledCallStopsInsteadOfFollowingTheNextHop` — `("11") is not equal to ("1") - a cancelled call must not send another request`; W.`testCancellingTheTaskReleasesTheConnection` — "Exceeded timeout of 3.0 seconds" and `("0") is not equal to ("1")`; W.`testACallCancelledBeforeItStartsNeverOpensAConnection` — "got Optional(UESDK.TransportError.timedOut)", `("1") is not equal to ("0")` |
| I4 | `AuthorizeURL`, `HTTPHead` and `TupleSnapshot` had no `description`, so `"\(value)"` printed every field. | The authorization URL carries `state`, the PKCE challenge, a `login_hint` (number or operator token) and any userinfo; the answer's `Location` carries the code; the snapshot carries MSISDN and IMSI. | Each now conforms to `CustomStringConvertible` / `CustomDebugStringConvertible`: scheme + host + port; status and sizes; which fields are set. `AuthorizeURL.swift:209-221`, `CellularHTTPClient.swift:30-38`, `TupleSnapshot.swift:84-94` | A.`testDescriptionOfTheRequestNeverCarriesTheQueryOrUserinfo` — "userinfo is a credential", "a login_hint can be the number"; A.`testDescriptionOfAnAnswerNeverCarriesTheCodeOrTheBody` — "the Location holds the authorization code"; A.`testDescriptionOfATupleNeverCarriesTheSubscriber` — "never log a full MSISDN", "never log an IMSI" |
| I5 | `QrSessionClient.InvalidPayload.description` contained the scanned text. | The camera reads whatever is in front of it: another app's link, a Wi-Fi password. | Description without the text. The `payload` property stays (public API). `QrSessionClient.swift:69-77` | A.`testARefusedPayloadIsNeverEchoedInTheDescription` — "the scanned text stays out of logs" |
| I6 | `claim()` and `status()` put `sessionId` into the URL path unchecked. | `../../session-tuple?x=` turns a request that carries the tenant API key, and on the pinned path leaves on the cellular bearer, into a request for another resource. | Both refuse anything but a UUID before a URL is built (`InvalidPayload`). `QrSessionClient.swift:201,282` | A.`testPinnedClaimRefusesAnIdThatIsNotAUuidBeforeAnyRequest` — "must refuse ../../session-tuple?x="; B.`testStatusRefusesAnIdThatIsNotAUuidBeforeAnyRequest` — "the id is a path segment: nothing else may be requested" |
| I7 | The unpinned exchanges read the answer without limit. | Memory exhaustion from one response; an "approval" followed by megabytes was parsed. | `BoundedSession`: a data delegate that keeps at most 64 KiB (QR; Android's limit) or nothing (tuple: status only) and cancels the task at the first byte past it. A longer answer is "no verdict". `BoundedSession.swift:25-163`, `QrSessionClient.swift:302-322`, `SessionTupleClient.swift:56,91` | B.`testAnOversizedApprovalInOnePieceIsNoVerdict` — `XCTAssertNil failed: "true"`; B.`testAnOversizedAnswerIsNoVerdictAndIsNotReadToTheEnd` and B.`testTheTupleAnswerBodyIsNotBuffered` — "read 4194417 bytes of a 4194417 byte answer" |
| I8 | `QrSessionClient(timeout:)` was ignored by `status()` and by the token claim (constant 5 s). | A caller who set 2 s waited 5. | The configured value is used. `QrSessionClient.swift:305` | B.`testTheCallersTimeoutAppliesToTheUnpinnedPath` — `("[5.0]") is not equal to ("[1.5]")` |
| I9 | `SessionTupleClient(baseUrl:)` called `preconditionFailure` for a string that is not a URL, with the string in the message. | A base URL from remote configuration could stop the app on the login screen; the fallback never ran. | The client is created; `send` throws `URLError(.badURL)`. `SessionTupleClient.swift:47-49,71` | B.`testAnUnusableBaseUrlIsAThrownErrorNotACrash` — the test process died: "UESDK/SessionTupleClient.swift:47: Fatal error: Invalid SAS base URL:" / "Exited with unexpected signal code 4" |
| I10 | The `Host` line was written from `URLComponents.host`, which is percent-decoded; header names and values were checked for CR, LF and `:` only. | `https://sas%20x.example.et/` produced `Host: sas x.example.et`, `%00` a NUL, `%09` a tab; an API key with a NUL or an escape sequence went into the head. No injection of a second header was achieved (CR LF was already refused), but the head must not carry bytes a proxy may read differently. | Host: visible ASCII only. Name: letters, digits, `-`, `_`. Value: no control character but a tab. Else `unsupportedURL`. `CellularHTTPClient.swift:92-97,105-111,123-134` | W.`testAHostThatWouldBreakTheHeadIsRefused` — `a request head was built for https://sas%20x.example.et/a: "GET /a HTTP/1.1\r\nHost: sas x.example.et\r\n…"`; W.`testHeaderNamesAndValuesAreChecked` — `did not throw error - "X-Api-Key": "a\0b"` |
| I11 | The declared radio was the best one among all SIMs. | On a dual-SIM iPhone with data on a 3G line and the other line on LTE the SDK declared LTE and let a `.cellular4GPlus` requirement pass — the case the code's own comment warns about ("a wrong LTE claim would route to S6a and miss"). | The data line decides: `dataServiceIdentifier` (iOS 13+, "the service that's currently providing data") indexes `serviceCurrentRadioAccessTechnology`. One line: that line. Several and no usable data line: conservative 2G/3G. `AccessTech.swift:63-90`, `CellularBearer.swift:210-218` | W.`testTheDataSimDecidesTheDeclaredRadio` — `("lte") is not equal to ("gs2g3g") - data rides the 3G SIM`; W.`testTwoSimsWithoutAKnownDataSimStayConservative` — `("nr") is not equal to ("gs2g3g")` |
| I12 | The default-path probe named a path "cellular" whenever `usesInterfaceType(.cellular)` was true. | Apple: a path uses a type also when it "routes through a tunnel that runs over a physical interface" or is "eligible to use multiple interfaces"; `.other` is the type of virtual networks. A VPN over mobile data, and a path that may also use Wi-Fi, were declared cellular to the SAS. The server would refuse the address, but the device's declaration must not be false. | Wi-Fi or Ethernet in the path names it; cellular is declared only when nothing virtual is in the path. Affects the observe-and-gate path only (`SessionTupleClient`, `QrSessionClient(transport: nil)`); the pinned path does not use it. `CellularBearer.swift:182-205` | W.`testAVpnOverCellularIsNotTheOperatorBearer` — `("lte") is not equal to ("unknown")`; W.`testAPathThatMayAlsoUseWifiIsNotDeclaredCellular` — `("lte") is not equal to ("wifi")` |
| I13 | `CellularBearer.probe`: `let observedPath = box.get() ?? monitor.currentPath` followed by `guard let path = observedPath`. `currentPath` is declared `NWPath`, not optional (Apple reference), so `observedPath` is not optional and the binding is a compile error. | The package cannot have been built for iOS or macOS. | The value is used directly. `CellularBearer.swift:150-160` | Not a unit test: the base sources built with Swift 5.10 against stand-ins that copy Apple's declarations fail with "initializer for conditional binding must have Optional type, not 'NWPath'" (`CellularBearer.swift:152` at `3fa6afe`); the changed sources build. **Not confirmed with Apple's compiler.** |

Tests added that passed before any change (they pin behaviour that was right and
untested): A.`testWellFormedRedirectErrorIsKeptAsIs`, A.`testATruncatedObjectIsNoVerdict`;
B.`testTokenClaimRefusesAnIdThatIsNotAUuidBeforeAnyRequest` (same guard line as I6),
B.`testTheTupleStatusStillComesBackForAnEmptyAnswer`; W.`testAnAnswerIsParsedAndTheConnectionReleased`,
W.`testNoPathOnACellularOnlyRequestIsCellularUnavailable`, W.`testATlsErrorIsNotAMissingBearer`,
W.`testAFailedConnectionAndAFailedSendReleaseTheConnection`,
W.`testASilentServerEndsAtTheTimeoutAndTheConnectionIsReleased`,
W.`testABodyThatDripsCannotOutliveTheTimeout`, W.`testAnAnswerPastTheLimitStopsBeingRead`,
W.`testOneSimNeedsNoDataServiceAndNoSimIsConservative`, W.`testPlainPathsKeepTheirNames`.

Two tests were red before the fix for a reason that is **not** a product defect, and
are counted with the guards: B.`testASmallAnswerIsStillRead` (Linux Foundation keeps
only the last piece a custom `URLProtocol` delivers to a completion-handler task; the
old reader used one) and B.`testCancellingTheTaskEndsAnExchangeThatNeverAnswers` (the
Linux shim for `data(for:)` did not forward cancellation; Apple's own does). The shim
(`LinuxCompat.swift`) is deleted: both platforms now run the same reader.

To make the red runs possible two pieces of logic were first moved, unchanged, out of
Apple-only blocks into plain functions: the exchange (`HTTPExchange` behind
`WireConnection`) and the two classifications (`CellularBearer.bearer`,
`AccessTech.dataRadio`). The existing 57 tests passed after the move and before any
fix.

Behaviour visible to an app: a redirect to an unloadable URL is an
`AuthorizationError`, not an `AuthorizeURL.Invalid`; a cancelled call throws
`CancellationError`; `claim()` / `status()` refuse an id `parsePayload` would have
refused; a QR answer over 64 KiB is no verdict; a bad tuple base URL throws instead of
stopping the app; on dual SIM and behind a VPN the declared bearer can be lower or
`UNKNOWN` where it was LTE/NR. No public declaration changed or disappeared
(`grep -rn "public " Sources`: 112 lines before, 118 after, none removed).

## 4. Parity with the Android defects D1…D13

| Android | On iOS at `3fa6afe` | Now |
|---|---|---|
| D1 redirect `error` unfiltered in the message | Present: the value became `error`, which `description` prints. | Fixed, I1 |
| D2 unloadable redirect hop thrown as an unchecked exception | Present in a milder form: Swift has no unchecked exceptions, so nothing escaped a `catch`, but the error type blamed the backend, and a host-less hop reached the transport. | Fixed, I2 |
| D3 a dripping body outlives the budget | **Not present.** One timer covers the whole exchange. | Pinned by W.`testABodyThatDripsCannotOutliveTheTimeout` (passed before) |
| D4 `toString()` prints userinfo | Present and wider: with no `description` at all, Swift printed the full URL with its query. Also `HTTPHead` and `TupleSnapshot`. | Fixed, I4 |
| D5 interrupt swallowed, retry goes ahead | Present as its Swift equivalent: task cancellation was not observed between hops, and the connection in flight was not cancelled. | Fixed, I3 |
| D6 wait for cellular outside the budget | **Not applicable.** iOS has no "request a network and wait": the connection reports `.waiting` at once and the SDK stops. `CellularBearer.wait(for:timeout:)` is a separate, app-called helper. | — |
| D7 scanned text in the exception message | Present (`InvalidPayload.description`). | Fixed, I5 |
| D8 `sessionId` unchecked in the path | Present. | Fixed, I6 |
| D9 connection not released on failure | **Not present.** The pinned exchange cancels its connection on every path (now tested); the unpinned QR session was invalidated in `defer`; the tuple client owns one session, invalidated in `deinit`. | Pinned by four W tests |
| D10 null connector → `NullPointerException`; URL in the message | Present as its Swift equivalent in the tuple client: `preconditionFailure` with the URL in the text. The QR client already threw `URLError(.badURL)` without the URL. | Fixed, I9 |
| D11 QR answer read without limit | Present on the unpinned path, and in the tuple client. Not present on the pinned path (64 KiB). | Fixed, I7 |
| D12 a cut-off JSON object read as an approval | **Not present.** `JSONSerialization` rejects a document without its closing brace. | Pinned by A.`testATruncatedObjectIsNoVerdict` (passed before) |
| D13 VPN over cellular declared as cellular | Present on the observe path, on the strength of Apple's description of `usesInterfaceType`; not re-tested on a device. | Fixed, I12; T6 |

## 5. Proposals — not made, because they change behaviour

P1…P15 keep the Android audit's numbers and meaning; "same" means the reasoning there
applies unchanged.

| # | Proposal | iOS note |
|---|---|---|
| P1 | Never follow https → http, even with the lab switch. | Same. `NumberVerification.swift:146` |
| P2 | Optional host allow-list for redirect hops. | Same. |
| P3 | Require `nonce`, `openid` in `scope`, a well-formed `code_challenge`. | Same. `AuthorizeURL.swift:53-61` |
| P4 | Refuse userinfo and a fragment in the authorization URL and in `redirect_uri`. | Same. `AppClipInvocation` already refuses userinfo. |
| P5 | Recognise the callback after normalising the default port. | Same: `https://bank/cb` and `https://bank:443/cb` differ. `AuthorizeURL.swift:95-103` |
| P6 | Compare an `iss` parameter on the callback. | Same. |
| P7 | Monotonic clock for deadlines. | `Date()` is wall-clock time. `NumberVerification.swift:83` |
| P8 | Require https in `QrSessionClient` and `SessionTupleClient`, with a lab switch. | Stronger case than on Android: ATS does not cover the pinned claim (section 1), so an `http://` base URL sends the API key and the number in clear with no platform check. Needs a new initialiser parameter (additive) and an owner decision shared with Android. |
| P9 | Let the app choose the SIM. | No way to bind an `NWConnection` to one line was found in the reference pages read; not searched exhaustively. |
| P10 | Optional "not roaming" requirement. | Same. |
| P11 | Thread safety of a shared bearer. | Not applicable: `NumberVerification` and `QrSessionClient` hold no mutable state; `BoundedSession` and `HTTPExchange` guard theirs. |
| P12 | Stop carrying the operator token in the query from the device. | Same; it is the only SIM-based form this SDK has (section 6). `AuthorizeURL.swift:76-91` |
| P13 | Optional certificate pins. | Possible through `sec_protocol_options` on the same `NWProtocolTLS.Options`; not written. |
| P14 | Header phase bounded by the budget. | Not applicable: the exchange timer already covers it. |
| P15 | Cookies between hops. | iOS sends none and keeps none. Decide which behaviour operators need; then both SDKs should match. |
| P16 | Tell "no cellular interface" from "cellular is there but the host cannot be reached". Today every non-TLS `.waiting` on a pinned request is `cellularUnavailable`, which makes the app say "turn mobile data on" and starts the operator-token path for a server that is down. | Needs the connection's path at that moment and a device to see what it reports. `CellularHTTPClient.swift:294-303` |
| P17 | Bound the app's `OperatorTokenSource.fetchOperatorToken()` by the budget. | Same gap on Android (`operatorTokens.fetch()`). No request is sent after the deadline either way. |
| P18 | In the QR client, read a verdict from a `200` only; today a body with `devicePhoneNumberVerified: true` in a 4xx/5xx would read as approved. | Same on Android. A conforming server never sends it; the bank's desktop polls the server, not the phone. `QrSessionClient.swift:265,315` |
| P19 | Do not follow redirects in the unpinned exchanges. `URLSession` follows them and re-sends the request, API key header included; the pinned path does not follow any. | Same default on Android (`HttpURLConnection`). |
| P20 | Accept only a JSON boolean for `devicePhoneNumberVerified`; today the string `"true"` also reads as true. | `QrSessionClient.swift:418-423` |
| P21 | Take the default-route probe (a 0.25 s semaphore wait) off the async path and inside the budget. | `CellularBearer.swift:137-160`, called from `NumberVerification.swift:99,108,117` |
| P22 | Hide `code` from `Mirror` / `dump()` too (`CustomReflectable`). `description` and `debugDescription` already redact. | Changes what a debugger shows. |
| P23 | Refuse an answer with two different `Location` headers; today the last one wins. | `CellularHTTPClient.swift:162-168` |
| P24 | A pre-check for the per-app mobile-data switch (`CTCellularData`), so the app can skip the silent attempt as Vonage's SDK does (Lit. README #17). | New API; needs a device. |

## 6. SIM-based verification on iOS — what a third-party app can and cannot do

**Statement.** As of 2026-12-09, a third-party iOS app cannot obtain a GSMA TS.43
temporary token (operator token) by itself, and this SDK therefore implements nothing
for it beyond the existing `OperatorTokenSource` protocol. No API was added.

What each part rests on:

| Claim | Source opened |
|---|---|
| The API allows SIM-based verification but does not say how the app gets the token: the backend presents it by CIBA (`login_hint=operatortoken:…`) or JWT-bearer (`sub = "operatortoken:…"`), and "how the API Consumers get a TS.43 temporary token … is out-of-scope". | NV r4.2 |
| CAMARA's guide to obtaining the token covers Android only: its header reads "Scope: Android (TS.43 / GMS path)", and its steps go through the Android Digital Credentials API. It has no iOS section. | OT guide |
| Apple's CoreTelephony index names no call for EAP-AKA, an entitlement server, TS.43 or an operator token. The nearest items: `CTSubscriber.carrierToken` — "authorization information about the subscriber", a token "the carrier API obtains … from a carrier-provided server" that "authenticates your app to a server provided by the carrier"; and `CTCellularPlanStatus`, which "validates tokens for UPI device verification". The pages do not say which apps may use them and do not connect them to TS.43. | Apple reference |
| The one published iOS implementation is an operator deliverable: Aduna's carrier-side SDK requires "Apple carrier entitlements for the Carrier app, which allow the SDK to retrieve the carrier token", an App Clip in the carrier app, an AASA file and a hand-over page opened in Safari; both its SDKs state iOS 18.6+. The app-side SDK "opens carrier/app URL", and SIM-based authentication "involves leaving the app and returning via deep link callback". | Aduna |
| No Apple developer documentation of a third-party TS.43 / operator-token API was found by the literature survey either. | Lit. README, finding 13 and "Not found" |

Consequences:

- **It is not silent on iOS.** The user leaves the bank's app for the operator's App
  Clip and comes back. `prompt=none` semantics do not describe that flow.
- **It needs iOS 18.6 or later and the operator's cooperation.** The operator must
  ship an app with carrier entitlements from Apple. For this project that is a
  commercial item with the operator, not a code item.
- **What the token would be is not settled.** In the Aduna flow the bank app receives
  an *encrypted* carrier token meant for the Aggregator, as on Android where the device
  holds an SD-JWT. The Restlink gateway accepts a *bare* token as
  `login_hint=operatortoken:` (Android audit, section 6). An adapter that feeds the one
  into the other would be wrong, for the reason given there. Do not write one before
  the operator names the channel and the token form.
- **`OperatorTokenSource` stays** because the gateway's device-driven variant is what
  the lab runs (`/ts43` → token → `login_hint`). It is a Restlink variant, works
  against this gateway only, and puts the token in a URL (P12).
- `CTSubscriber.carrierToken` is **not** proposed as a source: nothing read says a
  bank app may call it, what it contains, or that a CAMARA authorization server
  accepts it. Using it would be a guess.

The README section "SIM-based verification on iOS" says the same in four rows.

## 7. What this package cannot do

| Cannot | Because | Where it lives instead |
|---|---|---|
| Obtain a TS.43 token | Section 6. | Operator app + App Clip, if the operator builds one |
| Choose which SIM carries the request | No such control found (P9). | The user's data-line setting |
| Pin a `URLSession`, a web view, `ASWebAuthenticationSession` or `SFSafariViewController` to cellular | `requiredInterfaceType` is on `NWParameters` only (Apple reference); the session and browser types run the request themselves. | `CellularHTTPClient` |
| Turn mobile data on, or override the per-app mobile-data switch | A user setting. | App UI, P24 |
| Rely on ATS | ATS does not apply to the Network framework (Apple). | The SDK's own scheme rules; P8 |
| See the translated (post-CGNAT) source port | Not observable on the device. | Open item P-H8 in `sas-host/TODO.md` |
| Attest the device or the app | App Attest / DeviceCheck are app + backend work. | App + backend |
| Follow a redirect chain that needs cookies | The pinned client writes HTTP/1.1 itself and has no cookie store (P15). | — |
| Prove any platform behaviour | No Apple toolchain and no device were available; section 9. | macOS CI + device run |

## 8. Changes needed in files this task does not own

None is required for the fixes.

- `docs/design/camara-nv2-device-sdk.md`: the iOS test count (57) is now 95; the
  "Not verified here" note should say the Apple-only code failed a stand-in build and
  link to this audit; §6b can link to the SIM-based statement.
- `sdk/README.md` / `README.md` (open items): the open item "`swift test` on macOS" should be
  raised to "the package has never been built on macOS; one compile error was found by
  reading" — it blocks any iOS delivery.
- P8, P12, P15, P17, P18, P19 are shared with `sdk/ue-android` (and P12 with
  `sdk/ue-web` and `sas-api`): decide once, change both.
- CI: a macOS job running `swift build && swift test` in `sdk/ue-ios` would have caught
  I13. No workflow file is owned by this task.

## 9. Device and macOS test list (none of this is proven yet)

| # | Test | Expect |
|---|---|---|
| T0 | `swift build` and `swift test` on macOS, Xcode current | builds; the 3 tests skipped on Linux run; no new compile error in `CellularHTTPClient.swift`, `CellularBearer.swift` |
| T1 | iPhone, Wi-Fi connected + mobile data on: `authorize()` | request leaves over cellular (the operator sees the PGW address); Wi-Fi stays the default route |
| T2 | Mobile data off / airplane mode / Wi-Fi-only iPad | `CellularBearer.Unavailable` at once; no request sent. Also: server down with cellular up — record whether it reads as "no cellular" (P16) |
| T3 | Cellular only | same as T1 |
| T4 | 200 calls in a row, mixed outcomes; then cancel a call mid-flight | no connection left (Instruments › Network); the cancelled call returns `CancellationError` promptly |
| T5 | Dual SIM, data on line 2, number of line 1 typed; lines on different generations | `devicePhoneNumberVerified: false`; `X-Sas-Access-Tech` names the data line's radio; `dataServiceIdentifier` is non-nil |
| T6 | VPN on (per-app and full-tunnel, with and without "include all networks") | pinned request: leaves on cellular or fails — never through the tunnel; `CellularBearer().accessTech()` is `UNKNOWN`, not LTE/NR. Also record whether a plain cellular path ever reports `.other` (if it does, I12 is too strict) |
| T7 | iCloud Private Relay on | record the source address the server saw for the pinned request; expect the server's verdict or `access_denied`, no hang |
| T8 | Low Data Mode on; mobile data disabled for the app in Settings; Wi-Fi Assist on | failure within the budget; which error |
| T9 | IPv6-only APN | whatever the operator's resolver decides; record the source address |
| T10 | Roaming SIM | server verdict or `access_denied`; no hang |
| T11 | Wi-Fi up with cellular available: `CellularBearer().accessTech()` | `WIFI` (I12: never a cellular name while Wi-Fi is in the path) |
| T12 | Force a TLS failure and a DNS failure | error descriptions contain no query string; TLS failure is not reported as "no cellular" |
| T13 | TLS 1.1-only server | refused |
| T14 | App Clip build: invocation from a QR code and from a Safari card; relaunch from the App Library | claim leaves on cellular; a stale session reads as not approved |
| T15 | `SessionTupleClient` and `QrSessionClient.status` against a server sending a 10 MiB body | memory flat; status returned / no verdict |

## 10. Parity fixes after the Web audit (2026-12-09)

The Web SDK audit (`web-sdk-audit-2026-12.md`, defects W5, W9, W10, W11) found four
faults of one family in the Android SDK; this package was checked for the same four.
**All four were present** and are fixed. Two of them were proposals P18 and P20 of
section 5, which are now made. The Web SDK's fixed code is the reference
(`sdk/ue-web/src/qr-session.js`, `strict-json.js`, `number-verification.js`). No public
declaration changed. Tests are in the new `Tests/UESDKTests/VerdictParityTests.swift`
(**V**); each failed before its fix, and the text is the failure observed on Linux.

| # | Defect | Fix | Test and the red message |
|---|---|---|---|
| V1 (W9, P18) | Both exchanges parsed a 4xx / 5xx body ("it carries the server's reason"). A `401` or `500` carrying `RESOLVED` / `true` was an approval, on the pinned claim and on the `URLSession` path. | Only a `200` answer is read. A 4xx / 5xx is no verdict: `state` `.unknown`, `verified` nil, no reason, no decision. Other statuses throw, as before. `QrSessionClient.swift:269-275,324-329` | V.`testAnAnswerThatIsNot200IsNoVerdictOnThePinnedClaim` — "HTTP 400 approved a claim", "HTTP 401 approved a claim", …; V.`testAnAnswerThatIsNot200IsNoVerdictOnTheUnpinnedExchanges` — "HTTP 400 approved a login" |
| V2 (W10, P20) | `Flat` kept every scalar as text, so `"true"` in any letter case was `true`. `JSONSerialization` kept one of two members of one name (the last one on corelibs), so `false` followed by `true` was an approval. | `Flat` reads through `FlatJSON`, a strict reader for one flat object (RFC 8259; the rules of Android `JsonTree` and Web `strict-json.js`), and keeps the JSON type. A member named twice, text around the object, a nested value, or a malformed number, string or literal makes the whole answer unreadable. The Darwin / corelibs difference in how a boolean is boxed is gone with `JSONSerialization`. `QrSessionClient.swift:398-670` | V.`testOnlyTheJsonLiteralTrueApproves` — "devicePhoneNumberVerified:\"true\" approved a claim"; V.`testAMemberNamedTwiceIsNoVerdict` — "one of two members of one name approved a claim"; V.`testTheReaderAcceptsOneJsonObjectAndNothingElse` — 3 failures |
| V3 (W11) | The answer's `sessionId` was handed to the caller but never compared with the session claimed or polled. | `Flat.about(_:)`: an answer that names another session, or whose id is not a string, is no answer. An absent or `null` id is accepted, as in the Web SDK; the comparison ignores letter case. `QrSessionClient.swift:235,275,302,429-434` | V.`testTheVerdictOfAnotherSessionIsNoVerdict` — "the verdict of another session approved this claim" |
| V4 (W5) | `AuthorizeURL.query` threw `Invalid(rule: "parameter repeated: <name>")`; `rule` is the error's description. | The rule is `parameter repeated`. `AuthorizeURL.swift:167-179` | V.`testARepeatedParameterIsRefusedWithoutItsName` — "the rule echoed a parameter name: parameter repeated: +251911000001" |

Two more tests guard behaviour that did not change and passed before the fixes:
V.`testAnApprovalInA200AnswerForThisSessionIsRead` and
V.`testAnAnswerThatNamesNoSessionIsReadAsBefore`.

Not present here:

- Bad percent-encoding reaching a message (the second half of W5): the rule is the fixed
  text `query is not valid percent-encoding` (`AuthorizeURL.swift:174-178`).
- W12 (`qrPayload` handed to a renderer): this SDK is the phone half and never opens a
  session.

Differences from the Android and Web clients that remain, none of them looser:

- Only `200` is read here; Android and Web read any 2xx. The gateway answers `200`.
- The body of a 4xx / 5xx answer is still received (at most 64 KiB, or 8 KiB on the pinned
  path) before the status is looked at; it is not parsed. Android and Web do not read it.
- `state` must be spelled exactly as in the contract; Android and Web ignore letter case.
- A `\u` escape that is half of a surrogate pair is refused: a Swift string cannot hold
  one. The Android reader keeps it.

Decisions taken, to be confirmed: the same four as in the Android audit, section 9
(no parameter name at all in V4; an absent `sessionId` accepted; `fallbackReason` and
`decision` not held to the shape of a code; `expiresInSeconds` `-1` for anything but a
whole number of 0 or more).

Evidence: `swift test` in `swift:5.10-jammy` (Linux, own uid, `HOME=/tmp`) — `Executed 104
tests, with 3 tests skipped and 0 failures` (was 95 / 3 / 0). `FlatJSON` is plain Swift
with no platform branch, but like the rest of this package it has not been built on macOS
(section 8).

## Proposals implemented (2026-12-10) — authorization path

Authorization path of `NumberVerification` / `AuthorizeURL` / `HTTPWire`. Additive API only:
the public initialiser of `NumberVerification` became a `convenience init` with the same
signature (an internal one takes the clock seam). No Apple-only code was changed: every edit
compiles and runs in the Linux CI. Tests: `AuthorizationHardeningTests` (21 tests; the 15
that cover a change failed before it, the other 6 guard unchanged behaviour). Red messages
from the run before the fix.

| P | Done | Where | Test (red message before the fix) |
|---|---|---|---|
| P1 | `allowInsecureHTTPForLab` admits an `http` first URL and `http` → `http` hops only; a hop from https to http is `invalid_response` and not loaded. | `NumberVerification.follow` | `testAnHttpsChainNeverStepsDownToHttpEvenInTheLab` — "expected a refusal"; "("2") is not equal to ("1") - the http hop is never loaded" |
| P2 | `Configuration.allowedRedirectHosts`, no default: an unlisted hop host (exact, case ignored) is `invalid_response` and not loaded. | `follow` | `testAHopToAHostOutsideTheAllowListIsNotLoaded` — "expected a refusal" |
| P4 | Userinfo and a fragment in the URL and in `redirect_uri` throw `AuthorizeURL.Invalid` (RFC 9110 §4.2.4; RFC 6749 §3.1.2); a hop with userinfo is `invalid_response`. | `AuthorizeURL.init`, `follow` | `testUserinfoAndFragmentAreRefused` — "XCTAssertThrowsError failed: did not throw error" (4×) |
| P5 | Callback matched on scheme + host (case ignored) + effective port (RFC 9110 §4.2.1–§4.2.3) + exact path; a Location with userinfo is never the callback. | `AuthorizeURL.isRedirect` | `testTheCallbackIsRecognisedAfterDefaultPortNormalisation` — "XCTAssertTrue failed - default port" |
| P6 | `Configuration.expectedIssuer`: `iss` mandatory and equal by simple string comparison (RFC 9207 §2.4), on success and error, before `state`; else `AuthorizationError.invalidIssuer`. | `AuthorizeURL.complete` | `testAMissingOrDifferentIssuerIsRefused` — "expected a refusal"; "("access_denied") is not equal to ("invalid_issuer")" |
| Web P9 | `state` checked on an error redirect: missing or different is `invalid_state`. | `AuthorizeURL.complete` | `testAnErrorCallbackWithoutOrWithAnotherStateIsAStateMismatch` — "("access_denied") is not equal to ("invalid_state")" |
| P7 | Budget on `DispatchTime` uptime through an internal `SdkClock` seam (added first on the wall clock, run red, then moved). `CellularBearer.wait(for:timeout:)` also moved to `DispatchTime`. | `NumberVerification`, `CellularBearer` | `testAWallClockStepDoesNotEndTheCall` — "threw error "timedOut""; `testTheBudgetRunsOnTheMonotonicClock` — "a spent budget must end the call" |
| P17 | `fetchOperatorToken()` is raced against the remaining budget; on expiry its task is cancelled, nothing is sent, the call ends with `TransportError.timedOut`. | `NumberVerification.race` | `testASlowTokenSourceIsCutAtTheBudgetAndNothingIsSent` — "("3000") is not less than ("1500") - waited 3000 ms for a 300 ms budget" |
| P12 | `Configuration.operatorTokens` and `AuthorizeURL.withOperatorToken(_:)` are `@available(*, deprecated, message:)` pointing to CIBA / JWT bearer (`sdk/bank-backend`). `invalid_request` on the token path is `AuthorizationError.operatorTokenNotAccepted` (contract C2). | `authorize` | `testAGatewayThatRefusesTheDeviceTokenIsADistinctOutcome` — "("invalid_request") is not equal to ("operator_token_not_accepted")" |
| P23 | `HTTPWire.parse` marks two different `Location` fields (`HTTPHead.ambiguousLocation`, new, defaulted); `follow` refuses such an answer as `invalid_response` (RFC 9110 §5.3). | `CellularHTTPClient.swift`, `follow` | `testTwoDifferentLocationHeadersAreMarked`, `testAnAnswerWithTwoLocationsIsRefused` — "XCTAssertTrue failed", "expected a refusal" |
| P22 | `AuthorizationResult: CustomReflectable` — `Mirror` and `dump()` show `<redacted>` for the code (and leave out `state`). | `AuthorizationResult.swift` | `testTheCodeIsHiddenFromMirrorAndDump` — "XCTAssertFalse failed - code: SECRET-CODE state: s1 …" |
| P21 | The default-route probe is no longer called synchronously on the caller's task: it runs on a global dispatch queue and is raced against what is left of the budget (`.unknown` when the budget ends first). The probe itself (`NWPathMonitor`, Apple-only) is unchanged, so this was done without touching code the Linux build compiles out. | `NumberVerification.observedWithin` | `testASlowDefaultRouteProbeDoesNotHoldTheCallPastTheBudget` — "("2000") is not less than ("1500") - the probe held the call 2000 ms past a 300 ms budget" |

Changed existing test: `AuditHardeningTests.testDescriptionOfTheRequestNeverCarriesTheQueryOrUserinfo`
built a request with userinfo; it now checks that such a request is refused without echoing
the credential, and checks the description on a request with a `login_hint`.

Totals (Linux, `swift:5.10-jammy`): `Executed 125 tests, with 3 tests skipped and 0 failures`
(was 104 run). Deprecation warnings are expected where tests and the SDK itself use the
deprecated operator-token path.

Decided not to do now:

- **P3**: would refuse conforming consumers; ICM r4.2 makes them "should".
- **P9** (choose the SIM), **P16** (no cellular vs host unreachable), **P24**
  (`CTCellularData` pre-check): need a handset.
- **P10** ("not roaming"): the operator fact is not known.
- **P13** (pins): rotation cost is the owner's.
- **P15** (cookies): unchanged — iOS sends and keeps none.
- P8, P11, P14, P18–P20 are outside this task or already settled.

Still to check on macOS / a device: the race helpers use only Swift concurrency and
Dispatch, but the `NWPathMonitor` probe has never run inside them on Apple hardware.

## Proposals implemented (2026-12-10) — QR hand-off and tuple clients

Scope: `QrSessionClient` and `SessionTupleClient` only, together with the gateway's QR
relay mitigations (RFC 10027 §6.1.16, §6.1.17). Tests: `QrHandOffRulesTests` (14, all
written first; 11 failed against an API skeleton, e.g. "status accepted
https://sas.example.et/?next=x", "code [7] accepted", "HTTP 301 returned as a tuple
status", and for the redirect delegate "XCTAssertNil failed - the API key and the number
must not be replayed to the Location").

| Proposal | Done | Where |
|---|---|---|
| P8 https for the QR and tuple clients | Yes. `allowInsecureHTTPForLab: Bool = false` added to both initialisers (and the internal test initialiser); `https` required, `http` only with the switch; userinfo, a query or a fragment refused in every mode. New error `QrSessionClient.UnusableBaseURL`; text that is not a URL stays `URLError(.badURL)`. Checked before any request, on the pinned path too (ATS does not cover it). | `QrSessionClient.checkedBaseURL` |
| P19 no redirects on the unpinned exchanges | Yes. `BoundedSession` answers nil to `urlSession(_:task:willPerformHTTPRedirection:newRequest:completionHandler:)`, so the 3xx itself ends the task; the QR client already treated a 3xx as an error, the tuple client now does too (`URLError(.badServerResponse)` instead of returning 301). The delegate method is an extension written in `QrSessionClient.swift`, because `BoundedSession.swift` was not in this change's files; it belongs in that file (move it, no behaviour change). | `QrSessionClient.swift` (extension), `SessionTupleClient.send` |
| Initiation read (new, contract C3) | `initiation(sasBaseUrl:sessionId:)` → `Initiation`; `NoSuchSession` for a 404, `UnusableInitiation` for every other answer. Same rules as Android: strict JSON (`FlatJSON` gained an opt-in nesting depth for the one `initiator` object; `Flat` still refuses any nesting), RFC 3339 `createdAt`, strings 1-64 scalars without Cc, separators, bidi controls, `<` `>`. | `QrSessionClient.initiation`, `readInitiation`, `FlatJSON.object(_:nesting:)` |
| Binding code (new, contract C4) | `claim(..., bindingCode: String? = nil)`; exactly two ASCII digits else `InvalidBindingCode` before any request; sent as `bindingCode` on the pinned and the token path. | `QrSessionClient.claim` |

Not done, and why:

- `create()`: the iOS SDK has no create; the desktop side is the Web SDK.
- Polling floor, back-off, monotonic deadline: the iOS QR client does not poll (`status`
  is one read), so nothing applies here. P7 for `NumberVerification` is not in this
  change's files.
- Not proven: the redirect delegate is exercised by calling it directly and through
  3xx answers of a `URLProtocol` stub; a real `URLSession` redirect on Darwin has not
  been run (section 9 list).

Evidence: `swift test` in `swift:5.10-jammy` — `Executed 118 tests, with 3 tests skipped
and 0 failures` (was 104 / 3 / 0).

## SIM-based first, network fallback (2026-12-09) — `SilentLogin`, App Clip token source

**This section overrides section 6's statement "No API was added."** On the owner's
decision of 2026-12-09 the device SDKs try SIM-based verification (v2, a GSMA TS.43
temporary token) first and network-based (v1, the silent `/authorize`) second, and on iOS
the token comes through the **operator's** App Clip. Two public types were added. What
section 6 says about the platform still holds: a third-party app cannot obtain the token
by itself, the flow is not silent, and it needs an operator App Clip with Apple carrier
entitlements. What changed is that the SDK now has the bank-app half of that flow, and
the token goes to the bank backend, never into a URL the device sends (P12 does not apply
to the new path; the deprecated `Configuration.operatorTokens` seam is unchanged).

| Added | What it does | File |
|---|---|---|
| `SilentLogin` | Modes `SIM_THEN_NETWORK` (default), `NETWORK_ONLY`, `SIM_ONLY`. Source → token within `simBudget` (60 s: the user leaves the app) → `Backend.withOperatorToken` → answer (`SIM_BASED`); on `no_token_source`, `no_token`, `token_source_failed`, `token_source_timeout` or `token_unusable` the reason is kept and v1 runs (`NETWORK`). Both failed → `SilentLogin.Failure(simReason, networkError)`. Bank-backend errors and the caller's cancellation end the call unchanged, never a fallback. The source is raced against the budget with `NumberVerification.race` (resume-once), so a source that ignores cancellation cannot hold the call. The v1 `NumberVerification` is built with `operatorTokens` cleared. | `Sources/UESDK/SilentLogin.swift` |
| `SilentLogin.Backend<Answer>` | A struct of three closures rather than a protocol with an associated type: the app wires the client it already has, no conforming type, no generic constraint at the call site (and a protocol nested in a type needs a newer compiler than the package's 5.9 tools version). nil from `withOperatorToken` means "unusable token"; a false verdict is an answer. | same |
| `AppClipOperatorTokenSource` | Opens `operatorURL` + `return_uri=<returnURL>&state=<32 random bytes, base64url>` (existing query kept, percent-encoded); `handle(_:)` takes only `returnURL`'s scheme + host + path with the pending `state` (constant time), a token non-blank and ≤ 4096 bytes, no repeated `state` / `token`; `error` → nil. One pending request (a new fetch ends the old with nil); cancellation and `open` = false → nil. Both URLs https, no userinfo; the operator URL may not already carry the return URI or state. Default `open` = `UIApplication.shared.open` under `#if canImport(UIKit)`. | `Sources/UESDK/AppClipOperatorTokenSource.swift` |

Network-path error codes in `Failure.networkError` are the strings the Android
SilentLogin sets: `cellular_unavailable` (`CellularBearer.Unavailable`), `timeout`
(`TransportError.timedOut`, the 15 s budget), `invalid_authorize_url`
(`AuthorizeURL.Invalid`; its rule stays off the code), `network_error` for any other
transport failure, and the code of an `AuthorizationError` unchanged. Android's
`interrupted` is a thrown `CancellationError` here (the Swift convention), not a code;
Android's `no_answer` cannot occur, because `completeNetworkLogin` returns a non-optional
answer. The token is handed to the backend exactly as the source returned it.

Tests (`Tests/UESDKTests/SilentLoginTests.swift` 19, `AppClipOperatorTokenSourceTests.swift`
12), all written before the code and run against an API skeleton first. Seen red:
SilentLogin 15 of the first 16 (e.g. `Failure(simReason: nil, networkError: nil)` is not
equal to `Failure(simReason: noToken, networkError: "cellular_unavailable")`; "expected
CancellationError, got Failure"; "token: expected the bank's error"); after the codes were
aligned with Android, `invalid_authorize_url` and `timeout` ("network: invalid_request" /
"network: network_error" is not equal to …); the App Clip source 11 of 12 ("the operator
URL was not opened", "XCTAssertEqual failed: 0 is not equal to 1", "did not throw error -
http://clip.operator.example/nv / https://bank.example/r"). Passed before the change, so
they guard only: `testDefaultsAreSimFirstWithASixtySecondBudget` (declared defaults),
`testNoPendingRequestConsumesNothing`, `testAnotherTransportFailureIsNetworkError` and
`testTheTokenReachesTheBankExactlyAsReturned` (behaviour already in place when written).

Not proven, added to section 9:

| # | Test | Expect |
|---|---|---|
| T16 | Operator App Clip round trip on an iPhone (iOS 18.6+): bank app → App Clip card → back through the universal link | `handle` returns true once; `SilentLogin` path `SIM_BASED`; the bank backend's verdict |
| T17 | Same, the user returns without finishing / the App Clip answers `error` | `token_source_timeout` after `simBudget` / `no_token`; the network path runs |
| T18 | The app is suspended while the user is in the App Clip | the 60 s budget still ends the wait when the app is back; no second callback is consumed |

Evidence: `swift test` in `swift:5.10-jammy` — `Executed 172 tests, with 3 tests skipped
and 0 failures` (was 141 / 3 / 0).

## The operator App Clip side (2026-12-10) — `AppClipTokenResponder`, round trip, end to end

The section above added the bank-app half of the App Clip exchange. This change adds the
other half, for the **operator's** App Clip, and runs the round trip end to end against
the packaged servers. Nothing here obtains a token by itself: the token closure is the
operator's own client of its entitlement server.

| Added | What it does | File |
|---|---|---|
| `AppClipTokenResponder` | `init(allowedReturnURLs:parameterNames:open:)` — the registered bank return URLs (https, host, no userinfo, no fragment, no agreed parameter name in their own query; non-empty list; names non-empty and distinct). `invocation(from: URL)` / `invocation(from: NSUserActivity)` (the latter under `#if canImport(Darwin)`, browsing-web type and a URL required, as `AppClipInvocation`) → `Invocation(returnURL, state)` or `Refused(rule)`. `respond(to:token:)` (URL, activity or `Invocation`) → `Outcome(kind, opened, rule)`. | `Sources/UESDK/AppClipTokenResponder.swift` |

Rules, each with the document opened for it:

| Rule | Source |
|---|---|
| `return_uri` must equal an allowed entry: scheme and host case-insensitive, port with the scheme default (443), path and query byte for byte; no prefix, suffix or dot-segment normalisation | Lit. `2025-ietf-rfc9700-oauth-security-bcp.txt` §2.1 (exact string matching of redirect URIs) |
| A refused invocation opens nothing and does not call the token closure; an `Invocation` read by another responder is checked against this responder's list again | RFC 9700 §4.11.1 (a client must not be an open redirector; redirect only to allowed targets) |
| No userinfo in `return_uri`; https only (443 default) | RFC 9110 §4.2.4 / §4.2.2, as `AuthorizeURL` already applies them |
| `state`: present, base64url without padding (alphabet of RFC 4648 §5), ≤ 128 characters, echoed unchanged | Lit. `2015-ietf-rfc7636-pkce.txt` §2 ("Base64url Encoding"); 128 = the spec's bound (the bank's source sends 43) |
| Any query parameter repeated → refused (reuses `AuthorizeURL.query`) | same rule as the authorization request (RFC 9700 §2.1 spirit; never resolve a second value) |
| nil / blank token → `error=access_denied`; closure throws (cancellation included) or token > `AppClipOperatorTokenSource.maxTokenLength` → `error=server_error` | OAuth 2.0 authorization error codes, RFC 6749 §4.1.2.1 as RFC 9700 §4.11.2 refers to it (RFC 6749 itself is not in Lit.; the two codes also appear in Lit. `2021-openid-ciba-core-1_0.html` and, for TS.43 failures, Lit. `2026-android-phone-number-verification-implement.txt`) |

Decisions the task did not fix: the rule texts name the parameter by its role
(`return_uri missing`) whatever the agreed name; a blank token is treated as no token
(`access_denied`) and an oversized one as `server_error`, so the bank app ends at once
instead of waiting out `simBudget` for a callback it would ignore; the invocation URL's
own host is not checked (iOS only delivers URLs of the operator's registered App Clip
experience to it); the return URL's registered query is kept and `state` + `token` /
`error` are appended after it.

Tests, written before the code:

- `AppClipTokenResponderTests` (20) — run first against a skeleton whose methods refused
  everything: 19 red (e.g. `XCTAssertEqual failed: ("Optional("not implemented")") is not
  equal to ("Optional("return_uri is not an allowed return URL")") -
  https://bank.example.evil.example/sa/return`; `("refused") is not equal to
  ("accessDenied")`; `did not throw error - []`). `testARefusedInvocationOpensNothingAndAsksForNoToken`
  passed against the skeleton (it refused everything) and guards behaviour only.
- `AppClipRoundTripTests` (5) — source ↔ responder ↔ `SilentLogin`, both halves wired as
  iOS wires them (`open` of one calls the other). Run against the responder with its answer
  path replaced by a refusal: 4 red (`("network") is not equal to ("simBased")`; `("[]") is
  not equal to ("["eyJ.tk-1+x/=&y"]") - the bank did not get the operator's token
  unchanged`; `("5.0014…") is not less than ("4.0") - the bank waited out its budget on
  accessDenied`). `testAWrongAllowListSendsNothingBackAndTheNetworkPathRuns` passes against
  a refusing responder by construction.
- `AppClipE2ETests` (2, skipped unless `UESDK_E2E_BANK` and `UESDK_E2E_ECS` are set) —
  `scripts/ios-appclip-e2e.sh` starts the packaged sas-ecs and sas-camara (configured as
  `scripts/login-backend-e2e.sh` does) and the reference backend
  (`LoginBackendE2E --serve <port> <dir>`, new) on the host loopback, then runs the tests
  in `swift:5.10-jammy` with `--network host`. Run 1: the responder's token closure asks
  sas-ecs `/entitlement/issue` for a lab token, the bank backend presents it (JWT bearer
  `sub=operatortoken:`) → `SIM_BASED`, `loginSuccess` true with a session. Run 2: the
  closure returns a token the gateway cannot redeem → the backend answers
  `{"tokenUnusable":true}` → v1 starts with the backend's real `/authorize` URL → on Linux
  there is no cellular interface → `Failure(simReason: token_unusable, networkError:
  cellular_unavailable)`. The script refuses to start when 8085, 8095 or the backend port
  is taken and stops everything it started by PID.

Evidence: `swift test` in `swift:5.10-jammy` — `Executed 199 tests, with 5 tests skipped
and 0 failures` (was 172 / 3 / 0; the 2 new skips are the e2e tests without their env);
`scripts/ios-appclip-e2e.sh` — `IOS APP CLIP E2E: ALL PASS`;
`scripts/login-backend-e2e.sh` still `LOGIN BACKEND E2E: ALL PASS`.

Not proven, added to section 9:

| # | Test | Expect |
|---|---|---|
| T19 | Operator App Clip invoked by the bank app's operator URL (App Clip experience + AASA `appclips` entry, iOS 18.6+, carrier entitlement) | `onContinueUserActivity(NSUserActivityTypeBrowsingWeb)` gets `webpageURL` with `return_uri` and `state` intact, cold and warm launch |
| T20 | The operator's carrier-token client inside the App Clip | a bare temporary token the gateway redeems: `SIM_BASED`, `loginSuccess` true on the bank's real backend |
| T21 | `UIApplication.shared.open(<return URL>)` from the App Clip | lands in the bank app's universal-link handler, not Safari; `outcome.opened` true; `handle` consumes it once |
| T22 | Invocation edited to a return URL not on the list | nothing opened; the token client is not called |
| T23 | The operator's client fails inside the App Clip (airplane mode) | `error=server_error` at once; the bank app runs v1 with `no_token`, not after `simBudget` |
| T24 | App Clip relaunched from the App Library (previous invocation URL re-delivered) | the bank app has no pending request with that state; the callback is ignored |
