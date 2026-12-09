# Today's task — CAMARA NV v2 (SS7/MAP + Diameter/S6a + TS.43)

> Date: 2026-10-13 · Tree: `worktrees/silent-authentication/main` · Branch: `nv-2`
> This document compares the **request** (`docs/request-sdk-camara-v2-upgrade.md`)
> with the **actual code** in the repo. Every "already exists" line points to an existing file, checkable
> with `ls` / `grep` / `ffprobe` / `tshark`.

---

## 0. Important correction

The two packages **`com.camara.nv2.api`** and **`com.camara.nv2.android`** that were written
into the draft of this document **do not exist in the repo** — that was made-up code.
Restlink's real device SDK lives at:

| Layer | Real package / path |
|---|---|
| Core SDK (JVM) | `ue-sdk` (merged into `sdk/ue-android/` on 2026-10-28) — `Connector`, `AccessTech`, `CellularRequirement`, `SessionTupleClient`, `SessionTupleCollector` |
| Android | `sdk/ue-android/` — implements `Connector` with `android.net.Network.openConnection(URL)` |
| iOS | `sdk/ue-ios/` — Swift, `NWPathMonitor` + `NWConnection` |
| Web | `sdk/ue-web/src/session-tuple.js` |

---

## 1. CAMARA NV v2 requirements → actual code

Source of the requirements: `docs/request-sdk-camara-v2-upgrade.md`
(§A OAuth, §B login hint, §C endpoints, §D SDK).

### 1.1 API contract

| Requirement | Implementation | File |
|---|---|---|
| `POST /number-verification/v2/verify` | alias `/camara/...`, body `{phoneNumber}` **or** `{hashedPhoneNumber}` (exactly 1 of the 2) | `sas-host/src/main/java/et/restlink/sas/api/VerifyResource.java` |
| `GET /number-verification/v2/device-phone-number` | alias `/retrieve-phone-number` | same file |
| `x-correlator` `^[a-zA-Z0-9-_:;./<>{}]{0,256}$`, echoed back | ✅ | `sas-api/.../security/RequestValidator.java` |
| Unknown fields rejected with `400 INVALID_ARGUMENT` | `quarkus.jackson.fail-on-unknown-properties=true` | `sas-host/src/main/resources/application.properties` |
| `/camara/health` → `UP` | ✅ | `sas-host/.../bootstrap/SasBootstrap.java` |

### 1.2 Auth / token

| Requirement | Implementation | File |
|---|---|---|
| `private_key_jwt` client auth | ✅ | `SasBootstrap` (OAuth AS) |
| Single-use token (1 token = 1 API call) | ✅ | `sas-common/.../security/ReplayGuard.java` |
| TTL ≤ 300 s, **no** refresh token for the NV scope | ✅ | `sas-common/.../security/SasSecurityConfig.java` |
| Scope `number-verification:verify` | ✅ | `sas-api/.../security/TokenValidator.java` |
| CIBA poll + `client_credentials` + JWT bearer | ✅ | `SasBootstrap` (`/bc-authorize`, `/token`) |
| 403 when the token is not a mobile-network auth | `USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK` | `TokenValidator.validateAmr()` |

### 1.3 Login hint

| Form | Implementation |
|---|---|
| `tel:+<E.164>` | ✅ `sas-common/.../id/PhoneNumberNormalizer.java` |
| `ipport` | ✅ via the resolver (`ResolverBackend`, `ResolverResult`) |
| `operatortoken:<tk>` (TS.43) | ✅ JWT bearer `sub=operatortoken:<tk>` → identity anchor at `sas-ecs` |

### 1.4 Mobile SDK

| Requirement | Implementation | Notes |
|---|---|---|
| Android: pick the cellular network correctly when Wi-Fi is on | `ue-sdk-android` → `Connector` = `Network.openConnection(URL)` | ✅ correct mechanism |
| iOS: **cannot** be forced through `URLSession` | `ue-sdk-ios` uses `NWConnection` + `NWPathMonitor` | ⚠️ `URLSessionConfiguration.requiredInterfaceType` **does not exist**; `requiredInterfaceType` is on `NWParameters` and binds `NWConnection`, not `URLSession` |
| Fail-closed when cellular cannot be proven | `CellularRequirement.check()` → `CellularUnavailableException` | ✅ never silently drops down to Wi-Fi |
| Web: observe `navigator.connection`, fail-closed | `sdk/ue-web/src/session-tuple.js` | ✅ |

---

## 2. 3GPP / GSMA specs behind it

| Spec | Where it is used |
|---|---|
| TS 29.002 (MAP) | `Jss7MapVerifierBackend` — PSI / SAI; `MapSendImsiBinding` — SendIMSI (SSN 3) |
| TS 29.272 (S6a) | `CorsacS6aVerifierBackend` — ULR/ULA |
| TS 29.273 (S6b/SWx) | `CorsacSwxVerifierBackend` — EAP-AKA over SWx |
| GSMA TS.43 | `EntitlementSbb`, `Ts43Resource`, `EapAkaServer` |
| GSMA FS.11 §3.3.4 | no interconnect ATI; only query our own HLR/HSS |

Protocol notes fixed along the way (see `docs/design/entitlement-core-nw-plan-2.md` §2.1):
- **One jSS7 stack per host** — two stacks compete for the SCTP port, the loser gets no association
  (`No AS found for routing message … si=3`).
- `sendImsi` rides **SSN 3 (OAM)**, not the HLR's SSN 6.
- `imsiRetrievalContext` exists only in AC version 2.
- `MAPService*.activate()` must be called explicitly — this jSS7 fork does not activate them itself.
- `sctp-impl` must be on the runtime classpath.

---

## 3. Work done today

### 3.1 Fix S6a so the HSS actually answers (`01a31ad`)

Before this, `CorsacS6aVerifierBackend.addLink()` hardcoded `0.0.0.0`; the kernel picked a
LAN/IPv6 source that the peer refused → `CER Failed with error 3010`.

| Change | File |
|---|---|
| New config key `sas.transport.diameter.local-bind-address` (default `0.0.0.0`) | `sas-operator-adapter/.../config/SasTransportConfig.java` |
| `effectiveLocalBindAddress()` | `.../diameter/DiameterConfig.java` |
| S6a + SWx use this function in `addLink` | `.../ras/s6averifier/CorsacS6aVerifierBackend.java`, `.../ras/swxverifier/CorsacSwxVerifierBackend.java` |
| The CER Origin-Host becomes configurable, default `ecs.restlink.et` | `sas-diameter-testapp/.../diameter/HssDiameterServer.java`, `Main.java` (`--client-host`) |

Measured result: `Peer is up for Association [name=s6a-sas]` → `req ULR user=+251911111111
rat=EUTRAN` → `ans ULA 2001 ok`; exposure returns `ueReachable=true`, `evidenceSource: S6A_ULR`.

### 3.2 Customer demo recording kit (`target/demo-videos/`, gitignored)

| Component | Role |
|---|---|
| `record_demo.py` | Orchestration: brings the stack up inside `unshare -rn`, captures pcap, renders narration, records video, mixes music, assembles |
| `terms.py` | Draws the 1920×1080 "desk" scene: title strip + **step band**, Chrome window, 3 terminals, Wireshark frame |
| `demo.html` | Browser console: buttons `1 · GET operator token`, `2 · POST /verify`, `3 · GET /ts43/challenge` |

Outputs:

```
silent-auth-ss7-demo.mp4       1920×1080 · 68.9 s · with voice-over + subtitles
silent-auth-ss7-demo.pcap       468 packet — SCTP INIT → M3UA ASPUP/ASPAC → 4 MAP op
silent-auth-diameter-demo.mp4  1920×1080 · 55.6 s · with voice-over + subtitles
silent-auth-diameter-demo.pcap  372 packet — CER/CCA → ULR/ULA 2001
```

### 3.3 Four real bugs found and fixed during recording

| # | Bug | Cause | Fix |
|---|---|---|---|
| 1 | Script ends on its own midway | `os.killpg(os.getpgid(pid))` on a child that had not been split into its own session → also kills the recorder | `start_new_session=True` for every child process |
| 2 | Step band freezes at ~44 s | The renderer takes ~0.4 s/frame to draw 1080p, **cannot keep up with real time** | Split into 2 phases: **sample the logs while recording → draw the frames afterwards**, no more time pressure |
| 3 | 0.8 % of audio samples clipped | `alimiter` defaults to `level=true`, auto-normalising back up to 0 dBFS | add `level=disabled`; peak is now −1.01 dBFS, **0 clipped samples** |
| 4 | `HTTP 401` on the Diameter track | Camara ran out of its 170 ms budget for the redeem call under heavy machine load | Drop `tshark -i lo` (read the pcap being written instead of a promiscuous capture), lower FPS; the demo page **fetches a new token and retries exactly once**, shown as-is on screen |

### 3.4 Still open (not hidden)

| Item | Why open |
|---|---|
| `true` result in the clip | On the real transport there is no SIM-change source, so `EcsBootstrap.labSimChange()` **deliberately** refuses to borrow lab evidence. The `map=memory` variant (testflow §00.5) gives `true` but loses the real MAP/Diameter signalling in the clip |
| EAP-AKA wire codec conforming to RFC 4187 | P1 blocker (`README.md` (open items)): attribute length, Subtype/Reserved, AT_RES bit length, AT_AUTS 14, AT_KDF 2 octets, resync keys, MK identity. The lab card shares the codec, so lab success does **not** prove compatibility with a real handset |
| `mTLS` + client credentials on the exposure hop | M4 was skipped (decision 2026-10-01) → the prod profile keeps exposure **off** (PRO-35) |
| Shape R (relay to the operator's AAA) | R1–R3 must be closed in writing before a production boot |
| Contact info on the outro card | `terms.py` still has the placeholder `hello@restlink.et` — **fix before showing customers** |

### 3.5 QR hand-off desktop → phone (`nv-2`)

The camera on the desktop has no SIM, so IP-match cannot run. The bank shows a QR code,
the phone scans it and **proves the number on behalf of the desktop**.

| Part | File |
|---|---|
| Store (120 s, lazy expiry, no thread) | `sas-api/src/main/java/et/restlink/sas/qrsession/QrSessionStore.java` |
| Resource `POST /qr-session/v1`, `POST /{id}/claim`, `GET /{id}` | `sas-api/src/main/java/et/restlink/sas/qrsession/QrSessionResource.java` |
| Wire shapes | `sas-api/src/main/java/et/restlink/sas/qrsession/QrSessionRequests.java` |
| Core SDK (JVM) | `ue-sdk` `QrSessionClient` (merged into `sdk/ue-android/` on 2026-10-28) |
| Android (via `CellularBearer`) | `sdk/ue-android/src/main/java/et/restlink/uesdk/android/QrSessionClient.java` |
| iOS | `sdk/ue-ios/Sources/UESDK/QrSessionClient.swift` |
| Web (create + poll only) | `sdk/ue-web/src/qr-session.js` + `qr-session-state.js` + `qr-session.d.ts` |
| Design + evidence from real runs | `docs/design/camara-qr-handoff.md` |

Verification results on the packaged dist (HLR sim SCTP :2906):

```
claim cellular   → {"state":"RESOLVED","devicePhoneNumberVerified":false,"fallbackReason":"SIM_SWAP_SUSPECT"}
                   real MAP: sendImsi → provideSubscriberInfo → sendAuthenticationInfo
claim TS.43      → {"devicePhoneNumberVerified":true,"decision":"APPROVED"}   (ECS lab-evidence, §00.5)
token reused     → 401 UNAUTHENTICATED                                          (single-use)
phone Wi-Fi      → 400 ACCESS_TECH_NOT_CELLULAR
phone B, old QR  → 409 ALREADY_CLAIMED
made-up bearer   → 400 INVALID_ARGUMENT (no guessing)
```

**Seven real bugs caught by tests and the request matrix during the work:**

The first three were caught by unit tests:

1. `create()` used `computeIfAbsent` for the claim gate → a session re-created with the same id was
   treated as already claimed. Changed to `put` (a new gate on every create).
2. The bearer gate ran **before** the operator-token branch → the TS.43/Wi-Fi path (which declares
   `WIFI`) could never run. Order reversed.
3. `operatortoken:<tk>` was passed to the anchor instead of the bare token → the ECS received a token it
   had not issued, and every Wi-Fi claim returned 401.

The next four were caught by the request matrix on the real dist (53 shapes,
`scripts/qr-request-matrix.py`). Root cause: the first matrix opened every
session with an operator token, which made every session "specific-number" — **the
NV bearer branch that production uses had never been run**:

4. `GET /{id}` needed no credential, and another tenant's key could read this session's
   verdict → now the owning tenant's `X-Api-Key` is mandatory, other tenants get `403`.
5. The phone could claim a **different** number from the one the bank asked about; SAS verified the bank's number and then returned
   that verdict to the phone → now `422 MISMATCHING_IDENTIFIER`.
6. A claim carrying a valid operator token was read as a JWT and then refused → now the same
   order of precedence as `create`.
7. An unparsable phone `msisdn` was **silently ignored** on a
   specific-number session (with discovery it was 422) → now `400 INVALID_ARGUMENT`.

Also: `/camara/qr-session/v1` did not exist (a client building the URL from `apiRoot` received
an HTML 404) → added a plain alias resource.

**A framework boundary documented rather than over-promised:** a body that cannot be bound (JSON
array, truncated JSON, wrong scalar type) returns an **empty** `400` — Quarkus REST blocks it
before the mapper chain, and there is no `quarkus.*` switch in 3.37.3 to change that. `POST
/verify` behaves the same, so the two surfaces are consistent. Only *unknown property* has a body
(`CamaraUnrecognizedPropertyExceptionMapper`). Every error SAS generates itself has
`status`/`code`/`message`.

Two reproducible probes, committed to `scripts/`:

```bash
./scripts/qr-lab.sh up live            # real transport (verdict = FALLBACK)
python3 scripts/qr-request-matrix.py   # 53 shapes, exit≠0 on an unexpected status
./scripts/qr-lab.sh up live enforced   # enable enforce-api-keys (prod shape)
python3 scripts/qr-tenant-probe.py     # 10 checks, 10/10
./scripts/qr-lab.sh down
```

The layer boundary is unchanged: the QR surface lives in the gateway and **does not signal the core network** —
it submits `VerifyRequestEvent` and reads the verdict; every subscriber fact still goes through
`SubscriberService` → sas-ecs. H25 is still 38/38 green.

**iOS cannot be compiled here yet**: this machine has no Swift toolchain
(`swift test` needs macOS/Xcode per `docs/BUILD.md`). The Swift files + tests were written
against the module's actual API (`CellularBearer.Requirement`, `AccessTech` case names) but
**have not been compiled** — `swift test` must be run on macOS before this is considered done.

---

## 4. Reproduction commands

```bash
# re-record the clips (English, 2 phases)
python3 target/demo-videos/record_demo.py ss7      --lang en
python3 target/demo-videos/record_demo.py diameter --lang en

# re-verify the evidence
ffprobe -v error -show_entries stream=codec_type,duration -of csv=p=0 \
        target/demo-videos/silent-auth-ss7-demo.mp4
tshark -r target/demo-videos/silent-auth-ss7-demo.pcap \
       -Y gsm_map -T fields -e _ws.col.Info

# lab ports: camara 8085 · ecs 8095 · HSS sim 3868 (UI 8086) · HLR sim 2906 (UI 8087)
# SCTP does not show in `ss -ltn`; see `/proc/net/sctp/eps`
```

---

## 5. Device SDKs per CAMARA NV v2 (2026-10-14)

SDKs only (web, android, ios), core not touched. Design, FSM, timeouts, evidence:
[`design/camara-nv2-device-sdk.md`](design/camara-nv2-device-sdk.md).

| SDK | New API | Actual mechanism |
|---|---|---|
| Android | `NumberVerification`, `AuthorizeUrl`, `AuthorizationResult/Exception`, `OperatorTokenSource`, `CellularNetworkRequest` | `ConnectivityManager.requestNetwork(TRANSPORT_CELLULAR + INTERNET)` → every hop uses `Network.openConnection(URL)`; unregister when done. The `android.net` stub is used only at compile time (`src/stubs/java`), not packaged into the jar |
| iOS | `NumberVerification`, `AuthorizeURL`, `CellularHTTPClient`, `AuthorizationResult/Error`, `OperatorTokenSource` | `NWConnection` with `requiredInterfaceType = .cellular` + Wi-Fi/ethernet prohibited; HTTP/1.1 over Network.framework TLS (≥ 1.2) |
| Web | `number-verification.js`: `startAuthorization`, `parseAuthorizationCallback`, `requestSimCredential` | top-level navigation with `prompt=none`; Digital Credentials API for the SIM credential (not silent: the OS shows a sheet) |

Three snippets in the request file are **wrong**, so they were not followed:

- `getActiveNetworkForType(TYPE_MOBILE)`: deprecated, and only reports a mobile network that is already available. When Wi-Fi is on, Android has already turned mobile data off, so it finds nothing.
- `bind()` a socket to `192.168.1.1`: the cellular IP is assigned by the PGW and changes constantly.
- `navigator.getSimToken()`: this API does not exist.

Verification results:

```
ue-sdk-android  mvn -o test           62/62
ue-sdk-web      node --test           39/39
ue-sdk-ios      swift test (docker)   47 run, 44 pass, 3 skip (JSONEncoder key order is only guaranteed on Apple), 0 fail
scripts/sdk-nv2-e2e.sh (packaged dist, own netns, trust-src-header=false):
  Android A  socket from 10.20.30.40:55555 → code (network auth) → /token → /verify true
  Web A      startAuthorization + callback → /verify true
  127.0.0.1  → access_denied NO_BINDING; Android switches to operator token by itself → gets a code
  Wi-Fi without token → refused on the device right away, nothing sent
  used token → access_denied; missing prompt=none → refused on the device right away
```

**Server-side gap (not fixed, because the request was not to touch the core):** a code issued via
`login_hint=operatortoken:` carries `amr=[]`, so `/verify` returns `403
USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK`. The SDK side did its part correctly (it obtained a code).
The SIM-based flow can only run end-to-end once the AS issues an `amr` that the resource server accepts.

**App Clip (added the same day):**
- `QrSessionClient.claim()` on iOS now goes through a cellular-bound `NWConnection`. Previously it used `URLSession`, so it failed closed whenever Wi-Fi was on.
- Added `AppClipInvocation` (host allowlist, session id taken from the path or the query).
- Web has `hand-off.js`: on a desktop it shows the QR, on a phone it shows a link or an App Clip card in Safari, because a phone cannot scan its own screen.
- Result: iOS 57 run, 54 pass, 3 skip; web 43/43. Details in `design/camara-nv2-device-sdk.md` §6b.

**Not yet proven:** the `NWConnection` path (Linux has no Network.framework) and runs on
real devices (Android Wi-Fi+4G/5G, Wi-Fi only, cellular only; real iOS device).

---

## 6. CAMARA NV v2 Phase 1–2 (2026-10-14)

Scope: all of Phase 1 (infrastructure) and Phase 2 (testing) in the request file, core included.
Design, sequence diagrams, DPoP table, timeouts: [`design/camara-nv2-phase1-2.md`](design/camara-nv2-phase1-2.md).

**Three real bugs found and fixed:**

| # | Bug | Consequence | Fix |
|---|---|---|---|
| 1 | A code/token obtained via `operatortoken:` (TS.43) has `amr=[]` | Every SIM-based flow got 403 from `/verify`; the main v2 feature did not work | `AuthMethods`: network → `[mno]`, SIM → `[hwk,mno]`, `tel:` self-declared by the caller → no amr |
| 2 | `/verify` took the `X-Sas-Amr` header **sent by the caller** as evidence when the token had no amr | Bypass: a JWT-bearer token `sub=tel:<any number>` plus `X-Sas-Amr: mno` got through | Only the amr in a signed token is trusted; the header is read only in pilot mode or when `trust-amr-header` is explicitly enabled; prod is blocked by PRO-37. Testflow P10 previously recorded an expected `true` for exactly this bypass; fixed |
| 3 | `hasScope`: sibling scopes of the same family were counted as permitting each other | A `number-verification:verify` token could read the number via `/device-phone-number`; `sim-swap:check` could call `retrieve-date` | A scope only grants its own child scopes (CAMARA defines scopes per operation). An old test prescribed the wrong behaviour; changed |

**Additions:**
- `prompt`: `login`/`consent`/`select_account` return a `*_required` error; `none` combined with another value returns `invalid_request`.
- CIBA additionally accepts `login_hint` in the `ipport:` and `tel:` forms.
- **DPoP (RFC 9449)**: `/token` binds `cnf.jkt` into the token; `DpopResourceFilter` checks the proof on the resource side.
- Token TTL is configurable, at most 300 s.
- The prod profile allows only TLS 1.2 and above.
- Discovery advertises `prompt_values_supported` and `dpop_signing_alg_values_supported`.
- New module `bank-backend-sdk` (section 1.4).

**Results:**

```
mvn -o test (9 module)                          788 pass, 0 fail
bank-backend-sdk / ue-sdk / ue-sdk-android      pass
ue-sdk-web                                      43/43
ue-sdk-ios (swift test, docker Linux)           57 run, 54 pass, 3 skip, 0 fail
harness gates / mutations / preflight self-test 38/38 · 29/29 · 47/47
scripts/camara-nv2-conformance.sh (packaged dist)   ALL 50 CHECKS PASS
scripts/sdk-nv2-e2e.sh                              Android ALL OK · Web ALL OK (SIM flow now yields true)
```

**Still open:**
- DPoP `nonce` and the `camara:qh`/`camara:bh` claims (optional in CAMARA).
- Shared stores for running multiple instances: pending state, authorization codes, DPoP replay cache.
- Runs on the operator's sandbox and on real devices.
- M4 (mTLS on the exposure hop).
