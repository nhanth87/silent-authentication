# Client SDKs

Every SDK a bank or app embeds to use the Silent Auth SAS. Each one builds and
ships on its own; artifact and package names are independent of this folder.

| Folder | Artifact | Runs in | Build / test |
|---|---|---|---|
| `bank-backend/` | `et.restlink:bank-backend-sdk` | the bank's server (Java 25) | `mvn -o -f sdk/pom.xml test` |
| `ue-android/` | `et.restlink:ue-sdk-android` | Android app (Java 8 bytecode, minSdk 24), or a plain JVM | `mvn -o -f sdk/pom.xml test` |
| `ue-ios/` | Swift package `UESDK` | iOS 14+ app, App Clip | `(cd sdk/ue-ios && swift test)` |
| `ue-web/` | `@restlink/ue-sdk-web` | browser (ES2020) | `(cd sdk/ue-web && node --test)` |

`sdk/pom.xml` builds the two Java SDKs in one run. It is an aggregator, not a
parent, and it is not part of the root `sas-core` build. The JVM tuple SDK
(`et.restlink:ue-sdk`) was merged into `ue-android` on 2026-10-28: its
interface-based `SessionTupleCollector` and `AccessTech.fromInterfaceName` live
there now, and `ue-android` has no Android dependency at compile time, so it
also serves a device that runs a plain JVM.

## How to use them (start here)

Each device SDK's README opens with a step-by-step usage guide for Number Verification and
SIM Swap, network-based (v1) and SIM-based (v2):
[Android](ue-android/README.md#usage-guide-number-verification-and-sim-swap-network-based-v1-and-sim-based-v2) ·
[iOS](ue-ios/README.md#usage-guide-number-verification-and-sim-swap-network-based-v1-and-sim-based-v2) ·
[Web](ue-web/README.md#usage-guide-number-verification-and-sim-swap-network-based-v1-and-sim-based-v2) ·
backend calls: [bank-backend](bank-backend/README.md).

| | Number Verification v2 | SIM Swap v2 |
|---|---|---|
| **v1 network-based** (mobile data, silent) | device carries `/authorize` over cellular → backend `complete` → `verify` | backend only: `clientCredentials` → `simSwapCheck(token, number, maxAge)` |
| **v2 SIM-based** (Wi-Fi, TS.43) | Android/Web: Digital Credentials API (OS sheet) → backend → Aggregator; or backend `jwtBearer`/`ciba` with `operatortoken:`. iOS: only through an operator deliverable | same as v1: no device step |

Rules that hold everywhere: the verdict is what the **backend** gets; the app never receives a
phone number or a token it could trust; every device failure means "fall back" (v2, QR, OTP,
passkey); one access token per CAMARA call; in production the device-carried operator token is
refused and the QR binding code is required.

## CAMARA v2

A CAMARA login has two halves. The device sends the silent authorization request
(`/authorize`, `prompt=none`) over the mobile network, so the operator can tell
which line it came from. The bank's server owns PKCE and the state, redeems the
code and makes one CAMARA call with the token. The device SDKs do not limit the
scope, so the same device step serves Number Verification and SIM Swap.

| | NV v2 `verify` / `device-phone-number` | SIM Swap v2 `check` / `retrieve-date` |
|---|---|---|
| `bank-backend` | `verify`, `verifyHashed`, `devicePhoneNumber` | `simSwapCheck`, `simSwapRetrieveDate` |
| `ue-android` | device step over `requestNetwork(CELLULAR)` | same device step |
| `ue-ios` | device step over `NWConnection` pinned to `.cellular` | same device step |
| `ue-web` | device step from the browser, SIM credential via the Digital Credentials API | same device step |

**SIM-based on Android.** The standard device path is the Android Digital Credentials API
(Google Play services runs EAP-AKA against the operator's entitlement server and returns an
SD-JWT the app cannot read). `ue-android` has the pure-Java parts — `CarrierIds`,
`DigitalCredentialRequest`, `DigitalCredentialResponse` — and its README shows the app glue
that needs `androidx.credentials`. It shows an OS consent sheet, so it is not silent, and it
needs a Play-certified phone and an Aggregator the operator has registered with Google.
Audit of the Android SDK, defects fixed and open proposals:
[`../docs/design/android-sdk-audit-2026-12.md`](../docs/design/android-sdk-audit-2026-12.md).

**Audits (December 2026).** Each device SDK was checked against CAMARA r4.2 and against the others:
[Android](../docs/design/android-sdk-audit-2026-12.md),
[iOS](../docs/design/ios-sdk-audit-2026-12.md),
[Web](../docs/design/web-sdk-audit-2026-12.md). Each lists the defects fixed, the proposals that
would change behaviour and still need a decision, and the tests that need a real device or browser.
The iOS package has only ever been tested on Linux: build it with Apple's SDK before shipping it.

**Web server entry point (`ue-web` 0.4.0).** The clients that carry an access token or a
tenant key — `QrSessionClient` and `SessionTupleClient` with `apiKey` — are also exported from
`@restlink/ue-sdk-web/server`, for the bank's server code. The old entry points keep them.

**QR hand-off and tuple clients (2026-12-10).** In all three device SDKs these clients need an
`https` base URL (plain `http` only with the lab switch: `allowInsecureHttp` on Android and Web,
`allowInsecureHTTPForLab` on iOS), never follow a redirect, and support the relay mitigations of
the QR hand-off: the phone reads where and when the sign-in started (`initiation`) and asks the
user before claiming, and the user types the desktop's two-digit binding code into the claim.
Details: each SDK's README and the "Proposals implemented (2026-12-10)" section of each audit.

**Wi-Fi only.** Without a cellular path the device needs a GSMA TS.43 operator
token (`OperatorTokenSource`). An ordinary app cannot run EAP-AKA against the
SIM, so the token has to come from the operator's app, an OS credential service,
or, in the lab, sas-ecs. With no token the SDK fails closed
(`CellularUnavailableException`) and the bank falls back to OTP.

**Authorization-path hardening (2026-12-10).** The three device SDKs now share these
rules: userinfo and a fragment are refused in the authorization URL and in
`redirect_uri`; the callback is matched on scheme, host, effective port and exact path;
an optional expected issuer makes the callback's `iss` mandatory (RFC 9207); `state` is
checked on an error callback too. Android and iOS also refuse an https → http hop
(even in the lab), two different `Location` headers, and, with `allowedRedirectHosts`,
a hop to an unlisted host; their budgets run on a monotonic clock and bound the
`OperatorTokenSource`. The device-carried operator token (`login_hint=operatortoken:`
built by the SDK) is **deprecated** in all three: present the token from the bank
backend (CIBA or the JWT bearer grant, `bank-backend`). A gateway that refuses it is
reported as `operator_token_not_accepted`. Details in each SDK's README and in the
dated section at the end of each audit.

**Tested so far.** Unit tests for all four; `scripts/sdk-nv2-e2e.sh` and
`scripts/camara-nv2-conformance.sh` run ue-android, ue-web and bank-backend
against the packaged servers; `scripts/android-demo-e2e.sh` runs the demo APK on
an emulator. Not yet run: ue-android on a real phone with a real SIM, and the
iOS cellular path on an iPhone (on Linux the `NWConnection` path is compiled out).
