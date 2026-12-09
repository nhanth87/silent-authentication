# CAMARA NV v2 — Desktop → phone QR hand-off

> Restlink extension to the CAMARA Number Verification surface, implemented on
> `nv-2`. The endpoints live under `{apiRoot}/qr-session/v1`.
>
> This is **not** a CAMARA-published API. It exists because a customer signing in
> on a desktop cannot be authenticated by the cellular IP-match path at all.

---

## 1. The problem

The whole product rests on one premise: the address the SAS sees was assigned by
the operator's PGW/GGSN, so it can be attested to an MSISDN.

A desktop breaks that premise. It has no SIM. Its browser sends a LAN or VPN
address that no PGW ever handed out, and the only honest answer is
`false`/`FALLBACK` — forever, for every customer, on every desktop login.

The way out is to move the proof to the device that *does* have the SIM. The bank
renders a QR code, the customer scans it with their phone, and the phone becomes
the device that proves the number.

```
[Desktop browser]              [sas-camara]                    [Phone]
  user logs in  ─────────────►  POST /qr-session/v1
                                 → {sessionId, qrPayload}
  renders QR  ◄────────────────   (payload carries only sessionId)
                                 ◄──────────── POST /qr-session/{id}/claim
                                                      (cellular bearer, or TS.43 token)
                                 runs the ONE verify FSM ──► sas-ecs ──► HLR/HSS
                                 verdict stored
  polls status  ─────────────►  GET /qr-session/{id}
  ◄────────────── {RESOLVED, devicePhoneNumberVerified, …}
  login succeeds only on an explicit APPROVED
```

---

## 2. Operations

### `POST /qr-session/v1`

Opens the hand-off. Authenticated exactly like `/verify` — a single-use NV
bearer, or a GSMA TS.43 `operatortoken:<tk>` (checked first, because that form
is not a JWT and would otherwise read as a malformed bearer).

| Field | Required | Notes |
|---|---|---|
| `phoneNumber` | no | E.164 the bank wants proven. Omit for the **discovery** variant, where the phone states which number it wants proven. |
| `initiator` | no | `{"device", "location"}` describing the desktop request the bank saw — shown on the phone (§10.1) |
| header `Authorization` | yes | single-use NV bearer, or `Bearer operatortoken:<tk>` |
| header `x-correlator` | no | `^[a-zA-Z0-9-_:;./<>{}]{0,256}$`, echoed on every response |
| header `X-Api-Key` | yes (tenant) | quota gate |

```json
{
  "sessionId": "56f79f10-0bee-4c62-8821-798bb603ac46",
  "qrPayload": "silentauth://qr-session/56f79f10-0bee-4c62-8821-798bb603ac46",
  "expiresInSeconds": 120
}
```

The payload carries **only the opaque id**: the phone cannot read the bank
session, the claimed number, or any billing context out of the QR image.

### `POST /qr-session/v1/{id}/claim`

The phone claims the session. This runs the **same** `VerifyRequestEvent` the
IP-match path runs, so the verdict comes from the one FSM — a QR code adds a
delivery mechanism, never a second way to be approved.

| Field | Required | Notes |
|---|---|---|
| `accessTech` | no | the phone's own bearer declaration: `GS_2G3G` \| `LTE` \| `NR` \| `WIFI` \| `FIXED` |
| `operatorToken` | no | GSMA TS.43 temporary token — the Wi-Fi variant |
| `msisdn` | no | claimed number, for the discovery variant; must be E.164, and may not differ from the number the bank asked about |
| `bindingCode` | when the mode is `required` | the two digits the desktop shows (§10.2) |
| header `X-Sas-Src-Ip` / `-Port` | no | read **only** when `sas.oauth.authorize.trust-src-header=true` (an edge proxy we operate overwrites them with the post-CGNAT tuple) or in lab mode. Otherwise ignored: the claim's tuple is the source address and port of the phone's connection — see §9 |

```json
{
  "sessionId": "56f79f10-…",
  "state": "RESOLVED",
  "devicePhoneNumberVerified": true,
  "fallbackReason": null
}
```

### `GET /qr-session/v1/{id}`

What the bank polls. **Requires the tenant API key of the tenant that opened the
session** (`X-Api-Key`), because a session id is not a secret: it is rendered on
the customer's screen and travels in a URL, and URLs end up in proxy logs,
browser history and referrers. An unauthenticated read would turn any of those
into a way to learn whether a given bank login succeeded.

The NV bearer cannot serve here — it is single-use and already spent at create.
The tenant key is the one credential both hops carry. Under
`sas.security.enforce-api-keys=false` (lab) the check is a no-op, exactly as at
`/session-tuple`.

```json
{
  "sessionId": "56f79f10-…",
  "state": "RESOLVED",
  "devicePhoneNumberVerified": false,
  "fallbackReason": "SIM_SWAP_SUSPECT",
  "decision": "FALLBACK",
  "expiresInSeconds": 119
}
```

`state` is `PENDING` | `RESOLVED` | `EXPIRED`. **Anything other than `RESOLVED`
is "not authenticated"** — there is no default-approve reading of this object.

---

## 3. Which claim path applies

| Phone on | Sends | Server does |
|---|---|---|
| cellular data | `{"accessTech":"LTE"}` | IP-match: resolver → MAP PSI/SAI / S6a, same as `/verify` |
| cellular data, discovery | `{"msisdn":"+251…","accessTech":"NR"}` | as above, number supplied by the phone |
| Wi-Fi | `{"accessTech":"WIFI","operatorToken":"<tk>"}` | operator token redeemed at sas-ecs (EAP-AKA), then SWx/evidence |
| Wi-Fi, no token | `{"accessTech":"WIFI"}` | **`400 ACCESS_TECH_NOT_CELLULAR`** — a Wi-Fi address cannot be attested to an MSISDN |

---

## 4. Fail-closed properties

Measured against the packaged dists with `scripts/qr-request-matrix.py` (53
request shapes) and `scripts/qr-tenant-probe.py` (10 checks in the enforced
prod shape). Both exit non-zero on an unexpected status.

| Situation | Answer |
|---|---|
| Session unknown, or past its 120 s budget | `404 NOT_FOUND` |
| Second handset on the same code, or five at once | `409 ALREADY_CLAIMED` (exactly one wins) |
| Phone declares Wi-Fi/fixed and offers no operator token | `400 ACCESS_TECH_NOT_CELLULAR` |
| Phone declares a bearer name outside the contract | `400 INVALID_ARGUMENT` — never guessed |
| Phone's `msisdn` is not E.164 | `400 INVALID_ARGUMENT` — refused, not ignored |
| Phone asks about a number other than the bank's | `422 MISMATCHING_IDENTIFIER` |
| Bank states a number that its operator token contradicts | `422 UNNECESSARY_IDENTIFIER` |
| Operator token invalid, expired or already used | `401 UNAUTHENTICATED` |
| NV bearer or operator token replayed | `401 UNAUTHENTICATED` (single use) |
| NV bearer without `number-verification:verify` | `403 PERMISSION_DENIED` |
| Discovery session and the phone supplies no number | `422 MISSING_IDENTIFIER` |
| Verifier FSM times out (5 s) or throws | `false` + `TIMEOUT` / `NETWORK_ERROR` |
| IP-match claim with no usable source tuple (nothing stamped, connection address unreadable) | `200 RESOLVED`, `false` + `NO_BINDING` — the resolver is not asked |
| Caller types another subscriber's tuple into `X-Sas-Src-*`, no edge proxy declared | headers not read; the claim is resolved from its own connection |
| Poll with no credentials (enforced) | `401 UNAUTHENTICATED` |
| Poll with another tenant's key | `403 PERMISSION_DENIED` |
| Poll by the owning tenant | `200` |
| Bank polls before the phone claims | `200 PENDING`, `devicePhoneNumberVerified: null` |
| Bank polls after expiry | `404` — an expired session is never approvable |
| Unknown request property | `400 INVALID_ARGUMENT`, naming the property |
| Body that cannot be bound at all (JSON array, truncated, wrong scalar type) | `400`, **with no body** — see below |
| Wrong method on any path | `405`, no body |

### Known framework boundary: an unbindable body has no error body

A request body that Jackson cannot bind — an array where an object belongs, a
document truncated mid-value, a wrong scalar type — answers `400` with an empty
body. Quarkus REST short-circuits these before the JAX-RS exception-mapper chain
runs; an `ExceptionMapper` cannot intercept them, and no `quarkus.*` switch
exists in 3.37.3 to change it. **This is not specific to the hand-off:
`POST /verify` behaves identically**, so the two surfaces stay consistent.

An *unknown property* is the exception and does carry a body
(`CamaraUnrecognizedPropertyExceptionMapper`), because `fail-on-unknown-properties`
surfaces as a distinct failure the chain does see. That is the malformed request a
real bank client is most likely to send.

Every error the SAS itself raises carries `status`, `code` and `message`.

### Two design points that are easy to get wrong

- **The claim gate never resets.** `beginClaim` is a compare-and-set per session
  id, so a replayed `claim` after a completed hand-off is refused rather than
  answered twice, and five handsets racing one code yield exactly one verdict.
- **The operator token is checked before the bearer gate.** The TS.43 path
  legitimately declares `WIFI`; gating on the bearer first would make the Wi-Fi
  variant permanently unreachable.

## 5. Layer split (gate H25)

The hand-off lives in the CAMARA gateway and **signals no core network**. It
submits a `VerifyRequestEvent` and reads the verdict back; every subscriber fact
still arrives through `SubscriberService` → sas-ecs. A QR code does not widen
what the gateway can see.

The session store holds only what the *bank* supplied (the number it wants
proven) plus the verdict the FSM returned. It is not identity state, it does not
outlive the request, and it starts no thread — expiry is lazy, like
`EntitlementSessions` (H24).

---

## 6. Device SDKs

| Module | Class | Role |
|---|---|---|
| `ue-sdk` | `QrSessionClient` | core, JVM: `parsePayload`, `claim`, `status`, over the `Connector` seam |
| `ue-sdk-android` | `QrSessionClient` | claim through `CellularBearer`, i.e. `Network.openConnection(URL)` |
| `ue-sdk-ios` | `QrSessionClient` | observes the path via `NWPathMonitor`, fails closed on Wi-Fi |
| `ue-sdk-web` | `QrSessionClient` | desktop half only: `create`, `status`, `poll` — a browser cannot claim |

The QR payload is validated to be a UUID before it authorises anything, on every
platform. `parsePayload` refuses `silentauth://qr-session/../../etc/passwd` and
a right-length string with the wrong separators.

---

## 7. What the request matrix found

The first matrix authenticated every `create` with an operator token, which
silently made every session a *specific-number* session — so the bearer path
that production actually uses was never exercised. Fixing that exposed five
real defects, all fixed with tests:

| # | Defect | Answer now |
|---|---|---|
| 1 | `GET /{id}` needed no credential, and any tenant's key read any session | tenant key required; another tenant gets `403` |
| 2 | A phone could claim a *different* number than the bank asked about; the bank's number was verified and that verdict handed to the phone | `422 MISMATCHING_IDENTIFIER` |
| 3 | A claim presenting a valid operator token was read as a JWT and refused | same precedence as `create` |
| 4 | A phone's `msisdn` that could not be normalised was silently ignored on a specific-number session | `400 INVALID_ARGUMENT` |
| 5 | `/camara/qr-session/v1` did not exist, so an `apiRoot`-configured client got an HTML 404 | pure alias resource added |

## 8. Verified on the packaged dists

SS7/MAP backend, HLR simulator on SCTP :2906:

```
1) POST /qr-session/v1                 → {"sessionId":"56f79f10-…","qrPayload":"silentauth://qr-session/56f79f10-…","expiresInSeconds":120}
2) GET  /qr-session/v1/{id}            → {"state":"PENDING","devicePhoneNumberVerified":null,…}
3) POST /qr-session/v1/{id}/claim      → {"state":"RESOLVED","devicePhoneNumberVerified":false,"fallbackReason":"SIM_SWAP_SUSPECT"}
4) GET  /qr-session/v1/{id}            → {"state":"RESOLVED","decision":"FALLBACK",…}
```

with the claim driving real MAP traffic on the wire:

```
sendImsi               | ReturnResultLast | msisdn=251911111111 imsi=655****01
provideSubscriberInfo  | ReturnResultLast | attached idle+LAI
sendAuthenticationInfo | ReturnResultLast | 1 quintuplet(s) imsi=655****01
```

TS.43 variant on the same dists (ECS in lab-evidence mode, testflow §00.5):

```
POST /qr-session/v1/{id}/claim  {"accessTech":"WIFI","operatorToken":"<tk>"}
  → {"state":"RESOLVED","devicePhoneNumberVerified":true,"fallbackReason":null}
GET  /qr-session/v1/{id}
  → {"state":"RESOLVED","devicePhoneNumberVerified":true,"decision":"APPROVED",…}
```

Reusing that same token on a second session: `401 UNAUTHENTICATED` — single use.

On the **live** transport the result is `false`/`SIM_SWAP_SUSPECT`, because
`EcsBootstrap.labSimChange()` deliberately refuses to borrow the lab's invented
binding age when a real transport is configured. That is the intended
behaviour, not a defect: the QR hand-off cannot invent evidence the core did not
provide.

---

## 9. 2026-12-09 — the claim's tuple is the connection source

**The defect.** `POST /qr-session/v1/{id}/claim` took the network tuple from the
caller's `X-Sas-Src-Ip` / `X-Sas-Src-Port` headers, whatever the deployment, and
fell back to the lab subscriber's binding `10.20.30.40:55555` when they were
absent. `/verify` and `/device-phone-number` had left that defect class on
2026-12-07 (they read the access token); `GET /authorize` never had it. The claim
is sent by the **phone**, so the tuple that proves the line is the source of that
connection. With caller headers believed, whoever held a session id and the
tenant key could type a victim's tuple and have the victim's line "prove" a
number without the victim's phone taking part.

**The rule now** (`QrSessionResource.claimTuple`), first match wins:

| Deployment | Tuple of an IP-match claim |
|---|---|
| lab mode — `sas.security.token-validation-enabled=false`, the gate `VerifyResource` uses | header tuple, else `LAB_DEFAULT_SRC_IP:LAB_DEFAULT_SRC_PORT` (`10.20.30.40:55555`) |
| `sas.oauth.authorize.trust-src-header=true` **and** `X-Sas-Src-Ip` present | the stamped tuple. A port that is absent, unreadable or outside 0..65535 travels as `0`, as on `/authorize`; the exposure contract (`UeIdReq.portNumber` 1..65535) refuses such a tuple, so the verdict is `false` / `RESOLVER_ERROR` |
| anything else | remote address and port of the HTTP connection; the headers are not read |
| none of the above yields an address | no event is submitted: `200 RESOLVED`, `false`, `NO_BINDING` |

One switch, one meaning: *an edge proxy we operate stamps the post-CGNAT tuple*.
No QR-specific twin was added, so the prod preflight rule that already demands an
explicit decision for `sas.oauth.authorize.trust-src-header` (PRO-31) covers the
claim as well. The proxy must **overwrite** the headers, never append to or pass
through a client value.

**The operator-token variant** (Wi-Fi + redeemed TS.43 token) is unchanged in what
it proves: the redeemed token is the evidence and the FSM never resolves a tuple
for it. The tuple it carries is only what the flow log shows, so it follows the
same rule (connection source outside lab mode) and a missing one does not block
the claim.

**Scripts.** `scripts/qr-lab.sh` starts the gateway with token validation on and
the lab `trust-src-header=true`, i.e. the scripts play the edge proxy; all 53
shapes and the 10 tenant checks keep their status. What had to change:

- Most rows stamped only `X-Sas-Src-Ip` and relied on the server inventing port
  `55555`. Run unchanged against the new code they still answered `200`, but 8
  verdicts moved from `SIM_SWAP_SUSPECT` (the verifier's answer on the live
  transport) to `RESOLVER_ERROR`: the claim stopped at the resolver and no MAP
  dialog ran. The matrix (`CELL`) and the two successful claims of the tenant
  probe now stamp address **and** port, as an edge proxy does.
- "with a non-numeric source port" was `200 (defaulted)`; it is now
  `200 (false: no port is ever invented)`, verdict `RESOLVER_ERROR`.
- `qr-lab.sh` stops only the processes of its own checkout (it used to match
  every checkout of the repository), accepts `up enforced` as the short form of
  `up live enforced`, and passes `QR_LAB_CAMARA_OPTS` to the gateway.

**Measured on the packaged dists** (2026-12-09, private network namespace whose
`lo` also carries `10.20.30.40`):

- `qr-lab.sh up live` → `qr-request-matrix.py`: 53 shapes, 0 unexpected. Verdicts
  of the resolved claims: 10 × `SIM_SWAP_SUSPECT` (MAP ran, as before the change)
  and 1 × `RESOLVER_ERROR` (the non-numeric port).
- `qr-lab.sh up enforced` → `qr-tenant-probe.py`: 10 checks, 0 unexpected.
- `QR_LAB_CAMARA_OPTS=-Dsas.oauth.authorize.trust-src-header=false qr-lab.sh up lab`,
  five claims on fresh sessions for `+251911111111`; the tuple column is what the
  gateway logged at `verify start`:

| Claim sent from | `X-Sas-Src-*` headers | Tuple the FSM got | Verdict |
|---|---|---|---|
| `127.0.0.1:38311` | `10.20.30.40` / `55555` (the subscriber's binding, typed by the caller) | `127.0.0.1:38311` | `false`, `NO_BINDING` |
| `127.0.0.1:43753` | none | `127.0.0.1:43753` | `false`, `NO_BINDING` |
| `10.20.30.40:55555` (the subscriber's bearer) | none | `10.20.30.40:55555` | `true` |
| `10.20.30.40:55555` | `203.0.113.9` / `1` | `10.20.30.40:55555` | `true` |
| `10.20.30.40:55556` (same address, another port) | none | `10.20.30.40:55556` | `false`, `NO_BINDING` |

The third probe is not a script in the tree: it needs a source address the lab
resolver binds and therefore its own namespace. `scripts/camara-nv2-conformance.sh`
(57 checks, same namespace technique) is unaffected and passes.

### Checked against RFC 10027 §6.1 (cross-device flows, BCP 247)

The hand-off is a cross-device flow in the RFC's sense: the desktop is the
Consumption Device, the phone the Authorization Device, and the QR image crosses
an unauthenticated channel. Read: §6.1 intro, §6.1.1–§6.1.4, §6.1.8, §6.1.11,
§6.1.15–§6.1.18. The other mitigations (§6.1.5–§6.1.7, §6.1.9, §6.1.10,
§6.1.12–§6.1.14) were **not** assessed here.

| RFC 10027 | Hand-off today |
|---|---|
| §6.1.2 short-lived codes | yes — a session lives 120 s, and an expired one is `404`, never approvable |
| §6.1.3 one-time codes | yes — the claim gate is a one-shot compare-and-set; a second claim is `409` |
| §6.1.4 unique codes | yes — one random UUID per session; nothing else is in the payload |
| §6.1.8 trusted networks | yes, and this change is what makes it true: the claim counts only when its **observed** source is an operator bearer binding (the RFC names network-operator/SIM information as a way to infer a trusted network) |
| §6.1.11 rate limits | partly — the tenant quota at create, and (§10.3) a per-number limit on create; no per-source limit on create or claim |
| §6.1.15 authenticate then initiate | the bank's decision: create needs the bank's NV bearer or operator token plus the tenant key, but the hand-off is itself used to sign in, so the desktop user is usually not yet authenticated (§10.4) |
| §6.1.1 establish proximity | **no** — nothing ties the phone to the desktop that shows the code (§10.4) |
| §6.1.16 request initiation verification | yes since §10.1 — the phone reads and shows where and when the login was started before it claims |
| §6.1.17 request binding with out-of-band data | yes since §10.2 — two-digit binding code, one guess per session |

**What this change does not close.** An attacker who starts a login for a victim's
number on their own desktop and gets the victim to scan the code still obtains a
verdict about the victim's line: the victim's phone really is on the bearer. That
is the attack RFC 10027 is about, and §6.1.1 / §6.1.16 / §6.1.17 are the
mitigations that address it. It is an open item for the product, not something a
tuple rule can fix. §10 adds §6.1.16 and §6.1.17; §6.1.1 is still open.

## 10. 2026-12-09 — RFC 10027 cross-device mitigations (initiation context, binding code, per-number limit)

The attack §9 leaves open: an attacker starts a login for the victim's number on
their own desktop and gets the victim to scan the code. The victim's phone really
is on the bearer, so without more the verdict is `true` and the attacker's desktop
is signed in. RFC 10027 (BCP 247) §6.1 lists the mitigations; three are now in
the gateway.

### 10.1 Initiation context — §6.1.16 request initiation verification

`POST /qr-session/v1` accepts an optional `initiator` the bank fills from the
desktop request it sees:

```json
{ "phoneNumber": "+251911111111",
  "initiator": { "device": "Chrome on Windows", "location": "Addis Ababa" } }
```

Each member is optional, 1..64 characters (code points), and contains none of
exactly the set the phone SDKs refuse before they show it: Unicode `Cc` controls,
lone surrogates, U+2028 / U+2029 (line / paragraph separators), the
bidirectional controls U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069 (an
override could make the text read as something else), and `<` / `>`. Anything else
is `400 INVALID_ARGUMENT`, so a session the gateway accepts can always be shown on
the phone. An empty object is treated as no initiator.

New read, `GET /qr-session/v1/{id}/initiation` (also `/camara/qr-session/v1/{id}/initiation`):

```json
{ "sessionId": "56f79f10-…", "createdAt": "2026-12-09T10:41:07Z",
  "expiresInSeconds": 97, "bindingCodeRequired": true,
  "initiator": { "device": "Chrome on Windows", "location": "Addis Ababa" } }
```

- No `Authorization` (the phone holds only the id), and the same tenant gate as
  the claim (`X-Api-Key` of the owning tenant once `sas.security.enforce-api-keys=true`).
- Read-only: no claim gate is opened, nothing is submitted to the FSM.
- Never the number, the tenant, a verdict or the binding code. `initiator` is
  omitted when the bank sent none, its members when absent.
- Unknown, expired or already claimed → `404 NOT_FOUND`, the status read's answer
  for an unknown session.

**What the phone must show before it claims:** the initiator text exactly as
received, when the login was started and how long is left, and — when
`bindingCodeRequired` — a field for the code shown on the desktop. The person is
asked "did you start this sign-in on <device> in <location>?"; a "no" sends no
claim. The text is the bank's description of a request it observed (user agent,
IP geolocation): useful to a person, not evidence, and an attacker's own desktop
can look ordinary.

### 10.2 Binding code — §6.1.17 request binding with out-of-band data

`sas.qr.binding-code.mode` = `off` | `required` (lab `off`; prod `required`,
preflight **PRO-42** refuses `off`; any other value reads as `required`).

- `required`: the create response adds `"bindingCode": "<00..99>"`, two decimal
  digits from `SecureRandom`. The desktop shows it next to the QR code; it is
  **not** in `qrPayload`, so a photo or relay of the QR image does not carry it.
- The claim body carries `bindingCode`. Missing or not equal (constant-time
  compare): the one-shot claim gate is consumed as for any claim (a second claim
  is `409`), **no** verify event is submitted (no MAP/Diameter dialog, an
  operator token in the body is not redeemed), and the stored verdict and the claim
  answer are `devicePhoneNumberVerified: false`, `fallbackReason:
  "BINDING_CODE_MISMATCH"` (new value of `FallbackReason`, sas-common;
  `decision: "FALLBACK"`). The exposure contract (gate H28) does not carry
  `FallbackReason`, so it is unaffected.
- `off`: no code is issued and a `bindingCode` in a claim is ignored.
- The status read and the initiation read never return the code.

**Why it helps.** In the relay attack of §9 the code is on the *attacker's* desktop;
the victim, who only received the QR image, does not know it.

**One-guess arithmetic.** The claim gate is one-shot, so a phone that does not
know the code gets exactly one guess per session: 1 in 100. An attacker who
relays many sessions to many victims wins on about 1 % of the victims who play
along *and* type a guess instead of the code — the code is a speed bump against a
person being talked through it, not a secret. It also turns a victim's "I'll just
scan it" into "the desktop shows a number I have to type", which is the moment
§6.1.16's context is read.

### 10.3 Per-number create limit — §6.1.11 rate limits

At most `sas.qr.create.per-number.max` (default 5) creates per claimed number within
`sas.qr.create.per-number.window-seconds` (default 600). Above it: `429` with code
**`TOO_MANY_REQUESTS`** — CAMARA Commonalities 0.9.0 (`CAMARA_common.yaml`,
`components.responses.Generic429`; the release NV r4.2 declares) keeps
`QUOTA_EXCEEDED` for "exceeding a business quota limit" (the tenant quota, which is
unchanged) and `TOO_MANY_REQUESTS` for "rate or spike arrest limits". A refused create
is not counted and costs the tenant quota nothing (the check runs first).

- Counted per claimed number: the body's `phoneNumber`, or the number an operator
  token binds. Discovery creates (no number) are not counted by number.
- In memory and **per instance**, like the tenant quota: N instances admit N × max.
  A shared store is the fix for a multi-instance deployment.
- `scripts/qr-lab.sh` raises the limit to 50 for the probes
  (`QR_LAB_PER_NUMBER_MAX`): the request matrix opens about 20 sessions for the
  lab subscriber's number, then drives a number of its own up to the limit.

### 10.4 Not implemented — documented only

- **§6.1.1 establish proximity.** Nothing ties the phone to the desktop that shows
  the code. BLE or ultrasound proximity needs device work on both ends (a desktop
  that emits, a phone SDK that listens) and is out of scope for the gateway.
- **§6.1.15 authenticate then initiate.** The bank must start a QR login only from
  a desktop context it can describe — at least the `initiator` of §10.1 — and should
  not offer one to a request it knows nothing about.

### 10.5 Verified

| Run | Result |
|---|---|
| `python3 scripts/qr-request-matrix.py` (`qr-lab.sh up live`, mode off) | 71 shapes, 0 unexpected |
| `python3 scripts/qr-request-matrix.py` (`qr-lab.sh up live binding`) | 74 shapes, 0 unexpected — missing/wrong code → `false BINDING_CODE_MISMATCH`, right code → the ordinary verdict |
| `python3 scripts/qr-tenant-probe.py` (`qr-lab.sh up enforced`) | 14 checks, 0 unexpected (initiation read: 401 / 403 / 200) |
| `scripts/camara-nv2-conformance.sh` | 57/57 |
| `scripts/camara-test-plan.sh` | 56 tags: 54 PASS, 0 FAIL, 2 NOT APPLICABLE |
