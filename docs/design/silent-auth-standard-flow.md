# Silent Authentication — Standard Flow (normalized)

> This document is the **normalized** version, replacing an old chatbot transcript (deleted) that contained
> many incorrect Diameter/Stx claims. §11 lists each incorrect claim together with the
> correct claim that replaces it.
>
> Source-of-Truth for the app-facing contract:
> `docs/research/camara-number-verification.md` and `docs/research/camara/nv-flow-analysis.md`.

- Date: 2026-09-01
- Scope: Restlink Silent Authentication (Ethiopia) — SAS acts as an **adapter above** the operator.
- Audience: bank backend + the SAS development team.

---

## 1. What Silent Authentication is

Silent Authentication = **proving that the phone currently present on the network is the
owner of the declared MSISDN**, **without re-entering a password and without
an SMS OTP** on the happy path.

App-facing surface (global standard): **CAMARA Number Verification (NV) v2.1.0**
over SAS `/verify`. This contract returns **exactly one boolean**:

```json
{ "devicePhoneNumberVerified": true }
```

Non-goal: Silent Auth does **not** replace an SS7/Diameter firewall — it complements it
(strategy A "replace OTP" in `unified-identity-sms-security-architecture.md`).

---

## 2. Invariant no. 1 — MAP/Diameter do NOT map `IP → MSISDN`

This is what shapes the whole design. MAP and Diameter **have no** answer
to "which MSISDN does IP `A.B.C.D:port` currently belong to".

| Question | Who answers |
|---------|-----------|
| Which MSISDN owns cellular IP `A.B.C.D:port` right now? | **PGW / GGSN session** (Gi/SGi accounting) or **PCRF Gx/Sd** or **CGNAT log** → **Resolver** layer |
| Is that MSISDN still alive / not SIM-swapped? | **MAP** (ATI to the own HLR from the allow-listed gsmSCF + SendIMSI history; no PSI to the HLR, no SAI) or **Diameter** (S6a ULR/ULA + read-only Sh UDR) → **Verifier** layer |

The service is therefore always **two layers**, not one:

```
IP:port:ts  ──[Resolver]──►  MSISDN/IMSI  ──[Verifier: MAP/Diameter]──►  assurance
```

CGNAT is why the app **must send IP + source port + timestamp**: many subscribers
share one public IPv4; only the 5-tuple + point in time can tell them apart precisely.

---

## 3. Two silent auth methods (complementary, not substitutes)

| Method | Root of trust | Needs cellular data? | Resolver | Verifier |
|-------------|---------------|--------------------|----------|----------|
| **IP-match** | PGW IP↔MSISDN + MAP/Diameter | **Yes** | PGW/GGSN, PCRF Gx/Sd, CGNAT log | 2G/3G: MAP (ATI + SendIMSI history) · 4G/5G: S6a ULR/ULA + Sh UDR |
| **SIM / TS.43 EAP-AKA** | SIM credential | **No** (Wi-Fi + browser OK) | — (token issued by 3GPP AAA) | SWm/SWx (EAP-AKA) → HSS |

> **Correcting a common and wrong claim:** *"silent auth always needs cellular"* is **wrong
> for TS.43**. The SIM/TS.43 EAP-AKA method works over Wi-Fi and in browsers
> because the root of trust is the SIM (EAP-AKA), not the PGW IP binding.
>
> Conversely, the **IP-match method requires cellular** — on Wi-Fi-only there is no
> PGW IP↔MSISDN binding, so it must **FALLBACK**.

## 4. Actors

| Actor | Role |
|-------|---------|
| Bank App (mobile) | Runs on **cellular data**, collects the session tuple, calls SAS |
| Bank Backend | Owns the login decision; calls SAS server-to-server (mTLS) |
| **SAS** (Silent Auth Service) | Restlink component: Resolver + Verifier + Policy |
| IP Resolver | Reads the PGW/GGSN session store / CGNAT log (owned by the operator) |
| MAP/Diameter Verifier | jSS7 (2G/3G) + corsac-diameter S6a (4G/5G) + SWx (TS.43, lab) |
| HLR / HSS | Operator subscriber DB (in-network only, no interconnect) |
| 3GPP AAA (TS.43) | Terminates EAP-AKA, issues a temporary operator token (Wi-Fi) |

> **FS.11 constraint:** `AnyTimeInterrogation` (ATI) is **Category 1**, blocked on
> the interconnect. SAS therefore runs **inside the operator** and only queries **its
> own HLR/HSS**. There is no cross-operator ATI.

---

## 5. Standard E2E flow — IP-match (cellular happy path)

```mermaid
sequenceDiagram
    autonumber
    participant App as Bank App (cellular)
    participant BE as Bank Backend
    participant SAS as Silent Auth Service
    participant RES as IP Resolver (PGW/PCRF/CGNAT)
    participant VER as MAP/Diameter Verifier
    participant HSS as HLR/HSS

    App->>App: collect {srcIp, srcPort, ts, accessTech}
    App->>BE: POST /login (deviceCred)
    BE->>SAS: POST /verify {srcIp, srcPort, ts, claimedMSISDN?, reqId}
    SAS->>RES: resolve(srcIp, srcPort, ts)
    RES-->>SAS: MSISDN + IMSI + bearerAge
    SAS->>VER: verify(MSISDN/IMSI)
    VER->>HSS: ATI + SendIMSI (2G/3G) or ULR/ULA + read-only Sh UDR (4G/5G)
    HSS-->>VER: subscriberState, VLR/MME, lastUpdate
    VER-->>SAS: {reachable, notSimSwapped, locationPlausible}
    SAS->>SAS: Policy score
    SAS-->>BE: {devicePhoneNumberVerified:true, assurance?(opt-in), reqId}
    BE-->>App: Login OK (no OTP)
```

If `claimedMSISDN` is sent, SAS asserts `resolved == claimed`. If it is not sent,
SAS **returns** the verified MSISDN (number-verification style) so the bank can bind it itself.
FSM + timeout details: §7.

---

## 6. Standard E2E flow — TS.43 EAP-AKA (Wi-Fi happy path)

No cellular needed: the device authenticates with the SIM via EAP-AKA against the operator's
3GPP AAA (possibly through an operator **TS.43 ECS / EAP relay** in front of the AAA), and receives
a **temporary operator token** (single-use, ≤300 s) issued by SAS after the AAA calls
`POST /entitlement/issue`. The backend exchanges that token via CIBA/JWT-Bearer and then calls `/verify`.

> **The app never speaks EAP-AKA directly to the AAA** — there is always an edge/ECS relay layer
> (WLAN AN over SWm, or a TS.43 ECS) encapsulating EAP in between. **SAS does not call the AAA
> over SWx either**: SWx exists only between 3GPP AAA ↔ HSS (operator-internal). The final step of
> SAS is the operator's REST — CAMARA NV (or the entitlement server's token introspection)
> — the operator exchanges token↔IMSI/MSISDN internally over SWx, then returns
> `devicePhoneNumberVerified` over HTTPS/OAuth2.

```mermaid
sequenceDiagram
    autonumber
    participant App as App (Wi-Fi/browser)
    participant ECS as TS.43 ECS / EAP relay (operator)
    participant AAA as 3GPP AAA (operator)
    participant HSS as HSS (operator)
    participant BE as Bank Backend
    participant SAS as Silent Auth Service
    participant NV as Operator CAMARA NV (REST)

    App->>ECS: EAP-AKA (SIM credential) — HTTPS, wrapping EAP
    ECS->>AAA: SWm / RADIUS EAP relay
    AAA->>HSS: SWx MAR/SAR (auth vector + profile)
    HSS-->>AAA: MAA/SAA (auth vector + IMSI/MSISDN)
    AAA-->>ECS: EAP-Success
    ECS-->>App: operator temp token (TS.43)
    App->>BE: token handed to the backend
    BE->>SAS: POST /verify (Bearer operatortoken:{tk} or CIBA)
    SAS->>NV: CAMARA NV verify (token/IMSI/MSISDN) over REST/OAuth2
    NV-->>SAS: {devicePhoneNumberVerified:true}
    SAS-->>BE: {devicePhoneNumberVerified:true}
```

In the Restlink codebase, this branch goes through the `X-Sas-Operator-Token` header (or
`Authorization: Bearer operatortoken:<tk>`) on `/verify`; the token binding carries
**both MSISDN and IMSI** (`IdentityAnchor.OperatorBinding`), and the IMSI is threaded intact
into `VerifyRequestEvent` → `VerifySbb`. In the POC, Restlink/SAS itself plays the
Entitlement Server (`/entitlement/issue`) and uses the `swxverifier` RA (MAR/SAR) as the
**operator-side HSS leg** to reconcile SIM-swap — in production, this leg is performed by the operator
over REST (CAMARA NV / SIM Swap) or a read-only read (Sh/Nudr); SAS does not
open an SWx dialog itself.

## 7. SAS FSM, assurance, timeout

Per-request FSM. One request = at most **one** MAP/Diameter dialog per layer.

```mermaid
stateDiagram-v2
    [*] --> RESOLVING: /verify received
    RESOLVING --> VERIFYING: IP→MSISDN found
    RESOLVING --> FALLBACK: no binding / Wi-Fi / stale
    VERIFYING --> SCORING: HSS answered
    VERIFYING --> FALLBACK: MAP/Diameter timeout or error
    SCORING --> APPROVED: assurance >= threshold
    SCORING --> FALLBACK: assurance < threshold
    APPROVED --> [*]
```

**Fail-closed:** if any piece of evidence is missing (no binding, timeout, reject, abort)
the request is never approved — it always goes to FALLBACK, no soft-pass.

Assurance (sketch):

```
score =  w1 * ipBindingFresh(bearerAge)      // PGW binding age < N seconds
       + w2 * subscriberReachable            // ATI (2G/3G) / ULR (4G/5G) reports attached
       + w3 * notSimSwapped(lastImsiChange)  // > swapCooldown
       + w4 * locationPlausible              // VLR/MME vs expected region
APPROVE if score >= threshold AND (resolved == claimed when claimed is present)
```

High-value transactions → raise the threshold or force step-up even when HIGH.

Timeout (SAS is the dialog anchor; it does not let the HSS hang the app):

| Layer | Budget | On expiry |
|------|--------|-------------|
| Resolver lookup | 300 ms | FALLBACK |
| MAP dialog (ATI) | 2 s (TC dialog timer) | `abort()` dialog, FALLBACK |
| Diameter (S6a ULR/ULA + Sh UDR) | 2 s | FALLBACK |
| Total SAS | 3 s | bank shows normal login |

---

## 8. Which signal is used where

### Resolver (answers "which MSISDN is this IP:port right now")

| Source | Interface | Notes |
|-------|-----------|---------|
| PGW/GGSN session | Gi/SGi accounting | canonical IP↔MSISDN source |
| PCRF | **Gx/Sd** (CCR-I binding probe) | suits LTE; `sas.transport.resolver=sd` |
| CGNAT log | NAT session log | requires IP+port+ts |
| RADIUS accounting | RFC 2866 | `sas.transport.resolver=radius` |

> **There is no "Stx" or "S6a" for mapping IP→MSISDN.** Stx is the PCRF↔IMS-AGW interface
> (policy, not an identity query); S6a is the **Verifier**, not a resolver.

### Verifier (answers "is this MSISDN/IMSI still alive / not SIM-swapped")

| Access | Message | Purpose | FS category |
|--------|---------|---------|-------------|
| 2G/3G | **ATI** AnyTimeInterrogation | subscriber state + location + IMEI, own HLR, allow-listed gsmSCF | intra-net only (Cat 1 on interconnect) |
| 2G/3G | **ATI** AnyTimeInterrogation | any-time (intra-net ONLY) | Cat 1 on interconnect |
| 2G/3G | **SendIMSI** | MSISDN→IMSI history: SIM-swap freshness | O&M (SSN 3) |
| 2G/3G | **SAI** SendAuthenticationInfo | auth vectors for `POST /ts43` only, never on verify | Cat 3.2 |
| 4G/5G | **ULR/ULA** (S6a) | attachment liveness + subscriber status (own HSS) | FS.19 |
| 4G/5G | **Sh UDR/SNR** (read-only) | read subscriber data → SIM-swap freshness | TS 29.328/29.329 |
| Wi-Fi (TS.43) | **MAR/MAA, SAR/SAA** (SWx) | EAP-AKA auth vector + profile | TS 33.402 |

---

## 9. CAMARA Number Verification v2.1.0 (northbound contract)

| Endpoint | Body | Response |
|----------|------|----------|
| `POST /number-verification/v2/verify` | `{phoneNumber}` **or** `{hashedPhoneNumber}` (exactly one) | `{devicePhoneNumberVerified: bool}` |
| `GET /number-verification/v2/device-phone-number` | (token scope) | `{devicePhoneNumber: "+E164"}` |

Rules that must not regress:

- **CAMARA ICM OAuth**: CIBA, 2-legged `client_credentials`, and JWT bearer are implemented
  (`sub=tel:<E.164>` or `operatortoken:<token>`); authorization code, refresh token,
  ID token and pseudonymous `sub` are still open items.
- **Client authentication**: `private_key_jwt`; `none` is kept only when
  `sas.oauth.require-client-auth=false` for lab/legacy.
- `/verify` accepts only **user-bound** tokens; a `client_credentials` token has no
  `phone_number`/`msisdn`, so it fails closed with
  `403 NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK`.
- Scope: `number-verification:verify` / `number-verification:device-phone-number:read`.
- **Single-use token** — one API call per token (anti-replay).
- **No refresh token** for NV scopes; token ≤ **300 s**.
- `403 NUMBER_VERIFICATION.USER_NOT_AUTHENTICATED_BY_MOBILE_NETWORK` when the token's `amr`
  shows SMS-OTP / user+password (not mobile-network auth).
- The default response is **byte-conformant** = boolean only; assurance/score only when
  opted in via `X-Sas-Assurance-Detail: true` (there is no `matchScore` — that field
  does not exist in CAMARA NV).
- **CAMARA alias**: every NV v2 path is also served under `/camara`; `x-correlator`
  is validated and echoed; a CAMARA request body containing an unknown property is rejected with
  `400 INVALID_ARGUMENT`; extensions outside CAMARA stay deliberately lenient.

Two documentation "tracks" (per the r3.2 analysis):

- **Track 1 — CAMARA NV v2 northbound**: `/verify`, `/device-phone-number`, OIDC token.
- **Track 2 — TS.43 / Wi-Fi out-of-band**: `/entitlement/*`, `operatortoken:`, the
  `X-Sas-*` headers — explicitly a **Restlink extension** implementing the operator-side roles
  that CAMARA leaves open (Entitlement Server + network auth), **not** part of the
  CAMARA contract.

---

## 10. Security checklist (must not regress)

- **No interconnect ATI** — Cat 1; only query your own HLR/HSS.
- **Fail-closed** — missing evidence never approves.
- **Idempotency** — `reqId` dedup; one dialog per layer.
- **Dialog leak** — every MAP dialog has a TC timer; timeout ⇒ `abort()`.
- **Race** — the binding is read point-in-time (`ts`), not "latest".
- **Replay** — bank→SAS mTLS; `ts` + `reqId` window.
- **CGNAT ambiguity** — require IP+port+ts; reject if the resolver returns >1 MSISDN.
- **Bearer** — IP-match is only a cellular bearer claim; device-declared `accessTech`
  is **advisory** (never raises assurance); `WIFI`/`FIXED` tuples are
  refused at `/session-tuple` (`400 ACCESS_TECH_NOT_CELLULAR`).
- **Spoofed GT** (FS.11 §3.3.4) — the verifier only trusts responses from its own HSS.
- **Privacy** — MSISDN/IMSI are **never** returned to the mobile app, only to the bank backend.

## 11. Corrections to incorrect claims (from the old, deleted chatbot transcript)

| Old claim (wrong) | Correct claim |
|-----|-----|
| "Use **Stx** (or S6m/S6n/Sh) to map MSISDN↔IMSI↔IP" | No Diameter interface maps IP→MSISDN. The **Resolver** uses the PGW/GGSN session, PCRF **Gx/Sd**, or the CGNAT log. |
| "**S6a** extracts the IMSI/MSISDN corresponding to the device holding the Session Data" | **S6a is the Verifier** (ULR/ULA liveness + read-only Sh UDR freshness; **no AIR/IDR**) returning subscriber status by IMSI/MSISDN; it does **not** map IP. |
| "Stx is the best for 4G session lookup; Gx/Rx are good substitutes for Stx" | Gx (CCR-I binding probe) / **Sd** is the actual Resolver; Stx is the PCRF↔IMS-AGW interface, not used for identity lookup. |
| "Runs in **a few milliseconds** / latency <**200 ms**" | Standard budget: Resolver 300 ms, Verifier (MAP/S6a) 2 s, total SAS 3 s. |
| "Skip OAuth code/PKCE; browser redirect; **header injection** for absolute anti-spoofing" | No header injection. Use OIDC (3-legged for apps, CIBA/JWT-Bearer for TS.43) + mTLS + IP:port:ts. The IP is attested by the operator, not "absolute". |
| "Response `{devicePhoneNumberVerified, matchScore}`" | CAMARA NV v2.1.0 returns only `{devicePhoneNumberVerified: bool}`. There is no `matchScore`. |
| "Data is mandatory; on Wi-Fi switch to cellular" | True for **IP-match**. But **TS.43 EAP-AKA** runs over **Wi-Fi + browser** without cellular. |
| "Flow A uses S6a/**Nzh**, flow B uses **STa/Rx**/**IPDR** to look up CGNAT" | LTE Verifier = **S6a ULR/ULA + Sh UDR**; CGNAT lookup = **CGNAT log** (Resolver layer). TS.43 = **SWm/SWx** (operator). `Nzh`/`STa/Rx`/`IPDR` are incorrect details for this flow. |
| "Check SIM swap via S6a/Nzh in the same query round" | SIM-swap freshness comes from the **SendIMSI history** (MAP) / **Sh UDR** (4G/5G, read-only) comparing `lastUpdate` against the request time — not via Stx, no AIR. |
| "App calls EAP-AKA directly to the AAA; SAS exchanges the token over SWx" | App → (TS.43 ECS / EAP relay) → AAA → HSS (SWx); SAS calls the operator's **REST CAMARA NV** to exchange the token, it does not open an SWx dialog itself. |

---

## 12. Open items (do not invent answers)

- [ ] Resolver source per operator (PGW RADIUS vs PCRF Sd vs CGNAT log).
- [x] **Diameter S6a/SWx verifier** — `ras/s6averifier` + `ras/swxverifier` on
      a local AGPL fork of corsac-diameter; lab peer `sas-diameter-testapp`.
- [ ] Assurance weights + threshold per risk class.
- [x] CAMARA NV **Java adapter** over SAS `/verify` (`sas-host/`, see `docs/research/camara/nv-flow-analysis.md` §F for the conformance level).
- [x] **P2 real MAP transport** — `Jss7MapVerifierBackend` (jSS7) ATI to the own HLR (allow-listed gsmSCF), no PSI to the HLR, no SAI on verify (2026-12-10).
- [x] **Cellular bearer login in the UE SDK** — `accessTech` + `X-Sas-Access-Tech` + `CellularRequirement` (see `docs/design/cellular-bearer-login.md`).
- [x] Production hardening HTTP `/verify` (`application-prod.properties`; see `docs/result_p1_reaudit.md`).
- [ ] Post-CGNAT `srcPort` discovery (the device cannot read the NATed port — `sas-host/TODO.md` P-H8).
- [ ] Bind the bearer declaration to evidence (Play Integrity / DeviceCheck) so `accessTech` stops being a mere claim.
- [ ] TS.43 entitlement server feasibility (Wi-Fi path).
- [ ] Restlink pilot API contract for Ethiopian banks.

---

## 13. Further reading

1. `docs/research/camara-number-verification.md` + `docs/research/camara/nv-flow-analysis.md` — the `/verify` contract.
2. `docs/research/3gpp-ts33-402-eap-aka.md` — TS.43 EAP-AKA (SWm/SWx).
3. `docs/research/3gpp-ts29-272-s6a.md` — Diameter S6a (Verifier).
4. `docs/design/cellular-bearer-login.md` — UE SDK bearer contract.
5. `docs/test/demo-script-ue-camara-entitlement-diameter.en.md` — end-to-end demo script
   (test flow: `docs/test/testflow.en.md`).

---

## 14. Source layout — what each module does, how they link, role in the call flow

This is a Maven multi-module build. Three modules make up the runnable SAS (parent
`et.restlink:sas-core`); two standalone apps are the operator-side simulators that SAS
talks to during tests.

### 14.1 Build reactor vs standalone simulators

```
sas-core (parent aggregator, et.restlink:sas-core)
 ├─ sas-api              library — CAMARA northbound contract + logic (no main)
 ├─ sas-entitlement      library — TS.43 / Wi-Fi entitlement track (→ sas-api)
 └─ sas-host             runnable Quarkus app — composition + runtime container
                         (→ sas-api + sas-entitlement)

standalone (built separately, NOT in the reactor):
 ├─ sas-diameter-testapp simulator — HSS + 3GPP AAA + PCRF(Gx) over Diameter (corsac)
 └─ sas-jss7-testapp     simulator — HLR over SS7 MAP (jSS7), ATI/ATSI/SendIMSI/SAI peer for 2G/3G
```

### 14.2 Each module

| Module | Type | Depends on | Responsibility |
|--------|------|-----------|-------------|
| **sas-api** | library | jainslee-api, quarkus-rest | the CAMARA `/verify` + `/session-tuple` + OIDC/CIBA surface, request validation, assurance policy, value models, and the SPI + in-memory version of the resolver backend. Pure contract — no transport binding, no container, no RA. |
| **sas-entitlement** | library | sas-api | Operator-side Entitlement Server for the TS.43 / Wi-Fi track: `/entitlement/issue`, `/entitlement/exchange`, `/entitlement/status`, single-use operator token, attestation check. Its tokens feed the `operatortoken:` branch of sas-api's `/verify`. |
| **sas-host** | runnable Quarkus app | sas-api, sas-entitlement, micro-jainslee, jSS7, corsac Diameter | assembles everything into the micro-jainslee container: `SasBootstrap` (the only seam), `VerifySbb`, `VerificationFsm`, and the Resolver / MAP / S6a / SWx Resource Adaptors (+ real transport backends), plus the admin dashboard, CDR, tenants and persistence. |
| **sas-diameter-testapp** | standalone simulator | corsac diameter | plays the operator's HSS + 3GPP AAA + PCRF(Gx) on S6a / SWx / Gx to run the local loop. |
| **sas-jss7-testapp** | standalone simulator | jSS7 map | plays the operator's HLR over SS7 MAP (ATI from an allow-listed gsmSCF, ATSI, SendIMSI; SAI for TS.43) for 2G/3G verify; leaves PSI unanswered like a real HLR. |

### 14.3 Container seam (H24)

All SAS runtime behaviour lives in **sas-host** inside the micro-jainslee container.
`sas-api` and `sas-entitlement` are pure libraries: they define the HTTP surface and
validation, but never own activity state, timers or signalling transports.
`com.microjainslee.core.*` is reached from exactly one seam:
`sas-host/.../bootstrap/SasBootstrap.java`. The Resource Adaptors under
`sas-host/.../ras/{resolver,mapverifier,s6averifier,swxverifier}` are the only place
allowed to own I/O (transport), following the wrapper + delegate + backend contract
(H24 in `harness/gates.yaml`).

### 14.4 Links and roles per call flow

**IP-match (cellular) — happy path:**

```
UE SDK   ──POST /session-tuple──► sas-api SessionTupleResource        (gate bearer / accessTech)
Bank BE  ──POST /number-verification/v2/verify──► sas-api VerifyResource
   VerifyResource → SasVerifyEngine → VerifyRequestEvent
   ──► sas-host VerifySbb (inside the container)
         RESOLVING → Resolver RA   (backend InMemory / CgnatLog / PcrfSd / Radius)
         VERIFYING → S6a Verifier RA (corsac) ──SCTP──► sas-diameter-testapp (S6a: ULR/ULA; SIM-swap = Sh UDR, open)
                     MAP Verifier RA  (jSS7)   ──SCTP──► sas-jss7-testapp      (ATI/SendIMSI, 2G/3G)
         SCORING  → VerificationFsm (weighted assurance, fail-closed)
   ◄── { devicePhoneNumberVerified: bool }
```

**TS.43 EAP-AKA (Wi-Fi) — happy path:**

```
Device   ──EAP-AKA (via TS.43 ECS)──► Operator 3GPP AAA ──SWx──► HSS → operator token
Bank BE  ──POST /entitlement/issue──► sas-entitlement EntitlementResource   (issues single-use token)
Bank BE  ──POST /number-verification/v2/verify (X-Sas-Operator-Token)──► sas-api VerifyResource
   ├─ identity anchor: IdentityAnchor.OperatorBinding {msisdn, imsi, eapMethod}
   └─► (POC) sas-host SWx Verifier RA (corsac) ──SCTP──► sas-diameter-testapp (SWx: MAR/SAR)
        (production) replaced by the operator's REST CAMARA NV / SIM Swap + read-only Sh UDR/SNR — SAS does not open SWx itself
   ◄── { devicePhoneNumberVerified: bool }
```

**Test call flow:** the two simulators are controllable lab peers. Drive their state
through the control endpoints (`/api/subscriber`, `/api/binding`, `/api/reset`,
`/api/messages`) to play out the fail-closed scenarios (detached `5421`, zero vectors,
unknown Gx binding `5030`, token replay). `harness/run_hardness.py` and
`harness/preflight_prod.py` are separate doc/artifact gates that need no live simulator.