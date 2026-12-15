# Silent Auth — design invariants and signalling reference

The rules every change to this tree must keep, and the signalling each stage uses. Gates in
[`../../harness/gates.yaml`](../../harness/gates.yaml) cite this document; the end-to-end flow is in
[`silent-auth-standard-flow.md`](silent-auth-standard-flow.md), the gates in [`hardness.md`](hardness.md).

Section numbers below (§3 what Silent Auth is, §4 hard invariants, §5 signalling reference) are the ones
the gates and design documents cite.

## 3. What Silent Auth is

Proof that the phone currently on the network owns the claimed MSISDN — **no password
re-entry, no SMS OTP** on the happy path. App-facing surface: **CAMARA Number
Verification** (NV2) over SAS `/verify`.

| Method | Root of trust | Needs cellular data? | Notes |
|--------|---------------|----------------------|-------|
| **IP-match** (Resolver + Verifier) | Bearer IP↔MSISDN via PGW + MAP/Diameter | **Yes** | CGNAT → require IP+port+ts |
| **SIM / TS.43 EAP-AKA** | SIM credential | **No** (Wi‑Fi + browsers OK) | Shrinks fallback-to-OTP surface |

Constraints: IP method fails on Wi‑Fi-only / no binding / stale → **FALLBACK**;
coverage can be limited (~50% some regions). Fallback: TOTP, Passkey, push, or
firewalled SMS OTP.

## 4. Hard design invariants (never regress)

**MAP / Diameter cannot map `IP → MSISDN`.** Two stages:

```
IP:port:ts  ──[Resolver]──►  MSISDN/IMSI  ──[Verifier]──►  assurance
   (PGW / GGSN / PCRF / CGNAT)              (MAP ATI to the own HLR, or Diameter S6a ULR + Sh UDR)
```

- **No interconnect ATI** — FS.11 Category 1; SAS queries **own** HLR/HSS only.
- **ATI to the own HLR, as an allow-listed gsmSCF** (owner decision 2026-12-10) — the verify
  read is MAP ANY-TIME-INTERROGATION (TS 29.002 clause 8.11.1), carrying the gsmSCF-Address the
  operator allow-lists on its HLR (clause 8.11.1.3, config `sas.transport.map.gsmscf-address`,
  preflight PRO-43). **PSI is never sent to the HLR**: clause 8.11.2.1 has the VLR/SGSN/MME
  answer PSI, not the HLR. **SAI never runs on the verify path**: it consumes real vectors and
  does not show a SIM change. ATI stays banned on the entitlement (auth-vector) path.
- **SIM and device change come from history, not from vectors** — sas-ecs records every
  MAP SendIMSI answer (MSISDN→IMSI, clause 9.2.1) and every IMEI an ATI returns (first 14
  digits, TAC+SNR); a new IMSI is a SIM change, a new TAC+SNR a device change. Before the first
  observation the answer is "no change observed since", never "not swapped".
- **Fail-closed** — missing evidence / timeout never approves, always **FALLBACK**.
- **Layer split** — the CAMARA gateway (sas-camara) never signals the core and holds no
  identity state; every subscriber fact comes from sas-ecs via `SubscriberService` /
  the exposure API. Transport config belongs on sas-ecs only.
- **Idempotency** — `reqId` dedups; **one** MAP/Diameter dialog per stage.
- **Dialog leak** — bounded TC timer; timeout ⇒ `abort()`.
- **Race** — binding read is point-in-time (`ts`), not “latest”.
- **Replay** — bank→SAS mTLS; `ts` + `reqId` window.
- **CGNAT** — require IP+port+ts; reject if >1 MSISDN.
- **Bearer** — IP-match is a cellular-bearer claim only. Device-declared `accessTech`
  is advisory (never raises assurance); tuples declared `WIFI`/`FIXED` are refused at
  `/session-tuple`. SDKs fail closed when the radio is not readable and must not call
  `bindProcessToNetwork()` (process-wide, leaks).
- **Privacy** — MSISDN/IMSI **never** returned to the mobile app (bank backend only).
- **Spoofed GT** — trust only own HSS responses (FS.11 §3.3.4).
- **EAP-AKA termination** — operator 3GPP AAA, **except** on the entitlement service
  `POST /ts43`, where Restlink is the EAP server under an operator-granted vector-grade AuC
  access agreement (D6 decided, Shape S). No other surface may terminate EAP-AKA or consume
  auth vectors; `/verify` stays read-only.
- **One jSS7 stack per host** — the MAP verifier, the EAP auth-vector source and the
  SendIMSI binding share ONE stack. Two stacks collide on the same SCTP local port and the
  loser never gets an association (`No AS found for routing message ... si=3`).
- **MAP SSN** — ATI/ATSI and SAI (TS.43 vectors only) ride SSN 6 (HLR); `SendIMSI` rides **SSN 3 (OAM)**
  (TS 29.002). `ss7-ecs.json` routes both, and `MAPService*.activate()` must be called
  after stack start — this jSS7 fork does not activate services itself.
  Shape R retained as production fallback — see
  `docs/design/entitlement-core-nw-plan-2.md` §2.1.1–§2.1.2 and the gate that must
  eventually assert this boundary (H25).

### SAS FSM + timeouts

`RESOLVING → VERIFYING → SCORING → APPROVED`; any missing evidence/timeout → **FALLBACK**.

| Stage | Budget | On expiry |
|-------|--------|-----------|
| Resolver | 300 ms | FALLBACK |
| MAP ATI · Diameter S6a | 2 s | abort dialog, FALLBACK |
| Total SAS | 3 s | bank normal login |

Assurance sketch: `score = w1*ipBindingFresh + w2*reachable + w3*notSimSwapped +
w4*locationPlausible`; APPROVE iff `score >= threshold AND (resolved==claimed when
claimed present)`. High-value txs → raise threshold or force step-up.

## 5. Signalling reference

**2G/3G — MAP (intra-net, to the own HLR):** ATI (state, location, IMEI with the v3 context;
sas-ecs as an operator-internal gsmSCF the HLR allow-lists — Cat 1 only on interconnect,
where it stays banned), ATSI (forwarding services, clause 8.11.3), SendIMSI (MSISDN→IMSI,
SIM-change history), SAI (auth vectors for `POST /ts43` only). PSI is an HLR→VLR operation
and is not used. SRI-SM is never used (SMS Home Routing). jSS7 (coral-valley):
`AnyTimeInterrogation*`, `AnyTimeSubscriptionInterrogation*` via `MAPServiceMobility`,
`SendImsi*` via `MAPServiceOam`.

**LTE/5G — Diameter S6a:** ULR/ULA, NOR/NOA, PUR/PUA (FS.19) + read-only Sh
UDR/SNR (TS 29.328/29.329). **No AIR/AIA / IDR/IDA on the verify path**: AIR consumes
real EPS vectors and advances the AuC SQN (MAC-failure re-sync risk); IDR is an
HSS→MME push, the wrong direction for a read query. The **only** vector-consuming path is
the entitlement service `POST /ts43` (D6/Shape S, `docs/design/entitlement-core-nw-plan-2.md`
§2.1.1) and it is disjoint from `/verify`; Shape R (relay to the operator AAA) stays the
retained production fallback (§2.1.2).

**Unified architecture (two complementary strategies):** A — replace OTP (silent
auth, app/identity layer); B — protect OTP (SMS Home Routing + SS7/Diameter/5G FW,
signalling layer). Rollout: protect SMS → Diameter/5G (DEA, SEPP/N32) → introduce
silent auth → OTP shrinks to firewalled fallback. Silent Auth does **not** replace
SS7/Diameter firewalls. Detail: `docs/design/unified-identity-sms-security-architecture.md`,
GSMA index: `docs/research/gsma-fs-index.md`.
