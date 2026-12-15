# Fraud-signal APIs: SIM Swap, Device Swap, Call Forwarding, Number Recycling, KYC Tenure

Status: implemented 2026-12-15 (lab and simulated core). Owner decision 2026-12-10: the MAP read
of the own HLR is ATI from an allow-listed gsmSCF (`design-invariants.md`).

A bank asks these APIs **after** it knows which number it is dealing with, usually the number
Number Verification has just confirmed. They do not authenticate anybody. They tell the bank
whether the line has changed hands, handsets or call routing recently, so it can hold a login,
refuse a transfer or skip the SMS code.

## 1. The APIs on sas-camara

Every path is also served under the `/camara` API root (`/camara/device-swap/v1/...`).

| API (CAMARA release) | Operation | Scope | Answer |
|---|---|---|---|
| SIM Swap 2.2.0 (r4.3) | `POST /sim-swap/v2/check {maxAge?}` | `sim-swap:check` | `{"swapped":bool}` |
| | `POST /sim-swap/v2/retrieve-date` | `sim-swap:retrieve-date` | `{"latestSimChange":date\|null,"monitoredPeriod"?}` |
| Device Swap 1.1.0 (r4.3) | `POST /device-swap/v1/check {maxAge?}` | `device-swap:check` | `{"swapped":bool}` |
| | `POST /device-swap/v1/retrieve-date` | `device-swap:retrieve-date` | `{"latestDeviceChange":date\|null,"monitoredPeriod"?}` |
| Call Forwarding Signal 0.5.0 (r4.3) | `POST /call-forwarding-signal/v0.5/check-unconditional-forwarding` | `call-forwarding-signal:unconditional-forwarding:check` | `{"active":bool}` |
| | `POST /call-forwarding-signal/v0.5/retrieve-forwardings` | `call-forwarding-signal:forwardings:retrieve` | `["unconditional","conditional_busy",…]` or `["inactive"]` |
| Number Recycling 0.3.0 (r3.3) | `POST /number-recycling/v0.3/check {specifiedDate}` | `number-recycling:check` | `{"phoneNumberRecycled":bool}` |
| KYC Tenure 0.3.0 (r3.4) | `POST /kyc-tenure/v0.3/check-tenure {tenureDate}` | `kyc-tenure:check-tenure` | `{"tenureDateCheck":bool,"contractType"?}` |
| Device Location Retrieval 1.0.0 (DeviceLocation r4.3) | `POST /location-retrieval/v1/retrieve {device?,maxAge?,maxSurface?}` | `location-retrieval:read` | `{"lastLocationTime","area":{CIRCLE},"device"?}` |
| Device Location Verification 3.1.0 (r4.3) | `POST /location-verification/v3/verify {device?,area,maxAge?}` | `location-verification:verify` | `{"verificationResult":"TRUE"\|"FALSE"\|"PARTIAL","lastLocationTime","matchRate"?}` |
| KYC Age Verification 0.3.0 (r2.3) | `POST /kyc-age-verification/v0.3/verify {ageThreshold,…}` | `kyc-age-verification:verify` | `{"ageCheck":"true"\|"false"\|"not_available","verifiedStatus"?,"identityMatchScore"?,"contentLock"?,"parentalControl"?}` |

Common rules, the same as SIM Swap:

- **Subject number.** A three-legged token names it; a `phoneNumber` in the body on top of it is
  `422 UNNECESSARY_IDENTIFIER`. A two-legged token (`client_credentials`) names none; the body
  must carry it (`422 MISSING_IDENTIFIER`), in E.164 (`400 INVALID_ARGUMENT`).
- **One token, one call.** A token is spent after one answered call; it is bound to its first
  `x-correlator`. `x-correlator` is echoed.
- **Tenant and quota** (`X-Api-Key`) before any evidence is read; `429 TOO_MANY_REQUESTS`.
- `maxAge` is an integer of hours, 1–2400, default 240: not an integer is `400 INVALID_ARGUMENT`,
  outside the range `400 OUT_OF_RANGE`. Dates are `YYYY-MM-DD`; a future date is
  `400 OUT_OF_RANGE`.

## 2. Where each answer comes from

sas-camara holds no subscriber state and signals nothing. Each question is one call to the
sas-ecs exposure API (contract 1.2.0, `docs/design/openapi/sas-subscriber-exposure-v1.yaml`),
and sas-ecs asks the own HLR.

| Question | sas-ecs operation | Network read | Kept in sas-ecs |
|---|---|---|---|
| SIM change | `/sim-change/retrieve` | the operator's SIM records first (`sas.ecs.sim-change.source`), then MAP SendIMSI (TS 29.002 §9.2.1) | `ecs_msisdn_imsi_history`: a new IMSI for the number is a SIM change |
| Device change | `/device-change/retrieve` | MAP ATI to the own HLR, `requestedInfo.imei` (§8.11.1, v3 context) | `ecs_msisdn_imei_history` on TAC+SNR (14 digits): a new software version is not a device change |
| Call forwarding | `/call-forwarding/retrieve` | MAP ATSI, `requestedSS-Info` CFU, CFB, CFNRy, CFNRc (§8.11.3) | nothing |
| Tenure, recycling | `/subscription/retrieve` | the operator's subscription records (`sas.ecs.subscription.source`) | nothing |

The IMSI and the IMEI never leave sas-ecs.

### "No change observed since"

The histories start the first time sas-ecs sees the number. Until then nothing is known about
earlier changes, so a quiet history is a third answer, not "not swapped":

| History | `/check` with `maxAge` = h | `/retrieve-date` |
|---|---|---|
| changed at T | `swapped` = T within the last h hours | `latest…Change` = T |
| quiet since T, T older than h hours | `swapped:false` | `null` + `monitoredPeriod` = whole days since T (max 999) |
| quiet since T, T within h hours | `404 IDENTIFIER_NOT_FOUND` | `404` when T is less than one day ago |
| no evidence | `404 IDENTIFIER_NOT_FOUND` | `404 IDENTIFIER_NOT_FOUND` |

`null` + `monitoredPeriod` = N reads "no change in the last N days" (CAMARA white paper,
"Functional Differences", June 2026). The verifier behind `/verify` counts a quiet SIM history
that covers its 24 h cooldown as "not swapped".

### Fail closed

Every failure on the way (unknown number, HLR refusal, a gsmSCF the HLR does not allow-list,
timeout, sas-ecs down) is "no evidence" and answers `404 IDENTIFIER_NOT_FOUND`. No failure is
answered `swapped:false`, `active:false`, `["inactive"]` or `phoneNumberRecycled:false`.
`["inactive"]` needs all four forwarding services reported inactive.

### Number Recycling and KYC Tenure

From one subscription record: `subscriberSince` (S, start of the continuous subscription,
reset by porting), `numberAssignedSince` (the day the current holder got the number),
`contractType`, `evaluableFrom` (R, the operator's threshold).

- Recycling: `phoneNumberRecycled` = the number was assigned after `specifiedDate`. The same
  day is `false`. Before R: `400 OUT_OF_RANGE`.
- Tenure: D before R → `400 OUT_OF_RANGE`; S ≤ D → `true` (also when S < R); D < S → `false`.
  `contractType`: `PAYG`, `PAYM`, `Business`, or left out.

**Production has no subscription source** (`sas.ecs.subscription.source=none`) until an
operator BSS adapter exists: both APIs answer `404`. The lab uses the lab subscriber table
(`SAS_ECS_LAB_SUBSCRIBERS_JSON`, field `subscription`).

### Location and KYC age

- **Location** (exposure 1.3.0, `POST /location/retrieve`): one MAP ATI to the own HLR asks for the
  location; the CGI of the answer (MCC, MNC, LAC, cell id) is looked up in the operator's
  cell-site table and becomes a circle (centre, radius). The cell identity never leaves sas-ecs;
  only the circle crosses the exposure hop (this revises ADR R8: R8 kept coordinates out
  entirely). Source `sas.ecs.location.source`: `lab` (`sas.ecs.lab.location-json`) or `none`,
  the production default until an operator cell-site database exists, which answers no
  evidence. The gateway turns no evidence into `422 …UNABLE_TO_LOCATE`, never into an area.
- **maxAge** is checked on the gateway against `lastLocationTime`, which is the ATI answer's
  `ageOfLocationInformation` before now; ATI cannot force a fresh paging, so `maxAge=0` is met
  only when the network reports the location as just updated, else
  `422 …UNABLE_TO_FULFILL_MAX_AGE`. **maxSurface** compares the circle's area with the limit
  (`422 …UNABLE_TO_FULFILL_MAX_SURFACE`).
- **Verification** compares the requested circle R with the network circle N on a local plane:
  N inside R is `TRUE`, no overlap `FALSE`, otherwise `PARTIAL` with
  `matchRate = (R ∩ N) / N`, clamped to 1..99.
- **Devices.** Only `device.phoneNumber` is supported (`422 UNSUPPORTED_IDENTIFIER` for an IP or
  network access identifier). A 3-legged token names the subject; a `device` on top of it is
  `422 UNNECESSARY_IDENTIFIER`.
- **KYC age** (`POST /kyc-age/verify`): sas-ecs compares what the request carries with the
  operator's KYC record (`sas.ecs.kyc.source`: `lab` via `sas.ecs.lab.kyc-json`, or `none`, the
  production default until an operator KYC adapter exists). `ageCheck` is about the contract
  holder only; a mismatch of the supplied attributes lowers `identityMatchScore` (share of
  supplied attributes equal to the record, accent- and case-insensitive) and nothing else. No
  birthdate on record is `not_available`, and then no `verifiedStatus` and no score. An unknown
  number is `404`. `ageThreshold` outside 0–120 is `400 OUT_OF_RANGE`. No attribute is logged.
- Lab sources are refused under the prod profile (preflight PRO-39 and a boot check).

## 3. The OTP send gate

`POST /one-time-password-sms/v1/send-code` asks the SIM-change evidence before texting a code.

| Setting | Default | Meaning |
|---|---|---|
| `sas.otp.sim-change-block-hours` | 72 | a SIM bound within this many hours: `403 ONE_TIME_PASSWORD_SMS.PHONE_NUMBER_BLOCKED`, nothing sent; 0 = off |
| `sas.otp.sim-change-on-unknown` | `allow` | `block` also holds the send when there is no answer, or the history is shorter than the window |

## 4. How a bank uses them

The bank-backend SDK (`sdk/bank-backend`) has one method per operation and one bundle for
login:

```java
// After Number Verification confirmed the number:
NumberVerificationBackend.RiskSignals r = nv.riskSignals(phone, 72, 48);
if (r.anyRaised()) {
    // SIM swapped within 72 h, device swapped within 48 h, or every call forwarded:
    // hold the login, ask for a second factor, refuse transfers.
} else if (!r.allClear()) {
    // A check had no answer (null). Not "all clear": allow the login if NV passed,
    // but step up before a payment.
}
```

`riskSignals` takes one two-legged `client_credentials` token per check, so the bank's client
registration needs the `client_credentials` grant and the three scopes. Suggested windows, from
the CAMARA white paper and ENISA (2021): SIM Swap and Device Swap 24–72 h for login and
payments; Number Recycling since the bank last verified the number; Tenure at least 3–6 months
at onboarding; unconditional forwarding before any voice or SMS code.

## 5. Tested

- Unit: `sas-api` `signals/*Test`, `SimSwapResourceTest`, `OtpSmsResourceTest`,
  `ExposureAdaptersTest`; `sas-host` `HostNetworkSignalsTest`; SDK `FraudSignalsTest`.
- sas-ecs against the HLR simulator: `scripts/exposure-smoke.sh` (IMSI and IMEI histories,
  software-version-only change, CFU on and off, subscription record, pcap: ATI and ATSI, no
  PSI, no SAI).
- Android emulator, full simulated core: `CORE=full SIM_CHANGE=random-old
  scripts/android-demo-e2e.sh`, scenarios E (same SIM in another handset → the demo bank holds
  the login, `risk:device_swapped`) and F (CFU on → `risk:device_swapped,call_forwarding`).

- `scripts/fraud-signals-smoke.sh`: all of the above, over the wire, including the location
  circle for the HLR simulator's serving cell, a subscriber moved to another cell, a cell with no
  site record, and the KYC age answers (42 checks).

Not proven: a real operator cell-site database and KYC source; a real HLR's ATI screening and IMEI reporting, a real SIM-records or BSS source.
