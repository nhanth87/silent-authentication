# CAMARA SimSwap — Flow Analysis for SAS (Restlink)

Date: 2026-08-24 · Spec snapshots in the same directory: `sim-swap-r3.3.yaml` (release r3.3),
`sim-swap-main.yaml` (wip), `CHANGELOG.md`, `README.md`.

## A. Contract (r3.3, base `{apiRoot}/sim-swap/v2`)

| Endpoint | Scope | Request | Response 200 |
|---|---|---|---|
| `POST /retrieve-date` | `sim-swap:retrieve-date` | `{"phoneNumber":"+E164"}` | `{"latestSimChange":"2024-09-18T07:37:53Z"}` (+ optional `monitoredPeriod`, days) |
| `POST /check` | `sim-swap:check` | `{"phoneNumber":"+E164","maxAge":240}` (`maxAge` in **hours**, optional, 1..2400, default 240) | `{"swapped":true\|false}` |

> Field names follow the r3.3 YAML exactly: `latestSimChange` (NOT `latestSimChangedAt`)
> and `maxAge` is measured in **hours** (NOT `maxAgeHours`). The old draft of this table
> had them wrong — fixed 2026-09-09 during implementation.

- Errors per commonalities: 400 `INVALID_ARGUMENT`/`OUT_OF_RANGE`, 401 `UNAUTHENTICATED`,
  403 `PERMISSION_DENIED`, **404 `NOT_FOUND`/`IDENTIFIER_NOT_FOUND`** (number does not belong to the
  operator — unlike NV, which has no 404), **422 `MISSING_IDENTIFIER`/`UNNECESSARY_IDENTIFIER`/
  `SERVICE_NOT_APPLICABLE`**, 429 `QUOTA_EXCEEDED`; body `{status,code,message}` as in NV.
- `phoneNumber` is a request parameter (not hashed); the token must be user-bound unless
  the operator allows a 2-legged trusted caller. A token already bound to a number while the body still sends
  `phoneNumber` → `422 UNNECESSARY_IDENTIFIER` (the server cannot compare the two sources).

## B. Binding model

Identical to NumberVerification: the token is issued by the operator Auth Server (ICM/CIBA,
`login_hint=operatortoken:<tk>` for the Wi-Fi track), and the number in the request is compared with the number bound
in the token. → **reuse the whole `/bc-authorize` + `/token` set of sas-api as is**, only adding the
`sim-swap:*` scopes to the AuthorizationRequestService whitelist.

## C. Mapping onto the existing SAS

We ALREADY have SIM-swap evidence in the verifier evidence:
- `InMemory{Map,S6a,Swx}VerifierBackend`: field `lastImsiChangeEpochMs` (demo seed
  "10 days ago").
- jSS7 SAI / corsac AIR-AIA: vector freshness = proxy for notSimSwapped.

→ `check` = compare `(now - lastImsiChange) <= maxAgeHours`; `retrieve-date` = return
that timestamp (normalized to ISO-8601). Feasibility: **high**, no new signalling needed.

## D. Minimal implementation plan (module sas-api)

1. `simswap/SimSwapResource.java`: `POST /sim-swap/v2/check` + `/retrieve-date`,
   shared CamaraError ErrorInfo; 404 when the backend reports unknown-subscriber.
2. Port `SimSwapQueryPort { Optional<Instant> lastSimChange(msisdn) }` in sas-api;
   the adapter lives in sas-host and reads from the FSM evidence/backends (add a getter to
   VerificationEvidence or query the map/s6a backend directly).
3. Whitelist the scopes `sim-swap:check`, `sim-swap:retrieve-date` in
   AuthorizationRequestService + the TokenValidator scope family.
4. CDR: also record phase=SIMSWAP (recordFlow already has enough columns).
5. Testapp: add an API to set `lastImsiChange` for a subscriber to test both branches.

## E. Implemented (2026-09-09) — actual status

Done (D1–D3): `sas-api/src/main/java/et/restlink/sas/simswap/`
(`SimSwapResource`, `SimSwapQueryPort`, `SimSwapCheckRequest`, `SimSwapDateRequest`,
`CheckSimSwapInfo`, `SimSwapInfo`) + sas-host adapter
`et.restlink.sas.simswap.HostSimSwapEvidence` → `SasBootstrap.lastSimChange(msisdn)`
(reads `lastImsiChangeEpochMs` in the order MAP → S6a → SWx through the bootstrap seam, without
calling the RA backend directly — gate H24). Scope: `TokenValidator.SCOPE_SIM_SWAP_*`; the CIBA
whitelist accepts both. Tests: `SimSwapResourceTest` (29 → 34 after CDR) + `HostSimSwapEvidenceTest` (6)
+ 2 whitelist cases; the root `mvn test` total at that time = 400, currently after OTP + CDR = 463,
gates 34/34.

Decisions that differ from draft D:

- `maxAge` outside the range 1..2400 → **400 `OUT_OF_RANGE`**, not silently clamped
  (the spec has this error code; clamping would hide integration errors on the bank side).
- **Hard fail-closed**: no evidence ⇒ `404 IDENTIFIER_NOT_FOUND` — never
  infer `swapped:false`. Practical consequence: when running real transports
  (`map=jss7` and/or `s6a`/`swx=corsac`) without Sh UDR/SNR yet, the API returns 404; only
  MAP memory (10-day seed) has evidence in the lab.
- No `amr` rule (the SimSwap spec does not require mobile-network auth evidence);
  the remaining token gates are the same as `/verify`: single-use jti, one `x-correlator` per
  token key, per-endpoint scope, tenant + quota before reading evidence.
- Privacy: the response has only a boolean/timestamp; logs mask the MSISDN (`+251****11`).

Done (D4): `/sim-swap` writes CDRs via `ApiCdrRecorder`/`ApiAudit` with phase/operation
`SIMSWAP`; CDR rows are written durably as CSV via the `SAS_CDR` logger, flushed into the DB and shown on
the admin after restart. Live smoke checked the masked MSISDN, with no raw subscriber number exposed
(`docs/test/testflow.en.md` §4 ⑧ / §0b Step 25).

Not done (D5): testapp API to set `lastImsiChange` (demoing the `swapped:true` branch on a real
transport needs a real Sh UDR, not a seed).

Test steps verified on the dist: `docs/test/testflow.en.md` §4 ⑥,
§0b Steps 16–19 + Step C7.

## F. 2026-12-08 — aligned with sim-swap v2.2.0 (release r4.3) + official test plan

Snapshot: `r4.3/sim-swap.yaml`, `r4.3/sim-swap-checkSimSwap.feature`,
`r4.3/sim-swap-retrieveSimSwapDate.feature` (see `r4.3/README.md`). Sections A–E above describe
r3.3; wherever they differ, this section wins.

r3.3 → r4.3 differences applied to the gateway (`SimSwapResource`):

| Point | r3.3 (before) | r4.3 / v2.2.0 (now) |
|---|---|---|
| 429 | `QUOTA_EXCEEDED` | only `TOO_MANY_REQUESTS` remains |
| 400 of `/retrieve-date` | `INVALID_ARGUMENT`/`OUT_OF_RANGE` | only `INVALID_ARGUMENT` (`OUT_OF_RANGE` remains only on `/check` for `maxAge`) |
| 404 | `NOT_FOUND`/`IDENTIFIER_NOT_FOUND` | only `IDENTIFIER_NOT_FOUND` |
| `SimSwapInfo.latestSimChange` | string, omitted when null | **required + nullable**: always present on the wire, `null` when no date is returned |
| `monitoredPeriod` | optional | optional, int32 1..999 (days), only sent together with `null` because of the history retention limit |
| body with unknown property | 400 | 400 `INVALID_ARGUMENT` (written as a mandatory rule; the gateway already rejected it) |
| `maxAge` with wrong type (`"12"`, `1.5`, `true`) | the binder coerces the type, or 400 without a CAMARA body | 400 `INVALID_ARGUMENT`; integer outside 1..2400 → 400 `OUT_OF_RANGE` |
| 2-legged token (client credentials) | 403 `PERMISSION_DENIED` when token validation is on | number taken from `phoneNumber` in the body; missing → 422 `MISSING_IDENTIFIER` |

`retrieve-date` semantics per the test plan:

- SIM never changed → return the **activation date** (the time the SIM in use was attached to the number).
  The first activation is also a "SIM change", so `/check` counts it as a change.
- Number **never attached to a SIM** → `{"latestSimChange":null}`; `/check` → `swapped:false`.
- A change older than the operator's history retention window → `{"latestSimChange":null,"monitoredPeriod":N}`.

The three answers of the evidence source are kept distinct from sas-ecs to the gateway
(`SubscriberSbb.SimChange` → `SimChangeInfo` → `ExposureAdapters.simChangeEvidence` →
`SimChangeEvidence` → `SimSwapResource`):

| sas-ecs returns | Meaning | Gateway returns |
|---|---|---|
| 200, with `latestSimChange` | SIM attached, since when | the date (or `null` + `monitoredPeriod` if outside the window) |
| 200, `simAssociated:false`, no date | number known, never attached to a SIM | `latestSimChange:null` / `swapped:false` |
| 404 `NO_EVIDENCE` (or error, timeout, an answer that is neither of the two forms above) | nothing can be said | **404 `IDENTIFIER_NOT_FOUND`** — never `swapped:false`, never "not attached to a SIM" |

Exposure contract bumped to **v1.1.0** (`docs/design/openapi/sas-subscriber-exposure-v1.yaml`):
adds `SimChangeInfo.simAssociated`; `latestSimChange` is absent exactly when `simAssociated=false`
(`if/then/else` in the schema). The v1.0.0 "SIM attached" answer is unchanged.

New configuration:

- `sas.simswap.monitored-period-days` (gateway, 1..999, absent = unlimited). When set:
  `/check` with `maxAge` beyond the window → 400 `OUT_OF_RANGE` (including the default `maxAge` of 240 h if
  the window is < 10 days); `/retrieve-date` for a change older than the window → `null` + `monitoredPeriod`.
  A value outside 1..999 → the API refuses to serve (500); it is not treated as "unlimited".
- `sas.ecs.lab.subscribers-json` (sas-ecs, **lab only**): a fake subscriber table for the
  in-memory backend — SIM changed N hours ago, SIM never changed, number never attached to a SIM. Real
  transports never read this table; a malformed table → no boot; prod is refused by preflight
  `PRO-39` (gate H26), both as a property and as an environment variable.

Not applicable: `422 SERVICE_NOT_APPLICABLE` — the service is open to every number of the operator; the gateway
never returns this code (the test plan's two `C02.05` scenarios are NOT APPLICABLE per the very
condition written in the feature file).

Running the official test plan (56 tags: NV verify 15, NV share 8, check 19, retrieve-date 14):

```bash
MVN_OPTS=-o ./scripts/package-dist.sh all && mvn -o -f sdk/pom.xml package
timeout 900 ./scripts/camara-test-plan.sh      # results table: target/camara-test-plan/report.txt
```

The runner (`scripts/sdk-e2e/CamaraTestPlan.java`) reads tags from the four feature files and does not finish
cleanly if any tag still lacks an implementation; NOT APPLICABLE is only accepted when the reason is a line
of that very scenario in the feature file.

Results 2026-12-08 on the packaged dist (two gateway runs: unlimited history, then
`monitored-period-days=90`): **54 PASS, 0 FAIL, 2 NOT APPLICABLE** — checkSimSwap 18 PASS + 1
N/A, retrieveSimSwapDate 13 PASS + 1 N/A, NV verify 15, NV share 8.
`scripts/camara-nv2-conformance.sh` still 57/57.
