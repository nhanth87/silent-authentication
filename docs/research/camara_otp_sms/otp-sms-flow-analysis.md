# CAMARA OTP SMS — Flow Analysis for SAS (Restlink)

Date: 2026-09-09 · Spec snapshot in the same directory: `one-time-password-sms-r3.2.yaml`
(release r3.2, API v1.1.1, commonalities 0.6). Source: `camaraproject/OTPValidation`.

This is the **FALLBACK branch** of silent auth: when SAS cannot prove the
bearer/identity (Wi-Fi-only without TS.43, stale binding, assurance below threshold),
the bank falls back to OTP over SMS. It does NOT replace `/verify`, and it does not
weaken the reason the product exists (OTP remains only as a fallback protected by
Home Routing + signalling FW — Strategy B).

## A. Contract (r3.2, base `{apiRoot}/one-time-password-sms/v1`)

| Endpoint | Scope | Request | Response |
|---|---|---|---|
| `POST /send-code` | `one-time-password-sms:send-validate` | `{"phoneNumber":"+E164","message":"…{{code}}…"}` (`message` is **mandatory**, must contain `{{code}}`, ≤160 characters) | `200 {"authenticationId":"<uuid ≤36>"}` |
| `POST /validate-code` | `one-time-password-sms:send-validate` | `{"authenticationId":"…","code":"…"}` (`code` ≤10 characters) | `204` (no body) when correct |

Both use **one** single scope (`send-validate`) — unlike SimSwap/NV, which have one
scope per endpoint. `x-correlator` is echoed back as in the other CAMARA APIs.

Specific error codes (besides `INVALID_ARGUMENT`/`UNAUTHENTICATED`/`PERMISSION_DENIED`/
`NOT_FOUND`/`QUOTA_EXCEEDED`/`TOO_MANY_REQUESTS`):

| HTTP | code | Meaning |
|---|---|---|
| 400 | `ONE_TIME_PASSWORD_SMS.INVALID_OTP` | wrong code for that `authenticationId` |
| 400 | `ONE_TIME_PASSWORD_SMS.VERIFICATION_EXPIRED` | `authenticationId` has expired |
| 400 | `ONE_TIME_PASSWORD_SMS.VERIFICATION_FAILED` | maximum number of attempts exceeded → the attempt is burned |
| 403 | `ONE_TIME_PASSWORD_SMS.MAX_OTP_CODES_EXCEEDED` | too many OTPs for one MSISDN (rate limit) |
| 403 | `ONE_TIME_PASSWORD_SMS.PHONE_NUMBER_NOT_ALLOWED` | operator refuses for business reasons (fraud, SMS not supported) |
| 403 | `ONE_TIME_PASSWORD_SMS.PHONE_NUMBER_BLOCKED` | the number is barred from receiving SMS |

## B. Product position (a constraint, not a technical choice)

- Restlink **does not sell wholesale SMS**: SMS is sent by **Ethio Telecom's SMSC**, and
  SMS revenue stays with the operator (AGENTS §2, proposal ch.7 §7.6.2).
- Therefore SAS may only be an **orchestration + policy + validation layer**: generate the OTP, hold
  the state (`authenticationId`, expiry, number of attempts, per-MSISDN rate limit), assemble
  the `message` from the bank's template, and **hand off the sending** to an operator-side port.
- The issued OTP must go through the protected channel (Home Routing + SS7/Diameter/5G FW,
  SG.22/FF.09) — SAS does not open its own SMS route.
- `PHONE_NUMBER_NOT_ALLOWED` / `PHONE_NUMBER_BLOCKED` are exactly where the operator's
  policy hangs (fraud list, barring) — in SAS they map from existing evidence
  (subscriber barred/purged at the Verifier) rather than being made up.

## C. Mapping onto the existing SAS

| OTP SMS component | What we already have |
|---|---|
| `authenticationId`, expiry, attempts, per-MSISDN rate limit | `ReplayGuard` (single-use, window) + `TenantRegistry` (per-tenant quota) — needs a separate store for OTP attempts |
| Authentication/scope for the API consumer | `TokenValidator` + `AuthorizationRequestService` (add scope `one-time-password-sms:send-validate` to the whitelist) |
| Whether `phoneNumber` is allowed to receive SMS | Verifier evidence: `reachable`, barred/purged (`FallbackReason`), `notSimSwapped` |
| Real SMS sending | **NOT YET AVAILABLE** — needs `SmsDeliveryPort`; lab only logs, prod must be the operator's SMSC/SGd adapter (TS 29.338) |
| When the bank is pushed to OTP | `VerifyResult.decision == FALLBACK` + `fallbackReason` (already in the assurance snapshot) |

## D. Minimal option (if the owner approves doing it in SAS)

1. `sas-api/et.restlink.sas.otpsms`:
   - `OtpSmsResource @Path("/one-time-password-sms/v1")`: `POST /send-code`,
     `POST /validate-code` (204), ErrorInfo + `x-correlator` as in SimSwap.
   - `OtpPolicy` (code length/charset, TTL, max attempts, max OTP per MSISDN per
     window) — configured via `sas.otp.*`, fail-closed by default.
   - `OtpAttemptStore` (in-memory lab / PostgreSQL prod, same pattern as the CDR store):
     stores a **hash** of the code, never the plaintext.
   - Port `SmsDeliveryPort { DeliveryResult deliver(msisdn, text) }`; the lab impl only
     LOGS (does not send), the prod impl must be an operator adapter — prod preflight must
     refuse the lab impl (add a `PRO-xx` check).
2. Whitelist the scope in `AuthorizationRequestService`; `TokenValidator` adds
   `SCOPE_ONE_TIME_PASSWORD_SMS_SEND_VALIDATE`.
3. Policy hook: `/verify` returns FALLBACK ⇒ the bank calls `/send-code`. `X-Sas-Fallback-Reason`
   could be added (already present in the assurance detail) so the bank can choose the channel
   (OTP SMS / TOTP / passkey) — SAS does **not** send SMS on its own when not asked to.
4. Tests: happy path (send → validate 204), wrong code (400 INVALID_OTP), too many attempts
   (VERIFICATION_FAILED + attempt burned), expired (VERIFICATION_EXPIRED), rate limit
   (MAX_OTP_CODES_EXCEEDED), barred number (PHONE_NUMBER_BLOCKED), missing scope (403),
   message missing `{{code}}` / >160 characters (400 INVALID_ARGUMENT), 404
   unknown `authenticationId`, tenant quota (429).

## E. Status

**Implemented per option A — full orchestration, lab sender is log-only**
(2026-09-09, approved by the owner):

- `sas-api/src/main/java/et/restlink/sas/otpsms/`: `OtpSmsResource`
  (`/one-time-password-sms/v1/send-code` + `/validate-code`), `OtpConfig`
  (`sas.otp.*`), `OtpAttemptStore` (attempt state + per-MSISDN window),
  `SmsDeliveryPort` (seam that hands off SMS sending), DTOs `SendCodeRequest` /
  `SendCodeResponse` / `ValidateCodeRequest`.
- `sas-host/src/main/java/et/restlink/sas/otpsms/LabLogSmsDelivery.java`: lab sender
  — writes the message (including the OTP) to the log, **does not send**; any
  `sas.otp.sms-delivery` value other than `log` → `UNAVAILABLE` (fail-closed).
- Scope `one-time-password-sms:send-validate` (one scope for both endpoints) in
  `TokenValidator` + the CIBA whitelist.
- Config: lab `sas.otp.enabled=true` + `sms-delivery=log`; **prod
  `sas.otp.enabled=false`**, and both keys are in the preflight's `CRITICAL_KEYS`.
- New gate **`PRO-29`** ("OTP SMS fallback is off or on a real operator route") +
  mutation scenario `lab OTP SMS sender` in gate **H18** → selftest 23/23.
- Tests: `OtpSmsResourceTest` (26 → 32 after CDR) + `OtpAttemptStoreTest` (8) + `LabLogSmsDeliveryTest` (4);
  root `mvn test` at that time = 438, currently after CDR = 463, gates 34/34. Steps verified on the dist:
  `docs/test/testflow.en.md` §4 ⑦, §0b Step 20–24 + C8, CDR: §4 ⑧ / Step 25.

Notable decisions:

- **No `authenticationId` until the SMS has been handed off**: delivery
  `UNAVAILABLE`/exception → `500 INTERNAL_ERROR` (error code taken from CAMARA_common because
  the API's YAML does not list 500) — the bank never believes the OTP was sent.
- **Only the hash is stored** `sha256(authenticationId|code)`, correct code ⇒ the attempt is deleted (one OTP
  validates correctly exactly once); `sas.otp.max-attempts` wrong tries ⇒ the attempt is burned, after which
  even a correct entry still gets `VERIFICATION_FAILED`.
- **3-legged privacy gate**: a `phoneNumber` different from the token's binding → `403` even before
  the OTP is generated.
- CDR is recorded: `/one-time-password-sms/v1` creates a CDR row with phase/operation `OTP` via
  `ApiCdrRecorder`/`ApiAudit`; the durable CSV `SAS_CDR`, the DB and admin keep the history across restarts.
  The CDR does not record the plaintext OTP, the original `message` or the raw MSISDN.
- Still missing (open): a real SMSC/SGd adapter (TS 29.338) + a durable attempt store
  (PostgreSQL next to the CDR) — these two are the preconditions for enabling the surface in prod.
