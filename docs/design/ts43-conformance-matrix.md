# GSMA TS.43 conformance matrix — SIM-based Number Verification (Android first)

Status: analysis, 2026-12-07. No repository code was changed, built or run for this document; two small
stand-alone computations outside the repository back E-18 and the note on `derivePrime` (§3.1).
Purpose: make "TS.43 100 % complete" measurable for the SIM-based Number Verification path.

**Updated 2026-12-09 (work packages D, C and E):** the TS.43 wire is implemented on sas-ecs. The Status
column of §2 carries the new status of every row (the columns "Our code today" and "Change needed" are
kept as the record of 2026-12-07); §2.6 says what implements each row, what proves it, every decision the
documents did not settle, and what is still not conformant.

Sources read (all local, `docs/research/literature/`):

| Short name | File |
|---|---|
| TS.43 | `2026-gsma-ts43-v13.0-service-entitlement-configuration.pdf` (v13.0, 29 Jan 2026) |
| Google guide | `2025-google-firebase-pnv-carrier-onboarding-guide-v2.0.txt` (cites TS.43 **v12.0** clause numbers) |
| CAMARA guide | `2026-camara-number-verification-r4.2-operator-token-acquisition.md` |
| ASAC.01 | `2025-gsma-asac01-v1.2-seamless-authenticator-ts43-operator-token.pdf` |
| RFC 4187 / 5448 / 9048 | `2006-ietf-rfc4187-eap-aka.txt`, `2009-ietf-rfc5448-eap-aka-prime.txt`, `2021-ietf-rfc9048-eap-aka-prime-update.txt` |

Path abbreviations: `ENT/` = `sas-entitlement/src/main/java/et/restlink/sas/`, `ECS/` =
`sas-ecs-host/src/main/java/et/restlink/sas/`, `ADP/` = `sas-operator-adapter/src/main/java/et/restlink/sas/`,
`API/` = `sas-api/src/main/java/et/restlink/sas/`. Line numbers are as of the working tree on 2026-12-07
(`sas-api` was being edited by another task at the time; its line numbers may drift).

Clause numbers: the PDF text extraction dropped the numbers of two-level headings (2.3, 2.10, 6.2, 13.1 …).
They are reconstructed from the table of contents order and from in-text cross-references; three-level
numbers (2.8.1, 6.5.7 …) are printed in the text. See §6.

Target flow (what Android Telephony and Google's server do, Google guide "Annex A"):

```
Android Telephony                 ECS (sas-ecs)                      HLR/HSS      Auth Server (sas-camara)
 GET ?EAP_ID=0<IMSI>@…&app=ap2014 ─►                                  
                                   ├─ vector (MAP SAI / SWx MAR) ───►
 ◄─ 200 eap-relay JSON + Set-Cookie (EAP-Request/AKA-Challenge, AT_RAND AT_AUTN AT_MAC)
 POST {eap-relay-packet} + Cookie ─► verify AT_MAC, AT_RES
 ◄─ 200 connectivity-xml: VERS + TOKEN (AuthToken)
 GET ?token=…&operation=AcquireTemporaryToken&operation_targets=GetPhoneNumber ─►
 ◄─ 200 connectivity-xml: TemporaryToken, TemporaryTokenExpiry, OperationTargets, OperationResult=1
        … TemporaryToken travels device → app → aggregator (outside TS.43) …
 aggregator ── POST /token  jwt-bearer, sub=operatortoken:<TemporaryToken> ──────────────────────► 
                                   ◄── redeem (single use) ────────────────────────────────────────┤
 aggregator ◄─ access token ; GET /device-phone-number ───────────────────────────────────────────►
```

---

## 1. Scope of "100 %"

"100 %" is measured against the **REQUIRED** rows below, i.e. the Device and User Information application
(`ap2014`) with EAP-AKA, fast authentication and the temporary token. Everything else in TS.43 is a
different entitlement application with its own AppID, document and operator back end.

| TS.43 v13.0 section | AppID | Applies to SIM-based NV? | Why |
|---|---|---|---|
| 1 Introduction | — | NOT APPLICABLE | Informative; positions VoWiFi/VoLTE/SMSoIP against other GSMA PRDs. |
| 2 Entitlement Configuration Procedures | all | **REQUIRED** (2.1–2.5, 2.8.1, 2.8.5, 2.8.6, 2.9, 2.10); OPTIONAL (2.6 notifications, 2.8.2 OIDC, 2.8.3 server-to-server OAuth, 2.8.7 token renewal); 2.7 needs no server action | The common HTTP protocol every application rides on. |
| 3 VoWiFi Entitlement Configuration | ap2004 | NOT APPLICABLE | Service entitlement for Wi-Fi calling. |
| 4 Voice-over-Cellular Entitlement Configuration | ap2003 | NOT APPLICABLE | VoLTE/VoNR entitlement. |
| 5 SMSoIP Entitlement Configuration | ap2005 | NOT APPLICABLE | SMS over IP entitlement. |
| 6 ODSA Entitlement and Configuration | ap2006 / ap2009 | **REQUIRED** only for the shared operation framework: 6.2 (`operation`, `operation_targets`, `msisdn`), 6.4.6–6.4.7, 6.5.1, 6.5.7, 6.5.8, 6.6.6–6.6.7. Rest NOT APPLICABLE | `AcquireTemporaryToken` and `GetPhoneNumber` are defined here and reused by ap2014. eSIM activation itself is out. |
| 7 Companion ODSA Procedure Call Flows | ap2006 | NOT APPLICABLE | eSIM activation of companion devices. |
| 8 Primary ODSA Procedure Call Flows | ap2009 | NOT APPLICABLE | eSIM activation/transfer of the primary device. |
| 9 Data Plan Related Information (plan, boost, usage, 5G SA info) | ap2010 | NOT APPLICABLE | Data plan metadata for the OS. |
| 10 Server-initiated ODSA Procedure Call Flows | ap2011 | NOT APPLICABLE | MDM-driven eSIM activation. |
| 11 Direct Carrier Billing Entitlement Configuration | ap2012 | NOT APPLICABLE | Carrier billing entitlement. |
| 12 Private User Identity | ap2013 | NOT APPLICABLE | IMSI-privacy identity for Wi-Fi gateways. |
| 13 Device and User Information | **ap2014** | **REQUIRED**: 13.1.1, 13.1.2 (Phone Number Information). OPTIONAL: 13.2 Phone Number Verification, 13.3 Subscriber Information — but Annex A.11 marks `GetSubscriberInfo` Mandatory for the server (row R-49) | This is the application Android and Google use (`app=ap2014`, Google guide "Summary Table by Integration Type"). |
| 14 Device App authentication (Operator Token, App token) | ap2015 | OPTIONAL | The ASAC.01 flavour (`AcquireOperatorToken`, eligibility token). Not what Android Telephony sends for Number Verification. |
| 15 SatMode Entitlement and Provisioning | ap2016 | NOT APPLICABLE | Satellite mode entitlement. |
| Annex A Feature mapping | — | **REQUIRED**: A.11 (User and Device Information) is the checklist for ap2014 | Server column: EAP-AKA M, fast authentication M, temporary token for GetPhoneNumber M, GetPhoneNumber M, GetSubscriberInfo M. |
| Annex B Document Management | — | NOT APPLICABLE | History. |

If the owner wants the other applications too, each one needs, on top of §2: its own APPLICATION document
(parameters of that section), an operator source of truth (IMS/BSS for ap2003–ap2005, SM-DP+ and BSS order
management for ap2006/ap2009/ap2011, charging for ap2010/ap2012, AAA pseudonyms for ap2013, satellite
provisioning for ap2016), web-view portals with the JavaScript callbacks of 3.4 / 6.7 / 9.6 / 11.6 / 15.4, and
network-requested refresh (2.6: SMS to port 8095 or FCM). None of that exists in this repository and none is
needed for Number Verification. For ap2015 additionally: ASAC.01 `ASAC_RQ4.1`–`4.3` (operator token as a
signed JWT per RFC 9068, `/jwks` on the ECS, `GetSubscriberDeviceInfo`).

---

## 2. Requirement matrix (REQUIRED rows)

Test legend — **H**: HTTP replay against the packaged `dist-ecs`, request shapes taken from the Google guide
(proposed `scripts/ts43-conformance.sh`). **P**: reference peer — an independent RFC 4187 peer plus a Milenage
USIM model in test scope, completing the exchange. **U**: unit test. **K**: known-answer test.

Today's surface, for orientation: `GET /ts43/challenge?imsi=&msisdn=` and `POST /ts43/respond`
(`ENT/api/Ts43Resource.java:95-144`), JSON in and out, the operator token returned straight after EAP.

### 2.1 Endpoint, methods, headers

| ID | TS.43 clause | Requirement | Android / Google | Our code today | Status | Change needed | Test |
|---|---|---|---|---|---|---|---|
| R-01 | 2.1 Default Entitlement Configuration Server | One ECS address; the FQDN may follow `aes.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org`, the real address is by agreement. | Carrier gives Google one "production entitlement server URL"; EAP-AKA and AcquireTempToken must use the same endpoint ("Android Config", "Step 1 - EAP-AKA"). | `ENT/api/Ts43Resource.java:73` `@Path("/ts43")` split into `/challenge` (:96) and `/respond` (:119). | CONFORMANT (was WRONG) | One resource URL (configurable path) serving every phase by GET and POST. | H |
| R-02 | 2.3 HTTP GET method Parameters; 2.8.1 Figure 2 | A request is a GET whose query string carries the parameters. | Round 1 and AcquireTemporaryToken are GETs. | `Ts43Resource.java:95-99` GET accepts only `imsi`, `msisdn`. | CONFORMANT (was WRONG) | Parse the TS.43 parameter set (R-06…R-18). | H |
| R-03 | 2.4 HTTP POST Method | The server should accept POST with the same parameters as a JSON object; multi-valued `app` is an array; a server without POST answers 405. | Firebase server sends GetPhoneNumber as POST JSON ("Vanilla TS.43 Step 4"); Android uses POST for the EAP relay. | `Ts43Resource.java:118-122` POST takes `{reqId, imsi, msisdn, response}` (:89). | CONFORMANT (was WRONG) | POST = same dispatcher as GET; body is either the parameter object or the EAP relay object (R-20). | H |
| R-04 | 2.2.1 User-Agent HTTP header | Client sends `PRD-TS43 …`; no server obligation beyond accepting it. | Android sends `User-Agent: $USER_AGENT`. | Header is not read (`Ts43Resource.java:98-99`, `:122`). | CONFORMANT | None (log it for support). | H |
| R-05 | 2.2.2 Accept-Language HTTP header | Client and ECS support Accept-Language for user-readable messages. | Not sent in the guide examples. | Not read; ap2014 returns no user-readable text. | CONFORMANT (was PARTIAL) | Accept and ignore; honour it only if `GeneralErrorText` is ever returned. | H |

### 2.2 Request parameters

| ID | TS.43 clause | Requirement | Android / Google | Our code today | Status | Change needed | Test |
|---|---|---|---|---|---|---|---|
| R-06 | 2.8.1 Figure 2 (`EAP_ID=<Root NAI>`) | The EAP identity arrives as `EAP_ID`. | `EAP_ID=0<IMSI>@<realm>.mnc<MNC>.mcc<MCC>.3gppnetwork.org` ("EAP-AKA Round 1"). | `Ts43Resource.java:98` takes a bare `imsi`; `ECS/sbbs/EntitlementSbb.java:327-329` uses the bare IMSI as identity. | CONFORMANT (was WRONG) | Parse the NAI: leading `0`, IMSI, realm; refuse a PLMN that is not ours; keep the whole string byte-for-byte as the EAP identity (E-17). | H, U |
| R-07 | 2.3 Table 4 `terminal_id` | Required unless `requestor_id` is present; unique persistent device id. | `terminal_id=$IMEI`; Firebase sends an arbitrary value. | absent | CONFORMANT (was MISSING) | Accept; bind the AuthToken to it (R-32). | H |
| R-08 | 2.3 `app` | AppID of the requested entitlement; `ap2014` = Device and User Information. | `app=ap2014`. | absent | CONFORMANT (was MISSING) | Accept `ap2014` only; decide the answer for other AppIDs (§6 item 12). | H |
| R-09 | 2.3 `entitlement_version`; 2.5 Protocol version control | Required, `digits.digits`; unsupported version → 406 with reason "protocol not supported". | `10.0` or `12.0` from Android, `12.0` from Firebase. | absent | CONFORMANT (was MISSING) | Accept 10.0–13.0; 406 otherwise. | H |
| R-10 | 2.3 (`vers`, from RCC.14) | Configuration version held by the client. | `vers=$VERS`, "e.g. 0 or 1". | absent | PARTIAL (was MISSING) | Accept an integer; answer with `VERS` (R-25). | H |
| R-11 | 2.3 Table 4 `terminal_vendor`, `terminal_model`, `terminal_sw_version` | Required. | Present but arbitrary; Android does not guarantee real values. | absent | CONFORMANT (was MISSING) | Accept any value; never use for policy. | H |
| R-12 | 2.3 Table 4 `app_name`, `app_version`; 2.8.5 | Optional; recommended key for separating AuthTokens of different clients. | `Google-OGI` from Android; `firebase` / `google-pnv` from the server. | absent | CONFORMANT (was MISSING) | Accept; part of the AuthToken key; allow-list for server callers. | H |
| R-13 | 2.3 (`IMSI`, `GID1`, `GID2`, from RCC.14) | Inherited request parameters. | `GID1` only for version 12.0; `IMSI` on AcquireTemporaryToken. | absent (`imsi` lower-case is a private parameter) | CONFORMANT (was MISSING) | Accept; `IMSI` must equal the AuthToken's subject or the request is refused. | H |
| R-14 | 2.3 `token`; 2.8.5 | AuthToken from an earlier authentication. | `token=$EAP_AKA_TOKEN` on AcquireTemporaryToken. | absent | CONFORMANT (was MISSING) | See R-32. | H |
| R-15 | 2.3 Table 4 `temporary_token` | Authenticates a party that has no TOKEN. | Firebase GetPhoneNumber. | absent | CONFORMANT (was MISSING) | See R-46. | H |
| R-16 | 2.3 Table 4 `requestor_id` | Identifies the system acting for the device; makes `terminal_id` optional. | Fixed UUIDs for Firebase PNV and Google 1P ("Step 4"). | absent | CONFORMANT (was MISSING) | Accept; allow-list per caller. | H |
| R-17 | 6.2 ODSA Request Parameters, Table 27 `operation`, `operation_targets` | Operation name; comma-separated targets for AcquireTemporaryToken. | `operation=AcquireTemporaryToken&operation_targets=GetPhoneNumber`. | absent | CONFORMANT (was MISSING) | Dispatcher on `operation`; unknown value → `OperationResult` 101. | H |
| R-18 | 6.4.7.2; 14.1.1 Table 114 `access_token` | Optional OAuth token when server-to-server authentication is used. | Firebase sends the carrier Auth Server's token. | absent | PARTIAL (was MISSING) | Validate signature, `aud` = this endpoint, expiry (vanilla flow only). | H |

### 2.3 Content negotiation, session, documents

| ID | TS.43 clause | Requirement | Android / Google | Our code today | Status | Change needed | Test |
|---|---|---|---|---|---|---|---|
| R-19 | 2.8.1 Figure 2 step 1–3 | Client offers `application/vnd.gsma.eap-relay.v1.0+json`; challenge is `200` with that Content-Type and body `{"eap-relay-packet": "<base64 EAP>"}`. | Same; Android expects the Content-Type to match its Accept. | `Ts43Resource.java:97` `application/json`, body `{reqId, outcome, challenge, method}` (:85-86, :114-115). | CONFORMANT (was WRONG) | Exact media type and single field. | H |
| R-20 | 2.8.1 Figure 2 step 4 | Response is a POST with `{"eap-relay-packet"}`. | POST with `Content-Type: application/vnd.gsma.eap-relay.v1.0+json` and two Accept values. | `Ts43Resource.java:120` consumes `application/json`; body (:89). | CONFORMANT (was WRONG) | Consume the relay media type explicitly (the default JSON reader will not match it). | H |
| R-21 | 2.8.1 Figure 2 (`Set-Cookie` / `Cookie`) | The challenge sets a cookie; the client returns it with the EAP response. | `Cookie: $COOKIE` on the POST. | absent — correlation is `reqId` in the body (`Ts43Resource.java:89`, `:123`). | CONFORMANT (was WRONG) | Opaque, unguessable, short-lived session cookie = today's `reqId`; `Secure; HttpOnly`. | H |
| R-22 | 2.8.1 Figure 2 step 6; 2.9.1 General | After authentication: `200`, `text/vnd.wap.connectivity-xml`, a `wap-provisioningdoc`. | Android expects XML for the token and for AcquireTemporaryToken. | `Ts43Resource.java:134-135` JSON `{outcome, token, expiresIn}`. | CONFORMANT (was WRONG) | XML writer (attribute escaping; no external entities on any parser). | H |
| R-23 | 2.9.4 JSON-Based Configuration Document | JSON form: `Vers`, `Token`, one object per AppID. | Firebase GetPhoneNumber: `Accept: application/json` → `{"Vers":{…},"ap2014":{"MSISDN":…}}`. | absent | CONFORMANT (was MISSING) | JSON writer selected by Accept. | H |
| R-24 | 2.9.1 General | Content-Encoding per Accept-Encoding; gzip recommended. | Not mentioned. | absent (no compression setting in `sas-ecs-host/src/main/resources/application.properties`) | CONFORMANT (was MISSING) | Enable gzip for the XML/JSON documents. | H |
| R-25 | 2.9.3 Table 10 (`VERS`) | `version` and `validity`. | `VERS.validity` = seconds, bounded by the carrier TTL. | absent | CONFORMANT (was MISSING) | Emit on every 200 document. | H |
| R-26 | 2.9.3; 2.9.6 Additional Details on TOKEN | `TOKEN.token`, optional `validity`; variable length. | `TOKEN.token` is the auth token; `validity` optional. | absent — an operator token is minted instead (`EntitlementSbb.java:193-197`). | CONFORMANT (was MISSING) | Emit the AuthToken (R-32). | H |
| R-27 | 2.9.2 New Characteristics for XML-Based Document | One `APPLICATION` characteristic per requested AppID, carrying `AppID`. | `AppID=ap2014`. | absent | CONFORMANT (was MISSING) | Emit only the requested application. | H |
| R-28 | 6.5.1 Table 38 `OperationResult` | Mandatory in operation results: 1, 100, 101, 102, 103, 104. | `OperationResult=1` on success. | absent | CONFORMANT (was MISSING) | Map outcomes; errors inside a 200 document. | H |

### 2.4 Authentication, status codes

| ID | TS.43 clause | Requirement | Android / Google | Our code today | Status | Change needed | Test |
|---|---|---|---|---|---|---|---|
| R-29 | 2.8.1 Embedded EAP-AKA Authentication by ECS | An ECS with the EAP relay function exchanges EAP payloads with the client directly, without redirects; payload per RCC.14. | "Step 1 - EAP-AKA". | The ECS terminates EAP-AKA itself (`EntitlementSbb.java:123-202`) but not on this wire and not with RFC 4187 packets (§3). | CONFORMANT (was PARTIAL) | R-19…R-22 plus §3. | P |
| R-30 | 2.8.1 Table 7 | Transient AAA errors → 503 (or 511 only when an alternate authentication exists and no TOKEN was sent); unknown identity → 403. | Not covered. | Every vector failure → 503 with a JSON error (`Ts43Resource.java:105-111`); EAP failure → 401 (:142). | CONFORMANT (was WRONG) | Unknown subscriber → 403; transport/timeout → 503 + `Retry-After`; no 401 on the device surface. | H |
| R-31 | 2.8.1 (last paragraph) | A request carrying both `EAP_ID` and a valid token may be served from the token. | Not covered. | absent | CONFORMANT (was MISSING) | Prefer the token; saves a vector. | H |
| R-32 | 2.8.5 Fast Authentication and Token Management | The ECS shall issue its own AuthToken, with an expiry, and accept it instead of a full authentication; tokens of different clients on one device should not overwrite each other (`terminal_id`, `app`, `app_name`). | "EAP-AKA Auth Token: bounded by carrier defined TTL"; it stays inside Android Telephony. | absent | CONFORMANT (was MISSING) | AuthToken store keyed by (IMSI, terminal_id, app, app_name); opaque random value; server-side expiry. | H, U |
| R-33 | 2.10 HTTP Response Codes, Table 13 (511) | 511 when authentication parameters are missing or the token expired; the client then re-authenticates. | Not covered. | absent | CONFORMANT (was MISSING) | No `EAP_ID`, no valid `token`/`temporary_token` → 511. | H |
| R-34 | 2.10 Table 13 (400) | Invalid or missing parameters. | — | 400 only for a missing `imsi` (`Ts43Resource.java:100-102`, :123-125), JSON error body. | CONFORMANT (was PARTIAL) | 400 for every malformed parameter; no body contract required. | H |
| R-35 | 2.10 Table 13 (403) | Invalid identities, or operation not allowed for this `requestor_id`. | — | absent | CONFORMANT (was MISSING) | Implement. | H |
| R-36 | 2.10 Table 13 (405); 13.1.1 | Operation known but not supported. | — | absent | CONFORMANT (was MISSING) | For operations we recognise but do not offer. | H |
| R-37 | 2.10 Table 13 (500, 503) | 503 carries `Retry-After`. | — | 503 without `Retry-After` (`Ts43Resource.java:106`, `:110`). | CONFORMANT (was PARTIAL) | Add the header. | H |

### 2.5 Operations and the temporary token

| ID | TS.43 clause | Requirement | Android / Google | Our code today | Status | Change needed | Test |
|---|---|---|---|---|---|---|---|
| R-38 | 6.4.6; 13.1.2 step 2 (Figure 61) | AcquireTemporaryToken: AuthToken + `operation_targets`. | "Step 2 - AcquireTemporaryToken". | absent | CONFORMANT (was MISSING) | New operation behind R-32. | H |
| R-39 | 6.5.7 Table 48; 6.6.6 | Answer: `TemporaryToken`, `TemporaryTokenExpiry` (ISO 8601 with zone), `OperationTargets`, `OperationResult`; `TOKEN` repeated. | Same fields; Google validates the expiry. | absent; nearest is the operator token returned as JSON `token` / `expiresIn` (`EntitlementSbb.java:193-197`). | CONFORMANT (was MISSING) | Wrap the existing operator token as `TemporaryToken`. | H |
| R-40 | 6.5.7 Table 48 | The token is valid only for the listed operations and the AppID of the request. | Target is `GetPhoneNumber`. | absent — the token has no target or AppID claim (`sas-token/src/main/java/et/restlink/sas/token/OperatorToken.java:42`). | CONFORMANT (was MISSING) | Add both claims; check them at redemption. | U |
| R-41 | 6.5.7 (`TemporaryTokenExpiry`) | The token has an expiry. | "MUST expire within 5 minutes" ("Technical Requirements"). | TTL clamped to 300 s (`ENT/entitlement/EntitlementConfig.java:27`, `:170-179`). | CONFORMANT | None. | U |
| R-42 | 13.1.2 step 7 (token validated by the ECS) | The ECS authenticates the request by the temporary token. | "MUST be single use". | Single-use ledger at redemption (`ENT/entitlement/OperatorTokenRedemption.java:137`), durable in prod (`ECS/persist/JdbcOperatorTokenLedger.java`). | CONFORMANT | Keep one redemption point when GetPhoneNumber is added (§4). | U |
| R-43 | — (Google only) | — | "MUST be smaller than 4 kB". | Nested JWS-in-JWE (`OperatorToken.java:40-42`); size never asserted. | CONFORMANT (was PARTIAL) | Assert < 4096 octets in a unit test. | U |
| R-44 | 13.1.1 (Figure 60); 6.4.7.1; 6.5.8 Table 49; 6.6.7 | GetPhoneNumber from the device with the AuthToken returns `MSISDN` in E.164 (optionally `encodedValue=` base64). | Not used by Android. | absent | DEVIATION (was MISSING) | Implement (Annex A.11: M). Policy decision: the number never reaches the device today (AGENTS §4 Privacy) — see §6 item 13. | H |
| R-45 | 13.1.2 (Figure 61) steps 6–9; 6.4.7.2 | GetPhoneNumber from an application server: `requestor_id` + `temporary_token` (+ `access_token`); 403 when not authorised. | "Vanilla TS.43 Step 4". | absent; nearest: `POST …/operator-token/redeem` (`sas-subscriber-exposure/src/main/java/et/restlink/sas/exposure/SubscriberExposureResource.java:104-111`). | CONFORMANT (was MISSING) | Implement on the TS.43 surface, consuming the token in the same ledger. | H |
| R-46 | 2.8.6 Table 8 | Third-party errors: 400, 401 (invalid/expired token), 403, 404, 500. | "TemporaryToken Error Codes Reference". | absent | CONFORMANT (was MISSING) | Implement for R-45. | H |
| R-47 | 2.8.3 Server to Server Authentication | OAuth access token from the SP's server; client authenticates with a JWT assertion. | JWT bearer (recommended) or client credentials; token audience-restricted to the resource. | Auth Server side exists (`API/oauth/TokenResource.java:221-267`); the ECS does not validate access tokens. | PARTIAL | Only for the vanilla flow: ECS validates the gateway's ES256 token offline. | H |
| R-48 | 13.3.1; 6.5.11 Tables 52–53 | GetSubscriberInfo returns `SubscriberInfo` (`MSISDN`, `SimIdType`, `SimID`, optional `MvnoName`). | Not used. | absent | MISSING | Annex A.11 marks it M; not needed by Google — owner decision. | H |
| R-49 | 13.1.1 steps 3–4 | The ECS obtains the MSISDN of the authenticated subscriber from the SP back end. | The device sends no number; the ECS must discover it. | Only the read-only export discovers a number; MAP SendIMSI can only confirm a claim (`ECS/bootstrap/EcsBootstrap.java:205-217`); `swx-sar` / `sh-udr` are declared but answer "unresolved" (`ADP/ras/binding/SubscriberBindingResourceAdaptor.java:50`, `:99`); without a claim the SBB refuses (`EntitlementSbb.java:188-192`). | PARTIAL | A live IMSI → MSISDN discovery source (operator decision, AGENTS open item "Resolver source per operator"). | P |
| R-50 | — (TLS; no clause found, §6 item 3) | — | Endpoints reachable from the Internet. | Prod profile is HTTPS only, client certificate optional (`sas-ecs-host/src/main/resources/application-prod.properties:8-18`). | CONFORMANT | Publicly trusted certificate (not code). | H |
| R-51 | 6.1 ODSA Architecture and Operations (privacy of MSISDN and similar identifiers) | Products protect identifiers that allow tracking. | Token is opaque to the app. | Number only inside an encrypted token (`ENT/entitlement/EntitlementTokenService.java:253-258`); IMSI never echoed (`ENT/model/Ts43Result.java:39-40`). | CONFORMANT | Keep for the XML documents. | U |

Totals on 2026-12-07: CONFORMANT 5, PARTIAL 7, WRONG 9, MISSING 30 (51 rows).
Totals on 2026-12-09: CONFORMANT 45, PARTIAL 4 (R-10, R-18, R-47, R-49), DEVIATION 1 (R-44), MISSING 1
(R-48), WRONG 0 (51 rows). See §2.6.

### 2.6 Status 2026-12-09 — the TS.43 wire on sas-ecs (work packages D, C, E)

One entitlement resource, `GET` and `POST` on one URL (`sas.ecs.ts43.path`, default `/ts43`), in
`ENT/entitlement/ts43/` (the HTTP face and the pure wire code) and `ECS/sbbs/EntitlementWire.java` (every
decision, inside `EntitlementSbb`; gate H24). The former `/ts43/challenge` + `/ts43/respond` shape is behind
`sas.ecs.ts43.legacy-shape-enabled` (lab: on; code default and prod: off — off, the two paths are 404).

| Code | What it is |
|---|---|
| `ENT/entitlement/ts43/Ts43EntitlementResource.java`, `Ts43PathFilter.java` | The resource: reads a request into an event, writes the answer; configurable path and the legacy switch. No state, no decision. |
| `Ts43Request.java`, `EapIdentity.java`, `EapRelay.java`, `Ts43Document.java`, `Ts43Names.java` | Parameters (2.3, 2.4, 6.2), `EAP_ID`, the relay body, the XML and JSON documents (2.9), names and codes with their clauses. |
| `AuthTokens.java`, `Ts43RateLimiter.java`, `ServerCallers.java`, `AccessTokenCheck.java`, `Ts43Config.java` | AuthToken store (2.8.5), the limits in front of the vector source, the application servers of 13.1.2, `sas.ecs.ts43.*`. |
| `Ts43Exchange.java`, `Ts43Answer.java`, `Ts43Engine.java` | The event, its answer and the port into the container. |
| `ECS/sbbs/EntitlementWire.java`, `EntitlementSbb.java`, `ECS/coordinator/*`, `ECS/bootstrap/EcsBootstrap.java` | The flow; one exchange per HTTP request, EAP state per session cookie; the seam. |
| `sas-token/…/OperatorToken.java`, `ENT/entitlement/EntitlementTokenService.java`, `OperatorTokenRedemption.java` | The temporary token: an operator token with a scope (`ts43_app`, `ts43_operation_targets`), one ledger for both ways it comes back. |
| `scripts/sdk-e2e/Ts43AndroidClient.java`, `scripts/ts43-conformance.sh` | The Android-shaped client over the independent reference peer (compiled by the script against the sas-entitlement test classes), and the end-to-end run with capture. |

Proof legend: **U** unit tests (`Ts43RequestTest`, `EapIdentityAndRelayTest`, `Ts43DocumentTest`,
`AuthTokensTest`, `Ts43RateLimiterTest`, `ServerCallersTest`, `Ts43EntitlementResourceTest`,
`Ts43PathFilterTest`, `OperatorTokenScopeTest`, `TemporaryTokenRedemptionTest`, `EntitlementWireTest`,
`EcsBootstrapProdRefusalTest`); **H** `scripts/ts43-conformance.sh` on the packaged binaries with the HLR
simulator (56 client checks, 2 raw-HTTP checks, 6 capture checks — each line names its rows).

| ID | Status | What implements it | Proof |
|---|---|---|---|
| R-01, R-02, R-03 | CONFORMANT | One URL for every phase; GET parameters in the query, POST parameters as a JSON object, `app` also as an array; the relay body is the other POST form. | U, H |
| R-04, R-05 | CONFORMANT | `User-Agent` and `Accept-Language` are accepted; ap2014 returns no user-readable text, so there is nothing to choose a language for. | H |
| R-06 | CONFORMANT | `EAP_ID` (also `eap_id`) must be `0<IMSI>@realm`; with `sas.ecs.ts43.home-plmns` set, IMSI and realm must name a home network (403 otherwise, before any vector); the string enters the master key as sent. | U, H |
| R-07, R-11, R-12, R-13 | CONFORMANT | `terminal_id` required unless `requestor_id`; the three `terminal_*` are read by nobody (their absence refuses nothing — decision 3); `app_name` is part of the AuthToken key and of a server caller's registration; `IMSI` must be the subscriber of the token or of `EAP_ID`. | U, H |
| R-08 | CONFORMANT | `ap2014` only. A request that names no offered AppID is 400 before anything is spent (decision 2). | U, H |
| R-09 | CONFORMANT | Major versions 10–13; otherwise 406 with the Reason-Phrase "protocol not supported" (HTTP/1.1; HTTP/2 has no reason phrase). | U, H |
| R-10 | PARTIAL | `vers` is accepted as an integer and `VERS.version` is a setting. What the two mean is RCC.14, which is not available (§6 item 1). | U |
| R-14, R-31, R-32, R-33 | CONFORMANT | `AuthTokens`: 256 random bits, kept by SHA-256, bound to IMSI + `terminal_id` + `app` + `app_name`, lifetime `sas.ecs.ts43.auth-token-ttl-seconds` (default 3600). A valid token is served without a vector, also next to an `EAP_ID` of the same subscriber; an invalid one is 511 unless an `EAP_ID` asks for a full authentication. In memory: a restart, or another instance, means one more EAP-AKA. | U, H |
| R-15, R-16, R-45, R-46 | CONFORMANT | GetPhoneNumber with `temporary_token` + `requestor_id`, GET or POST, XML or JSON, answered only to a caller of `sas.ecs.ts43.server-callers-json` that proved itself (API key hash, access token, or both) — checked before the token is looked at, so a refused caller spends nothing. Table 8: 400, 401, 403, 500. | U, H |
| R-17, R-28, R-36 | CONFORMANT | `operation` dispatch: AcquireTemporaryToken served; an operation of Table 27 that is not offered is 405 (before authentication, so no vector is spent on it); an unknown one is a 200 document with `OperationResult` 101; a request for no granted target is 102; no number from the network is 100. | U, H |
| R-18, R-47 | PARTIAL | `AccessTokenCheck` validates an RFC 9068 token of the configured issuer offline (ES256, `typ` at+jwt, `iss`, `aud`, expiry, optional `client_id`) — unit-tested only. The end-to-end run authenticates the application server with an API key: the gateway refuses `temptoken:` subjects and its tokens name its own audience (work package G). Keys are configured, not fetched. | U |
| R-19, R-20, R-21, R-22 | CONFORMANT | Relay media type in and out with the single field; `Set-Cookie: TS43SESSION=…; Path=<path>; Max-Age=45; HttpOnly; SameSite=Strict; Secure` (`Secure` off only where the lab serves plain HTTP); XML document with `version="1.1"`. | U, H (also in the capture) |
| R-23, R-24, R-25, R-26, R-27 | CONFORMANT | JSON form chosen by `Accept` (`Vers`, `Token`, one object named after the AppID, values as strings); gzip for both document forms; `VERS` version and validity; `TOKEN` with its remaining validity; one `APPLICATION` with `AppID` — ap2014 has no entitlement status of its own (13.1.1). | U, H |
| R-29 | CONFORMANT | EAP-AKA end to end over the relay with the independent peer and USIM; the AUTN of the HLR is the AUTN of the Challenge (capture). RCC.14's own text for the payload is not available (§6 item 1). | H |
| R-30 | CONFORMANT, with decision 1 | Rejected authentication 403; vector source unreachable 503 + `Retry-After`; no 401 and, without an alternate authentication, no 511 for it. An identity the operator does not know still gets a Challenge and its 403 one round later. | U, H |
| R-34, R-35, R-37 | CONFORMANT | 400 for every malformed parameter (never dropped); 403 for identities; 503 always with `Retry-After`. | U, H |
| R-38, R-39, R-40, R-41, R-42, R-43 | CONFORMANT | AcquireTemporaryToken answers `TemporaryToken`, `TemporaryTokenExpiry` (UTC, to the second, ≤ 300 s), `OperationTargets`, `OperationResult`, `TOKEN` repeated. The token carries its targets and AppID and is held to them at redemption, on both paths, in one ledger; smaller than 4 kB. The number is looked up when the token is asked for, not remembered from the authentication. | U, H |
| R-44 | DEVIATION | GetPhoneNumber from the device is answered 405, the reply 13.1.1 (step 3) gives an ECS that does not serve it. Annex A.11 marks the operation M; this repository never returns the number to the device (docs/design/design-invariants.md §4). Owner decision, §6 item 13. | U, H |
| R-48 | MISSING | GetSubscriberInfo is answered 405. It would hand `SimID` (the IMSI or ICCID) to a third party; owner decision. | U, H |
| R-49 | PARTIAL | The device sends no number and the ECS finds it through the subscriber-binding RA. The only source that can discover one today is the read-only export; MAP SendIMSI can only confirm a claim. | H (with the export) |
| R-50, R-51 | CONFORMANT | Unchanged; no document for the device carries the number or echoes the IMSI (checked over every device-channel answer of the run). | H |

Decisions the documents did not settle (each is a comment next to the code that takes it):

1. **No subscriber oracle against Table 7.** Table 7 answers an unknown identity 403 on the first request. That
   tells anyone whether an IMSI exists. Here a vector the operator refuses still yields a Challenge, built
   from random values with the AMF of the last real vector; no response verifies against it, and the 403
   comes where a wrong SIM gets it. Limits (per identity, per source address, fixed window) apply before
   the fetch and answer 503 with `Retry-After` — Table 13 has no closer code.
2. **AppID that is not offered** (§6 item 12): 400, before authentication.
3. **`terminal_vendor`, `terminal_model`, `terminal_sw_version`** are "Required" of the client by Table 4;
   their absence is not refused — Android fills them with arbitrary values and nothing reads them.
4. **A relay POST without a live session** (unknown, expired or already answered): 511, the client
   authenticates again. Without any session cookie, or with a body that is not the relay object: 400.
5. **EAP failures over HTTP** (RCC.14 not available): an AKA-Notification is one more 200 relay round
   (RFC 4187 §6.3.2); after its acknowledgement, and after Authentication-Reject or Client-Error, the answer
   is 403 with no body — the EAP-Failure packet itself is not sent.
6. **Vector source refusal or outage.** The auth-vector RA reports both as one exception, so the reason text
   decides: its own timeout, its admission checks and a MAP dialog timeout are an outage (503); everything
   else is a refusal (decoy, then 403). A typed cause from `sas-operator-adapter` would remove the guess.
7. **`VERS.validity`** is one setting (default: the AuthToken lifetime) for every document, including the
   one that carries a temporary token.
8. **AcquireTemporaryToken targets** that are not granted are left out of the answer, as 2.8.7 does for a
   renewal the server does not offer; renewal itself (a temporary token as authentication) is refused 403.
9. **The application server must hold a credential.** `requestor_id` is printed in Google's guide and the
   temporary token passes through the handset, so neither shows that the caller is a server. With no
   caller registered GetPhoneNumber is 403 for everyone and the gateway's redeem call is the only route.
10. **Under the `prod` profile the JVM refuses** the random SIM-change source, a lab subscriber table and the
    former `/ts43` shape (a `-D` flag does not pass the static preflight); preflight PRO-40 refuses the
    former shape (properties file or environment), a session cookie without `Secure`, and missing home
    networks.

Still not conformant, and why: R-10 (RCC.14 semantics of `vers`), R-18 and R-47 (access tokens validated
but not exercised end to end; needs work package G), R-44 (deviation by invariant), R-48 (owner decision),
R-49 (needs an operator interface that answers "which MSISDN belongs to this IMSI").

Not proven by any of this: a real handset; RCC.14 conformance; EAP-AKA over SWx through the new resource;
`sas.ecs.ts43.path` other than `/ts43` on the packaged binary (the routing is unit-tested); more than one
sas-ecs instance (AuthTokens and EAP sessions are per instance — sticky routing, or one more EAP-AKA).

Optional clauses not planned (no status): 2.6 network-requested configuration (`notif_token`, `notif_action`,
`RegisterNotifStatus` of 2.9.5); 2.8.2 OAuth 2.0 / OpenID Connect authentication (needed only for devices
without SIM access; without it, Table 7's 511 branch is never used and a request with neither `EAP_ID` nor a
token gets 511 with no alternative); 2.8.7 temporary token renewal (an AcquireTemporaryToken authenticated by
a temporary token must be rejected); 13.2 VerifyPhoneNumber (6.4.8, 6.5.10 Table 51, 6.6.8); section 14.

---

## 3. EAP-AKA (RFC 4187) conformance

Android uses **EAP-AKA, not EAP-AKA'**: TS.43 v13.0 references only RFC 4187 (reference [18]); the Google
guide defines EAP-AKA by RFC 4187 and shows a permanent identity with the leading `0` (RFC 4187 §4.1.1.6),
whereas EAP-AKA' identities start with `6` (RFC 5448 §3, lines 288-293 of the local copy).

### 3.1 Defects

| ID | Item | RFC | What the RFC says | Code | Verdict | Fix |
|---|---|---|---|---|---|---|
| E-01 | Attribute length units | 4187 §8.1 | Length is in multiples of 4 octets and includes Type and Length; maximum 1024 octets. | `ENT/entitlement/eap/EapAkaAttributes.java:170` reads it as value octets, `:198` writes `value.length`; the javadoc at `:30` asserts the opposite of the RFC. | confirmed defect | Length = (2 + value) / 4; reject a length of 0 or one that runs past the packet. |
| E-02 | Subtype / Reserved | 4187 §8.1, §11 | After Type comes a 1-octet Subtype and 2 reserved octets; Challenge 1, Authentication-Reject 2, Synchronization-Failure 4, Identity 5, Notification 12, Reauthentication 13, Client-Error 14. | `EapAkaServer.java:202-203` puts attributes directly after Type; `:231` parses them from there. | confirmed defect | Model the EAP-AKA header; dispatch on Subtype. |
| E-03 | Reserved octets in AT_RAND, AT_AUTN, AT_MAC | 4187 §10.6, §10.7, §10.15 | Two zero reserved octets precede the 16-octet value (Length = 5). | `EapAkaServer.java:194-195` (raw 16 octets), `:242-244` (MAC value must be 16). | confirmed defect | Per-attribute encoders/decoders. |
| E-04 | AT_RES bit length | 4187 §10.8 | Value starts with a 2-octet RES length in bits (32–128), then RES, zero-padded. | `EapAkaServer.java:280-288` compares the whole value with XRES. | confirmed defect | Decode the bit length; compare exactly that many bits in constant time. |
| E-05 | AT_AUTS is 14 octets | 4187 §10.9 | AUTS is 112 bits, Length = 4, no reserved octets. | `EapAkaServer.java:263` requires 16; `ADP/ras/swxverifier/CorsacSwxVerifierBackend.java:405` requires 16. | confirmed defect — **closed 2026-12-09** on both sides (§3.5) | 14 octets on both sides. |
| E-06 | AT_KDF is 2 octets | 5448 §3.2 | Length = 1, 2-octet KDF value. | `EapAkaServer.java:199-200` (`new byte[] {1}`). | confirmed defect (AKA' only) | Fix, or remove AKA' from `/ts43` (recommended, §3.3). |
| E-07 | AT_KDF_INPUT format and content | 5448 §3.1 | 2-octet actual network name length, then the name, padded. | `EapAkaServer.java:197-198` writes the raw bytes; `EntitlementSbb.java:143` passes an empty name. | confirmed defect (AKA' only), **new** | As E-06. |
| E-08 | Fabricated attribute table | 4187 §11 | 6 AT_PADDING, 7 AT_NONCE_MT, 10 AT_PERMANENT_ID_REQ, 12 AT_NOTIFICATION, 13 AT_ANY_ID_REQ, 17 AT_FULLAUTH_ID_REQ, 19 AT_COUNTER, 20 AT_COUNTER_TOO_SMALL, 21 AT_NONCE_S, 129 AT_IV, 130 AT_ENCR_DATA, 132–135. | `EapAkaAttributes.java:60-69` invents names for 5–9, 16, 20, 21; `:47` denies AT_ENCR_DATA(130); `EapAkaServer.java:73` invents a client error code 27 (§10.20 reserves only 0). | confirmed defect | Replace with the §11 table; add 23, 24 (RFC 5448) only if AKA' stays. |
| E-09 | Challenge without AT_MAC | 4187 §9.3 | AT_RAND, AT_AUTN and AT_MAC must be present in the Challenge. | `EapAkaServer.java:187` (javadoc), `:193-201`. | confirmed defect | Derive keys when the challenge is built; append AT_MAC. |
| E-10 | AT_MAC coverage | 4187 §10.15 | HMAC-SHA1-128 over the whole EAP packet (EAP header, Subtype, all attributes) with the MAC value zeroed. | `EapAkaAttributes.java:103-115` covers attributes only, with 1-octet value lengths. | confirmed defect, **new** | Compute over the encoded packet. |
| E-11 | Resync keeps the old keys | 4187 §3 Figure 4, §7 | A new challenge uses a new vector, so MK changes with CK/IK. | `EapAkaServer.java:306-319` replaces XRES/RAND/AUTN but not CK/IK. | confirmed defect — **closed**, confirmed 2026-12-09 by the independent peer (§3.5) | `beginResync` takes the whole new vector. |
| E-12 | Resync reuses Identifier 1 | RFC 3748 (not in the literature folder) | A new request needs a new Identifier. | `EntitlementSbb.java:151`, `:223`. | confirmed defect — **closed 2026-12-09** (§3.5) | Increment per request. |
| E-13 | REST layer drops the resync challenge | — | — | `Ts43Resource.java:92-93` has no challenge field; `:137-141` returns none. | confirmed defect — **closed 2026-12-09 on the TS.43 wire** (§2.6); the former `/ts43/respond` shape keeps it | Answer with the relay media type and the new packet (R-19). |
| E-14 | Synchronization-Failure carries no AT_MAC | 4187 §9.6 | The message has AT_AUTS and must not carry AT_MAC. | `EapAkaServer.java:237-240` refuses any response without AT_MAC before it looks for AT_AUTS (`:261`). | confirmed defect, **new** — **closed**, confirmed 2026-12-09 by the independent peer (§3.5) | Dispatch on Subtype 4 first. |
| E-15 | Resync wipes its own session | — | — | `EntitlementSbb.java:180-181` returns `resync(…)`, which stores the server again (`:224-226`); the `finally` at `:198-201` then wipes it. Found by reading, not executed. | confirmed defect, **new** — **closed 2026-12-09** (§3.5) | Wipe only on terminal outcomes. |
| E-16 | Resync RAND | 3GPP TS 29.002 (not in the literature folder) | Resynchronisation info is the RAND of the failed challenge plus AUTS. | `EntitlementSbb.java:215` takes the first 8 octets of AUTS as RAND. | confirmed defect, **new** — **closed 2026-12-09** (§3.5) | Keep the challenge RAND (16 octets) in the session. |
| E-17 | MK identity | 4187 §7 | Identity is the last AT_IDENTITY, else the EAP-Response/Identity string, as-is. | `EntitlementSbb.java:142`, `:327-329`: bare IMSI. | confirmed defect | Use the `EAP_ID` string unchanged (the peer does the same). |
| E-18 | FIPS 186-2 function G | 4187 §7, Appendix A | G is the SHA-1 compression with `t` as the chaining value and XVAL zero-padded to one block; the padding differs from SHA-1. | `EapAkaKeys.java:223-237` hashes `t ‖ XVAL` with SHA-1 padding and a length field. | confirmed defect, **new**, blocks every real handset | Block = XVAL ‖ 44 zero octets, chaining value `t`. Checked by computation: the FIPS construction reproduces the published 40-octet example for XKEY `bd029bbe 7f51960b cf9edb2b 61f06f0f eb5a38b6`; the repository construction does not. |
| E-19 | Unknown and duplicate attributes | 4187 §8.1, §6.3.2 | Unknown non-skippable (0–127) or duplicate attributes are an error; unknown skippable (128–255) are ignored. | No check; `EapAkaAttributes.java:209-215` keeps the first of a kind. | confirmed defect, **new** | Enforce. |
| E-20 | Error signalling | 4187 §6.3.2, §6.3.3, §10.19 | On a bad response the server sends AKA-Notification (code 16384 before authentication); EAP-Failure only after Client-Error, Authentication-Reject or a failure notification. | `EapAkaServer.java:63-70` knows only `FAILURE`. | confirmed defect | Notification builder; how it maps to HTTP is RCC.14 (§6 item 1). |
| E-21 | Authentication-Reject, Client-Error | 4187 §9.5, §9.9, §10.20 | Peer messages without AT_MAC; the server ends with EAP-Failure. | Both end as "AT_MAC missing" (`EapAkaServer.java:238-240`). | confirmed defect | Recognise Subtypes 2 and 14; count them (bad AUTN is an alarm, see E-22). |
| E-22 | MAP SAI vector has a fabricated AUTN | — (AKA) | The SIM verifies AUTN. | `ADP/ras/mapverifier/Jss7MapVerifierBackend.java:403-406` discards the quintuplet's AUTN and builds one from RAND and a fixed AMF. | confirmed defect, **new**, blocks every real SIM on the MAP path — **closed 2026-12-09** (§3.5) | Use the AUTN of the quintuplet; fail closed if absent. |
| E-23 | RES length floor | 4187 §10.8 | RES is 32–128 bits. | `EapAkaServer.java:154` and `Jss7MapVerifierBackend.java:397` refuse fewer than 8 octets. | deviation (minor) | Accept 4–16 octets for quintuplets. |
| E-24 | Lab card ships in the runtime jar | — | — | `ENT/entitlement/lab/LabSimAkaCard.java:51` is under `src/main`; its own javadoc (`:26`) says it lives in `src/test`. | confirmed defect (hygiene) — **partly closed 2026-12-09**: the card is a USIM model now, but still in the runtime jar (§3.5) | Move to test scope. |

Not defects: EAP header codec (`EapPacket.java:133-162`, `:196-208`); `MK = SHA1(Identity‖IK‖CK)`
(`EapAkaKeys.java:100-104`); key partition order (`:114-118`); HMAC-SHA1 truncated to 16 octets
(`:135-149`); the PRF loop apart from G (`:174-214`); EAP-AKA' `PRF'` and key partition
(`EapAkaPrimeKeys.java:155-224`, matches RFC 5448 §3.3). `EapAkaPrimeKeys.derivePrime` is numerically
right but mis-documented: its 6-octet input is `SQN xor AK`, the first six octets of AUTN, not "AK only"
(`:31-34`); with that input RFC 9048 Appendix D case 1 reproduces (computed), so cases 1 and 2 can become
known-answer tests too.

### 3.2 Features

| Feature | RFC 4187 | Needed for Android? | Today | Recommendation |
|---|---|---|---|---|
| Permanent identity `0<IMSI>@realm` | §4.1.1.6 | Yes | absent (R-06) | Accept only this form. |
| AKA-Identity round (AT_ANY_ID_REQ, AT_FULLAUTH_ID_REQ, AT_PERMANENT_ID_REQ, AT_IDENTITY) | §4.1.4, §9.1–9.2, §10.2–10.5 | No, when `EAP_ID` is a usable permanent identity | absent | Do not start it; refuse an unusable `EAP_ID` at HTTP level. Deviation from §4.1.4 to document. |
| Pseudonyms, fast re-authentication (AT_NEXT_PSEUDONYM, AT_NEXT_REAUTH_ID, AT_IV, AT_ENCR_DATA, AT_COUNTER, AT_NONCE_S) | §4.1.1.7–4.1.1.10, §5, §10.10–10.12, §10.16–10.18 | No — the server offers them only if it supports them (§9.3) | absent | Never send them; TS.43 fast authentication (R-32) replaces EAP fast re-authentication. |
| AT_CHECKCODE | §10.13 | No — optional; mandatory only when the Identity round is extended | absent | Accept and verify an empty checkcode if the peer sends one; never send. |
| AT_RESULT_IND | §6.2, §10.14 | No — optional, server's choice | absent | Never send. |
| Notifications | §6, §9.10–9.11, §10.19 | Yes for failure signalling (E-20) | absent | Implement codes 0 and 16384. |
| Synchronization failure | §9.6, §10.9 | Yes | broken (E-05, E-11, E-14, E-15, E-16) | Fix; keep the one-resync cap (`EapAkaServer.java:75`). |
| Authentication reject, client error | §9.5, §9.9 | Yes | E-21 | Fix. |
| Limiting AuC traffic | §12.3 | Yes | none — each GET fetches a vector | Per-IMSI and per-address limits before any vector fetch; R-31 and R-32 reduce the load. |

### 3.3 EAP-AKA' (RFC 5448 / RFC 9048)

Differences from EAP-AKA: method type 50; AT_KDF_INPUT and AT_KDF in the challenge; keys from `PRF'`
(HMAC-SHA-256) over `IK'‖CK'`; 32-octet K_aut and HMAC-SHA-256-128 for AT_MAC; CK'/IK' bound to the access
network name; AMF separation bit; identities start with `6`; AT_BIDDING in EAP-AKA challenges of a server that
also supports AKA' (RFC 5448 §4). None of this is required by TS.43 v13.0 or by the Google guide.
Recommendation: `/ts43` offers EAP-AKA only; refuse vectors whose scheme is AKA' on this path; leave the
AKA' key code in place, covered by its known-answer tests. The token redeemer already accepts only EAP-AKA
(`ENT/entitlement/OperatorTokenRedemption.java:127`). RFC 9048's changes to RFC 5448 were not analysed.

### 3.4 Test vectors

| Published | Covers |
|---|---|
| RFC 9048 Appendix D, cases 1–4 (in the literature folder) | CK'/IK', K_encr, K_aut, K_re, MSK, EMSK for EAP-AKA' — already used by `EapAkaPrimeKeysTest`. |
| FIPS 186-2 with Change Notice 1, PRF example (not in the literature folder) | The PRF of RFC 4187 Appendix A (E-18). |
| 3GPP TS 35.207 / TS 35.208 Milenage test sets (not in the literature folder) | f1–f5: RAND, AUTN, RES, CK, IK, AUTS from K and OPc — for the USIM model of the reference peer and for a lab HLR with real AUTN. |
| RFC 4187 | Publishes none (Appendix A is the algorithm only). |

Needs computed vectors: a full EAP-AKA exchange at packet level (challenge with AT_MAC, response with AT_RES
and AT_MAC, synchronization failure). Produce them with a second, independent implementation and commit the
packets as fixtures; the present lab card shares the server's codec and key code and therefore proves nothing
(`ENT/entitlement/lab/LabSimAkaCard.java:98`, `:119`, `:128`).
*(2026-12-09: superseded by §3.5 — the independent peer exists and drives the product server; the lab card
is a USIM model.)*

### 3.5 Status 2026-12-09 — real AKA end to end in the lab

What was joined: the RFC 4187 server (WP A), the independent reference peer and Milenage (WP B), the
simulators' Milenage vectors, the operator adapter (WP F, AKA part) and the resync path of `EntitlementSbb`.
Line numbers in §3.1 are those of 2026-12-07 and no longer match.

| ID | Status | What changed, and what shows it |
|---|---|---|
| E-05 | closed | Server side was closed by WP A. Adapter: MAP `Re-synchronisationInfo` and SWx `SIP-Authorization` take a 14-octet AUTS, anything else is refused before a request leaves (`Jss7MapVerifierBackend.resync`, `CorsacSwxVerifierBackend.resyncAuthorization`, `InMemoryAuthVectorBackend`). Tests: `Jss7MapVerifierVectorPathTest`, `CorsacSwxVectorFormatTest`. |
| E-11 | closed (WP A), confirmed | `ProductServerOracleTest.synchronizationFailureThenResync`: after `AkaAuthCentre.resynchronise` the second Challenge verifies under the K_aut of the new vector, computed by the reference key code. |
| E-12 | closed | `EntitlementSbb.resync` builds the next Challenge with `server.nextIdentifier()`. Test: `EntitlementSbbAkaTest.resyncAsksWithTheChallengeRandAndAutsAndTheSessionGoesOn`. |
| E-13 | **closed on the TS.43 wire** (same day, later — §2.6) | Was: `Ts43Resource.RespondResponse` has no challenge field, and `EcsBootstrap.submitTs43` answers a second `RESPOND` on the same `reqId` from the recorded answer, so the answer to the second Challenge is never processed. On the TS.43 resource every HTTP request is its own exchange and the EAP state hangs on the session cookie: the new Challenge goes out as a relay body under the same cookie and its answer is processed (`EntitlementWireTest.aSynchronizationFailureIsAnsweredWithANewChallengeInTheSameSession`; `scripts/ts43-conformance.sh`, "Synchronization failure"). The former `/ts43/challenge` + `/ts43/respond` shape is unchanged and still cannot finish a resync; it is a lab switch now. |
| E-14 | closed (WP A), confirmed | The reference peer's Synchronization-Failure (AT_AUTS, no AT_MAC) is accepted by the product server (same oracle test). |
| E-15 | closed | `EntitlementSbb.respond` wipes the server on terminal outcomes only; after a resync the stored session is the live one. Same SBB test: the answer to the second Challenge is verified. |
| E-16 | closed | The SBB asks the vector source with `server.challengeRand()` (16 octets) and `server.auts()`; the adapter sends RAND + AUTS (TS 29.002 clause 17.7.1 `Re-synchronisationInfo`) and RAND‖AUTS, 30 octets (TS 29.273 table 8.1.2.1.1/3). |
| E-17 | closed for what `/ts43` carries today | `EntitlementSbb.PeerIdentity`: the string the peer sent enters the master key as-is; `0<IMSI>[@realm]` yields the IMSI the operator is asked about. The `EAP_ID` parameter itself is WP C (R-06). Smoke check (a3) runs it with an NAI on both sides. |
| E-22 | closed | `Jss7MapVerifierBackend.toAuthVector` returns the AUTN of the quintuplet (jSS7 `AuthenticationQuintuplet.getAutn()`), refuses a quintuplet without a 16-octet AUTN, and the fixed AMF is gone. Wire evidence: in the capture of `scripts/ecs-map-smoke.sh` every MAP SAI answer and the EAP-Request/AKA-Challenge that follows it carry the same RAND and AUTN (five pairs, AMF `8000`). |
| E-23 | closed in the adapter | XRES of 4 to 16 octets is accepted on MAP and SWx (TS 29.002 clause 17.7.1, TS 33.102 clause 6.3.7). |
| E-24 | partly | `LabSimAkaCard` is a USIM model (K, OPc, SQN; Milenage; AUTN and sequence-number checks; AUTS) and a peer that never answers a Challenge it could not authenticate. It is **still under `src/main`**, now together with `lab/Milenage` — the lab scripts run it from `target/classes`. Moving both out of the runtime jar remains open. |

Also closed here, because only the old card needed them: `EapAkaAttributes.serialize` no longer pads a raw
value (it refuses one that does not fill whole 4-octet units, RFC 4187 §8.1), and `EapAkaServer` discards
a Response when it has not built a Challenge for the vector in use (RFC 3748 §4.1).

One disagreement between the reference peer and the product server, decided from the RFC: after a
Challenge response with an invalid AT_MAC the server sends AKA-Notification 16384 (§6.3.2 requires a
failure notification; code 0 is only for after a *successful* round, §6.1; 16384 is "used before
authentication", §10.19). The reference peer answered it with Client-Error because it had already sent its
response. The **peer** was wrong and was changed; the server was not.

Still not proven: a real handset; the `/ts43` wire format of TS.43; EAP-AKA over SWx end to end (the format
is unit-tested, the Diameter test app was not driven through `/ts43`); and the IMSI → MSISDN discovery
source (R-49), which was not built — it needs an operator interface that answers "which MSISDN belongs to
this IMSI" (Sh UDR or an HSS/BSS query), a `SubscriberBinding` backend for it, and the owner decision of §6
item 13.

Documents opened for this work that are not in the literature folder (fetched from 3gpp.org and
rfc-editor.org, not committed): 3GPP TS 29.002 V18.0.0, TS 29.273 V18.6.0, TS 33.102 V18.0.0, RFC 3748.
That settles §6 item 8 (the jSS7 quintuplet exposes AUTN) and the TS 29.002 / TS 29.273 part of item 7.

---

## 4. Token path after the ECS

| Topic | TS.43 / ASAC.01 | Google / CAMARA | Today | Gap |
|---|---|---|---|---|
| Format | "Any string value" (6.5.7 Table 48). ASAC.01 `ASAC_RQ4.1` (signed JWT) is about the ap2015 OperatorToken, not the temporary token. | Opaque to Google; < 4 kB. | ES256 JWS nested in an ECDH-ES / A256GCM JWE with `iss, aud, sub, phone_number, eap_method, iat, exp, jti` (`OperatorToken.java:40-42`), encrypted to the ECS itself. | Add operation targets and AppID (R-40); assert the size (R-43). |
| Lifetime | Expiry mandatory, no maximum (6.5.7). | ≤ 5 minutes. | 300 s ceiling (`EntitlementConfig.java:27`). | None. |
| Single use | Not stated for the temporary token (stated for the App token, 14.2.1). | Required. | Ledger on `jti` (`OperatorTokenRedemption.java:137`). | One consumer only (below). |
| Issued by | AcquireTemporaryToken, after authentication. | Same. | Directly at the end of the EAP exchange (`EntitlementSbb.java:193-197`). | R-38, R-39. |
| CAMARA route | Outside TS.43. | JWT bearer grant, `sub = operatortoken:<token>`, scope inside the assertion, `resource` form parameter, `aud` in the token response ("CAMARA Step 3"); then `GET /device-phone-number`. | Grant implemented: `API/oauth/TokenResource.java:242-267`; subject resolved at `:282-304` → `API/oauth/OperatorTokenAnchor.java:62-100` → ECS redeem. `/device-phone-number` exists (`API/camara/CamaraNumberVerificationResource.java:54-55`). | `resource` is not read (`TokenResource.java:101-110`); no `aud` in the response (`:345-359`); client keys are static, while Google rotates keys behind a JWKS URL; the access token must be single-use and ≤ 5 minutes. |
| Vanilla route | 13.1.2 Figure 61; 2.8.3. | JWT bearer with `sub = temptoken:<token>` or client credentials, then GetPhoneNumber with `temporary_token` + `access_token` ("Vanilla TS.43 Step 3 / Step 4"). | `temptoken:` is refused (`TokenResource.java:303`); no GetPhoneNumber (R-45). | Whole route. The Auth Server must only validate the token here; the ECS consumes it at GetPhoneNumber. |
| Production | — | — | The gateway reaches the ECS over the exposure API, which the ECS prod profile switches off (`application-prod.properties:57`; migration step M4 open, AGENTS §0). | Redemption does not work in prod until the hop is authenticated. |

Recommendation: ship the CAMARA route first (Google lists it as the recommended CAMARA integration and the
gateway already has the grant and the API), and treat GetPhoneNumber as the TS.43 Annex A.11 item it is.

Aggregator pieces of the CAMARA guide — the `/openid4vp/credentials` endpoint, the
`credential_authorization_jwt` with its `x5c` chain, validation of the SD-JWT (Issuer JWT + Binding JWT),
decryption of the `encrypted_credential` JWE (ECDH-ES + A128GCM) with a per-request ephemeral key, the
`vp_token:` subject from the application (guide §4 steps 1–3, §5.1, §5.2, Appendix B) — sit entirely between
the application, Android and the **Aggregator**. An operator-side deployment (ECS + Auth Server) needs none
of them: the operator sees only `operatortoken:<temporary token>` from an aggregator it has registered
(guide §5.3). They become necessary only if Restlink also acts as the Aggregator; that also requires being
whitelisted by Google per operator (guide Appendix B.1). None of it exists in the repository.

---

## 5. Work packages

| WP | Content | Owns (disjoint) | Depends on | Size |
|---|---|---|---|---|
| A | RFC 4187 codec and server state machine: E-01…E-05, E-08…E-11, E-14, E-17…E-21, E-23; AKA' off on this path (E-06, E-07) | `sas-entitlement/src/main/java/et/restlink/sas/entitlement/eap/**`, `sas-entitlement/src/test/java/et/restlink/sas/entitlement/eap/*.java` | — | L |
| B | Reference peer and vectors: Milenage, independent peer, packet fixtures; lab card out of the runtime jar (E-24); HLR and Diameter simulators issue Milenage vectors with a real AUTN | `sas-entitlement/src/main/java/et/restlink/sas/entitlement/lab/**`, new `sas-entitlement/src/test/java/et/restlink/sas/entitlement/eap/ref/**`, `sas-jss7-testapp/**`, `sas-diameter-testapp/**`, `scripts/ts43-lab-demo.sh` | — (end-to-end run needs A) | M |
| F | Operator adapter: real AUTN from SAI (E-22), resync info RAND + 14-octet AUTS on MAP and SWx (E-05, E-16), early failure on a MAP error, IMSI → MSISDN discovery source (R-49) | `sas-operator-adapter/**` | — | M |
| D | Tokens: AuthToken store (R-32), temporary token with targets and AppID (R-40, R-43), one consumer | `ENT/entitlement/*.java` (not `eap/`, not `lab/`), `sas-token/**`, `sas-ecs-host/src/main/java/et/restlink/sas/persist/**`, `sas-ecs-host/src/main/resources/db/migration/**` | — | M |
| C | TS.43 HTTP surface: R-01…R-31, R-33…R-39, R-44…R-46, R-48 | `ENT/api/**`, `ENT/events/**`, `ENT/model/**`, new `ENT/ts43/**` | A (packet API), D | L |
| E | ECS orchestration: identity from `EAP_ID`, challenge MAC, resync (E-12, E-15, E-16), no claimed number, operation dispatch, limits before the vector fetch | `sas-ecs-host/src/main/java/et/restlink/sas/sbbs/EntitlementSbb.java`, `…/coordinator/**`, `…/bootstrap/EcsBootstrap.java`, `sas-ecs-host/src/main/resources/application*.properties`, `sas-ecs-host/src/test/**` | A, C, D, F | M |
| G | Gateway: `resource` / `aud`, key rotation by JWKS URL, single-use short access token, `temptoken:` (vanilla), authenticated exposure hop (M4) | `sas-api/**`, `sas-host/**`, `sas-subscriber-exposure/**`, `sas-subscriber-api/**` (in progress in another task) | D for the vanilla route | M |
| H | Gates, scripts, documents: H25 class prefixes (`harness/gates.yaml:658-660`), prod preflight for the new surface, `scripts/ts43-conformance.sh`, AGENTS open items, `sas-two-binary-architecture.md` §9, this matrix | `harness/**`, `scripts/ts43-conformance.sh`, `docs/**` | all | S |

Order: A, B, F and D in parallel → C → E → G → H.

What code cannot solve:

- **Google**: a Technical Account Manager contact; the Firebase PNV carrier test app (guide ACTION 2–3);
  the production configuration with the operator's Android Canonical Carrier ID (ACTION 4–7); the Issue
  Tracker ticket that puts the ECS URL into Android Telephony's configuration (ACTION 9); for a
  meta-aggregator, a written statement of consent from the operator's leadership. Until ACTION 9 is done no
  stock Android phone will ever call the ECS. The guide also asks for 99.99 % uptime.
- **Operator**: vector-grade AuC access in writing (D6 Shape S, triggers R1–R3 in
  `entitlement-core-nw-plan-2.md` §2.1.2); SS7 GT/PC or Diameter identity for the ECS (D2/D5); a live
  IMSI → MSISDN source; test SIMs with known K/OPc for the lab.
- **Infrastructure**: public DNS names and publicly trusted TLS certificates for the ECS and the Auth Server,
  reachable over both cellular and Wi-Fi.
- **Keys and registrations**: Google's JWKS endpoint and the agreed client ids (`firebase`, `google-pnv`,
  `fpnv-carrier-tester-app`); as Aggregator, the signing key and root certificate fingerprint that the operator
  forwards to Google.
- **Proof**: a Play-certified handset with an operator SIM. Laboratory tests can show RFC and TS.43
  conformance, not interoperability.
- **Documents**: GSMA RCC.14 (§6 item 1).

---

## 6. Could not verify

1. **GSMA RCC.14 is not in the literature folder.** TS.43 2.8.1 keeps "the EAP payload specification along
   with the GET and POST headers and parameters" of RCC.14, and the Google guide points to RCC.14 Annex C
   (`EAP_ID` format) and C.2 (relay packet). Not verified: exact NAI realm, `vers` / `VERS` semantics, the base
   TOKEN definition, cookie rules, how an EAP failure or notification is returned over HTTP, transport
   security.
2. **Two-level clause numbers** (2.1–2.10, 6.1–6.5, 13.1–13.3, 14.1–14.2) are reconstructed, not printed in
   the extracted text.
3. **TLS**: no requirement found in the v13.0 text ("TLS" and "HTTPS" occur only in the abbreviation list).
4. **Temporary token limits** (5 minutes, single use, 4 kB) are in the Google guide only; not found in v13.0.
5. `sub = operatortoken:` / `temptoken:` are not TS.43 terms (CAMARA and Google only).
6. **What Android's client really implements** (EAP-AKA only, no Identity round, behaviour on notifications):
   the AOSP source is not in the repository. The statement "EAP-AKA, not AKA'" rests on TS.43 reference [18]
   and the Google guide.
7. **FIPS 186-2 example vector** (E-18): quoted from memory, then reproduced by an independent computation;
   the NIST document is not in the literature folder. RFC 3748, 3GPP TS 29.002, TS 29.273 and TS 35.206–208
   are not there either (E-12, E-16, the SWx resync format, Milenage).
8. Whether the jSS7 quintuplet object exposes the AUTN (E-22) — the library was not opened.
9. E-15 was found by reading the code; no test was run (no Maven by instruction).
10. Differences TS.43 v12.0 → v13.0: the clause numbers the Google guide cites (2.8.1, 2.8.6, 6.4.6, 6.4.7,
    6.5.1, 6.6.6, 6.6.7) exist in v13.0 with the same titles; the texts were not compared.
11. RFC 9048's changes to RFC 5448 (its Appendix A) were not analysed.
12. The answer for an AppID the server does not offer: not found in v13.0 text. *(2026-12-09: answered
    400 — §2.6 decision 2.)*
13. R-44 conflicts with a repository invariant (MSISDN never returned to the device). TS.43 13.1.1 returns
    it to the device; Annex A.11 marks GetPhoneNumber M. Owner decision. *(2026-12-09: implemented as the
    405 of 13.1.1 step 3; the row is a DEVIATION until the owner decides otherwise.)*

Where the Google guide and TS.43 disagree (or the guide disagrees with itself) — the proposed handling of
every line is what the code does since 2026-12-09 (a, b, c, e, f, h: `scripts/ts43-conformance.sh`; d, g:
unit tests; i: the gateway already issues single-use tokens; j: not applicable; k: 405 on the device
channel, 403 for an application server):

| # | Google guide | TS.43 v13.0 | Proposed handling |
|---|---|---|---|
| a | Challenge example shows a header `cookies: $COOKIE`. | `Set-Cookie` (2.8.1 Figure 2). | Send `Set-Cookie`. |
| b | Field list says `eap_id`; its own example says `EAP_ID`. | `EAP_ID`. | Accept both spellings. |
| c | Auth-token example: `<wap-provisioningdoc version="1">`. | `version="1.1"` (2.9.3 Table 10; also the guide's AcquireTemporaryToken example). | Send `1.1`; confirm with the test app. |
| d | `app_name` is `google-ogi` in the summary table, `Google-OGI` in the examples, and "an MD5 hashed value" in the text. | Free string (2.3). | Compare case-insensitively; do not depend on it. |
| e | Round 1 sends only the relay Accept value. | Figure 2 shows both values on the GET. | Accept either. |
| f | GetPhoneNumber is a POST with a JSON body and a JSON answer. | 6.4.7.2 shows a GET; POST and JSON are allowed by 2.4 and 2.9.4. | Support both. |
| g | `access_token` is part of the vanilla flow. | Optional (13.1.2 step 5, 6.4.7.2). | Require it when the caller is configured for it. |
| h | AcquireTemporaryToken carries `IMSI`. | The 6.4.6 example has no IMSI (and uses ap2009 with ODSA targets). | Accept; check against the token. |
| i | OAuth access token: single use, 5 minutes. | — ; the CAMARA guide shows 1 hour (§5.3 diagram, `expires_in` 3599). | Follow Google for Google's client ids. |
| j | — | POST not supported: 405 in 2.4, 501 in 2.10 Table 13. | Not applicable, POST is supported. |
| k | — | Annex A.11 cites 13.2.1 for GetSubscriberInfo; the text is 13.3.1. Device GetPhoneNumber refusal is 405 in 13.1.1, 403 in 13.1.2. | Follow the body text. |
