# Lesson Learned — Silent Auth SAS Flow, EAP-AKA, UE SDK, CAMARA

Date: 2026-08-21 · Scope: `sas/` (Restlink SAS, micro-jainslee) · Source: code review + design docs

---

> **Update 2026-10-01 — architecture split by layer** (`docs/design/sas-layered-architecture.md`).
> Q1–Q4 below have been rewritten for the two current binaries; the old version (SAS verifies SWx
> itself, CAMARA decrypts the operator token itself) is no longer correct.

## Q1. Authentication flow through the SAS (end-to-end)

Two binaries, split by **layer**: **sas-camara** (CAMARA API gateway: OAuth, CAMARA APIs,
scoring) does not touch the core; **sas-ecs** (entitlement server) is the only place that speaks MAP/Diameter.
The gateway asks for every subscriber fact through the **subscriber exposure API** (REST, in the style of 3GPP
TS 29.522/29.122).

**Path A — IP-match (cellular data, happy path):**

```
User opens the app
  → Bank App (4G/5G) → Bank Backend: login
  → Bank Backend → sas-camara: Authorization Code + PKCE (NV) or POST /verify
  → sas-camara VerifySbb (FSM, via exposure-ra = HTTP client):
       RESOLVING: POST /ue-id/retrieve  {IP, port, ts}        → sas-ecs: Gx/RADIUS/CGNAT → GPSI
       VERIFYING: POST /monitoring-event/…  ∥  POST /sim-change/retrieve
                   → sas-ecs: SendIMSI + MAP PSI (or S6a + Sh) · SIM-change source
       SCORING:   assurance = w1·ipFresh + w2·reachable + w3·notSimSwapped + w4·locationPlausible
                  (locationPlausible = home PLMN + location age ≤ threshold — decided at the gateway)
  → sas-camara → Bank Backend: {devicePhoneNumberVerified: true/false}
```

Code: `VerifyResource` → `SasBootstrap.submit` → `VerifySbb.drive` → `ExposureAdapters` →
`VerificationFsm.decide`. ECS side: `SubscriberExposureResource` → `EcsBootstrap` →
`SubscriberSbb` → the RAs of `sas-operator-adapter`.

**Path B — TS.43 / EAP-AKA (Wi-Fi):** the UE runs EAP-AKA with **sas-ecs** (`/ts43`, vector via
MAP SAI or SWx MAR, number confirmed via SendIMSI) → receives an **operator token** (JWE encrypted for
the ECS itself) → app → bank → sas-camara (`login_hint=operatortoken:` in CIBA, or `sub=` in
JWT-bearer) → sas-camara passes the token unchanged to the ECS's `POST /operator-token/redeem` →
the ECS decrypts, checks and consumes it **exactly once** (ledger `ecs_operator_token_jti`) → returns
a *subscriber verification result*. Wi-Fi without a redeemed token → `FALLBACK WIFI_NOT_READY`.

---

## Q2. Where EAP-AKA lives

In **sas-ecs**, endpoint `POST /ts43` (decision D6, Shape S): Restlink is the EAP server
under an AuC access agreement with the operator. Code: `sas-entitlement` (`eap/`, `EapAkaServer`)
+ `EntitlementSbb` (sas-ecs-host) + the RAs `auth-vector` (MAP SAI or SWx MAR) and
`subscriber-binding` (SendIMSI) in `sas-operator-adapter`. **sas-camara does not know
TS.43** (gate H25 forbids it). P1 note: the EAP-AKA codec is not yet correct per RFC 4187 — the lab card uses the same
codec, so lab success cannot prove that a real device works.

---

## Q3. Does the UE need an SDK to authenticate

**Path A:** a thin SDK collects the tuple `IP + source port + timestamp` and sends it to **sas-ecs**
`/session-tuple` (since M3 it lives on the ECS — next to the resolver). The SDK declares the bearer (`accessTech`);
a Wi-Fi tuple is refused with `400 ACCESS_TECH_NOT_CELLULAR`.

**Path B:** a TS.43/EAP-AKA client on the UE side (usually the OS/stack or an entitlement SDK) to obtain the
operator token. The core authentication logic lives on the server, not in the SDK.

---

## Q4. Where the CAMARA APIs are called

CAMARA (NV v2.1.0, SIM Swap v2.1.0, OTP SMS v1.1.1, ICM OAuth) is the **northbound of
sas-camara**, called server-to-server by the Bank Backend: `sas-api` (`VerifyResource`,
`CamaraNumberVerificationResource`, `SimSwapResource`, `oauth/*`). There is no CAMARA endpoint
on sas-ecs. **Privacy:** CAMARA responses carry only booleans/dates; the IMSI never reaches the
gateway; the MSISDN never reaches the app; the internal evidence source (`evidenceSource`) goes only into the CDR.

---

## Summary

| Question | Answer |
|---|---|
| Flow | Bank → sas-camara (CAMARA/OAuth, scoring) → exposure API → sas-ecs → MAP/Diameter → core |
| Where is EAP-AKA | sas-ecs `/ts43` (EAP server), vectors via MAP SAI / SWx MAR |
| Does the UE need an SDK | Not for the core logic; a thin SDK for the tuple (path A) / a TS.43 client (path B) |
| Where is CAMARA called | sas-camara (`sas-api`); sas-ecs has no CAMARA |

## Sync 2026-12-09 — real end-to-end AKA in the lab (Milenage, AUTN from the HLR, independent peer)

- **When both sides share code, a "pass" proves nothing.** The old lab SIM card held no key, computed
  RES/CK/IK with `SHA-256("TS43-LAB-QUINTUPLET"|…)` exactly like the HLR simulator, and the MAP adapter rebuilt
  AUTN from RAND — so the demo was green while not a single real SIM could work (E-22). How to check:
  a second party written separately from the RFC (`eap/ref/**`: Milenage, AuC, USIM, peer) drives the product server at
  byte level (`ProductServerOracleTest`). 6/8 cases passed immediately — the codec is correct; the 2 red cases were bugs in the *reference
  peer*.
- **When two implementations disagree, open the RFC, fix the side that is actually wrong, and record the clause.** After a
  Challenge-response with a wrong AT_MAC, the server sends AKA-Notification 16384; the reference peer answered
  Client-Error because "the Challenge round is over". RFC 4187 §6.3.2 requires the server to report it with a notification,
  code 0 is only used after a *successful* Challenge round (§6.1), 16384 means "before authentication" (§10.19) ⇒
  the peer is wrong. Do not bend one side to match the other without a citation.
- **AUTN belongs to the AuC, never rebuild it.** Take `AuthenticationQuintuplet.getAutn()` as is;
  missing or not 16 octets ⇒ refuse. The evidence should be a pcap: the same RAND/AUTN in the MAP SAI
  ReturnResult and in the EAP-Request/AKA-Challenge (tshark `gsm_map.ms.autn` + base64-decoding the HTTP body).
- **Resync needs the right RAND + AUTS pair.** RAND is the one from the Challenge that was just rejected (`server.challengeRand()`),
  AUTS is 14 octets. MAP: `Re-synchronisationInfo { rand, auts }` (TS 29.002 §17.7.1); SWx:
  `SIP-Authorization = RAND‖AUTS`, 30 octets (TS 29.273 table 8.1.2.1.1/3). Check the sizes **before**
  sending: every query shifts the AuC's SQN once. The old version took the first 8 octets of AUTS as RAND.
- **`finally { wipe() }` also kills the session that was just continued.** After a resync the same `EapAkaServer`
  carries the new vector and has been stored again; wipe only on the final outcome (E-15). This kind of bug only shows when a
  test runs *two* hops in a row on the same session.
- **One bug can have two causes in two layers.** Resync still did not work over HTTP: `Ts43Resource`
  did not return the new Challenge (E-13) **and** `EcsBootstrap.submitTs43` replayed the recorded answer for
  the second `RESPOND` with the same `reqId`. Fixing one place is not enough — record both in the matrix.
- **A "temporary" relaxation must say whom it is for, so it is removed at the right time.** Three relaxations in the codec only existed
  because of the old lab card and its tests (zero-padding raw values itself; skipping the Identifier check when the server had not yet built a Challenge;
  the card answering the whole Challenge without being able to check the MAC). The card became a USIM model ⇒ all three removed, no other
  test depended on them.
- **A card that runs as one process per call has no SQN memory.** `LabSimCardMain` starts from
  `LABSIM_SQN` (default 0, accepts any SEQ within 2^28); anti-replay can only be checked with a live card across
  several Challenges (test `replayedVectorIsNotFresh`). The published TS 35.208 vectors have a very large SQN:
  a brand-new card will return Synchronization-Failure (Annex C.2.1) — set the card's SQN just before it.
- **Error messages must not repeat key values.** `HexFormat.parseHex` can put the input string
  into the message; wrap it and name only the variable (`LABSIM_K is not 32 hexadecimal digits`).
- **Citing a clause = having opened the document.** TS 29.002, TS 29.273, TS 33.102 and RFC 3748 are not
  in `docs/research/literature`; download them from 3gpp.org / rfc-editor.org into a temporary folder before writing
  clause numbers (old `.doc` files: `soffice --headless --convert-to txt:Text`).

## Sync 2026-12-08 — SIM Swap v2.2.0 (r4.3) and a runner for the official CAMARA test plan

- **"100 %" can only be checked when the scenario list is not written by us.** The runner
  (`scripts/camara-test-plan.sh` + `scripts/sdk-e2e/CamaraTestPlan.java`) reads the tags from the four official `.feature`
  files (NV r4.2, SimSwap r4.3; 56 tags) and returns an error code if any tag still has no
  implementation. NOT APPLICABLE is only accepted when the reason is a line of the scenario itself in
  the feature file — no self-made reasons. Result: 54 PASS, 0 FAIL, 2 NOT APPLICABLE (`C02.05`,
  service open to every number). The `camara-nv2-conformance.sh` suite (57 self-written checks) is still green but
  missed both bugs below.
- **The order of checks is part of the contract.** `/verify` checked `amr` before the body: a
  2-legged token + a malformed `phoneNumber` returned 403 instead of 400 (`phone_number_verify_C02.01`).
  Now: 401 → 403 scope → **400 body shape** → 403 amr / number bound to the token. A valid body with a
  2-legged token is still 403.
- **"No evidence" ≠ "known for certain never to have had a SIM".** The test plan requires
  `latestSimChange:null` for a number that never had a SIM; inferring that from missing evidence breaks the
  fail-closed rule. Three answers travel separately from the source to the wire: date / `simAssociated:false` /
  `NO_EVIDENCE`→404 (exposure contract v1.1.0). A half-way answer (a date with
  `simAssociated:false`, no date without an assertion) = no evidence.
- **When a port adds a default method, old adapters still run — and silently lose the new answer.**
  `SimSwapQueryPort.simChange()` has a default based on `lastSimChange()`; `HostSimSwapEvidence`
  did not override it, so a number with no SIM still came out 404 even though sas-ecs answered correctly. Unit tests on both ends were
  green; only the test plan on the packaged dist exposed it. Such a default must fail closed (it already did)
  and there must be a test on the real adapter.
- **Do not let the JSON binder coerce types for you.** `maxAge` typed `Integer` accepted `"12"` and `1.5`, while
  `"abc"` gave a 400 without a CAMARA body. Keep the raw JSON value, check the type yourself
  (`INVALID_ARGUMENT`) and only then check the range (`OUT_OF_RANGE`) — the test plan separates these two codes.
- **"SIM changed in the last N hours" is not "exactly N hours ago".** The lab subscriber table is anchored
  at sas-ecs boot time; seed exactly N hours and by the time the scenario runs it is already past N hours → `swapped:false`.
  The runner seeds N−1 hours.
- **Lab fixtures need a prod gate, including in environment-variable form.** `sas.ecs.lab.subscribers-json`
  is refused by preflight `PRO-39` in the profile file **and** as `SAS_ECS_LAB_SUBSCRIBERS_JSON` —
  Quarkus reads a property from env without any `${...}` in any file (the gap recorded in the
  2026-12-07 entry). Real transports never read the table; a malformed table does not boot.
- **A misconfigured history retention limit must not be read as "unlimited".**
  `sas.simswap.monitored-period-days` outside 1..999 → SIM Swap returns 500, it does not return history that the
  operator says must not be kept.
- **`mapping tenant=key`, not `key=tenant`** (`sas.tenants.api-keys`): written backwards, every
  request gets 401 "unknown X-Api-Key" — read the first error line before suspecting the code.
- Still open: the real per-operator SIM-change source (including the ability to answer "never had a SIM");
  README / AGENTS / `sas-layered-architecture.md` still state exposure contract "v1.0.0".

## Sync 2026-12-07 — identity comes from the access token, not from the caller's header

- **`/verify` and `/device-phone-number` (token validation on) take the subscriber from the number bound to the
  access token** (`phone_number`/`msisdn`) — exactly CAMARA NV: "the user's phone number
  associated to the access token". The event carries `Anchor.ACCESS_TOKEN` + `anchoredMsisdn`,
  with no tuple; `VerifySbb` **does not call** `/ue-id/retrieve` on the resource call, but the Verifier
  (monitoring ∥ SIM change) still runs on that number, fail-closed. The Resolver only runs when the **token is
  issued** (network-based `/authorize`, CIBA `ipport:`). Path A in Q1, which describes RESOLVING at
  `/verify`, is now only true for lab mode.
- **A header sent by the caller is never evidence of identity.** The tuple used to be read from the caller's
  `X-Sas-Src-Ip`/`X-Sas-Src-Port`: anyone with a valid token could send another subscriber's tuple
  to `/device-phone-number` and read that person's number (the same class of bug as `X-Sas-Amr`).
- **A default that matches the lab data hides bugs.** When the header was missing, the code filled in
  `10.20.30.40:55555` = exactly the lab subscriber's binding → conformance and E2E green, while outside the
  lab every real subscriber came out `false`; a SIM-based token (`amr` with `hwk`) does not even have a tuple.
  The test suite must have a "tuple with no binding" case and a "tuple of another subscriber" case; the lab default may
  only live in lab mode (`LAB_DEFAULT_SRC_IP`/`LAB_DEFAULT_SRC_PORT`).
- **A stub that returns a fixed result cannot catch this class of bug.** The resource's unit tests used an
  engine that returned a canned result, so the tuple was green wherever it went. An "SBB-like" engine (resolving by
  anchor or by tuple, falling back when the claim is a different number) exposes the bug immediately.
- Still open: `QrSessionResource` still uses the lab default tuple.

## Sync 2026-12-07 — random SIM-change source for the test build (sas-ecs)

- **Fabricated evidence must have its own name, its own switch and its own prod gate.** On real transports
  (MAP/S6a) sas-ecs has no SIM-change date source yet → every subscriber `NO_EVIDENCE` (`/verify` false,
  SIM Swap 404). Owner decision: the TEST build returns random values via
  `sas.ecs.sim-change.source=test-random` (`RandomTestSimChangeSource`, label `TEST_RANDOM`,
  one WARN at boot). The default is still `lab`, prod pins `lab`, preflight `PRO-38` (gate H26)
  refuses it. This is a deliberate exception to the 2026-10-01 lesson "do not let lab data make up for
  real transports": it does not borrow the lab backend, `labSimChange` stays unchanged.
- **An unknown configuration value dies at boot, it does not fall back to any mode.** A source other than
  `lab`/`test-random`, a ratio outside [0,1], hours/days < 1 → `IllegalStateException` before any
  transport starts. Silently falling back to `lab` hides typos; falling back to random is fabricated evidence.
- **Each lookup draws once, nothing is remembered per number.** The same subscriber can have "just swapped SIM" in
  this request and "swapped long ago" in the next. E2E runs with `test-random` must not assert
  a fixed `/verify` result — set `swapped-ratio` to 0 or 1 when a deterministic result is needed.
- **`ThreadLocalRandom.current()::nextDouble` is a trap.** The method reference pins the generator once
  on the bootstrap thread; a thread that has not called `current()` itself is not seeded → the same number sequence
  after every boot (measured on JDK 25). Write `() -> ThreadLocalRandom.current().nextDouble()`.
- Still open: the real source (SIM DB / Sh UDR) per operator. Preflight only reads the profile files +
  `${ENV}`: a runtime override through Quarkus `-D`/env is not caught by any PRO-xx.

## Sync 2026-10-01 — splitting into two binaries by layer (M0–M6)

- **Do not release an SBB entity on the thread that is completing the future.** `future.whenComplete(release)`
  runs on the container's own event thread (inside `onEvent`) → the dispatcher stalls, every later event
  hangs until the budget runs out. Release with `whenCompleteAsync`. Unit tests call `onEvent` directly,
  so they **do not** catch it — only the packaged binary exposes it (exposure-smoke).
- **Do not let lab data "make up for" real transports.** SIM-change used to return a date from the in-memory S6a
  backend while MAP was running for real → fabricated evidence. The evidence source must follow the transport
  actually in use; live without a source → `NO_EVIDENCE`.
- **Map errors in one place.** `ExposureAdapters` is the only place that turns exposure answers into
  `ResolverResult`/`VerificationEvidence`; the FSM stays unchanged.
- **One phone number normalizer** (`PhoneNumberNormalizer`, sas-common): there were 5 different
  copies (keeping/dropping `+`, removing/not removing spaces). A malformed claimed number must be **refused**, it must not
  be turned into "no claim" (which would switch to discovery).
- **Check SCTP by inode, read columns by header.** `/proc/net/sctp/assocs` has an INODE column distinct from
  `eps`; guessing the column number → false negative check. Always have a **positive control** (the ECS must be detected
  as having SCTP) before trusting the "camara has no SCTP" result.
- **`pkill -f <pattern>` can kill the shell itself** if the pattern appears in the shell's command line
  (exit 144). Stop processes by PID / `/proc/<pid>/cmdline`.
- **`wait` with no arguments inside `trap cleanup` also waits for tcpdump** → the script hangs. Wait for a specific PID.
- **`git add -A <directory>` can sweep in files that are not allowed** (it swept in `harness/oracle/`).
  Stage by specific file/directory and keep local directories in `.gitignore`.
- **Use a new `x-correlator` for every request** in scripts: the CDR has a unique `correlation_id`;
  reusing it → `persist failed … Could not commit transaction`.
- **Two-way contract tests:** the serialized DTO must match the OpenAPI (networknt, format on) and the
  Java validator must agree with the schema on the same set of valid/invalid bodies (test A); gate
  H28 keeps path/scope/cause/method in sync between the OpenAPI, the ECS resource and the gateway client.

## Sync 2026-08-23 — from gmlc-microjainslee (Monitor Hub / KPI / fast-jar deploy)

- **Quarkus fast-jar deploy = rsync `quarkus/` + `lib/` AT THE SAME TIME as the app jar — never just the jar.** Quarkus loads app classes from `quarkus/transformed-bytecode.jar` + `generated-bytecode.jar`; a stale `quarkus/` → the old code keeps running (even with a new jar, new mtime) or an H2-era augment overrides the PG URL → crash-loop `Driver does not support jdbc:postgresql`. Prove the boot with a **log line**, not with the mtime. (GMLC incident 2026-08-23.)
- **ServiceLoader does not see `META-INF/services` in the ROOT app jar** at boot (fast-jar layering) — it only sees what is packed in `lib/main`. Self-written SPIs (e.g. `RaAdminDashboardContributor`) must be registered explicitly: merge several ClassLoaders, dedupe by name. Reference: gmlc `AdminHttpHandler.buildHub()`.
- **Monitor Hub routing law**: route all the hub paths (`isMonitorHubPath`: `/telemetry/*`, `/api/telemetry/*`, `/api/admin/dashboards`, `/admin/ra/**`, `/api/ra/**`, `/api/autonomous/*`); **`/metrics` is NOT a hub path** — serve `port.scrape()` in the app; anonymous access only gets inert static extensions; the Overview polls `/admin/monitor-feed` every 1s.
- **Hub branding**: pass the product name through the new ctor `MonitorHandler(…, appName)` (token `@@APP_NAME@@`) — otherwise the shell shows the text "Restlink USSDGW" for every product.
- **KPI pattern for the SAS** (reference: gmlc `GmlcKpi`): LongAdder map + Micrometer mirror (`*_kpi_*` on `/metrics`) + its own hub tab. Applies directly: per-op counters for MAP SAI/PSI/ATI and S6a ULR/PUR (+ Sh UDR) — request/response success/fail, verify pass/fail, SIM-swap freshness age — exactly the shape of the "operation | requests | success | failed" table.
- Readiness probe: the status endpoint has an auth gate — **401 anonymous = only HTTP is up**; ready = 200 WITH the admin key header.

## Sync 2026-12-09 — QR claim: the tuple is the connection's source, not the caller's header

- **The last resource still had the "the caller's header is evidence" class of bug.**
  `POST /qr-session/v1/{id}/claim` read the tuple from `X-Sas-Src-Ip`/`X-Sas-Src-Port` in every
  deployment and filled in `10.20.30.40:55555` itself when they were missing. The claim is sent by the **phone**, so the tuple that
  proves the subscriber is the source address + port of that very connection (like `GET /authorize`).
  Now: lab mode (token validation off — the same condition as `VerifyResource`) keeps the header + the lab
  default; with `sas.oauth.authorize.trust-src-header=true` the header stamped by the edge proxy is trusted;
  otherwise `remoteAddress()` is used; no address → no event submitted, `false`/`NO_BINDING`.
  Closes the "Still open" item of Sync 2026-12-07.
- **One switch, one meaning.** Reuse `sas.oauth.authorize.trust-src-header` instead of adding
  a copy for QR: preflight (PRO-31) already forces prod to decide explicitly, no new rule is needed.
  Adding a second switch with the same meaning adds one more place where two values can drift apart.
- **"Still 200" does not mean still testing the same thing.** Running the old matrix on the new code: 53/53
  statuses correct, but 8 verdicts changed from `SIM_SWAP_SUSPECT` to `RESOLVER_ERROR` — the rows that only
  send `X-Sas-Src-Ip`, where the server used to invent port 55555; now port = 0, the exposure contract
  (`UeIdReq.portNumber` 1..65535) refuses it, the claim stops at the resolver and **no MAP dialog
  runs any more**. The script only compared statuses, so it reported nothing. When changing a default, recount the **reason**
  of each row before/after, not just the status; a script acting as the edge proxy must stamp
  both the address **and** the port.
- **Evidence for "taken from the connection" needs a positive control.** Only seeing `NO_BINDING` when typing
  the victim's tuple into the header is not enough (code broken in some other way also gives `false`). There must be a case
  where the connection goes out from exactly `10.20.30.40:55555` → `true`, and the same address with a different port → `false`.
  This needs `unshare -rn` + `ip addr add 10.20.30.40/32 dev lo` + binding the source port (SO_REUSEADDR;
  the second time change the destination address to avoid a 4-tuple still in TIME_WAIT).
- **`HttpServerRequest` injected as a field works with a singleton resource.** Quarkus generates a
  `@RequestScoped` bean (`CurrentRequestProducer`), the field receives a client proxy; thanks to that the alias
  `/camara/qr-session/v1` (delegate, signature unchanged) can share it. Unit tests fake the request
  with a `java.lang.reflect.Proxy` that only returns `remoteAddress()` — no Mockito needed.
- **A process cleanup script must match the path of its own checkout.** `qr-lab.sh` used to kill every
  JVM with `silent-authentication` in its command line → it also killed the stack of another worktree running
  in parallel. It now matches `$ROOT/dist/quarkus-run.jar`… Fixed ports (8085/8095/8087/SCTP 2906)
  run inside `unshare -rn` so several checkouts do not collide.
- **`./scripts/qr-lab.sh up enforced` previously did NOT turn on enforcement** (argument 2 is the mode, argument
  3 is the actual `enforced`; read from the script, the old version was not re-run to see it red) → the tenant
  probe would run on a non-enforcing stack. The short form is now accepted too.
- **429 codes are per API, read from that API's released spec:** SIM Swap v2.2.0 only has
  `TOO_MANY_REQUESTS`; OTP SMS v1.1.1 `Generic429` still has `QUOTA_EXCEEDED` ("exceeding a
  business quota limit" = the tenant's monthly quota) → kept; NV v2.1.1 declares no 429 at all
  (only 400/401/403, pointing to `CAMARA_common.yaml` — this file is **not yet** in
  `docs/research/`) → no change until the catalogue can be read.
- Still open: (1) QR relay attack (the attacker opens a login for the victim's number and tricks the victim into
  scanning) — RFC 10027 §6.1.1/§6.1.16/§6.1.17, the tuple cannot solve it; (2) the
  operator-token branch of `/verify` (`VerifyResource`) still attaches the header/lab default to the event in every
  mode — it does not affect the verdict (the FSM does not resolve a tuple on that branch) but it pollutes the log;
  (3) download the right version of Commonalities' `CAMARA_common.yaml` to settle the 429 codes for NV.

## Sync 2026-12-09 — the GSMA TS.43 wire on sas-ecs (WP D, C, E)

Context: `/ts43` changed from its own shape (`/ts43/challenge` + `/ts43/respond`) to the exact TS.43 wire
that Android Telephony sends (EAP relay + cookie, XML/JSON documents, AuthToken, AcquireTemporaryToken,
GetPhoneNumber for the server). Details: `docs/design/ts43-conformance-matrix.md` §2.6.

- **`mvn -o test -pl <module>` on its own takes sibling modules from `~/.m2`** — old versions, because they were not
  `mvn install`ed. Change `sas-token` then run `-pl sas-entitlement` → "cannot find symbol". Always list the
  changed upstream modules in `-pl` (or `-am`).
- **Green unit tests do not prove the wire.** `Response.status(406, "protocol not supported")` passes unit tests,
  but Quarkus REST writes the standard reason phrase ("Not Acceptable") on the wire. It must be set on the
  Vert.x response (`HttpServerRequest.response().setStatusMessage`) and checked with `curl -i` on the packaged
  binary.
- **Custom media type (`application/vnd.gsma.eap-relay.v1.0+json`)**: read the body as an `InputStream` (with a size
  limit), write a `String` with an explicit `Content-Type` header — avoid letting the Jackson reader/writer
  "claim" the `+json` type. Two resource classes on the same `@Path("/ts43")` (new + legacy) can live together; for a configurable
  path, use a `@PreMatching` filter that rewrites the URI.
- **Multi-round protocol: keep state per session, not per (reqId, phase).** Caching answers
  by `reqId|phase` was the cause of E-13: the second RESPOND round (after resync) was returned from the cache and never
  processed. Each HTTP request is a separate exchange; the EAP state lives under the cookie.
- **Do not let the IMSI become an oracle.** An unknown IMSI still gets a Challenge (random values) and a 403 in the next round,
  just like a wrong SIM. Octets 6–7 of AUTN (AMF) are an AuC constant — a fake challenge must carry the AMF of the most recent
  real vector, otherwise it still leaks.
- **Vector RA errors have only one exception type** → telling "operator refused" apart from "could not
  reach" relies on the reason string (fragile). A typed cause is needed in `sas-operator-adapter`.
- **Single-use tokens at both ends.** A new AuthToken for the same client (terminal_id, app, app_name) replaces the old
  token → a script reusing the old token gets 511. The gateway's access token is also single-use: calling
  `/device-phone-number` then `/verify` with the same token → the second call is 401; a new temporary token is needed.
- **Vector budget in scripts**: the per-IMSI limit (default 5/60 s) also applies to resync; count the number of
  fetches in the scenario before running it (the conformance script sets 8).
- **`quarkus.http.enable-compression` is a build-time setting**, and `compress-media-types` must list
  `text/vnd.wap.connectivity-xml`.
- **Device-emulating client with `java.net.http`**: force `HTTP_1_1` — by default the client sends an h2c upgrade
  offer over plain HTTP, which devices do not do.
- **The reference peer is package-private** in the sas-entitlement test tree → the Android-shaped client
  declares the same package (`…eap.ref`) but lives in `scripts/sdk-e2e/`; the script `javac`s it into its own directory
  and runs it on a shared class path with `target/test-classes` (source-launch `java File.java` does not work: different
  class loader → IllegalAccessError). Placing it in the test tree makes gate H24 catch `HttpClient.new` — H24 also scans
  `src/test` of runtime modules.

## Sync 2026-12-09 — gateway: iss (RFC 9207), operatortoken on /authorize, cross-device QR, typed causes for the vector RA

- **Every `/authorize` redirect carries `iss`, including error redirects.** Take `iss` from the same source as
  discovery (`OAuthMetadataService.issuer()`), do not assemble the URL yourself — two places computing it separately give two values that drift
  apart. A `400` page that does not redirect is not an authorization response, so no `iss` is added.
- **To switch off a token form, check the prefix, do not parse.** `login_hint=operatortoken:` is refused before
  calling `parseLoginHint`/anchor: the token is not exchanged, not logged, not "burned".
- **The QR binding code (2 digits) only means something thanks to the single-use claim gate**: a wrong/missing code still consumes the gate and does not
  send a verify event → 1/100 per session. The code is not in `qrPayload`; status/initiation do not return the code.
  The code default is `required`, the lab sets `off`; an unknown value is read as `required` (fail closed).
- **429 has two codes in Commonalities 0.9.0**: `QUOTA_EXCEEDED` = business quota (tenant),
  `TOO_MANY_REQUESTS` = rate limit (a limit on the count within a window). When setting a new limit, also fix the
  scripts that create many sessions for the same number (the request matrix creates ~20 sessions for the lab number).
- **Typed causes for the vector RA** (`AuthVectorFailure` REFUSED/UNREACHABLE/INVALID on
  `AuthVectorException extends IllegalStateException`): the backend attaches the type where the cause is known (error
  component = REFUSED, abort/timeout/could not send = UNREACHABLE, wrong size = INVALID); the RA keeps the type
  when wrapping the error. Untyped exceptions: `TimeoutException` = UNREACHABLE, everything else REFUSED — never
  read the reason string. The place that still reads the string is `EntitlementSbb.fetch` (outside the scope of this task) — switch it to
  `EntitlementWire.VectorFetch.failed(cause)`.
- **Two JAX-RS resources with the same prefix** (`/camara/qr-session/v1` and `/camara/qr-session/v1/{id}/initiation`)
  can live together: the root resource with more literal characters wins.

## 2026-12-15 — the lab answered a MAP operation the real HLR never answers

- **What happened.** The MAP verifier sent PSI to the HLR. TS 29.002 clause 8.11.2.1 has the
  VLR, SGSN or MME answer PSI; the HLR sends it. The HLR simulator answered PSI and dropped ATI,
  so every lab run passed while a conformant HLR would have left every verify unanswered. The
  same verifier used SAI as its SIM-swap signal: SAI consumes real authentication vectors and
  does not show a SIM change.
- **Fix (owner decision 2026-12-10).** The verify read is ATI to the own HLR from a gsmSCF the
  operator allow-lists (clause 8.11.1.3, `sas.transport.map.gsmscf-address`, preflight PRO-43);
  SIM change comes from the MSISDN→IMSI history of SendIMSI answers, device change from the
  IMEI ATI returns (TAC+SNR), forwarding from ATSI. The simulator now behaves like an HLR: it
  answers ATI only for the allow-listed gsmSCF and leaves PSI unanswered.
- **Lesson.** A simulator that answers whatever the client sends proves nothing about the
  direction of an operation. Model each simulated node on the spec's "used by … to request
  … from …" sentence, and add a test that the node refuses what it would refuse in the field.
- **Also.** A gate counted a private helper as an interface operation (H28); count with the
  member's position, not only its type. A persisted history makes a smoke depend on the
  previous run: start every smoke from a clean store.

## 2026-12-15 — a history that starts today cannot say "not swapped"

- **What happened.** SIM and device change now come from histories sas-ecs builds itself
  (SendIMSI answers, ATI IMEIs). The first answer for a number is "no change since now". Read
  as `swapped:false`, it would clear every number the operator had never looked at.
- **Fix.** The quiet history is a third answer (`monitoredSince` → `SimChangeEvidence.MONITORED`,
  `ChangeEvidence.MONITORED`). `/check` says `false` only when the quiet period covers the
  whole `maxAge`, else `404`; `/retrieve-date` answers `null` + `monitoredPeriod` from one
  whole day on. The verifier counts it only once it covers the 24 h cooldown.
- **Also.** A CAMARA token serves one call, so a bank that checks three signals at login
  needs three tokens: the SDK's `riskSignals` takes one 2-legged token per check. On the
  emulator run a Gx/Sd lookup answered after 257 ms but the 300 ms resolver budget was gone
  at 316 ms (the ECS spent 130 ms before sending the CCR while the host was loaded): the login
  failed closed, as designed. Do not widen the budget to make a loaded lab green; rerun.

## 2026-12-16 — Location and KYC age: the cell stays inside, a missing source is never an area

- **What happened.** CAMARA Device Location needs a circle; the HLR gives a cell. ADR R8 kept
  every coordinate off the exposure hop.
- **Fix.** sas-ecs maps the ATI CGI to a circle through the operator's cell-site table and only
  the circle crosses (exposure 1.3.0). With no table (`sas.ecs.location.source=none`, the
  production default) or an unknown cell the answer is no evidence, and the gateway says
  `422 …UNABLE_TO_LOCATE`, never a default area. KYC age follows the same rule: no birthdate is
  `not_available`, which is neither "of age" nor "under age"; the SDK's `AgeCheck.ofAge()` is
  true only for an explicit `"true"`.
- **Also.** A `mvn install` repackages the Quarkus apps without the lab profile (the H2 driver
  is a build-time choice): a smoke script that runs `target/quarkus-app` needs the dist build
  flags (`-Dquarkus.profile=lab`), as `package-dist.sh` uses. New OAuth scopes must also be
  added to `OAuthScopePolicy`, or the token endpoint refuses them with no hint in the API.
- **Not done.** Geofencing Subscriptions: it needs a background evaluator and callback delivery
  to a consumer URL (SSRF rules), which belong in an RA, not a half-working resource.
