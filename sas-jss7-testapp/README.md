# SAS jSS7 TestApp — simulated home HLR (P2 item #9)

Proves **live SS7 signalling** for the Silent Auth SAS MAP verifier: a
simulated home HLR answers the exact dialogs `Jss7MapVerifierBackend` opens —
ATI (`anyTimeInterrogation` v3) from an allow-listed gsmSCF, ATSI, SendIMSI and SAI
(`sendAuthenticationInfo` v3, TS.43 vectors only) — and, like a conformant HLR, leaves PSI
unanswered (TS 29.002 §8.11.2.1: the VLR answers PSI) — over a real jSS7 (coral-valley 9.2.8-j25) M3UA/SCCP/TCAP/MAP stack on
loopback SCTP, plus an automated live-loop test that runs both stacks in one
JVM.

Changed 2026-12-10 (owner decision: ATI to the own HLR as an allow-listed gsmSCF). Before,
this simulator answered PSI and dropped ATI, so a verifier that sent PSI to the HLR passed in
the lab and would have failed against the operator's HLR.

| Inbound op | Behaviour |
|------------|-----------|
| `anyTimeInterrogation` | gsmSCF-Address on the allow-list (`--gsmscf-allow`, default `251911000099`, TS 29.002 §8.11.1.3) ⇒ ReturnResultLast with `subscriberState` (`assumedIdle`, or `netDetNotReachable`/`imsiDetached` when detached), `locationInformation` (LAI 636-01-100) and, when asked, the `imei` the VLR holds; any other gsmSCF ⇒ `returnError(ati-NotAllowed 49)`; unknown number ⇒ `unknownSubscriber` |
| `anyTimeSubscriptionInterrogation` | same allow-list (else `atsi-NotAllowed 60`); `requestedSS-Info` CFU/CFB/CFNRy/CFNRc ⇒ `callForwardingData` with one Ext-ForwFeature whose Ext-SS-Status has P set, and R and A set when the service is active |
| `sendIMSI` | the IMSI currently serving the number (changes after a SIM swap through the control API) |
| `provideSubscriberInfo` | **left unanswered** and logged `DROPPED` — the HLR does not answer PSI |
| `sendAuthenticationInfo` | UMTS quintuplets computed with MILENAGE from the subscriber's K/OPc/SQN, real AUTN included; re-synchronisation info (RAND + AUTS) is honoured; `vectors=0`, an unknown IMSI or a refused AUTS ⇒ `returnError(systemFailure)` |

## Layout

```
src/main/java/et/restlink/hlrsim/
├── Main.java               entry point (--listen-port/--peer-port/--http-port)
├── HlrSimulator.java       jSS7 SERVER-side stack + Mobility/OAM MAP listeners
├── SimState.java           subscriber table (IMSI↔MSISDN) + lab AKA vectors
└── web/                    JDK HttpServer control API (:8087) + minimal JSON
src/test/java/et/restlink/hlrsim/
├── LiveLoopTest.java       client↔server over loopback SCTP, in-process
└── LiveMapClient.java      replica of the SAS verifier PSI/SAI/ATI dialogs
```

Server wiring mirrors the coral-valley `map/load` harness `ss7-server.json`
(`map/load/src/main/java/org/restcomm/protocols/ss7/map/load/ussd/Server.java`
pattern): SCTP link `type=server`, M3UA AS with `functionality=ipsp,
ipsp=server, routingContext=0` (matching the SAS client's
`functionality=as, ipsp=client, routingContext=0` from `ss7-sas.json`), SCCP
point code 2, bounded TCAP timers.

Two service selectors are wired, because the entitlement service needs both:
**SSN 6 (HLR)** for `provideSubscriberInfo` (PSI) and `sendAuthenticationInfo`
(SAI), and **SSN 3 (OAM)** for `sendImsi` — TS 29.002 puts the number→IMSI query on
the network-management SSN, not the HLR's. A simulator that answers only SSN 6 is
blind to it, and a peer that routes only SSN 6 fails with
`No AS found for routing message ... si=3`.

The MAP services are **explicitly activated** after start
(`MAPServiceMobility.activate()` / `MAPServiceOam.activate()`): this jSS7 fork does
not activate them from `MAPStackImpl.start()`, and an inactive service answers an
inbound dialog with a TCAP abort.

### MAP operations

| Operation | SSN | Answers |
|---|---|---|
| `provideSubscriberInfo` (PSI) | 6 | location + subscriber state |
| `sendAuthenticationInfo` (SAI) | 6 | a **UMTS quintuplet** (RAND, XRES, CK, IK, AUTN), MILENAGE by default |
| `sendImsi` | 3 | the IMSI that owns a claimed MSISDN |

EAP-AKA needs the quintuplet (CK/IK); the simulator answers quintuplets only, and
the SAS treats a triplet answer as a **refusal**, never a downgrade.

### Vectors are real: MILENAGE, a real AUTN, sequence numbers

By default (`--vectors milenage`) every subscriber has a key K, an OPc and a sequence
number, and `SendAuthenticationInfo` is answered the way an authentication centre does
it (3GPP TS 33.102 clause 6.3.2, functions of 3GPP TS 35.206):

```
XRES = f2(K, RAND)   CK = f3(K, RAND)   IK = f4(K, RAND)   AK = f5(K, RAND)
MAC  = f1(K, SQN, RAND, AMF)
AUTN = (SQN xor AK) || AMF || MAC
```

A USIM with the same K/OPc accepts this AUTN; a made-up AUTN is rejected by it. That
is what makes the simulator usable as an oracle: a server that puts anything but the
AUTN of the quintuplet on the wire will not authenticate against a real card or
against the reference peer in
`sas-entitlement/src/test/java/et/restlink/sas/entitlement/eap/ref/`.

| Item | Value | Source |
|---|---|---|
| Algorithm | MILENAGE (`Milenage.java`, own copy, checked against all 20 test sets) | 3GPP TS 35.206 clause 4.1; test data TS 35.208 clause 4.3 |
| Lab K | `465b5ce8b199b49faa5f0a2ee238a6bc` | TS 35.208 clause 4.3.1, test set 1 |
| Lab OPc | `cd63cb71954a9f4e48a5994e37a02baf` (OP `cdc202d5123e20f62b6d676ac72cb318`) | same test set |
| AMF | `8000` (separation bit set) | TS 33.102 Annex H; RFC 9048 section 3.3 needs it for EAP-AKA' |
| SQN | starts at 0; `SQN = SEQ \|\| IND`, 5-bit IND; each vector takes SEQ + 1, each answer the next IND | TS 33.102 Annex C.1.1.2, C.3.2, C.3.4 |

The lab key is published test data, so that a test SIM or a software card can be
provisioned with it. It is still never logged, and the control UI does not show it.
Other values: `--k`, `--opc` (or `--op`, from which OPc is derived), `--amf`, `--sqn`.
Subscribers added later take the same defaults unless added through
`SimState.add(imsi, msisdn, k, opc, sqn)`.

**Re-synchronisation** (TS 33.102 clause 6.3.5). When the card finds the sequence
number out of range it answers with AUTS; the serving node repeats SAI with the
re-synchronisation info (the refused RAND and AUTS). The simulator then

1. recovers `SQNms = AUTS[0..5] xor f5*(K, RAND)`;
2. if its own counter is already ahead of the card, changes nothing (`resync=IN_RANGE`);
3. otherwise verifies `MAC-S = f1*(K, SQNms, RAND, AMF = 0000)` and, only if it matches,
   sets its counter to `SQNms` (`resync=RESET`);
4. answers with fresh quintuplets. An AUTS that does not verify gets
   `returnError(systemFailure)` and **no** vectors.

The outcome appears in `/messages`; RAND, AUTS and sequence numbers do not.

```
serving node (SAS)                 HLR simulator                    USIM
      | SAI(imsi) ------------------> |                               |
      | <-------- quintuplet(SQN n) - |                               |
      | challenge RAND, AUTN ----------------------------------------> |
      | <------------------------------------ sync failure: AUTS ----- |
      | SAI(imsi, RAND, AUTS) ------> | verify MAC-S, SQNhe := SQNms  |
      | <------ quintuplet(SQNms+1) - |                               |
      | challenge RAND', AUTN' --------------------------------------> | accepted
```

Limit of this lab: one quintuplet fits the unsegmented SCCP UDT the stacks use, two do
not. Ask for one vector per SAI.

### The key-less legacy mode (`--vectors lab-sha256`)

The former behaviour is kept behind a switch for one reason: the lab card of
`sas-entitlement` (`LabSimAkaCard`, used by `scripts/ts43-lab-demo.sh` and the smoke
scripts that call it) holds no key and re-derives RES/CK/IK with the rule this simulator
used to apply, `SHA-256("TS43-LAB-QUINTUPLET"|IMSI|"|"|<label>|RAND)`. With MILENAGE
vectors that card computes other keys than the server and the exchange is refused at
`/ts43/respond`. Until the card is replaced by a peer that runs AKA, start the simulator
for those scripts with

```bash
HLRSIM_VECTORS=lab-sha256 scripts/ecs-map-smoke.sh        # the variable reaches the simulator the script starts
java --add-modules jdk.sctp -jar target/sas-jss7-testapp.jar --vectors lab-sha256
```

In that mode the "AUTN" verifies on no SIM, there is no sequence number, a
re-synchronisation request is refused, and `/expected-res` publishes RES — everything
a real HLR must not do. It proves the MAP legs and the token path, nothing about AKA.

## Run

```bash
cd sas-jss7-testapp
JAVA_HOME=$HOME/.local/share/mise/installs/java/zulu-25 /usr/bin/mvn -q clean package

# defaults: SCTP listen 127.0.0.1:2906 (SAS dials from :2905), HTTP :8087
java -jar target/sas-jss7-testapp.jar \
    [--host 127.0.0.1] [--listen-port 2906] [--peer-port 2905] [--http-port 8087] \
    [--vectors milenage|lab-sha256] [--k <32 hex>] [--opc <32 hex> | --op <32 hex>] \
    [--amf <4 hex>] [--sqn <n>]
# HLRSIM_VECTORS=milenage|lab-sha256 sets the default of --vectors
```

Control API:

```bash
curl http://127.0.0.1:8087/health
curl http://127.0.0.1:8087/state                      # {"attached":true,"vectors":1}
curl -X POST -d '{"attached":false}' http://127.0.0.1:8087/state   # detach
curl -X POST -d '{"vectors":0}' http://127.0.0.1:8087/state        # starve SAI
curl http://127.0.0.1:8087/messages                   # ring buffer of MAP traffic
curl http://127.0.0.1:8087/subscribers                # the IMSI↔MSISDN table
# LAB-ONLY, and only with --vectors lab-sha256: the RES a key-less demo device must
# present for a RAND. With MILENAGE vectors this answers 409 — RES is computed inside
# the SIM and an HLR never publishes it.
curl 'http://127.0.0.1:8087/expected-res?imsi=655010000000001&rand=<32 hex chars>'
```

Seeded subscriber: IMSI `655010000000001` ↔ MSISDN `+251911111111`.

Scenario levers (all via `/state`): `{"attached":false}` detaches everyone (SAI and
sendImsi then fail with `systemFailure`), `{"vectors":0}` starves the quintuplet
path so you can watch the SAS fail closed.

**End-to-end demo**: with this simulator and the SAS lab dist running, drive the
whole TS.43 chain with [`scripts/ts43-lab-demo.sh`](../scripts/ts43-lab-demo.sh).

## Automated live-loop test

Builds BOTH stacks in-process on ephemeral loopback ports and asserts:

1. PSI addressed to the HLR is left unanswered (TS 29.002 §8.11.2.1);
2. SAI returns exactly 1 quintuplet within 2000 ms whose XRES/CK/IK are f2/f3/f4 of
   the lab key and whose AUTN verifies (MAC and first sequence number);
3. ATI from the allow-listed gsmSCF returns the state and the IMEI, and a device swap shows as
   a new IMEI; ATI from any other gsmSCF gets `ati-NotAllowed`;
4. detached ⇒ ATI answers `netDetNotReachable` and no IMEI;
5. vectors=0 ⇒ error component ⇒ client fails closed;
6. SAI with re-synchronisation info moves the sequence number to the card's value,
   and a forged AUTS gets an error component and no vectors.

`MilenageTest` (the 20 conformance sets of TS 35.208) and `SimStateVectorTest`
(vectors, sequence numbers, re-synchronisation, the legacy mode) run in the same build.

```bash
cd sas-jss7-testapp
JAVA_HOME=$HOME/.local/share/mise/installs/java/zulu-25 /usr/bin/mvn clean test
```

## Run the REAL SAS against it

Terminal 1 — start the simulated HLR (defaults already match `ss7-sas.json`):

```bash
java -jar sas-jss7-testapp/target/sas-jss7-testapp.jar     # SCTP :2906, HTTP :8087
```

Terminal 2 — point the SAS at it (2G/3G path uses the MAP RA):

```bash
cd sas
JAVA_HOME=$HOME/.local/share/mise/installs/java/zulu-25 /usr/bin/mvn quarkus:dev \
    -Dsas.transport.map=jss7 \
    -Dsas.transport.jss7.config=sas/src/main/resources/ss7-sas.json
# ss7-sas.json already wires the ASP 127.0.0.1:2905 -> 127.0.0.1:2906 and
# defaults hlr-gt/local-gt to 251911000000 / 251911999999.
```

Drive a verify through the SAS (note: **no `X-Sas-Access-Tech` header** — the
2G/3G path selects the MAP transport; with `sas.transport.map=memory` the
in-memory backend would be used instead, so leave it unset or set it to a
2G/3G value):

```bash
curl -s -X POST http://localhost:8084/v1/verify \
    -H 'Content-Type: application/json' \
    -d '{"hashedPhoneNumber":"<sha256 of +251...>","accessTech":{"rat":"GERAN"}}'
```

Watch the signalling land on the simulator: `curl
http://127.0.0.1:8087/messages` shows each inbound ATI/ATSI/SendIMSI/SAI answered
(ReturnResultLast) and any PSI DROPPED. Detach or starve vectors via `POST /state` and the SAS
must fall back (fail-closed). Change the network as a test needs it with `POST /subscriber`, a
flat JSON object: `{"msisdn":"+251911111111", "imsi":"…"}` (SIM swap), `"imei":"…"` (device
swap; same first 14 digits = only a new software version), `"cfu"|"cfb"|"cfnry"|"cfnrc": true|false`
(forwarding).

Selection recap: `sas.transport.map=jss7` picks `Jss7MapVerifierBackend`;
anything else (`memory`) keeps the in-memory backend. If the SAS log shows the
fstack backend failing to load its native library, add `"backend":
"netty_kernel"` to the `sctp` section of your `ss7-sas.json` copy (the
simulator always pins netty_kernel).

### Known SAS one-liners surfaced by this testapp (not patched here)

Proving the loop exposed two latent issues in `Jss7MapVerifierBackend` that a
real SAS run will trip over; both are outside this module's scope:

1. **Service never activated** — `MAPServiceMobilityImpl.createNewDialog`
   refuses to run while `isActivated()` is false, so `start()` must add
   `mapProvider.getMAPServiceMobility().activate();` right after registering
   the listeners. Without it every `/verify` fails with
   `Cannot create MAPDialogMobility because MAPServiceMobility is not
   activated`.
2. **`dialog.abort(null)` cannot encode** — `MAPUserAbortInfoImpl` throws
   `UserSpecificReason must not be null`; use a real
   `MAPUserAbortChoiceImpl` with `setUserSpecificReason()`.

Also note the bring-up race: if the SAS ASP dials in before the simulator's
M3UA AS is active, the first PSI/SAI gets `No AS found for routing message`
and fails closed (FALLBACK) — subsequent requests succeed once both sides are
up. The live-loop test and the control API `/messages` view make this visible.

## Notes

- Both stacks persist XML state files into CWD; re-runs are idempotent (the
  builder drops reloaded resources before re-adding). The test cleans up after
  itself; `.gitignore` covers manual-run leftovers.
- The simulator pins `"backend": "netty_kernel"` so no DPDK/fstack native
  library is needed on lab hosts.

## License

Dual-licensed — **pick exactly one** (full terms: [`LICENSE.md`](../LICENSE.md)).

`SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Silent-Auth-Operator-1.0`

| Edition | Terms |
|---|---|
| **Community** | **AGPL-3.0-or-later** — free to use, modify and redistribute; copyleft, and AGPL §13 also bites when you host it as a service. No SLA, no support, no warranty, no trademark rights in Restlink. |
| **Operator** | **Proprietary, owner-held.** Production rights without copyleft, signed builds + license key, security advisories, L1/L2 SLA, training and integration engineering. Terms per deployment via Restlink. |

The lab / dev profile of this component accepts plain HTTP and mock transports on purpose. Neither license changes that: **do not ship it** — see `harness/preflight_prod.py`.

Copyright © 2026 Tran Nhan.
