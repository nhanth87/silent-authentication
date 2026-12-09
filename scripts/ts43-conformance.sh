#!/usr/bin/env bash
# Silent Auth — GSMA TS.43 conformance of sas-ecs for SIM-based Number Verification,
# end to end with packet capture (lab only).
#
# Boots, inside a private user + network namespace (no root needed):
#   * the HLR simulator (sas-jss7-testapp)   SCTP :2906, control :8087 — MILENAGE vectors
#   * sas-ecs    (:8095)                     MAP SAI to the HLR from SCTP :2907; the number
#                                            from the read-only export (the device sends none)
#   * sas-camara (:8085)                     the authorization server and the CAMARA API
# then runs the Android-shaped client (scripts/sdk-e2e/Ts43AndroidClient.java — compiled here
# against the test classes of sas-entitlement, whose independent reference peer and USIM it
# uses for the SIM) and checks the capture. The requests are those of the Google carrier onboarding guide v2.0, Annex A;
# the answers are checked against GSMA TS.43 v13.0. One line per check, with the rows of
# docs/design/ts43-conformance-matrix.md it proves.
#
#   Android Telephony → sas-ecs      GET  ?EAP_ID=…  → 200 eap-relay + Set-Cookie
#                                    POST eap-relay   → 200 connectivity-xml (VERS, TOKEN)
#                                    GET  ?token=…&operation=AcquireTemporaryToken
#   aggregator → sas-camara          POST /token  jwt-bearer, sub=operatortoken:<TemporaryToken>
#                                    GET  /camara/number-verification/v2/device-phone-number
#   application server → sas-ecs     POST {"temporary_token",…,"operation":"GetPhoneNumber"}
#
# Usage: scripts/ts43-conformance.sh [out-dir]
#   after   mvn -o package -DskipTests            (root reactor: both binaries)
#           mvn -o test-compile -pl sas-common,sas-token,sas-entitlement   (the reference peer)
#           (cd sas-jss7-testapp && mvn -o package -DskipTests)
#
# Not a handset: this proves the wire against the two documents above and real AKA
# against the simulator, not interoperability with a Play-certified device.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$REPO/target/ts43-conformance}"
JAVA="${JAVA_HOME:-$HOME/.local/share/mise/installs/java/zulu-25}/bin/java"
mkdir -p "$OUT/hlr" "$OUT/ecs" "$OUT/camara" "$OUT/keys"
OUT="$(cd "$OUT" && pwd)"

REF_CLASSES="$REPO/sas-entitlement/target/test-classes"
CLIENT=et.restlink.sas.entitlement.eap.ref.Ts43AndroidClient
ECS_JAR="$REPO/sas-ecs-host/target/quarkus-app/quarkus-run.jar"
CAM_JAR="$REPO/sas-host/target/quarkus-app/quarkus-run.jar"
HLR_JAR="$REPO/sas-jss7-testapp/target/sas-jss7-testapp.jar"
for need in "$REF_CLASSES/et/restlink/sas/entitlement/eap/ref/ReferenceEapAkaPeer.class" "$ECS_JAR" "$CAM_JAR" "$HLR_JAR"; do
  [[ -f "$need" ]] || { echo "missing $need — build first (see the usage comment of this script)" >&2; exit 2; }
done
# The client declares the package of the reference peer (package-private classes): compiled
# into its own directory and run from one class path with them.
rm -rf "$OUT/client-classes"
"$(dirname "$JAVA")/javac" -d "$OUT/client-classes" -cp "$REF_CLASSES" "$REPO/scripts/sdk-e2e/Ts43AndroidClient.java"
CLIENT_CP="$OUT/client-classes:$REF_CLASSES"

if [[ "${TS43_CONFORMANCE_INNER:-}" != 1 ]]; then
  exec env TS43_CONFORMANCE_INNER=1 unshare -rn "$0" "$OUT"
fi

# Vector fetches one identity may cause per window in this run (the server default is 5;
# the scenario below needs seven for the lab subscriber).
LIMIT=8
ECS_URL=http://127.0.0.1:8095
CAM_URL=http://127.0.0.1:8085
HLR_URL=http://127.0.0.1:8087

ip link set lo up
tcpdump -i lo -s 0 -U -w "$OUT/ts43-conformance.pcap" \
  'sctp or tcp port 8085 or tcp port 8095 or tcp port 8087' >"$OUT/tcpdump.log" 2>&1 &
TCPDUMP=$!
sleep 1

# Keys and registrations: the aggregator at sas-camara, the application server at sas-ecs.
"$JAVA" -cp "$CLIENT_CP" "$CLIENT" prepare "$OUT/keys"
# The IMSI -> MSISDN source: a TS.43 device sends no number, so the ECS must find it.
printf '{"655010000000001":"+251911111111"}\n' >"$OUT/subscribers.json"

(cd "$OUT/hlr" && exec "$JAVA" --add-modules jdk.sctp -jar "$HLR_JAR" \
  --listen-port 2906 --peer-port 2907 --http-port 8087 >"$OUT/hlr/stdout.log" 2>&1) &
HLR_PID=$!
(cd "$OUT/ecs" && SAS_TRANSPORT_AUTHVECTOR=map SAS_BINDING_SOURCE_ORDER=db \
  SAS_TRANSPORT_JSS7_CONFIG="$REPO/sas-ecs-host/src/main/resources/ss7-ecs.json" \
  exec "$JAVA" --add-modules jdk.sctp -Dquarkus.profile=lab -Dsas.log.dir="$OUT/ecs" \
  -Dsas.binding.subscriber-db-path="$OUT/subscribers.json" \
  -Dsas.ecs.ts43.home-plmns=655-01 \
  -Dsas.ecs.ts43.limit.per-imsi="$LIMIT" \
  "-Dsas.ecs.ts43.server-callers-json=$(cat "$OUT/keys/ecs-callers.json")" \
  -jar "$ECS_JAR" >"$OUT/ecs/stdout.log" 2>&1) &
ECS_PID=$!
(cd "$OUT/camara" && exec "$JAVA" -Dquarkus.profile=lab -Dsas.log.dir="$OUT/camara" \
  -Dsas.security.token-validation-enabled=true \
  -Dsas.security.accept-hs256=false \
  -Dsas.security.trust-amr-header=false \
  -Dsas.oauth.require-client-auth=true \
  "-Dsas.oauth.clients-json=$(cat "$OUT/keys/camara-clients.json")" \
  -jar "$CAM_JAR" >"$OUT/camara/stdout.log" 2>&1) &
CAM_PID=$!
cleanup() {
  # By PID only: other runs on this machine use the same jars.
  kill "$ECS_PID" "$CAM_PID" "$HLR_PID" 2>/dev/null || true
  wait "$ECS_PID" "$CAM_PID" "$HLR_PID" 2>/dev/null || true
  kill "$TCPDUMP" 2>/dev/null || true
  wait "$TCPDUMP" 2>/dev/null || true
}
trap cleanup EXIT

# Readiness probes only: they carry no subscriber data.
for url in "$HLR_URL/health" "$ECS_URL/entitlement/status" "$CAM_URL/camara/health"; do
  ready=0
  for _ in $(seq 1 90); do
    if curl -fs -o /dev/null "$url" 2>/dev/null; then ready=1; break; fi
    sleep 1
  done
  [[ $ready == 1 ]] || { echo "not ready: $url (logs under $OUT)" >&2; exit 2; }
done
# wait for the M3UA association sas-ecs -> HLR simulator
for _ in $(seq 1 60); do
  grep -qiE 'ASP.*ACTIVE|AS is active|stack started' "$OUT/ecs/stdout.log" 2>/dev/null && break
  sleep 1
done
sleep 5

cd "$REPO"
fails=0
ok()   { echo "   OK   $1"; }
fail() { echo "   FAIL $1"; fails=1; }

set +e
"$JAVA" -cp "$CLIENT_CP" "$CLIENT" run "$ECS_URL/ts43" "$CAM_URL" "$HLR_URL" "$OUT/keys" "$LIMIT" \
  | tee "$OUT/client.log"
[[ ${PIPESTATUS[0]} == 0 ]] || fails=1

echo
echo "== What only the raw HTTP exchange shows"
Q='EAP_ID=0655010000000001%40nai.epc.mnc001.mcc655.3gppnetwork.org&terminal_id=356938035643809&app=ap2014&vers=1'
# TS.43 2.5: 406 including a Reason-Phrase set to "protocol not supported".
STATUS_LINE="$(curl -s -i -H 'Accept: application/vnd.gsma.eap-relay.v1.0+json' \
  "$ECS_URL/ts43?$Q&entitlement_version=2.0" | head -1 | tr -d '\r')"
if [[ "$STATUS_LINE" == "HTTP/1.1 406 protocol not supported" ]]; then
  ok "[R-09] 406 carries the Reason-Phrase \"protocol not supported\""
else
  fail "[R-09] status line of an unsupported version: $STATUS_LINE"
fi
# The former shape is a lab switch: on in the lab profile (off, it is a 404 — unit-tested).
LEGACY="$(curl -s -o /dev/null -w '%{http_code}' "$ECS_URL/ts43/challenge?imsi=655010000009998")"
if [[ "$LEGACY" == 503 || "$LEGACY" == 200 ]]; then
  ok "[legacy switch] /ts43/challenge still answers in the lab profile (HTTP $LEGACY)"
else
  fail "[legacy switch] /ts43/challenge answered HTTP $LEGACY"
fi

echo "== runtime signalling boundary"
"$REPO/scripts/check-no-sctp.sh" "$CAM_PID" sas-camara || fails=1

# Stop the capture before reading it; the servers follow in the EXIT trap.
kill "$TCPDUMP" 2>/dev/null
wait "$TCPDUMP" 2>/dev/null

echo
echo "== The capture ($OUT/ts43-conformance.pcap)"
EVIDENCE="$(grep -m1 '^EVIDENCE ' "$OUT/client.log")"
python3 - "$OUT/ts43-conformance.pcap" "$EVIDENCE" <<'PY' || fails=1
"""Reads the capture without a dissector: Ethernet / IPv4 / SCTP or TCP, payload bytes."""
import base64, re, struct, sys

path, evidence = sys.argv[1], sys.argv[2]
rand = bytes.fromhex(re.search(r"rand=([0-9a-f]{32})", evidence).group(1))
autn = bytes.fromhex(re.search(r"autn=([0-9a-f]{32})", evidence).group(1))

data = open(path, "rb").read()
magic = struct.unpack("<I", data[:4])[0]
if magic not in (0xA1B2C3D4, 0xA1B23C4D):
    sys.exit("   FAIL the capture is not a little-endian pcap file")
linktype = struct.unpack("<I", data[20:24])[0]
sctp, tcp_from_ecs, tcp_to_ecs = [], [], []
pos = 24
while pos + 16 <= len(data):
    caplen = struct.unpack("<I", data[pos + 8:pos + 12])[0]
    frame = data[pos + 16:pos + 16 + caplen]
    pos += 16 + caplen
    if linktype == 1:                      # Ethernet
        if frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
    elif linktype == 113:                  # Linux cooked capture
        if frame[14:16] != b"\x08\x00":
            continue
        ip = frame[16:]
    else:
        sys.exit(f"   FAIL unexpected link type {linktype}")
    if len(ip) < 20 or ip[0] >> 4 != 4:
        continue
    ihl = (ip[0] & 0x0F) * 4
    proto, body = ip[9], ip[ihl:]
    if proto == 132:                       # SCTP
        sctp.append(body)
    elif proto == 6 and len(body) >= 20:   # TCP
        sport, dport = struct.unpack(">HH", body[:4])
        payload = body[(body[12] >> 4) * 4:]
        if sport == 8095:
            tcp_from_ecs.append(payload)
        elif dport == 8095:
            tcp_to_ecs.append(payload)

failed = False
def check(rows, text, good):
    global failed
    failed = failed or not good
    print(f"   {'OK  ' if good else 'FAIL'} [{rows}] {text}")

relay = b"application/vnd.gsma.eap-relay.v1.0+json"
check("R-19 R-20", "the relay media type is on the wire in both directions (Accept / Content-Type of requests, Content-Type of answers)",
      any(relay in p for p in tcp_to_ecs) and any(b"Content-Type: " + relay in p or b"content-type: " + relay in p.lower() for p in tcp_from_ecs))
check("R-21", "Set-Cookie in the answer to the GET, Cookie in the POST that follows",
      any(b"set-cookie: ts43session=" in p.lower() for p in tcp_from_ecs)
      and any(p.startswith(b"POST ") and b"cookie: ts43session=" in p.lower() for p in tcp_to_ecs))
check("R-22", "the configuration document travels as text/vnd.wap.connectivity-xml",
      any(b"text/vnd.wap.connectivity-xml" in p and b"<wap-provisioningdoc" in p for p in tcp_from_ecs))
in_map = [p for p in sctp if autn in p]
check("E-22", "the AUTN of the first Challenge is in a MAP message from the HLR (SCTP), with its RAND",
      bool(in_map) and any(rand in p for p in in_map))
challenges = []
for p in tcp_from_ecs:
    for b64 in re.findall(rb'"eap-relay-packet":"([A-Za-z0-9+/=]+)"', p):
        challenges.append(base64.b64decode(b64))
check("R-29 E-22", "and the same RAND and AUTN are in the EAP-Request/AKA-Challenge sas-ecs sent (RFC 4187 §10.6, §10.7)",
      any(rand in c and autn in c for c in challenges))
dialogs = sum(1 for p in sctp if len(p) > 28)
check("R-37", f"MAP traffic is present ({len(sctp)} SCTP packets); {len(challenges)} EAP requests left sas-ecs",
      dialogs > 0 and len(challenges) > 0)
sys.exit(1 if failed else 0)
PY
set -e

echo
echo "HLR simulator message log:"
curl -s "$HLR_URL/messages" | head -c 800; echo
echo "client log: $OUT/client.log"
echo "pcap:       $OUT/ts43-conformance.pcap"
if [[ $fails == 0 ]]; then echo "TS.43 CONFORMANCE: ALL CHECKS PASS"; else echo "TS.43 CONFORMANCE: FAILURES"; fi
exit $fails
