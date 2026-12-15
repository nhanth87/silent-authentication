#!/usr/bin/env bash
# Silent Auth — the CAMARA fraud-signal APIs of sas-camara end to end, with pcap:
#   bank (curl, 2-legged client_credentials tokens) → sas-camara :8085 → sas-ecs :8095
#   → HLR simulator over MAP (ATI, ATSI, SendIMSI) on SCTP.
#
#   SIM Swap 2.2.0, Device Swap 1.1.0, Call Forwarding Signal 0.5.0, Number Recycling 0.3.0,
#   KYC Tenure 0.3.0 (docs/design/fraud-signal-apis.md). The HLR simulator's control API
#   changes the network between calls: another IMSI (SIM swap), another IMEI (device swap),
#   forwarding services on.
#
# Runs in a private user + network namespace (no root). Needs the built modules:
#   mvn -o package (root) and (cd sas-jss7-testapp && mvn -o package -DskipTests)
# Usage: scripts/fraud-signals-smoke.sh [out-dir]
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$REPO/target/fraud-signals-smoke}"
JAVA="${JAVA_HOME:-$HOME/.local/share/mise/installs/java/zulu-25}/bin/java"
rm -rf "$OUT/hlr" "$OUT/ecs" "$OUT/camara"
mkdir -p "$OUT/hlr" "$OUT/ecs" "$OUT/camara"
OUT="$(cd "$OUT" && pwd)"
: >"$OUT/camara-answers.txt"

if [[ "${FRAUD_SMOKE_INNER:-}" != 1 ]]; then
  exec env FRAUD_SMOKE_INNER=1 unshare -rn "$0" "$OUT"
fi

ip link set lo up
tcpdump -i lo -s 0 -U -w "$OUT/fraud-signals-smoke.pcap" 'sctp or tcp port 8085 or tcp port 8095' \
  >"$OUT/tcpdump.log" 2>&1 &
TCPDUMP=$!
sleep 1

N=+251911111111
LAB='[{"msisdn":"+251911111111","imsi":"655010000000001","hasSim":true,"activation":{"hoursAgo":9000},
  "subscription":{"subscriberSinceDaysAgo":400,"numberAssignedDaysAgo":200,"contractType":"PAYM","evaluableFromDaysAgo":730}}]'
CLIENTS='{"clients":[{"client_id":"bank-lab","token_endpoint_auth_method":"none",
  "grant_types":["client_credentials"],"redirect_uris":["https://bank.example/cb"],
  "scopes":["sim-swap:check","sim-swap:retrieve-date","device-swap:check","device-swap:retrieve-date",
    "call-forwarding-signal:unconditional-forwarding:check","call-forwarding-signal:forwardings:retrieve",
    "number-recycling:check","kyc-tenure:check-tenure"],
  "purposes":["dpv:FraudPreventionAndDetection"]}]}'

(cd "$OUT/hlr" && exec "$JAVA" --add-modules jdk.sctp -Dsas.log.dir="$OUT/hlr" \
  -jar "$REPO/sas-jss7-testapp/target/sas-jss7-testapp.jar" \
  --listen-port 2906 --peer-port 2907 --http-port 8087 >"$OUT/hlr/stdout.log" 2>&1) &
HLR_PID=$!
(cd "$OUT/ecs" && SAS_TRANSPORT_AUTHVECTOR=map SAS_TRANSPORT_MAP=jss7 \
  SAS_BINDING_SOURCE_ORDER=map-smi SAS_ECS_SIM_CHANGE_SOURCE=lab,imsi-history \
  SAS_ECS_SUBSCRIPTION_SOURCE=lab SAS_ECS_LAB_SUBSCRIBERS_JSON="$(tr -d '\n ' <<<"$LAB")" \
  SAS_TRANSPORT_JSS7_CONFIG="$REPO/sas-ecs-host/src/main/resources/ss7-ecs.json" \
  exec "$JAVA" --add-modules jdk.sctp -Dquarkus.profile=lab -Dsas.log.dir="$OUT/ecs" \
  -jar "$REPO/sas-ecs-host/target/quarkus-app/quarkus-run.jar" >"$OUT/ecs/stdout.log" 2>&1) &
ECS_PID=$!
(cd "$OUT/camara" && exec "$JAVA" -Dquarkus.profile=lab -Dsas.log.dir="$OUT/camara" \
  -Dsas.security.token-validation-enabled=true -Dsas.security.accept-hs256=false \
  "-Dsas.oauth.clients-json=$(tr -d '\n ' <<<"$CLIENTS")" \
  -jar "$REPO/sas-host/target/quarkus-app/quarkus-run.jar" >"$OUT/camara/stdout.log" 2>&1) &
CAM_PID=$!
cleanup() {
  kill "$CAM_PID" "$ECS_PID" "$HLR_PID" 2>/dev/null || true
  wait "$CAM_PID" "$ECS_PID" "$HLR_PID" 2>/dev/null || true
  pkill -f -- "-Dsas.log.dir=$OUT" 2>/dev/null || true
  kill "$TCPDUMP" 2>/dev/null || true
  wait "$TCPDUMP" 2>/dev/null || true
}
trap cleanup EXIT

for url in http://127.0.0.1:8087/health http://127.0.0.1:8095/entitlement/status http://127.0.0.1:8085/camara/health; do
  for _ in $(seq 1 90); do curl -fs -o /dev/null "$url" 2>/dev/null && break; sleep 1; done
done
for _ in $(seq 1 60); do
  grep -qiE 'ASP.*ACTIVE|AS is active|stack started' "$OUT/ecs/stdout.log" 2>/dev/null && break
  sleep 1
done
sleep 5

C=http://127.0.0.1:8085
fails=0
oks=0
# tok <scope> → a fresh 2-legged token (a token serves one call)
tok() {
  curl -sS -X POST "$C/token" -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-urlencode grant_type=client_credentials --data-urlencode client_id=bank-lab \
    --data-urlencode "scope=dpv:FraudPreventionAndDetection $1" | sed -nE 's/.*"access_token":"([^"]+)".*/\1/p'
}
# api <path> <scope> <body> [token] → "<status> <body>"
api() {
  local t="${4:-$(tok "$2")}"
  curl -sS -o "$OUT/resp.json" -w '%{http_code}' -X POST "$C$1" -H 'Content-Type: application/json' \
    -H "Authorization: Bearer $t" -H "x-correlator: smoke-$RANDOM$RANDOM" -d "$3"
  printf ' %s' "$(cat "$OUT/resp.json")"
  { cat "$OUT/resp.json"; echo; } >>"$OUT/camara-answers.txt"
}
expect() { # label haystack needle...
  local label=$1 hay=$2; shift 2
  for needle in "$@"; do
    if [[ "$hay" != *"$needle"* ]]; then echo "   FAIL $label -> $hay"; fails=$((fails + 1)); return; fi
  done
  echo "   OK   $label"; oks=$((oks + 1))
}
hlr() { curl -fsS -o /dev/null -X POST http://127.0.0.1:8087/subscriber -H 'Content-Type: application/json' -d "$1"; }
day() { date -u -d "$1 days" +%F; }
P="{\"phoneNumber\":\"$N\"}"
U='{"phoneNumber":"+251900000000"}'

echo "== SIM Swap 2.2.0 (IMSI history)"
expect "first look: history starts now, a 240 h window has no answer -> 404" \
  "$(api /sim-swap/v2/check sim-swap:check "$P")" "404 " IDENTIFIER_NOT_FOUND
expect "retrieve-date under one day of history -> 404" \
  "$(api /sim-swap/v2/retrieve-date sim-swap:retrieve-date "$P")" "404 "
hlr "{\"msisdn\":\"$N\",\"imsi\":\"655019999999999\"}"
expect "after a new IMSI for the number -> swapped:true" \
  "$(api /sim-swap/v2/check sim-swap:check "{\"phoneNumber\":\"$N\",\"maxAge\":24}")" '200 {"swapped":true}'
expect "retrieve-date gives the change" \
  "$(api /sim-swap/v2/retrieve-date sim-swap:retrieve-date "$P")" '200 {"latestSimChange":"'

echo "== Device Swap 1.1.0 (ATI IMEI history)"
expect "first look -> 404 (history shorter than maxAge)" \
  "$(api /device-swap/v1/check device-swap:check "$P")" "404 " IDENTIFIER_NOT_FOUND
hlr "{\"msisdn\":\"$N\",\"imei\":\"3569380356438001\"}"
expect "software version only -> still no device change on record (404 for a 240 h window)" \
  "$(api /device-swap/v1/check device-swap:check "$P")" "404 "
hlr "{\"msisdn\":\"$N\",\"imei\":\"354000000000017\"}"
expect "another handset -> swapped:true (48 h)" \
  "$(api /device-swap/v1/check device-swap:check "{\"phoneNumber\":\"$N\",\"maxAge\":48}")" '200 {"swapped":true}'
expect "retrieve-date gives the change (under /camara too)" \
  "$(api /camara/device-swap/v1/retrieve-date device-swap:retrieve-date "$P")" '200 {"latestDeviceChange":"'
expect "maxAge not an integer -> 400 INVALID_ARGUMENT" \
  "$(api /device-swap/v1/check device-swap:check "{\"phoneNumber\":\"$N\",\"maxAge\":\"12\"}")" "400 " INVALID_ARGUMENT
expect "maxAge 2401 -> 400 OUT_OF_RANGE" \
  "$(api /device-swap/v1/check device-swap:check "{\"phoneNumber\":\"$N\",\"maxAge\":2401}")" "400 " OUT_OF_RANGE
expect "unknown number -> 404" "$(api /device-swap/v1/check device-swap:check "$U")" "404 "

echo "== Call Forwarding Signal 0.5.0 (ATSI)"
expect "CFU off -> active:false" \
  "$(api /call-forwarding-signal/v0.5/check-unconditional-forwarding call-forwarding-signal:unconditional-forwarding:check "$P")" \
  '200 {"active":false}'
expect "nothing forwarded -> [inactive]" \
  "$(api /call-forwarding-signal/v0.5/retrieve-forwardings call-forwarding-signal:forwardings:retrieve "$P")" '200 ["inactive"]'
hlr "{\"msisdn\":\"$N\",\"cfb\":true,\"cfnrc\":true}"
expect "CFB + CFNRc on -> the conditional services" \
  "$(api /call-forwarding-signal/v0.5/retrieve-forwardings call-forwarding-signal:forwardings:retrieve "$P")" \
  '200 ["conditional_busy","conditional_not_reachable"]'
hlr "{\"msisdn\":\"$N\",\"cfu\":true}"
expect "CFU on -> active:true" \
  "$(api /camara/call-forwarding-signal/v0.5/check-unconditional-forwarding call-forwarding-signal:unconditional-forwarding:check "$P")" \
  '200 {"active":true}'

echo "== Number Recycling 0.3.0 (number assigned 200 days ago, evaluable 730 days back)"
expect "reference date before the assignment -> recycled" \
  "$(api /number-recycling/v0.3/check number-recycling:check "{\"phoneNumber\":\"$N\",\"specifiedDate\":\"$(day -300)\"}")" \
  '200 {"phoneNumberRecycled":true}'
expect "reference date after the assignment -> not recycled" \
  "$(api /number-recycling/v0.3/check number-recycling:check "{\"phoneNumber\":\"$N\",\"specifiedDate\":\"$(day -100)\"}")" \
  '200 {"phoneNumberRecycled":false}'
expect "before the evaluable window -> 400 OUT_OF_RANGE" \
  "$(api /number-recycling/v0.3/check number-recycling:check "{\"phoneNumber\":\"$N\",\"specifiedDate\":\"$(day -800)\"}")" \
  "400 " OUT_OF_RANGE
expect "future date -> 400 OUT_OF_RANGE" \
  "$(api /number-recycling/v0.3/check number-recycling:check "{\"phoneNumber\":\"$N\",\"specifiedDate\":\"$(day 1)\"}")" \
  "400 " OUT_OF_RANGE
expect "no record -> 404" \
  "$(api /number-recycling/v0.3/check number-recycling:check '{"phoneNumber":"+251900000000","specifiedDate":"2025-01-01"}')" "404 "

echo "== KYC Tenure 0.3.0 (subscribed 400 days ago, PAYM)"
expect "tenure since 300 days ago -> true + PAYM" \
  "$(api /kyc-tenure/v0.3/check-tenure kyc-tenure:check-tenure "{\"phoneNumber\":\"$N\",\"tenureDate\":\"$(day -300)\"}")" \
  '200 {"tenureDateCheck":true,"contractType":"PAYM"}'
expect "tenure since 500 days ago -> false" \
  "$(api /kyc-tenure/v0.3/check-tenure kyc-tenure:check-tenure "{\"phoneNumber\":\"$N\",\"tenureDate\":\"$(day -500)\"}")" \
  '200 {"tenureDateCheck":false'
expect "before the threshold -> 400 OUT_OF_RANGE" \
  "$(api /kyc-tenure/v0.3/check-tenure kyc-tenure:check-tenure "{\"phoneNumber\":\"$N\",\"tenureDate\":\"$(day -800)\"}")" \
  "400 " OUT_OF_RANGE

echo "== gates"
expect "2-legged token, no phoneNumber -> 422 MISSING_IDENTIFIER" \
  "$(api /device-swap/v1/check device-swap:check '{}')" "422 " MISSING_IDENTIFIER
expect "a sibling scope -> 403 PERMISSION_DENIED" \
  "$(api /device-swap/v1/retrieve-date device-swap:check "$P")" "403 " PERMISSION_DENIED
T=$(tok kyc-tenure:check-tenure)
api /kyc-tenure/v0.3/check-tenure x "{\"phoneNumber\":\"$N\",\"tenureDate\":\"$(day -300)\"}" "$T" >/dev/null
expect "the same token again -> 401" \
  "$(api /kyc-tenure/v0.3/check-tenure x "{\"phoneNumber\":\"$N\",\"tenureDate\":\"$(day -300)\"}" "$T")" "401 "
expect "unknown body field -> 400 INVALID_ARGUMENT" \
  "$(api /device-swap/v1/check device-swap:check "{\"phoneNumber\":\"$N\",\"x\":1}")" "400 " INVALID_ARGUMENT

echo "== privacy and wire"
if grep -qE '6550[0-9]{11}|35[0-9]{13,14}' "$OUT/camara-answers.txt"; then
  echo "   FAIL an IMSI or IMEI reached a CAMARA answer"; fails=$((fails + 1))
else echo "   OK   no IMSI and no IMEI in $(wc -l <"$OUT/camara-answers.txt") CAMARA answers"; oks=$((oks + 1)); fi
kill "$TCPDUMP" 2>/dev/null || true; wait "$TCPDUMP" 2>/dev/null || true
opcount() { tshark -r "$OUT/fraud-signals-smoke.pcap" -Y "gsm_old.localValue == $1" 2>/dev/null | wc -l; }
ati=$(opcount 71); atsi=$(opcount 62); psi=$(opcount 70); sai=$(opcount 56)
if (( ati > 0 && atsi > 0 && psi == 0 && sai == 0 )); then
  echo "   OK   pcap: ATI ($ati) and ATSI ($atsi) to the own HLR, no PSI, no SAI"; oks=$((oks + 1))
else echo "   FAIL pcap: ATI=$ati ATSI=$atsi PSI=$psi SAI=$sai"; fails=$((fails + 1)); fi
echo
echo "pcap: $OUT/fraud-signals-smoke.pcap"
echo "FRAUD SIGNALS SMOKE: $oks OK, $fails FAIL"
exit $(( fails > 0 ))
