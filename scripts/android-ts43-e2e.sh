#!/usr/bin/env bash
# Android SDK: SilentLogin with the real GSMA TS.43 token source (Ts43TokenSource) end to end
# against the PACKAGED dists and the HLR simulator (lab only).
#
#   ./scripts/package-dist.sh all                          # dist/ + dist-ecs/
#   (cd sas-jss7-testapp && mvn -o package -DskipTests)    # the HLR simulator
#   mvn -o -f sdk/pom.xml test                             # SDK classes + the MILENAGE test card
#   ./scripts/android-ts43-e2e.sh                          # prints ANDROID TS.43 E2E: ALL PASS
#
# Inside a private user + network namespace (no root; lo also carries 10.20.30.40, the address
# the lab resolver binds to +251911111111, standing in for the cellular bearer):
#   * the HLR simulator (sas-jss7-testapp)  SCTP :2906, control :8087 — MILENAGE vectors for
#     IMSI 655010000000001 with K / OPc of 3GPP TS 35.208 test set 1
#   * sas-ecs (dist-ecs, :8095)             /ts43 with MAP SAI to the HLR; the number from a
#                                           subscriber file (IMSI -> MSISDN)
#   * sas-camara (dist, :8085)              started like scripts/login-backend-e2e.sh
#   * the reference login backend           scripts/sdk-e2e/login-backend on :18081 (in the driver)
# and runs scripts/sdk-e2e/Nv2AndroidE2E.java --ts43:
#   H  SilentLogin + Ts43TokenSource over the test card -> /api/login/operator-token -> SIM_BASED
#   I  a card with another subscriber's K -> no token -> v1 over the cell bearer -> NETWORK
#   J  a card whose SQN is ahead -> AUTS -> resync in the same HTTP session -> SIM_BASED
#
# Not a handset: the card is MILENAGE in software. What only a real phone proves is listed in
# sdk/ue-android/README.md ("A real v2 source: Ts43TokenSource"). Leaves nothing running.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "${AT43_INNER:-}" != 1 ]]; then exec env AT43_INNER=1 unshare -rn "$0" "$@"; fi
ip link set lo up
ip addr add 10.20.30.40/32 dev lo
DIST="${SAS_DIST_DIR:-$ROOT/dist}"
DIST_ECS="${SAS_ECS_DIST_DIR:-$ROOT/dist-ecs}"
HLR_JAR="$ROOT/sas-jss7-testapp/target/sas-jss7-testapp.jar"
LOGS="$ROOT/target/android-ts43-e2e"; rm -rf "$LOGS"; mkdir -p "$LOGS/classes" "$LOGS/hlr"
JAVA_HOME="${JAVA_HOME:-$HOME/.local/share/mise/installs/java/zulu-25}"; export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"
JACKSON=$(ls "$HOME"/.m2/repository/com/fasterxml/jackson/core/jackson-{databind,core,annotations}/2.*/jackson-*-2.*.jar 2>/dev/null \
  | grep -v -E 'sources|javadoc' | sort -V | awk -F/ '{k=$(NF-2)} {last[k]=$0} END {for (k in last) print last[k]}' | paste -sd:)
SDK_CP="$ROOT/sdk/bank-backend/target/classes:$ROOT/sdk/ue-android/target/classes:$ROOT/sdk/ue-android/target/test-classes:$JACKSON"
for need in "$DIST/run.sh" "$DIST_ECS/run.sh" "$HLR_JAR" "$ROOT/sdk/bank-backend/target/classes" \
            "$ROOT/sdk/ue-android/target/test-classes/et/restlink/uesdk/android/MilenageCard.class"; do
  [[ -e "$need" ]] || { echo "missing $need — build first (see the header)"; exit 2; }
done
[[ -n "$JACKSON" ]] || { echo "no jackson-databind in ~/.m2 (any Quarkus build of this tree puts one there)"; exit 2; }
javac -nowarn -d "$LOGS/classes" -cp "$SDK_CP" \
  "$ROOT"/scripts/sdk-e2e/login-backend/com/bank/login/*.java "$ROOT/scripts/sdk-e2e/Nv2AndroidE2E.java" \
  "$ROOT/scripts/sdk-e2e/Nv2Conformance.java" "$ROOT/scripts/sdk-e2e/CamaraTestPlan.java" 2>"$LOGS/javac.log" \
  || { cat "$LOGS/javac.log"; exit 2; }
CP="$LOGS/classes:$SDK_CP"
CLIENTS=$(java -cp "$CP" CamaraTestPlan --emit-clients "$LOGS/keys") || exit 2
SUBSCRIBERS=$(java -cp "$CP" Nv2AndroidE2E --emit-subscribers x) || exit 2
# The IMSI -> MSISDN source of /ts43: a TS.43 device sends no number.
printf '{"655010000000001":"+251911111111"}\n' >"$LOGS/subscribers.json"

stop() { [[ -n "$1" ]] || return 0; kill "$1" 2>/dev/null; for _ in $(seq 1 20); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.5; done; kill -9 "$1" 2>/dev/null; }
up() { for _ in $(seq 1 90); do [[ "$(curl -s -o /dev/null -w '%{http_code}' "$1")" == 200 ]] && return 0; sleep 1; done; echo "DOWN $1"; exit 2; }
hlr_pid=""; ecs_pid=""; cam_pid=""
trap 'stop "$cam_pid"; stop "$ecs_pid"; stop "$hlr_pid"' EXIT

(cd "$LOGS/hlr" && exec java --add-modules jdk.sctp -jar "$HLR_JAR" \
  --listen-port 2906 --peer-port 2907 --http-port 8087) > "$LOGS/hlr.log" 2>&1 &
hlr_pid=$!
up http://127.0.0.1:8087/health
(cd "$DIST_ECS" && SAS_LOG_DIR="$LOGS/ecs-logs" SAS_ECS_LAB_SUBSCRIBERS_JSON="$SUBSCRIBERS" \
  SAS_TRANSPORT_AUTHVECTOR=map SAS_BINDING_SOURCE_ORDER=db \
  SAS_TRANSPORT_JSS7_CONFIG="$DIST_ECS/configs/ss7-ecs.json" \
  SAS_JAVA_OPTS="-Dsas.binding.subscriber-db-path=$LOGS/subscribers.json -Dsas.ecs.ts43.home-plmns=655-01\
 -Dsas.ecs.ts43.limit.per-imsi=8" exec ./run.sh) > "$LOGS/ecs.log" 2>&1 &
ecs_pid=$!
up http://127.0.0.1:8095/entitlement/status
(cd "$DIST" && SAS_LOG_DIR="$LOGS/camara-logs" SAS_JAVA_OPTS="\
 -Dsas.security.token-validation-enabled=true -Dsas.security.accept-hs256=false\
 -Dsas.security.trust-amr-header=false -Dsas.security.enforce-api-keys=true\
 -Dsas.tenants.api-keys=plan=key-plan -Dsas.security.api-key=key-plan -Dsas.oauth.require-client-auth=true\
 -Dsas.oauth.authorize.trust-src-header=true -Dsas.qr.binding-code.mode=required\
 -Dsas.oauth.clients-json=$CLIENTS" exec ./run.sh) > "$LOGS/camara.log" 2>&1 &
cam_pid=$!
up http://127.0.0.1:8085/camara/health
# Wait for the M3UA association sas-ecs -> HLR simulator before the first vector fetch.
for _ in $(seq 1 60); do
  grep -qiE 'ASP.*ACTIVE|AS is active|stack started' "$LOGS/ecs.log" "$LOGS"/ecs-logs/*.log 2>/dev/null && break
  sleep 1
done
sleep 5

rc=0
java -cp "$CP" Nv2AndroidE2E --ts43 "$LOGS" | tee "$LOGS/driver.log"
[[ ${PIPESTATUS[0]} == 0 ]] || rc=1
echo
echo "== the HLR simulator's view (vectors issued; no subscriber data)"
curl -s http://127.0.0.1:8087/subscribers | grep -oE '"issuedVectors":[0-9]+' | head -1
if [[ $rc == 0 ]]; then echo "ANDROID TS.43 E2E: ALL PASS"; else echo "ANDROID TS.43 E2E: FAILURES (logs under $LOGS)"; fi
exit $rc
