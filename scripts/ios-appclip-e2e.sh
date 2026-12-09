#!/usr/bin/env bash
# The iOS SDK's SIM-based login (v2) through the App Clip round trip, end to end against the PACKAGED
# dists and the reference bank login backend: the bank app's AppClipOperatorTokenSource, the operator
# App Clip's AppClipTokenResponder (whose token client asks sas-ecs for a lab operator token), and the
# bank backend presenting that token to sas-camara (JWT bearer, sub=operatortoken:...).
#
#   mvn -o -f sdk/pom.xml package -DskipTests    # bank-backend + ue-android classes
#   ./scripts/package-dist.sh all                 # dist/ + dist-ecs/
#   ./scripts/ios-appclip-e2e.sh                  # prints IOS APP CLIP E2E: ALL PASS
#
# The Swift tests run in the swift:5.10-jammy image with --network host, so everything listens on the
# HOST loopback (127.0.0.1): sas-camara :8085, sas-ecs :8095, the backend on IOS_E2E_BANK_PORT (18081).
# Refuses to start when one of those ports is taken. On Linux the network path (v1) cannot pin a
# cellular interface: the unusable-token run asserts the fallback reached v1 and stopped there with
# cellular_unavailable. Leaves nothing running.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="${SAS_DIST_DIR:-$ROOT/dist}"
DIST_ECS="${SAS_ECS_DIST_DIR:-$ROOT/dist-ecs}"
BANK_PORT="${IOS_E2E_BANK_PORT:-18081}"
IMAGE="${IOS_E2E_SWIFT_IMAGE:-swift:5.10-jammy}"
LOGS="$ROOT/target/ios-appclip-e2e"; rm -rf "$LOGS"; mkdir -p "$LOGS/classes"
JAVA_HOME="${JAVA_HOME:-$HOME/.local/share/mise/installs/java/zulu-25}"; export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"

for port in 8085 8095 "$BANK_PORT"; do
  if ss -Htln "sport = :$port" | grep -q .; then
    echo "port $port is already in use — stop whatever listens there first (nothing was started)"; exit 2
  fi
done
JACKSON=$(ls "$HOME"/.m2/repository/com/fasterxml/jackson/core/jackson-{databind,core,annotations}/2.*/jackson-*-2.*.jar 2>/dev/null \
  | grep -v -E 'sources|javadoc' | sort -V | awk -F/ '{k=$(NF-2)} {last[k]=$0} END {for (k in last) print last[k]}' | paste -sd:)
SDK_CP="$ROOT/sdk/bank-backend/target/classes:$ROOT/sdk/ue-android/target/classes:$JACKSON"
for need in "$DIST/run.sh" "$DIST_ECS/run.sh" "$ROOT/sdk/bank-backend/target/classes" "$ROOT/sdk/ue-android/target/classes"; do
  [[ -e "$need" ]] || { echo "missing $need — package the dists and the SDK classes first (see the header)"; exit 2; }
done
[[ -n "$JACKSON" ]] || { echo "no jackson-databind in ~/.m2 (any Quarkus build of this tree puts one there)"; exit 2; }
command -v docker >/dev/null || { echo "docker is needed for the Swift toolchain ($IMAGE)"; exit 2; }
javac -nowarn -d "$LOGS/classes" -cp "$SDK_CP" \
  "$ROOT"/scripts/sdk-e2e/login-backend/com/bank/login/*.java "$ROOT/scripts/sdk-e2e/LoginBackendE2E.java" \
  "$ROOT/scripts/sdk-e2e/Nv2Conformance.java" "$ROOT/scripts/sdk-e2e/CamaraTestPlan.java" 2>"$LOGS/javac.log" \
  || { cat "$LOGS/javac.log"; exit 2; }
CP="$LOGS/classes:$SDK_CP"
CLIENTS=$(java -cp "$CP" CamaraTestPlan --emit-clients "$LOGS/keys") || exit 2
SUBSCRIBERS=$(java -cp "$CP" LoginBackendE2E --emit-subscribers) || exit 2

stop() { [[ -n "$1" ]] || return 0; kill "$1" 2>/dev/null; for _ in $(seq 1 20); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.5; done; kill -9 "$1" 2>/dev/null; }
up() { for _ in $(seq 1 90); do [[ "$(curl -s -o /dev/null -w '%{http_code}' "$1")" == "${2:-200}" ]] && return 0; sleep 1; done; echo "DOWN $1"; exit 2; }
ecs_pid=""; cam_pid=""; bank_pid=""
trap 'stop "$bank_pid"; stop "$cam_pid"; stop "$ecs_pid"' EXIT

(cd "$DIST_ECS" && SAS_LOG_DIR="$LOGS/ecs-logs" SAS_ECS_LAB_SUBSCRIBERS_JSON="$SUBSCRIBERS" \
  SAS_JAVA_OPTS="-Dquarkus.http.host=127.0.0.1" exec ./run.sh) > "$LOGS/ecs.log" 2>&1 &
ecs_pid=$!
up http://127.0.0.1:8095/entitlement/status
# The gateway as scripts/login-backend-e2e.sh starts it (token validation, private_key_jwt, tenant keys).
(cd "$DIST" && SAS_LOG_DIR="$LOGS/camara-logs" SAS_JAVA_OPTS="-Dquarkus.http.host=127.0.0.1\
 -Dsas.security.token-validation-enabled=true -Dsas.security.accept-hs256=false\
 -Dsas.security.trust-amr-header=false -Dsas.security.enforce-api-keys=true\
 -Dsas.tenants.api-keys=plan=key-plan -Dsas.security.api-key=key-plan -Dsas.oauth.require-client-auth=true\
 -Dsas.oauth.authorize.trust-src-header=true -Dsas.qr.binding-code.mode=required\
 -Dsas.oauth.clients-json=$CLIENTS" exec ./run.sh) > "$LOGS/camara.log" 2>&1 &
cam_pid=$!
up http://127.0.0.1:8085/camara/health
java -cp "$CP" LoginBackendE2E --serve "$BANK_PORT" "$LOGS" > "$LOGS/bank.log" 2>&1 &
bank_pid=$!
up "http://127.0.0.1:$BANK_PORT/api/login/start" 405        # POST only: a GET answering 405 means it is up

(cd "$ROOT/sdk/ue-ios" && docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e UESDK_E2E_BANK="http://127.0.0.1:$BANK_PORT" -e UESDK_E2E_ECS="http://127.0.0.1:8095" \
  -v "$PWD":/w -w /w "$IMAGE" swift test --filter AppClipE2ETests) > "$LOGS/swift.log" 2>&1
rc=$?
grep -E "APP CLIP E2E:|error:|Test Case .*(passed|failed|skipped)|Executed" "$LOGS/swift.log" | sed 's/^/  /'
executed=$(grep -E "Executed [0-9]+ tests" "$LOGS/swift.log" | tail -1 | sed 's/^[[:space:]]*//')
if [[ $rc -eq 0 && "$executed" == "Executed 2 tests, with 0 failures"* ]] && ! grep -qE "skipped|SKIP" "$LOGS/swift.log"; then
  echo "IOS APP CLIP E2E: ALL PASS"
else
  echo "IOS APP CLIP E2E: FAILED (swift exit $rc; logs in $LOGS)"
  exit 1
fi
