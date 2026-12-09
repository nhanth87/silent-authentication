#!/usr/bin/env bash
# The reference bank login backend of the SDK guides, end to end against the PACKAGED dists.
#
#   mvn -o -f sdk/pom.xml package -DskipTests    # bank-backend + ue-android classes
#   ./scripts/package-dist.sh all                 # dist/ + dist-ecs/
#   ./scripts/login-backend-e2e.sh                # prints LOGIN BACKEND E2E: ALL PASS
#
# Runs in a private user + network namespace (no root); lo also carries 10.20.30.40, the address
# the lab resolver binds to +251911111111. The gateway is started like production on the points
# the backend depends on: token validation, private_key_jwt, tenant API keys, QR binding code
# required. Leaves nothing running.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "${LBE_INNER:-}" != 1 ]]; then exec env LBE_INNER=1 unshare -rn "$0" "$@"; fi
ip link set lo up
ip addr add 10.20.30.40/32 dev lo
DIST="${SAS_DIST_DIR:-$ROOT/dist}"
DIST_ECS="${SAS_ECS_DIST_DIR:-$ROOT/dist-ecs}"
LOGS="$ROOT/target/login-backend-e2e"; rm -rf "$LOGS"; mkdir -p "$LOGS/classes"
JAVA_HOME="${JAVA_HOME:-$HOME/.local/share/mise/installs/java/zulu-25}"; export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"
JACKSON=$(ls "$HOME"/.m2/repository/com/fasterxml/jackson/core/jackson-{databind,core,annotations}/2.*/jackson-*-2.*.jar 2>/dev/null \
  | grep -v -E 'sources|javadoc' | sort -V | awk -F/ '{k=$(NF-2)} {last[k]=$0} END {for (k in last) print last[k]}' | paste -sd:)
SDK_CP="$ROOT/sdk/bank-backend/target/classes:$ROOT/sdk/ue-android/target/classes:$JACKSON"
for need in "$DIST/run.sh" "$DIST_ECS/run.sh" "$ROOT/sdk/bank-backend/target/classes" "$ROOT/sdk/ue-android/target/classes"; do
  [[ -e "$need" ]] || { echo "missing $need — package the dists and the SDK classes first (see the header)"; exit 2; }
done
[[ -n "$JACKSON" ]] || { echo "no jackson-databind in ~/.m2 (any Quarkus build of this tree puts one there)"; exit 2; }
javac -nowarn -d "$LOGS/classes" -cp "$SDK_CP" \
  "$ROOT"/scripts/sdk-e2e/login-backend/com/bank/login/*.java "$ROOT/scripts/sdk-e2e/LoginBackendE2E.java" \
  "$ROOT/scripts/sdk-e2e/Nv2Conformance.java" "$ROOT/scripts/sdk-e2e/CamaraTestPlan.java" 2>"$LOGS/javac.log" \
  || { cat "$LOGS/javac.log"; exit 2; }
CP="$LOGS/classes:$SDK_CP"
CLIENTS=$(java -cp "$CP" CamaraTestPlan --emit-clients "$LOGS/keys") || exit 2
SUBSCRIBERS=$(java -cp "$CP" LoginBackendE2E --emit-subscribers) || exit 2
stop() { [[ -n "$1" ]] || return 0; kill "$1" 2>/dev/null; for _ in $(seq 1 20); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.5; done; kill -9 "$1" 2>/dev/null; }
up() { for _ in $(seq 1 90); do [[ "$(curl -s -o /dev/null -w '%{http_code}' "$1")" == 200 ]] && return 0; sleep 1; done; echo "DOWN $1"; exit 2; }
ecs_pid=""; cam_pid=""
trap 'stop "$cam_pid"; stop "$ecs_pid"' EXIT
(cd "$DIST_ECS" && SAS_LOG_DIR="$LOGS/ecs-logs" SAS_ECS_LAB_SUBSCRIBERS_JSON="$SUBSCRIBERS" exec ./run.sh) > "$LOGS/ecs.log" 2>&1 &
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
java -cp "$CP" LoginBackendE2E --run "$LOGS"
