#!/usr/bin/env bash
# The official CAMARA test plans (Gherkin), run against the PACKAGED dists:
#   Number Verification r4.2 (API v2.1.1)  docs/research/camara/r4.2/*.feature
#   SimSwap r4.3 (sim-swap v2.2.0)         docs/research/camara_sim_swap/r4.3/*.feature
#
#   MVN_OPTS=-o ./scripts/package-dist.sh all           # dists with the current code
#   mvn -o -f sdk/pom.xml package                       # bank-backend + ue-android classes
#   timeout 900 ./scripts/camara-test-plan.sh           # exit 0 = no FAIL and no scenario left out
#
# The runner (scripts/sdk-e2e/CamaraTestPlan.java) reads the scenario tags from the feature
# files and refuses to finish while one of them has no implementation. Output: one line per
# tag (PASS / FAIL / NOT APPLICABLE with the feature file's own condition), totals per
# operation and overall; the table is saved to target/camara-test-plan/report.txt.
#
# Env: SAS_DIST_DIR (default dist/), SAS_ECS_DIST_DIR (default dist-ecs/), JAVA_HOME (JDK 25).
#
# The gateway runs prod-shaped where it matters (as in camara-nv2-conformance.sh):
# private_key_jwt, ES256 only, connection-source network authentication, the amr header not
# trusted, a 20 s token lifetime so the expired-token scenarios are real, API keys enforced
# with one metered tenant for the 429 scenarios. sas-ecs runs the lab profile with the lab
# subscriber table the SIM Swap scenarios need. Two gateway runs: SIM-change history kept
# without a limit, then with a restricted monitored period (the scenarios the test plan
# reserves to such providers). Everything runs in a private user + network namespace; lo
# also carries 10.20.30.40, the address the lab resolver binds to +251911111111.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "${CTP_INNER:-}" != 1 ]]; then
  exec env CTP_INNER=1 unshare -rn "$0" "$@"
fi
ip link set lo up
ip addr add 10.20.30.40/32 dev lo

DIST="${SAS_DIST_DIR:-$ROOT/dist}"
DIST_ECS="${SAS_ECS_DIST_DIR:-$ROOT/dist-ecs}"
LOGS="$ROOT/target/camara-test-plan"
rm -rf "$LOGS"; mkdir -p "$LOGS"
JAVA_HOME="${JAVA_HOME:-$HOME/.local/share/mise/installs/java/zulu-25}"
export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"
CP="$ROOT/sdk/bank-backend/target/classes:$ROOT/sdk/ue-android/target/classes"
RUNNER="$ROOT/scripts/sdk-e2e/CamaraTestPlan.java"
TTL=20


for need in "$DIST/run.sh" "$DIST_ECS/run.sh" "$ROOT/sdk/bank-backend/target/classes" "$ROOT/sdk/ue-android/target/classes"; do
  [[ -e "$need" ]] || { echo "missing $need — package the dists and the SDK classes first (see the header)"; exit 2; }
done

CLIENTS=$(java -cp "$CP" "$RUNNER" --emit-clients "$LOGS/keys") || { echo "cannot generate client keys"; exit 2; }
SUBSCRIBERS=$(java -cp "$CP" "$RUNNER" --emit-subscribers) || { echo "cannot build the lab subscriber table"; exit 2; }
MONITORED_DAYS=$(java -cp "$CP" "$RUNNER" --emit-monitored-days) || { echo "cannot read the monitored period of the limited phase"; exit 2; }

ecs_pid=""
cam_pid=""
stop() {
  local p="$1"
  [[ -n "$p" ]] || return 0
  kill "$p" 2>/dev/null
  for _ in $(seq 1 20); do kill -0 "$p" 2>/dev/null || return 0; sleep 0.5; done
  kill -9 "$p" 2>/dev/null
}
cleanup() { stop "$cam_pid"; stop "$ecs_pid"; }
trap cleanup EXIT

up() {
  for _ in $(seq 1 90); do
    [[ "$(curl -s -o /dev/null -w '%{http_code}' "$1")" == 200 ]] && return 0
    sleep 1
  done
  echo "DOWN $1"; exit 2
}

# $1 = phase name, $2 = extra JVM options for that phase
start_gateway() {
  (cd "$DIST" && SAS_LOG_DIR="$LOGS/camara-logs-$1" SAS_JAVA_OPTS="\
 -Dsas.security.token-validation-enabled=true\
 -Dsas.security.accept-hs256=false\
 -Dsas.security.trust-amr-header=false\
 -Dsas.security.enforce-api-keys=true\
 -Dsas.tenants.api-keys=plan=key-plan,metered=key-metered\
 -Dsas.tenants.quota.metered=2\
 -Dsas.oauth.require-client-auth=true\
 -Dsas.oauth.authorize.trust-src-header=false\
 -Dsas.oauth.access-token-ttl-seconds=$TTL\
 -Dsas.oauth.clients-json=$CLIENTS $2" exec ./run.sh) > "$LOGS/camara-$1.log" 2>&1 &
  cam_pid=$!
  up http://127.0.0.1:8085/camara/health
}

(cd "$DIST_ECS" && SAS_LOG_DIR="$LOGS/ecs-logs" SAS_ECS_LAB_SUBSCRIBERS_JSON="$SUBSCRIBERS" exec ./run.sh) > "$LOGS/ecs.log" 2>&1 &
ecs_pid=$!
up http://127.0.0.1:8095/entitlement/status

echo "== phase unlimited: SIM-change history kept without a limit"
start_gateway unlimited ""
java -cp "$CP" "$RUNNER" --run "$ROOT" "$LOGS" "$TTL" unlimited || echo "phase unlimited: runner error"
stop "$cam_pid"

echo "== phase limited: sas.simswap.monitored-period-days=$MONITORED_DAYS"
start_gateway limited "-Dsas.simswap.monitored-period-days=$MONITORED_DAYS"
java -cp "$CP" "$RUNNER" --run "$ROOT" "$LOGS" "$TTL" limited || echo "phase limited: runner error"

echo
java -cp "$CP" "$RUNNER" --report "$ROOT" "$LOGS" | tee "$LOGS/report.txt"
rc=${PIPESTATUS[0]}
echo
echo "report: $LOGS/report.txt   logs: $LOGS"
exit "$rc"
