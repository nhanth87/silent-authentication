#!/usr/bin/env bash
# Bring the lab stack up for the QR hand-off contract probes.
#
#   ./scripts/qr-lab.sh up live             # real MAP transport (verdict = FALLBACK)
#   ./scripts/qr-lab.sh up live enforced    # + sas.security.enforce-api-keys (prod shape)
#   ./scripts/qr-lab.sh up enforced         # the same thing, short form
#   ./scripts/qr-lab.sh up lab              # lab evidence (verdict = APPROVED)
#   ./scripts/qr-lab.sh up live binding     # + sas.qr.binding-code.mode=required (prod)
#   ./scripts/qr-lab.sh down
#
# Env: SAS_DIST_DIR (default dist/), SAS_ECS_DIST_DIR (default dist-ecs/) — the
# packaged dists to run; QR_LAB_PER_NUMBER_MAX (default 50) — the per-number QR
# create limit. The request matrix opens ~20 sessions for the lab subscriber's
# number, above the lab default of 5, so the probes raise it; the matrix then
# drives a number of its own up to the limit and expects 429 TOO_MANY_REQUESTS.
#
# Then: python3 scripts/qr-request-matrix.py
#       python3 scripts/qr-tenant-probe.py     # only in the "enforced" shape
#
# The gateway always runs with token validation on, so a claim's tuple is never
# the lab default. The tuple headers the probes send are read because the lab
# application.properties sets sas.oauth.authorize.trust-src-header=true (this
# script plays the edge proxy). To see the claim identified by its connection:
#   QR_LAB_CAMARA_OPTS=-Dsas.oauth.authorize.trust-src-header=false ./scripts/qr-lab.sh up lab
#
# The stack binds fixed ports (8085, 8095, 8087, SCTP 2906). Several checkouts on
# one machine can each run it in a private network namespace:
#   unshare -rn bash -c 'ip link set lo up; ./scripts/qr-lab.sh up live; \
#     python3 scripts/qr-request-matrix.py; ./scripts/qr-lab.sh down'
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="${SAS_DIST_DIR:-$ROOT/dist}"
DIST_ECS="${SAS_ECS_DIST_DIR:-$ROOT/dist-ecs}"
LOGS="$ROOT/target/qr-contract"
mkdir -p "$LOGS"

CLIENTS='{"clients":[{"client_id":"bank-lab","token_endpoint_auth_method":"none","grant_types":["urn:openid:params:grant-type:ciba"],"redirect_uris":["https://bank.example/cb"],"scopes":["number-verification:verify","sim-swap:check"],"purposes":["dpv:FraudPreventionAndDetection"]}]}'

kill_tree() {   # stops the three processes THIS checkout started, and only those
  local pid cmd
  for pid in $(pgrep -f 'quarkus-run.jar|sas-jss7-testapp' 2>/dev/null); do
    [ "$pid" = "$$" ] && continue
    cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)"
    # Matched on this checkout's own absolute paths: another checkout of the same
    # repository (a second worktree) may be running its own stack.
    case "$cmd" in
      *"$DIST/quarkus-run.jar"*|*"$DIST_ECS/quarkus-run.jar"*|*"$ROOT/sas-jss7-testapp/target/"*)
        kill "$pid" 2>/dev/null ;;
    esac
  done
  sleep 5
}

wait_up() {     # $1 = url, $2 = label
  local i
  for i in $(seq 1 40); do
    if [ "$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' "$1")" = "200" ]; then
      echo "  $2 up"
      return 0
    fi
    sleep 2
  done
  echo "  $2 DID NOT COME UP"
  return 1
}

case "${1:-up}" in
  down)
    kill_tree
    echo "lab stack stopped"
    ;;
  up)
    kill_tree
    MODE="${2:-live}"
    SHAPE="${3:-}"
    if [ "$MODE" = "enforced" ] || [ "$MODE" = "binding" ]; then   # "up enforced" = "up live enforced"
      SHAPE="$MODE"
      MODE=live
    fi
    if [ "$MODE" = "live" ]; then
      ( cd "$DIST_ECS" && setsid env \
          SAS_TRANSPORT_MAP=jss7 SAS_TRANSPORT_AUTHVECTOR=map \
          SAS_BINDING_SOURCE_ORDER=map-smi \
          SAS_TRANSPORT_JSS7_CONFIG="$DIST_ECS/configs/ss7-ecs.json" \
          ./run.sh > "$LOGS/ecs.log" 2>&1 < /dev/null & )
      sleep 1
      ( cd "$LOGS" && setsid "$HOME/.local/share/mise/installs/java/zulu-25/bin/java" \
          --add-modules jdk.sctp \
          -jar "$ROOT/sas-jss7-testapp/target/sas-jss7-testapp.jar" \
          --listen-port 2906 --peer-port 2907 --http-port 8087 \
          > "$LOGS/sim.log" 2>&1 < /dev/null & )
    else
      ( cd "$DIST_ECS" && setsid env \
          SAS_TRANSPORT_AUTHVECTOR=map SAS_BINDING_SOURCE_ORDER=map-smi \
          SAS_TRANSPORT_JSS7_CONFIG="$DIST_ECS/configs/ss7-ecs.json" \
          ./run.sh > "$LOGS/ecs.log" 2>&1 < /dev/null & )
    fi
    # "enforced" turns on sas.security.enforce-api-keys with two tenants, the
    # shape application-prod.properties runs in.
    CAM_OPTS="-Dsas.security.token-validation-enabled=true -Dsas.oauth.clients-json=$CLIENTS"
    CAM_OPTS="$CAM_OPTS -Dsas.qr.create.per-number.max=${QR_LAB_PER_NUMBER_MAX:-50}"
    # "binding" = the production QR shape: the desktop shows a two-digit code the
    # phone must repeat (RFC 10027 §6.1.17).
    if [ "$SHAPE" = "binding" ]; then
      CAM_OPTS="$CAM_OPTS -Dsas.qr.binding-code.mode=required"
    fi
    if [ "$SHAPE" = "enforced" ]; then
      CAM_OPTS="$CAM_OPTS -Dsas.security.enforce-api-keys=true \
        -Dsas.security.api-key=own-key,stranger-key \
        -Dsas.tenants.api-keys=bank-a=own-key,bank-b=stranger-key"
    fi
    CAM_OPTS="$CAM_OPTS ${QR_LAB_CAMARA_OPTS:-}"
    ( cd "$DIST" && setsid env SAS_JAVA_OPTS="$CAM_OPTS" \
        ./run.sh > "$LOGS/camara.log" 2>&1 < /dev/null & )
    wait_up http://127.0.0.1:8095/entitlement/status sas-ecs
    wait_up http://127.0.0.1:8085/camara/health   sas-camara
    [ "$MODE" = "live" ] && wait_up http://127.0.0.1:8087/health hlr-sim
    ;;
esac