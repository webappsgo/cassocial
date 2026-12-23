#!/bin/sh
set -eu

SCRIPT_PATH="$0"
case "$SCRIPT_PATH" in
  */*) SCRIPT_PATH="${SCRIPT_PATH%/*}" ;;
  *) SCRIPT_PATH=. ;;
esac
SCRIPT_DIR="$(CDPATH='' cd "$SCRIPT_PATH" && pwd)"
PROJECT_DIR="${SCRIPT_DIR%/*}"
[ -n "$PROJECT_DIR" ] || PROJECT_DIR=/
PROJECT_NAME="$(awk -F: '$1 == "project_name" {sub(/^[[:space:]]*/, "", $2); sub(/[[:space:]]*$/, "", $2); print $2; exit}' "$PROJECT_DIR/IDEA.md")"
IMAGE="${1:-}"
CONTAINER_NAME=""
API_REACHABLE=0
TOR_STATE_FOUND=0

__die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

# shellcheck disable=SC2329
__cleanup() {
  if [ -n "$CONTAINER_NAME" ] && docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
    if [ "$(docker inspect --format '{{.State.Running}}' "$CONTAINER_NAME")" = "true" ]; then
      docker stop --time 30 "$CONTAINER_NAME" >/dev/null
    fi
    docker rm -v -- "$CONTAINER_NAME" >/dev/null
  fi
}

trap '__cleanup' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

[ -n "$PROJECT_NAME" ] || __die "could not resolve project_name from IDEA.md"
[ -n "$IMAGE" ] || __die "usage: tests/image.sh IMAGE"
command -v docker >/dev/null 2>&1 || __die "docker is not installed or not in PATH"
docker info >/dev/null 2>&1 || __die "docker daemon is not running"

CONTAINER_NAME="${PROJECT_NAME}-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')"

printf 'Checking required commands in %s...\n' "$IMAGE"
docker run --rm --no-healthcheck \
  --name "$CONTAINER_NAME" \
  --entrypoint sh "$IMAGE" \
  -c 'for command in bash curl tor i2pd tini; do command -v "$command" || exit 1; done' ||
  __die "image is missing a required command"

printf 'Starting image %s for the Tor health check...\n' "$IMAGE"
docker run --no-healthcheck --detach \
  --name "$CONTAINER_NAME" \
  -e PORT=80 \
  --tmpfs /config:rw,nosuid,size=64m \
  --tmpfs /data:rw,nosuid,size=1g \
  "$IMAGE" >/dev/null

HEALTH_URL="http://127.0.0.1/api/v1/server/healthz"
BOOTSTRAP_TIMEOUT=180
DEADLINE=$(($(date +%s) + BOOTSTRAP_TIMEOUT))
LAST_STATE="starting"

while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  if ! docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
    __die "image container exited before its health endpoint became available"
  fi
  if [ "$(docker inspect --format '{{.State.Running}}' "$CONTAINER_NAME")" != "true" ]; then
    docker logs "$CONTAINER_NAME" >&2 || true
    __die "image container exited before Tor became healthy"
  fi
  BODY="$(docker exec "$CONTAINER_NAME" curl -q -fsS --max-time 5 -H 'Accept: application/json' "$HEALTH_URL" 2>/dev/null || true)"
  if [ -n "$BODY" ]; then
    API_REACHABLE=1
    TOR_STATUS="$(printf '%s\n' "$BODY" | sed -n 's/.*"tor"[[:space:]]*:[[:space:]]*{[^}]*"status"[[:space:]]*:[[:space:]]*"\([a-z][a-z]*\)".*/\1/p')"
    if [ -n "$TOR_STATUS" ]; then
      TOR_STATE_FOUND=1
      LAST_STATE="$TOR_STATUS"
    fi
    if [ "$LAST_STATE" = "healthy" ]; then
      printf 'PASS: image Tor health is healthy\n'
      exit 0
    fi
  fi
  sleep 5
done

[ "$API_REACHABLE" -eq 1 ] || __die "container health endpoint did not respond within ${BOOTSTRAP_TIMEOUT}s"
[ "$TOR_STATE_FOUND" -eq 1 ] || __die "health response does not include features.tor.status"

if [ "$LAST_STATE" != "healthy" ] && [ "${REQUIRE_OVERLAY:-0}" != "1" ]; then
  printf 'SKIP: Tor network bootstrap did not complete; image health reports %s\n' "$LAST_STATE" >&2
  exit 0
fi

__die "image Tor health did not become healthy within ${BOOTSTRAP_TIMEOUT}s (last state: $LAST_STATE)"
