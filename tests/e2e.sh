#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(git rev-parse --show-toplevel)"
cd "$PROJECT_DIR"
PROJECT_NAME="$(basename "$PROJECT_DIR")"
PROJECT_ORG="$(basename "$(dirname "$PROJECT_DIR")")"
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
BINDIR="${BINDIR:-$PROJECT_TMP_DIR/go/bin}"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
TEST_ID="$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
NETWORK="${PROJECT_NAME}-${TEST_ID}-e2e-net"
CHROME_CONTAINER="${PROJECT_NAME}-${TEST_ID}-chrome"
TEST_CONTAINER="${PROJECT_NAME}-${TEST_ID}-e2e"
RUNTIME_ROOT="$PROJECT_TMP_DIR/runs"
RUNTIME_DIR=""
NETWORK_CREATED=0
CHROME_STARTED=0
TEST_STARTED=0
BUILD_VERSION="${VERSION:-}"
if [[ -z "$BUILD_VERSION" && -r "$PROJECT_DIR/release.txt" ]]; then
  BUILD_VERSION="$(tr -d '[:space:]' <"$PROJECT_DIR/release.txt")"
fi
if [[ -z "$BUILD_VERSION" ]]; then
  BUILD_VERSION="$(git -c safe.directory="$PROJECT_DIR" -C "$PROJECT_DIR" rev-parse --short=7 HEAD 2>/dev/null || printf devel)"
fi
BUILD_EPOCH="$(date -u +%s)"
COMMIT_ID="$(git -c safe.directory="$PROJECT_DIR" -C "$PROJECT_DIR" rev-parse --short=7 HEAD 2>/dev/null || printf N/A)"
OFFICIAL_SITE="$(if [[ -f "$PROJECT_DIR/site.txt" ]]; then cat "$PROJECT_DIR/site.txt"; else printf '%s' "${OFFICIAL_SITE:-}"; fi)"

cleanup() {
  local e2e_exit_code=$?
  trap - EXIT INT TERM
  if [ "$TEST_STARTED" -eq 1 ]; then
    docker stop "$TEST_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ -n "$RUNTIME_DIR" ]; then
    if [ "$e2e_exit_code" -eq 0 ]; then
      rm -r -- "$RUNTIME_DIR"
    else
      echo "E2E failure artifacts saved in $RUNTIME_DIR" >&2
    fi
  fi
  if [ "$CHROME_STARTED" -eq 1 ]; then
    docker stop "$CHROME_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ "$NETWORK_CREATED" -eq 1 ]; then
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
  fi
  exit "$e2e_exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

command -v docker >/dev/null 2>&1 || {
  echo "ERROR: docker is required for E2E tests" >&2
  exit 69
}

mkdir -p "$RUNTIME_ROOT"
RUNTIME_DIR="$(mktemp -d "$RUNTIME_ROOT/${INTERNAL_NAME}-XXXXXX")"
chmod 0700 "$RUNTIME_DIR"
mkdir -p "$GO_CACHE" "$GO_BUILD"

if [ "${E2E_SKIP_BUILD:-0}" = 1 ]; then
  if [ ! -x "$BINDIR/$PROJECT_NAME" ]; then
    echo "ERROR: E2E_SKIP_BUILD=1 requires an executable at $BINDIR/$PROJECT_NAME" >&2
    exit 2
  fi
  echo "Using the existing server and CLI binaries in $BINDIR/"
else
  echo "Building server and CLI with Docker..."
  mkdir -p "$BINDIR"
  docker run --rm --no-healthcheck \
    --name "${PROJECT_NAME}-${TEST_ID}-build" \
    --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" \
    -v "$PROJECT_DIR:/app" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
    -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
    -w /app \
    -e PROJECT_NAME="$PROJECT_NAME" -e PROJECT_TMP_DIR="$PROJECT_TMP_DIR" \
    -e BINDIR="$BINDIR" \
    -e BUILD_VERSION="$BUILD_VERSION" -e BUILD_EPOCH="$BUILD_EPOCH" \
    -e COMMIT_ID="$COMMIT_ID" -e OFFICIAL_SITE="$OFFICIAL_SITE" \
    -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
    -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
    casjaysdev/go:latest sh -c '
      set -e
      go mod tidy
      go mod download
      BUILD_LDFLAGS="-X main.Version=$BUILD_VERSION -X main.CommitID=$COMMIT_ID -X main.BuildEpoch=$BUILD_EPOCH -X main.OfficialSite=$OFFICIAL_SITE"
      BUILD_GCFLAGS="all=-N -l"
      go build -buildvcs=false -gcflags "$BUILD_GCFLAGS" -ldflags "$BUILD_LDFLAGS" -o "$BINDIR/$PROJECT_NAME" ./src
      go build -buildvcs=false -gcflags "$BUILD_GCFLAGS" -ldflags "$BUILD_LDFLAGS" -o "$BINDIR/$PROJECT_NAME-cli" ./src/client
    '
fi

if [[ "$BINDIR" = /* ]]; then
  HOST_BIN_DIR="$BINDIR"
else
  HOST_BIN_DIR="$PROJECT_DIR/$BINDIR"
fi
if [ ! -x "$HOST_BIN_DIR/$PROJECT_NAME" ]; then
  echo "ERROR: server binary is missing from $HOST_BIN_DIR" >&2
  exit 2
fi

docker network create --internal "$NETWORK" >/dev/null
NETWORK_CREATED=1
echo "Starting E2E test container..."
docker run --rm --name "$TEST_CONTAINER" --network "$NETWORK" -d \
  -v "$PROJECT_DIR:/app" -v "$HOST_BIN_DIR:/e2e-bin:ro" -v "$RUNTIME_DIR:/runtime" -w /app \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
  casjaysdev/go:latest sleep 3600 >/dev/null
TEST_STARTED=1
TEST_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$TEST_CONTAINER")"
if [ -z "$TEST_IP" ]; then
  echo "ERROR: could not determine the E2E test container address" >&2
  exit 1
fi
E2E_SERVER_PORT="${E2E_SERVER_PORT:-64517}"
E2E_PROXY_PORT="${E2E_PROXY_PORT:-64518}"

echo "Starting headless Chromium sidecar..."
docker run --rm --name "$CHROME_CONTAINER" --network "$NETWORK" -d \
  --entrypoint /bin/bash chromedp/headless-shell:latest -c '
    set -e
    { socat TCP6-LISTEN:9222,fork,ipv6only=0 TCP4:127.0.0.1:9223 || socat TCP4-LISTEN:9222,fork TCP4:127.0.0.1:9223; } &
    exec /headless-shell/headless-shell --no-sandbox --use-gl=angle --use-angle=swiftshader --remote-debugging-port=9223 "$@"
  ' e2e-chrome "--host-resolver-rules=MAP localhost $TEST_IP" >/dev/null
CHROME_STARTED=1
CHROME_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CHROME_CONTAINER")"
if [ -z "$CHROME_IP" ]; then
  echo "ERROR: could not determine the Chromium sidecar address" >&2
  exit 1
fi

echo "Running SSR, no-JS, and full-browser E2E tiers..."
chrome_ready=0
attempt=0
while [ "$attempt" -lt 30 ]; do
  attempt=$((attempt + 1))
  if docker exec "$TEST_CONTAINER" curl -fsS --max-time 2 "http://$CHROME_IP:9222/json/version" >/dev/null 2>&1; then
    chrome_ready=1
    break
  fi
  sleep 1
done
if [ "$chrome_ready" -ne 1 ]; then
  docker logs "$CHROME_CONTAINER" >&2
  echo "ERROR: headless Chromium did not become ready" >&2
  exit 1
fi
docker exec "$TEST_CONTAINER" env \
  E2E_APP_BIN="/e2e-bin/${PROJECT_NAME}" E2E_RUNTIME_DIR=/runtime \
  E2E_CHROME_WS="ws://${CHROME_IP}:9222" E2E_TEST_HOST="$TEST_IP" E2E_BROWSER_HOST=localhost E2E_SERVER_PORT="$E2E_SERVER_PORT" E2E_PROXY_PORT="$E2E_PROXY_PORT" \
  GOPATH=/usr/local/share/go GOMODCACHE=/usr/local/share/go/pkg/mod GOCACHE=/usr/local/share/go/cache \
  go test -tags e2e -count=1 -timeout=30m "$@" ./tests/e2e/...
