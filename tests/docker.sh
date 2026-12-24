#!/usr/bin/env bash
# Build Cassocial in Docker and exercise its compiled binaries in Alpine.
set -euo pipefail

SCRIPT_PATH="${BASH_SOURCE[0]}"
SCRIPT_DIR="${SCRIPT_PATH%/*}"
[[ "$SCRIPT_DIR" != "$SCRIPT_PATH" ]] || SCRIPT_DIR=.
SCRIPT_DIR="$(cd "$SCRIPT_DIR" && pwd)"
PROJECT_DIR="${SCRIPT_DIR%/*}"
__project_value() {
  awk -F: -v key="$1" '$1 == key {sub(/^[[:space:]]*/, "", $2); sub(/[[:space:]]*$/, "", $2); print $2; exit}' "$PROJECT_DIR/IDEA.md"
}
PROJECT_NAME="$(__project_value project_name)"
PROJECT_ORG="$(__project_value project_org)"
INTERNAL_NAME="$(__project_value internal_name)"
BIN_DIR="${BINDIR:-}"
PROJECT_TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$PROJECT_TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
BIN_DIR="$PROJECT_TMP_DIR/go/bin"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
TEMP_ROOT="$PROJECT_TMP_DIR/runs"
TEST_DIR=""
TEST_CONTAINER=""
TEST_NETWORK=""
BUILD_VERSION="${VERSION:-}"
if [[ -z "$BUILD_VERSION" && -r "$PROJECT_DIR/release.txt" ]]; then
  BUILD_VERSION="$(tr -d '[:space:]' <"$PROJECT_DIR/release.txt")"
fi
if [[ -z "$BUILD_VERSION" ]]; then
  BUILD_VERSION="$(git -c safe.directory="$PROJECT_DIR" -C "$PROJECT_DIR" rev-parse --short=7 HEAD 2>/dev/null || printf devel)"
fi
BUILD_EPOCH="$(date -u +%s)"
COMMIT_ID="$(git -c safe.directory="$PROJECT_DIR" -C "$PROJECT_DIR" rev-parse --short=7 HEAD 2>/dev/null || printf N/A)"
if [[ -f "$PROJECT_DIR/site.txt" ]]; then
  OFFICIAL_SITE="$(<"$PROJECT_DIR/site.txt")"
else
  OFFICIAL_SITE="${OFFICIAL_SITE:-}"
fi

__die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

__cleanup() {
  if [[ -n "$TEST_CONTAINER" ]]; then
    docker rm -f -v -- "$TEST_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [[ -n "$TEST_NETWORK" ]]; then
    docker network rm -- "$TEST_NETWORK" >/dev/null 2>&1 || true
  fi
  if [[ -n "$TEST_DIR" && -d "$TEST_DIR" ]]; then
    rm -rf -- "$TEST_DIR"
  fi
}

trap __cleanup EXIT INT TERM

[[ -n "$PROJECT_NAME" && -n "$PROJECT_ORG" && -n "$INTERNAL_NAME" ]] || __die "could not resolve project variables from IDEA.md"
command -v docker >/dev/null 2>&1 || __die "docker is not installed or not in PATH"
docker info >/dev/null 2>&1 || __die "docker daemon is not running"

mkdir -p "$TEMP_ROOT" "$GO_CACHE" "$GO_BUILD"
TEST_DIR="$(mktemp -d "$TEMP_ROOT/${INTERNAL_NAME}-XXXXXX")"
TEST_NETWORK="${PROJECT_NAME}-test-net-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
docker network create --driver bridge "$TEST_NETWORK" >/dev/null

printf 'Building %s server and CLI with Docker...\n' "$PROJECT_NAME"
mkdir -p "$BIN_DIR"
docker run --rm --no-healthcheck \
  --network "$TEST_NETWORK" \
  --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
  --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" \
  -v "$PROJECT_DIR:/app" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app \
  -e PROJECT_NAME="$PROJECT_NAME" -e PROJECT_TMP_DIR="$PROJECT_TMP_DIR" \
  -e BINDIR="$BIN_DIR" \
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

if [[ "$BIN_DIR" = /* ]]; then
  HOST_BIN_DIR="$BIN_DIR"
else
  HOST_BIN_DIR="$PROJECT_DIR/$BIN_DIR"
fi
[[ -x "$HOST_BIN_DIR/$PROJECT_NAME" ]] || __die "server binary is missing from $HOST_BIN_DIR"
[[ -x "$HOST_BIN_DIR/$PROJECT_NAME-cli" ]] || __die "CLI binary is missing from $HOST_BIN_DIR"

printf -v TEST_SUFFIX '%08x' "$RANDOM"
TEST_CONTAINER="${PROJECT_NAME}-${TEST_SUFFIX}"

docker run -i --rm --name "$TEST_CONTAINER" \
  --network "$TEST_NETWORK" \
  --memory="${DOCKER_MEM:-4g}" --cpus="${DOCKER_CPUS:-2}" \
  -v "$HOST_BIN_DIR:/app:ro" \
  -v "$TEST_DIR:/runtime" \
  -e PROJECT_NAME="$PROJECT_NAME" \
  -e DOMAIN=example.com \
  -e I2P_WAIT="${I2P_WAIT:-600}" \
  -e TOR_WAIT="${TOR_WAIT:-300}" \
  -e REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" \
  alpine:latest sh -c 'apk add --no-cache bash >/dev/null && exec bash -s' <<'CONTAINER_SCRIPT'
set -euo pipefail

apk add --no-cache bash curl file jq tor i2pd tzdata ca-certificates util-linux-misc >/dev/null
FAILURES=0
BASE_URL="http://127.0.0.1:64580"
API_URL="$BASE_URL/api/v1"
SERVER_PID=""

__fail() {
	printf 'FAIL: %s\n' "$*" >&2
	FAILURES=$((FAILURES + 1))
}

__check() {
	if "$@"; then
		printf 'PASS: %s\n' "$1"
	else
		__fail "$*"
	fi
}

__cleanup() {
	if [[ -n "$SERVER_PID" ]]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
}
trap __cleanup EXIT INT TERM

__wait_for_health() {
	local attempts="${1:-60}"
	local count
	for ((count = 0; count < attempts; count++)); do
		if curl -q -fsS "$API_URL/server/healthz" >/dev/null 2>&1; then
			return 0
		fi
		sleep 1
	done
	return 1
}

__wait_for_overlay() {
	local feature="$1"
	local seconds="$2"
	local count
	for ((count = 0; count < seconds; count++)); do
		if curl -q -fsS -H 'Accept: application/json' "$API_URL/server/healthz" | jq -e ".features.${feature}.status == \"healthy\"" >/dev/null 2>&1; then
			return 0
		fi
		sleep 1
	done
	return 1
}

printf '%s\n' '=== Binary checks ==='
__check /app/"$PROJECT_NAME" --version
__check /app/"$PROJECT_NAME" --help
__check /app/"$PROJECT_NAME-cli" --version
__check /app/"$PROJECT_NAME-cli" --help
file /app/"$PROJECT_NAME" | grep -- 'ELF' >/dev/null || __fail 'server binary is not an ELF executable'
file /app/"$PROJECT_NAME-cli" | grep -- 'ELF' >/dev/null || __fail 'CLI binary is not an ELF executable'
cp /app/"$PROJECT_NAME" /runtime/renamed-server
chmod 0700 /runtime/renamed-server
/runtime/renamed-server --help 2>&1 | grep -- 'renamed-server' >/dev/null || __fail 'renamed server help did not use its executable name'
cp /app/"$PROJECT_NAME-cli" /runtime/renamed-cli
chmod 0700 /runtime/renamed-cli
/runtime/renamed-cli --help 2>&1 | grep -- 'renamed-cli' >/dev/null || __fail 'renamed CLI help did not use its executable name'

printf '%s\n' '=== Starting server ==='
mkdir -p /runtime/config /runtime/data /runtime/log
chmod 0711 /runtime
chmod 0700 /runtime/config /runtime/data /runtime/log
install -m 0600 /dev/null /runtime/server.log
DOMAIN=example.com /app/"$PROJECT_NAME" \
	--config /runtime/config \
	--data /runtime/data \
	--log /runtime/log \
	--address 127.0.0.1 \
	--port 64580 > /runtime/server.log 2>&1 &
SERVER_PID=$!
if ! __wait_for_health 90; then
	__fail 'server did not answer health checks'
	[[ "$FAILURES" -eq 0 ]] || exit 1
fi

printf '%s\n' '=== Startup banner ==='
for ((banner_wait = 0; banner_wait < 10; banner_wait++)); do
	if grep -Fq -- "$PROJECT_NAME: " /runtime/server.log && grep -Fq -- 'Setup URL: ' /runtime/server.log; then
		break
	fi
	sleep 1
done
banner_start="$(grep -nF -- "$PROJECT_NAME: " /runtime/server.log | head -n1 | cut -d: -f1 || true)"
banner_started="$(grep -nF -- 'started on ' /runtime/server.log | head -n1 | cut -d: -f1 || true)"
banner_setup="$(grep -nF -- 'Setup URL: ' /runtime/server.log | head -n1 | cut -d: -f1 || true)"
if [[ -z "$banner_start" || -z "$banner_started" || -z "$banner_setup" ]]; then
	__fail 'startup banner is missing its version, start time, or first-run setup URL'
	printf 'banner line numbers: start=%s started=%s setup=%s\n' "$banner_start" "$banner_started" "$banner_setup"
	sed -n '1,100p' /runtime/server.log
else
	for expected_line in "$PROJECT_NAME: " 'mode: ' 'running as: ' 'token: ' 'started on ' 'Setup URL: '; do
		line_count="$(grep -Fc -- "$expected_line" /runtime/server.log)"
		if [[ "$line_count" -ne 1 ]]; then
			__fail "startup banner line '$expected_line' appeared $line_count times"
			break
		fi
	done
	if (( banner_start >= banner_started || banner_started >= banner_setup )); then
		__fail 'startup banner lines are out of order'
	fi
	listening_line="$(grep -nF -- 'Listening on ' /runtime/server.log | head -n1 | cut -d: -f1 || true)"
	mode_line="$(grep -nF -- 'Mode: ' /runtime/server.log | head -n1 | cut -d: -f1 || true)"
	if [[ -z "$listening_line" || -z "$mode_line" ]] || (( listening_line <= banner_setup || mode_line <= banner_setup )); then
		__fail 'startup completion logs are missing or appear before the banner'
	fi
	banner_block="$(sed -n "${banner_start},${banner_setup}p" /runtime/server.log)"
	while IFS= read -r banner_line; do
		case "$banner_line" in
		"$PROJECT_NAME: "* | "mode: "* | "running as: "* | "listening on: "* | http://*.onion | http://*.b32.i2p | "smtp: "* | http://* | https://* | "token: "* | "started on "* | "Setup URL: "*) ;;
		*)
			__fail 'startup banner lines are not contiguous'
			break
			;;
		esac
	done <<<"$banner_block"
	if grep -Eq -- '🚀|📦|🔒|🔧|🧅|🔗|📧|📡|✅|╭|╮|│|╰|╯' /runtime/server.log; then
		__fail 'non-TTY startup output contains banner decoration'
	fi
fi
operator_token_lines="$(grep -Ec -- '^token: adm_[A-Za-z0-9]{32} \(shown once\)$' /runtime/server.log || true)"
if [[ "$operator_token_lines" -ne 1 ]]; then
	__fail 'first-start banner did not disclose exactly one generated operator token'
else
	operator_token="$(sed -nE 's/^token: (adm_[A-Za-z0-9]{32}) \(shown once\)$/\1/p' /runtime/server.log)"
	operator_token_occurrences="$(grep -oF -- "$operator_token" /runtime/server.log | wc -l | tr -d '[:space:]')"
	if [[ "$operator_token_occurrences" -ne 1 ]]; then
		__fail 'generated operator token appeared outside its single banner line'
	fi
fi
if ! grep -Fq -- 'no interactive TTY was available for secure disclosure' /runtime/server.log; then
	__fail 'non-interactive first run did not explain how to disclose the setup token securely'
fi

printf '%s\n' '=== Health and content negotiation ==='
health_json="$(curl -q -fsS -H 'Accept: application/json' "$API_URL/server/healthz")" || __fail 'versioned health endpoint failed'
__check jq -e 'has("status") and has("checks") and has("features")' <<<"$health_json" >/dev/null
__check jq -e '
  has("project") and has("version") and has("go_version") and has("build")
  and has("uptime") and has("mode") and has("timestamp") and has("cluster")
  and has("stats")
' <<<"$health_json" >/dev/null
__check jq -e '
  [to_entries[].key] == [
    "project", "status", "version", "go_version", "build", "uptime",
    "mode", "timestamp", "cluster", "features", "checks", "stats"
  ]
' <<<"$health_json" >/dev/null
__check curl -q -fsS "$BASE_URL/api/healthz" >/dev/null
__check curl -q -fsS -H 'Accept: application/json' "$BASE_URL/server/healthz" >/dev/null
if [[ "$(curl -q -sS -o /dev/null -w '%{http_code}' "$BASE_URL/healthz")" != 404 ]]; then
	__fail 'disabled root health alias unexpectedly responded'
fi
frontend_text="$(curl -q -fsS -H 'Accept: text/plain' "$BASE_URL/server/healthz")"
if ! grep -q -- '^Status:' <<<"$frontend_text" || grep -q -- '^project\.name:' <<<"$frontend_text"; then
	__fail 'frontend text health format is not human-readable'
fi
__check curl -q -fsS -H 'Accept: text/plain' "$API_URL/server/healthz" >/dev/null
__check curl -q -fsS "$API_URL/server/healthz.txt" >/dev/null
__check curl -q -fsS "$BASE_URL/" >/dev/null
health_stats="$(curl -q -fsS -H 'Accept: application/json' "$API_URL/server/healthz")"
__check jq -e '.stats.requests_total >= 1 and .stats.requests_24h >= 1 and .stats.active_connections >= 1' <<<"$health_stats" >/dev/null
if grep -Eq -- '(/etc/|/var/|/tmp/|/runtime/)' <<<"$health_json"; then
	__fail 'health response exposed a filesystem path'
fi

printf '%s\n' '=== Tor and I2P health contracts ==='
for overlay in tor i2p; do
	if ! jq -e ".features.${overlay}.status | IN(\"disabled\",\"starting\",\"healthy\",\"unavailable\")" <<<"$health_json" >/dev/null 2>&1; then
		__fail "$overlay health contract is missing or invalid"
		continue
	fi
	if [[ "$overlay" = i2p ]] && ! jq -e '.features.i2p.enabled == true and .features.i2p.provider == "i2pd"' <<<"$health_json" >/dev/null; then
		__fail 'I2P was not enabled with the installed i2pd provider in the application container'
	fi
	if [[ "$overlay" = tor ]] && command -v tor >/dev/null 2>&1 && ! jq -e '.features.tor.enabled == true' <<<"$health_json" >/dev/null; then
		__fail 'Tor was installed but not enabled'
	fi
	if [[ "$overlay" = tor ]]; then
		OVERLAY_WAIT="$TOR_WAIT"
	else
		OVERLAY_WAIT="$I2P_WAIT"
	fi
	if ! __wait_for_overlay "$overlay" "$OVERLAY_WAIT"; then
		if [[ "$REQUIRE_OVERLAY" = 1 ]]; then
			__fail "$overlay did not become healthy within its bootstrap window"
		else
			printf 'SKIP: %s network bootstrap did not complete; contract checks still ran\n' "$overlay"
		fi
	fi
done

printf '%s\n' '=== Setup and client checks ==='
if ! script_smoke="$(timeout 5 script -qefc "printf 'pty smoke ok\\n'" /dev/null </dev/null | tr -d '\r')"; then
	__fail 'interactive TTY helper did not return successfully'
elif ! grep -q -- '^pty smoke ok$' <<<"$script_smoke"; then
	__fail 'interactive TTY helper did not run its command'
fi
if [[ ! -f /runtime/config/setup_token.txt ]]; then
	__fail 'setup token hash file is missing before maintenance rotation'
else
	setup_token_metadata="$(stat -c '%a:%u:%g' /runtime/config/setup_token.txt)"
fi
setup_status=0
setup_output="$(script -qefc "/app/$PROJECT_NAME --config /runtime/config --data /runtime/data --log /runtime/log --maintenance setup-token" /dev/null </dev/null)" || setup_status=$?
setup_token="$(awk 'sub(/^Setup token \(shown once\): /, "") {gsub(/\r/, ""); print; exit}' <<<"$setup_output")"
if [[ "$setup_status" -ne 0 ]]; then
	setup_error="$(sed -E '/Setup token \(shown once\):/d' <<<"$setup_output" | tail -n 3)"
	__fail "pending setup token command exited with status $setup_status (hash mode:owner:group ${setup_token_metadata:-missing}): $setup_error"
fi
if [[ -z "$setup_token" ]]; then
	__fail 'pending setup token could not be rotated through an interactive TTY'
else
	admin_api="$API_URL/server/administration"
	setup_token_hash="$(printf '%s' "$setup_token" | sha256sum | cut -d' ' -f1)"
	stored_setup_token_hash="$(tr -d '\r\n' </runtime/config/setup_token.txt)"
	setup_verify_status="$(curl -q -sS -D /runtime/setup.verify.headers -o /runtime/setup.verify.response \
		-w '%{http_code}' -H "Authorization: Bearer $setup_token" -H 'Content-Type: application/json' \
		-d '{}' "$admin_api/setup/verify")"
	stored_setup_token_hash_after="$(tr -d '\r\n' </runtime/config/setup_token.txt 2>/dev/null || true)"
	if [[ "$setup_token_hash" != "$stored_setup_token_hash" ]]; then
		__fail 'interactive TTY token does not match the persisted setup token hash'
	elif [[ "$stored_setup_token_hash_after" != "$stored_setup_token_hash" ]]; then
		__fail 'setup token hash changed while the verification request was processed'
	elif grep -qi -- '^Set-Cookie:' /runtime/setup.verify.headers; then
		__fail 'setup token verification issued a cookie'
	elif [[ "$setup_verify_status" != 200 ]]; then
		setup_verify_body="$(tr '\r\n' ' ' </runtime/setup.verify.response)"
		__fail "setup token verification returned HTTP $setup_verify_status: $setup_verify_body"
	elif ! curl -q -fsS -H "Authorization: Bearer $setup_token" -H 'Content-Type: application/json' \
		-d '{"admin_username":"testadmin","admin_email":"admin@example.invalid","admin_password":"TestPassword123!","admin_password_confirm":"TestPassword123!"}' \
		"$admin_api/setup/account" >/dev/null; then
		__fail 'primary Server Admin creation failed'
	else
		admin_token="$(curl -q -fsS -H 'Accept: application/json' -H "Authorization: Bearer $setup_token" -H 'Content-Type: application/json' \
			-d '{}' "$admin_api/setup/token" | jq -r '.token // empty')"
		if [[ -z "$admin_token" ]]; then
			__fail 'admin API token creation failed'
		elif ! curl -q -fsS -H "Authorization: Bearer $setup_token" -H 'Content-Type: application/json' \
			-d '{"site_name":"Cassocial","mode":"production"}' "$admin_api/setup/config" >/dev/null; then
			__fail 'server configuration setup step failed'
		elif ! curl -q -fsS -H "Authorization: Bearer $setup_token" -H 'Content-Type: application/json' \
			-d '{}' "$admin_api/setup/security" >/dev/null; then
			__fail 'security setup step failed'
		elif ! curl -q -fsS -H "Authorization: Bearer $setup_token" -H 'Content-Type: application/json' \
			-d '{}' "$admin_api/setup/services" >/dev/null; then
			__fail 'optional services setup step failed'
		elif ! curl -q -fsS -H "Authorization: Bearer $setup_token" -H 'Content-Type: application/json' \
			-d '{}' "$admin_api/setup/complete" >/dev/null; then
			__fail 'setup completion failed'
		fi
	fi
fi

__check /app/"$PROJECT_NAME-cli" --server "$BASE_URL" health
if /app/"$PROJECT_NAME-cli" --server "$BASE_URL" --token bad-token links invalid >/runtime/bad-token.out 2>&1; then
	__fail 'CLI accepted an invalid token on a protected read'
elif ! grep -Eqi -- '401|unauthorized|forbidden' /runtime/bad-token.out; then
	__fail 'CLI invalid-token failure did not explain the authentication failure'
fi

__cleanup
SERVER_PID=""
if [[ "$FAILURES" -ne 0 ]]; then
	printf '%s __check(s) failed\n' "$FAILURES" >&2
	exit 1
fi
printf '%s\n' 'All Docker binary checks passed.'
CONTAINER_SCRIPT
