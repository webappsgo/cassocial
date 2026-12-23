# =============================================================================
# Build Stage - Compile Go binary
# =============================================================================
FROM casjaysdev/go:latest AS builder

RUN apk upgrade --no-cache && apk add --no-cache git bash

ARG TARGETARCH
ARG VERSION=dev
ARG BUILD_DATE
ARG BUILD_EPOCH=0
ARG COMMIT_ID
ARG OFFICIAL_SITE=
ARG PROJECT_ORG
ARG INTERNAL_NAME

WORKDIR /build

# Copy go.mod first for layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build
COPY . .
RUN MODULE_PATH=$(go list -m) && \
    PROJECT_ORG=${PROJECT_ORG:-$(basename "$(dirname "$MODULE_PATH")")} && \
    INTERNAL_NAME=${INTERNAL_NAME:-$(basename "$MODULE_PATH")} && \
    export PROJECT_TMP_DIR="/tmp/${PROJECT_ORG}/${INTERNAL_NAME}" && \
    mkdir -p "$PROJECT_TMP_DIR/runs" && \
    RUN_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/${INTERNAL_NAME}-XXXXXX") && \
    trap 'rm -r -- "$RUN_DIR"' EXIT && \
    mkdir -p "$RUN_DIR/generated-api" && \
    go run ./src/cmd/graphql-schema "$RUN_DIR/generated-api/schema.graphql" && \
    cmp src/graphql/schema.graphql "$RUN_DIR/generated-api/schema.graphql" && \
    go run ./src/cmd/openapi-schema "$RUN_DIR/generated-api/openapi.json" && \
    cmp src/swagger/openapi.json "$RUN_DIR/generated-api/openapi.json" && \
    CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} GOFLAGS=-buildvcs=false go build \
    -trimpath \
    -ldflags "-s -w -X 'main.Version=${VERSION}' -X 'main.CommitID=${COMMIT_ID}' -X 'main.BuildEpoch=${BUILD_EPOCH}' -X 'main.OfficialSite=${OFFICIAL_SITE}'" \
    -o /build/binary/cassocial ./src

# =============================================================================
# Runtime Stage - Minimal Alpine image
# =============================================================================
FROM alpine:latest

# OCI metadata labels are applied at build time by .github/workflows/docker.yml
# (labels:/annotations: on the docker/build-push-action step), never baked in here

# Install required packages including Tor and I2P.
RUN apk upgrade --no-cache && apk add --no-cache \
    git \
    curl \
    bash \
    tini \
    tor \
    i2pd \
    tzdata \
    ca-certificates

# Copy binary from builder stage (multi-stage build)
COPY --from=builder /build/binary/cassocial /usr/local/bin/cassocial

# Copy BUILD-TIME overlay (entrypoint.sh) from docker/rootfs/ into image
# Note: This is docker/rootfs/ (build context), NOT runtime ./rootfs/ volumes
COPY docker/rootfs/ /

# Copy Dockerfile to image (for reference and backup)
COPY docker/Dockerfile /root/Dockerfile

# Make all binaries/scripts in /usr/local/bin executable (755)
RUN chmod 755 /usr/local/bin/*

# Set environment
# Note: Tor auto-enabled because tor binary is installed above
ENV TZ=America/New_York \
    DATABASE_DIR=/data/db/sqlite

# Expose internal port (always 80)
EXPOSE 80

# Stop signal for graceful shutdown
STOPSIGNAL SIGRTMIN+3

# Health check (long start period for services that need initialization)
HEALTHCHECK --start-period=10m --interval=5m --timeout=15s --retries=3 \
    CMD /usr/local/bin/cassocial --status || exit 1

# Use tini as init with signal propagation
# -p SIGTERM: propagate SIGTERM to child processes
ENTRYPOINT [ "tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh" ]
