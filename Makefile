# PROJECT_NAME and PROJECT_ORG: IDEA.md project variables first (the same source as {project_name}), then the git remote, then the directory path (NEVER hardcode)
PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)$$|\1|; s|\.git$$||' || basename "$$(pwd)")
endif
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$$|\1|' || basename "$$(dirname "$$(pwd)")")
endif

# INTERNAL_NAME: the frozen identity from IDEA.md (internal_name), PROJECT_NAME on first run (PART 0)
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif

# Local builds only: VERSION env (user override, AI never sets it) > non-empty release.txt > devel rule (short commit id, "devel" outside git)
VERSION ?= $(shell v=; [ -r release.txt ] && v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git -c safe.directory="$$PWD" rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)

# BuildEpoch — Unix build timestamp (seconds, UTC); the single captured time
# source. Lets the updater detect a newer devel build; BUILD_DATE below is
# derived from it, not captured independently.
BUILD_EPOCH := $(shell date -u +%s)
# Build info — ISO 8601 / RFC 3339 UTC per version_conventions.md, derived from BUILD_EPOCH
# Format: "2025-12-04T13:05:13Z"
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")
COMMIT_ID := $(shell git -c safe.directory="$$PWD" rev-parse --short=7 HEAD 2>/dev/null || echo "N/A")
# COMMIT_ID used directly - no VCS_REF alias

# Official site URL (OPTIONAL - never guess or assume)
# Sources (in order of precedence):
#   1. File: site.txt in project root (single line, URL only)
#   2. Environment variable: OFFICIAL_SITE=<url>
#   3. Empty (no public-site metadata configured)
# NEVER infer from project name, domain, or any other source
OFFICIAL_SITE := $(shell [ -f site.txt ] && head -n 1 site.txt || echo "$${OFFICIAL_SITE:-}")

# Linker flags to embed build info
# BuildDate is NOT embedded here - it is derived from BuildEpoch in the app's init()
LDFLAGS := -s -w \
	-X 'main.Version=$(VERSION)' \
	-X 'main.CommitID=$(COMMIT_ID)' \
	-X 'main.BuildEpoch=$(BUILD_EPOCH)' \
	-X 'main.OfficialSite=$(OFFICIAL_SITE)' \
	-X 'github.com/webappsgo/cassocial/src/config.ProjectName=$(PROJECT_NAME)'

# Debug builds (make build): keep symbols and DWARF, same embedded build info
DEBUG_LDFLAGS := \
	-X 'main.Version=$(VERSION)' \
	-X 'main.CommitID=$(COMMIT_ID)' \
	-X 'main.BuildEpoch=$(BUILD_EPOCH)' \
	-X 'main.OfficialSite=$(OFFICIAL_SITE)' \
	-X 'github.com/webappsgo/cassocial/src/config.ProjectName=$(PROJECT_NAME)'
# Debug builds: no optimization and no inlining
DEBUG_GCFLAGS := all=-N -l

# Directories
BINDIR = $(PROJECT_TMP_DIR)/go/bin
RELDIR = $(PROJECT_TMP_DIR)/go/release

# Go directories (persistent across builds)
# GO_CACHE: shared module download cache under the project temp root
# GO_BUILD: shared per-project compile cache under the project temp root
TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR ?= $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
GO_CACHE  ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD  ?= $(PROJECT_TMP_DIR)/go/build
GO_TMP    ?= $(PROJECT_TMP_DIR)/go/tmp
# Size cap of the compile cache in MB (20 GB): a run that finds it at or over the cap empties it before building
GO_BUILD_MAX_MB ?= 20480
# Runs inside the toolchain container, in single-quoted `sh -c` scripts; a double-quoted script spells out the same test with `\$$`
TRIM_GO_BUILD = { [ $$(du -sm $$GOCACHE | cut -f1) -lt $(GO_BUILD_MAX_MB) ] || go clean -cache; }

# Build targets (space-separated — consumed by shell for-loops; all 8 platforms)
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64

# Resource limits — overrideable; prevents any single container from starving concurrent local work
# 8g, not 4g or 6g: a full test run is killed (exit 137) at 4g; `govulncheck` alone has peaked near 8.4 GiB with an unbounded heap, so the Go gate bounds it with GOMEMLIMIT (a soft heap limit, 4GiB) and 8g leaves room for the rest of the run
DOCKER_MEM  ?= 8g
DOCKER_CPUS ?= 2

# CPU weight under contention (Docker's default is 1024): a build never starves the local machine's other work
DOCKER_CPU_SHARES ?= 256

# Hard ceiling in seconds for ONE container run, so a hung step can never hold a container for hours (raise it for a very long cross-compile)
DOCKER_TIMEOUT ?= 3600

# Docker - Set REGISTRY based on your platform (ghcr.io, registry.gitlab.com, git.example.com)
# The image path is {project_org}/{internal_name}, lowercased because an OCI repository component must be lowercase (a project named `wordList` publishes `wordlist`)
REGISTRY ?= ghcr.io/$(shell printf '%s' '$(PROJECT_ORG)/$(INTERNAL_NAME)' | tr '[:upper:]' '[:lower:]')
# GO_DOCKER_RUN: shared docker run prefix (no image) so targets can add mounts before the image
# --rm: never leave an exited container behind; --no-healthcheck: the toolchain image's service HEALTHCHECK must not poll a one-shot build container;
# timeout: a hung run is stopped after DOCKER_TIMEOUT seconds (the signal is forwarded to the container, which stops)
GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8) \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	-v $(PWD):/app \
	-v $(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR) \
	-v $(GO_CACHE):/usr/local/share/go/pkg/mod \
	-v $(GO_BUILD):/usr/local/share/go/cache \
	-w /app \
	-e PROJECT_TMP_DIR=$(PROJECT_TMP_DIR) \
	-e GOMODCACHE=/usr/local/share/go/pkg/mod \
	-e GOCACHE=/usr/local/share/go/cache \
	-e GOTMPDIR=$(GO_TMP) \
	-e CGO_ENABLED=0 \
	-e GOFLAGS=-buildvcs=false
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest
# CGO_ENABLED=0 and GOFLAGS=-buildvcs=false are casjaysdev/go:latest defaults; set explicitly for clarity

.DEFAULT_GOAL := help
.PHONY: build release docker test test-sqlserver clean help

# =============================================================================
# BUILD - Debug binaries for all platforms (via Docker with cached modules)
# =============================================================================
# Debug build: symbols and DWARF kept, optimizer and inlining off (-N -l), no -trimpath, so a debugger or a stack trace shows real source lines
build: clean
	@mkdir -p $(BINDIR) $(GO_CACHE) $(GO_BUILD) $(GO_TMP)
	@echo "Building debug binaries, version $(VERSION)..."

	# Tidy, download, local build and every platform in ONE container (one sh -c loop, never a container per platform)
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e BUILD_GCFLAGS="$(DEBUG_GCFLAGS)" casjaysdev/go:latest sh -c ' \
		set -e; \
		$(TRIM_GO_BUILD); \
		go mod tidy; \
		go mod download; \
		mkdir -p "$(PROJECT_TMP_DIR)/runs"; \
		SCHEMA_RUN=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-XXXXXX"); \
		trap "rm -r -- \"$$SCHEMA_RUN\"" EXIT INT TERM; \
		mkdir -p "$$SCHEMA_RUN/generated-api"; \
		go run ./src/cmd/graphql-schema "$$SCHEMA_RUN/generated-api/schema.graphql"; \
		cmp src/graphql/schema.graphql "$$SCHEMA_RUN/generated-api/schema.graphql"; \
		go run ./src/cmd/openapi-schema "$$SCHEMA_RUN/generated-api/openapi.json"; \
		cmp src/swagger/openapi.json "$$SCHEMA_RUN/generated-api/openapi.json"; \
		echo "Building $(PROJECT_NAME) (local platform)..."; \
		GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME) ./src; \
		if [ -d src/client ]; then \
			echo "Building $(PROJECT_NAME)-cli (local platform)..."; \
			GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli ./src/client; \
		fi; \
		for platform in $$(echo "$(PLATFORMS)" | tr "," " "); do \
			OS=$${platform%/*}; \
			ARCH=$${platform#*/}; \
			EXT=""; \
			if [ "$$OS" = "windows" ]; then EXT=".exe"; fi; \
			echo "Building server $$OS/$$ARCH..."; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; \
			if [ -d src/client ]; then \
				echo "Building CLI $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; \
			fi; \
		done'

	@echo "Build complete: $(BINDIR)/"

# =============================================================================
# RELEASE - Production binaries for all platforms, source archive and checksums
# =============================================================================
# Builds only: it never tags, pushes or publishes (CI/CD tags, builds and publishes the release)
# Production build: stripped (-s -w), -trimpath, optimized, version info embedded
release:
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi
	@mkdir -p $(RELDIR) $(GO_CACHE) $(GO_BUILD) $(GO_TMP)
	@echo "Building production binaries, version $(VERSION)..."

	# Tidy, download and every platform in ONE container
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" casjaysdev/go:latest sh -c ' \
		set -e; \
		$(TRIM_GO_BUILD); \
		go mod tidy; \
		go mod download; \
		mkdir -p "$(PROJECT_TMP_DIR)/runs"; \
		SCHEMA_RUN=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-XXXXXX"); \
		trap "rm -r -- \"$$SCHEMA_RUN\"" EXIT INT TERM; \
		mkdir -p "$$SCHEMA_RUN/generated-api"; \
		go run ./src/cmd/graphql-schema "$$SCHEMA_RUN/generated-api/schema.graphql"; \
		cmp src/graphql/schema.graphql "$$SCHEMA_RUN/generated-api/schema.graphql"; \
		go run ./src/cmd/openapi-schema "$$SCHEMA_RUN/generated-api/openapi.json"; \
		cmp src/swagger/openapi.json "$$SCHEMA_RUN/generated-api/openapi.json"; \
		for platform in $$(echo "$(PLATFORMS)" | tr "," " "); do \
			OS=$${platform%/*}; \
			ARCH=$${platform#*/}; \
			EXT=""; \
			if [ "$$OS" = "windows" ]; then EXT=".exe"; fi; \
			echo "Building server $$OS/$$ARCH..."; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; \
			if [ -d src/client ]; then \
				echo "Building CLI $$OS/$$ARCH..."; \
				GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; \
			fi; \
		done'

	# version.txt stays unprefixed (numeric SemVer or the devel commit id)
	@echo "$(VERSION)" > $(RELDIR)/version.txt

	# Source archive (exclude VCS and build artifacts)
	@tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
		--exclude='binaries' --exclude='releases' --exclude='*.tar.gz' \
		-czf $(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz .

	# Checksums
	@cd $(RELDIR) && FILES="$$(ls)" && sha256sum $$FILES > sha256.txt && sha512sum $$FILES > sha512.txt

	@echo "Release build complete: $(RELDIR)/"

# =============================================================================
# DOCKER - Build the container image for the local platform (no push: CI/CD publishes; set REGISTRY env var for the tag)
# =============================================================================
# Uses multi-stage Dockerfile - Go compilation happens inside Docker
# No pre-built binaries needed
docker:
	@echo "Building Docker image $(VERSION)..."

	# Ensure buildx is available
	@docker buildx version > /dev/null 2>&1 || (echo "docker buildx required" && exit 1)

	# Create/use the ONE shared builder (never one per project: every builder is a long-lived buildkit container)
	@docker buildx create --name multiarch-builder --use 2>/dev/null || \
		docker buildx use multiarch-builder

	# Build the local platform and load it into the local image store (no push and no multi-arch: both are CI/CD's responsibility)
	@docker buildx build \
		-f docker/Dockerfile \
		--load \
		--build-arg VERSION="$(VERSION)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" \
		--build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		--build-arg PROJECT_ORG="$(PROJECT_ORG)" \
		--build-arg INTERNAL_NAME="$(INTERNAL_NAME)" \
		-t $(REGISTRY):$(VERSION) \
		-t $(REGISTRY):latest \
		.
	@tests/image.sh "$(REGISTRY):$(VERSION)"

	@echo "Docker build complete: $(REGISTRY):$(VERSION)"

# =============================================================================
# TEST - Run all tests with coverage enforcement (via Docker)
# =============================================================================
test: test-sqlserver
	@mkdir -p $(GO_CACHE) $(GO_BUILD) $(GO_TMP)
	@echo "Running tests with coverage..."
	@$(GO_DOCKER) sh -c " \
		mkdir -p \"\$${TMPDIR:-$(HOME)/.local/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)/runs\" && \
		COVDIR=\$$(mktemp -d \"\$${TMPDIR:-$(HOME)/.local/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)/runs/$(INTERNAL_NAME)-XXXXXX\") && \
		trap 'rm -r -- \"\$$COVDIR\"' EXIT INT TERM && \
		{ [ \$$(du -sm \$$GOCACHE | cut -f1) -lt $(GO_BUILD_MAX_MB) ] || go clean -cache; } && \
		go mod download && \
		mkdir -p \$$COVDIR/generated-api && \
		go run ./src/cmd/graphql-schema \$$COVDIR/generated-api/schema.graphql && \
		cmp src/graphql/schema.graphql \$$COVDIR/generated-api/schema.graphql && \
		go run ./src/cmd/openapi-schema \$$COVDIR/generated-api/openapi.json && \
		cmp src/swagger/openapi.json \$$COVDIR/generated-api/openapi.json && \
		go vet ./... && \
		staticcheck ./... && \
		GOMEMLIMIT=4GiB govulncheck ./... && \
		if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh && shfmt -d -i 2 -ci tests/*.sh; fi && \
		mkdir -p \$$COVDIR/data && \
		TMPDIR=\$$COVDIR go test -v -cover ./... -timeout=30m -args -test.gocoverdir=\$$COVDIR/data && \
		go tool covdata textfmt -i=\$$COVDIR/data -o=\$$COVDIR/coverage.out && \
		COVERAGE=\$$(go tool cover -func=\$$COVDIR/coverage.out | grep '^total:' | awk '{print \$$3}' | sed 's/%//') && \
		echo \"Coverage: \$$COVERAGE%\" && \
		if [ \$$(echo \"\$$COVERAGE < 60\" | bc -l) -eq 1 ]; then \
			echo \"ERROR: Coverage is \$$COVERAGE%, must be >= 60%\"; exit 1; \
		fi && \
		echo \"Tests complete - Coverage: \$$COVERAGE% (>= 60% required) ✓\""
	@echo "Running the binary checks (start, --help, --version, CLI)..."
	@./tests/run_tests.sh

test-sqlserver:
	@mkdir -p $(GO_CACHE) $(GO_BUILD) $(GO_TMP)
	@set -eu; \
	SUFFIX=$$(od -An -N4 -tx4 /dev/urandom | tr -d ' \n' | tr '[:upper:]' '[:lower:]'); \
	NETWORK_NAME=$(PROJECT_NAME)-sql-$$SUFFIX; \
	SERVER_NAME=$(PROJECT_NAME)-$$SUFFIX; \
	PASSWORD=CassocialA$${SUFFIX}z9; \
	cleanup() { docker rm -f "$$SERVER_NAME" >/dev/null 2>&1 || true; docker network rm "$$NETWORK_NAME" >/dev/null 2>&1 || true; }; \
	trap cleanup EXIT INT TERM; \
	docker network create "$$NETWORK_NAME" >/dev/null; \
	docker run -d --name "$$SERVER_NAME" --network "$$NETWORK_NAME" -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="$$PASSWORD" mcr.microsoft.com/mssql/server:2022-latest >/dev/null; \
	SERVER_IP=$$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$$SERVER_NAME"); \
	$(GO_DOCKER_RUN) --network "$$NETWORK_NAME" -e "CASSOCIAL_TEST_SQLSERVER_URL=sqlserver://sa:$$PASSWORD@$$SERVER_IP:1433?database=master&encrypt=disable" casjaysdev/go:latest go test ./src/server/store -run '^TestSQLServerIntegrationSchemaAccountsAndProfiles$$' -count=1 -v

# =============================================================================
# CLEAN - Remove build artifacts
# =============================================================================
clean:
	@if [ -d "$(BINDIR)" ]; then rm -r -- "$(BINDIR)"; fi
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi

# =============================================================================
# HELP - List the targets (the default goal)
# =============================================================================
help:
	@echo "Targets:"
	@echo "  build    Debug binaries for all platforms to $(BINDIR)/"
	@echo "  test     Lint, vulnerability scan, unit tests, then the binary checks (start, --help, --version, CLI)"
	@echo "  release  Production binaries for all platforms, source archive and checksums to $(RELDIR)/"
	@echo "  docker   Container image for the local platform (no push)"
	@echo "  clean    Remove $(BINDIR)/ and $(RELDIR)/"
	@echo "  help     This list"
