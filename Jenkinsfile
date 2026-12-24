pipeline {
    agent none

    triggers {
        cron('0 3 * * *\n0 4 * * *\n0 6 * * 1')
    }

    options {
        disableConcurrentBuilds()
        timeout(time: 90, unit: 'MINUTES')
    }

    environment {
        PROJECT_NAME = 'cassocial'
        PROJECT_ORG = 'webappsgo'
        INTERNAL_NAME = 'cassocial'
        DEFAULT_BRANCH = 'main'
        PROJECT_TMP_DIR = "${env.TMPDIR ?: env.HOME + '/.local/tmp'}/${PROJECT_ORG}/${INTERNAL_NAME}"
        BINDIR = "${PROJECT_TMP_DIR}/go/bin"
        RELDIR = "${PROJECT_TMP_DIR}/go/release"
        ARCHIVE_DIR = 'binaries'
        GO_CACHE = "${PROJECT_TMP_DIR}/go/mod"
        GO_BUILD = "${PROJECT_TMP_DIR}/go/build"
        REGISTRY = "ghcr.io/${PROJECT_ORG}/${INTERNAL_NAME}"
        DOCS_URL = "https://github.com/${PROJECT_ORG}/${INTERNAL_NAME}/tree/${DEFAULT_BRANCH}/docs"
    }

    stages {
        stage('Setup') {
            agent { label 'amd64' }
            steps {
                script {
                    env.IS_SCHEDULED = currentBuild.getBuildCauses('hudson.triggers.TimerTrigger$TimerTriggerCause').isEmpty() ? 'false' : 'true'
                    env.SCHEDULE_HOUR = sh(script: 'date -u +%H', returnStdout: true).trim()
                    if ((env.TAG_NAME ?: '') ==~ /^\d{14}-beta$/) {
                        env.BUILD_TYPE = 'beta'
                        env.VERSION = env.TAG_NAME
                    } else if (env.TAG_NAME) {
                        env.BUILD_TYPE = 'release'
                        env.VERSION = env.TAG_NAME.replaceFirst('^v', '')
                    } else if (env.BRANCH_NAME == 'main') {
                        env.BUILD_TYPE = 'devel'
                        env.VERSION = sh(script: 'git -c safe.directory=\"$PWD\" rev-parse --short=7 HEAD', returnStdout: true).trim()
                    } else {
                        env.BUILD_TYPE = 'dev'
                        env.VERSION = sh(script: 'git -c safe.directory=\"$PWD\" rev-parse --short=7 HEAD', returnStdout: true).trim()
                    }
                    env.COMMIT_ID = sh(script: 'git -c safe.directory=\"$PWD\" rev-parse --short=7 HEAD', returnStdout: true).trim()
                    env.BUILD_EPOCH = sh(script: 'date -u +%s', returnStdout: true).trim()
                    env.BUILD_DATE = sh(script: "date -u -d @${env.BUILD_EPOCH} +'%Y-%m-%dT%H:%M:%SZ'", returnStdout: true).trim()
                }
                sh 'mkdir -p "${GO_CACHE}" "${GO_BUILD}" "${BINDIR}" "${RELDIR}" "${PROJECT_TMP_DIR}/runs" "${PROJECT_TMP_DIR}/go/bin"'
            }
        }

        stage('Lint') {
            when {
                expression { env.IS_SCHEDULED != 'true' || env.SCHEDULE_HOUR == '03' }
            }
            agent { label 'amd64' }
            steps {
                sh '''
                    runner_suffix="$(od -An -N4 -tx4 /dev/urandom | tr -d ' \n' | tr '[:upper:]' '[:lower:]')"
                    docker run --rm \
                        --name "${PROJECT_NAME}-${runner_suffix}" \
                        -v "${WORKSPACE}:/app" \
                        -v "${PROJECT_TMP_DIR}:/project-tmp" \
                        -w /app \
                        -e PROJECT_TMP_DIR=/project-tmp \
                        -e GOMODCACHE=/project-tmp/go/mod \
                        -e GOCACHE=/project-tmp/go/build \
                        -e CGO_ENABLED=0 \
                        -e GOFLAGS=-buildvcs=false \
                        -e "INTERNAL_NAME=${INTERNAL_NAME}" \
                        casjaysdev/go:latest \
                        sh -c 'go vet ./... && staticcheck ./...'
                '''
            }
        }

        stage('Test') {
            when {
                expression { env.IS_SCHEDULED != 'true' || env.SCHEDULE_HOUR == '03' }
            }
            agent { label 'amd64' }
            steps {
                sh '''
                    suffix="$(od -An -N4 -tx4 /dev/urandom | tr -d ' \n' | tr '[:upper:]' '[:lower:]')"
                    network_name="${PROJECT_NAME}-sql-${suffix}"
                    server_name="${PROJECT_NAME}-${suffix}"
                    password="CassocialA${suffix}z9"
                    docker network create "$network_name" >/dev/null
                    trap 'docker rm -f "$server_name" >/dev/null 2>&1 || true; docker network rm "$network_name" >/dev/null 2>&1 || true' EXIT INT TERM
                    docker run -d --name "$server_name" --network "$network_name" \
                        -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD="$password" \
                        mcr.microsoft.com/mssql/server:2022-latest >/dev/null
                    sqlserver_ip="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$server_name")"
                    runner_suffix="$(od -An -N4 -tx4 /dev/urandom | tr -d ' \n' | tr '[:upper:]' '[:lower:]')"
                    docker run --rm \
                        --name "${PROJECT_NAME}-${runner_suffix}" \
                        --network "$network_name" \
                        -v "${WORKSPACE}:/app" \
                        -v "${PROJECT_TMP_DIR}:/project-tmp" \
                        -w /app \
                        -e PROJECT_TMP_DIR=/project-tmp \
                        -e GOMODCACHE=/project-tmp/go/mod \
                        -e GOCACHE=/project-tmp/go/build \
                        -e CGO_ENABLED=0 \
                        -e GOFLAGS=-buildvcs=false \
                        -e "INTERNAL_NAME=${INTERNAL_NAME}" \
                        -e "CASSOCIAL_TEST_SQLSERVER_URL=sqlserver://sa:${password}@${sqlserver_ip}:1433?database=master&encrypt=disable" \
                        casjaysdev/go:latest \
                        sh -c 'mkdir -p "${PROJECT_TMP_DIR}/runs" && RUN_DIR=$(mktemp -d "${PROJECT_TMP_DIR}/runs/${INTERNAL_NAME}-XXXXXX") && trap '\''rm -r -- "$RUN_DIR"'\'' EXIT && mkdir -p "$RUN_DIR/generated-api" "$RUN_DIR/data" && go run ./src/cmd/graphql-schema "$RUN_DIR/generated-api/schema.graphql" && cmp src/graphql/schema.graphql "$RUN_DIR/generated-api/schema.graphql" && go run ./src/cmd/openapi-schema "$RUN_DIR/generated-api/openapi.json" && cmp src/swagger/openapi.json "$RUN_DIR/generated-api/openapi.json" && COVDIR="$RUN_DIR" && go test -cover ./... -timeout=30m -args -test.gocoverdir="$COVDIR/data" && go tool covdata textfmt -i="$COVDIR/data" -o="$COVDIR/coverage.out" && PCT=$(go tool cover -func="$COVDIR/coverage.out" | awk '\''/^total:/ {gsub("%", "", $3); print int($3)}'\'') && echo "Coverage: ${PCT}%" && [ "$PCT" -ge 60 ]'
                '''
            }
        }

        stage('Security') {
            parallel {
                stage('Secret Scan') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-secret-scan-$(tr -dc 'a-z0-9' </dev/urandom | head -c8)" \
                                -v "${WORKSPACE}:/repo" \
                                -w /repo \
                                trufflesecurity/trufflehog@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452 \
                                git file:///repo --results=verified --exclude-paths=.github/trufflehog-exclude.txt --fail
                        '''
                    }
                }
                stage('Workflow Policy') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            fail=0
                            for file in .github/workflows/*.yml .gitea/workflows/*.yml .forgejo/workflows/*.yml; do
                                [ -f "$file" ] || continue
                                bad=$(grep -E '^[[:space:]]*-?[[:space:]]*uses:[[:space:]]*[A-Za-z0-9_.-]+/' "$file" | grep -vE '@[0-9a-f]{40}([[:space:]]|$)' || true)
                                if [ -n "$bad" ]; then
                                    echo "ERROR: unpinned action in $file: $bad"
                                    fail=1
                                fi
                                if grep -qE '^[[:space:]]*(-[[:space:]]*)?pull_request_target[[:space:]]*:' "$file"; then
                                    echo "ERROR: forbidden pull_request_target in $file"
                                    fail=1
                                fi
                            done
                            joined=$(sed ':a; /\\$/N; s/\\\n/ /; ta' Jenkinsfile)
                            image_lines=$(printf '%s\n' "$joined" | awk '
                                function docker_run_image(line, rest, tokens, count, i, skip, token) {
                                    rest = substr(line, index(line, "docker run") + length("docker run"))
                                    count = split(rest, tokens, /[[:space:]]+/)
                                    skip = 0
                                    for (i = 1; i <= count; i++) {
                                        token = tokens[i]
                                        if (token == "") continue
                                        if (skip) {
                                            skip = 0
                                            continue
                                        }
                                        if (token == "--name" || token == "-v" || token == "-w" || token == "-e" || token == "--mount" || token == "--label" || token == "--network" || token == "--entrypoint" || token == "--platform" || token == "--memory" || token == "--cpus") {
                                            skip = 1
                                            continue
                                        }
                                        if (token ~ /^--(name|mount|label|network|entrypoint|platform|memory|cpus)=/) continue
                                        if (token ~ /^-/) continue
                                        print token
                                        return
                                    }
                                }
                                /docker run[[:space:]]/ { docker_run_image($0) }
                                /docker[.]image[(]/ {
                                    value = $0
                                    sub(/^.*docker[.]image[(][[:space:]]*/, "", value)
                                    gsub(/["\047()[:space:]]/, "", value)
                                    if (value != "") print value
                                }
                                /image[[:space:]]+["\047]/ && $0 !~ /^[[:space:]]*\/\// {
                                    value = $0
                                    sub(/^.*image[[:space:]]+/, "", value)
                                    gsub(/["\047[:space:]]/, "", value)
                                    if (value != "") print value
                                }
                            ')
                            while IFS= read -r image; do
                                [ -n "$image" ] || continue
                                case "$image" in
                                    casjaysdev/go:latest)
                                        ;;
                                    *@sha256:*)
                                        digest="${image##*@sha256:}"
                                        if ! printf '%s' "$digest" | grep -Eq '^[0-9a-f]{64}$'; then
                                            echo "ERROR: invalid Jenkins container image digest: $image"
                                            fail=1
                                        fi
                                        ;;
                                    *)
                                        echo "ERROR: Jenkins container image is not digest-pinned: $image"
                                        fail=1
                                        ;;
                                esac
                            done <<EOF
${image_lines}
EOF
                            exit "$fail"
                        '''
                    }
                }
                stage('Vulnerability Scan') {
                    when { expression { fileExists('go.sum') } }
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-vuln-scan-$(tr -dc 'a-z0-9' </dev/urandom | head -c8)" \
                                -v "${WORKSPACE}:/app" \
                                -v "${PROJECT_TMP_DIR}:/project-tmp" \
                                -w /app \
                                -e PROJECT_TMP_DIR=/project-tmp \
                                -e GOMODCACHE=/project-tmp/go/mod \
                                -e GOCACHE=/project-tmp/go/build \
                                casjaysdev/go:latest \
                                govulncheck ./...
                        '''
                    }
                }
                stage('License Scan') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \\
                                --name "${PROJECT_NAME}-license-scan-$(tr -dc 'a-z0-9' </dev/urandom | head -c8)" \\
                                -v "${WORKSPACE}:/app" \\
                                -v "${PROJECT_TMP_DIR}:/project-tmp" \\
                                -w /app \\
                                -e PROJECT_TMP_DIR=/project-tmp \\
                                -e INTERNAL_NAME=${INTERNAL_NAME} \\
                                -e GOMODCACHE=/project-tmp/go/mod \\
                                -e GOCACHE=/project-tmp/go/build \\
                                casjaysdev/go:latest \\
                                sh -c 'mkdir -p "${PROJECT_TMP_DIR}/runs" && LICENSE_DIR=$(mktemp -d "${PROJECT_TMP_DIR}/runs/${INTERNAL_NAME}-XXXXXX") && trap '\''rm -r -- "$LICENSE_DIR"'\'' EXIT && go-licenses csv ./... > "$LICENSE_DIR/licenses.csv" && if grep -qiE "GPL|AGPL|LGPL" "$LICENSE_DIR/licenses.csv"; then echo "ERROR: copyleft license detected" >&2; exit 1; fi'
                        '''
                    }
                }
                stage('Image Scan') {
                    when { expression { fileExists('docker/Dockerfile') } }
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker build -f docker/Dockerfile -t cassocial:ci .
                            tests/image.sh cassocial:ci
                            docker run --rm \
                                --name "${PROJECT_NAME}-trivy-$(tr -dc 'a-z0-9' </dev/urandom | head -c8)" \
                                -v /var/run/docker.sock:/var/run/docker.sock \
                                aquasec/trivy@sha256:be1190afcb28352bfddc4ddeb71470835d16462af68d310f9f4bca710961a41e \
                                image --exit-code 1 --severity CRITICAL,HIGH cassocial:ci
                        '''
                    }
                    post {
                        always {
                            sh 'docker image rm cassocial:ci || true'
                        }
                    }
                }
            }
        }

        stage('Build') {
            when {
                expression { env.IS_SCHEDULED != 'true' || env.SCHEDULE_HOUR == '03' }
            }
            agent { label 'amd64' }
            steps {
                script {
                    def targets = [
                        [goos: 'linux', goarch: 'amd64'],
                        [goos: 'linux', goarch: 'arm64'],
                        [goos: 'darwin', goarch: 'amd64'],
                        [goos: 'darwin', goarch: 'arm64'],
                        [goos: 'windows', goarch: 'amd64'],
                        [goos: 'windows', goarch: 'arm64'],
                        [goos: 'freebsd', goarch: 'amd64'],
                        [goos: 'freebsd', goarch: 'arm64']
                    ]
                    def builds = [:]
                    targets.each { target ->
                        def current = target
                        def name = "${current.goos}-${current.goarch}"
                        builds[name] = {
                            sh """
                                docker run --rm \\
                                    --name \"\${PROJECT_NAME}-${name}-\$(tr -dc 'a-z0-9' </dev/urandom | head -c8)\" \\
                                    -v \"\${WORKSPACE}:/app\" \\
                                    -v "${PROJECT_TMP_DIR}:/project-tmp" \\
                                    -w /app \\
                                    -e PROJECT_TMP_DIR=/project-tmp \\
                                    -e GOMODCACHE=/project-tmp/go/mod \\
                                    -e GOCACHE=/project-tmp/go/build \\
                                    -e CGO_ENABLED=0 \\
                                    -e GOFLAGS=-buildvcs=false \\
                                    -e GOOS=${current.goos} \\
                                    -e GOARCH=${current.goarch} \\
                                    -e PROJECT_NAME=\"\${PROJECT_NAME}\" \\
                                    -e LDFLAGS=\"\${LDFLAGS}\" \\
                                    casjaysdev/go:latest \\
                                    sh -c 'suffix=""; [ "$GOOS" != windows ] || suffix=".exe"; go build -buildvcs=false -trimpath -ldflags "$LDFLAGS" -o "/project-tmp/go/bin/$PROJECT_NAME-$GOOS-$GOARCH$suffix" ./src && go build -buildvcs=false -trimpath -ldflags "$LDFLAGS" -o "/project-tmp/go/bin/$PROJECT_NAME-cli-$GOOS-$GOARCH$suffix" ./src/client'
                            """
                        }
                    }
                    parallel builds
                }
                sh '''
                    docker run --rm \
                        --name "${PROJECT_NAME}-sbom-$(tr -dc 'a-z0-9' </dev/urandom | head -c8)" \
                        -v "${WORKSPACE}:/app" \
                        -v "${PROJECT_TMP_DIR}:/project-tmp" \
                        -w /app \
                        -e GOMODCACHE=/project-tmp/go/mod \
                        -e GOCACHE=/project-tmp/go/build \
                        casjaysdev/go:latest \
                        cyclonedx-gomod mod -json -output "/project-tmp/go/bin/${PROJECT_NAME}-sbom.cdx.json"
                '''
            }
        }

        stage('Release Artifacts') {
            when {
                expression {
                    (env.BUILD_TYPE == 'release' || env.BUILD_TYPE == 'beta') ||
                        (env.BUILD_TYPE == 'devel' && (env.IS_SCHEDULED != 'true' || env.SCHEDULE_HOUR == '03'))
                }
            }
            agent { label 'amd64' }
            steps {
                sh '''
                    mkdir -p "${RELDIR}" "${WORKSPACE}/${ARCHIVE_DIR}"
                    cp "${BINDIR}"/* "${RELDIR}/"
                    printf '%s\\n' "${VERSION}" > "${RELDIR}/version.txt"
                    git log -n 50 --format='* %s (%h)' > "${RELDIR}/release-notes.md"
                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' \\
                        --exclude='binaries' --exclude='releases' \\
                        --exclude='*.tar.gz' \\
                        -czf "${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz" .
                    cd "${RELDIR}"
                    find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -print0 | sort -z | xargs -0 sha256sum > sha256.txt
                    find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -print0 | sort -z | xargs -0 sha512sum > sha512.txt
                    cp ./* "${WORKSPACE}/${ARCHIVE_DIR}/"
                '''
                archiveArtifacts artifacts: "${ARCHIVE_DIR}/*", fingerprint: true, onlyIfSuccessful: true
            }
        }

        stage('Docker Standard') {
            when {
                expression { env.CHANGE_ID == null && env.IS_SCHEDULED != 'true' && (env.TAG_NAME || env.BRANCH_NAME == 'main') && fileExists('docker/Dockerfile') }
            }
            agent { label 'amd64' }
            steps {
                withCredentials([string(credentialsId: 'github-token', variable: 'REGISTRY_TOKEN')]) {
                    sh '''
                        echo "$REGISTRY_TOKEN" | docker login ghcr.io -u "$PROJECT_ORG" --password-stdin
                        docker buildx create --name cassocial-builder --use 2>/dev/null || docker buildx use cassocial-builder
                        if [ "$BUILD_TYPE" = release ]; then
                            yymm="$(date -u +%y%m)"
                            set -- -t "$REGISTRY:$VERSION" -t "$REGISTRY:latest" -t "$REGISTRY:$yymm" -t "$REGISTRY:$COMMIT_ID"
                        elif [ "$BUILD_TYPE" = beta ]; then
                            set -- -t "$REGISTRY:beta" -t "$REGISTRY:$COMMIT_ID"
                        else
                            set -- -t "$REGISTRY:$COMMIT_ID"
                        fi
                        docker buildx build -f docker/Dockerfile --platform linux/amd64,linux/arm64 \\
                            --build-arg VERSION="$VERSION" \\
                            --build-arg COMMIT_ID="$COMMIT_ID" \\
                            --build-arg BUILD_DATE="$BUILD_DATE" \\
                            --build-arg BUILD_EPOCH="$BUILD_EPOCH" \\
                            --label "org.opencontainers.image.vendor=$PROJECT_ORG" \\
                            --label "org.opencontainers.image.authors=$PROJECT_ORG" \\
                            --label "org.opencontainers.image.title=$PROJECT_NAME" \\
                            --label "org.opencontainers.image.licenses=MIT" \\
                            --label "org.opencontainers.image.version=$VERSION" \\
                            --label "org.opencontainers.image.created=$BUILD_DATE" \\
                            --label "org.opencontainers.image.revision=$COMMIT_ID" \\
                            $@ --push .
                        docker build -f docker/Dockerfile -t cassocial:ci-publish-check .
                        tests/image.sh cassocial:ci-publish-check
                    '''
                }
            }
        }

        stage('Docker AIO') {
            when {
                expression { env.CHANGE_ID == null && env.IS_SCHEDULED != 'true' && (env.TAG_NAME || env.BRANCH_NAME == 'main') && fileExists('docker/Dockerfile.aio') }
            }
            agent { label 'amd64' }
            steps {
                withCredentials([string(credentialsId: 'github-token', variable: 'REGISTRY_TOKEN')]) {
                    sh '''
                        echo "$REGISTRY_TOKEN" | docker login ghcr.io -u "$PROJECT_ORG" --password-stdin
                        docker buildx create --name cassocial-aio-builder --use 2>/dev/null || docker buildx use cassocial-aio-builder
                        set -- -t "$REGISTRY:$COMMIT_ID-aio"
                        if [ "$BUILD_TYPE" = release ]; then
                            yymm="$(date -u +%y%m)"
                            set -- -t "$REGISTRY:$VERSION-aio" -t "$REGISTRY:latest-aio" -t "$REGISTRY:$yymm-aio" -t "$REGISTRY:$COMMIT_ID-aio"
                        elif [ "$BUILD_TYPE" = beta ]; then
                            set -- -t "$REGISTRY:beta-aio" -t "$REGISTRY:$COMMIT_ID-aio"
                        fi
                        docker buildx build -f docker/Dockerfile.aio --platform linux/amd64,linux/arm64 \\
                            --build-arg VERSION="$VERSION" \\
                            --build-arg COMMIT_ID="$COMMIT_ID" \\
                            --build-arg BUILD_DATE="$BUILD_DATE" \\
                            --build-arg BUILD_EPOCH="$BUILD_EPOCH" \\
                            --label "org.opencontainers.image.vendor=$PROJECT_ORG" \\
                            --label "org.opencontainers.image.authors=$PROJECT_ORG" \\
                            --label "org.opencontainers.image.title=$PROJECT_NAME-aio" \\
                            --label "org.opencontainers.image.description=$PROJECT_NAME - all-in-one (debian + postgresql + valkey + tor)" \\
                            --label "org.opencontainers.image.licenses=MIT" \\
                            --label "org.opencontainers.image.version=$VERSION" \\
                            --label "org.opencontainers.image.created=$BUILD_DATE" \\
                            --label "org.opencontainers.image.revision=$COMMIT_ID" \\
                            --label "org.opencontainers.image.url=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \\
                            --label "org.opencontainers.image.source=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \\
                            --label "org.opencontainers.image.documentation=$DOCS_URL" \\
                            --annotation "manifest:org.opencontainers.image.vendor=$PROJECT_ORG" \\
                            --annotation "manifest:org.opencontainers.image.authors=$PROJECT_ORG" \\
                            --annotation "manifest:org.opencontainers.image.title=$PROJECT_NAME-aio" \\
                            --annotation "manifest:org.opencontainers.image.description=$PROJECT_NAME - all-in-one (debian + postgresql + valkey + tor)" \\
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \\
                            --annotation "manifest:org.opencontainers.image.version=$VERSION" \\
                            --annotation "manifest:org.opencontainers.image.created=$BUILD_DATE" \\
                            --annotation "manifest:org.opencontainers.image.revision=$COMMIT_ID" \\
                            --annotation "manifest:org.opencontainers.image.url=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \\
                            --annotation "manifest:org.opencontainers.image.source=https://github.com/$PROJECT_ORG/$INTERNAL_NAME" \\
                            --annotation "manifest:org.opencontainers.image.documentation=$DOCS_URL" \\
                            "$@" --push .
                        docker build -f docker/Dockerfile.aio -t cassocial:ci-aio-publish-check .
                        tests/image.sh cassocial:ci-aio-publish-check
                    '''
                }
            }
        }

        stage('Docker Devel') {
            when {
                beforeAgent true
                allOf {
                    expression { env.CHANGE_ID == null && fileExists('docker/Dockerfile.dev') }
                    anyOf {
                        expression { env.BRANCH_NAME == 'main' }
                        expression { env.IS_SCHEDULED == 'true' && env.SCHEDULE_HOUR == '04' }
                    }
                }
            }
            agent { label 'amd64' }
            steps {
                withCredentials([string(credentialsId: 'github-token', variable: 'REGISTRY_TOKEN')]) {
                    sh '''
                        echo "$REGISTRY_TOKEN" | docker login ghcr.io -u "$PROJECT_ORG" --password-stdin
                        docker buildx create --name cassocial-builder --use 2>/dev/null || docker buildx use cassocial-builder
                        docker buildx build -f docker/Dockerfile.dev --platform linux/amd64,linux/arm64 \\
                            --build-arg VERSION="$COMMIT_ID" \\
                            --build-arg COMMIT_ID="$COMMIT_ID" \\
                            --build-arg BUILD_DATE="$BUILD_DATE" \\
                            --build-arg BUILD_EPOCH="$BUILD_EPOCH" \\
                            --label "org.opencontainers.image.vendor=$PROJECT_ORG" \\
                            --label "org.opencontainers.image.authors=$PROJECT_ORG" \\
                            --label "org.opencontainers.image.title=$PROJECT_NAME-devel" \\
                            --label "org.opencontainers.image.licenses=MIT" \\
                            --label "org.opencontainers.image.version=$COMMIT_ID" \\
                            --label "org.opencontainers.image.created=$BUILD_DATE" \\
                            --label "org.opencontainers.image.revision=$COMMIT_ID" \\
                            -t "$REGISTRY:devel" --push .
                        docker build -f docker/Dockerfile.dev -t cassocial:ci-devel-publish-check .
                        tests/image.sh cassocial:ci-devel-publish-check
                    '''
                }
            }
        }
    }

    post {
        always {
            cleanWs()
        }
    }
}
