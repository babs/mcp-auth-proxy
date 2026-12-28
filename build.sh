#!/usr/bin/env bash
set -euo pipefail

MODULE=$(awk '$1 == "module" { print $2; exit }' go.mod)
# Strip Go SIV major-version suffix (/v2, /v3, ...) so binary, image, and repo URL keep the repository name.
REPO_PATH=$(sed -E 's#/v[0-9]+$##' <<<"$MODULE")
BINBASE=${REPO_PATH##*/}
VERSION=${VERSION:-${GITHUB_REF_NAME:-}}
VERSION=${VERSION:-v0.0.0}
COMMIT_HASH="$(git rev-parse --short HEAD 2>/dev/null)"
COMMIT_HASH=${COMMIT_HASH:-00000000}
DIRTY=$(git diff --quiet 2>/dev/null || echo '-dirty')
BUILD_TIMESTAMP=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
BUILDER=$(go version)
PROJECT_URL="https://${REPO_PATH}"

LDFLAGS=(
    "-s" "-w"
    "-X 'main.Version=${VERSION}'"
    "-X 'main.CommitHash=${COMMIT_HASH}${DIRTY}'"
    "-X 'main.BuildTimestamp=${BUILD_TIMESTAMP}'"
    "-X 'main.Builder=${BUILDER}'"
    "-X 'main.ProjectURL=${PROJECT_URL}'"
)

echo "[*] Build info"
echo "   Version=${VERSION}"
echo "   CommitHash=${COMMIT_HASH}${DIRTY}"
echo "   BuildTimestamp=${BUILD_TIMESTAMP}"
echo "   Builder=${BUILDER}"
echo "   ProjectURL=${PROJECT_URL}"

[ "${1:-}" != "docker" ] && echo "[*] Building local binary" && \
    CGO_ENABLED=0 go build -ldflags="${LDFLAGS[*]}" -o "${BINBASE}" ./

[ "${1:-}" != "local" ] && echo "[*] Building docker image" && \
    docker build \
        --progress=plain \
        --build-arg=VERSION="${VERSION}" \
        --build-arg=COMMIT_HASH="${COMMIT_HASH}${DIRTY}" \
        --build-arg=BUILD_TIMESTAMP="${BUILD_TIMESTAMP}" \
        --build-arg=BUILDER="${BUILDER}" \
        --build-arg=PROJECT_URL="${PROJECT_URL}" \
        -t "${BINBASE}:latest" .
