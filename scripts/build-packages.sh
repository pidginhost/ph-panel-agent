#!/bin/bash
set -euo pipefail

VERSION="${1:-0.1.0}"
ARCH="${2:-amd64}"

echo "Building phpanel-agent packages v${VERSION} for ${ARCH}..."

# Build binaries
CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o dist/phpanel-agent ./cmd/agent
CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o dist/phpanel-agent-tool ./cmd/agent-tools/phpanel-agent-tool

echo "Binaries built:"
echo "  dist/phpanel-agent"
echo "  dist/phpanel-agent-tool"
echo ""
echo "To create packages, use nfpm or fpm:"
echo "  nfpm package --config nfpm.yaml --packager deb"
echo "  nfpm package --config nfpm.yaml --packager rpm"
