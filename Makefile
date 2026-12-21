.PHONY: build build-linux build-all test lint sec vuln vet fmt fmt-check proto ci tools clean package-deb

# Pinned tool versions — Renovate raises them together with .gitlab-ci.yml.
# renovate: datasource=go depName=github.com/golangci/golangci-lint/v2
GOLANGCI_LINT_VERSION := v2.16.0
# renovate: datasource=go depName=github.com/securego/gosec/v2
GOSEC_VERSION         := v2.30.0
# renovate: datasource=go depName=golang.org/x/vuln
GOVULNCHECK_VERSION   := v1.11.0
# renovate: datasource=go depName=golang.org/x/tools
GOIMPORTS_VERSION     := v0.54.0
# renovate: datasource=go depName=github.com/bufbuild/buf
BUF_VERSION           := v1.76.0

BINARY        := phpanel-agent
TOOL_BINARY   := phpanel-agent-tool
CGEXEC_BINARY := phpanel-cgexec
VERSION     := $(shell . deployments/packaging/binaries.sh && phpanel_build_version)
BUILD_HASH  := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIME  := $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
# Never add -trimpath: check-rollback and the hot-patch read main.version
# from the -ldflags recorded in the binary's build information.
LDFLAGS     := -s -w -X main.version=$(VERSION) -X main.buildHash=$(BUILD_HASH) -X main.buildTime=$(BUILD_TIME)
GOBIN       := $(shell go env GOPATH)/bin

# Build native binaries (daemon + operator tool).
build:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/agent
	go build -ldflags "$(LDFLAGS)" -o bin/$(TOOL_BINARY) ./cmd/agent-tools/phpanel-agent-tool

# Build static Linux amd64 binaries. Loops the shared packaging manifest so the
# binary set stays in lock-step with .gitlab-ci.yml and the .deb/.rpm.
build-linux:
	@. deployments/packaging/binaries.sh; phpanel_agent_binaries | while read name pkg; do \
		echo "building $$name (linux/amd64)"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/$$name-linux-amd64 $$pkg || exit 1; \
	done

# Build all targets (linux amd64 + arm64).
build-all: build-linux
	@. deployments/packaging/binaries.sh; phpanel_agent_binaries | while read name pkg; do \
		echo "building $$name (linux/arm64)"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/$$name-linux-arm64 $$pkg || exit 1; \
	done

# Run tests with race detector
test:
	go test -v -race -count=1 ./...

# Run linter. `config verify` first: golangci-lint v2 drops config keys it
# does not recognise without a word, so a stale key silently disables a gate.
lint:
	$(GOBIN)/golangci-lint config verify
	$(GOBIN)/golangci-lint run

# Static security analysis. -exclude=G104 because golangci-lint's errcheck
# already covers unhandled errors with a curated exclusion list in
# .golangci.yml; running both duplicates findings without coordinated
# filtering. Keep generated protobuf output out of gosec, matching CI.
sec:
	$(GOBIN)/gosec -exclude=G104 -exclude-dir=gen -exclude-dir=.gomodcache ./...

# Vulnerability scan against the Go module graph.
vuln:
	$(GOBIN)/govulncheck ./...

# Run go vet
vet:
	go vet ./...

# Format code
fmt:
	gofmt -w -s .
	@test -f $(GOBIN)/goimports && $(GOBIN)/goimports -w -local github.com/pidginhost/ph-panel-agent . || true

# Check formatting (fails if not formatted)
fmt-check:
	@test -z "$$(gofmt -l .)" || (echo "Files not formatted:" && gofmt -l . && exit 1)

# Generate protobuf code
proto:
	cd api/proto && buf generate

# Run all CI checks locally — single entrypoint mirrored in the panel
# repo so discipline stays uniform across both sides of the fleet.
ci: fmt-check vet lint sec vuln test build

# Install dev tools at pinned versions.
tools:
	go install golang.org/x/tools/cmd/goimports@$(GOIMPORTS_VERSION)
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	go install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)
	go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	go install github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)

# Build .deb package (requires dpkg-deb — run on Linux or in CI)
package-deb: build-linux
	@VERSION=$$(printf '%s' "$(VERSION)" | sed 's/^v//'); \
	PKGDIR=dist/deb-amd64; \
	mkdir -p $$PKGDIR/DEBIAN $$PKGDIR/usr/share/phpanel-agent $$PKGDIR/usr/lib/systemd/system $$PKGDIR/usr/lib/phpanel; \
	sed -e "s/^Version:.*/Version: $$VERSION/" \
	    deployments/packaging/deb/control > $$PKGDIR/DEBIAN/control; \
	cp deployments/packaging/deb/postinst $$PKGDIR/DEBIAN/postinst; \
	cp deployments/packaging/deb/prerm $$PKGDIR/DEBIAN/prerm; \
	chmod 755 $$PKGDIR/DEBIAN/postinst $$PKGDIR/DEBIAN/prerm; \
	. deployments/packaging/binaries.sh; phpanel_agent_binaries | while read name pkg; do \
		cp dist/$$name-linux-amd64 $$PKGDIR/usr/share/phpanel-agent/$$name || exit 1; \
		chmod 755 $$PKGDIR/usr/share/phpanel-agent/$$name; \
	done; \
	cp configs/agent.example.yaml $$PKGDIR/usr/share/phpanel-agent/agent.example.yaml; \
	cp deployments/packaging/install-agent-runtime.sh $$PKGDIR/usr/share/phpanel-agent/install-agent-runtime.sh; \
	chmod 755 $$PKGDIR/usr/share/phpanel-agent/install-agent-runtime.sh; \
	cp deployments/systemd/*.service $$PKGDIR/usr/lib/systemd/system/; \
	install -m 0644 deployments/packaging/node-socket-wrapper.js $$PKGDIR/usr/lib/phpanel/node-socket-wrapper.js; \
	dpkg-deb --build $$PKGDIR dist/phpanel-agent_$${VERSION}_amd64.deb

# Clean build artifacts
clean:
	rm -rf bin/ dist/
	go clean
