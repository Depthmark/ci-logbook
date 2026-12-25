.PHONY: build test test-race lint vuln-check license-check tidy-check ci

# Pinned so a local run and CI use the same tools.
GOVULNCHECK_VERSION ?= v1.10.0
GO_LICENSES_VERSION ?= v2.0.1

build:
	go build ./...
	go build -o bin/logbook ./cmd/logbook

test:
	go test ./...

test-race:
	go test -race ./...

lint:
	golangci-lint run ./...

vuln-check:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# ADR 0004: no copyleft and no scanner code in the logbook binary. SSPL counts as
# unknown. Gitleaks is MIT, so scanners are also refused by path.
license-check:
	go run github.com/google/go-licenses/v2@$(GO_LICENSES_VERSION) report ./cmd/logbook
	go run github.com/google/go-licenses/v2@$(GO_LICENSES_VERSION) check --disallowed_types=forbidden,restricted,unknown ./cmd/logbook
	! go list -deps ./cmd/logbook | grep -E '^github\.com/(trufflesecurity|zricethezav/gitleaks)/'

tidy-check:
	go mod tidy
	git diff --exit-code -- go.mod go.sum

ci: lint test-race vuln-check license-check tidy-check build
