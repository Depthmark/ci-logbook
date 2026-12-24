.PHONY: build test test-race lint vuln-check tidy-check ci

# Pinned so a local run and CI check against the same scanner.
GOVULNCHECK_VERSION ?= v1.10.0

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

tidy-check:
	go mod tidy
	git diff --exit-code -- go.mod go.sum

ci: lint test-race vuln-check tidy-check build
