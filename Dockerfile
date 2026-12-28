# syntax=docker/dockerfile:1.7
# Built on $BUILDPLATFORM and cross-compiled, so Go never runs under emulation.
# Both images are pinned by index digest; keep the builder's Go at or above go.mod's.
FROM --platform=$BUILDPLATFORM cgr.dev/chainguard/go:latest@sha256:2ba57c427ac6635ac4f47ac546fd8d9277432bec159a93adce288a594b16269b AS builder

WORKDIR /build
ENV GOMODCACHE=/cache/mod GOCACHE=/cache/build GOTOOLCHAIN=local

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/cache/mod,sharing=locked \
    go mod download && go mod verify

COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN --mount=type=cache,target=/cache/mod,sharing=locked \
    --mount=type=cache,target=/cache/build,sharing=locked \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /logbook ./cmd/logbook

FROM cgr.dev/chainguard/static:latest@sha256:9616212efb30553fb3426d2ce6dc82ff0c0199b209052683a76401331b654b80

LABEL org.opencontainers.image.source="https://github.com/Depthmark/ci-logbook"
LABEL org.opencontainers.image.title="ci-logbook"
LABEL org.opencontainers.image.description="Runner-agnostic evidence archive for CI job logs"
LABEL org.opencontainers.image.licenses="MIT"
# x-release-please-start-version
LABEL org.opencontainers.image.version="0.1.0"
# x-release-please-end

COPY --from=builder /logbook /logbook

EXPOSE 8080

# Numeric, so Kubernetes can enforce runAsNonRoot without reading /etc/passwd.
USER 65532:65532

ENTRYPOINT ["/logbook"]
