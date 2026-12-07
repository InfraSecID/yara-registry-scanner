# syntax=docker/dockerfile:1.7

# ---- build -----------------------------------------------------------------
# Alpine 3.21 ships YARA 4.5.x; go-yara v4.3.4 requires libyara >= 4.3.
FROM golang:1.22-alpine3.21 AS builder

RUN apk add --no-cache build-base pkgconf yara-dev wget

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=dev
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) trivy_arch="64bit"; trivy_sha="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6" ;; \
      arm64) trivy_arch="ARM64"; trivy_sha="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595" ;; \
      *) echo "unsupported target architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    wget -q "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-${trivy_arch}.tar.gz" -O /tmp/trivy.tar.gz; \
    echo "$trivy_sha  /tmp/trivy.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tar.gz -C /tmp trivy; \
    install -D -m 0755 /tmp/trivy /out/trivy
RUN CGO_ENABLED=1 GOOS=linux go build \
      -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/scanner ./cmd/scanner

# ---- runtime ---------------------------------------------------------------
FROM alpine:3.25

RUN apk add --no-cache yara ca-certificates tzdata \
    && addgroup -S -g 65532 scanner \
    && adduser -S -u 65532 -G scanner -H -s /bin/false scanner \
    && mkdir -p /tmp/scans /rules /data /var/lib/trivy \
    && chown -R 65532:65532 /tmp/scans /data /var/lib/trivy \
    && chmod 0700 /tmp/scans

COPY --from=builder /out/scanner /usr/local/bin/scanner
COPY --from=builder /out/trivy /usr/local/bin/trivy
COPY --chown=65532:65532 rules/ /rules/

USER 65532:65532
WORKDIR /app

ENV PORT=8080 \
    YARA_RULES_PATH=/rules \
    TEMP_DIR=/tmp/scans \
    TRIVY_CACHE_DIR=/var/lib/trivy \
    DATABASE_PATH=/data/scanner.db \
    MAX_FILE_SIZE_MB=100 \
    LOG_LEVEL=info

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/usr/local/bin/scanner"]
