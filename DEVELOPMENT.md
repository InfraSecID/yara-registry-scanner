# Development

This document covers the local toolchain, commands, architecture notes, and
debugging workflow. For the threat model and reporting process, read
[SECURITY.md](SECURITY.md). For contribution rules, read
[CONTRIBUTING.md](CONTRIBUTING.md).

## Toolchain versions

| Tool | Version | Notes |
| --- | --- | --- |
| Go | 1.22.x | `go.mod` declares `go 1.22.0` |
| libyara | 4.3+ | 4.5.x recommended; Alpine 3.21 ships 4.5.x |
| Python | 3.11+ | Harness uses only the standard library + `yara-python` |
| `yara-python` | 4.5.1 | Pinned in `tests/harness/requirements.txt` |
| Docker | 24+ | Needed for image pull/save integration |
| Prometheus | 2.53.x | Optional, for local dashboards |
| Grafana | 11.x | Optional |

## Install build dependencies

### Debian / Ubuntu

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libyara-dev python3 python3-pip
```

Verify:

```bash
pkg-config --modversion yara
go version
python3 --version
```

### macOS (Homebrew)

```bash
brew install go yara pkg-config python@3.11
export PKG_CONFIG_PATH="$(brew --prefix yara)/lib/pkgconfig"
```

### Custom libyara prefix

If libyara is not on the default search path:

```bash
export PKG_CONFIG_PATH=/opt/yara/lib/pkgconfig:$PKG_CONFIG_PATH
export LD_LIBRARY_PATH=/opt/yara/lib:$LD_LIBRARY_PATH   # Linux
export DYLD_LIBRARY_PATH=/opt/yara/lib:$DYLD_LIBRARY_PATH # macOS
```

`go-yara` uses cgo. `CGO_ENABLED=0` will not build this project.

## Common commands

```bash
make help          # list targets
make test          # go test ./... -race -count=1
make lint          # go vet + golangci-lint (if installed)
make rules-test    # Python harness with --verify
make build         # docker build
make up            # docker compose up -d --build
make down          # docker compose down
make security      # govulncheck + gitleaks + trivy fs
make clean         # remove local artifacts and compose volumes
```

Equivalent raw commands:

```bash
gofmt -l .                       # must print nothing
go vet ./...
go test ./... -race -count=1
go build -trimpath -o bin/scanner ./cmd/scanner

python3 -m pip install -r tests/harness/requirements.txt
python3 tests/harness/scan_test.py tests/fixtures --rules-dir rules --verify
python3 tests/harness/scan_test.py tests/fixtures --rules-dir rules \
  --json-out /tmp/yara-report.json
```

## Running locally without Docker

The service requires a Docker daemon for `/ready` and for scans, but the HTTP
surface can be exercised without one:

```bash
PORT=18080 \
WEBHOOK_SECRET='local-dev-secret-0123456789' \
YARA_RULES_PATH="$PWD/rules" \
TEMP_DIR=/tmp/scans \
LOG_LEVEL=debug \
go run ./cmd/scanner
```

In another terminal:

```bash
curl -sS http://127.0.0.1:18080/health
curl -sS http://127.0.0.1:18080/ready      # 503 without a daemon
curl -sS http://127.0.0.1:18080/metrics | grep yara_

BODY='{"events":[]}'
SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac 'local-dev-secret-0123456789' -hex | awk '{print $2}')
curl -i -X POST http://127.0.0.1:18080/webhook \
  -H "Content-Type: application/json" \
  -H "X-Registry-Signature: sha256=$SIG" \
  --data "$BODY"
```

To test a real scan locally, point `DOCKER_HOST` at a disposable daemon and use
a small public image. Do not scan production images on a shared daemon.

## Running the full stack

```bash
cp .env.example .env
# edit .env: WEBHOOK_SECRET, GRAFANA_ADMIN_PASSWORD, DOCKER_GID
docker compose up -d --build
docker compose logs -f scanner
```

Useful checks:

```bash
docker compose ps
curl -fsS http://localhost:8080/health
curl -fsS http://localhost:9090/-/healthy
curl -fsS http://localhost:3000/api/health
```

Stop and remove volumes:

```bash
docker compose down -v
```

## Architecture notes

### Scan lifecycle

`webhook.Handler.HandleWebhook` validates the signature, decodes the JSON, and
enqueues a `job{image, queuedAt}`. A worker calls `Scanner.ScanImage`, which:

1. creates `TEMP_DIR/scan-<id>-*/rootfs`;
2. calls `Extractor.PullAndExtract` (pull → save → spool → manifest → layers);
3. walks the rootfs with `filepath.WalkDir`, skipping symlinks, non-regular
   files, zero-byte files, and files over `MAX_FILE_SIZE_MB`;
4. calls `YARAScanner.ScanFile` per file with `YARA_SCAN_TIMEOUT`;
5. sorts matches, keeps at most 1000 in memory, computes the verdict, records
   metrics, and removes the temp directory via `defer`.

### Why layers are spooled

`docker save` writes `manifest.json` at the end of the outer tar. The manifest is
the only trustworthy source of layer order, so each `layer.tar` is copied to a
private temp file as it is encountered. After the outer tar is consumed, layers
are applied in manifest order. The tar member name is used only as a map key
(after `cleanArchiveName`), never as a destination path.

### Whiteouts

Each layer is read twice. Pass one handles `.wh.<name>` (remove that entry) and
`.wh..wh..opq` (clear the directory). Pass two extracts directories and regular
files. This ordering matters: a whiteout in layer N must hide content from layer
N-1 even if the delete marker appears after other entries in the tar.

### YARA includes

`NewYARAScanner` sets an include callback. An include is resolved relative to the
including file, evaluated with `filepath.EvalSymlinks`, and accepted only if it
is a regular file inside the rules root and ≤1 MiB. Rejected includes return
nil and log a warning; libyara then reports a compile error, which aborts
startup.

### Concurrency

`yara.Rules` is safe for concurrent scans. Each `ScanFile` opens its own file
descriptor. Workers do not share mutable scan state; the only shared structures
are the ruleset, metrics, and logger, all of which are concurrency-safe. The job
channel is closed exactly once in `Handler.Close`.

## Debugging

### YARA rules do not compile

The startup error includes the compiler message with file basename and line.
Reproduce quickly with the Python harness, which prints the underlying libyara
error:

```bash
python3 tests/harness/scan_test.py tests/fixtures --rules-dir rules
```

Common causes: a string identifier used in `condition` without `$`, an
unbounded regex, or a `filesize` comparison missing units. Note that YARA
requires integer literals for sizes in some contexts; use `50MB`.

### `pkg-config: Package yara not found`

Install `libyara-dev` or set `PKG_CONFIG_PATH`. Confirm with:

```bash
pkg-config --cflags --libs yara
```

### `libyara.so.X: cannot open shared object file`

The binary found headers at build time but not the shared library at run time.
Set `LD_LIBRARY_PATH`, or install libyara system-wide.

### `/ready` is 503

Either the Docker daemon is unreachable (`DOCKER_HOST`, socket permissions) or
zero rules loaded. Check the startup log for `rule_count`. The process exits if
rules fail to compile; it does not serve a partial ruleset.

### Webhook returns 401

Sign the **exact bytes** you send. A trailing newline added by `echo` changes the
HMAC. Use `printf '%s' "$BODY"` and the same secret as the service. The header
must be `sha256=<lowercase hex>`.

### Queue full (503)

Lower the push rate, raise `SCAN_QUEUE_SIZE`, or add workers. Each worker can
hold one extracted image in `TEMP_DIR`; size disk accordingly
(`SCAN_WORKERS × MAX_EXTRACT_SIZE_MB`, plus layer spool overhead).

### Scans time out

`SCAN_TIMEOUT` bounds the whole operation (default 15m). Large images with many
files may need a higher value; `YARA_SCAN_TIMEOUT` must remain ≤
`SCAN_TIMEOUT`. A per-file timeout increments `yara_scan_errors_total` and the
file is counted as skipped, not clean.

## Performance tuning

- `SCAN_WORKERS` is bounded by CPU and disk I/O; YARA is CPU-bound. Start with
  the number of physical cores, not logical, and measure.
- `MAX_FILE_SIZE_MB=100` skips large binaries that are expensive to scan. Lower
  it if your images do not contain large legitimate files.
- `MAX_EXTRACT_SIZE_MB` controls both disk use and scan surface. 4 GiB is a
  reasonable default for general-purpose images.
- Rule efficiency matters more than worker count for large trees. Prefer literal
  strings and bounded regexes; avoid `.*` across large files.

## Release checklist

1. Update rule metadata and both READMEs if behavior changed.
2. Run `make test`, `make rules-test`, `make lint`, and `make security`.
3. Build the image and run the compose stack against a disposable registry.
4. Tag the release and publish the image digest.
5. Record the scan of the released image itself (dogfooding).

## Repository layout

```text
cmd/scanner/            HTTP entrypoint and config
internal/logger/        JSON slog + redaction
internal/metrics/       Prometheus collectors
internal/scanner/       YARA, extraction, orchestration
internal/webhook/       HMAC, validation, queue, callbacks
rules/                  YARA rules (read-only at runtime)
tests/fixtures/         Harmless rule-test files
tests/harness/          Python 3.11 rule harness
infra/                  Prometheus + Grafana provisioning
```
