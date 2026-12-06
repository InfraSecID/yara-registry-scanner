# YARA Registry Scanner

[![CI](https://github.com/InfraSecID/yara-registry-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/InfraSecID/yara-registry-scanner/actions/workflows/ci.yml)
[![Go 1.22](https://img.shields.io/badge/Go-1.22-00ADD8?logo=go&logoColor=white)](https://go.dev/doc/go1.22)
[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/release/python-3110/)
[![YARA 4.x](https://img.shields.io/badge/YARA-4.x-6A1B9A)](https://virustotal.github.io/yara/)
[![Docker](https://img.shields.io/badge/Docker-27-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Security Policy](https://img.shields.io/badge/security-policy-red.svg)](SECURITY.md)

A registry push webhook service that pulls container images, extracts their
filesystems without executing them, and scans every regular file with YARA.
Built with Go 1.22, `github.com/hillu/go-yara/v4`, the Docker SDK, and
Prometheus. Shipping an image is asynchronous: the webhook returns `202` and a
bounded worker pool performs the scan.

> **Not a sandbox.** Extraction skips symlinks, hardlinks and device nodes, but
> libyara still parses attacker-supplied bytes. Run the scanner on a dedicated
> host, keep the rule set read-only, and treat the Docker socket as
> host-root-equivalent. See [SECURITY.md](SECURITY.md).

---

## 1. Overview

`yara-registry-scanner` sits next to a container registry. When a CI pipeline
pushes an image, the registry (or a small relay) sends a signed webhook. The
scanner:

1. verifies the HMAC-SHA256 signature in constant time;
2. validates the repository and tag against the Docker reference grammar;
3. enqueues an image reference into a bounded worker queue;
4. pulls the image through the Docker daemon and saves it as a tar stream;
5. spools each layer to a private temp file, reads the manifest, and applies
   layers bottom-to-top while honoring whiteouts;
6. walks the extracted rootfs and scans regular files with compiled YARA rules;
7. records Prometheus metrics, logs a structured verdict, and optionally POSTs
   the verdict to a callback URL.

The scan never starts or executes the image.

## 2. Features

- **Signed webhooks** — `X-Registry-Signature: sha256=<hex>` over the raw body,
  compared with `hmac.Equal`. A 1 MiB body cap and an event-count cap are
  applied before any work is queued.
- **Bounded asynchronous work** — configurable worker count and queue depth;
  overload returns `503` with `Retry-After` instead of unbounded goroutines.
- **Safe layer extraction** — absolute paths and `..` rejected, archive entry
  and decompressed-byte limits, symlinks/hardlinks/devices skipped, files
  created `0644`, directories `0755`.
- **Per-file YARA timeout** — 30 seconds by default, enforced by libyara, so a
  pathological file cannot pin a worker forever.
- **Deterministic verdicts** — matches sorted by file and rule; each match
  carries `severity` and `description` metadata from the rule.
- **Prometheus metrics** — scan totals by verdict, durations, files scanned,
  match counts by rule/severity, and errors by bounded reason label.
- **Hardened container** — non-root numeric UID `65532`, read-only root
  filesystem, `cap_drop: ALL`, `no-new-privileges`, read-only rules mount,
  healthcheck.
- **Testable rules** — five rules with `author`, `description`, `severity`,
  `reference` metadata, harmless fixtures, and a Python 3.11 harness.

## 3. Architecture

```text
registry push
      │
      ▼
POST /webhook ── HMAC + schema checks ── 202 Accepted
      │
      ▼
bounded queue (SCAN_QUEUE_SIZE)
      │
      ▼
worker pool (SCAN_WORKERS)
      │
      ├── docker pull + docker save
      ├── spool layers ── manifest order ── apply whiteouts
      ├── walk rootfs, skip links/devices/oversized files
      ├── YARA ScanFileDescriptor (30s/file)
      └── verdict ── logs / metrics / optional callback
```

| Component | Package | Responsibility |
| --- | --- | --- |
| HTTP service | `cmd/scanner` | Config, routes, readiness, graceful shutdown |
| Webhook | `internal/webhook` | HMAC, validation, queue, callbacks |
| Orchestration | `internal/scanner` | Pull, extract, walk, verdict |
| YARA | `internal/scanner/yara.go` | Compile rules, include sandbox, scan |
| Extraction | `internal/scanner/extract.go` | Tar/layer safety |
| Observability | `internal/metrics`, `internal/logger` | Prometheus, JSON `slog` |

Repository layout:

```text
yara-registry-scanner/
├── .github/
│   ├── dependabot.yml
│   └── workflows/
│       ├── ci.yml
│       └── security.yml
├── cmd/
│   └── scanner/
│       └── main.go
├── internal/
│   ├── logger/
│   │   └── logger.go
│   ├── metrics/
│   │   ├── metrics.go
│   │   └── metrics_test.go
│   ├── scanner/
│   │   ├── extract.go
│   │   ├── extract_test.go
│   │   ├── scanner.go
│   │   └── yara.go
│   └── webhook/
│       ├── handler.go
│       ├── handler_http_test.go
│       └── handler_test.go
├── infra/
│   ├── grafana/
│   │   ├── dashboards/
│   │   │   └── scanner-overview.json
│   │   └── provisioning/
│   │       ├── dashboards/
│   │       │   └── scanner.yml
│   │       └── datasources/
│   │           └── prometheus.yml
│   └── prometheus/
│       └── prometheus.yml
├── rules/
│   ├── crypto_wallet_stealer.yar
│   ├── cryptominer.yar
│   ├── reverse_shell.yar
│   ├── suspicious_packer.yar
│   └── webshell.yar
├── tests/
│   ├── fixtures/
│   │   ├── benign/
│   │   │   └── hello.txt
│   │   ├── suspicious/
│   │   │   ├── fake_miner.txt
│   │   │   └── fake_webshell.php
│   │   └── README.md
│   └── harness/
│       ├── requirements.txt
│       └── scan_test.py
├── .dockerignore
├── .env.example
├── .gitignore
├── CONTRIBUTING.md
├── DEVELOPMENT.md
├── Dockerfile
├── docker-compose.yml
├── go.mod
├── go.sum
├── LICENSE
├── Makefile
├── README.id.md
├── README.md
└── SECURITY.md
```

## 4. Quick start

### Prerequisites

- Docker Engine 24+ with a reachable daemon (the compose stack mounts the
  socket).
- For local Go development: Go 1.22, `pkg-config`, and libyara 4.3+ headers.
- For rule tests: Python 3.11 and `yara-python`.

```bash
git clone https://github.com/InfraSecID/yara-registry-scanner.git
cd yara-registry-scanner

cp .env.example .env
# Set unique values for WEBHOOK_SECRET, BOOTSTRAP_ADMIN_PASSWORD, and
# GRAFANA_ADMIN_PASSWORD. Use `openssl rand -hex 32` to generate random values.
# DOCKER_GID must match the host socket group:
echo "DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)" >> .env

docker compose config --quiet
docker compose up -d --build
docker compose ps
```

The compose stack refuses to start without the required secrets. Set the
bootstrap admin password to 16-72 characters. The first admin username is
`BOOTSTRAP_ADMIN_USERNAME` (default `admin`); its password is
`BOOTSTRAP_ADMIN_PASSWORD`. Keep the `.env` file private and out of version
control.

Endpoints:

| Endpoint | Purpose |
| --- | --- |
| `GET /` | Authenticated security dashboard |
| `GET /login` | Local account login |
| `POST /webhook` | Signed registry push events |
| `GET /health` | Liveness (process is up) |
| `GET /ready` | Readiness (Docker ping + rules loaded) |
| `GET /metrics` | Prometheus exposition (host-bound to loopback by Compose) |

### Open the services

After `docker compose up -d --build`, open these URLs from a browser on the
machine running Docker:

| Service | URL | Access |
| --- | --- | --- |
| Scanner dashboard | [http://localhost:8080/](http://localhost:8080/) | Sign in as `BOOTSTRAP_ADMIN_USERNAME` (default `admin`) using `BOOTSTRAP_ADMIN_PASSWORD` from `.env`. Roles: admin, operator, viewer. |
| Registry | [http://localhost:5000/v2/](http://localhost:5000/v2/) | Docker Registry API (returns `{}` when healthy), not a web dashboard. No registry username/password or TLS is configured. |
| Prometheus | [http://localhost:9090](http://localhost:9090) | No login is configured; Compose binds this port to loopback only. |
| Grafana | [http://localhost:3000](http://localhost:3000) | Username: `admin`. Password: `GRAFANA_ADMIN_PASSWORD` from `.env`. |

### Screenshots

![Security Dashboard](docs/images/Security%20Dashboard.png)

![Prometheus](docs/images/prometheus.png)

![Grafana](docs/images/grafana.png)

The scanner dashboard supports local accounts and optional OIDC. Configure
`OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, and `OIDC_CALLBACK_URL`
together to enable SSO; new OIDC accounts receive the viewer role until an
administrator changes it. Admins can create local users, assign roles, and
disable accounts or reset passwords. Disabling an account or resetting its
password revokes that account's active sessions. Operators can submit scans;
viewers can review/download reports.

Image scans run YARA plus Trivy checks for OS/library vulnerabilities,
misconfiguration, secrets, and licenses. Trivy downloads and refreshes its
official vulnerability database as needed; the cache persists in a Docker
volume. The first scan needs outbound Internet access. Secret findings retain
rule/location metadata only; matched secret values are not stored in reports.
JSON, HTML, and SARIF reports are available to authenticated users.

Compose binds published ports to `127.0.0.1`. If Docker runs on a remote host
or in a VS Code remote/container workspace, forward ports `8080`, `5000`,
`9090`, and `3000` in VS Code, or use a trusted reverse proxy. Keep the Docker
socket mount and registry allowlist restricted; do not expose unauthenticated
Registry/Prometheus services to an untrusted network.

Smoke test:

```bash
curl -fsS http://localhost:8080/health
curl -fsS http://localhost:8080/metrics | grep yara_
```

A signed request against the compose registry:

```bash
BODY='{"events":[{"action":"push","target":{"repository":"library/alpine","tag":"3.19"}}]}'
SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $2}')
curl -i -X POST http://localhost:8080/webhook \
  -H "Content-Type: application/json" \
  -H "X-Registry-Signature: sha256=$SIG" \
  --data "$BODY"
```

Expected: `202 Accepted`, then a scan attempt in the logs. If the daemon cannot
reach the registry, the scan fails closed and increments
`yara_scan_errors_total{reason="extract_failed"}`.

## 5. Configuration

All configuration is environment based; there are no config files.

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8080` | HTTP listen port |
| `WEBHOOK_SECRET` | *(required in Compose)* | HMAC secret for registry webhooks |
| `BOOTSTRAP_ADMIN_USERNAME` | `admin` | Initial local administrator username |
| `BOOTSTRAP_ADMIN_PASSWORD` | *(required, 16-72 chars)* | Initial local administrator password; stored as bcrypt hash after first setup |
| `DATABASE_PATH` | `/data/scanner.db` | SQLite database for users, sessions, scans, and audit events |
| `TRIVY_PATH` | `/usr/local/bin/trivy` | Trivy executable |
| `TRIVY_CACHE_DIR` | `/var/lib/trivy` | Persistent Trivy vulnerability database cache |
| `REGISTRY_ALLOWLIST` | `registry:5000` | Comma-separated registry host[:port] values accepted by manual dashboard scans |
| `COOKIE_SECURE` | `false` | Set `true` behind HTTPS to require secure session cookies |
| `OIDC_ISSUER` | *(empty)* | Optional OIDC issuer; set with the other OIDC values |
| `OIDC_CLIENT_ID` | *(empty)* | OIDC client ID |
| `OIDC_CLIENT_SECRET` | *(empty)* | OIDC client secret |
| `OIDC_CALLBACK_URL` | *(empty)* | Exact OIDC callback URL |
| `YARA_RULES_PATH` | `./rules` | Directory compiled at startup |
| `TEMP_DIR` | `/tmp/scans` | Per-scan working directory |
| `MAX_FILE_SIZE_MB` | `100` | Files larger than this are skipped |
| `MAX_EXTRACT_SIZE_MB` | `4096` | Total extracted bytes per image |
| `SCAN_WORKERS` | `2` | Concurrent scans (1–64) |
| `SCAN_QUEUE_SIZE` | `100` | Pending jobs (1–10000) |
| `SCAN_TIMEOUT` | `15m` | Whole-image deadline |
| `YARA_SCAN_TIMEOUT` | `30s` | Per-file YARA deadline |
| `REGISTRY_HOST` | `registry:5000` in Compose | Prefix for webhook repository names |
| `CALLBACK_URL` | *(empty)* | Optional verdict POST target |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |

The service refuses to start when required bootstrap credentials are weak or
missing, OIDC settings are incomplete, numeric values are out of range,
`YARA_SCAN_TIMEOUT > SCAN_TIMEOUT`, or `REGISTRY_HOST` contains a scheme, path
or whitespace.

## 6. Webhook contract

Request headers:

```text
Content-Type: application/json
X-Registry-Signature: sha256=<hex hmac of the exact body>
```

Payload (Docker distribution event shape):

```json
{
  "events": [
    {
      "action": "push",
      "target": {
        "repository": "team/app",
        "tag": "v1.2.3",
        "digest": "sha256:..."
      }
    }
  ]
}
```

Behavior:

| Condition | Response |
| --- | --- |
| Valid signature, at least one push queued | `202` `{"status":"queued",...}` |
| Missing/invalid signature | `401` |
| Body > 1 MiB | `413` |
| More than 50 events | `413` |
| JSON/schema failure or only invalid refs | `400` |
| Queue full | `503` + `Retry-After: 5` |
| Non-POST | `405` |

Only `action == "push"` is processed. Repository names must match the
distribution grammar (lowercase, `_`/`.`/`-` separators); tags must match
`[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`. A digest is not trusted as a pull
reference in this version; the tag is validated and used.

## 7. YARA rules

| Rule | Severity | Detects |
| --- | --- | --- |
| `Cryptominer_XMRig` | high | Miner binary name plus stratum/RandomX/donation markers |
| `Webshell_PHP_Eval` | critical | PHP superglobal input reaching eval/assert/exec sinks |
| `Reverse_Shell_OneLiner` | critical | bash `/dev/tcp`, `nc -e`, Python/Perl sockets, socat |
| `Suspicious_UPX_Packer` | medium | UPX magic plus section names |
| `Crypto_Wallet_Stealer` | high | Wallet/keystore cluster plus exfiltration language |

Every rule declares `author`, `description`, `severity`, `reference` (plus
`date` and `license`). Rules are compiled at startup; an invalid rule aborts
startup rather than silently scanning with a partial set. `include` is resolved
through a callback that only reads regular files that resolve inside
`YARA_RULES_PATH`, capped at 1 MiB.

Add a rule:

1. create `rules/your_rule.yar` with the required metadata;
2. add a harmless fixture under `tests/fixtures/suspicious/` and document it in
   `tests/fixtures/README.md`;
3. extend `EXPECTED_MATCHES` in `tests/harness/scan_test.py`;
4. run `make rules-test`;
5. confirm the benign fixture stays clean.

## 8. Scanning pipeline and limits

`PullAndExtract` uses `ImagePull` (decoding in-band daemon errors) then
`ImageSave`. The outer tar is streamed once:

- `manifest.json` is capped at 8 MiB;
- at most 4096 outer entries are visited;
- each `*/layer.tar` is spooled to an `os.CreateTemp` file under a private
  directory — the tar member name is never used as a filesystem path;
- layers are applied in **manifest order**, not archive order;
- at most 512 layers per image.

Each layer is scanned twice. Pass one applies `.wh.` whiteouts (including
`.wh..wh..opq`) so lower-layer content disappears before the new layer lands.
Pass two extracts only directories and regular files. Symlinks, hardlinks,
character/block devices, FIFOs and sockets are skipped. Paths are normalized to
slash form and rejected if absolute or if they escape after `path.Clean` and
`filepath.Rel`.

Limits: `MAX_EXTRACT_SIZE_MB` counts both spooled layer bytes and extracted file
bytes; the entry budget is `4096 × 512`. Zero-byte files, files over
`MAX_FILE_SIZE_MB`, and unreadable entries are counted as skipped. At most 1000
matches are retained in memory and in the callback; `total_matches` still
reports the full count and `matches_truncated` is set, so a match-flood cannot
exhaust memory.

## 9. Metrics and alerting

Metric names:

| Metric | Type | Labels |
| --- | --- | --- |
| `yara_scans_total` | counter | `image`, `verdict` |
| `yara_scan_duration_seconds` | histogram | `image` |
| `yara_files_scanned_total` | counter | `image` |
| `yara_matches_total` | counter | `rule`, `severity` |
| `yara_scan_errors_total` | counter | `reason` |

Label values are truncated and character-filtered to cap cardinality and keep
attacker-controlled image names from bloating Prometheus. Error reasons are a
fixed set (`extract_failed`, `scan_timeout`, `yara_file_scan`, `scan_failed`,
`webhook_invalid_signature`, `webhook_queue_full`, …).

The compose stack includes Prometheus at `:9090` and Grafana at `:3000`
(anonymous access disabled, admin password from the environment). The dashboard
`infra/grafana/dashboards/scanner-overview.json` shows scan rate by verdict, P99
duration, top rules, and errors by reason.

## 10. Verdict callbacks

Set `CALLBACK_URL` to receive a JSON `ScanResult`:

```json
{
  "image": "registry:5000/team/app:v1.2.3",
  "scan_id": "1d68a7da767b7783",
  "verdict": "suspicious",
  "matches": [
    {
      "rule": "Webshell_PHP_Eval",
      "namespace": "webshell",
      "severity": "critical",
      "description": "PHP webshell executing request superglobals via eval/assert/system-style sinks",
      "file": "var/www/html/shell.php",
      "strings": [{"identifier": "$eval_post", "offset": 166, "data": "eval($_POST"}]
    }
  ],
  "files_scanned": 1234,
  "files_skipped": 7,
  "bytes_scanned": 45678901,
  "total_matches": 1,
  "duration_ms": 8123,
  "started_at": "2026-12-06T04:44:08Z",
  "finished_at": "2026-12-06T04:44:16Z"
}
```

The callback must be `http`/`https` with a host and without embedded
credentials. Redirects are not followed, the client times out after 10 seconds,
and the body is signed with `X-Scanner-Signature: sha256=<hex>` using
`WEBHOOK_SECRET`. Callback failures are logged without the URL body and
increment `yara_scan_errors_total{reason="callback_failed"}`; they do not crash
a worker.

## 11. Development

```bash
# Debian/Ubuntu build dependencies
sudo apt-get install -y pkg-config libyara-dev

# Go checks
go mod download
gofmt -l .
go vet ./...
go test ./... -race -count=1

# Rule harness
python3 -m pip install -r tests/harness/requirements.txt
python3 tests/harness/scan_test.py tests/fixtures --rules-dir rules --verify

# Container
docker build -t yara-registry-scanner:local .
```

See [DEVELOPMENT.md](DEVELOPMENT.md) for the full local workflow, `Makefile`
targets, and debugging notes.

## 12. Testing

- `go test ./... -race` covers path traversal, symlink skip, whiteout handling,
  byte limits, HMAC verification, and reference injection.
- `tests/harness/scan_test.py --verify` compiles the real rules, scans the
  fixtures, and fails on missing **or unexpected** matches. This catches rules
  that quietly become over-broad.
- CI runs Go tests, the Python harness, `go vet`, `govulncheck`, a Docker build,
  and a Trivy image scan.

Fixtures are explicitly harmless. They contain no working exploit, miner
binary, or routable endpoint.

## 13. Deployment hardening

- Set `WEBHOOK_SECRET` to at least 32 random bytes; rotate on a schedule and
  reject empty secrets in production.
- Terminate TLS in front of the service and restrict `/metrics` to the
  monitoring network.
- Keep `rules/` read-only and versioned; every change is security-relevant.
- Run the container with the compose hardening flags already provided. Do not
  add `privileged`, host networking, or extra capabilities.
- The Docker socket grants effective host root. Prefer a dedicated Docker
  context or a socket proxy with a restricted API allowlist; see
  [SECURITY.md](SECURITY.md).
- Bound disk use: `TEMP_DIR` lives on a dedicated tmpfs/volume sized for one
  concurrent image per worker. The scanner removes each scan directory on both
  success and failure, but a killed process can leave data behind.
- Monitor `yara_scan_errors_total` and queue-full responses; sustained errors
  mean builds are shipping unscanned.

## 14. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `/ready` returns 503 | Docker socket unreachable or zero rules loaded |
| `401` on webhook | Body changed after signing, wrong secret, or missing `sha256=` prefix |
| `413` | Body > 1 MiB or > 50 events |
| `503` with `Retry-After` | Worker queue full; lower push rate or raise `SCAN_WORKERS` |
| `extract_failed` | Registry auth/network issue, or Docker cannot save the image |
| `pkg-config: Package yara not found` | Install `libyara-dev` or set `PKG_CONFIG_PATH` |
| `libyara.so.10: cannot open shared object file` | Set `LD_LIBRARY_PATH` to the libyara directory |
| YARA compile failure at startup | Fix the rule; the service intentionally refuses partial rulesets |

## 15. License

MIT — see [LICENSE](LICENSE). YARA itself is BSD-3-Clause; container base images
and dependencies retain their own licenses.

---

## 🇮🇩 Versi Bahasa Indonesia

### 1. Ringkasan

`yara-registry-scanner` adalah layanan webhook untuk registry container. Saat
sebuah image di-push, registry mengirim event bertanda tangan HMAC. Layanan
memverifikasi tanda tangan, memasukkan referensi image ke antrean terbatas, lalu
menarik image melalui Docker daemon, mengekstrak filesystem-nya **tanpa
menjalankannya**, dan memindai setiap file reguler dengan YARA. Hasil pemindaian
dikirim ke log, metrik Prometheus, dan opsional ke `CALLBACK_URL`.

> **Bukan sandbox.** Ekstraksi melewati symlink, hardlink, dan device node,
> tetapi libyara tetap memproses byte dari penyerang. Jalankan di host khusus,
> pasang aturan sebagai read-only, dan anggap Docker socket setara root host.
> Baca [SECURITY.md](SECURITY.md).

### 2. Fitur

- Webhook HMAC-SHA256 dengan perbandingan waktu-konstan (`hmac.Equal`).
- Batas body 1 MiB dan maksimum 50 event per request.
- Worker pool dan antrean terbatas; antrean penuh menghasilkan `503`.
- Ekstraksi tar yang aman: menolak path absolut dan `..`, membatasi jumlah
  entri/byte, melewati symlink/hardlink/device, menangani whiteout.
- Timeout YARA per file (default 30 detik) dan timeout total image (15 menit).
- Metrik Prometheus untuk scan, durasi, file, match, dan error.
- Container non-root UID `65532`, root filesystem read-only, `cap_drop: ALL`,
  `no-new-privileges`, aturan di-mount read-only, healthcheck.
- Lima aturan YARA dengan metadata lengkap dan fixture yang aman.

### 3. Arsitektur

```text
push registry → POST /webhook → verifikasi HMAC → 202
      → antrean → worker → pull + save → ekstraksi layer
      → walk rootfs → YARA per file → verdict → metrik/callback
```

| Komponen | Paket | Tanggung jawab |
| --- | --- | --- |
| HTTP | `cmd/scanner` | Konfigurasi, route, readiness, shutdown |
| Webhook | `internal/webhook` | HMAC, validasi, antrean, callback |
| Orkestrasi | `internal/scanner` | Pull, ekstraksi, walk, verdict |
| YARA | `internal/scanner/yara.go` | Kompilasi, include sandbox, scan |
| Ekstraksi | `internal/scanner/extract.go` | Keamanan tar/layer |
| Observability | `internal/metrics`, `internal/logger` | Prometheus, `slog` JSON |

### 4. Mulai cepat

```bash
git clone https://github.com/InfraSecID/yara-registry-scanner.git
cd yara-registry-scanner

cp .env.example .env
# Wajib: isi WEBHOOK_SECRET dan GRAFANA_ADMIN_PASSWORD yang kuat.
echo "DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)" >> .env

docker compose up -d --build
docker compose ps
```

Endpoint:

| Endpoint | Fungsi |
| --- | --- |
| `POST /webhook` | Event push bertanda tangan |
| `GET /health` | Liveness |
| `GET /ready` | Readiness (Docker + aturan YARA) |
| `GET /metrics` | Metrik Prometheus |

Uji cepat:

```bash
curl -fsS http://localhost:8080/health
BODY='{"events":[{"action":"push","target":{"repository":"library/alpine","tag":"3.19"}}]}'
SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $2}')
curl -i -X POST http://localhost:8080/webhook \
  -H "Content-Type: application/json" \
  -H "X-Registry-Signature: sha256=$SIG" --data "$BODY"
```

Respons yang diharapkan: `202 Accepted`, lalu log pemindaian. Jika registry
tidak dapat dijangkau, scan gagal secara tertutup dan menaikkan
`yara_scan_errors_total{reason="extract_failed"}`.

### 5. Konfigurasi

| Variabel | Default | Keterangan |
| --- | --- | --- |
| `PORT` | `8080` | Port HTTP |
| `WEBHOOK_SECRET` | *(kosong)* | Secret HMAC; kosong = verifikasi mati (hanya dev) |
| `YARA_RULES_PATH` | `./rules` | Direktori aturan |
| `TEMP_DIR` | `/tmp/scans` | Direktori kerja per scan |
| `MAX_FILE_SIZE_MB` | `100` | File lebih besar dilewati |
| `MAX_EXTRACT_SIZE_MB` | `4096` | Total byte ekstraksi per image |
| `SCAN_WORKERS` | `2` | Scan paralel (1–64) |
| `SCAN_QUEUE_SIZE` | `100` | Job menunggu (1–10000) |
| `SCAN_TIMEOUT` | `15m` | Batas waktu seluruh image |
| `YARA_SCAN_TIMEOUT` | `30s` | Batas waktu YARA per file |
| `REGISTRY_HOST` | *(kosong)* | Prefiks repository dari webhook |
| `CALLBACK_URL` | *(kosong)* | URL callback verdict |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |

Layanan menolak start jika nilai numerik di luar rentang,
`YARA_SCAN_TIMEOUT > SCAN_TIMEOUT`, atau `REGISTRY_HOST` mengandung skema,
path, atau spasi.

### 6. Kontrak webhook

Header:

```text
Content-Type: application/json
X-Registry-Signature: sha256=<hex HMAC dari body mentah>
```

Payload:

```json
{
  "events": [
    {
      "action": "push",
      "target": {
        "repository": "team/app",
        "tag": "v1.2.3",
        "digest": "sha256:..."
      }
    }
  ]
}
```

| Kondisi | Respons |
| --- | --- |
| Tanda tangan valid dan minimal satu push masuk antrean | `202` |
| Tanda tangan salah/kosong | `401` |
| Body > 1 MiB atau > 50 event | `413` |
| JSON/schema salah atau semua referensi tidak valid | `400` |
| Antrean penuh | `503` + `Retry-After: 5` |
| Bukan POST | `405` |

Hanya `action == "push"` yang diproses. Nama repository harus mengikuti tata
bahasa distribution (huruf kecil, pemisah `_`/`.`/`-`); tag harus cocok dengan
`[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`.

### 7. Aturan YARA

| Aturan | Severity | Mendeteksi |
| --- | --- | --- |
| `Cryptominer_XMRig` | high | Nama miner + penanda stratum/RandomX/donasi |
| `Webshell_PHP_Eval` | critical | Input superglobal PHP ke eval/assert/exec |
| `Reverse_Shell_OneLiner` | critical | `bash /dev/tcp`, `nc -e`, socket Python/Perl, socat |
| `Suspicious_UPX_Packer` | medium | Magic UPX + nama section |
| `Crypto_Wallet_Stealer` | high | Kumpulan wallet/keystore + bahasa eksfiltrasi |

Setiap aturan wajib memiliki `author`, `description`, `severity`, dan
`reference`. Aturan dikompilasi saat startup; aturan tidak valid menggagalkan
startup. `include` hanya boleh membaca file reguler di dalam
`YARA_RULES_PATH` (maksimum 1 MiB per file).

Untuk menambah aturan: buat file `.yar`, tambahkan fixture aman, perbarui
`EXPECTED_MATCHES` di harness, jalankan `make rules-test`, dan pastikan fixture
benign tetap bersih.

### 8. Pipeline dan batas

`ImagePull` menangani error daemon yang dikirim di dalam stream, lalu
`ImageSave` menghasilkan tar. `manifest.json` dibatasi 8 MiB, maksimum 4096
entri luar, dan 512 layer. Setiap `layer.tar` di-spool ke file temp privat;
nama di dalam tar tidak pernah dipakai sebagai path. Layer diterapkan sesuai
urutan manifest, bukan urutan arsip.

Setiap layer dibaca dua kali: pertama untuk whiteout (`.wh.` dan
`.wh..wh..opq`), kedua untuk mengekstrak direktori dan file reguler. Symlink,
hardlink, device, FIFO, dan socket dilewati. Path dinormalisasi dan ditolak
jika absolut atau keluar dari root ekstraksi. Batas byte mencakup byte layer
yang di-spool dan byte file yang diekstrak.

### 9. Metrik

| Metrik | Tipe | Label |
| --- | --- | --- |
| `yara_scans_total` | counter | `image`, `verdict` |
| `yara_scan_duration_seconds` | histogram | `image` |
| `yara_files_scanned_total` | counter | `image` |
| `yara_matches_total` | counter | `rule`, `severity` |
| `yara_scan_errors_total` | counter | `reason` |

Nilai label dipotong dan difilter untuk membatasi kardinalitas. Stack compose
menyediakan Prometheus (`:9090`) dan Grafana (`:3000`) dengan dashboard
`scanner-overview`. Akses anonim Grafana dimatikan; password admin diambil dari
environment.

### 10. Callback verdict

Isi `CALLBACK_URL` untuk menerima JSON `ScanResult`. Callback harus memakai
`http`/`https`, memiliki host, dan tidak boleh menyertakan kredensial. Redirect
tidak diikuti, timeout 10 detik, dan body ditandatangani dengan
`X-Scanner-Signature` memakai `WEBHOOK_SECRET`. Kegagalan callback hanya
mencatat peringatan dan menaikkan `reason="callback_failed"`.

### 11. Pengembangan dan pengujian

```bash
sudo apt-get install -y pkg-config libyara-dev
go mod download
gofmt -l .
go vet ./...
go test ./... -race -count=1
python3 -m pip install -r tests/harness/requirements.txt
python3 tests/harness/scan_test.py tests/fixtures --rules-dir rules --verify
docker build -t yara-registry-scanner:local .
```

`go test` mencakup traversal path, symlink, whiteout, batas byte, HMAC, dan
injeksi referensi. Harness Python gagal jika ada match yang hilang **atau
tak terduga**, sehingga aturan yang terlalu luas langsung terdeteksi. CI juga
menjalankan `govulncheck` dan Trivy.

### 12. Pengerasan deployment

- Gunakan `WEBHOOK_SECRET` minimal 32 byte acak dan rotasi berkala.
- Pasang TLS di depan layanan; batasi `/metrics` ke jaringan monitoring.
- Pertahankan `rules/` read-only dan berversi.
- Jangan tambahkan `privileged`, host network, atau capability ekstra.
- Docker socket setara root host. Utamakan Docker context khusus atau socket
  proxy dengan allowlist API; lihat [SECURITY.md](SECURITY.md).
- Batasi ukuran `TEMP_DIR`; satu image per worker. Direktori scan dihapus pada
  sukses maupun gagal, tetapi proses yang dibunuh paksa dapat meninggalkan data.
- Pantau `yara_scan_errors_total` dan respons antrean penuh.

### 13. Lisensi

MIT — lihat [LICENSE](LICENSE). YARA berlisensi BSD-3-Clause; base image dan
dependensi lain mengikuti lisensinya masing-masing.
