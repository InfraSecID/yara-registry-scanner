# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| `main` | ✅ |
| tagged releases | ✅ (latest minor) |
| older releases | ❌ |

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Use GitHub's private vulnerability reporting
(`Security` → `Advisories` → `Report a vulnerability`) or email the maintainers
listed in `CODEOWNERS`/the repository profile. Include:

- affected version or commit;
- a minimal reproduction (request, image, rule, or archive);
- impact assessment (confidentiality / integrity / availability);
- any suggested fix.

We acknowledge reports within **3 business days** and aim to ship a fix or
mitigation within **30 days** for high/critical issues. Please give us a
reasonable disclosure window before publishing details.

## Threat model

### Assets

1. The host running the Docker daemon and the scanner container.
2. Registry credentials reachable through that Docker daemon.
3. The integrity of the scan verdict and the rule set.
4. Prometheus/Grafana data and any callback receiver.
5. Build pipelines that trust a `clean` verdict.

### Adversaries

- An attacker who can push an image to the registry (compromised CI token,
  malicious dependency, insider).
- An attacker who can craft the bytes inside an image layer (path traversal,
  symlink chains, tar bombs, huge files, pathological YARA input).
- An attacker who can reach the webhook endpoint but does not know the HMAC
  secret.
- A compromised registry that returns malicious manifests, layer names, or
  pull-stream errors.

### Trust boundaries

```text
untrusted: image bytes, layer tar headers, manifest paths, webhook JSON,
           image repository/tag strings
trusted:   operator-supplied rules, environment configuration, Docker daemon
```

The scanner treats **all** image content and webhook input as attacker
controlled. It does not execute image content and does not trust tar member
names as filesystem paths.

## Implemented controls

| Area | Control | Location |
| --- | --- | --- |
| Webhook auth | HMAC-SHA256 over raw body, `hmac.Equal` constant-time compare | `internal/webhook/handler.go` |
| Webhook input | 1 MiB body cap, ≤50 events, strict JSON, Docker reference grammar | `internal/webhook/handler.go` |
| DoS | Bounded queue, bounded workers, `503` + `Retry-After` | `internal/webhook/handler.go` |
| HTTP | Read/header/write/idle timeouts, 1 MiB header cap, panic recovery | `cmd/scanner/main.go` |
| Path traversal | `path.Clean` + absolute/`..` rejection + `filepath.Rel` containment | `internal/scanner/extract.go` |
| Symlink attacks | Symlink and hardlink entries skipped entirely; `Lstat` before directory replacement | `internal/scanner/extract.go` |
| Device nodes | Character/block devices, FIFOs, sockets skipped | `internal/scanner/extract.go` |
| Tar bombs | Outer entry cap, layer cap, total byte cap, per-file size cap | `internal/scanner/extract.go` |
| Match flooding | At most 1000 stored matches; `total_matches` counts the rest | `internal/scanner/scanner.go` |
| Layer order | Manifest order, two-pass whiteout application | `internal/scanner/extract.go` |
| YARA includes | Include callback restricted to regular files inside the rules dir, 1 MiB cap | `internal/scanner/yara.go` |
| YARA runtime | Per-file timeout, bounded match/string output, printable previews only | `internal/scanner/yara.go` |
| Secrets | `WEBHOOK_SECRET` never logged; logger redacts secret-looking keys | `internal/logger/logger.go` |
| Metrics | Label truncation/sanitization caps cardinality | `internal/metrics/metrics.go` |
| Container | Non-root UID `65532`, read-only rootfs, all caps dropped, no-new-privileges | `Dockerfile`, `docker-compose.yml` |
| Rules | Read-only bind mount, compiled at startup, fail-closed on compile error | `docker-compose.yml`, `internal/scanner/yara.go` |
| Callback | Scheme/host validation, no credentials, no redirects, timeout, signed body | `internal/webhook/handler.go` |

## Docker socket risk (read this)

Mounting `/var/run/docker.sock` gives the container **effective host root**. The
non-root UID, `cap_drop: ALL`, and read-only rootfs reduce the impact of a
compromise *inside the scanner process*, but any process that can talk to the
socket can create a privileged container, mount the host filesystem, or read
registry credentials. This is an architectural trade-off of using the Docker
SDK to pull and save images.

Recommended alternatives, in order:

1. **Dedicated Docker context / daemon** that can reach only the registry
   network and stores nothing else.
2. **Socket proxy** (for example a filtered proxy) exposing only
   `/_ping`, `/images/*/json`, `/images/create`, `/images/get`, and
   `/images/*/delete`. Audit the allowlist; Docker's API is not designed as a
   multi-tenant boundary.
3. Run the scanner on a host whose only workload is scanning, with no
   production credentials or source code.

Do not expose the Docker socket over TCP without TLS and mutual
authentication. Do not add `privileged: true` to "make it work".

## Secret handling

- `WEBHOOK_SECRET` is read from the environment and never logged. Startup logs
  only `hmac_enabled: true|false`.
- The logger redacts values whose key contains `secret`, `token`, `password`,
  `authorization`, or `key`.
- `.env` is ignored by git and excluded from the Docker build context.
- The compose file uses `${VAR:-change-me}` placeholders. **Replace them**;
  `change-me` is not a secret.
- Rotate the HMAC secret by deploying the new value to the sender and receiver
  atomically, or accept a short window with dual verification (not provided).
- Callback requests are signed with the same secret; use a separate endpoint or
  secret if callbacks cross trust domains.

## Container hardening checklist

The shipped compose stack satisfies the first block. Verify after any change:

- [x] Numeric non-root user `65532:65532`.
- [x] `read_only: true` root filesystem.
- [x] `tmpfs` for `/tmp` and `/tmp/scans` with `noexec,nosuid,nodev`.
- [x] `cap_drop: [ALL]`.
- [x] `security_opt: no-new-privileges:true`.
- [x] Read-only rules mount (`./rules:/rules:ro`).
- [x] Healthcheck on `/health`.
- [x] Docker socket documented as host-root-equivalent.
- [x] No secrets baked into image layers (`.dockerignore` excludes `.env`).
- [ ] Pin images by digest in production (`registry:2.8.3@sha256:...`).
- [ ] Set a memory limit for the scanner service.
- [ ] Run on a dedicated host or Docker context.
- [ ] Put TLS and authentication in front of the webhook.
- [ ] Restrict `/metrics` to the monitoring network.

## GitHub Actions hardening

- Actions are pinned to full commit SHAs, not floating tags.
- Workflow permissions default to `contents: read`; no `pull_request_target`.
- No secrets are exposed to pull requests from forks.
- Docker builds do not receive registry credentials.
- `govulncheck`, `gitleaks`, and a Trivy image scan run in CI.
- CodeQL runs for Go on pushes and a weekly schedule.

## Dependency and supply-chain notes

- `github.com/hillu/go-yara/v4` is cgo and links libyara at build time. The
  Dockerfile builds on Alpine 3.21 with YARA 4.5.x; the binary runs on the same
  Alpine release to keep the musl ABI consistent.
- **Go 1.22 is EOL.** `govulncheck` on the mandated 1.22.12 toolchain reports
  reachable standard-library advisories fixed only in newer Go releases, plus
  `github.com/klauspost/compress` (fixed in a release that requires Go 1.25).
  CI runs govulncheck as an informational job; release builds should use a
  supported Go toolchain. See residual risk 11.
- Docker SDK is pinned to `v27.3.1+incompatible`; indirect versions are pinned
  by `go.mod`/`go.sum`. Run `go mod tidy` deliberately and review diffs.
- `yara-python` is pinned in `tests/harness/requirements.txt`; CI installs the
  pinned version.
- Rebuild images when base-image or libyara security updates land. Trivy
  findings are not automatically ignored.

## Residual risks

These are known and **not fully mitigated**:

1. **libyara parses untrusted bytes in-process.** A memory-safety bug in YARA or
   a third-party module could lead to code execution as UID 65532. Mitigations:
   no caps, non-root, read-only rootfs, seccomp default profile. A separate
   sandbox/VM would be stronger.
2. **Docker socket = host root.** See above. The service is only as isolated as
   the daemon it talks to.
3. **Rules are code.** A malicious or careless rule can cause excessive CPU or
   false negatives. Rules are operator-supplied and must be reviewed; the
   include callback prevents reading outside the rule directory but not
   resource exhaustion inside it.
4. **TOCTOU on the extracted tree.** The scanner walks its own private temp
   directory; no other tenant is expected to write there. A local attacker with
   write access to `TEMP_DIR` could race the walk. Keep it `0700` and
   single-tenant.
5. **Tag, not digest.** A tag can be moved between webhook delivery and pull, so
   the scanned image may differ from the pushed digest. Verify the digest in a
   future version or configure immutable tags.
6. **In-memory pull stream.** `ImageSave` streams to the scanner; layer spooling
   is disk-backed, but the outer tar is not independently authenticated. A
   malicious daemon/registry is outside the trust boundary.
7. **False negatives are inherent.** YARA matches known patterns; novel malware,
   encrypted payloads, and rules that drift out of date will pass. Treat a
   `clean` verdict as one signal, not a guarantee.
8. **Crash leftovers.** A `SIGKILL` or host crash can leave extracted data in
   `TEMP_DIR`. Use an ephemeral tmpfs/volume and clean on startup if the data is
   sensitive.
9. **Callback trust.** The receiver must verify `X-Scanner-Signature`; the
   scanner does not retry failed callbacks, so a dropped verdict is possible.
10. **No webhook replay protection.** A captured signed body can be replayed
    until the secret is rotated. Add a timestamp/nonce header if your registry
    relay supports it.
11. **The mandated Go 1.22 toolchain is end-of-life.** Running `govulncheck`
    with Go 1.22.12 reports 42 reachable standard-library advisories
    (`net/http`, `net/textproto`, `crypto/tls`, `crypto/x509`, `net/url`,
    `encoding/asn1`) plus one in `github.com/klauspost/compress v1.17.9`; the
    fixed compress release requires Go 1.25. The module intentionally keeps
    `go 1.22.0` for compatibility, but **production images should be built with
    a supported Go release** (1.25/1.26+) and re-checked with `govulncheck`.
    This is the highest-priority remediation in this document.

## Pre-push security commands

```bash
gofmt -l .
go vet ./...
go test ./... -race -count=1
python3 tests/harness/scan_test.py tests/fixtures --rules-dir rules --verify

go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...

gitleaks detect --source . -v

docker build -t yara-registry-scanner:local .
trivy image --severity HIGH,CRITICAL --exit-code 1 yara-registry-scanner:local
trivy fs --severity HIGH,CRITICAL --exit-code 1 .
```

`make security` wraps `govulncheck`, `gitleaks`, and `trivy fs`. It fails loudly
if a tool is missing rather than silently skipping the check.

## Incident response

If a malicious image is reported as `clean`:

1. preserve the image digest, scan ID, and logs;
2. add a regression fixture and rule, then run the harness;
3. rotate `WEBHOOK_SECRET` if webhook integrity is in doubt;
4. rebuild with updated rules and rescan affected images;
5. publish an advisory if the miss affected released rule versions.

If the scanner host is suspected compromised:

1. remove the Docker socket access and stop the service;
2. treat all registry credentials reachable from that daemon as compromised;
3. rotate credentials and audit images built or pushed during the window;
4. rebuild the host from a known-good image.
