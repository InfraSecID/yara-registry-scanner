# Contributing

Thanks for helping improve `yara-registry-scanner`. This project handles
untrusted container images, so security review is part of every change.

## Before you start

- Open an issue for non-trivial behavior changes so the approach can be agreed
  on first.
- Never include real malware, working exploits, private registry credentials, or
  production image layers in a PR. Use the harmless fixtures under
  `tests/fixtures/`.
- Report vulnerabilities privately per [SECURITY.md](SECURITY.md), not in a
  public issue.

## Development setup

See [DEVELOPMENT.md](DEVELOPMENT.md) for dependencies and local commands.
TL;DR on Debian/Ubuntu:

```bash
sudo apt-get install -y pkg-config libyara-dev
go mod download
go test ./... -race -count=1
python3 -m pip install -r tests/harness/requirements.txt
python3 tests/harness/scan_test.py tests/fixtures --rules-dir rules --verify
```

## What to change, and where

| Change | Files |
| --- | --- |
| Webhook contract / auth | `internal/webhook/handler.go`, `internal/webhook/handler_test.go` |
| Extraction safety | `internal/scanner/extract.go`, `internal/scanner/extract_test.go` |
| Scan orchestration / verdict | `internal/scanner/scanner.go` |
| YARA compilation / matches | `internal/scanner/yara.go` |
| Metrics | `internal/metrics/metrics.go`, dashboard JSON |
| Runtime config | `cmd/scanner/main.go`, `.env.example`, both READMEs |
| Rules | `rules/*.yar`, fixtures, harness expectations |
| Deployment | `Dockerfile`, `docker-compose.yml`, `infra/` |

## Coding standards

- Go 1.22, `gofmt` clean, `go vet` clean.
- Prefer the standard library. New dependencies need a security and
  maintenance justification in the PR.
- Return errors with context (`fmt.Errorf("...: %w", err)`); do not log and
  return the same error at multiple layers.
- Never log secrets, raw request bodies, full image layer paths, or match data
  beyond the printable preview.
- Any new filesystem path derived from an image must go through
  `secureJoin`/`cleanLayerPath`; do not call `filepath.Join` directly with
  attacker-controlled input.
- Any new goroutine must have a shutdown path and a bound.

## Adding or changing a YARA rule

1. Place the rule in `rules/` with a unique rule name.
2. Required metadata: `author`, `description`, `severity`, `reference`.
   Recommended: `date`, `license`.
3. Avoid unbounded `.*`; prefer negated character classes or bounded
   repetitions (`{0,N}`) to limit regex backtracking.
4. Add a harmless fixture under `tests/fixtures/suspicious/` and document it in
   `tests/fixtures/README.md`.
5. Add the expected file → rule mapping to `EXPECTED_MATCHES` in
   `tests/harness/scan_test.py`.
6. Run `make rules-test`. The harness fails on missing **and unexpected**
   matches, so a rule that fires on `benign/hello.txt` is rejected.
7. Run the Go scanner locally if the rule affects performance.

Do not weaken a rule just to make a fixture pass. Fix the fixture or the rule's
scope.

## Tests

Every security-relevant change needs a regression test. Examples:

- a traversal path that must be rejected;
- a symlink entry that must not be materialized;
- a whiteout that must remove lower-layer content;
- an oversized body or queue-full response;
- an HMAC mismatch.

Run the full suite before opening a PR:

```bash
gofmt -l .
go vet ./...
go test ./... -race -count=1
python3 tests/harness/scan_test.py tests/fixtures --rules-dir rules --verify
```

## Pull request checklist

- [ ] Behavior is documented in `README.md` and `README.id.md`.
- [ ] New environment variables are in `.env.example`, both READMEs, and
      `docker-compose.yml`.
- [ ] Security-relevant changes have a test.
- [ ] `gofmt`, `go vet`, `go test -race` pass.
- [ ] YARA harness passes with `--verify`.
- [ ] No secrets, real malware, or generated binaries are committed.
- [ ] Docker image still builds and the container still runs as UID 65532.
- [ ] If a dependency changed, `go.sum` is updated and the reason is explained.

## Commit messages

Use an imperative subject line, optionally with a conventional prefix:

```text
scanner: reject absolute paths in layer whiteouts
rules: narrow XMRig rule to require a second indicator
docs: document Docker socket risk
```

Keep commits focused. Do not mix formatting-only changes with behavior changes.

## Review expectations

Maintainers review for:

1. **Containment** — can image input escape the temp root or consume unbounded
   resources?
2. **Fail-closed behavior** — does an error produce a clear failure rather than
   a silent `clean` verdict?
3. **Secret hygiene** — could a new log line, metric label, or callback leak a
   secret or attacker-controlled data?
4. **Test coverage** — is there a regression test that would have caught the
   bug?
5. **Operability** — are limits configurable, documented, and bounded?

## License

By contributing you agree that your contribution is licensed under the MIT
License (see [LICENSE](LICENSE)).
