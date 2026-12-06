#!/usr/bin/env python3
"""Compile the repository's YARA rules and scan a directory tree.

Output is JSON on stdout. With --verify, the harness also enforces the
fixture expectations used by CI:

  * every file under benign/ must produce zero matches
  * suspicious fixtures must match their documented rules
  * any unexpected match is a failure (usually an over-broad rule)

Exit codes: 0 = success, 1 = verification failure, 2 = compile/setup error.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import stat
import sys
from pathlib import Path
from typing import Iterable

try:
    import yara
except ImportError:  # pragma: no cover - operator error path
    print("error: yara-python is not installed (pip install -r tests/harness/requirements.txt)", file=sys.stderr)
    raise SystemExit(2)

EXPECTED_MATCHES: dict[str, set[str]] = {
    "suspicious/fake_webshell.php": {"Webshell_PHP_Eval"},
    "suspicious/fake_miner.txt": {"Cryptominer_XMRig"},
}
BENIGN_PREFIX = "benign/"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scan files with the repository YARA rules")
    parser.add_argument("paths", nargs="*", default=["tests/fixtures"], help="files or directories to scan")
    parser.add_argument("--rules-dir", default="rules", help="directory containing .yar/.yara files")
    parser.add_argument("--json-out", help="write the JSON report to this file instead of stdout")
    parser.add_argument("--verify", action="store_true", help="assert fixture expectations and fail on over-broad matches")
    parser.add_argument("--max-file-size-mb", type=int, default=100, help="skip files larger than this (default: 100)")
    parser.add_argument("--timeout", type=int, default=30, help="YARA timeout per file in seconds (default: 30)")
    parser.add_argument("--quiet", action="store_true", help="suppress human-readable summary on stderr")
    return parser.parse_args()


def compile_rules(rules_dir: Path) -> tuple[yara.Rules, list[str]]:
    rule_files = sorted(
        p for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in {".yar", ".yara"} and not p.is_symlink()
    )
    if not rule_files:
        raise FileNotFoundError(f"no .yar/.yara files under {rules_dir}")
    filepaths = {p.stem: str(p) for p in rule_files}
    return yara.compile(filepaths=filepaths), [str(p) for p in rule_files]


def iter_files(paths: Iterable[str], max_bytes: int) -> tuple[list[Path], int]:
    files: list[Path] = []
    skipped = 0
    for raw in paths:
        root = Path(raw)
        if not root.exists():
            raise FileNotFoundError(f"scan path does not exist: {raw}")
        candidates = [root] if root.is_file() else sorted(root.rglob("*"))
        for candidate in candidates:
            try:
                st = candidate.lstat()
            except OSError:
                skipped += 1
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size == 0 or st.st_size > max_bytes:
                skipped += 1
                continue
            files.append(candidate)
    # Deduplicate while preserving order (overlapping CLI paths are harmless).
    return list(dict.fromkeys(files)), skipped


def _printable(data: bytes, limit: int = 80) -> str:
    return "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in data[:limit])


def string_hits(rule_match) -> list[dict]:
    hits: list[dict] = []
    for item in getattr(rule_match, "strings", []) or []:
        # yara-python <= 4.2: (offset, identifier, data) tuples.
        if isinstance(item, tuple) and len(item) == 3:
            offset, identifier, data = item
            hits.append({"identifier": str(identifier), "offset": int(offset), "data": _printable(bytes(data))})
            continue
        # yara-python >= 4.3: StringMatch with .instances.
        identifier = str(getattr(item, "identifier", "unknown"))
        instances = getattr(item, "instances", None)
        if instances is not None:
            for inst in instances:
                data = getattr(inst, "matched_data", b"") or b""
                hits.append(
                    {
                        "identifier": identifier,
                        "offset": int(getattr(inst, "offset", 0)),
                        "data": _printable(bytes(data)),
                    }
                )
        else:
            data = getattr(item, "matched_data", b"") or b""
            hits.append(
                {
                    "identifier": identifier,
                    "offset": int(getattr(item, "offset", 0)),
                    "data": _printable(bytes(data)),
                }
            )
    return hits[:25]


def scan(files: list[Path], rules: yara.Rules, timeout: int, fixtures_root: Path) -> tuple[list[dict], list[dict]]:
    matches: list[dict] = []
    errors: list[dict] = []
    for path in files:
        try:
            found = rules.match(str(path), timeout=timeout)
        except yara.TimeoutError:
            errors.append({"file": _relative(path, fixtures_root), "error": "yara timeout"})
            continue
        except yara.Error as exc:
            errors.append({"file": _relative(path, fixtures_root), "error": str(exc)})
            continue
        for rule_match in found:
            meta = dict(getattr(rule_match, "meta", {}) or {})
            matches.append(
                {
                    "file": _relative(path, fixtures_root),
                    "rule": str(rule_match.rule),
                    "namespace": str(getattr(rule_match, "namespace", "")),
                    "severity": str(meta.get("severity", "unknown")),
                    "tags": [str(t) for t in (getattr(rule_match, "tags", []) or [])],
                    "strings": string_hits(rule_match),
                }
            )
    matches.sort(key=lambda m: (m["file"], m["rule"]))
    return matches, errors


def _relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def verify(matches: list[dict], errors: list[dict], scanned: list[Path], fixtures_root: Path) -> list[str]:
    failures: list[str] = []
    by_file: dict[str, set[str]] = {}
    for match in matches:
        by_file.setdefault(match["file"], set()).add(match["rule"])

    for relative, expected in EXPECTED_MATCHES.items():
        actual = by_file.get(relative, set())
        missing = expected - actual
        if missing:
            failures.append(f"{relative}: missing expected match(es): {', '.join(sorted(missing))}")
        fixture = fixtures_root / relative
        if not fixture.is_file():
            failures.append(f"{relative}: expected fixture does not exist")

    for relative, rules in by_file.items():
        if relative in EXPECTED_MATCHES:
            unexpected = rules - EXPECTED_MATCHES[relative]
            if unexpected:
                failures.append(f"{relative}: unexpected extra match(es): {', '.join(sorted(unexpected))}")
            continue
        failures.append(f"{relative}: unexpected match(es) on a non-suspicious fixture: {', '.join(sorted(rules))}")

    for error in errors:
        failures.append(f"{error['file']}: scan error: {error['error']}")

    expected_files = set(EXPECTED_MATCHES)
    scanned_rel = {_relative(p, fixtures_root) for p in scanned}
    for expected in expected_files:
        if expected not in scanned_rel:
            failures.append(f"{expected}: fixture was not scanned (missing or skipped)")
    return failures


def main() -> int:
    args = parse_args()
    fixtures_root = Path(args.paths[0]) if len(args.paths) == 1 else Path("tests/fixtures")
    if fixtures_root.is_file():
        fixtures_root = fixtures_root.parent

    try:
        rules, rule_files = compile_rules(Path(args.rules_dir))
    except Exception as exc:  # compile errors are fatal
        print(f"error: could not compile YARA rules: {exc}", file=sys.stderr)
        return 2

    try:
        files, skipped = iter_files(args.paths, args.max_file_size_mb * 1024 * 1024)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    matches, errors = scan(files, rules, args.timeout, fixtures_root)
    failures = verify(matches, errors, files, fixtures_root) if args.verify else []

    report = {
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "rules": rule_files,
        "scanned_files": len(files),
        "skipped_files": skipped,
        "matches": matches,
        "errors": errors,
        "summary": {
            "matched_rules": len({m["rule"] for m in matches}),
            "matched_files": len({m["file"] for m in matches}),
            "verification": "passed" if args.verify and not failures else ("failed" if args.verify else "not-run"),
            "failures": failures,
        },
    }

    payload = json.dumps(report, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(payload + "\n", encoding="utf-8")
        if not args.quiet:
            print(f"wrote {args.json_out}")
    else:
        print(payload)

    if not args.quiet:
        print(
            f"scanned={len(files)} skipped={skipped} matches={len(matches)} errors={len(errors)}",
            file=sys.stderr,
        )
        if args.verify:
            if failures:
                for failure in failures:
                    print(f"FAIL: {failure}", file=sys.stderr)
            else:
                print("PASS: fixture expectations satisfied, benign fixtures clean", file=sys.stderr)

    if args.verify and failures:
        return 1
    if errors:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
