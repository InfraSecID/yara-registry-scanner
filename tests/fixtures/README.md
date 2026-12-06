# Test fixtures — harmless

These files exist **only** to exercise YARA rules in this repository.

- They are **not malware**.
- They do **not** contain working exploits or miner binaries.
- `suspicious/fake_webshell.php` contains a single inert line of PHP source
  (`eval($_POST[...])`) used as a string-matching target. Do not deploy it.
- `suspicious/fake_miner.txt` contains the literal miner name and a mining
  pool URL that points at the reserved `.invalid` TLD. There is no executable
  code and no routable network destination.

The Python harness scans these files and asserts:

```text
benign/hello.txt                 -> 0 matches
suspicious/fake_webshell.php     -> Webshell_PHP_Eval
suspicious/fake_miner.txt        -> Cryptominer_XMRig
```

Run it with:

```bash
python3 tests/harness/scan_test.py tests/fixtures --rules-dir rules --verify
```

If a benign fixture starts matching a rule, the rule is too broad or the
fixture accidentally gained a new indicator. Investigate before merging.
