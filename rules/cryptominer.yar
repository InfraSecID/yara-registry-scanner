/*
    Detects common XMRig / Monero-miner deployment indicators.

    This rule intentionally requires a miner name plus a second, independent
    indicator. "xmrig" alone appears in documentation, package lists and
    legitimate security tooling; combining it with a mining protocol or a
    RandomX/NoNiceHash marker keeps false positives manageable.
*/
rule Cryptominer_XMRig
{
    meta:
        author      = "yara-registry-scanner maintainers"
        description = "XMRig-compatible cryptominer indicators (binary name, stratum protocol, RandomX)"
        severity    = "high"
        reference   = "https://github.com/xmrig/xmrig"
        date        = "2026-12-06"
        license     = "MIT"

    strings:
        $xmrig         = "xmrig" ascii nocase
        $stratum_tcp   = "stratum+tcp://" ascii nocase
        $stratum_ssl   = "stratum+ssl://" ascii nocase
        $nicehash      = "nicehash" ascii nocase
        $randomx       = "randomx" ascii nocase
        $donate_level  = "--donate-level" ascii nocase
        $miner_threads = "--threads=" ascii nocase

    condition:
        filesize < 50MB and
        $xmrig and 1 of ($stratum_tcp, $stratum_ssl, $nicehash, $randomx, $donate_level, $miner_threads)
}
