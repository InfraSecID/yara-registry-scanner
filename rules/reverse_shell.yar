/*
    Detects classic reverse-shell one-liners.

    All wildcards are bounded ({0,N} and negated newline classes) to avoid the
    pathological regex behaviour that unbounded .* can cause in YARA.
*/
rule Reverse_Shell_OneLiner
{
    meta:
        author      = "yara-registry-scanner maintainers"
        description = "Reverse shell one-liner (bash /dev/tcp, nc -e, python socket, perl socket, mkfifo, socat)"
        severity    = "critical"
        reference   = "https://gtfobins.github.io/gtfobins/bash/#reverse-shell"
        date        = "2026-12-06"
        license     = "MIT"

    strings:
        $bash_tcp      = /bash\s+-i\s+>&\s*\/dev\/tcp\// ascii nocase
        $nc_exec       = /\bnc\s+[^\n]{0,120}-e\s+\/(bin\/)?(bash|sh|zsh|dash)\b/ ascii nocase
        $python_socket = /python[0-9.]*[^\n]{0,80}socket\.socket[^\n]{0,120}(connect|dup2)/ ascii nocase
        $perl_socket   = /perl[^\n]{0,80}Socket[^\n]{0,120}(exec|system)/ ascii nocase
        $mkfifo_shell  = /mkfifo\s+\/[^\s]+\s*;[^\n]{0,120}\bnc\s/ ascii nocase
        $socat_exec    = /socat\s+[^\n]{0,80}exec:/ ascii nocase
        $php_reverse   = /fsockopen\s*\([^\n]{0,120}(exec|shell_exec|system)\s*\(/ ascii nocase

    condition:
        filesize < 2MB and any of them
}
