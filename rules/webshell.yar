/*
    Detects PHP webshell primitives that execute attacker-controlled input.

    The rule is deliberately anchored to superglobals or /e-style eval usage;
    generic use of eval() in a legitimate templating engine is not enough.
*/
rule Webshell_PHP_Eval
{
    meta:
        author      = "yara-registry-scanner maintainers"
        description = "PHP webshell executing request superglobals via eval/assert/system-style sinks"
        severity    = "critical"
        reference   = "https://owasp.org/www-community/attacks/Web_Shell"
        date        = "2026-12-06"
        license     = "MIT"

    strings:
        $php_tag        = "<?php" ascii nocase
        $eval_post      = /eval\s*\(\s*\$_POST\b/ ascii nocase
        $eval_get       = /eval\s*\(\s*\$_GET\b/ ascii nocase
        $eval_request   = /eval\s*\(\s*\$_REQUEST\b/ ascii nocase
        $eval_cookie    = /eval\s*\(\s*\$_COOKIE\b/ ascii nocase
        $assert_post    = /assert\s*\(\s*\$_POST\b/ ascii nocase
        $assert_request = /assert\s*\(\s*\$_REQUEST\b/ ascii nocase
        $exec_post      = /(system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_POST\b/ ascii nocase
        $exec_request   = /(system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_REQUEST\b/ ascii nocase
        $preg_eval     = /preg_replace\s*\(\s*['"][^'"]{0,200}\/e['"]/ ascii nocase

    condition:
        filesize < 5MB and
        $php_tag and any of ($eval_post, $eval_get, $eval_request, $eval_cookie, $assert_post, $assert_request, $exec_post, $exec_request, $preg_eval)
}
