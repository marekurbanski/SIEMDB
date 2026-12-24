<?php

/**
 * Automatyzacja: wykonuje działanie zatwierdzone w portalu (Automatyzacja → Do zatwierdzenia).
 * Osobny proces, żeby działanie miało uprawnienia osoby, do której należy automatyzacja, a nie osoby zatwierdzającej.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
define('SYSMON_I18N_CLI', true);
require_once __DIR__ . '/../bootstrap.php';

$id = (int) ($argv[1] ?? 0);
if ($id > 0) {
    automation_approval_execute($id);
}
