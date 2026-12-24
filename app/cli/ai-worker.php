<?php

/**
 * Asystent AI w tle: analiza (--run=N), odpowiedź w rozmowie (--message=N), plan naprawczy (--plan=N), przyczyna incydentu (--incident=N).
 * Uruchamiany przez stronę AI zaraz po kliknięciu; zapytanie do API może trwać kilka minut.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
define('SYSMON_I18N_CLI', true);
require_once __DIR__ . '/../bootstrap.php';
require_once __DIR__ . '/../lib/diagram.php';

set_time_limit(0);
foreach (array_slice($argv, 1) as $arg) {
    if (preg_match('/^--run=(\d+)$/', $arg, $m)) {
        ai_run_analysis((int) $m[1]);
    } elseif (preg_match('/^--message=(\d+)$/', $arg, $m)) {
        ai_answer((int) $m[1]);
    } elseif (preg_match('/^--plan=(\d+)$/', $arg, $m)) {
        remediation_ai_run((int) $m[1]);
    } elseif (preg_match('/^--incident=(\d+)$/', $arg, $m)) {
        incident_ai_run((int) $m[1]);
    }
}
