<?php

/**
 * Automatyzacja: wykonuje jedno uruchomienie przepływu (id w argumencie) - od wyzwalacza albo od kroku, który czekał.
 * Uruchamiany w tle przez portal (zdarzenie, przycisk, zgoda) i przez cli/notify.php (harmonogram, koniec pauzy).
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
define('SYSMON_I18N_CLI', true);
require_once __DIR__ . '/../bootstrap.php';

$id = (int) ($argv[1] ?? 0);
if ($id > 0) {
    try {
        flow_run_process($id);
    } catch (Throwable $e) {
        db()->prepare("UPDATE flow_runs SET status = 'error', error = ?, finished_at = NOW() WHERE id = ? AND status = 'running'")->execute([mb_substr($e->getMessage(), 0, 1000), $id]);
        fwrite(STDERR, 'flow-run #' . $id . ': ' . $e->getMessage() . "\n");
    }
}
