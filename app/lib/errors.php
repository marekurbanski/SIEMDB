<?php

declare(strict_types=1);

/*
 * Błędy PHP trafiają do logu serwera WWW (docker logs sysmon_app), nie na stronę: wypisane na stronie psują
 * przekierowania i pokazują ścieżki plików. Konsola (app/cli) bez zmian.
 */

if (PHP_SAPI !== 'cli') {
    ini_set('display_errors', '0');
    ini_set('log_errors', '1');
    ini_set('zend.exception_ignore_args', '1');     // bez argumentów funkcji (haseł) w śladzie błędu
    register_shutdown_function('errors_show_fatal');
}

/** Po błędzie przerywającym stronę: krótka informacja zamiast pustej albo urwanej strony. */
function errors_show_fatal(): void
{
    $error = error_get_last();
    if (!$error || !in_array($error['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR], true)) {
        return;
    }
    while (ob_get_level() > 0) {
        ob_end_clean();
    }
    if (!headers_sent()) {
        http_response_code(500);
    }
    if (basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')) !== 'index.php') {
        return;
    }
    $text = 'Wystąpił błąd. Szczegóły są w logu: docker logs sysmon_app';
    try {
        $text = t('Wystąpił błąd. Szczegóły są w logu: docker logs sysmon_app');
        $back = t('Dashboard');
    } catch (Throwable $e) {
        $back = 'Dashboard';
    }
    echo '<div style="font-family:sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem"><p>'
        . htmlspecialchars($text, ENT_QUOTES, 'UTF-8') . '</p><p><a href="index.php">'
        . htmlspecialchars($back, ENT_QUOTES, 'UTF-8') . '</a></p></div>';
}
