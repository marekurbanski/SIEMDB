<?php
/**
 * Paczka agenta relay pod jednorazowym linkiem z portalu (relay_download.php, link=1). Bez logowania: link jest losowy,
 * ważny godzinę i działa raz. Format: f=tgz (dla „curl … | tar xz”) albo zip.
 * Celowo bez przekierowania na HTTPS - host z samym HTTP też musi pobrać paczkę.
 */
require_once __DIR__ . '/../app/bootstrap.php';

$ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
if (!throttle_ok('relay-get:' . $ip, 20, 900)) {
    http_response_code(429);
    header('Content-Type: text/plain; charset=utf-8');
    exit("Za dużo prób - spróbuj za kwadrans.\n");
}
$format = ($_GET['f'] ?? 'zip') === 'tgz' ? 'tgz' : 'zip';
$file = relay_link_take((string) ($_GET['t'] ?? ''), $format);
if ($file === null) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    exit("Link wygasł albo został już użyty. Wygeneruj nowy w portalu (Agent relay).\n");
}
[$path, $info] = $file;
$guessed = relay_link_guess_address($info, $ip);
log_event('relay', 'link_used', 'Pobrano paczkę agenta ' . $info['agent_id'] . ' z linku (adres ' . $ip . ')' . ($guessed ? '; adres agenta ustawiony na ' . $guessed : ''));
header('Content-Type: ' . ($format === 'tgz' ? 'application/gzip' : 'application/zip'));
header('Content-Disposition: attachment; filename="' . $info['name'] . ($format === 'tgz' ? '.tar.gz' : '.zip') . '"');
header('Content-Length: ' . filesize($path));
header('Cache-Control: no-store');
readfile($path);
@unlink($path);
