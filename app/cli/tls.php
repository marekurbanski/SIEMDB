<?php

/**
 * HTTPS portalu z wiersza poleceń.
 *   docker exec -u www-data sysmon_app php /var/www/app/cli/tls.php --redirect=off     # wyłącza przekierowanie z HTTP
 *   docker exec -u www-data sysmon_app php /var/www/app/cli/tls.php --self-signed      # wraca do własnego certyfikatu
 * --export i --applied służą serwerowi WWW (docker/siemdb-web.sh).
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
ob_start();
require __DIR__ . '/../bootstrap.php';
ob_end_clean();

$options = getopt('', ['export', 'applied:', 'error:', 'redirect:', 'self-signed']);
if (isset($options['export'])) {
    tls_ensure();
    echo trim(scan_decrypt(setting_get('https_key_enc'))) . "\n" . trim((string) setting_get('https_cert')) . "\n";
} elseif (isset($options['applied'])) {
    $state = ['fingerprint' => strtolower(str_replace(':', '', (string) $options['applied'])), 'error' => (string) ($options['error'] ?? ''), 'at' => date('Y-m-d H:i:s')];
    file_put_contents(scan_storage_dir() . '/tls-status.json', json_encode($state));
} elseif (isset($options['redirect'])) {
    setting_set('https_redirect', $options['redirect'] === 'on' ? '1' : '0');
    echo 'Przekierowanie HTTP -> HTTPS: ' . ($options['redirect'] === 'on' ? 'włączone' : 'wyłączone') . "\n";
} elseif (isset($options['self-signed'])) {
    [$cert, $key] = tls_self_signed(tls_current()['names'] ?? tls_default_names());
    tls_store($cert, $key, 'self');
    echo "Utworzono własny certyfikat. Serwer WWW wczyta go w ciągu kilku sekund.\n";
} else {
    fwrite(STDERR, "Użycie: tls.php --redirect=on|off | --self-signed\n");
    exit(2);
}
