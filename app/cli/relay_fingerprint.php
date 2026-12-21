<?php
/**
 * Agent relay: certyfikat TLS i strona WWW hostów z jego sieci - te same reguły co skan otoczenia z portalu
 * (fingerprint_ports w app/lib/fingerprint.php). Wywołuje go agent w Pythonie (sysmon-relay/sysmon_relay.py).
 *
 *   php app/cli/relay_fingerprint.php < porty.json
 *
 * Wejście: {"ip": {"port": "baner", ...}, ...} - otwarte porty z wykrywania. Wyjście: to samo, z banerami portów
 * 443 / 8443 / 80 / 8080 uzupełnionymi tekstem certyfikatu albo strony (np. "TLS: CN=FGT60F...; O=Fortinet").
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
require __DIR__ . '/../probe_bootstrap.php';

$in = json_decode((string) stream_get_contents(STDIN), true);
$open = [];
foreach (is_array($in) ? $in : [] as $ip => $ports) {
    if (!is_array($ports) || !discovery_scannable_ip((string) $ip)) {
        continue;
    }
    foreach ($ports as $port => $banner) {
        if ((int) $port > 0 && (int) $port < 65536) {
            $open[(string) $ip][(int) $port] = is_scalar($banner) ? (string) $banner : '';
        }
    }
}
echo json_encode($open ? fingerprint_ports($open) : (object) [], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR), "\n";
