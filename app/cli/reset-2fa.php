<?php

/**
 * Awaryjnie: kasuje drugi składnik logowania konta (np. administrator zgubił telefon, a SMS nie działa).
 * Przy następnym logowaniu konto zeskanuje kod QR od nowa. Użycie:
 *   docker exec sysmon_app php /var/www/app/cli/reset-2fa.php adres@email
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}
ob_start();
require __DIR__ . '/../bootstrap.php';
ob_end_clean();

$stmt = db()->prepare("UPDATE users SET totp_secret_enc = NULL, totp_last_step = NULL, twofa_method = 'app' WHERE email = ?");
$stmt->execute([(string) ($argv[1] ?? '')]);
$found = db()->prepare('SELECT COUNT(*) FROM users WHERE email = ?');
$found->execute([(string) ($argv[1] ?? '')]);
if (!(int) $found->fetchColumn()) {
    fwrite(STDERR, "Nie ma konta o tym adresie.\n");
    exit(1);
}
log_event('auth', '2fa_reset', 'Zresetowano dwuetapowe logowanie z linii poleceń', 'warning', ['user' => (string) $argv[1]]);
echo "Gotowe. Przy następnym logowaniu zeskanuj kod QR w aplikacji uwierzytelniającej.\n";
