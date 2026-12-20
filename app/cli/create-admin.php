<?php

/**
 * Pierwsze konto administratora. Działa tylko przy pustej tabeli użytkowników (kod 0 = utworzono, 3 = konta już są).
 * Hasło przychodzi w zmiennej SYSMON_ADMIN_PASSWORD, adres jako argument. Uruchamia to install.sh.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

ob_start();
require __DIR__ . '/../bootstrap.php';
ob_end_clean();

if ((int) db()->query('SELECT COUNT(*) FROM users')->fetchColumn() > 0) {
    exit(3);
}
$email = (string) ($argv[1] ?? '');
$password = (string) getenv('SYSMON_ADMIN_PASSWORD');
if (!filter_var($email, FILTER_VALIDATE_EMAIL) || password_problems($password, $email)) {
    fwrite(STDERR, "Podaj poprawny adres e-mail i hasło (wymagania: " . implode(', ', array_column(password_rules(), 0)) . ").\n");
    exit(2);
}
db()->prepare("INSERT INTO users (name, email, password_hash, role) VALUES ('Administrator', ?, ?, 'admin')")
    ->execute([$email, password_hash($password, PASSWORD_DEFAULT)]);
