<?php

/**
 * Dwuetapowe logowanie (TOTP, RFC 6238) - kod z aplikacji uwierzytelniającej (np. Microsoft Authenticator).
 * Sekret użytkownika jest szyfrowany tak jak pozostałe dane wrażliwe (scan_encrypt).
 * Włączenie wymusza administrator w Użytkownicy. Pierwsze logowanie pokazuje kod QR do zeskanowania,
 * kolejne wymagają już tylko kodu z aplikacji. Administrator może zresetować sekret (ponowne skanowanie QR).
 */

const TOTP_DIGITS = 6;
const TOTP_STEP = 30;
const TOTP_WINDOW = 1;       // dopuszczalne przesunięcie zegara: ±1 krok (30 s)
const TOTP_MAX_TRIES = 5;    // po tylu błędnych kodach logowanie wraca do hasła

function migrate_totp(PDO $pdo): void
{
    $existing = $pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users'")->fetchAll(PDO::FETCH_COLUMN);
    if (!in_array('totp_secret_enc', $existing, true)) {
        $pdo->exec('ALTER TABLE users ADD COLUMN totp_secret_enc TEXT NULL');
    }
    if (!in_array('totp_last_step', $existing, true)) {
        $pdo->exec('ALTER TABLE users ADD COLUMN totp_last_step BIGINT NULL');
    }
    // Wersja z przełącznikiem per konto - 2FA jest teraz obowiązkowe dla wszystkich kont.
    if (in_array('totp_required', $existing, true)) {
        $pdo->exec('ALTER TABLE users DROP COLUMN totp_required');
    }
}

function totp_base32_encode(string $bin): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $out = '';
    $buf = 0;
    $bits = 0;
    foreach (str_split($bin) as $ch) {
        $buf = ($buf << 8) | ord($ch);
        $bits += 8;
        while ($bits >= 5) {
            $bits -= 5;
            $out .= $alphabet[($buf >> $bits) & 31];
        }
        $buf &= (1 << $bits) - 1;
    }
    if ($bits > 0) {
        $out .= $alphabet[($buf << (5 - $bits)) & 31];
    }
    return $out;
}

function totp_base32_decode(string $text): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $text = strtoupper((string) preg_replace('/[^A-Za-z2-7]/', '', $text));
    $out = '';
    $buf = 0;
    $bits = 0;
    foreach (str_split($text) as $ch) {
        $value = strpos($alphabet, $ch);
        $buf = (($buf << 5) | $value) & 0xFFFF;
        $bits += 5;
        if ($bits >= 8) {
            $bits -= 8;
            $out .= chr(($buf >> $bits) & 255);
            $buf &= (1 << $bits) - 1;
        }
    }
    return $out;
}

/** Nowy losowy sekret (20 bajtów) w postaci base32, tak jak wymaga aplikacja uwierzytelniająca. */
function totp_secret_new(): string
{
    return totp_base32_encode(random_bytes(20));
}

function totp_code(string $secretBin, int $step): string
{
    $hash = hash_hmac('sha1', pack('J', $step), $secretBin, true);
    $offset = ord($hash[19]) & 0x0F;
    $value = ((ord($hash[$offset]) & 0x7F) << 24)
        | ((ord($hash[$offset + 1]) & 0xFF) << 16)
        | ((ord($hash[$offset + 2]) & 0xFF) << 8)
        | (ord($hash[$offset + 3]) & 0xFF);
    return str_pad((string) ($value % (10 ** TOTP_DIGITS)), TOTP_DIGITS, '0', STR_PAD_LEFT);
}

/**
 * Zwraca numer kroku, który pasuje do kodu, albo null. Kroku użytego wcześniej nie przyjmuje
 * (ochrona przed ponownym użyciem tego samego kodu).
 */
function totp_match(string $secretBin, string $code, ?int $lastStep, ?int $now = null): ?int
{
    $code = (string) preg_replace('/\s+/', '', $code);
    if (!preg_match('/^\d{6}$/', $code)) {
        return null;
    }
    $base = intdiv($now ?? time(), TOTP_STEP);
    for ($delta = -TOTP_WINDOW; $delta <= TOTP_WINDOW; $delta++) {
        $step = $base + $delta;
        if ($lastStep !== null && $step <= $lastStep) {
            continue;
        }
        if (hash_equals(totp_code($secretBin, $step), $code)) {
            return $step;
        }
    }
    return null;
}

function totp_uri(string $email, string $secretBase32): string
{
    return 'otpauth://totp/' . rawurlencode('SysMon:' . $email)
        . '?secret=' . $secretBase32
        . '&issuer=' . rawurlencode('SysMon')
        . '&algorithm=SHA1&digits=' . TOTP_DIGITS . '&period=' . TOTP_STEP;
}

/** Sekret zapisany w bazie (zaszyfrowany) jako base32, albo null gdy użytkownik jeszcze nie zeskanował QR. */
function totp_secret_from_db(?string $encrypted): ?string
{
    if ($encrypted === null || $encrypted === '') {
        return null;
    }
    return scan_decrypt($encrypted);
}

/** Status 2FA użytkownika do wyświetlenia w panelu: czeka na skan QR / aktywne. */
function totp_status(array $user): string
{
    return empty($user['totp_secret_enc']) ? 'pending' : 'active';
}
