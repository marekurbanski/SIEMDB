<?php

/**
 * Hasła kont portalu: wymagana złożoność (Ustawienia → Ogólne → Hasła i logowanie) i reset linkiem z e-maila.
 * Każde miejsce, które ustawia hasło konta, woła password_require() - nowe konto, zmiana w panelu, "Moje konto", reset, CLI.
 * Link resetu jest jednorazowy; w bazie leży tylko skrót tokenu.
 */

const PASSWORD_RESET_MINUTES = 60;

function migrate_passwords(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS password_resets (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        token_hash CHAR(64) NOT NULL,
        expires_at DATETIME NOT NULL,
        used_at DATETIME NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_reset_token (token_hash),
        INDEX idx_reset_user (user_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS auth_throttle (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        name CHAR(64) NOT NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_throttle (name, created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/** Zasady: ['min' => 12, 'upper' => true, 'lower' => true, 'digit' => true, 'special' => true]. */
function password_policy(): array
{
    return [
        'min' => max(8, min(64, setting_int('password_min_length', 12))),
        'upper' => setting_int('password_upper', 1) === 1,
        'lower' => setting_int('password_lower', 1) === 1,
        'digit' => setting_int('password_digit', 1) === 1,
        'special' => setting_int('password_special', 1) === 1,
    ];
}

/** Wymagania w kolejności pokazywania: [klucz => [opis, czy spełnione(hasło)]]. */
function password_rules(): array
{
    $policy = password_policy();
    $rules = ['min' => [t('co najmniej {n} znaków', ['n' => $policy['min']]), fn (string $p) => mb_strlen($p) >= $policy['min']]];
    foreach ([
        'upper' => [t('wielka litera'), '/\p{Lu}/u'],
        'lower' => [t('mała litera'), '/\p{Ll}/u'],
        'digit' => [t('cyfra'), '/\d/'],
        'special' => [t('znak specjalny, np. ! # % -'), '/[^\p{L}\d\s]/u'],
    ] as $key => [$label, $pattern]) {
        if ($policy[$key]) {
            $rules[$key] = [$label, fn (string $p) => preg_match($pattern, $p) === 1];
        }
    }
    return $rules;
}

/** Niespełnione wymagania (puste = hasło dobre). */
function password_problems(string $password, string $email = ''): array
{
    $problems = [];
    foreach (password_rules() as [$label, $ok]) {
        if (!$ok($password)) {
            $problems[] = $label;
        }
    }
    $login = mb_strtolower(strstr($email, '@', true) ?: $email);
    if (mb_strlen($login) >= 4 && str_contains(mb_strtolower($password), $login)) {
        $problems[] = t('bez loginu w haśle');
    }
    return $problems;
}

function password_require(string $password, string $email = ''): void
{
    $problems = password_problems($password, $email);
    if ($problems) {
        throw new RuntimeException(t('Hasło nie spełnia wymagań') . ': ' . implode(', ', $problems) . '.');
    }
    if (strlen($password) > 72) {
        throw new RuntimeException(t('Hasło jest za długie (najwyżej 72 bajty).'));       // dalszą część bcrypt by pominął
    }
}

/** Lista wymagań pod polem hasła; assets/password.js odhacza je w trakcie pisania. */
function render_password_rules(string $inputId): string
{
    $policy = password_policy();
    $html = '<ul class="password-rules small text-muted list-unstyled mb-0" data-for="' . e($inputId) . '" data-min="' . $policy['min'] . '">';
    foreach (password_rules() as $key => [$label]) {
        $html .= '<li data-rule="' . e($key) . '"><i class="far fa-circle mr-1" aria-hidden="true"></i>' . e($label) . '</li>';
    }
    return $html . '</ul>';
}

function password_set(int $userId, string $password): void
{
    db()->prepare('UPDATE users SET password_hash = ? WHERE id = ?')->execute([password_hash($password, PASSWORD_DEFAULT), $userId]);
    db()->prepare('DELETE FROM password_resets WHERE user_id = ?')->execute([$userId]);
}

/** Ślad hasła w sesji: zmiana hasła wylogowuje pozostałe przeglądarki tej osoby. */
function password_session_mark(string $hash): string
{
    return substr(hash('sha256', 'sesja:' . $hash), 0, 24);
}

/* ====================== Ograniczenie częstości ====================== */

/** Zlicza próbę i mówi, czy mieści się w limicie ($max prób na $seconds sekund). */
function throttle_ok(string $name, int $max, int $seconds): bool
{
    $key = hash('sha256', mb_strtolower($name));
    $pdo = db();
    $pdo->exec('DELETE FROM auth_throttle WHERE created_at < NOW() - INTERVAL 1 DAY');
    $stmt = $pdo->prepare('SELECT COUNT(*) FROM auth_throttle WHERE name = ? AND created_at > NOW() - INTERVAL ? SECOND');
    $stmt->execute([$key, $seconds]);
    if ((int) $stmt->fetchColumn() >= $max) {
        return false;
    }
    $pdo->prepare('INSERT INTO auth_throttle (name) VALUES (?)')->execute([$key]);
    return true;
}

/* ====================== Reset hasła ====================== */

/** Reset działa, gdy jest skonfigurowana poczta i adres portalu (linku nie budujemy z nagłówka Host - można go podrobić). */
function password_reset_available(): bool
{
    return mail_configured() && portal_url() !== '';
}

/** Adres portalu z Ustawień, bez końcowego ukośnika. */
function portal_url(): string
{
    return rtrim((string) setting_get('portal_url', ''), '/');
}

/** Wysyła link, jeśli konto istnieje. Wynik jest zawsze taki sam, żeby nie zdradzać, które adresy mają konto. */
function password_reset_request(string $email): void
{
    $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    if (!password_reset_available() || !throttle_ok('reset:' . $email, 3, 900) || !throttle_ok('reset-ip:' . $ip, 30, 900)) {
        return;
    }
    $stmt = db()->prepare('SELECT * FROM users WHERE email = ? AND active = 1');
    $stmt->execute([$email]);
    $user = $stmt->fetch();
    log_event('auth', 'reset_request', 'Prośba o reset hasła' . ($user ? '' : ' (nie ma takiego aktywnego konta)'), 'info', ['email' => $email]);
    if (!$user) {
        return;
    }
    $token = bin2hex(random_bytes(32));
    $pdo = db();
    $pdo->prepare('DELETE FROM password_resets WHERE user_id = ?')->execute([(int) $user['id']]);
    $pdo->prepare('INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, NOW() + INTERVAL ' . PASSWORD_RESET_MINUTES . ' MINUTE)')->execute([(int) $user['id'], hash('sha256', $token)]);
    i18n_with((string) $user['lang'], function () use ($user, $token): void {
        outbox_add('email', (string) $user['email'], t('Zmiana hasła w {app}', ['app' => app_name()]), implode("\n\n", [
            t('Dzień dobry, {name}', ['name' => $user['name']]),
            t('Ktoś poprosił o zmianę hasła do Twojego konta w {app}. Kliknij link, żeby ustawić nowe hasło:', ['app' => app_name()]),
            portal_url() . '/index.php?page=login_reset&token=' . $token,
            t('Link działa {n} minut i tylko raz.', ['n' => PASSWORD_RESET_MINUTES]),
            t('Jeśli to nie Ty, zignoruj tę wiadomość. Hasło zostaje bez zmian.'),
        ]), ['kind' => 'reset', 'secret' => true]);
    });
    // Od razu, bez czekania na harmonogram (w trakcie pełnego skanu budzi się rzadziej).
    exec('php ' . escapeshellarg(dirname(__DIR__) . '/cli/notify.php') . ' > /dev/null 2>&1 &');
}

/** Konto, do którego prowadzi ważny link, albo null. */
function password_reset_user(string $token): ?array
{
    if (!preg_match('/^[0-9a-f]{64}$/', $token)) {
        return null;
    }
    $stmt = db()->prepare('SELECT u.* FROM password_resets r JOIN users u ON u.id = r.user_id WHERE r.token_hash = ? AND r.used_at IS NULL AND r.expires_at > NOW() AND u.active = 1');
    $stmt->execute([hash('sha256', $token)]);
    return $stmt->fetch() ?: null;
}
