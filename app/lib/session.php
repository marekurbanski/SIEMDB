<?php

/**
 * Sesja przeglądarki i „Zapamiętaj mnie na 48h”.
 *
 * Zapamiętanie działa dopiero po pełnym logowaniu (hasło i kod). Przeglądarka dostaje losowy token, w bazie jest tylko jego skrót.
 * Zmiana hasła, drugiego etapu logowania albo wyłączenie konta unieważnia token od razu.
 */

const REMEMBER_HOURS = 48;

function request_is_https(): bool
{
    return !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
}

/** HTTP i HTTPS mają osobne ciasteczka: przeglądarka nie pozwala stronie HTTP nadpisać ciasteczka „Secure” o tej samej nazwie. */
function session_begin(): void
{
    if (PHP_SAPI !== 'cli') {
        if (request_is_https()) {
            session_name('SIEMDB_TLS');
        }
        session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => request_is_https(), 'httponly' => true, 'samesite' => 'Lax']);
    }
    session_start();
}

function migrate_remember(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS login_remember (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        token_hash CHAR(64) NOT NULL,
        mark CHAR(64) NOT NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        expires_at DATETIME NOT NULL,
        UNIQUE KEY uq_login_remember_token (token_hash),
        INDEX idx_login_remember_user (user_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

function remember_cookie_name(): string
{
    return request_is_https() ? 'siemdb_remember_tls' : 'siemdb_remember';
}

function remember_cookie_set(string $value, int $expires): void
{
    setcookie(remember_cookie_name(), $value, ['expires' => $expires, 'path' => '/', 'secure' => request_is_https(), 'httponly' => true, 'samesite' => 'Lax']);
}

/** Ślad danych logowania konta: po ich zmianie zapamiętane przeglądarki muszą zalogować się od nowa. */
function remember_mark(array $user): string
{
    return hash('sha256', implode('|', ['remember', $user['password_hash'], $user['twofa_method'], $user['totp_secret_enc'], $user['phone']]));
}

function remember_issue(int $userId): void
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ? AND active = 1');
    $stmt->execute([$userId]);
    $user = $stmt->fetch();
    if (!$user) {
        return;
    }
    $token = bin2hex(random_bytes(32));
    $pdo->exec('DELETE FROM login_remember WHERE expires_at < NOW()');
    $pdo->prepare('INSERT INTO login_remember (user_id, token_hash, mark, expires_at) VALUES (?, ?, ?, NOW() + INTERVAL ' . REMEMBER_HOURS . ' HOUR)')
        ->execute([$userId, hash('sha256', $token), remember_mark($user)]);
    remember_cookie_set($token, time() + REMEMBER_HOURS * 3600);
}

/** Odtwarza wygasłą sesję z ciasteczka. 48 godzin liczy się od zalogowania i nie przedłuża się samo. */
function remember_restore(): bool
{
    $token = $_COOKIE[remember_cookie_name()] ?? '';
    if (current_user() || !is_string($token) || $token === '') {
        return false;
    }
    if (preg_match('/^[0-9a-f]{64}$/', $token)) {
        $stmt = db()->prepare('SELECT u.*, r.mark AS remember_mark FROM login_remember r JOIN users u ON u.id = r.user_id WHERE r.token_hash = ? AND r.expires_at > NOW() AND u.active = 1');
        $stmt->execute([hash('sha256', $token)]);
        $user = $stmt->fetch();
        if ($user && hash_equals((string) $user['remember_mark'], remember_mark($user))) {
            login_session_set($user);
            log_event('auth', 'login_remembered', 'Sesja wznowiona (zapamiętane logowanie)', 'info', ['email' => $user['email']]);
            return true;
        }
    }
    remember_forget();
    return false;
}

function remember_forget(): void
{
    $token = $_COOKIE[remember_cookie_name()] ?? '';
    if (is_string($token) && $token !== '') {
        db()->prepare('DELETE FROM login_remember WHERE token_hash = ?')->execute([hash('sha256', $token)]);
        remember_cookie_set('', time() - 3600);
    }
}
