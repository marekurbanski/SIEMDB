<?php

function current_user(): ?array
{
    return $_SESSION['user'] ?? null;
}

function require_login(): void
{
    if (!current_user()) {
        redirect('index.php?page=login');
    }
    // Konto wyłączone albo hasło zmienione w innej przeglądarce: sesja przestaje działać od razu.
    $record = current_user_record();
    $mark = $record ? password_session_mark((string) $record['password_hash']) : '';
    $_SESSION['user']['mark'] ??= $mark;       // sesje sprzed tej wersji
    if (!$record || !hash_equals((string) $_SESSION['user']['mark'], $mark)) {
        $_SESSION = [];
        session_regenerate_id(true);
        redirect('index.php?page=login');
    }
}

function login(string $email, string $password, bool $remember = false): bool
{
    $stmt = db()->prepare('SELECT * FROM users WHERE email = ? AND active = 1 LIMIT 1');
    $stmt->execute([$email]);
    $user = $stmt->fetch();

    if (!$user || !password_verify($password, $user['password_hash'])) {
        return false;
    }

    // Hasło poprawne - 2FA jest obowiązkowe dla wszystkich kont, więc zalogowanie dopiero po kodzie (login_2fa).
    $_SESSION['pending_2fa'] = ['id' => (int) $user['id'], 'tries' => 0, 'remember' => $remember];
    log_event('auth', 'login_2fa_wait', 'Hasło poprawne - czeka na kod 2FA', 'info', ['email' => $user['email']]);

    return true;
}

/** Ustawia sesję zalogowanego użytkownika (po haśle, a przy 2FA po poprawnym kodzie). */
function complete_login(array $user): void
{
    $remember = !empty($_SESSION['pending_2fa']['remember']);
    unset($_SESSION['pending_2fa'], $_SESSION['sms_login']);
    login_session_set($user);
    if ($remember) {
        remember_issue((int) $user['id']);
    }
    log_event('auth', 'login', 'Zalogowano' . ($remember ? ' (zapamiętane na ' . REMEMBER_HOURS . ' h)' : ''), 'info', ['email' => $user['email']]);
}

function login_session_set(array $user): void
{
    session_regenerate_id(true);
    $_SESSION['user'] = [
        'id' => (int) $user['id'],
        'name' => $user['name'],
        'email' => $user['email'],
        'role' => $user['role'],
        'mark' => password_session_mark((string) $user['password_hash']),
    ];
}

function logout(): void
{
    log_event('auth', 'logout', 'Wylogowanie');
    remember_forget();
    $_SESSION = [];
    session_destroy();
}

function is_admin(): bool
{
    return user_is_admin_role();
}

