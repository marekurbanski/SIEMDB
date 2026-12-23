<?php

/**
 * Odkrycie zapisanego hasła na żądanie (przycisk "Pokaż") - tylko AJAX i tylko dla użytkownika
 * z uprawnieniem do haseł danego elementu (rola admin, znacznik "Widzi hasła" albo nadanie na system/projekt/tag).
 * Haseł wpisanych w "Agenty skanujące" nie da się tu odczytać - służą wyłącznie do skanowania.
 *
 *   kind=access&id=N                 - wpis listy dostępów do zarządzania
 *   kind=account&table=T&id=N        - konto dostępowe (network_device_users, virtual_machine_users, ...) albo hasło sieci WiFi (wifi_networks)
 *   kind=sim&field=F&id=N            - PIN, PUK albo hasło APN karty SIM
 *   kind=license&field=F&id=N        - serial / klucz albo hasło licencji
 */

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

$deny = function (?string $message = null, int $code = 403): void {
    $message ??= t('Brak uprawnień do podglądu tego hasła.');
    http_response_code($code);
    echo json_encode(['ok' => false, 'error' => $message], JSON_UNESCAPED_UNICODE);
};

if (($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') !== 'XMLHttpRequest') {
    $deny();
    return;
}

$kind = (string) ($_GET['kind'] ?? '');
$id = (int) ($_GET['id'] ?? 0);
$pdo = db();

try {
    $stored = null;
    $allowed = false;

    if ($kind === 'access') {
        $stmt = $pdo->prepare('SELECT * FROM management_accesses WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if ($row) {
            $allowed = user_can('secrets', (string) $row['entity_type'], (int) $row['entity_id']);
            $stored = $row['secret_enc'];
        }
    } elseif ($kind === 'account') {
        $table = (string) ($_GET['table'] ?? '');
        if (in_array($table, array_merge(access_account_tables(), ['wifi_networks']), true)) {
            $stmt = $pdo->prepare("SELECT * FROM {$table} WHERE id = ?");
            $stmt->execute([$id]);
            $row = $stmt->fetch();
            if ($row) {
                $allowed = user_can_row('secrets', $table, $row);
                $stored = $row['password_secret'];
            }
        }
    }

    if ($kind === 'sim' && isset(sim_secret_fields()[$_GET['field'] ?? ''])) {
        $stmt = $pdo->prepare('SELECT * FROM sim_cards WHERE id = ?');
        $stmt->execute([$id]);
        if ($row = $stmt->fetch()) {
            $allowed = user_can('secrets', 'sim_cards', $id);
            $stored = $row[$_GET['field']];
        }
    }

    if ($kind === 'license' && in_array($_GET['field'] ?? '', ['key_secret', 'password_secret'], true)) {
        $stmt = $pdo->prepare('SELECT * FROM licenses WHERE id = ?');
        $stmt->execute([$id]);
        if ($row = $stmt->fetch()) {
            $allowed = user_can('secrets', 'licenses', $id);
            $stored = $row[$_GET['field']];
        }
    }

    if (!$allowed) {
        $deny();
        return;
    }
    echo json_encode(['ok' => true, 'secret' => secret_plain($stored)], JSON_UNESCAPED_UNICODE);
} catch (Throwable $e) {
    $deny(td($e->getMessage()), 500);
}
