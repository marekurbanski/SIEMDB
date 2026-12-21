<?php

function e(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function redirect(string $url): never
{
    header("Location: {$url}");
    exit;
}

function app_name(): string
{
    $name = (string) getenv('APP_NAME');
    return $name === '' || $name === 'SysMon CMDB' ? 'SIEMDB' : $name;     // dawna nazwa domyślna zostaje w kontenerach do ich ponownego utworzenia
}

function option_rows(string $table, string $label = 'name'): array
{
    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $table);
    $safeLabel = preg_replace('/[^a-z0-9_]/i', '', $label);
    if ($safeTable === 'vlans' && $safeLabel === 'name') {
        // W listach wyboru VLAN zawsze z numerem.
        return db()->query("SELECT id, CONCAT('VLAN ', vlan_tag, IF(name <> CONCAT('VLAN ', vlan_tag), CONCAT(' · ', name), '')) AS label FROM vlans ORDER BY vlan_tag")->fetchAll();
    }
    if ($safeTable === 'networks' && $safeLabel === 'name') {
        return db()->query("SELECT id, CONCAT(name, ' · ', cidr) AS label FROM networks ORDER BY name")->fetchAll();
    }
    $rows = db()->query("SELECT id, {$safeLabel} AS label FROM {$safeTable} ORDER BY {$safeLabel}")->fetchAll();
    if (function_exists('entity_aliases') && in_array($safeLabel, ['name', 'hostname'], true)) {
        $aliases = entity_aliases($safeTable);
        foreach ($rows as &$row) {
            if (!empty($aliases[$row['id']])) {
                $row['label'] = $aliases[$row['id']] . ' (' . $row['label'] . ')';
            }
        }
        unset($row);
    }
    return $rows;
}

function row_label(?int $id, string $table, string $label = 'name', bool $withAlias = true): string
{
    if (!$id) {
        return '';
    }

    $safeTable = preg_replace('/[^a-z0-9_]/i', '', $table);
    $safeLabel = preg_replace('/[^a-z0-9_]/i', '', $label);
    $stmt = db()->prepare("SELECT {$safeLabel} FROM {$safeTable} WHERE id = ?");
    $stmt->execute([$id]);
    $value = (string) ($stmt->fetchColumn() ?: '');
    // Własna nazwa użytkownika ma pierwszeństwo przed nazwą z ewidencji/skanu.
    if ($withAlias && function_exists('entity_alias') && in_array($safeLabel, ['name', 'hostname'], true)) {
        $alias = entity_alias($safeTable, $id);
        if ($alias !== null) {
            return $value !== '' && $value !== $alias ? $alias . ' (' . $value . ')' : $alias;
        }
    }
    return $value;
}

function badge(?string $value, string $class = 'secondary'): string
{
    if (!$value) {
        return '';
    }

    return '<span class="badge badge-' . e($class) . '">' . e($value) . '</span>';
}


/** Tekst bez polskich znaków i innych znaków spoza ASCII - do identyfikatorów, kotwic i etykiet technicznych. */
function sysmon_ascii(string $text): string
{
    $text = strtr($text, [
        'ą' => 'a', 'ć' => 'c', 'ę' => 'e', 'ł' => 'l', 'ń' => 'n', 'ó' => 'o', 'ś' => 's', 'ź' => 'z', 'ż' => 'z',
        'Ą' => 'A', 'Ć' => 'C', 'Ę' => 'E', 'Ł' => 'L', 'Ń' => 'N', 'Ó' => 'O', 'Ś' => 'S', 'Ź' => 'Z', 'Ż' => 'Z',
        '„' => '', '”' => '', '–' => '-', '—' => '-', '→' => '-', '…' => '',
    ]);
    return (string) preg_replace('/[^\x20-\x7E]/', '', $text);
}

/** Komunikat do pokazania po przekierowaniu. */
function flash_set(string $class, string $text): void
{
    $_SESSION['page_flash'] = ['class' => $class, 'text' => $text];
}

function flash_render(): string
{
    $flash = $_SESSION['page_flash'] ?? null;
    unset($_SESSION['page_flash']);
    return $flash ? '<div class="alert alert-' . e($flash['class']) . '" role="status">' . e($flash['text']) . '</div>' : '';
}

/** Wspólna obsługa formularza strony: CSRF, komunikat z wyniku albo błędu, powrót pod adres. */
function page_action(string $back, callable $run): never
{
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        flash_set('danger', t('Formularz wygasł - odśwież stronę i spróbuj ponownie.'));
        redirect($back);
    }
    try {
        $result = (array) $run((string) ($_POST['action'] ?? ''));
        if (!empty($result[0])) {
            flash_set('success', $result[0]);
        }
        $back = $result[1] ?? $back;
    } catch (Throwable $e) {
        if ($e instanceof PDOException) {
            log_event('system', 'db_error', 'Błąd bazy: ' . $e->getMessage(), 'error');
        }
        flash_set('danger', $e instanceof PDOException ? t('Nie udało się zapisać.') : td($e->getMessage()));
    }
    redirect($back);
}

/**
 * Tekst skrócony do $max znaków z „…”. Pełny tekst jest w dymku (title) i w ukrytym fragmencie strony, więc
 * wyszukiwanie i filtry tabel widzą całość; kliknięcie „…” rozwija go na miejscu (app.js).
 * $before/$after: HTML wokół tekstu (np. link) - „…” stoi poza nim, żeby kliknięcie nie otwierało linku.
 */
function clip_text(string $text, int $max = 20, string $before = '', string $after = ''): string
{
    $text = trim(preg_replace('/\s+/u', ' ', $text));
    if (mb_strlen($text) <= $max + 1) {
        return $before . e($text) . $after;
    }
    return '<span class="clip-text" title="' . e($text) . '">' . $before . e(rtrim(mb_substr($text, 0, $max)))
        . '<span class="clip-rest d-none">' . e(mb_substr($text, $max)) . '</span>' . $after
        . '<a href="#" class="clip-more" role="button" aria-label="' . te('Pokaż cały tekst') . '">…</a></span>';
}
