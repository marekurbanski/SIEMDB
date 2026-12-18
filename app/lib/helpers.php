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
    return getenv('APP_NAME') ?: 'SysMon CMDB';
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
