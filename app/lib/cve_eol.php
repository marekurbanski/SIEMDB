<?php

/**
 * Koniec wsparcia systemu (end of support / end of life).
 *
 * System, do którego producent nie wydaje już poprawek bezpieczeństwa, jest podatny niezależnie od tego,
 * czy bazy podatności coś dla niego pokazują: nowe błędy po prostu nie są w nim naprawiane.
 * Daty są wbudowane (stan na grudzień 2026, zgodne z cyklami wydań producentów i serwisem endoflife.date);
 * pierwsza data to koniec bezpłatnych poprawek bezpieczeństwa, druga - koniec płatnego wsparcia przedłużonego.
 */
function cve_eol_table(): array
{
    return [
        'centos' => ['label' => 'CentOS', 'cycles' => [
            '5' => ['2017-03-31', null], '6' => ['2020-11-30', null], '7' => ['2024-06-30', null], '8' => ['2021-12-31', null],
        ], 'advice' => t('Przenieś system na wspieraną dystrybucję zgodną z RHEL (AlmaLinux, Rocky Linux – narzędzie ELevate; RHEL – convert2rhel) albo wykup płatne poprawki (np. TuxCare ELS). Do tego czasu ogranicz dostęp do hosta z sieci.')],
        'centos-stream' => ['label' => 'CentOS Stream', 'cycles' => [
            '8' => ['2024-05-31', null], '9' => ['2027-05-31', null], '10' => ['2030-05-31', null],
        ], 'advice' => t('Przenieś system na nowsze wydanie CentOS Stream albo na dystrybucję zgodną z RHEL (AlmaLinux, Rocky Linux).')],
        'rhel' => ['label' => 'RHEL', 'cycles' => [
            '5' => ['2017-03-31', '2020-11-30'], '6' => ['2020-11-30', '2024-06-30'], '7' => ['2024-06-30', '2029-05-31'],
            '8' => ['2029-05-31', '2033-05-31'], '9' => ['2032-05-31', '2036-05-31'], '10' => ['2035-05-31', '2039-05-31'],
        ], 'advice' => t('Zaktualizuj system do wspieranego wydania RHEL (narzędzie Leapp) albo wykup dodatek Extended Life Cycle Support (ELS).')],
        'almalinux' => ['label' => 'AlmaLinux', 'cycles' => ['8' => ['2029-05-31', null], '9' => ['2032-05-31', null], '10' => ['2035-05-31', null]],
            'advice' => t('Zaktualizuj system do nowszego wydania (narzędzie ELevate).')],
        'rocky' => ['label' => 'Rocky Linux', 'cycles' => ['8' => ['2029-05-31', null], '9' => ['2032-05-31', null], '10' => ['2035-05-31', null]],
            'advice' => t('Zaktualizuj system do nowszego wydania.')],
        'debian' => ['label' => 'Debian', 'cycles' => [
            '7' => ['2018-05-31', '2020-06-30'], '8' => ['2020-06-30', '2025-06-30'], '9' => ['2022-07-01', '2027-06-30'], '10' => ['2024-06-30', '2029-06-30'],
            '11' => ['2026-08-31', '2031-06-30'], '12' => ['2028-06-30', '2033-06-30'], '13' => ['2030-06-30', '2035-06-30'],
        ], 'advice' => t('Zaktualizuj system do aktualnego wydania stabilnego (apt full-upgrade po zmianie źródeł pakietów) albo wykup płatne wsparcie ELTS (Freexian).')],
        'ubuntu' => ['label' => 'Ubuntu', 'cycles' => [
            '14.04' => ['2019-04-02', '2024-04-02'], '16.04' => ['2021-04-02', '2026-04-02'], '18.04' => ['2023-05-31', '2028-04-26'], '20.04' => ['2025-05-31', '2030-04-23'],
            '22.04' => ['2027-06-01', '2032-04-21'], '24.04' => ['2029-05-31', '2034-04-25'], '26.04' => ['2031-05-29', '2036-04-23'],
            '22.10' => ['2023-07-20', null], '23.04' => ['2024-01-20', null], '23.10' => ['2024-07-12', null], '24.10' => ['2025-07-10', null], '25.04' => ['2026-01-17', null], '25.10' => ['2026-07-01', null], '26.10' => ['2027-07-15', null],
        ], 'advice' => t('Zaktualizuj system do aktualnego wydania LTS (do-release-upgrade) albo włącz Ubuntu Pro (ESM), które przedłuża poprawki bezpieczeństwa.')],
        'windows-server' => ['label' => 'Windows Server', 'cycles' => [
            '2008' => ['2020-01-14', null], '2008 R2' => ['2020-01-14', null], '2012' => ['2023-10-10', '2026-10-13'], '2012 R2' => ['2023-10-10', '2026-10-13'],
            '2016' => ['2027-01-12', '2030-01-12'], '2019' => ['2029-01-09', null], '2022' => ['2031-10-14', null], '2025' => ['2034-11-14', null],
        ], 'advice' => t('Zaktualizuj system do wspieranej wersji Windows Server albo wykup rozszerzone aktualizacje zabezpieczeń (ESU), jeśli są jeszcze oferowane.')],
        'windows' => ['label' => 'Windows', 'cycles' => [
            '7' => ['2020-01-14', null], '8' => ['2016-01-12', null], '8.1' => ['2023-01-10', null], '10' => ['2025-10-14', '2028-10-10'],
        ], 'advice' => t('Zaktualizuj system do Windows 11 albo zapisz urządzenie do programu rozszerzonych aktualizacji zabezpieczeń (ESU).')],
        'esxi' => ['label' => 'VMware ESXi', 'cycles' => [
            '5.5' => ['2018-09-19', null], '6.0' => ['2020-03-12', null], '6.5' => ['2022-10-15', null], '6.7' => ['2022-10-15', null], '7.0' => ['2025-10-02', null], '8.0' => ['2027-10-11', null],
        ], 'advice' => t('Zaktualizuj wirtualizator do wspieranej wersji ESXi (sprawdź zgodność sprzętu na liście VMware / Broadcom) albo zaplanuj migrację maszyn na inny wirtualizator.')],
    ];
}

/** Rodzina i cykl wydania na podstawie nazwy i wersji systemu: [rodzina, cykl] albo null, gdy systemu nie ma w tabeli. */
function cve_eol_identify(string $name, string $version): ?array
{
    $name = strtolower($name);
    $major = preg_match('/^(\d+)/', trim($version), $m) ? $m[1] : '';
    if (str_contains($name, 'centos')) {
        return $major === '' ? null : [str_contains($name, 'stream') ? 'centos-stream' : 'centos', $major];
    }
    if (str_contains($name, 'red hat') || preg_match('/\brhel\b/', $name)) {
        return $major === '' ? null : ['rhel', $major];
    }
    if (str_contains($name, 'almalinux')) {
        return $major === '' ? null : ['almalinux', $major];
    }
    if (str_contains($name, 'rocky')) {
        return $major === '' ? null : ['rocky', $major];
    }
    if (str_contains($name, 'debian')) {
        return $major === '' ? null : ['debian', $major];
    }
    if (str_contains($name, 'ubuntu')) {
        return preg_match('/^(\d{2}\.\d{2})/', trim($version), $m) ? ['ubuntu', $m[1]] : null;
    }
    if (str_contains($name, 'esxi')) {
        return preg_match('/^(\d+\.\d+)/', trim($version), $m) ? ['esxi', $m[1]] : null;
    }
    if (str_contains($name, 'windows')) {
        // Wersję Windows niesie nazwa ("Microsoft Windows Server 2012 R2 Standard"), numer kompilacji bywa wspólny dla kilku wydań.
        if (preg_match('/server\s+(\d{4})(\s+r2)?/', $name, $m)) {
            return ['windows-server', $m[1] . (!empty($m[2]) ? ' R2' : '')];
        }
        // Wydania LTSC / IoT mają własne, późniejsze terminy - nie zgadujemy.
        if (!str_contains($name, 'server') && !preg_match('/ltsc|ltsb|iot/', $name) && preg_match('/windows\s+(8\.1|7|8|10)\b/', $name, $m)) {
            return ['windows', $m[1]];
        }
    }
    return null;
}

/** Data końca bezpłatnych poprawek dla rodziny i cyklu ("rhel", "7") albo null. */
function cve_eol_date(string $family, string $cycle): ?string
{
    return cve_eol_table()[$family]['cycles'][$cycle][0] ?? null;
}

/**
 * Stan wsparcia systemu urządzenia. Zwraca null, gdy system jest wspierany dłużej niż pół roku albo nie jest znany, inaczej:
 * ['state' => 'ended' (po terminie) | 'soon' (do 180 dni), 'label' => 'CentOS 7', 'date', 'extended' => data płatnego wsparcia|null, 'advice'].
 * Liczy się tylko system potwierdzony skanem albo wpisany ręcznie - etykieta gościa z wirtualizatora bywa myląca (Windows 11 jako "Windows 10").
 */
function cve_eol_of(string $type, array $row): ?array
{
    [$name, $version, $source] = versions_os_of($type, $row);
    if ($name === '' || in_array($source, ['wirtualizator', 'typ', ''], true)) {
        return null;
    }
    // Serwer pod wirtualizatorem ma ten sam system - liczony raz, przy wirtualizatorze.
    if ($type === 'physical_servers' && !empty($row['_has_hypervisor'])) {
        return null;
    }
    $found = cve_eol_identify($name, $version);
    if ($found === null) {
        return null;
    }
    [$family, $cycle] = $found;
    $table = cve_eol_table()[$family];
    $dates = $table['cycles'][$cycle] ?? null;
    if ($dates === null) {
        return null;
    }
    $today = date('Y-m-d');
    $state = $dates[0] < $today ? 'ended' : ($dates[0] <= date('Y-m-d', strtotime('+180 days')) ? 'soon' : null);
    if ($state === null) {
        return null;
    }
    return ['state' => $state, 'label' => $table['label'] . ' ' . $cycle, 'date' => $dates[0], 'extended' => $dates[1] !== null && $dates[1] >= $today ? $dates[1] : null, 'advice' => $table['advice']];
}
