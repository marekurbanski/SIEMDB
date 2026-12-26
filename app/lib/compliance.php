<?php

/**
 * Zgodność (NIS2 / DORA): ustawienia podmiotu, klasyfikacja incydentów, terminy i treść zgłoszeń do CSIRT / KNF.
 *
 * Podstawy prawne (teksty w Dzienniku Urzędowym UE):
 *  - NIS2: dyrektywa (UE) 2022/2555, art. 23 ust. 3 (incydent poważny) i ust. 4 (etapy i terminy zgłoszeń),
 *    w Polsce ustawa o krajowym systemie cyberbezpieczeństwa (nowelizacja obowiązuje od 3.04.2026).
 *  - DORA: rozporządzenie (UE) 2022/2554, rozporządzenie delegowane (UE) 2024/1772 (art. 1–9: kryteria i progi
 *    poważnego incydentu ICT, art. 8: kiedy incydent jest poważny), rozporządzenie delegowane (UE) 2025/301 (art. 5: terminy).
 *  - Art. 4 ust. 1 NIS2: podmiot objęty DORA zgłasza incydenty według DORA, nie według NIS2.
 *
 * System niczego sam nie wysyła do urzędów: przygotowuje treść, pilnuje terminów i zapisuje, kiedy i z jakim
 * numerem zgłoszenie zostało wysłane (dowód dla audytora).
 */

/* ====================== Migracja ====================== */

function migrate_compliance(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $columns = [
        'source' => "VARCHAR(10) NOT NULL DEFAULT 'siem'",
        'incident_type' => 'VARCHAR(40) NULL',
        'description' => 'TEXT NULL',
        'detected_at' => 'DATETIME NULL',
        'handler_user_id' => 'INT NULL',
        'resolved_at' => 'DATETIME NULL',
        'classification' => 'TEXT NULL',
        'nis2_significant' => 'TINYINT(1) NULL',
        'dora_major' => 'TINYINT(1) NULL',
        'classified_at' => 'DATETIME NULL',
        'classified_by' => 'VARCHAR(190) NULL',
        'malicious' => 'TINYINT(1) NULL',
        'cross_border' => 'TINYINT(1) NULL',
        'affected_users' => 'INT NULL',
        'economic_eur' => 'DECIMAL(14,2) NULL',
        'member_states' => 'VARCHAR(255) NULL',
        'impact' => 'TEXT NULL',
        'ioc' => 'TEXT NULL',
        'root_cause' => 'TEXT NULL',
        'mitigation' => 'TEXT NULL',
        'lessons' => 'TEXT NULL',
    ];
    foreach ($columns as $column => $definition) {
        if (!license_column_exists($pdo, 'siem_incidents', $column)) {
            $pdo->exec("ALTER TABLE siem_incidents ADD COLUMN {$column} {$definition}");
        }
    }
    $type = (string) $pdo->query("SELECT COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'siem_incidents' AND COLUMN_NAME = 'status'")->fetchColumn();
    if ($type !== '' && !str_contains($type, 'mitigated')) {
        $pdo->exec("ALTER TABLE siem_incidents MODIFY COLUMN status ENUM('open', 'ack', 'mitigated', 'accepted', 'closed') NOT NULL DEFAULT 'open'");
    }
    $pdo->exec("CREATE TABLE IF NOT EXISTS incident_links (
        id INT AUTO_INCREMENT PRIMARY KEY,
        incident_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        UNIQUE KEY uq_incident_links (incident_id, entity_type, entity_id),
        KEY idx_incident_links_entity (entity_type, entity_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS incident_reports (
        id INT AUTO_INCREMENT PRIMARY KEY,
        incident_id INT NOT NULL,
        regime VARCHAR(10) NOT NULL,
        stage VARCHAR(20) NOT NULL,
        seq INT NOT NULL DEFAULT 1,
        due_at DATETIME NULL,
        sent_at DATETIME NULL,
        reference VARCHAR(190) NULL,
        sent_by VARCHAR(190) NULL,
        notes TEXT NULL,
        reminded_soon_at DATETIME NULL,
        reminded_late_at DATETIME NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_incident_reports (incident_id, regime, stage, seq),
        KEY idx_incident_reports_due (sent_at, due_at)
    ) {$charset}");
    if (!license_column_exists($pdo, 'companies', 'incident_notification_id')) {
        $pdo->exec('ALTER TABLE companies ADD COLUMN incident_notification_id INT NULL');
    }
}

/* ====================== Ustawienia podmiotu ====================== */

/** Któremu reżimowi zgłaszania podlega podmiot: nis2, dora albo none. */
function compliance_regime(): string
{
    $regime = (string) setting_get('compliance_regime', 'nis2');
    return in_array($regime, ['nis2', 'dora', 'none'], true) ? $regime : 'nis2';
}

function compliance_regime_labels(): array
{
    return [
        'nis2' => t('NIS2 / ustawa o KSC (podmiot kluczowy lub ważny)'),
        'dora' => t('DORA (podmiot sektora finansowego)'),
        'none' => t('Nie podlega obowiązkowi zgłaszania'),
    ];
}

function compliance_settings(): array
{
    return [
        'regime' => compliance_regime(),
        'entity_name' => (string) setting_get('compliance_entity_name', ''),
        'entity_contact' => (string) setting_get('compliance_entity_contact', ''),
        'authority' => (string) setting_get('compliance_authority', ''),
        'nis2_category' => (string) setting_get('compliance_nis2_category', 'essential'),
        'trust_provider' => setting_get('compliance_trust_provider', '0') === '1',
        'dora_strict' => setting_get('compliance_dora_strict', '1') === '1',
        'notification_id' => setting_int('compliance_notification', 0),
        'remind_hours' => max(1, setting_int('compliance_remind_hours', 6)),
        'task_project' => setting_int('compliance_task_project', 0),
    ];
}

/* ====================== Rodzaje i stany incydentów ====================== */

function incident_types(): array
{
    return [
        'malware' => t('Złośliwe oprogramowanie'),
        'ransomware' => t('Ransomware'),
        'unauthorized_access' => t('Nieuprawniony dostęp'),
        'account_compromise' => t('Przejęcie konta'),
        'phishing' => t('Phishing / socjotechnika'),
        'data_leak' => t('Wyciek lub utrata danych'),
        'dos' => t('Atak DoS / DDoS'),
        'vulnerability' => t('Wykorzystanie podatności'),
        'config_change' => t('Nieautoryzowana zmiana konfiguracji'),
        'outage' => t('Awaria sprzętu lub oprogramowania'),
        'human_error' => t('Błąd ludzki'),
        'supplier' => t('Incydent u dostawcy'),
        'physical' => t('Zdarzenie fizyczne (pożar, zalanie, zasilanie)'),
        'other' => t('Inny'),
    ];
}

function incident_status_labels(): array
{
    return ['open' => t('nowy'), 'ack' => t('w toku'), 'mitigated' => t('zmitygowany'), 'accepted' => t('ryzyko zaakceptowane'), 'closed' => t('zamknięty')];
}

/** Stany, w których incydent jest już obsłużony (nie dokleja nowych zdarzeń SIEM, nie liczy się do „otwartych”). */
function incident_done_statuses(): array
{
    return ['mitigated', 'accepted', 'closed'];
}

/** Zmiana stanu obsługi (z karty incydentu i hurtem). $keepNote: pusta notatka zostawia dotychczasową. */
function incident_set_status(int $id, string $status, string $note, bool $keepNote = false): void
{
    $done = in_array($status, incident_done_statuses(), true);
    db()->prepare('UPDATE siem_incidents SET status = ?, note = COALESCE(?, IF(?, note, NULL)), closed_by = ?, closed_at = ' . ($done ? 'COALESCE(closed_at, NOW())' : 'NULL') . ', resolved_at = ' . ($done ? 'COALESCE(resolved_at, NOW())' : 'resolved_at') . ' WHERE id = ?')
        ->execute([$status, $note ?: null, (int) $keepNote, $done ? (string) (current_user()['name'] ?? '') : null, $id]);
    log_event('data', 'siem_status', 'Incydent #' . $id . ': ' . $status);
}

/** Elementy, które można wskazać jako dotknięte incydentem. */
function incident_link_types(): array
{
    return ['services' => t('Usługi'), 'companies' => t('Firmy')] + service_element_types();
}

function incident_links_of(int $id): array
{
    $stmt = db()->prepare('SELECT entity_type, entity_id FROM incident_links WHERE incident_id = ? ORDER BY entity_type, entity_id');
    $stmt->execute([$id]);
    return array_map(fn ($r) => $r['entity_type'] . ':' . (int) $r['entity_id'], $stmt->fetchAll());
}

/** Wszystkie dotknięte elementy: główny element zdarzenia SIEM + dopisane ręcznie. */
function incident_elements(array $incident): array
{
    $list = incident_links_of((int) $incident['id']);
    if ($incident['entity_id']) {
        array_unshift($list, $incident['entity_type'] . ':' . (int) $incident['entity_id']);
    }
    return array_values(array_unique($list));
}

/** Usługi dotknięte incydentem: wskazane wprost + te, do których należą dotknięte elementy. */
function incident_services(array $incident): array
{
    $elements = incident_elements($incident);
    $direct = [];
    foreach ($elements as $element) {
        if (str_starts_with($element, 'services:')) {
            $direct[] = (int) substr($element, 9);
        }
    }
    $services = services_for_elements(array_filter($elements, fn ($e) => !str_starts_with($e, 'services:')));
    if ($direct) {
        foreach (db()->query('SELECT * FROM services WHERE id IN (' . implode(',', array_map('intval', $direct)) . ')') as $row) {
            $services[(int) $row['id']] = $row;
        }
    }
    return $services;
}

/** Firmy incydentu: wskazane wprost i firmy projektów, do których należą dotknięte elementy. */
function incident_company_ids(array $incident): array
{
    $ids = [];
    foreach (incident_elements($incident) as $element) {
        [$type, $elementId] = explode(':', $element);
        if ($type === 'companies') {
            $ids[(int) $elementId] = true;
            continue;
        }
        $stmt = db()->prepare('SELECT DISTINCT p.company_id FROM project_links pl JOIN projects p ON p.id = pl.project_id WHERE pl.entity_type = ? AND pl.entity_id = ? AND p.company_id IS NOT NULL');
        $stmt->execute([$type, (int) $elementId]);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $companyId) {
            $ids[(int) $companyId] = true;
        }
    }
    return array_keys($ids);
}

/** Chwila, od której biegną terminy („od wykrycia / powzięcia wiadomości”). */
function incident_detected_at(array $incident): string
{
    return (string) ($incident['detected_at'] ?: $incident['first_seen']);
}

/* ====================== Klasyfikacja ====================== */

/**
 * Pytania klasyfikacji. NIS2: art. 23 ust. 3 dyrektywy 2022/2555. DORA: rozporządzenie 2024/1772 –
 * art. 6 (usługi krytyczne) i art. 9 (progi istotności); grupa = jeden próg (ustęp art. 9).
 */
function compliance_questions(): array
{
    return [
        'nis2' => [
            'nis2_a' => ['', t('Incydent spowodował albo może spowodować poważne zakłócenie działania usług lub stratę finansową dla podmiotu.'), 'art. 23 ust. 3 lit. a'],
            'nis2_b' => ['', t('Incydent wpłynął albo może wpłynąć na inne osoby fizyczne lub prawne, wyrządzając znaczne szkody materialne lub niematerialne.'), 'art. 23 ust. 3 lit. b'],
        ],
        'dora' => [
            'd6a' => ['critical', t('Dotknął usług ICT lub systemów wspierających funkcje krytyczne lub ważne.'), 'art. 6 lit. a'],
            'd6b' => ['critical', t('Dotknął usług finansowych wymagających zezwolenia, rejestracji lub nadzoru.'), 'art. 6 lit. b'],
            'd6c' => ['critical', t('To udany, złośliwy i nieuprawniony dostęp do sieci i systemów informatycznych.'), 'art. 6 lit. c'],
            'd91a' => ['9.1', t('Dotknięci klienci: ponad 10% wszystkich klientów korzystających z usługi.'), 'art. 9 ust. 1 lit. a'],
            'd91b' => ['9.1', t('Dotknięci klienci: ponad 100 000 klientów korzystających z usługi.'), 'art. 9 ust. 1 lit. b'],
            'd91c' => ['9.1', t('Dotknięci kontrahenci finansowi: ponad 30% kontrahentów związanych z usługą.'), 'art. 9 ust. 1 lit. c'],
            'd91d' => ['9.1', t('Dotknięte transakcje: ponad 10% średniej dziennej liczby transakcji usługi.'), 'art. 9 ust. 1 lit. d'],
            'd91e' => ['9.1', t('Dotknięte transakcje: ponad 10% średniej dziennej wartości transakcji usługi.'), 'art. 9 ust. 1 lit. e'],
            'd91f' => ['9.1', t('Dotknięci klienci lub kontrahenci uznani za istotnych (art. 1 ust. 3).'), 'art. 9 ust. 1 lit. f'],
            'd92a' => ['9.2', t('Reputacja: incydent opisały media.'), 'art. 2 lit. a'],
            'd92b' => ['9.2', t('Reputacja: powtarzające się skargi różnych klientów lub kontrahentów.'), 'art. 2 lit. b'],
            'd92c' => ['9.2', t('Reputacja: podmiot nie spełni albo prawdopodobnie nie spełni wymogów regulacyjnych.'), 'art. 2 lit. c'],
            'd92d' => ['9.2', t('Reputacja: utrata albo prawdopodobna utrata klientów lub kontrahentów istotna dla działalności.'), 'art. 2 lit. d'],
            'd93a' => ['9.3', t('Czas trwania incydentu ponad 24 godziny.'), 'art. 9 ust. 3 lit. a'],
            'd93b' => ['9.3', t('Niedostępność usług ICT wspierających funkcje krytyczne lub ważne ponad 2 godziny.'), 'art. 9 ust. 3 lit. b'],
            'd94' => ['9.4', t('Skutki w co najmniej dwóch państwach członkowskich UE.'), 'art. 9 ust. 4'],
            'd95a' => ['9.5a', t('Utrata danych (dostępność, autentyczność, integralność lub poufność) szkodząca celom biznesowym lub spełnieniu wymogów.'), 'art. 9 ust. 5 lit. a'],
            'd95b' => ['9.5b', t('Udany, złośliwy, nieuprawniony dostęp do sieci i systemów, który może prowadzić do utraty danych.'), 'art. 9 ust. 5 lit. b'],
            'd96' => ['9.6', t('Koszty i straty przekroczyły albo prawdopodobnie przekroczą 100 000 EUR.'), 'art. 9 ust. 6'],
        ],
    ];
}

function incident_classification(array $incident): array
{
    $data = json_decode((string) ($incident['classification'] ?? ''), true);
    return is_array($data) ? $data : [];
}

/**
 * Wynik klasyfikacji z odpowiedzi.
 * NIS2: poważny, gdy spełniony lit. a albo lit. b art. 23 ust. 3.
 * DORA (art. 8 ust. 1 rozp. 2024/1772): poważny, gdy dotknął usług krytycznych (art. 6) ORAZ
 * spełniony próg art. 9 ust. 5 lit. b ALBO co najmniej dwa inne progi z art. 9 ust. 1–6.
 */
function compliance_evaluate(array $answers): array
{
    $nis2 = !empty($answers['nis2_a']) || !empty($answers['nis2_b']);
    $groups = [];
    $critical = false;
    foreach (compliance_questions()['dora'] as $key => [$group]) {
        if (!empty($answers[$key])) {
            if ($group === 'critical') {
                $critical = true;
            } else {
                $groups[$group] = true;
            }
        }
    }
    $other = array_diff_key($groups, ['9.5b' => true]);
    $dora = $critical && (isset($groups['9.5b']) || count($other) >= 2);
    return ['nis2' => $nis2, 'dora' => $dora, 'critical' => $critical, 'thresholds' => array_keys($groups), 'other_count' => count($other)];
}

/** Podpowiedzi z danych systemu (do zaznaczenia przez człowieka, nic nie zaznacza się samo). */
function compliance_hints(array $incident): array
{
    $hints = [];
    $services = incident_services($incident);
    $critical = array_filter($services, fn ($s) => in_array($s['criticality'], ['critical', 'important'], true));
    if ($critical) {
        $hints['d6a'] = tf('Dotknięte usługi krytyczne lub ważne: {list}', ['list' => implode(', ', array_column($critical, 'name'))]);
        $hints['nis2_a'] = $hints['d6a'];
    }
    $end = $incident['resolved_at'] ? strtotime((string) $incident['resolved_at']) : time();
    $hours = ($end - strtotime(incident_detected_at($incident))) / 3600;
    if ($hours > 24) {
        $hints['d93a'] = tf('Od wykrycia minęło {h} h', ['h' => (int) floor($hours)]) . ($incident['resolved_at'] ? '' : ' ' . t('(incydent trwa)'));
    }
    $users = array_sum(array_map(fn ($s) => (int) $s['users_count'], $services));
    $affected = (int) ($incident['affected_users'] ?? 0);
    if ($affected > 0 && $users > 0 && $affected * 10 > $users) {
        $hints['d91a'] = tf('{a} z {b} użytkowników usług ({p}%)', ['a' => $affected, 'b' => $users, 'p' => round($affected * 100 / $users, 1)]);
    }
    if ($affected > 100000) {
        $hints['d91b'] = tf('{a} dotkniętych klientów', ['a' => $affected]);
    }
    if ((float) ($incident['economic_eur'] ?? 0) > 100000) {
        $hints['d96'] = tf('Wpisane koszty i straty: {v} EUR', ['v' => number_format((float) $incident['economic_eur'], 0, ',', ' ')]);
    }
    $states = array_filter(preg_split('/[\s,;]+/', (string) ($incident['member_states'] ?? '')) ?: []);
    if (count($states) >= 2) {
        $hints['d94'] = tf('Wpisane państwa: {list}', ['list' => implode(', ', $states)]);
    }
    if (in_array($incident['incident_type'], ['unauthorized_access', 'account_compromise', 'ransomware'], true)) {
        $hints['d6c'] = t('Rodzaj incydentu wskazuje na nieuprawniony dostęp.');
        $hints['d95b'] = $hints['d6c'];
    }
    if (in_array($incident['incident_type'], ['data_leak', 'ransomware'], true)) {
        $hints['d95a'] = t('Rodzaj incydentu wskazuje na utratę danych.');
    }
    return $hints;
}

/* ====================== Terminy zgłoszeń ====================== */

/** Polskie dni ustawowo wolne w danym roku (Y-m-d => true). */
function compliance_pl_holidays(int $year): array
{
    // Wielkanoc: algorytm Meeusa/Jonesa/Butchera (kalendarz gregoriański).
    $a = $year % 19; $b = intdiv($year, 100); $c = $year % 100; $d = intdiv($b, 4); $e = $b % 4;
    $f = intdiv($b + 8, 25); $g = intdiv($b - $f + 1, 3); $h = (19 * $a + $b - $d - $g + 15) % 30;
    $i = intdiv($c, 4); $k = $c % 4; $l = (32 + 2 * $e + 2 * $i - $h - $k) % 7; $m = intdiv($a + 11 * $h + 22 * $l, 451);
    $month = intdiv($h + $l - 7 * $m + 114, 31); $day = (($h + $l - 7 * $m + 114) % 31) + 1;
    $easter = mktime(12, 0, 0, $month, $day, $year);
    $list = ["{$year}-01-01", "{$year}-01-06", "{$year}-05-01", "{$year}-05-03", "{$year}-08-15", "{$year}-11-01", "{$year}-11-11", "{$year}-12-25", "{$year}-12-26"];
    if ($year >= 2025) {
        $list[] = "{$year}-12-24";
    }
    foreach ([0, 1, 49, 60] as $offset) {      // Wielkanoc, Poniedziałek Wielkanocny, Zielone Świątki, Boże Ciało
        $list[] = date('Y-m-d', $easter + $offset * 86400);
    }
    return array_fill_keys($list, true);
}

function compliance_is_day_off(int $ts): bool
{
    return (int) date('N', $ts) >= 6 || isset(compliance_pl_holidays((int) date('Y', $ts))[date('Y-m-d', $ts)]);
}

/** Art. 5 ust. 4 rozp. 2025/301: termin w weekend lub święto – do południa następnego dnia roboczego. */
function compliance_next_working_noon(int $ts): int
{
    if (!compliance_is_day_off($ts)) {
        return $ts;
    }
    $day = strtotime(date('Y-m-d', $ts) . ' 12:00:00');
    do {
        $day = strtotime('+1 day', $day);
    } while (compliance_is_day_off($day));
    return $day;
}

function compliance_stage_labels(): array
{
    return [
        'nis2' => ['early' => t('Wczesne ostrzeżenie'), 'notification' => t('Zgłoszenie incydentu'), 'intermediate' => t('Sprawozdanie pośrednie (na wezwanie CSIRT)'), 'progress' => t('Sprawozdanie z postępów'), 'final' => t('Sprawozdanie końcowe')],
        'dora' => ['initial' => t('Zgłoszenie wstępne'), 'intermediate' => t('Raport pośredni'), 'final' => t('Raport końcowy')],
    ];
}

function incident_reports_of(int $id): array
{
    $stmt = db()->prepare('SELECT * FROM incident_reports WHERE incident_id = ? ORDER BY id');
    $stmt->execute([$id]);
    $out = [];
    foreach ($stmt as $row) {
        $out[$row['regime'] . ':' . $row['stage'] . ':' . (int) $row['seq']] = $row;
    }
    return $out;
}

/**
 * Etapy zgłoszeń z terminami. Każdy: regime, stage, seq, label, due (timestamp|null), basis (skąd termin), row (zapis z bazy|null).
 * Pusta lista, gdy incydent nie jest poważny albo podmiot nie podlega zgłaszaniu.
 */
function incident_stages(array $incident): array
{
    $settings = compliance_settings();
    $regime = $settings['regime'];
    $rows = incident_reports_of((int) $incident['id']);
    $labels = compliance_stage_labels();
    $sent = fn (string $key) => isset($rows[$key]) && $rows[$key]['sent_at'] ? strtotime((string) $rows[$key]['sent_at']) : null;
    $aware = strtotime(incident_detected_at($incident));
    $stages = [];
    $add = function (string $stage, int $seq, ?int $due, string $basis) use (&$stages, $rows, $labels, $regime) {
        $key = $regime . ':' . $stage . ':' . $seq;
        $stages[] = ['regime' => $regime, 'stage' => $stage, 'seq' => $seq, 'label' => $labels[$regime][$stage] . ($seq > 1 ? ' (' . $seq . ')' : ''), 'due' => $due, 'basis' => $basis, 'row' => $rows[$key] ?? null, 'key' => $key];
    };

    if ($regime === 'nis2' && (int) $incident['nis2_significant'] === 1) {
        $add('early', 1, $aware + 24 * 3600, t('24 h od wykrycia (art. 23 ust. 4 lit. a NIS2)'));
        $add('notification', 1, $aware + ($settings['trust_provider'] ? 24 : 72) * 3600, $settings['trust_provider'] ? t('24 h od wykrycia – dostawca usług zaufania (art. 23 ust. 4 NIS2)') : t('72 h od wykrycia (art. 23 ust. 4 lit. b NIS2)'));
        foreach ($rows as $row) {
            if ($row['regime'] === 'nis2' && $row['stage'] === 'intermediate') {
                $add('intermediate', (int) $row['seq'], $row['due_at'] ? strtotime((string) $row['due_at']) : null, t('na wezwanie CSIRT – termin z wezwania (art. 23 ust. 4 lit. c NIS2)'));
            }
        }
        $notified = $sent('nis2:notification:1');
        $finalDue = $notified ? strtotime('+1 month', $notified) : null;
        if ($finalDue && (!$incident['resolved_at'] || strtotime((string) $incident['resolved_at']) > $finalDue)) {
            // Incydent trwał w dniu terminu: sprawozdanie z postępów, końcowe miesiąc po zakończeniu obsługi (art. 23 ust. 4 lit. e).
            $add('progress', 1, $finalDue, t('miesiąc od wysłania zgłoszenia, gdy incydent nadal trwa (art. 23 ust. 4 lit. e NIS2)'));
            $add('final', 1, $incident['resolved_at'] ? strtotime('+1 month', strtotime((string) $incident['resolved_at'])) : null, t('miesiąc od zakończenia obsługi incydentu (art. 23 ust. 4 lit. e NIS2)'));
        } else {
            $add('final', 1, $finalDue, t('miesiąc od wysłania zgłoszenia (art. 23 ust. 4 lit. d NIS2)'));
        }
    } elseif ($regime === 'dora' && (int) $incident['dora_major'] === 1 && $incident['classified_at']) {
        $classified = strtotime((string) $incident['classified_at']);
        $initial = $classified <= $aware + 24 * 3600 ? min($classified + 4 * 3600, $aware + 24 * 3600) : $classified + 4 * 3600;
        $relief = !$settings['dora_strict'];
        $add('initial', 1, $relief ? compliance_next_working_noon($initial) : $initial, t('4 h od klasyfikacji, najpóźniej 24 h od wykrycia (art. 5 ust. 1 lit. a i ust. 2 rozp. 2025/301)'));
        $initialSent = $sent('dora:initial:1');
        $count = max(1, count(array_filter($rows, fn ($r) => $r['regime'] === 'dora' && $r['stage'] === 'intermediate')));
        $lastIntermediate = null;
        for ($seq = 1; $seq <= $count; $seq++) {
            $due = $seq === 1 ? ($initialSent ? $initialSent + 72 * 3600 : null) : null;
            $add('intermediate', $seq, $due !== null && $relief ? compliance_next_working_noon($due) : $due, $seq === 1 ? t('72 h od wysłania zgłoszenia wstępnego (art. 5 ust. 1 lit. b rozp. 2025/301)') : t('aktualizacja bez zbędnej zwłoki, w każdym razie po przywróceniu normalnego działania'));
            $lastIntermediate = $sent('dora:intermediate:' . $seq) ?? $lastIntermediate;
        }
        $final = $lastIntermediate ? compliance_next_working_noon(strtotime('+1 month', $lastIntermediate)) : null;
        $add('final', 1, $final, t('miesiąc od ostatniego raportu pośredniego (art. 5 ust. 1 lit. c rozp. 2025/301)'));
    }
    return $stages;
}

/** Stan etapu: sent / late / soon / waiting / open. */
function incident_stage_state(array $stage, ?int $now = null): string
{
    $now ??= time();
    if ($stage['row'] && $stage['row']['sent_at']) {
        return 'sent';
    }
    if ($stage['due'] === null) {
        return 'waiting';
    }
    if ($stage['due'] < $now) {
        return 'late';
    }
    return $stage['due'] - $now <= compliance_settings()['remind_hours'] * 3600 ? 'soon' : 'open';
}

function incident_stage_badge(array $stage): string
{
    $state = incident_stage_state($stage);
    if ($state === 'sent') {
        return badge(t('wysłane') . ' ' . substr((string) $stage['row']['sent_at'], 0, 16), 'success');
    }
    if ($state === 'waiting') {
        return badge(t('czeka na poprzedni etap'), 'secondary');
    }
    $left = $stage['due'] - time();
    $text = $left < 0 ? tf('po terminie {t}', ['t' => compliance_duration(-$left)]) : tf('zostało {t}', ['t' => compliance_duration($left)]);
    return badge($text, ['late' => 'danger', 'soon' => 'warning', 'open' => 'info'][$state]);
}

function compliance_duration(int $seconds): string
{
    $days = intdiv($seconds, 86400);
    $hours = intdiv($seconds % 86400, 3600);
    $minutes = intdiv($seconds % 3600, 60);
    if ($days > 0) {
        return tf('{d} d {h} h', ['d' => $days, 'h' => $hours]);
    }
    return $hours > 0 ? tf('{h} h {m} min', ['h' => $hours, 'm' => $minutes]) : tf('{m} min', ['m' => $minutes]);
}

/** Incydenty z etapem po terminie albo tuż przed terminem (znaczek na pasku, Dashboard, Monitor). */
function compliance_due_incidents(): array
{
    if (compliance_regime() === 'none') {
        return [];
    }
    $out = [];
    foreach (db()->query('SELECT * FROM siem_incidents WHERE nis2_significant = 1 OR dora_major = 1 ORDER BY id DESC LIMIT 500')->fetchAll() as $incident) {
        if (!siem_can_view($incident)) {
            continue;
        }
        foreach (incident_stages($incident) as $stage) {
            $state = incident_stage_state($stage);
            if ($state === 'late' || $state === 'soon') {
                $out[] = ['incident' => $incident, 'stage' => $stage, 'state' => $state];
            }
        }
    }
    return $out;
}

/* ====================== Treść zgłoszenia ====================== */

/** Tekst do wklejenia w formularz CSIRT (NIS2) albo nadzoru (DORA). */
function compliance_report_text(array $incident, array $stage): string
{
    $s = compliance_settings();
    $elements = array_filter(array_map(function ($element) {
        [$type, $id] = explode(':', $element);
        return $type === 'services' ? null : entity_display_name($type, (int) $id);
    }, incident_elements($incident)));
    $services = array_map(fn ($svc) => $svc['name'] . ' (' . (service_criticality_labels()[$svc['criticality']] ?? '') . ')', incident_services($incident));
    $answers = incident_classification($incident);
    $yesNo = fn ($v) => $v === null || $v === '' ? t('nie ustalono') : ((int) $v ? t('tak') : t('nie'));
    $lines = [];
    $line = function (string $label, ?string $value) use (&$lines) {
        $value = trim((string) $value);
        $lines[] = $label . ': ' . ($value !== '' ? $value : '—');
    };
    $lines[] = '== ' . $stage['label'] . ' ==';
    $line(t('Podmiot'), $s['entity_name']);
    $line(t('Kontakt w sprawie incydentu'), $s['entity_contact']);
    $line(t('Numer incydentu w SIEMDB'), '#' . (int) $incident['id']);
    $earlier = array_filter(incident_reports_of((int) $incident['id']), fn ($r) => $r['reference']);
    if ($earlier) {
        $line(t('Numery wcześniejszych zgłoszeń'), implode(', ', array_unique(array_column($earlier, 'reference'))));
    }
    $line(t('Wykryto'), incident_detected_at($incident));
    if ($stage['regime'] === 'dora') {
        $line(t('Sklasyfikowano jako poważny'), (string) $incident['classified_at']);
    }
    $line(t('Rodzaj incydentu'), incident_types()[$incident['incident_type']] ?? '');
    $line(t('Opis'), (string) ($incident['description'] ?: siem_rule_label($incident)));
    $line(t('Dotknięte usługi'), implode(', ', $services));
    $line(t('Dotknięte systemy i urządzenia'), implode(', ', $elements));
    $early = $stage['stage'] === 'early';
    $line(t('Podejrzenie działania bezprawnego lub złośliwego'), $yesNo($incident['malicious']));
    $line(t('Możliwy wpływ transgraniczny'), $yesNo($incident['cross_border']) . ($incident['member_states'] ? ' (' . $incident['member_states'] . ')' : ''));
    if (!$early) {
        $line(t('Wstępna ocena: waga i skutki'), (string) $incident['impact']);
        $line(t('Liczba dotkniętych użytkowników / klientów'), $incident['affected_users'] !== null ? (string) $incident['affected_users'] : '');
        $line(t('Wskaźniki naruszenia (IoC)'), (string) $incident['ioc']);
        if ($stage['regime'] === 'dora') {
            $met = [];
            foreach (compliance_questions()['dora'] as $key => [, $label, $ref]) {
                if (!empty($answers[$key])) {
                    $met[] = $ref . ' – ' . $label;
                }
            }
            $line(t('Spełnione kryteria klasyfikacji (rozp. 2024/1772)'), $met ? "\n- " . implode("\n- ", $met) : '');
            $line(t('Koszty i straty (EUR)'), $incident['economic_eur'] !== null ? (string) $incident['economic_eur'] : '');
        }
        $line(t('Stan obsługi'), incident_status_labels()[$incident['status']] ?? (string) $incident['status']);
        $line(t('Przywrócono normalne działanie'), (string) $incident['resolved_at']);
    }
    if (in_array($stage['stage'], ['final', 'progress', 'intermediate'], true)) {
        $line(t('Przyczyna źródłowa / rodzaj zagrożenia'), (string) $incident['root_cause']);
        $line(t('Działania zastosowane i trwające'), (string) $incident['mitigation']);
        $line(t('Wnioski'), (string) $incident['lessons']);
    }
    return implode("\n", $lines);
}

/* ====================== Zapis ====================== */

/** Zapis danych incydentu (nowy ręczny albo edycja). Zwraca id. */
function incident_save(int $id, array $post): int
{
    $pdo = db();
    $title = mb_substr(trim((string) ($post['title'] ?? '')), 0, 255);
    $type = (string) ($post['incident_type'] ?? '');
    $detected = trim(str_replace('T', ' ', (string) ($post['detected_at'] ?? '')));
    if ($detected !== '' && strtotime($detected) === false) {
        throw new RuntimeException(t('Niepoprawna data wykrycia.'));
    }
    $resolved = trim(str_replace('T', ' ', (string) ($post['resolved_at'] ?? '')));
    if ($resolved !== '' && strtotime($resolved) === false) {
        throw new RuntimeException(t('Niepoprawna data przywrócenia działania.'));
    }
    $level = in_array($post['level'] ?? '', ['low', 'medium', 'high', 'critical'], true) ? (string) $post['level'] : 'medium';
    $elements = array_values(array_filter(array_map('strval', (array) ($post['elements'] ?? [])), function ($value) {
        [$t, $i] = array_pad(explode(':', $value, 2), 2, 0);
        return isset(incident_link_types()[$t]) && (int) $i > 0 && user_can('view', $t, (int) $i);
    }));
    $handler = (int) ($post['handler_user_id'] ?? 0) ?: null;
    $text = fn (string $field, int $max = 8000) => mb_substr(trim((string) ($post[$field] ?? '')), 0, $max) ?: null;
    $number = fn (string $field) => isset($post[$field]) && trim((string) $post[$field]) !== '' ? (float) str_replace([' ', ','], ['', '.'], (string) $post[$field]) : null;
    $flag = fn (string $field) => isset($post[$field]) && $post[$field] !== '' ? ((int) $post[$field] ? 1 : 0) : null;
    $common = [
        'incident_type' => isset(incident_types()[$type]) ? $type : null,
        'description' => $text('description'),
        'handler_user_id' => $handler,
        'resolved_at' => $resolved !== '' ? date('Y-m-d H:i:s', strtotime($resolved)) : null,
        'malicious' => $flag('malicious'),
        'cross_border' => $flag('cross_border'),
        'affected_users' => $number('affected_users') !== null ? (int) $number('affected_users') : null,
        'economic_eur' => $number('economic_eur'),
        'member_states' => $text('member_states', 255),
        'impact' => $text('impact'),
        'ioc' => $text('ioc'),
    ];
    if (!$id) {
        if ($title === '') {
            throw new RuntimeException(t('Wpisz, co się stało.'));
        }
        if (!$elements && user_is_restricted()) {
            throw new RuntimeException(t('Wskaż przynajmniej jeden element, którego dotyczy incydent.'));
        }
        [$mainType, $mainId] = $elements ? explode(':', $elements[0]) : [null, null];
        if ($mainType === 'services' || $mainType === 'companies') {
            [$mainType, $mainId] = [null, null];
            foreach ($elements as $element) {
                [$t, $i] = explode(':', $element);
                if (!in_array($t, ['services', 'companies'], true)) {
                    [$mainType, $mainId] = [$t, (int) $i];
                    break;
                }
            }
        }
        if ($mainType && !user_can('edit', $mainType, (int) $mainId) && !user_is_admin_role()) {
            throw new RuntimeException(t('Brak uprawnień.'));
        }
        $now = date('Y-m-d H:i:s');
        $pdo->prepare("INSERT INTO siem_incidents (dedup_key, rule_id, rule_name, level, source, entity_type, entity_id, first_seen, last_seen, detected_at) VALUES (?, 'manual', ?, ?, 'manual', ?, ?, ?, ?, ?)")
            ->execute([hash('sha256', 'manual|' . microtime(true) . '|' . random_int(0, PHP_INT_MAX)), $title, $level, $mainType, $mainId ? (int) $mainId : null, $now, $now, $detected !== '' ? date('Y-m-d H:i:s', strtotime($detected)) : $now]);
        $id = (int) $pdo->lastInsertId();
        log_event('data', 'incident_add', 'Dodano incydent #' . $id . ': ' . $title);
        $created = true;
    } else {
        $common['detected_at'] = $detected !== '' ? date('Y-m-d H:i:s', strtotime($detected)) : null;
        $common['level'] = $level;
        $old = siem_incident($id);
        if ($old && $old['source'] === 'manual' && $title !== '') {
            $common['rule_name'] = $title;
        }
    }
    $sets = implode(', ', array_map(fn ($c) => "{$c} = ?", array_keys($common)));
    $pdo->prepare("UPDATE siem_incidents SET {$sets} WHERE id = ?")->execute([...array_values($common), $id]);
    element_links_sync('incident_links', 'incident_id', $id, $elements, incident_link_types());
    $fresh = siem_incident($id);
    automation_emit(!empty($created) ? 'incident.created' : 'incident.updated', automation_incident_out($fresh), (string) $fresh['level']);
    return $id;
}

/** Zapis klasyfikacji. Wynik podpowiada system, zatwierdza człowiek (może się nie zgodzić – wtedy z uzasadnieniem w notatce). */
function incident_classify(int $id, array $post): array
{
    $incident = siem_incident($id);
    $answers = [];
    foreach (compliance_questions() as $group) {
        foreach ($group as $key => $meta) {
            if (!empty($post['cls'][$key])) {
                $answers[$key] = 1;
            }
        }
    }
    $result = compliance_evaluate($answers);
    $regime = compliance_regime();
    $decision = (string) ($post['decision'] ?? 'auto');
    $significant = $decision === 'auto' ? ($regime === 'dora' ? $result['dora'] : $result['nis2']) : $decision === 'yes';
    $answers['_note'] = mb_substr(trim((string) ($post['cls_note'] ?? '')), 0, 4000);
    $answers['_decision'] = $decision;
    $answers['_at'] = date('Y-m-d H:i:s');
    $answers['_by'] = (string) (current_user()['name'] ?? '');
    $nis2 = $regime === 'nis2' ? ($significant ? 1 : 0) : null;
    $dora = $regime === 'dora' ? ($significant ? 1 : 0) : null;
    // Chwila klasyfikacji (DORA: od niej 4 h na zgłoszenie wstępne) – zapamiętana przy pierwszym uznaniu za poważny.
    $classifiedAt = $significant ? ($incident['classified_at'] ?: date('Y-m-d H:i:s')) : null;
    db()->prepare('UPDATE siem_incidents SET classification = ?, nis2_significant = ?, dora_major = ?, classified_at = ?, classified_by = ? WHERE id = ?')
        ->execute([json_encode($answers, JSON_UNESCAPED_UNICODE), $nis2, $dora, $classifiedAt, $answers['_by'], $id]);
    log_event('data', 'incident_classify', 'Incydent #' . $id . ': ' . ($significant ? 'poważny' : 'niepoważny') . ' (' . $regime . ')');
    if ($significant && !(int) ($regime === 'dora' ? $incident['dora_major'] : $incident['nis2_significant'])) {
        compliance_notify_incident(siem_incident($id), t('Incydent uznany za poważny – biegną terminy zgłoszeń'));
    }
    return $result;
}

/** Zapis wysłania etapu: kiedy, numer nadany przez urząd. */
function incident_report_save(int $id, array $post): void
{
    $regime = (string) ($post['regime'] ?? '');
    $stage = (string) ($post['stage'] ?? '');
    $seq = max(1, (int) ($post['seq'] ?? 1));
    if (!isset(compliance_stage_labels()[$regime][$stage])) {
        throw new RuntimeException(t('Nieznana akcja.'));
    }
    $sentAt = trim(str_replace('T', ' ', (string) ($post['sent_at'] ?? '')));
    if ($sentAt !== '' && strtotime($sentAt) === false) {
        throw new RuntimeException(t('Niepoprawna data wysłania.'));
    }
    $due = trim(str_replace('T', ' ', (string) ($post['due_at'] ?? '')));
    db()->prepare('INSERT INTO incident_reports (incident_id, regime, stage, seq, sent_at, reference, sent_by, notes, due_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE sent_at = VALUES(sent_at), reference = VALUES(reference), sent_by = VALUES(sent_by), notes = VALUES(notes), due_at = COALESCE(VALUES(due_at), due_at)')
        ->execute([$id, $regime, $stage, $seq, $sentAt !== '' ? date('Y-m-d H:i:s', strtotime($sentAt)) : null, mb_substr(trim((string) ($post['reference'] ?? '')), 0, 190) ?: null,
            $sentAt !== '' ? (string) (current_user()['name'] ?? '') : null, mb_substr(trim((string) ($post['notes'] ?? '')), 0, 4000) ?: null,
            $due !== '' && strtotime($due) !== false ? date('Y-m-d H:i:s', strtotime($due)) : null]);
    log_event('data', 'incident_report', 'Incydent #' . $id . ': ' . $regime . '/' . $stage . ($sentAt !== '' ? ' wysłane ' . $sentAt : ''));
}

/** Dodatkowy etap: sprawozdanie pośrednie na wezwanie CSIRT (NIS2) albo zaktualizowany raport pośredni (DORA). */
function incident_report_add_intermediate(int $id, ?string $due): void
{
    $regime = compliance_regime();
    $stmt = db()->prepare("SELECT COALESCE(MAX(seq), 0) FROM incident_reports WHERE incident_id = ? AND regime = ? AND stage = 'intermediate'");
    $stmt->execute([$id, $regime]);
    $seq = (int) $stmt->fetchColumn() + 1;
    if ($regime === 'dora' && $seq === 1) {
        $seq = 2;     // pierwszy raport pośredni DORA jest zawsze na liście, dodawany jest kolejny
        db()->prepare("INSERT IGNORE INTO incident_reports (incident_id, regime, stage, seq) VALUES (?, 'dora', 'intermediate', 1)")->execute([$id]);
    }
    db()->prepare("INSERT INTO incident_reports (incident_id, regime, stage, seq, due_at) VALUES (?, ?, 'intermediate', ?, ?)")
        ->execute([$id, $regime, $seq, $due && strtotime($due) !== false ? date('Y-m-d H:i:s', strtotime($due)) : null]);
}

function incident_wrapup_save(int $id, array $post): void
{
    $text = fn (string $field) => mb_substr(trim((string) ($post[$field] ?? '')), 0, 8000) ?: null;
    db()->prepare('UPDATE siem_incidents SET root_cause = ?, mitigation = ?, lessons = ? WHERE id = ?')->execute([$text('root_cause'), $text('mitigation'), $text('lessons'), $id]);
}

/* ====================== Powiadomienia ====================== */

/** Powiadomienia incydentu: ogólne ze Zgodności + powiadomienia firm, których elementów dotyczy. Bez powtórzeń. */
function compliance_incident_notifications(array $incident): array
{
    $ids = [];
    if ($n = compliance_settings()['notification_id']) {
        $ids[$n] = true;
    }
    $companies = incident_company_ids($incident);
    if ($companies) {
        foreach (db()->query('SELECT incident_notification_id FROM companies WHERE incident_notification_id IS NOT NULL AND id IN (' . implode(',', array_map('intval', $companies)) . ')')->fetchAll(PDO::FETCH_COLUMN) as $nid) {
            $ids[(int) $nid] = true;
        }
    }
    $all = notifications_all(true);
    return array_values(array_filter(array_map(fn ($nid) => $all[$nid] ?? null, array_keys($ids)), fn ($n) => $n && $n['active']));
}

/** Wysyła wiadomość o incydencie; prowadzący incydent dostaje ją dodatkowo (e-mail / SMS). Zwraca liczbę wysyłek. */
function compliance_notify_incident(array $incident, string $what, ?array $stage = null): int
{
    $queued = 0;
    foreach (compliance_incident_notifications($incident) as $notification) {
        if (!schedule_open($notification['schedule_id'] !== null ? (int) $notification['schedule_id'] : null)) {
            continue;
        }
        if (in_array($notification['channel'], ['email', 'sms'], true) && $incident['handler_user_id']) {
            $notification['user_ids'] = implode(',', array_unique(array_merge(array_filter(array_map('intval', explode(',', (string) $notification['user_ids']))), [(int) $incident['handler_user_id']])));
        }
        $values = [
            'element' => '#' . (int) $incident['id'] . ' ' . siem_rule_label($incident),
            'type' => t('Incydent'),
            'param' => $stage ? $stage['label'] : t('Incydent bezpieczeństwa'),
            'value' => $stage && $stage['due'] ? date('Y-m-d H:i', $stage['due']) : incident_detected_at($incident),
            'condition' => $what,
            'reference' => $stage ? $stage['basis'] : '',
            'state' => t('ALARM'),
            'time' => date('Y-m-d H:i'),
            'ip' => (string) $incident['host_ip'],
            'link' => portal_url() !== '' ? portal_url() . '/index.php?page=incidents&id=' . (int) $incident['id'] : '',
        ];
        $queued += count(i18n_with((string) $notification['lang'], fn () => notification_queue($notification, $values, 'incident')));
    }
    return $queued;
}

/**
 * Przypomnienia o terminach (co minutę z app/cli/notify.php): raz, gdy do terminu zostaje remind_hours,
 * i raz po przekroczeniu terminu. Etapy zapisują się w incident_reports, żeby pamiętać, co już wysłano.
 */
function compliance_notify(): int
{
    if (compliance_regime() === 'none') {
        return 0;
    }
    $pdo = db();
    $sent = 0;
    foreach ($pdo->query('SELECT * FROM siem_incidents WHERE nis2_significant = 1 OR dora_major = 1')->fetchAll() as $incident) {
        foreach (incident_stages($incident) as $stage) {
            $state = incident_stage_state($stage);
            if (!in_array($state, ['soon', 'late'], true)) {
                continue;
            }
            $pdo->prepare('INSERT IGNORE INTO incident_reports (incident_id, regime, stage, seq) VALUES (?, ?, ?, ?)')->execute([(int) $incident['id'], $stage['regime'], $stage['stage'], $stage['seq']]);
            $stmt = $pdo->prepare('SELECT * FROM incident_reports WHERE incident_id = ? AND regime = ? AND stage = ? AND seq = ?');
            $stmt->execute([(int) $incident['id'], $stage['regime'], $stage['stage'], $stage['seq']]);
            $row = $stmt->fetch();
            $column = $state === 'late' ? 'reminded_late_at' : 'reminded_soon_at';
            if (!$row || $row[$column]) {
                continue;
            }
            $what = $state === 'late' ? t('Termin zgłoszenia minął') : tf('Do terminu zgłoszenia zostało {t}', ['t' => compliance_duration($stage['due'] - time())]);
            $queued = compliance_notify_incident($incident, $what, $stage);
            $sent += $queued;
            if ($queued === 0 && compliance_incident_notifications($incident)) {
                continue;       // poza godzinami harmonogramu - spróbuje w następnej minucie
            }
            $pdo->prepare("UPDATE incident_reports SET {$column} = NOW(), due_at = ? WHERE id = ?")->execute([date('Y-m-d H:i:s', $stage['due']), (int) $row['id']]);
        }
    }
    return $sent;
}

/* ====================== Firmy: powiadomienie o incydentach ====================== */

function company_before_save(array $data, array $post, int $id): array
{
    $nid = (int) ($post['incident_notification_id'] ?? 0);
    $data['incident_notification_id'] = $nid > 0 && isset(notifications_all(true)[$nid]) ? $nid : null;
    return $data;
}

function company_after_save(int $id, array $post): void
{
}

function company_cell(string $column, mixed $value, array $row): ?string
{
    return null;
}

function company_form_extra(int $id, array $row): string
{
    $chosen = (int) ($_SERVER['REQUEST_METHOD'] === 'POST' ? ($_POST['incident_notification_id'] ?? 0) : ($row['incident_notification_id'] ?? 0));
    $options = '<option value="">' . te('bez powiadomienia') . '</option>';
    foreach (notifications_all() as $notification) {
        $options .= '<option value="' . (int) $notification['id'] . '"' . ((int) $notification['id'] === $chosen ? ' selected' : '') . '>' . e((string) $notification['name']) . ((int) $notification['active'] ? '' : ' (' . te('wyłączone') . ')') . '</option>';
    }
    return '<div class="form-group"><label for="co-incident-notify">' . te('Powiadomienie o incydentach') . '</label>'
        . '<select class="form-control" id="co-incident-notify" name="incident_notification_id">' . $options . '</select>'
        . '<small class="form-text text-muted">' . te('Wysyłane, gdy incydent dotyczy elementów tej firmy (z jej projektów lub usług): przy dodaniu, uznaniu za poważny i przed terminem zgłoszenia. Ogólne powiadomienie ustawia się w Zgodność → Ustawienia zgodności.') . '</small></div>';
}
