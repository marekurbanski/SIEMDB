<?php

/**
 * Przegląd zgodności: punkty NIS2 (art. 20, art. 21 ust. 2 lit. a–j, art. 23) i filary DORA (rozdziały II–VI rozporządzenia 2022/2554).
 * Przy każdym punkcie: dowody liczone z danych SIEMDB (stan na teraz), ocena człowieka (spełnia / częściowo / nie spełnia /
 * nie dotyczy) z notatką i dokumentami, historia zmian ocen, plan naprawczy dla luk. Wydruk do PDF z przeglądarki i CSV.
 * System nie wystawia oceny zgodności – podaje fakty, ocenia człowiek.
 */

function migrate_compliance_review(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS compliance_review (
        point_key VARCHAR(40) NOT NULL PRIMARY KEY,
        status VARCHAR(10) NULL,
        note TEXT NULL,
        document_ids VARCHAR(500) NULL,
        reviewed_by VARCHAR(190) NULL,
        reviewed_at DATETIME NULL
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS compliance_review_log (
        id INT AUTO_INCREMENT PRIMARY KEY,
        point_key VARCHAR(40) NOT NULL,
        status VARCHAR(10) NULL,
        note TEXT NULL,
        reviewed_by VARCHAR(190) NULL,
        reviewed_at DATETIME NOT NULL,
        KEY idx_compliance_review_log (point_key, id)
    ) {$charset}");
}

function compliance_review_statuses(): array
{
    return ['met' => t('spełnia'), 'partial' => t('częściowo'), 'not_met' => t('nie spełnia'), 'na' => t('nie dotyczy')];
}

function compliance_review_status_badge(?string $status): string
{
    if ($status === null || $status === '') {
        return badge(t('nie oceniono'), 'secondary');
    }
    return badge(compliance_review_statuses()[$status] ?? $status, ['met' => 'success', 'partial' => 'warning', 'not_met' => 'danger', 'na' => 'light'][$status] ?? 'secondary');
}

/** Punkty przeglądu: [klucz => [regime, ref, title, requirement, evidence => [funkcje dowodów]]]. */
function compliance_review_points(): array
{
    return [
        'nis2_20' => ['nis2', t('NIS2 art. 20'), t('Zarządzanie i odpowiedzialność kierownictwa'), t('Organ zarządzający zatwierdza środki zarządzania ryzykiem, nadzoruje ich wdrożenie, odpowiada za nie i przechodzi szkolenia z cyberbezpieczeństwa.'), ['governance']],
        'nis2_21a' => ['nis2', t('NIS2 art. 21 ust. 2 lit. a'), t('Analiza ryzyka i polityki bezpieczeństwa'), t('Polityki analizy ryzyka i bezpieczeństwa systemów informacyjnych.'), ['risks', 'documents']],
        'nis2_21b' => ['nis2', t('NIS2 art. 21 ust. 2 lit. b'), t('Obsługa incydentów'), t('Wykrywanie, analiza, ograniczanie skutków i reagowanie na incydenty; zgłaszanie zgodnie z art. 23.'), ['incidents', 'reporting']],
        'nis2_21c' => ['nis2', t('NIS2 art. 21 ust. 2 lit. c'), t('Ciągłość działania, kopie zapasowe, odtwarzanie, zarządzanie kryzysowe'), t('Ciągłość działania, w tym zarządzanie kopiami zapasowymi i przywracaniem po awarii, oraz zarządzanie kryzysowe.'), ['continuity', 'backups']],
        'nis2_21d' => ['nis2', t('NIS2 art. 21 ust. 2 lit. d'), t('Bezpieczeństwo łańcucha dostaw'), t('Bezpieczeństwo relacji z bezpośrednimi dostawcami i usługodawcami.'), ['suppliers']],
        'nis2_21e' => ['nis2', t('NIS2 art. 21 ust. 2 lit. e'), t('Bezpieczeństwo nabywania, rozwoju i utrzymania; obsługa podatności'), t('Bezpieczeństwo przy nabywaniu, rozwoju i utrzymaniu sieci i systemów, w tym obsługa i ujawnianie podatności.'), ['vulnerabilities', 'eol', 'scans']],
        'nis2_21f' => ['nis2', t('NIS2 art. 21 ust. 2 lit. f'), t('Ocena skuteczności środków'), t('Polityki i procedury oceny skuteczności środków zarządzania ryzykiem.'), ['effectiveness']],
        'nis2_21g' => ['nis2', t('NIS2 art. 21 ust. 2 lit. g'), t('Cyberhigiena i szkolenia'), t('Podstawowe praktyki cyberhigieny i szkolenia z cyberbezpieczeństwa.'), ['manual']],
        'nis2_21h' => ['nis2', t('NIS2 art. 21 ust. 2 lit. h'), t('Kryptografia i szyfrowanie'), t('Polityki i procedury stosowania kryptografii i, w stosownych przypadkach, szyfrowania.'), ['crypto']],
        'nis2_21i' => ['nis2', t('NIS2 art. 21 ust. 2 lit. i'), t('Bezpieczeństwo zasobów ludzkich, kontrola dostępu, zarządzanie aktywami'), t('Bezpieczeństwo zasobów ludzkich, polityki kontroli dostępu i zarządzanie aktywami.'), ['assets', 'access']],
        'nis2_21j' => ['nis2', t('NIS2 art. 21 ust. 2 lit. j'), t('Uwierzytelnianie wieloskładnikowe i bezpieczna komunikacja'), t('MFA lub ciągłe uwierzytelnianie, zabezpieczona komunikacja głosowa, wideo i tekstowa, zabezpieczona łączność alarmowa.'), ['mfa']],
        'nis2_23' => ['nis2', t('NIS2 art. 23'), t('Zgłaszanie poważnych incydentów'), t('Wczesne ostrzeżenie w 24 h, zgłoszenie w 72 h, sprawozdanie końcowe w miesiąc; informowanie odbiorców usług.'), ['reporting']],
        'dora_5' => ['dora', t('DORA art. 5'), t('Zarządzanie i organizacja'), t('Organ zarządzający odpowiada za ramy zarządzania ryzykiem ICT, zatwierdza je, przydziela budżet i przechodzi szkolenia.'), ['governance']],
        'dora_6_16' => ['dora', t('DORA art. 6–16'), t('Ramy zarządzania ryzykiem ICT'), t('Identyfikacja aktywów i funkcji, ochrona i zapobieganie, wykrywanie, reagowanie i odtwarzanie, kopie zapasowe, uczenie się, komunikacja.'), ['risks', 'assets', 'vulnerabilities', 'continuity', 'backups']],
        'dora_17_23' => ['dora', t('DORA art. 17–23'), t('Zarządzanie incydentami ICT, klasyfikacja i zgłaszanie'), t('Proces obsługi incydentów, klasyfikacja według rozporządzenia 2024/1772, zgłoszenia według rozporządzenia 2025/301.'), ['incidents', 'reporting']],
        'dora_24_27' => ['dora', t('DORA art. 24–27'), t('Testowanie operacyjnej odporności cyfrowej'), t('Program testów (skany podatności, testy scenariuszowe, testy odtworzenia); dla wskazanych podmiotów TLPT.'), ['effectiveness', 'scans']],
        'dora_28_30' => ['dora', t('DORA art. 28–30'), t('Ryzyko ze strony zewnętrznych dostawców ICT'), t('Strategia, rejestr informacji o umowach z dostawcami ICT, ocena przed zawarciem umowy, plany wyjścia, kluczowe postanowienia umów.'), ['suppliers']],
        'dora_45' => ['dora', t('DORA art. 45'), t('Wymiana informacji o zagrożeniach'), t('Udział w uzgodnieniach dotyczących wymiany informacji o cyberzagrożeniach (dobrowolny).'), ['manual']],
    ];
}

function compliance_review_point(string $key): ?array
{
    $points = compliance_review_points();
    if (!isset($points[$key])) {
        return null;
    }
    [$regime, $ref, $title, $requirement, $evidence] = $points[$key];
    $stmt = db()->prepare('SELECT * FROM compliance_review WHERE point_key = ?');
    $stmt->execute([$key]);
    $row = $stmt->fetch() ?: [];
    return ['key' => $key, 'regime' => $regime, 'ref' => $ref, 'title' => $title, 'requirement' => $requirement, 'evidence' => $evidence,
        'status' => $row['status'] ?? null, 'note' => $row['note'] ?? '', 'document_ids' => array_filter(array_map('intval', explode(',', (string) ($row['document_ids'] ?? '')))),
        'reviewed_by' => $row['reviewed_by'] ?? null, 'reviewed_at' => $row['reviewed_at'] ?? null];
}

/**
 * Dowody z danych systemu: [klucz => [[poziom ok|warn|bad|info, tekst, link?], ...]]. Liczone raz na żądanie.
 * Bez oceny zgodności – fakty, które audytor i tak sprawdzi.
 */
function compliance_evidence(): array
{
    static $cache = null;
    if ($cache !== null) {
        return $cache;
    }
    $pdo = db();
    $q = fn (string $sql) => (int) $pdo->query($sql)->fetchColumn();
    $e = [];
    $settings = compliance_settings();

    $e['governance'] = [['info', t('Brak danych w systemie – oceń ręcznie i dołącz dokument (np. uchwałę zarządu zatwierdzającą środki, potwierdzenie szkolenia kierownictwa).'), null]];
    $e['manual'] = [['info', t('Brak danych w systemie – oceń ręcznie i dołącz dokumenty (programy szkoleń, listy obecności, uzgodnienia).'), null]];

    $risks = $q("SELECT COUNT(*) FROM risks WHERE status <> 'closed'");
    $noDecision = $q("SELECT COUNT(*) FROM risks WHERE status <> 'closed' AND decision IS NULL");
    $overdue = $q("SELECT COUNT(*) FROM risks WHERE status <> 'closed' AND review_date IS NOT NULL AND review_date <= CURDATE()");
    $proposals = count(risk_proposals());
    $e['risks'] = [
        [$risks ? 'ok' : 'bad', tf('Otwarte ryzyka w rejestrze: {n}', ['n' => $risks]), 'index.php?page=entity&type=risks'],
        [$noDecision ? 'warn' : 'ok', tf('Ryzyka bez decyzji: {n}', ['n' => $noDecision]), 'index.php?page=risks'],
        [$overdue ? 'bad' : 'ok', tf('Zaległe przeglądy ryzyk: {n}', ['n' => $overdue]), 'index.php?page=risks'],
        [$proposals ? 'warn' : 'ok', tf('Nierozpatrzone propozycje ryzyk z danych systemu: {n}', ['n' => $proposals]), 'index.php?page=risks#proposals'],
    ];
    $docs = $q('SELECT COUNT(*) FROM documents');
    $e['documents'] = [[$docs ? 'info' : 'warn', tf('Dokumenty w Dokumentacji: {n} – dołącz do punktu polityki bezpieczeństwa.', ['n' => $docs]), 'index.php?page=entity&type=documents']];

    $year = $q("SELECT COUNT(*) FROM siem_incidents WHERE COALESCE(detected_at, first_seen) >= NOW() - INTERVAL 12 MONTH");
    $openOld = $q("SELECT COUNT(*) FROM siem_incidents WHERE status IN ('open', 'ack') AND COALESCE(detected_at, first_seen) < NOW() - INTERVAL 30 DAY");
    $unclassified = $q("SELECT COUNT(*) FROM siem_incidents WHERE nis2_significant IS NULL AND dora_major IS NULL AND COALESCE(detected_at, first_seen) >= NOW() - INTERVAL 12 MONTH AND level IN ('high', 'critical')");
    $noLessons = $q("SELECT COUNT(*) FROM siem_incidents WHERE (nis2_significant = 1 OR dora_major = 1) AND status IN ('mitigated', 'accepted', 'closed') AND (root_cause IS NULL OR lessons IS NULL)");
    $e['incidents'] = [
        ['info', tf('Incydenty w ostatnich 12 miesiącach: {n} (SIEM i dodane ręcznie)', ['n' => $year]), 'index.php?page=incidents&view=all'],
        [$openOld ? 'warn' : 'ok', tf('Otwarte dłużej niż 30 dni: {n}', ['n' => $openOld]), 'index.php?page=incidents'],
        [$unclassified ? 'warn' : 'ok', tf('Wysokie i krytyczne bez klasyfikacji NIS2 / DORA: {n}', ['n' => $unclassified]), 'index.php?page=incidents&view=all'],
        [$noLessons ? 'warn' : 'ok', tf('Poważne, zakończone, bez przyczyny lub wniosków: {n}', ['n' => $noLessons]), 'index.php?page=incidents&view=report'],
    ];
    $late = 0;
    $sentLate = 0;
    foreach ($pdo->query('SELECT * FROM siem_incidents WHERE nis2_significant = 1 OR dora_major = 1')->fetchAll() as $incident) {
        foreach (incident_stages($incident) as $stage) {
            $state = incident_stage_state($stage);
            if ($state === 'late') {
                $late++;
            } elseif ($state === 'sent' && $stage['due'] && strtotime((string) $stage['row']['sent_at']) > $stage['due']) {
                $sentLate++;
            }
        }
    }
    $e['reporting'] = [
        [$settings['regime'] === 'none' ? 'info' : ($settings['authority'] !== '' && $settings['entity_contact'] !== '' ? 'ok' : 'warn'), $settings['regime'] === 'none' ? t('Podmiot oznaczony jako niepodlegający zgłaszaniu.') : tf('Odbiorca zgłoszeń: {a}; osoba kontaktowa: {c}', ['a' => $settings['authority'] ?: '—', 'c' => $settings['entity_contact'] !== '' ? t('wpisana') : '—']), 'index.php?page=compliance'],
        [$settings['notification_id'] ? 'ok' : 'warn', $settings['notification_id'] ? t('Przypomnienia o terminach zgłoszeń są włączone.') : t('Brak powiadomienia o terminach zgłoszeń.'), 'index.php?page=compliance'],
        [$late ? 'bad' : 'ok', tf('Etapy zgłoszeń po terminie (niewysłane): {n}', ['n' => $late]), 'index.php?page=incidents&view=report'],
        [$sentLate ? 'warn' : 'ok', tf('Zgłoszenia wysłane po terminie: {n}', ['n' => $sentLate]), 'index.php?page=incidents&view=report'],
    ];

    $critical = $q("SELECT COUNT(*) FROM services WHERE active = 1 AND criticality IN ('critical', 'important')");
    $noRto = $q("SELECT COUNT(*) FROM services WHERE active = 1 AND criticality IN ('critical', 'important') AND (rto_hours IS NULL OR rpo_hours IS NULL)");
    $noOwner = $q("SELECT COUNT(*) FROM services WHERE active = 1 AND criticality IN ('critical', 'important') AND owner_user_id IS NULL");
    $e['continuity'] = [
        [$critical ? 'ok' : 'bad', tf('Usługi krytyczne i ważne w ewidencji: {n}', ['n' => $critical]), 'index.php?page=entity&type=services'],
        [$noRto ? 'warn' : 'ok', tf('Bez określonego RTO / RPO: {n}', ['n' => $noRto]), 'index.php?page=entity&type=services'],
        [$noOwner ? 'warn' : 'ok', tf('Bez właściciela: {n}', ['n' => $noOwner]), 'index.php?page=entity&type=services'],
    ];
    $backups = function_exists('backup_list') ? backup_list() : [];
    $last = $backups ? reset($backups)['at'] : null;
    $e['backups'] = [[$last && $last > time() - 8 * 86400 ? 'ok' : 'warn', $last ? tf('Ostatnia kopia bazy SIEMDB: {d}', ['d' => date('Y-m-d H:i', $last)]) : t('Brak kopii bazy SIEMDB.'), 'index.php?page=backup'],
        ['info', t('Kopie zapasowe systemów firmy nie są widoczne w SIEMDB – dołącz raport z systemu kopii i protokół testu odtworzenia.'), null]];

    $suppliers = $q("SELECT COUNT(*) FROM companies c JOIN company_types ct ON ct.id = c.company_type_id WHERE ct.name = 'Dostawca'");
    $withSupplier = $q('SELECT COUNT(*) FROM licenses WHERE active = 1 AND supplier_company_id IS NOT NULL');
    $expiring = function_exists('licenses_expiring') ? count(licenses_expiring()) : 0;
    $e['suppliers'] = [
        [$suppliers ? 'ok' : 'warn', tf('Firmy typu Dostawca: {n}', ['n' => $suppliers]), 'index.php?page=entity&type=companies'],
        ['info', tf('Licencje i umowy z przypisanym dostawcą: {n}', ['n' => $withSupplier]), 'index.php?page=entity&type=licenses'],
        [$expiring ? 'warn' : 'ok', tf('Licencje i umowy do odnowienia: {n}', ['n' => $expiring]), 'index.php?page=entity&type=licenses&expiring=1'],
    ];

    $cveAlerts = 0;
    $eol = 0;
    foreach (array_keys(versions_types()) as $type) {
        foreach (cve_reports($type) as $report) {
            $cveAlerts += $report['alerts'] > 0 ? 1 : 0;
            $eol += (($report['eol']['state'] ?? '') === 'ended' && empty($report['eol']['review'])) ? 1 : 0;
        }
    }
    $lastCve = setting_get('cve_last_run');
    $e['vulnerabilities'] = [
        [cve_enabled() && $lastCve && strtotime($lastCve) > time() - 3 * 86400 ? 'ok' : 'warn', cve_enabled() ? tf('Ostatnie sprawdzenie CVE: {d}', ['d' => $lastCve ?: '—']) : t('Sprawdzanie CVE jest wyłączone.'), 'index.php?page=cve'],
        [$cveAlerts ? 'bad' : 'ok', tf('Urządzenia z poważnymi podatnościami bez decyzji: {n}', ['n' => $cveAlerts]), 'index.php?page=cve'],
    ];
    $e['eol'] = [[$eol ? 'warn' : 'ok', tf('Systemy po końcu wsparcia producenta (bez decyzji): {n}', ['n' => $eol]), 'index.php?page=cve']];
    $stale = $q('SELECT COUNT(*) FROM network_devices WHERE last_scan_at IS NOT NULL AND last_scan_at < NOW() - INTERVAL 30 DAY')
        + $q('SELECT COUNT(*) FROM physical_servers WHERE last_agent_scan_at IS NOT NULL AND last_agent_scan_at < NOW() - INTERVAL 30 DAY')
        + $q('SELECT COUNT(*) FROM virtual_machines WHERE last_agent_scan_at IS NOT NULL AND last_agent_scan_at < NOW() - INTERVAL 30 DAY');
    $e['scans'] = [[$stale ? 'warn' : 'ok', tf('Urządzenia nieskanowane od ponad 30 dni: {n}', ['n' => $stale]), 'index.php?page=dashboard']];

    $lastReview = $pdo->query('SELECT MAX(reviewed_at) FROM compliance_review')->fetchColumn();
    $reviewedRisks = $q('SELECT COUNT(*) FROM risks WHERE updated_at >= NOW() - INTERVAL 12 MONTH');
    $e['effectiveness'] = [
        [$lastReview && strtotime((string) $lastReview) > time() - 365 * 86400 ? 'ok' : 'warn', $lastReview ? tf('Ostatnia ocena w tym przeglądzie: {d}', ['d' => substr((string) $lastReview, 0, 10)]) : t('Przegląd zgodności nie był jeszcze wykonany.'), null],
        ['info', tf('Ryzyka zaktualizowane w ostatnich 12 miesiącach: {n}', ['n' => $reviewedRisks]), 'index.php?page=entity&type=risks'],
    ];

    $netsec = [];
    foreach ($pdo->query("SELECT risk, COUNT(*) n FROM netsec_risks WHERE accepted_at IS NULL AND risk IN ('plain_mgmt', 'snmp_public') GROUP BY risk") as $row) {
        $netsec[$row['risk']] = (int) $row['n'];
    }
    $e['crypto'] = [
        [function_exists('tls_active') && tls_active() ? 'ok' : 'warn', function_exists('tls_active') && tls_active() ? t('Portal SIEMDB działa przez HTTPS.') : t('Portal SIEMDB nie ma włączonego HTTPS.'), 'index.php?page=https'],
        [($netsec['plain_mgmt'] ?? 0) ? 'bad' : 'ok', tf('Urządzenia zarządzane bez szyfrowania (Telnet, HTTP): {n}', ['n' => $netsec['plain_mgmt'] ?? 0]), 'index.php?page=netsec'],
        [($netsec['snmp_public'] ?? 0) ? 'warn' : 'ok', tf('SNMP z domyślną community: {n}', ['n' => $netsec['snmp_public'] ?? 0]), 'index.php?page=netsec'],
    ];

    $assets = 0;
    $noMaintainer = 0;
    foreach (array_keys(versions_types()) as $table) {
        $assets += $q("SELECT COUNT(*) FROM {$table}");
        $noMaintainer += $q("SELECT COUNT(*) FROM {$table} WHERE maintainer_contact_id IS NULL");
    }
    $e['assets'] = [
        [$assets ? 'ok' : 'bad', tf('Urządzenia w ewidencji: {n}', ['n' => $assets]), 'index.php?page=dashboard'],
        [$noMaintainer ? 'warn' : 'ok', tf('Bez osoby odpowiedzialnej za utrzymanie: {n}', ['n' => $noMaintainer]), 'index.php?page=dashboard'],
    ];
    $admins = $q("SELECT COUNT(*) FROM users WHERE active = 1 AND role = 'admin'");
    $e['access'] = [
        ['info', tf('Aktywne konta w SIEMDB: {n}, w tym administratorów: {a}', ['n' => $q('SELECT COUNT(*) FROM users WHERE active = 1'), 'a' => $admins]), 'index.php?page=users'],
        ['info', t('Dostępy do zasobów: macierz dostępów i skanowane konta urządzeń.'), 'index.php?page=access'],
    ];
    $no2fa = $q("SELECT COUNT(*) FROM users WHERE active = 1 AND totp_secret_enc IS NULL AND twofa_method <> 'sms'");
    $e['mfa'] = [
        [$no2fa ? 'bad' : 'ok', tf('Konta SIEMDB bez 2FA: {n}', ['n' => $no2fa]), 'index.php?page=users'],
        ['info', t('MFA w pozostałych systemach firmy (poczta, VPN, chmura) – dołącz potwierdzenie.'), null],
    ];
    return $cache = $e;
}

/** Najgorszy poziom dowodów punktu: bad > warn > ok > info. */
function compliance_point_level(array $point): string
{
    $evidence = compliance_evidence();
    $order = ['bad' => 3, 'warn' => 2, 'ok' => 1, 'info' => 0];
    $worst = 'info';
    foreach ($point['evidence'] as $key) {
        foreach ($evidence[$key] ?? [] as [$level]) {
            if ($order[$level] > $order[$worst]) {
                $worst = $level;
            }
        }
    }
    return $worst;
}

function compliance_review_save(string $key, array $post): void
{
    if (!compliance_review_point($key)) {
        throw new RuntimeException(t('Nieznany punkt.'));
    }
    $status = (string) ($post['status'] ?? '');
    $status = isset(compliance_review_statuses()[$status]) ? $status : null;
    $note = mb_substr(trim((string) ($post['note'] ?? '')), 0, 8000);
    if (in_array($status, ['partial', 'not_met', 'na'], true) && $note === '') {
        throw new RuntimeException(t('Przy ocenie „częściowo”, „nie spełnia” albo „nie dotyczy” wpisz uzasadnienie.'));
    }
    $documents = array_values(array_filter(array_map('intval', (array) ($post['documents'] ?? [])), fn ($id) => $id > 0 && user_can('view', 'documents', $id)));
    $by = (string) (current_user()['name'] ?? '');
    db()->prepare('INSERT INTO compliance_review (point_key, status, note, document_ids, reviewed_by, reviewed_at) VALUES (?, ?, ?, ?, ?, NOW())
        ON DUPLICATE KEY UPDATE status = VALUES(status), note = VALUES(note), document_ids = VALUES(document_ids), reviewed_by = VALUES(reviewed_by), reviewed_at = NOW()')
        ->execute([$key, $status, $note ?: null, $documents ? implode(',', $documents) : null, $by]);
    db()->prepare('INSERT INTO compliance_review_log (point_key, status, note, reviewed_by, reviewed_at) VALUES (?, ?, ?, ?, NOW())')->execute([$key, $status, $note ?: null, $by]);
    log_event('data', 'compliance_review', 'Przegląd zgodności ' . $key . ': ' . ($status ?? '-'));
}

function compliance_review_log(string $key): array
{
    $stmt = db()->prepare('SELECT * FROM compliance_review_log WHERE point_key = ? ORDER BY id DESC LIMIT 20');
    $stmt->execute([$key]);
    return $stmt->fetchAll();
}

/* ====================== Dashboard, Monitor, pasek ====================== */

/** Liczniki zgodności dla bieżącego użytkownika: terminy zgłoszeń, zaległe przeglądy ryzyk, krytyczne ryzyka bez decyzji. */
function compliance_counters(): array
{
    static $cache = null;
    if ($cache !== null) {
        return $cache;
    }
    $due = menu_allowed('incidents') ? compliance_due_incidents() : [];
    $risks = user_type_visible('risks') ? risks_visible("status <> 'closed'") : [];
    return $cache = [
        'reports_late' => count(array_filter($due, fn ($d) => $d['state'] === 'late')),
        'reports_soon' => count(array_filter($due, fn ($d) => $d['state'] === 'soon')),
        'reviews_due' => count(array_filter($risks, fn ($r) => $r['review_date'] && $r['review_date'] <= date('Y-m-d'))),
        'critical_open' => count(array_filter($risks, fn ($r) => $r['decision'] === null && $r['probability'] * $r['impact'] >= 15)),
        'due' => $due,
        'visible' => menu_allowed('incidents') || user_type_visible('risks'),
    ];
}

function render_compliance_dashboard_card(): string
{
    $c = compliance_counters();
    if (!$c['visible'] || ($c['reports_late'] + $c['reports_soon'] + $c['reviews_due'] + $c['critical_open']) === 0) {
        return '';
    }
    $rows = '';
    foreach (array_slice($c['due'], 0, 6) as $item) {
        $rows .= '<tr><td><a href="index.php?page=incidents&amp;id=' . (int) $item['incident']['id'] . '#tab-reports">#' . (int) $item['incident']['id'] . ' ' . e(siem_rule_label($item['incident'])) . '</a></td><td>' . e($item['stage']['label']) . '</td><td class="text-right">' . incident_stage_badge($item['stage']) . '</td></tr>';
    }
    $facts = [];
    if ($c['reviews_due']) {
        $facts[] = '<a href="index.php?page=risks">' . tf('Zaległe przeglądy ryzyk: {n}', ['n' => $c['reviews_due']]) . '</a>';
    }
    if ($c['critical_open']) {
        $facts[] = '<a href="index.php?page=risks">' . tf('Krytyczne ryzyka bez decyzji: {n}', ['n' => $c['critical_open']]) . '</a>';
    }
    return '<div class="card card-outline ' . ($c['reports_late'] ? 'card-danger' : 'card-warning') . '"><div class="card-header"><h3 class="card-title"><i class="fas fa-balance-scale mr-1"></i>' . te('Zgodność NIS2 / DORA – do zrobienia') . '</h3></div>'
        . '<div class="card-body p-0">' . ($rows !== '' ? '<table class="table table-sm mb-0"><tbody>' . $rows . '</tbody></table>' : '')
        . ($facts ? '<p class="small px-3 py-2 mb-0">' . implode(' · ', $facts) . '</p>' : '') . '</div></div>';
}
