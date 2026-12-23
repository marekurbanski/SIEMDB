<?php

/**
 * Rejestr ryzyk (NIS2 art. 21 ust. 2 lit. a, DORA art. 6–8: analiza ryzyka i postępowanie z nim).
 * Ryzyko = zagrożenie dla aktywów (usług, urządzeń, aplikacji), ocena prawdopodobieństwo × skutek 1–5,
 * właściciel, decyzja (ograniczenie / akceptacja / przeniesienie / unikanie) z uzasadnieniem, zadania, data przeglądu.
 * Propozycje ryzyk system wylicza z własnych danych (CVE, koniec wsparcia, ustawienia sieci, licencje, usługi bez RTO/RPO,
 * konta bez 2FA); człowiek dodaje je do rejestru albo odrzuca z komentarzem.
 */

function migrate_risks(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS risks (
        id INT AUTO_INCREMENT PRIMARY KEY,
        title VARCHAR(255) NOT NULL,
        category VARCHAR(20) NOT NULL DEFAULT 'cyber',
        threat TEXT NULL,
        probability TINYINT NOT NULL DEFAULT 3,
        impact TINYINT NOT NULL DEFAULT 3,
        owner_user_id INT NULL,
        decision VARCHAR(10) NULL,
        decision_note TEXT NULL,
        residual_probability TINYINT NULL,
        residual_impact TINYINT NULL,
        review_date DATE NULL,
        review_notified_for DATE NULL,
        status VARCHAR(10) NOT NULL DEFAULT 'open',
        source VARCHAR(20) NOT NULL DEFAULT 'manual',
        source_key VARCHAR(190) NULL,
        notes TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        KEY idx_risks_source (source_key),
        KEY idx_risks_review (status, review_date)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS risk_links (
        id INT AUTO_INCREMENT PRIMARY KEY,
        risk_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        UNIQUE KEY uq_risk_links (risk_id, entity_type, entity_id),
        KEY idx_risk_links_entity (entity_type, entity_id)
    ) {$charset}");
    // Propozycje odrzucone („nie dotyczy”) – z komentarzem, kto i kiedy.
    $pdo->exec("CREATE TABLE IF NOT EXISTS risk_dismissed (
        source_key VARCHAR(190) NOT NULL PRIMARY KEY,
        note VARCHAR(1000) NOT NULL,
        dismissed_by VARCHAR(190) NULL,
        dismissed_at DATETIME NOT NULL
    ) {$charset}");
}

/* ====================== Słowniki i ocena ====================== */

function risk_categories(): array
{
    return [
        'cyber' => t('Cyberbezpieczeństwo'),
        'availability' => t('Dostępność i ciągłość działania'),
        'data' => t('Dane (poufność, integralność)'),
        'supplier' => t('Dostawcy i łańcuch dostaw'),
        'compliance' => t('Zgodność z przepisami'),
        'people' => t('Ludzie i dostęp'),
        'physical' => t('Fizyczne i środowiskowe'),
    ];
}

function risk_probability_labels(): array
{
    return [1 => t('1 – rzadkie'), 2 => t('2 – mało prawdopodobne'), 3 => t('3 – możliwe'), 4 => t('4 – prawdopodobne'), 5 => t('5 – niemal pewne')];
}

function risk_impact_labels(): array
{
    return [1 => t('1 – pomijalny'), 2 => t('2 – mały'), 3 => t('3 – średni'), 4 => t('4 – poważny'), 5 => t('5 – krytyczny')];
}

function risk_decision_labels(): array
{
    return ['mitigate' => t('ograniczenie (działania naprawcze)'), 'accept' => t('akceptacja'), 'transfer' => t('przeniesienie (ubezpieczenie, dostawca)'), 'avoid' => t('unikanie (rezygnacja z działania)')];
}

function risk_status_labels(): array
{
    return ['open' => t('otwarte'), 'treated' => t('w trakcie postępowania'), 'closed' => t('zamknięte')];
}

/** Poziom ryzyka z wyniku P×S: niski 1–4, średni 5–9, wysoki 10–14, krytyczny 15–25. */
function risk_level(int $score): string
{
    return $score >= 15 ? 'critical' : ($score >= 10 ? 'high' : ($score >= 5 ? 'medium' : 'low'));
}

function risk_level_labels(): array
{
    return ['critical' => t('krytyczne'), 'high' => t('wysokie'), 'medium' => t('średnie'), 'low' => t('niskie')];
}

function risk_level_color(string $level): string
{
    return ['critical' => 'danger', 'high' => 'orange', 'medium' => 'warning', 'low' => 'success'][$level] ?? 'secondary';
}

function risk_score_badge(int $probability, int $impact): string
{
    $score = $probability * $impact;
    $level = risk_level($score);
    $color = risk_level_color($level);
    return '<span class="badge ' . ($color === 'orange' ? 'risk-orange' : 'badge-' . $color) . '" title="' . te('prawdopodobieństwo') . ' ' . $probability . ' × ' . te('skutek') . ' ' . $impact . '">' . $score . ' · ' . e(risk_level_labels()[$level]) . '</span>';
}

function risk_link_types(): array
{
    return ['services' => t('Usługi'), 'companies' => t('Firmy')] + service_element_types();
}

function risk_links_of(int $id): array
{
    $stmt = db()->prepare('SELECT entity_type, entity_id FROM risk_links WHERE risk_id = ? ORDER BY entity_type, entity_id');
    $stmt->execute([$id]);
    return array_map(fn ($r) => $r['entity_type'] . ':' . (int) $r['entity_id'], $stmt->fetchAll());
}

/** Ryzyka widoczne dla bieżącego użytkownika (rejestr ma uprawnienia jak typ „risks”). */
function risks_visible(string $where = '1 = 1', array $params = []): array
{
    $stmt = db()->prepare("SELECT * FROM risks WHERE {$where} ORDER BY probability * impact DESC, id DESC");
    $stmt->execute($params);
    return array_values(array_filter($stmt->fetchAll(), fn ($r) => user_can('view', 'risks', (int) $r['id'])));
}

function risk_user_name(?int $id): string
{
    static $names = null;
    $names ??= array_column(db()->query('SELECT id, name FROM users')->fetchAll(), 'name', 'id');
    return $id ? (string) ($names[$id] ?? '') : '';
}

/* ====================== Formularz (handler encji) ====================== */

function risk_before_save(array $data, array $post, int $id): array
{
    if ($data['title'] === null) {
        throw new RuntimeException(t('Wpisz nazwę ryzyka.'));
    }
    $data['title'] = mb_substr($data['title'], 0, 255);
    foreach (['probability', 'impact'] as $field) {
        $value = (int) ($data[$field] ?? 3);
        $data[$field] = $value >= 1 && $value <= 5 ? $value : 3;
    }
    foreach (['residual_probability', 'residual_impact'] as $field) {
        $value = (int) ($data[$field] ?? 0);
        $data[$field] = $value >= 1 && $value <= 5 ? $value : null;
    }
    $data['category'] = isset(risk_categories()[(string) $data['category']]) ? $data['category'] : 'cyber';
    $data['status'] = isset(risk_status_labels()[(string) $data['status']]) ? $data['status'] : 'open';
    $data['decision'] = isset(risk_decision_labels()[(string) $data['decision']]) ? $data['decision'] : null;
    if ($data['decision'] !== null && trim((string) $data['decision_note']) === '') {
        throw new RuntimeException(t('Uzasadnij decyzję – audytor zapyta, dlaczego ryzyko zaakceptowano, przeniesiono albo jak je ograniczono.'));
    }
    if ($data['decision'] === 'accept' && $data['review_date'] === null) {
        throw new RuntimeException(t('Zaakceptowane ryzyko musi mieć datę następnego przeglądu.'));
    }
    if ($data['status'] === 'closed' && $data['decision'] === null) {
        throw new RuntimeException(t('Zamknąć można ryzyko, dla którego podjęto decyzję.'));
    }
    if ($id === 0) {
        $data['source'] = 'manual';
    }
    return $data;
}

function risk_after_save(int $id, array $post): void
{
    element_links_sync('risk_links', 'risk_id', $id, array_map('strval', (array) ($post['risk_elements'] ?? [])), risk_link_types());
}

function risk_form_extra(int $id, array $row): string
{
    $selected = $_SERVER['REQUEST_METHOD'] === 'POST' ? array_map('strval', (array) ($_POST['risk_elements'] ?? [])) : ($id ? risk_links_of($id) : array_filter([(string) ($_GET['element'] ?? '')]));
    return '<div class="form-group"><label for="risk-elements">' . te('Zagrożone usługi, firmy, urządzenia i aplikacje') . '</label>'
        . '<select class="form-control js-picker" id="risk-elements" name="risk_elements[]" multiple data-placeholder="' . te('Szukaj usługi, urządzenia, aplikacji…') . '">' . element_options(risk_link_types(), $selected) . '</select></div>';
}

function risk_cell(string $column, mixed $value, array $row): ?string
{
    if ($column === 'probability') {
        return risk_score_badge((int) $row['probability'], (int) $row['impact']);
    }
    if ($column === 'residual_probability') {
        return $row['residual_probability'] && $row['residual_impact'] ? risk_score_badge((int) $row['residual_probability'], (int) $row['residual_impact']) : '';
    }
    if ($column === 'owner_user_id') {
        return e(risk_user_name($value !== null ? (int) $value : null));
    }
    if ($column === 'decision') {
        return $value ? e(risk_decision_labels()[$value] ?? (string) $value) : '<span class="text-muted">' . te('brak decyzji') . '</span>';
    }
    if ($column === 'status') {
        return badge(risk_status_labels()[$value] ?? (string) $value, ['open' => 'warning', 'treated' => 'info', 'closed' => 'secondary'][$value] ?? 'secondary');
    }
    if ($column === 'review_date') {
        if (!$value) {
            return '';
        }
        $late = $row['status'] !== 'closed' && (string) $value <= date('Y-m-d');
        return $late ? badge((string) $value . ' · ' . t('przegląd zaległy'), 'danger') : e((string) $value);
    }
    if ($column === 'category') {
        return e(risk_categories()[$value] ?? (string) $value);
    }
    return null;
}

/* ====================== Karta ryzyka ====================== */

/** Zadania powiązane z ryzykiem (task_links typu „risks”) z postępem. */
function risk_tasks(int $id): array
{
    return remediation_plan_tasks('risk', (string) $id);
}

function render_tasks_progress(array $tasks): string
{
    if (!$tasks) {
        return '<p class="text-muted mb-0">' . te('Brak zadań.') . '</p>';
    }
    $done = count(array_filter($tasks, fn ($t) => $t['status'] === 'done'));
    $percent = (int) round(array_sum(array_map(fn ($t) => $t['status'] === 'done' ? 100 : (int) $t['progress'], $tasks)) / count($tasks));
    $html = '<div class="progress mb-2" style="height:18px"><div class="progress-bar bg-success" style="width:' . $percent . '%">' . $percent . '%</div></div>'
        . '<p class="small text-muted mb-1">' . tf('Ukończone zadania: {a} z {b}', ['a' => $done, 'b' => count($tasks)]) . '</p><table class="table table-sm mb-0"><tbody>';
    foreach ($tasks as $task) {
        $late = $task['status'] !== 'done' && $task['end_date'] && $task['end_date'] < date('Y-m-d');
        $html .= '<tr><td>' . entity_link('tasks', (int) $task['id'], (string) $task['title']) . '</td><td class="text-nowrap small' . ($late ? ' text-danger' : '') . '">' . e((string) ($task['end_date'] ?? '')) . '</td><td class="text-right">' . (int) $task['progress'] . '%</td></tr>';
    }
    return $html . '</tbody></table>';
}

function render_risk_overview(int $id, array $row): string
{
    $facts = [
        t('Ocena przed działaniami') => risk_score_badge((int) $row['probability'], (int) $row['impact']) . ' <small class="text-muted">' . e(risk_probability_labels()[(int) $row['probability']] ?? '') . ' × ' . e(risk_impact_labels()[(int) $row['impact']] ?? '') . '</small>',
        t('Ocena po działaniach') => $row['residual_probability'] && $row['residual_impact'] ? risk_score_badge((int) $row['residual_probability'], (int) $row['residual_impact']) : '',
        t('Kategoria') => e(risk_categories()[$row['category']] ?? ''),
        t('Właściciel ryzyka') => e(risk_user_name($row['owner_user_id'] !== null ? (int) $row['owner_user_id'] : null)),
        t('Decyzja') => (string) risk_cell('decision', $row['decision'], $row),
        t('Uzasadnienie decyzji') => nl2br(e((string) $row['decision_note'])),
        t('Następny przegląd') => (string) risk_cell('review_date', $row['review_date'], $row),
        t('Stan') => (string) risk_cell('status', $row['status'], $row),
        t('Źródło') => $row['source'] === 'manual' ? te('dodane ręcznie') : te('propozycja systemu') . ' <code class="small">' . e((string) $row['source_key']) . '</code>',
    ];
    $html = $row['threat'] ? '<p class="mb-3">' . nl2br(e((string) $row['threat'])) . '</p>' : '';
    $html .= '<div class="row"><div class="col-lg-7"><dl class="row mb-3">';
    foreach ($facts as $label => $value) {
        if (trim(strip_tags($value)) !== '') {
            $html .= '<dt class="col-sm-4">' . e($label) . '</dt><dd class="col-sm-8">' . $value . '</dd>';
        }
    }
    $html .= '</dl>';
    $elements = array_filter(risk_links_of($id), function ($element) {
        [$type, $elementId] = explode(':', $element);
        return user_can('view', $type, (int) $elementId);
    });
    $html .= '<h6><i class="fas fa-cubes mr-1 text-muted"></i>' . te('Zagrożone aktywa') . '</h6>'
        . ($elements ? '<p>' . implode(' ', array_map(function ($element) {
            [$type, $elementId] = explode(':', $element);
            return '<span class="mr-2">' . entity_link($type, (int) $elementId) . '</span>';
        }, $elements)) . '</p>' : '<p class="text-muted">' . te('Nie wskazano.') . '</p>');
    $html .= '</div><div class="col-lg-5"><h6><i class="fas fa-tasks mr-1 text-muted"></i>' . te('Plan postępowania – zadania') . '</h6>' . render_tasks_progress(risk_tasks($id)) . '</div></div>';
    return $html;
}

/* ====================== Propozycje z danych systemu ====================== */

/** Najwyższa krytyczność usług elementu → sugerowany skutek (krytyczna 5, ważna 4, inna 3). */
function risk_impact_for(string $element): int
{
    $services = services_for_elements([$element]);
    $impact = 3;
    foreach ($services as $service) {
        $impact = max($impact, $service['criticality'] === 'critical' ? 5 : ($service['criticality'] === 'important' ? 4 : 3));
    }
    return $impact;
}

/**
 * Propozycje ryzyk: [source_key => [title, category, threat, probability, impact, elements[], basis]].
 * Pomija te, które są już w rejestrze (po source_key) albo zostały odrzucone.
 */
function risk_proposals(): array
{
    $pdo = db();
    $out = [];
    $add = function (string $key, string $title, string $category, string $threat, int $p, int $i, array $elements, string $basis) use (&$out) {
        $out[$key] = ['title' => $title, 'category' => $category, 'threat' => $threat, 'probability' => $p, 'impact' => $i, 'elements' => $elements, 'basis' => $basis];
    };
    // Podatności i koniec wsparcia: ta sama ocena co w module CVE (decyzje „nie dotyczy / zmitygowane / zaakceptowane” są uwzględnione).
    if (function_exists('cve_reports')) {
        foreach (array_keys(versions_types()) as $type) {
            foreach (cve_reports($type) as $id => $report) {
                if (!user_can('view', $type, (int) $id)) {
                    continue;
                }
                $element = $type . ':' . $id;
                $name = entity_display_name($type, (int) $id);
                if ($report['alerts'] > 0) {
                    $add('cve:' . $element, tf('Krytyczne podatności na {name}', ['name' => $name]), 'cyber',
                        tf('Poważne podatności (CVE) bez decyzji: {n}. Atakujący może je wykorzystać do przejęcia systemu.', ['n' => $report['alerts']]),
                        4, risk_impact_for($element), [$element], t('NIS2 art. 21 ust. 2 lit. e – obsługa podatności'));
                }
                if (($report['eol']['state'] ?? '') === 'ended' && empty($report['eol']['review'])) {
                    $add('eol:' . $element, tf('System bez wsparcia producenta: {name}', ['name' => $name]), 'cyber',
                        tf('{product} nie dostaje poprawek bezpieczeństwa od {date}.', ['product' => $report['eol']['label'], 'date' => $report['eol']['date']]),
                        4, risk_impact_for($element), [$element], t('NIS2 art. 21 ust. 2 lit. e – utrzymanie systemów'));
                }
            }
        }
    }
    // Niebezpieczne ustawienia urządzeń sieciowych bez akceptacji.
    $labels = function_exists('netsec_risk_labels') ? netsec_risk_labels() : [];
    $byDevice = [];
    foreach ($pdo->query('SELECT network_device_id, risk, level FROM netsec_risks WHERE accepted_at IS NULL') as $row) {
        $byDevice[(int) $row['network_device_id']][] = $row;
    }
    foreach ($byDevice as $deviceId => $rows) {
        if (!user_can('view', 'network_devices', $deviceId)) {
            continue;
        }
        $element = 'network_devices:' . $deviceId;
        $high = count(array_filter($rows, fn ($r) => in_array($r['level'], ['high', 'critical'], true)));
        $names = array_map(fn ($r) => is_array($labels[$r['risk']] ?? null) ? (string) ($labels[$r['risk']][0] ?? $r['risk']) : (string) ($labels[$r['risk']] ?? $r['risk']), $rows);
        $add('netsec:' . $deviceId, tf('Niebezpieczne ustawienia na {name}', ['name' => entity_display_name('network_devices', $deviceId)]), 'cyber',
            implode('; ', array_slice($names, 0, 6)), $high ? 4 : 3, risk_impact_for($element), [$element], t('NIS2 art. 21 ust. 2 lit. e i j – bezpieczna konfiguracja i komunikacja'));
    }
    // Licencje i umowy: koniec ważności w oknie powiadomienia albo już po terminie.
    if (function_exists('licenses_expiring') && user_type_visible('licenses')) {
        foreach (licenses_expiring() as $license) {
            $element = 'licenses:' . (int) $license['id'];
            $add('license:' . (int) $license['id'] . ':' . $license['valid_to'], tf('Kończy się licencja lub umowa: {name}', ['name' => $license['name']]), 'supplier',
                tf('Ważna do {date}. Po tym terminie brak wsparcia, aktualizacji albo prawa do używania.', ['date' => $license['valid_to']]),
                3, risk_impact_for($element), [$element], t('NIS2 art. 21 ust. 2 lit. d, DORA art. 28 – dostawcy'));
        }
    }
    // Usługi krytyczne i ważne: bez RTO/RPO (kopie i odtwarzanie nieokreślone) albo bez właściciela.
    foreach ($pdo->query("SELECT * FROM services WHERE active = 1 AND criticality IN ('critical', 'important')") as $service) {
        if (!user_can('view', 'services', (int) $service['id'])) {
            continue;
        }
        $element = 'services:' . (int) $service['id'];
        $impact = $service['criticality'] === 'critical' ? 5 : 4;
        if ($service['rto_hours'] === null || $service['rpo_hours'] === null) {
            $add('continuity:' . (int) $service['id'], tf('Brak określonego RTO / RPO usługi {name}', ['name' => $service['name']]), 'availability',
                t('Nie wiadomo, jak szybko usługa ma wrócić po awarii i ile danych wolno stracić, więc nie da się sprawdzić, czy kopie zapasowe i plan odtworzenia wystarczą.'),
                3, $impact, [$element], t('NIS2 art. 21 ust. 2 lit. c, DORA art. 11–12 – ciągłość działania i kopie'));
        }
        if (!$service['owner_user_id']) {
            $add('owner:' . (int) $service['id'], tf('Usługa bez właściciela: {name}', ['name' => $service['name']]), 'compliance',
                t('Nikt nie odpowiada za ryzyka, zmiany i ciągłość tej usługi.'), 3, $impact - 1, [$element], t('NIS2 art. 20 i 21 – odpowiedzialność za środki'));
        }
    }
    // Konta bez drugiego składnika logowania.
    $no2fa = (int) $pdo->query("SELECT COUNT(*) FROM users WHERE active = 1 AND totp_secret_enc IS NULL AND twofa_method <> 'sms'")->fetchColumn();
    if ($no2fa > 0 && user_is_admin_role()) {
        $add('mfa:users', tf('Konta w SIEMDB bez 2FA: {n}', ['n' => $no2fa]), 'people',
            t('Przejęcie hasła takiego konta daje dostęp do danych o całej infrastrukturze.'), 3, 4, [], t('NIS2 art. 21 ust. 2 lit. j – uwierzytelnianie wieloskładnikowe'));
    }
    if (!$out) {
        return [];
    }
    $keys = array_keys($out);
    $holders = implode(',', array_fill(0, count($keys), '?'));
    $stmt = $pdo->prepare("SELECT source_key FROM risks WHERE source_key IN ({$holders}) UNION SELECT source_key FROM risk_dismissed WHERE source_key IN ({$holders})");
    $stmt->execute([...$keys, ...$keys]);
    foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $known) {
        unset($out[$known]);
    }
    uasort($out, fn ($a, $b) => $b['probability'] * $b['impact'] <=> $a['probability'] * $a['impact']);
    return $out;
}

function risk_from_proposal(string $key): int
{
    $proposal = risk_proposals()[$key] ?? null;
    if (!$proposal) {
        throw new RuntimeException(t('Tej propozycji już nie ma (została dodana, odrzucona albo problem zniknął).'));
    }
    $pdo = db();
    $source = explode(':', $key)[0];
    $pdo->prepare("INSERT INTO risks (title, category, threat, probability, impact, owner_user_id, status, source, source_key, review_date) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)")
        ->execute([$proposal['title'], $proposal['category'], $proposal['threat'] . "\n\n" . $proposal['basis'], $proposal['probability'], $proposal['impact'], (int) (current_user()['id'] ?? 0) ?: null, $source, $key, date('Y-m-d', strtotime('+30 days'))]);
    $id = (int) $pdo->lastInsertId();
    $insert = $pdo->prepare('INSERT IGNORE INTO risk_links (risk_id, entity_type, entity_id) VALUES (?, ?, ?)');
    foreach ($proposal['elements'] as $element) {
        [$type, $elementId] = explode(':', $element);
        $insert->execute([$id, $type, (int) $elementId]);
    }
    log_event('data', 'risk_add', 'Dodano ryzyko #' . $id . ' z propozycji ' . $key);
    return $id;
}

function risk_dismiss(string $key, string $note): void
{
    $note = trim($note);
    if ($note === '') {
        throw new RuntimeException(t('Wpisz, dlaczego ta propozycja nie dotyczy – to zostaje jako dowód dla audytora.'));
    }
    db()->prepare('INSERT INTO risk_dismissed (source_key, note, dismissed_by, dismissed_at) VALUES (?, ?, ?, NOW()) ON DUPLICATE KEY UPDATE note = VALUES(note), dismissed_by = VALUES(dismissed_by), dismissed_at = NOW()')
        ->execute([mb_substr($key, 0, 190), mb_substr($note, 0, 1000), (string) (current_user()['name'] ?? '')]);
    log_event('data', 'risk_dismiss', 'Odrzucono propozycję ryzyka ' . $key);
}

/* ====================== Przypomnienia o przeglądzie ====================== */

/** Ryzyka z zaległym przeglądem (dla bieżącego użytkownika). */
function risks_review_due(): array
{
    return risks_visible("status <> 'closed' AND review_date IS NOT NULL AND review_date <= CURDATE()");
}

/** Raz na datę przeglądu: powiadomienie ze Zgodności + e-mail / SMS do właściciela ryzyka. */
function risks_notify(): int
{
    $pdo = db();
    $nid = compliance_settings()['notification_id'];
    $notification = $nid ? (notifications_all(true)[$nid] ?? null) : null;
    $sent = 0;
    foreach ($pdo->query("SELECT * FROM risks WHERE status <> 'closed' AND review_date IS NOT NULL AND review_date <= CURDATE() AND (review_notified_for IS NULL OR review_notified_for <> review_date)")->fetchAll() as $risk) {
        if ($notification && $notification['active']) {
            if (!schedule_open($notification['schedule_id'] !== null ? (int) $notification['schedule_id'] : null)) {
                continue;
            }
            $n = $notification;
            if (in_array($n['channel'], ['email', 'sms'], true) && $risk['owner_user_id']) {
                $n['user_ids'] = implode(',', array_unique(array_merge(array_filter(array_map('intval', explode(',', (string) $n['user_ids']))), [(int) $risk['owner_user_id']])));
            }
            $values = [
                'element' => (string) $risk['title'], 'type' => t('Ryzyko'), 'param' => t('Przegląd ryzyka'), 'value' => (string) $risk['review_date'],
                'condition' => t('termin przeglądu ryzyka minął'), 'reference' => (string) ($risk['probability'] * $risk['impact']), 'state' => t('ALARM'),
                'time' => date('Y-m-d H:i'), 'ip' => '', 'link' => portal_url() !== '' ? portal_url() . '/index.php?page=entity&type=risks&action=edit&id=' . (int) $risk['id'] : '',
            ];
            $sent += count(i18n_with((string) $n['lang'], fn () => notification_queue($n, $values, 'risk')));
        }
        $pdo->prepare('UPDATE risks SET review_notified_for = review_date WHERE id = ?')->execute([(int) $risk['id']]);
    }
    return $sent;
}

/* ====================== Macierz 5×5 ====================== */

function render_risk_matrix(array $risks, bool $residual = false): string
{
    $cells = [];
    foreach ($risks as $risk) {
        $p = (int) ($residual ? $risk['residual_probability'] : $risk['probability']);
        $i = (int) ($residual ? $risk['residual_impact'] : $risk['impact']);
        if ($p >= 1 && $i >= 1) {
            $cells[$p][$i][] = $risk;
        }
    }
    $html = '<div class="table-responsive"><table class="table table-bordered risk-matrix mb-1"><thead><tr><th class="small text-muted">' . te('Prawdopodobieństwo ↓ / skutek →') . '</th>';
    foreach (risk_impact_labels() as $label) {
        $html .= '<th class="small text-center">' . e($label) . '</th>';
    }
    $html .= '</tr></thead><tbody>';
    foreach (array_reverse(risk_probability_labels(), true) as $p => $label) {
        $html .= '<tr><th class="small">' . e($label) . '</th>';
        foreach (array_keys(risk_impact_labels()) as $i) {
            $level = risk_level($p * $i);
            $items = $cells[$p][$i] ?? [];
            $html .= '<td class="risk-cell risk-' . $level . '"><span class="risk-count">' . ($items ? count($items) : '') . '</span>';
            foreach (array_slice($items, 0, 4) as $risk) {
                $html .= '<a class="d-block small text-truncate" href="' . e(entity_url('risks', (int) $risk['id'])) . '" title="' . e((string) $risk['title']) . '">' . e((string) $risk['title']) . '</a>';
            }
            if (count($items) > 4) {
                $html .= '<span class="small">+' . (count($items) - 4) . '</span>';
            }
            $html .= '</td>';
        }
        $html .= '</tr>';
    }
    return $html . '</tbody></table></div>';
}
