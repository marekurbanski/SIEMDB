<?php

/**
 * Plan naprawczy: z szablonu (dobranego do rodzaju incydentu, źródła ryzyka albo punktu przeglądu) powstaje szkic –
 * kroki z czasem trwania, zależnościami i proponowaną osobą (z powiązań: prowadzący incydent / właściciel ryzyka,
 * właściciel usługi, osoba utrzymująca urządzenie, kontakt u dostawcy). Gdy nikogo nie da się dobrać, pole zostaje puste.
 * Szkic można zmienić w tabeli i na wykresie Gantta, opcjonalnie poprosić AI o propozycję (tylko z kluczem API i na kliknięcie),
 * a po akceptacji powstają zwykłe zadania w projekcie (osoby, zależności, daty).
 */

function migrate_remediation(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS remediation_templates (
        template_key VARCHAR(40) NOT NULL PRIMARY KEY,
        name VARCHAR(190) NOT NULL,
        steps TEXT NOT NULL,
        updated_by VARCHAR(190) NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS remediation_plans (
        id INT AUTO_INCREMENT PRIMARY KEY,
        kind VARCHAR(10) NOT NULL,
        ref_key VARCHAR(60) NOT NULL,
        template_key VARCHAR(40) NULL,
        project_id INT NOT NULL,
        ai_used TINYINT(1) NOT NULL DEFAULT 0,
        created_by VARCHAR(190) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        KEY idx_remediation_plans_ref (kind, ref_key)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS remediation_plan_tasks (
        plan_id INT NOT NULL,
        task_id INT NOT NULL,
        PRIMARY KEY (plan_id, task_id),
        KEY idx_remediation_plan_tasks_task (task_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS remediation_ai (
        id INT AUTO_INCREMENT PRIMARY KEY,
        kind VARCHAR(10) NOT NULL,
        ref_key VARCHAR(60) NOT NULL,
        status VARCHAR(10) NOT NULL DEFAULT 'queued',
        request_text MEDIUMTEXT NULL,
        result_json MEDIUMTEXT NULL,
        error TEXT NULL,
        model VARCHAR(60) NULL,
        cost_usd DECIMAL(10,4) NULL,
        requested_by VARCHAR(190) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        finished_at DATETIME NULL,
        KEY idx_remediation_ai_ref (kind, ref_key, id)
    ) {$charset}");
}

/* ====================== Role i szablony ====================== */

function remediation_roles(): array
{
    return [
        'handler' => t('prowadzący (incydent: prowadzący, ryzyko: właściciel)'),
        'service_owner' => t('właściciel usługi'),
        'maintainer' => t('osoba utrzymująca urządzenie'),
        'supplier' => t('kontakt u dostawcy'),
        'none' => t('do wskazania'),
    ];
}

/** Wbudowane szablony: [klucz => [nazwa, [[tytuł, opis, dni, [po krokach], rola], ...]]]. */
function remediation_builtin_templates(): array
{
    return [
        'malware' => [t('Złośliwe oprogramowanie / ransomware'), [
            [t('Odizolowanie zainfekowanych systemów od sieci'), t('Odłącz od sieci, nie wyłączaj zasilania, jeśli potrzebna jest analiza pamięci.'), 1, [], 'maintainer'],
            [t('Zabezpieczenie dowodów'), t('Logi, obrazy dysków, próbki plików – przed czyszczeniem.'), 1, [1], 'handler'],
            [t('Analiza: wektor wejścia, zasięg, wskaźniki naruszenia (IoC)'), '', 2, [2], 'handler'],
            [t('Ocena, czy dane wyciekły'), t('Przy danych osobowych: zgłoszenie do UODO w 72 h (RODO art. 33).'), 1, [3], 'handler'],
            [t('Usunięcie złośliwego oprogramowania albo reinstalacja systemów'), '', 2, [3], 'maintainer'],
            [t('Odtworzenie danych z kopii i sprawdzenie ich integralności'), '', 2, [5], 'maintainer'],
            [t('Zmiana haseł i kluczy na dotkniętych systemach'), '', 1, [5], 'maintainer'],
            [t('Usunięcie podatności, przez którą weszło oprogramowanie'), '', 3, [3], 'maintainer'],
            [t('Wzmożone monitorowanie wskaźników naruszenia'), t('Reguły SIEM na znalezione IoC przez co najmniej 30 dni.'), 30, [6], 'handler'],
            [t('Przegląd poincydentalny i wnioski'), t('Uzupełnij przyczynę i wnioski w incydencie.'), 1, [6, 7, 8], 'handler'],
        ]],
        'access' => [t('Nieuprawniony dostęp / przejęcie konta'), [
            [t('Zablokowanie kont i sesji, reset haseł i 2FA'), '', 1, [], 'maintainer'],
            [t('Przegląd logów logowania i działań konta'), '', 2, [1], 'handler'],
            [t('Ustalenie, jak doszło do przejęcia'), t('Phishing, wyciek hasła, słabe hasło, podatność.'), 2, [2], 'handler'],
            [t('Cofnięcie zmian wprowadzonych przez atakującego'), '', 2, [3], 'maintainer'],
            [t('Włączenie 2FA i ograniczenie uprawnień'), '', 3, [3], 'maintainer'],
            [t('Przypomnienie użytkownikom zasad bezpieczeństwa'), '', 5, [3], 'handler'],
            [t('Przegląd poincydentalny i wnioski'), '', 1, [4, 5], 'handler'],
        ]],
        'data_leak' => [t('Wyciek lub utrata danych'), [
            [t('Zatrzymanie wycieku'), '', 1, [], 'maintainer'],
            [t('Ustalenie zakresu danych i osób, których dotyczy'), '', 2, [1], 'handler'],
            [t('Ocena obowiązku zgłoszenia do UODO (72 h) i zawiadomienia osób'), t('RODO art. 33 i 34.'), 1, [2], 'handler'],
            [t('Usunięcie przyczyny'), '', 3, [2], 'maintainer'],
            [t('Zawiadomienie osób, jeśli jest wymagane'), '', 2, [3], 'handler'],
            [t('Przegląd poincydentalny i wnioski'), '', 1, [4, 5], 'handler'],
        ]],
        'config' => [t('Nieautoryzowana zmiana konfiguracji'), [
            [t('Porównanie konfiguracji z poprzednią wersją'), t('Historia konfiguracji urządzenia w SIEMDB.'), 1, [], 'maintainer'],
            [t('Przywrócenie zatwierdzonej konfiguracji'), '', 1, [1], 'maintainer'],
            [t('Ustalenie, kto i skąd wprowadził zmianę'), '', 2, [1], 'handler'],
            [t('Zmiana haseł i ograniczenie dostępu do zarządzania'), '', 1, [3], 'maintainer'],
            [t('Wprowadzenie zatwierdzania zmian'), '', 5, [3], 'handler'],
            [t('Przegląd poincydentalny i wnioski'), '', 1, [2, 4, 5], 'handler'],
        ]],
        'outage' => [t('Awaria lub niedostępność'), [
            [t('Przywrócenie działania (obejście, zapas)'), '', 1, [], 'maintainer'],
            [t('Diagnoza przyczyny'), '', 2, [1], 'maintainer'],
            [t('Naprawa lub wymiana'), '', 5, [2], 'supplier'],
            [t('Sprawdzenie, czy dotrzymano RTO / RPO usługi'), '', 1, [1], 'service_owner'],
            [t('Działania zapobiegawcze (monitorowanie, nadmiarowość)'), '', 10, [3], 'maintainer'],
            [t('Przegląd poincydentalny i wnioski'), '', 1, [4, 5], 'handler'],
        ]],
        'supplier' => [t('Incydent u dostawcy'), [
            [t('Kontakt z dostawcą: zakres, przyczyna, czas naprawy'), '', 1, [], 'supplier'],
            [t('Ocena wpływu na nasze usługi'), '', 1, [1], 'service_owner'],
            [t('Działania zastępcze'), '', 2, [2], 'maintainer'],
            [t('Potwierdzenie usunięcia przyczyny u dostawcy'), '', 5, [1], 'supplier'],
            [t('Przegląd umowy i planu wyjścia (DORA art. 28)'), '', 10, [4], 'service_owner'],
            [t('Przegląd poincydentalny i wnioski'), '', 1, [3, 4], 'handler'],
        ]],
        'cve' => [t('Podatność (CVE)'), [
            [t('Ocena, czy podatność dotyczy naszej konfiguracji'), '', 2, [], 'maintainer'],
            [t('Zabezpieczenie tymczasowe'), t('Ograniczenie dostępu, wyłączenie podatnej funkcji.'), 1, [1], 'maintainer'],
            [t('Test aktualizacji'), '', 3, [1], 'maintainer'],
            [t('Aktualizacja w oknie serwisowym'), '', 1, [3], 'maintainer'],
            [t('Ponowny skan i decyzja w module CVE'), '', 1, [4], 'maintainer'],
        ]],
        'eol' => [t('System bez wsparcia producenta'), [
            [t('Spis zależności systemu'), '', 3, [], 'maintainer'],
            [t('Wybór wersji lub następcy i plan migracji'), '', 5, [1], 'service_owner'],
            [t('Zabezpieczenia kompensujące do czasu migracji'), t('Odseparowanie w sieci, ograniczenie dostępu, dodatkowe monitorowanie.'), 2, [1], 'maintainer'],
            [t('Migracja lub aktualizacja'), '', 10, [2], 'maintainer'],
            [t('Wycofanie starego systemu'), '', 2, [4], 'maintainer'],
        ]],
        'netsec' => [t('Niebezpieczne ustawienie sieci'), [
            [t('Potwierdzenie ustawienia i tego, czy jest potrzebne'), '', 1, [], 'maintainer'],
            [t('Zmiana konfiguracji'), '', 1, [1], 'maintainer'],
            [t('Sprawdzenie działania usług'), '', 1, [2], 'maintainer'],
            [t('Ponowny skan albo akceptacja z uzasadnieniem'), '', 1, [3], 'maintainer'],
        ]],
        'mfa' => [t('Konta bez 2FA'), [
            [t('Lista kont bez 2FA'), '', 1, [], 'handler'],
            [t('Włączenie 2FA dla administratorów'), '', 2, [1], 'handler'],
            [t('Włączenie 2FA dla pozostałych kont'), '', 10, [2], 'handler'],
            [t('Wyłączenie nieużywanych kont'), '', 2, [1], 'handler'],
        ]],
        'continuity' => [t('Ciągłość działania i kopie zapasowe'), [
            [t('Ustalenie RTO i RPO z właścicielem usługi'), '', 3, [], 'service_owner'],
            [t('Sprawdzenie kopii: zakres, częstotliwość, kopia poza siedzibą'), '', 3, [1], 'maintainer'],
            [t('Test odtworzenia'), '', 2, [2], 'maintainer'],
            [t('Opisanie procedury odtworzenia'), '', 3, [3], 'maintainer'],
        ]],
        'license' => [t('Koniec licencji lub umowy'), [
            [t('Decyzja: przedłużenie, zmiana albo rezygnacja'), '', 5, [], 'service_owner'],
            [t('Oferta i zamówienie'), '', 10, [1], 'supplier'],
            [t('Wpisanie nowego terminu w Licencjach'), '', 1, [2], 'handler'],
        ]],
        'owner' => [t('Usługa bez właściciela'), [
            [t('Wyznaczenie właściciela usługi'), '', 3, [], 'handler'],
            [t('Uzupełnienie krytyczności, RTO i RPO'), '', 3, [1], 'service_owner'],
        ]],
        'incident_generic' => [t('Incydent – plan ogólny'), [
            [t('Ograniczenie skutków'), '', 1, [], 'maintainer'],
            [t('Analiza przyczyny'), '', 3, [1], 'handler'],
            [t('Usunięcie przyczyny'), '', 5, [2], 'maintainer'],
            [t('Przegląd poincydentalny i wnioski'), '', 1, [3], 'handler'],
        ]],
        'risk_generic' => [t('Ryzyko – plan ogólny'), [
            [t('Analiza ryzyka i wariantów postępowania'), '', 3, [], 'handler'],
            [t('Wdrożenie zabezpieczeń'), '', 10, [1], 'maintainer'],
            [t('Sprawdzenie skuteczności i ponowna ocena ryzyka'), '', 2, [2], 'handler'],
        ]],
        'review_gap' => [t('Luka w przeglądzie zgodności'), [
            [t('Analiza luki i wymagań'), '', 5, [], 'handler'],
            [t('Opracowanie lub aktualizacja procedury albo dokumentu'), '', 10, [1], 'handler'],
            [t('Wdrożenie'), '', 15, [2], 'maintainer'],
            [t('Szkolenie lub zapoznanie osób'), '', 5, [3], 'handler'],
            [t('Ocena skuteczności'), '', 2, [4], 'handler'],
        ]],
    ];
}

/** Szablony do użycia: wbudowane, nadpisane zmianami z bazy. [klucz => ['name', 'steps' => [[title, description, days, after, role]], 'custom' => bool]]. */
function remediation_templates(): array
{
    $out = [];
    foreach (remediation_builtin_templates() as $key => [$name, $steps]) {
        $out[$key] = ['name' => $name, 'steps' => array_map(fn ($s) => ['title' => $s[0], 'description' => $s[1], 'days' => $s[2], 'after' => $s[3], 'role' => $s[4]], $steps), 'custom' => false];
    }
    foreach (db()->query('SELECT * FROM remediation_templates') as $row) {
        $steps = json_decode((string) $row['steps'], true);
        if (isset($out[$row['template_key']]) && is_array($steps) && $steps) {
            $out[$row['template_key']]['steps'] = $steps;
            $out[$row['template_key']]['custom'] = true;
            $out[$row['template_key']]['updated_by'] = $row['updated_by'];
            $out[$row['template_key']]['updated_at'] = $row['updated_at'];
        }
    }
    return $out;
}

/** Który szablon pasuje: rodzaj incydentu, źródło ryzyka albo punkt przeglądu. */
function remediation_template_key(string $kind, array $object): string
{
    if ($kind === 'incident') {
        return [
            'malware' => 'malware', 'ransomware' => 'malware', 'unauthorized_access' => 'access', 'account_compromise' => 'access', 'phishing' => 'access',
            'data_leak' => 'data_leak', 'config_change' => 'config', 'outage' => 'outage', 'physical' => 'outage', 'human_error' => 'outage', 'dos' => 'outage',
            'vulnerability' => 'cve', 'supplier' => 'supplier',
        ][(string) ($object['incident_type'] ?? '')] ?? ((string) ($object['rule_id'] ?? '') === 'netsec-risk' ? 'netsec' : 'incident_generic');
    }
    if ($kind === 'risk') {
        $source = (string) ($object['source'] ?? 'manual');
        if (isset(remediation_builtin_templates()[$source])) {
            return $source;
        }
        return ['availability' => 'continuity', 'supplier' => 'supplier', 'people' => 'mfa'][(string) ($object['category'] ?? '')] ?? 'risk_generic';
    }
    return 'review_gap';
}

/* ====================== Obiekt planu ====================== */

/** Incydent, ryzyko albo punkt przeglądu: ['object', 'title', 'elements' => ["type:id"], 'handler_user' => ?int, 'deadline' => ?ts, 'can_edit' => bool, 'url']. */
function remediation_subject(string $kind, string $ref): ?array
{
    if ($kind === 'incident') {
        $incident = siem_incident((int) $ref);
        if (!$incident || !siem_can_view($incident)) {
            return null;
        }
        $deadline = null;
        foreach (incident_stages($incident) as $stage) {
            if ($stage['stage'] === 'final' && $stage['due'] && incident_stage_state($stage) !== 'sent') {
                $deadline = $stage['due'];
            }
        }
        return ['object' => $incident, 'title' => '#' . (int) $incident['id'] . ' ' . siem_rule_label($incident), 'elements' => incident_elements($incident),
            'handler_user' => $incident['handler_user_id'] ? (int) $incident['handler_user_id'] : null, 'deadline' => $deadline,
            'start' => max(strtotime('today'), strtotime(date('Y-m-d', strtotime(incident_detected_at($incident))))), 'can_edit' => siem_can_edit($incident),
            'url' => 'index.php?page=incidents&id=' . (int) $incident['id'] . '#tab-plan', 'description' => (string) $incident['description'], 'type_label' => incident_types()[$incident['incident_type']] ?? ''];
    }
    if ($kind === 'risk') {
        $stmt = db()->prepare('SELECT * FROM risks WHERE id = ?');
        $stmt->execute([(int) $ref]);
        $risk = $stmt->fetch();
        if (!$risk || !user_can('view', 'risks', (int) $risk['id'])) {
            return null;
        }
        return ['object' => $risk, 'title' => (string) $risk['title'], 'elements' => risk_links_of((int) $risk['id']), 'handler_user' => $risk['owner_user_id'] ? (int) $risk['owner_user_id'] : null,
            'deadline' => null, 'start' => strtotime('today'), 'can_edit' => user_can('edit', 'risks', (int) $risk['id']), 'url' => entity_url('risks', (int) $risk['id'], 'tab-risk-plan'),
            'description' => (string) $risk['threat'], 'type_label' => risk_categories()[$risk['category']] ?? ''];
    }
    if ($kind === 'review' && function_exists('compliance_review_point')) {
        $point = compliance_review_point($ref);
        if (!$point || !user_is_admin_role()) {
            return null;
        }
        return ['object' => $point, 'title' => $point['ref'] . ' ' . $point['title'], 'elements' => [], 'handler_user' => (int) (current_user()['id'] ?? 0) ?: null, 'deadline' => null,
            'start' => strtotime('today'), 'can_edit' => true, 'url' => 'index.php?page=compliance_review#point-' . rawurlencode($ref), 'description' => (string) ($point['note'] ?? ''), 'type_label' => t('Przegląd zgodności')];
    }
    return null;
}

/** Proponowane osoby dla ról: [rola => ["user:1" | "contact:5", ...]] – z powiązań obiektu. */
function remediation_people(array $subject): array
{
    $pdo = db();
    $roles = array_fill_keys(array_keys(remediation_roles()), []);
    if ($subject['handler_user']) {
        $roles['handler'][] = 'user:' . $subject['handler_user'];
    }
    $elements = array_values(array_filter($subject['elements'], fn ($e) => !str_starts_with($e, 'services:') && !str_starts_with($e, 'companies:')));
    foreach (services_for_elements($elements) + array_column(array_map(function ($e) use ($pdo) {
        $stmt = $pdo->prepare('SELECT * FROM services WHERE id = ?');
        $stmt->execute([(int) substr($e, 9)]);
        return $stmt->fetch() ?: ['id' => 0, 'owner_user_id' => null];
    }, array_filter($subject['elements'], fn ($e) => str_starts_with($e, 'services:'))), null, 'id') as $service) {
        if (!empty($service['owner_user_id'])) {
            $roles['service_owner'][] = 'user:' . (int) $service['owner_user_id'];
        }
    }
    $supplierCompanies = [];
    foreach ($elements as $element) {
        [$type, $id] = explode(':', $element);
        if (isset(versions_types()[$type]) && license_column_exists($pdo, $type, 'maintainer_contact_id')) {
            $stmt = $pdo->prepare("SELECT maintainer_contact_id FROM {$type} WHERE id = ?");
            $stmt->execute([(int) $id]);
            if ($contact = (int) $stmt->fetchColumn()) {
                $roles['maintainer'][] = 'contact:' . $contact;
            }
        }
        // Dostawca: firma typu „Dostawca” z licencji przypiętych do elementu.
        $stmt = $pdo->prepare('SELECT l.supplier_company_id FROM license_links ll JOIN licenses l ON l.id = ll.license_id WHERE ll.entity_type = ? AND ll.entity_id = ? AND l.supplier_company_id IS NOT NULL');
        $stmt->execute([$type, (int) $id]);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $companyId) {
            $supplierCompanies[(int) $companyId] = true;
        }
        if ($type === 'licenses') {
            $stmt = $pdo->prepare('SELECT supplier_company_id FROM licenses WHERE id = ?');
            $stmt->execute([(int) $id]);
            if ($companyId = (int) $stmt->fetchColumn()) {
                $supplierCompanies[$companyId] = true;
            }
        }
    }
    if ($supplierCompanies) {
        foreach ($pdo->query('SELECT id FROM contacts WHERE company_id IN (' . implode(',', array_keys($supplierCompanies)) . ') ORDER BY name')->fetchAll(PDO::FETCH_COLUMN) as $contact) {
            $roles['supplier'][] = 'contact:' . (int) $contact;
        }
    }
    // Osoba utrzymująca brakuje: zastępczo prowadzący (żeby krok nie był bez nikogo, jeśli w ogóle ktoś jest).
    return array_map(fn ($list) => array_values(array_unique($list)), $roles);
}

/** Lista osób do wyboru: ["user:1" => "Marek (użytkownik)", "contact:5" => "Jan Kowalski (Firma)"]. */
function remediation_people_options(): array
{
    $out = [];
    foreach (db()->query('SELECT id, name FROM users WHERE active = 1 ORDER BY name') as $user) {
        $out['user:' . (int) $user['id']] = $user['name'] . ' (' . t('użytkownik') . ')';
    }
    foreach (db()->query('SELECT c.id, c.name, co.name AS company FROM contacts c LEFT JOIN companies co ON co.id = c.company_id ORDER BY c.name') as $contact) {
        if (user_can('view', 'contacts', (int) $contact['id'])) {
            $out['contact:' . (int) $contact['id']] = $contact['name'] . ($contact['company'] ? ' (' . $contact['company'] . ')' : '');
        }
    }
    return $out;
}

/** Szkic planu z kroków: osoby wg ról, daty kolejno z uwzględnieniem zależności. */
function remediation_draft(array $subject, array $steps): array
{
    static $cache = [];
    $cacheKey = md5(json_encode($subject['elements']) . '|' . $subject['handler_user']);
    $cache[$cacheKey] ??= [remediation_people($subject), remediation_people_options()];
    [$people, $known] = $cache[$cacheKey];
    $rows = [];
    $ends = [];
    foreach (array_values($steps) as $index => $step) {
        $number = $index + 1;
        $after = array_values(array_filter(array_map('intval', (array) ($step['after'] ?? [])), fn ($n) => $n >= 1 && $n < $number));
        $days = max(1, min(365, (int) ($step['days'] ?? 1)));
        $start = $subject['start'];
        foreach ($after as $parent) {
            $start = max($start, strtotime('+1 day', $ends[$parent]));
        }
        $end = strtotime('+' . ($days - 1) . ' days', $start);
        $ends[$number] = $end;
        $role = isset(remediation_roles()[$step['role'] ?? '']) ? (string) $step['role'] : 'none';
        $candidates = array_values(array_filter($people[$role] ?? [], fn ($p) => isset($known[$p])));
        $rows[] = ['title' => mb_substr((string) ($step['title'] ?? ''), 0, 190), 'description' => (string) ($step['description'] ?? ''), 'days' => $days, 'after' => $after, 'role' => $role,
            'assignee' => $candidates[0] ?? '', 'start' => date('Y-m-d', $start)];
    }
    return $rows;
}

function remediation_plans_of(string $kind, string $ref): array
{
    $stmt = db()->prepare('SELECT * FROM remediation_plans WHERE kind = ? AND ref_key = ? ORDER BY id');
    $stmt->execute([$kind, $ref]);
    return $stmt->fetchAll();
}

function remediation_plan_tasks(string $kind, string $ref): array
{
    $stmt = db()->prepare('SELECT t.* FROM remediation_plans p JOIN remediation_plan_tasks pt ON pt.plan_id = p.id JOIN tasks t ON t.id = pt.task_id WHERE p.kind = ? AND p.ref_key = ? ORDER BY t.start_date, t.sort_order, t.id');
    $stmt->execute([$kind, $ref]);
    return $stmt->fetchAll();
}

/* ====================== Akceptacja ====================== */

/** Tworzy zadania z zaakceptowanego szkicu. Zwraca id planu. */
function remediation_accept(string $kind, string $ref, int $projectId, array $rows, string $templateKey, bool $aiUsed): int
{
    $subject = remediation_subject($kind, $ref);
    if (!$subject || !$subject['can_edit']) {
        throw new RuntimeException(t('Brak uprawnień.'));
    }
    if (!$projectId || !user_can('edit', 'projects', $projectId)) {
        throw new RuntimeException(t('Wybierz projekt, w którym możesz dodawać zadania.'));
    }
    $known = remediation_people_options();
    $clean = [];
    foreach (array_values($rows) as $index => $row) {
        $title = trim((string) ($row['title'] ?? ''));
        if ($title === '') {
            continue;
        }
        $start = strtotime((string) ($row['start'] ?? '')) ?: strtotime('today');
        $days = max(1, min(365, (int) ($row['days'] ?? 1)));
        $assignee = (string) ($row['assignee'] ?? '');
        $clean[$index + 1] = ['title' => mb_substr($title, 0, 190), 'description' => mb_substr(trim((string) ($row['description'] ?? '')), 0, 4000), 'start' => date('Y-m-d', $start),
            'end' => date('Y-m-d', strtotime('+' . ($days - 1) . ' days', $start)), 'after' => array_map('intval', (array) ($row['after'] ?? [])), 'assignee' => isset($known[$assignee]) ? $assignee : ''];
    }
    if (!$clean) {
        throw new RuntimeException(t('Plan nie ma żadnego kroku.'));
    }
    $pdo = db();
    $pdo->beginTransaction();
    try {
        $pdo->prepare('INSERT INTO remediation_plans (kind, ref_key, template_key, project_id, ai_used, created_by) VALUES (?, ?, ?, ?, ?, ?)')
            ->execute([$kind, $ref, $templateKey ?: null, $projectId, $aiUsed ? 1 : 0, (string) (current_user()['name'] ?? '')]);
        $planId = (int) $pdo->lastInsertId();
        $taskIds = [];
        $order = (int) $pdo->query('SELECT COALESCE(MAX(sort_order), 0) FROM tasks WHERE project_id = ' . $projectId)->fetchColumn();
        $prefix = ['incident' => t('Incydent'), 'risk' => t('Ryzyko'), 'review' => t('Zgodność')][$kind] ?? '';
        foreach ($clean as $number => $row) {
            $description = trim($row['description'] . "\n\n" . $prefix . ': ' . $subject['title']);
            $pdo->prepare("INSERT INTO tasks (project_id, title, description, status, priority, start_date, end_date, progress, sort_order) VALUES (?, ?, ?, 'planned', ?, ?, ?, 0, ?)")
                ->execute([$projectId, $row['title'], $description, $kind === 'incident' ? 'high' : 'normal', $row['start'], $row['end'], ++$order]);
            $taskIds[$number] = (int) $pdo->lastInsertId();
            $pdo->prepare('INSERT INTO remediation_plan_tasks (plan_id, task_id) VALUES (?, ?)')->execute([$planId, $taskIds[$number]]);
            if ($row['assignee'] !== '') {
                [$personType, $personId] = explode(':', $row['assignee']);
                $pdo->prepare('INSERT IGNORE INTO task_assignees (task_id, person_type, person_id) VALUES (?, ?, ?)')->execute([$taskIds[$number], $personType, (int) $personId]);
            }
            // Urządzenia, których dotyczy incydent / ryzyko – na zadaniu (tylko typy obsługiwane przez zadania).
            foreach ($subject['elements'] as $element) {
                [$type, $id] = explode(':', $element);
                if (isset(task_device_types()[$type])) {
                    $pdo->prepare('INSERT IGNORE INTO task_links (task_id, entity_type, entity_id) VALUES (?, ?, ?)')->execute([$taskIds[$number], $type, (int) $id]);
                }
            }
        }
        foreach ($clean as $number => $row) {
            foreach ($row['after'] as $parent) {
                if (isset($taskIds[$parent]) && $parent !== $number) {
                    $pdo->prepare('INSERT IGNORE INTO task_dependencies (task_id, parent_id) VALUES (?, ?)')->execute([$taskIds[$number], $taskIds[$parent]]);
                }
            }
        }
        if ($kind === 'incident') {
            $pdo->prepare('UPDATE siem_incidents SET task_id = COALESCE(task_id, ?) WHERE id = ?')->execute([reset($taskIds), (int) $ref]);
        }
        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
    log_event('data', 'remediation_accept', 'Plan naprawczy #' . $planId . ' (' . $kind . ' ' . $ref . '): zadań ' . count($taskIds));
    return $planId;
}

/* ====================== AI ====================== */

function remediation_ai_latest(string $kind, string $ref): ?array
{
    $stmt = db()->prepare('SELECT * FROM remediation_ai WHERE kind = ? AND ref_key = ? ORDER BY id DESC LIMIT 1');
    $stmt->execute([$kind, $ref]);
    return $stmt->fetch() ?: null;
}

/** Opis sprawy dla AI: bez nazwisk (role zamiast osób), adresy IP zamaskowane w workerze. */
function remediation_ai_request(array $subject, array $template, string $lang): string
{
    $elements = array_map(function ($element) {
        [$type, $id] = explode(':', $element);
        return (sysmon_all_types()[$type][1] ?? $type) . ': ' . entity_display_name($type, (int) $id);
    }, $subject['elements']);
    $lines = [
        'Prepare a remediation plan for this ' . ['incident' => 'security incident', 'risk' => 'IT risk', 'review' => 'compliance gap (NIS2 / DORA)'][$subject['kind']] . '.',
        'Write titles and descriptions in ' . ai_language_name($lang) . '. Keep titles under 100 characters; steps must be concrete actions for an IT team of a mid-sized company.',
        'Title: ' . $subject['title'],
        'Type: ' . $subject['type_label'],
        'Description: ' . ai_clip($subject['description'], 3000),
        'Affected assets: ' . ($elements ? implode('; ', $elements) : 'not specified'),
    ];
    if ($subject['deadline']) {
        $lines[] = 'Regulatory final report deadline: ' . date('Y-m-d', $subject['deadline']) . ' – root cause and remediation should be known before it.';
    }
    $lines = array_merge($lines, remediation_ai_baseline($template));
    $lines[] = 'Answer with JSON only: {"steps":[{"title":"","description":"","days":1,"after":[1],"role":"handler"}],"notes":""}. "after" lists earlier step numbers (1-based) that must finish first. Max 15 steps.';
    return implode("\n", $lines);
}

function remediation_ai_queue(string $kind, string $ref): int
{
    if (!ai_configured()) {
        throw new RuntimeException(t('Asystent AI nie jest skonfigurowany.'));
    }
    $subject = remediation_subject($kind, $ref);
    if (!$subject || !$subject['can_edit']) {
        throw new RuntimeException(t('Brak uprawnień.'));
    }
    $latest = remediation_ai_latest($kind, $ref);
    if ($latest && in_array($latest['status'], ['queued', 'running'], true) && strtotime((string) $latest['created_at']) > time() - 600) {
        return (int) $latest['id'];
    }
    $subject['kind'] = $kind;
    $template = remediation_templates()[remediation_template_key($kind, $subject['object'])];
    $pdo = db();
    $pdo->prepare('INSERT INTO remediation_ai (kind, ref_key, status, request_text, model, requested_by) VALUES (?, ?, ?, ?, ?, ?)')
        ->execute([$kind, $ref, 'queued', remediation_ai_request($subject, $template, i18n_lang()), ai_model(), (string) (current_user()['name'] ?? '')]);
    $id = (int) $pdo->lastInsertId();
    ai_spawn('--plan=' . $id);
    log_event('ai', 'remediation', 'Zlecono AI propozycję planu naprawczego #' . $id . ' (' . $kind . ' ' . $ref . ')');
    return $id;
}

/** Kroki z odpowiedzi AI: najwyżej 15, bez pustych tytułów, znane role, zależności tylko od wcześniejszych kroków. */
function remediation_ai_steps(array $list): array
{
    $steps = [];
    foreach (array_slice($list, 0, 15) as $step) {
        if (!is_array($step) || trim((string) ($step['title'] ?? '')) === '') {
            continue;
        }
        $number = count($steps) + 1;
        $steps[] = ['title' => mb_substr(trim((string) $step['title']), 0, 190), 'description' => mb_substr(trim((string) ($step['description'] ?? '')), 0, 2000),
            'days' => max(1, min(365, (int) ($step['days'] ?? 1))), 'after' => array_values(array_filter(array_map('intval', (array) ($step['after'] ?? [])), fn ($n) => $n >= 1 && $n < $number)),
            'role' => isset(remediation_roles()[$step['role'] ?? '']) ? (string) $step['role'] : 'none'];
    }
    return $steps;
}

/** Linie opisu szablonu i ról dla AI (wspólne dla propozycji planu i analizy incydentu). */
function remediation_ai_baseline(array $template): array
{
    $lines = ['Baseline template (improve it, add or remove steps as the facts require):'];
    foreach ($template['steps'] as $i => $s) {
        $lines[] = ($i + 1) . '. ' . $s['title'] . ' (' . $s['days'] . ' d, ' . $s['role'] . ($s['after'] ? ', after ' . implode(',', $s['after']) : '') . ')';
    }
    $lines[] = 'Roles you may use: handler (person leading the case), service_owner, maintainer (administrator of the device), supplier (vendor contact), none.';
    return $lines;
}

/** Worker: zapytanie do API, wynik jako kroki szkicu. */
function remediation_ai_run(int $id): void
{
    $pdo = db();
    $stmt = $pdo->prepare('SELECT * FROM remediation_ai WHERE id = ?');
    $stmt->execute([$id]);
    $job = $stmt->fetch();
    if (!$job || $job['status'] !== 'queued') {
        return;
    }
    $pdo->prepare("UPDATE remediation_ai SET status = 'running' WHERE id = ?")->execute([$id]);
    try {
        $request = (string) $job['request_text'];
        $map = [];
        if (ai_mask_ips()) {
            [$request, $map] = ai_mask_text($request);
        }
        $message = ai_stream([
            'model' => (string) $job['model'],
            'maxTokens' => 16000,
            'system' => [['type' => 'text', 'text' => 'You are an incident response and IT risk consultant helping a mid-sized company meet NIS2 / DORA expectations. Propose practical, ordered remediation steps. Reply with the requested JSON only.']],
            'messages' => [['role' => 'user', 'content' => $request]],
            'thinking' => ['type' => 'adaptive'],
            'outputConfig' => ['effort' => ai_effort()],
            'fallbacks' => 'default',
            'betas' => ['server-side-fallback-2026-07-01'],
        ], ['module' => 'remediation', 'label' => $job['kind'] . ' ' . $job['ref_key'], 'by' => (string) $job['requested_by']]);
        $text = ai_unmask(ai_message_text($message), $map);
        $start = strpos($text, '{');
        $end = strrpos($text, '}');
        $data = $start !== false && $end !== false ? json_decode(substr($text, $start, $end - $start + 1), true) : null;
        if (!is_array($data) || empty($data['steps']) || !is_array($data['steps'])) {
            throw new RuntimeException(t('Odpowiedź AI nie zawiera kroków planu.'));
        }
        $steps = remediation_ai_steps($data['steps']);
        if (!$steps) {
            throw new RuntimeException(t('Odpowiedź AI nie zawiera kroków planu.'));
        }
        [, , , , $cost] = ai_usage($message, (string) $job['model']);
        $pdo->prepare("UPDATE remediation_ai SET status = 'done', result_json = ?, cost_usd = ?, finished_at = NOW() WHERE id = ?")
            ->execute([json_encode(['steps' => $steps, 'notes' => mb_substr((string) ($data['notes'] ?? ''), 0, 2000)], JSON_UNESCAPED_UNICODE), $cost, $id]);
        log_event('ai', 'remediation', sprintf('Propozycja planu AI #%d gotowa, około %s USD', $id, number_format($cost, 2, '.', '')));
    } catch (Throwable $e) {
        $pdo->prepare("UPDATE remediation_ai SET status = 'error', error = ?, finished_at = NOW() WHERE id = ?")->execute([ai_error_text($e), $id]);
        log_event('ai', 'remediation', 'Propozycja planu AI #' . $id . ' nie powiodła się: ' . ai_error_text($e), 'error');
    }
}

/* ====================== Widok ====================== */

/** Panel planu: zaakceptowane plany z postępem + szkic (tabela i Gantt) do zmiany i akceptacji. */
function render_remediation_panel(string $kind, string $ref): string
{
    $subject = remediation_subject($kind, $ref);
    if (!$subject) {
        return '';
    }
    $tasks = remediation_plan_tasks($kind, $ref);
    $html = '';
    if ($tasks) {
        $html .= '<h6><i class="fas fa-tasks mr-1 text-muted"></i>' . te('Zaakceptowany plan – postęp') . '</h6>' . render_tasks_progress($tasks);
        if ($subject['deadline']) {
            $late = array_filter($tasks, fn ($t) => $t['status'] !== 'done' && $t['end_date'] && strtotime((string) $t['end_date']) > $subject['deadline']);
            if ($late) {
                $html .= '<div class="alert alert-warning small mt-2 mb-0">' . tf('Zadania kończące się po terminie sprawozdania końcowego ({date}): {n}.', ['date' => date('Y-m-d', $subject['deadline']), 'n' => count($late)]) . '</div>';
            }
        }
        $html .= '<hr>';
    }
    if (!$subject['can_edit']) {
        return $html !== '' ? $html : '<p class="text-muted mb-0">' . te('Brak planu.') . '</p>';
    }
    $templates = remediation_templates();
    $templateKey = (string) ($_GET['template'] ?? '');
    $templateKey = isset($templates[$templateKey]) ? $templateKey : remediation_template_key($kind, $subject['object']);
    $drafts = [];
    foreach ($templates as $key => $template) {
        $drafts[$key] = remediation_draft($subject, $template['steps']);
    }
    $ai = ai_configured() ? remediation_ai_latest($kind, $ref) : null;
    $aiRows = null;
    if ($ai && $ai['status'] === 'done' && ($result = json_decode((string) $ai['result_json'], true))) {
        $aiRows = remediation_draft($subject, $result['steps']);
    }
    $projects = array_filter(db()->query('SELECT id, name FROM projects ORDER BY name')->fetchAll(), fn ($p) => user_can('edit', 'projects', (int) $p['id']));
    $defaultProject = compliance_settings()['task_project'] ?: setting_int('siem_task_project', 0);
    if ($aiRows && !isset($_GET['template'])) {
        $templateKey = '__ai';
    }
    $config = [
        'kind' => $kind, 'ref' => $ref, 'template' => $templateKey, 'drafts' => $drafts, 'aiRows' => $aiRows, 'aiNotes' => $aiRows ? (string) ($result['notes'] ?? '') : '',
        'aiStatus' => $ai ? $ai['status'] : null, 'aiError' => $ai && $ai['status'] === 'error' ? (string) $ai['error'] : '',
        'deadline' => $subject['deadline'] ? date('Y-m-d', $subject['deadline']) : null,
        'people' => remediation_people_options(), 'roles' => remediation_roles(),
        'i18n' => ['step' => t('Krok'), 'title' => t('Zadanie'), 'description' => t('Opis'), 'person' => t('Osoba'), 'start' => t('Start'), 'days' => t('Dni'), 'after' => t('Po krokach'), 'remove' => t('Usuń krok'),
            'add' => t('Dodaj krok'), 'empty' => t('– wybierz –'), 'late' => t('kończy się po terminie sprawozdania końcowego'), 'deadline' => t('termin sprawozdania końcowego'), 'ai' => t('Propozycja AI')],
    ];
    $templateOptions = '';
    foreach ($templates as $key => $template) {
        $templateOptions .= '<option value="' . e($key) . '"' . ($key === $templateKey ? ' selected' : '') . '>' . e($template['name']) . '</option>';
    }
    $projectOptions = '<option value="">' . te('wybierz') . '</option>';
    foreach ($projects as $project) {
        $projectOptions .= '<option value="' . (int) $project['id'] . '"' . ((int) $project['id'] === $defaultProject ? ' selected' : '') . '>' . e((string) $project['name']) . '</option>';
    }
    $html .= '<div class="remediation" data-config="' . e(json_encode($config, JSON_UNESCAPED_UNICODE)) . '">'
        . '<div class="d-flex flex-wrap align-items-center mb-2">'
        . '<h6 class="mb-0 mr-3"><i class="fas fa-route mr-1 text-muted"></i>' . ($tasks ? te('Kolejny plan (szkic)') : te('Proponowany plan naprawczy (szkic)')) . '</h6>'
        . '<label class="small mb-0 mr-1" for="rem-template-' . e($kind . $ref) . '">' . te('Szablon') . '</label>'
        . '<select class="form-control form-control-sm w-auto mr-2 js-rem-template" id="rem-template-' . e($kind . $ref) . '">' . $templateOptions . '</select>';
    $html .= ai_button('<button type="button" class="btn btn-sm btn-outline-info js-rem-ai"><i class="fas fa-robot mr-1"></i>' . te('Zaproponuj z AI') . '</button>')
        . '<span class="small text-muted ml-2 js-rem-ai-state"></span>';
    $html .= '</div><p class="small text-muted mb-2">' . te('Osoby dobrano z powiązań (prowadzący, właściciel usługi, osoba utrzymująca urządzenie, kontakt u dostawcy). Puste pole = nie ma kogo zaproponować, wybierz sam. Przesuwaj paski na wykresie albo zmieniaj daty w tabeli.') . '</p>'
        . render_gantt_draft($subject['deadline'] ? date('Y-m-d', $subject['deadline']) : null, t('termin sprawozdania końcowego'))
        . '<div class="table-responsive"><table class="table table-sm rem-table mb-2"><thead></thead><tbody></tbody></table></div>'
        . '<form method="post" action="index.php?page=remediation" class="form-inline js-rem-accept">'
        . '<input type="hidden" name="csrf" value="' . e(sysmon_csrf()) . '"><input type="hidden" name="action" value="accept"><input type="hidden" name="kind" value="' . e($kind) . '"><input type="hidden" name="ref" value="' . e($ref) . '">'
        . '<input type="hidden" name="template" value="' . e($templateKey === '__ai' ? '' : $templateKey) . '"><input type="hidden" name="ai_used" value="' . ($templateKey === '__ai' ? '1' : '0') . '"><input type="hidden" name="rows" value="">'
        . '<button type="button" class="btn btn-sm btn-default mr-2 js-rem-add"><i class="fas fa-plus mr-1"></i>' . te('Dodaj krok') . '</button>'
        . '<label class="small mr-1" for="rem-project-' . e($kind . $ref) . '">' . te('Zadania w projekcie') . '</label><select class="form-control form-control-sm mr-2" id="rem-project-' . e($kind . $ref) . '" name="project_id" required>' . $projectOptions . '</select>'
        . '<button class="btn btn-sm btn-success"><i class="fas fa-check mr-1"></i>' . te('Zaakceptuj plan i utwórz zadania') . '</button></form></div>'
        . '<script src="assets/remediation.js?v=7" defer></script>';
    return $html;
}
