<?php
declare(strict_types=1);

/*
 * Przykładowe automatyzacje na koncie administratorów:
 *  1. Incydent bezpieczeństwa (ważność od wysokiej) → tablica połączeń na routerze MikroTik (skrypt RCE) → e-mail.
 *  2. Codzienny raport podatności (PDF w załączniku) → e-mail.
 *  3. Incydent → dane (szczegóły, podatności urządzenia, logi SIEM) → analiza AI → raport PDF → zadania naprawcze → ping z urządzenia incydentu → e-mail.
 *  4. Jak 3, ale ping z każdego urządzenia powiązanego z incydentem (pętla).
 *  5. Codzienny przegląd incydentów: nowe, podjęte (w toku), stare nierozwiązane, zamknięte → PDF → e-mail.
 *  6. Codzienny postęp zadań naprawczych per incydent → PDF → e-mail.
 * Zakłada brakujące skrypty RCE (tablica połączeń, „Ping 8.8.8.8” dla każdego rodzaju urządzenia), powiadomienie e-mail
 * i projekt na zadania. Istniejących automatyzacji o tych nazwach nie rusza.
 * 3 i 4 (AI, RCE, zadania, e-mail przy każdym incydencie) powstają zawsze wyłączone - do przejrzenia i włączenia w edytorze.
 *
 * Użycie (w kontenerze portalu):
 *   php app/cli/automation-examples.php --email=adres@firma.pl [--router=ID] [--project=ID] [--hour=7] [--min-level=high] [--no-activate]
 *   --no-activate: wszystkie powstają wyłączone
 *   --hour: godzina raportów (0-23), --min-level: ważność incydentu od (medium, high, critical; pusta = każda)
 *   --router: id urządzenia sieciowego dla przykładu 1 (domyślnie pierwszy MikroTik; bez niego przykład 1 jest pomijany)
 *   --project: projekt na zadania naprawcze (domyślnie zakładany „Zadania naprawcze z automatyzacji”)
 */

if (PHP_SAPI !== 'cli') {
    exit(1);
}
define('SYSMON_I18N_CLI', true);
require __DIR__ . '/../bootstrap.php';

$opt = getopt('', ['email:', 'router:', 'project:', 'hour:', 'min-level:', 'no-activate']);
$activate = !isset($opt['no-activate']);
$email = trim((string) ($opt['email'] ?? ''));
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    fwrite(STDERR, "Podaj adres: --email=adres@firma.pl\n");
    exit(2);
}
$hour = max(0, min(23, (int) ($opt['hour'] ?? 7)));
$minLevel = in_array($opt['min-level'] ?? 'high', ['', 'medium', 'high', 'critical'], true) ? (string) ($opt['min-level'] ?? 'high') : 'high';
$pdo = db();

/* ---------- Skrypty RCE ---------- */
$script = function (string $name, string $kind, string $body, string $description) use ($pdo): int {
    $stmt = $pdo->prepare('SELECT id FROM rce_scripts WHERE name = ? AND device_kind = ?');
    $stmt->execute([$name, $kind]);
    $id = (int) $stmt->fetchColumn();
    if ($id) {
        echo "Skrypt RCE: jest „{$name}” (#{$id})\n";
        return $id;
    }
    $pdo->prepare("INSERT INTO rce_scripts (name, description, device_kind, version_pattern, connection, body, enabled, created_by, created_at, updated_by, updated_at) VALUES (?, ?, ?, NULL, 'ssh', ?, 1, 'Automatyzacja', NOW(), 'Automatyzacja', NOW())")
        ->execute([$name, $description, $kind, $body]);
    $id = (int) $pdo->lastInsertId();
    echo "Skrypt RCE: dodano „{$name}” (#{$id})\n";
    return $id;
};
$connScriptId = $script('Tablica połączeń (MikroTik)', 'mikrotik', ":put (\"Liczba polaczen: \" . [/ip firewall connection print count-only])\n/ip firewall connection print without-paging",
    'Liczba i lista bieżących połączeń w zaporze (tylko odczyt). Używany przez przykładową automatyzację.');
$pingBodies = [
    'mikrotik' => '/ping 8.8.8.8 count=4', 'linux' => 'ping -c 4 8.8.8.8', 'proxmox' => 'ping -c 4 8.8.8.8', 'esxi' => 'ping -c 4 8.8.8.8',
    'windows' => 'ping -n 4 8.8.8.8', 'cisco' => 'ping 8.8.8.8 repeat 4', 'fortigate' => "execute ping-options repeat-count 4\nexecute ping 8.8.8.8",
];
$pingIds = [];
foreach ($pingBodies as $kind => $body) {
    $pingIds[] = (string) $script('Ping 8.8.8.8 (' . (RCE_KINDS[$kind] ?? $kind) . ')', $kind, $body, 'Sprawdza dostęp urządzenia do internetu (tylko odczyt). Używany przez przykładowe automatyzacje.');
}

/* ---------- Powiadomienie e-mail ---------- */
$notifyName = 'Automatyzacja: e-mail do ' . $email;
$stmt = $pdo->prepare("SELECT id FROM notifications WHERE name = ? AND channel = 'email'");
$stmt->execute([$notifyName]);
$notifyId = (int) $stmt->fetchColumn();
if (!$notifyId) {
    $notifyId = notification_save(0, ['name' => $notifyName, 'channel' => 'email', 'recipients' => $email, 'subject' => 'SIEMDB: automatyzacja', 'body' => '[value]', 'active' => 1]);
    echo "Powiadomienie: dodano „{$notifyName}” (#{$notifyId})\n";
} else {
    $pdo->prepare('UPDATE notifications SET active = 1 WHERE id = ?')->execute([$notifyId]);
    echo "Powiadomienie: jest „{$notifyName}” (#{$notifyId}, włączone)\n";
}
if (mail_config()['host'] === '') {
    echo "UWAGA: poczta nie jest skonfigurowana (Ustawienia → E-mail i SMS) - wiadomości poczekają w kolejce i nie wyjdą.\n";
}

/* ---------- Projekt na zadania naprawcze ---------- */
$projectId = (int) ($opt['project'] ?? 0);
if ($projectId) {
    $stmt = $pdo->prepare('SELECT id FROM projects WHERE id = ?');
    $stmt->execute([$projectId]);
    if (!$stmt->fetchColumn()) {
        fwrite(STDERR, "Nie ma projektu o id {$projectId}.\n");
        exit(2);
    }
} else {
    $projectName = 'Zadania naprawcze z automatyzacji';
    $stmt = $pdo->prepare('SELECT id FROM projects WHERE name = ?');
    $stmt->execute([$projectName]);
    $projectId = (int) $stmt->fetchColumn();
    if (!$projectId) {
        $pdo->prepare("INSERT INTO projects (name, description, status) VALUES (?, ?, 'active')")
            ->execute([$projectName, 'Zadania zakładane przez automatyzacje po incydentach bezpieczeństwa (plan naprawczy incydentu).']);
        $projectId = (int) $pdo->lastInsertId();
        echo "Projekt: dodano „{$projectName}” (#{$projectId})\n";
    } else {
        echo "Projekt: jest „{$projectName}” (#{$projectId})\n";
    }
}

/* ---------- Budowa schematu ---------- */
// $nodes: klucz => [typ, nazwa, ustawienia, kolumna, wiersz]; $edges: [z, wyjście, do]. Układ z góry na dół jak w edytorze.
$graph = function (array $nodes, array $edges): array {
    $ids = array_flip(array_keys($nodes));
    $data = [];
    foreach ($nodes as $key => [$type, $label, $cfg, $col, $row]) {
        $id = $ids[$key] + 1;
        $data[$id] = ['id' => $id, 'name' => $type, 'data' => ['_label' => $label] + $cfg, 'pos_x' => 80 + $col * 290, 'pos_y' => 40 + $row * 150, 'outputs' => []];
    }
    foreach ($edges as [$from, $port, $to]) {
        $data[$ids[$from] + 1]['outputs']['output_' . $port]['connections'][] = ['node' => (string) ($ids[$to] + 1), 'output' => 'input_1'];
    }
    return ['drawflow' => ['Home' => ['data' => $data]]];
};
$chain = function (array $blocks) use ($graph): array {
    $nodes = [];
    $edges = [];
    foreach ($blocks as $i => [$type, $label, $cfg]) {
        $nodes['n' . $i] = [$type, $label, $cfg, 0, $i];
        if ($i > 0) {
            $edges[] = ['n' . ($i - 1), 1, 'n' . $i];
        }
    }
    return $graph($nodes, $edges);
};
$time = sprintf('%02d:00', $hour);
$time2 = sprintf('%02d:30', $hour);
$notify = ['notification_id' => (string) $notifyId];
$trigger = ['trigger.incident', 'Incydent bezpieczeństwa', ['events' => ['created'], 'min_level' => $minLevel, 'match' => ''], 0, 0];
$aiFields = "summary: krótki opis incydentu i jego prawdopodobnej przyczyny (3-5 zdań)\n"
    . "risk: ocena ryzyka: niskie | średnie | wysokie | krytyczne\n"
    . "tasks: lista 3-6 zadań naprawczych, każde jako obiekt {title: krótki tytuł, description: co dokładnie zrobić, days: ile dni na wykonanie}\n"
    . "report: raport dla zespołu bezpieczeństwa w Markdown: przebieg, dotknięte urządzenia, podatności, zalecenia";
$aiPrompt = 'Jesteś analitykiem bezpieczeństwa. Na podstawie danych incydentu, podatności urządzeń i logów SIEM oceń, co się stało, '
    . 'jakie jest ryzyko i zaproponuj konkretne zadania naprawcze (aktualizacje, zmiany konfiguracji, blokady, weryfikacja kont). Pisz po polsku.';
$pingRce = ['script_mode' => 'kind', 'scripts_allowed' => $pingIds, 'wait' => 3, 'on_error' => 'continue'];
$logs = ['data.siemdb', 'Logi SIEM adresów incydentu', ['operation' => 'siem.logs', 'query' => '"{{ trigger.source_ip }}" OR "{{ trigger.host_ip }}"', 'minutes' => 60, 'limit' => 30, 'on_error' => 'continue']];
$taskCfg = fn (string $ai) => ['project_id' => (string) $projectId, 'mode' => 'list', 'items' => '{{ ' . $ai . '.data.tasks }}', 'title' => '{{ item.title }}',
    'description' => "{{ item.description }}\n\nIncydent #{{ trigger.id }}: {{ trigger.title }}\n{{ trigger.link }}", 'due_days' => '{{ item.days | default:3 }}',
    'incident_id' => '{{ trigger.id }}', 'on_error' => 'continue'];
$pdfCfg = fn (string $ai) => ['name' => 'incydent-{{ trigger.id }}-{{ today }}', 'format' => 'pdf', 'title' => 'Incydent #{{ trigger.id }}: {{ trigger.title }}',
    'content' => '{{ ' . $ai . ".data.report | default:'AI nie zwróciło raportu.' }}\n\nOcena ryzyka: {{ " . $ai . ".data.risk | default:'-' }}"];

$flows = [];

/* 1. Włamanie → tablica połączeń na routerze → e-mail (wymaga routera MikroTik). */
$routerId = (int) ($opt['router'] ?? 0);
$stmt = $routerId
    ? $pdo->prepare('SELECT id, name, vendor FROM network_devices WHERE id = ?')
    : $pdo->prepare("SELECT id, name, vendor FROM network_devices WHERE vendor LIKE '%mikrotik%' ORDER BY (type = 'router') DESC, id LIMIT 1");
$stmt->execute($routerId ? [$routerId] : []);
$router = $stmt->fetch(PDO::FETCH_ASSOC);
if ($router) {
    $routerName = (string) $router['name'];
    $flows[] = ['name' => 'Przykład: włamanie → tablica połączeń na routerze → e-mail', 'active' => $activate, 'graph' => $chain([
        ['trigger.incident', 'Incydent bezpieczeństwa', ['events' => ['created'], 'min_level' => $minLevel, 'match' => '']],
        ['act.rce', 'Tablica połączeń na routerze', ['element_type' => 'network_devices', 'element_id' => (string) $router['id'], 'script_mode' => 'fixed',
            'script_id' => (string) $connScriptId, 'wait' => 5, 'on_error' => 'continue']],
        ['act.notify', 'E-mail: ktoś się włamuje', $notify + [
            'subject' => 'SIEMDB: ktoś się włamuje - {{ trigger.title }}',
            'body' => "Wykryto incydent bezpieczeństwa - ktoś może próbować się włamać.\n\n"
                . "Incydent: {{ trigger.title }}\nWażność: {{ trigger.level }}\n"
                . "Element: {{ trigger.element | default:'-' }} {{ trigger.host_name }}\nAdres źródłowy: {{ trigger.source_ip | default:'-' }}\n"
                . "Wykryto: {{ trigger.first_seen }}\nSzczegóły: {{ trigger.link | default:'-' }}\n\n"
                . "Tablica połączeń na routerze {$routerName} (wynik skryptu: {{ prev.status | default:'błąd' }}):\n"
                . "{{ prev.message }} {{ prev.error }}\n{{ prev.output | default:'brak wyniku' | slice:0:15000 }}"]],
    ])];
} else {
    echo "Przykład 1 pominięty: nie ma routera MikroTik w ewidencji (albo urządzenia o podanym --router).\n";
}

/* 2. Codzienny raport podatności. */
$flows[] = ['name' => 'Przykład: codzienny raport podatności (PDF) → e-mail', 'active' => $activate, 'graph' => $chain([
    ['trigger.schedule', 'Codziennie', ['mode' => 'daily', 'time' => $time]],
    ['data.report', 'Raport podatności (PDF)', ['title' => 'Raport podatności', 'status' => '']],
    ['act.notify', 'E-mail z raportem', $notify + [
        'subject' => 'SIEMDB: raport podatności {{ today }} - alert: {{ prev.alert }}, ostrzeżenie: {{ prev.warning }}',
        'body' => "{{ prev.text }}\n\nPełny raport jest w załączniku (PDF).", 'attachments' => '{{ prev.file }}']],
])];

/* 3. Incydent → analiza → AI → raport → zadania → ping z urządzenia incydentu → e-mail. */
$mailBody3 = "Incydent: {{ trigger.title }} (#{{ trigger.id }})\nWażność: {{ trigger.level }}, ryzyko wg AI: {{ steps.6.data.risk | default:'-' }}\n"
    . "Urządzenie: {{ trigger.element | default:'-' }}\nSzczegóły: {{ trigger.link | default:'-' }}\n\n"
    . "Podsumowanie AI:\n{{ steps.6.data.summary | default:'brak analizy' }}\n\n"
    . "Podatności urządzenia: {{ steps.3.total | default:0 }}\nLogi SIEM z ostatniej godziny dla adresów incydentu: {{ steps.4.total | default:0 }}\n"
    . "Dodane zadania naprawcze: {{ steps.8.count | default:0 }} (plan naprawczy w karcie incydentu)\n\n"
    . "Ping 8.8.8.8 z urządzenia incydentu: {{ steps.10.status | default:'nie wykonano' }} {{ steps.10.error }}\n{{ steps.10.output | slice:0:3000 }}\n\n"
    . 'Pełny raport jest w załączniku (PDF).';
$flows[] = ['name' => 'Przykład: incydent → analiza AI → raport → zadania → RCE na urządzeniu', 'active' => false, 'graph' => $graph([
    'trig' => $trigger,
    'get' => ['data.siemdb', 'Szczegóły incydentu', ['operation' => 'incident.get', 'id' => '{{ trigger.id }}'], 0, 1],
    'vuln' => ['data.siemdb', 'Podatności urządzenia', ['operation' => 'vulnerability.list', 'elements' => '{{ trigger.entity_type }}:{{ trigger.entity_id }}', 'limit' => 30, 'on_error' => 'continue'], 0, 2],
    'logs' => [...$logs, 0, 3],
    'ana' => ['act.analyze', 'Analiza AI w karcie incydentu', ['id' => '{{ trigger.id }}', 'on_error' => 'continue'], 0, 4],
    'ai' => ['ai.run', 'AI: ocena i zadania naprawcze', ['prompt' => $aiPrompt, 'data' => '{{ steps }}', 'format' => 'json', 'fields' => $aiFields, 'on_error' => 'continue'], 0, 5],
    'pdf' => ['data.file', 'Raport PDF', $pdfCfg('steps.6'), 0, 6],
    'task' => ['act.task', 'Zadania naprawcze', $taskCfg('steps.6'), 0, 7],
    'if' => ['flow.if', 'Incydent ma urządzenie?', ['mode' => 'all', 'conditions' => [['left' => '{{ trigger.entity_id }}', 'op' => 'not_empty', 'right' => '']]], 0, 8],
    'rce' => ['act.rce', 'Ping 8.8.8.8 z urządzenia', ['element_type' => '_ref', 'element_ref' => '{{ trigger.entity_type }}:{{ trigger.entity_id }}'] + $pingRce, 0, 9],
    'mail' => ['act.notify', 'E-mail z raportem', $notify + ['subject' => "SIEMDB: incydent #{{ trigger.id }} - {{ trigger.title }} (ryzyko: {{ steps.6.data.risk | default:'-' }})",
        'body' => $mailBody3, 'attachments' => '{{ steps.7.file }}'], 1, 10],
], [['trig', 1, 'get'], ['get', 1, 'vuln'], ['vuln', 1, 'logs'], ['logs', 1, 'ana'], ['ana', 1, 'ai'], ['ai', 1, 'pdf'], ['pdf', 1, 'task'], ['task', 1, 'if'],
    ['if', 1, 'rce'], ['if', 2, 'mail'], ['rce', 1, 'mail']])];

/* 4. Jak 3, ale ping z każdego urządzenia wymienionego w incydencie. */
$mailBody4 = "Incydent: {{ trigger.title }} (#{{ trigger.id }})\nWażność: {{ trigger.level }}, ryzyko wg AI: {{ steps.5.data.risk | default:'-' }}\n"
    . "Szczegóły: {{ trigger.link | default:'-' }}\n\nPodsumowanie AI:\n{{ steps.5.data.summary | default:'brak analizy' }}\n\n"
    . "Powiązane urządzenia ({{ steps.2.count }}): {{ steps.2.items | pluck:name | join:', ' }}\n"
    . "Podatności na tych urządzeniach: {{ steps.3.total | default:0 }}\n"
    . "Dodane zadania naprawcze: {{ steps.7.count | default:0 }} (plan naprawczy w karcie incydentu)\n\n"
    . "Ping 8.8.8.8 z każdego urządzenia:{{ vars.wyniki | default:' brak urządzeń obsługujących RCE' }}\n\n"
    . 'Pełny raport jest w załączniku (PDF).';
$flows[] = ['name' => 'Przykład: incydent → AI → raport → zadania → RCE na powiązanych urządzeniach', 'active' => false, 'graph' => $graph([
    'trig' => $trigger,
    'dev' => ['data.siemdb', 'Urządzenia z incydentu', ['operation' => 'incident.devices', 'id' => '{{ trigger.id }}', 'rce_only' => true], 0, 1],
    'vuln' => ['data.siemdb', 'Podatności tych urządzeń', ['operation' => 'vulnerability.list', 'elements' => '{{ steps.2.items }}', 'limit' => 50, 'on_error' => 'continue'], 0, 2],
    'logs' => [...$logs, 0, 3],
    'ai' => ['ai.run', 'AI: ocena i zadania naprawcze', ['prompt' => $aiPrompt, 'data' => '{{ steps }}', 'format' => 'json', 'fields' => $aiFields, 'on_error' => 'continue'], 0, 4],
    'pdf' => ['data.file', 'Raport PDF', $pdfCfg('steps.5'), 0, 5],
    'task' => ['act.task', 'Zadania naprawcze', $taskCfg('steps.5'), 0, 6],
    'loop' => ['flow.loop', 'Dla każdego urządzenia', ['mode' => 'each', 'items' => '{{ steps.2.items }}', 'max' => 50], 0, 7],
    'rce' => ['act.rce', 'Ping 8.8.8.8 z urządzenia', ['element_type' => '_ref', 'element_ref' => '{{ loop.item.ref }}'] + $pingRce, 0, 8],
    'set' => ['data.set', 'Dopisz wynik', ['vars' => [['name' => 'wyniki', 'value' => "{{ vars.wyniki }}\n\n{{ loop.item.name }} ({{ loop.item.ip | default:'-' }}): {{ prev.status | default:'błąd' }} {{ prev.error }}\n{{ prev.output | slice:0:1500 }}"]]], 0, 9],
    'mail' => ['act.notify', 'E-mail z raportem', $notify + ['subject' => 'SIEMDB: incydent #{{ trigger.id }} - {{ trigger.title }} (urządzeń: {{ steps.2.count }})',
        'body' => $mailBody4, 'attachments' => '{{ steps.6.file }}'], 1, 8],
], [['trig', 1, 'dev'], ['dev', 1, 'vuln'], ['vuln', 1, 'logs'], ['logs', 1, 'ai'], ['ai', 1, 'pdf'], ['pdf', 1, 'task'], ['task', 1, 'loop'],
    ['loop', 1, 'rce'], ['rce', 1, 'set'], ['set', 1, 'loop'], ['loop', 2, 'mail']])];

/* 5. Codzienny przegląd incydentów. */
$flows[] = ['name' => 'Przykład: codzienny przegląd incydentów (nowe, podjęte, stare) → e-mail', 'active' => $activate, 'graph' => $chain([
    ['trigger.schedule', 'Codziennie', ['mode' => 'daily', 'time' => $time]],
    ['data.siemdb', 'Przegląd incydentów', ['operation' => 'incident.digest', 'hours' => 24, 'min_level' => '']],
    ['data.file', 'Raport PDF', ['name' => 'incydenty-{{ today }}', 'format' => 'pdf', 'title' => 'Incydenty bezpieczeństwa {{ today }}', 'content' => '{{ prev.text }}']],
    ['act.notify', 'E-mail z przeglądem', $notify + [
        'subject' => 'SIEMDB: incydenty {{ today }} - nowe: {{ steps.2.count_new }}, w toku: {{ steps.2.count_in_progress }}, stare nierozwiązane: {{ steps.2.count_old_open }}',
        'body' => "{{ steps.2.text }}\n\nRaport jest też w załączniku (PDF).", 'attachments' => '{{ prev.file }}']],
])];

/* 6. Codzienny postęp zadań per incydent. */
$flows[] = ['name' => 'Przykład: codzienny postęp zadań naprawczych per incydent → e-mail', 'active' => $activate, 'graph' => $chain([
    ['trigger.schedule', 'Codziennie', ['mode' => 'daily', 'time' => $time2]],
    ['data.siemdb', 'Postęp zadań per incydent', ['operation' => 'incident.progress', 'min_level' => '', 'only_with_tasks' => false]],
    ['data.file', 'Raport PDF', ['name' => 'postep-zadan-{{ today }}', 'format' => 'pdf', 'title' => 'Postęp zadań naprawczych {{ today }}', 'content' => '{{ prev.text }}']],
    ['act.notify', 'E-mail z postępem', $notify + [
        'subject' => 'SIEMDB: postęp zadań {{ today }} - incydentów: {{ steps.2.count }}, zadań po terminie: {{ steps.2.overdue }}, bez zadań: {{ steps.2.without_tasks }}',
        'body' => "{{ steps.2.text }}\n\nRaport jest też w załączniku (PDF).", 'attachments' => '{{ prev.file }}']],
])];

$existing = array_column(flow_list(), 'id', 'name');
foreach ($flows as $f) {
    if (isset($existing[$f['name']])) {
        echo "Automatyzacja: jest „{$f['name']}” (#{$existing[$f['name']]}) - bez zmian\n";
        continue;
    }
    $id = flow_save(null, $f['name'], $f['active'], $f['graph']);
    echo 'Automatyzacja: dodano ' . ($f['active'] ? 'i włączono' : '(wyłączoną)') . " „{$f['name']}” (#{$id})\n";
}
echo "Raporty codziennie o {$time} i {$time2}, incydenty od ważności: " . ($minLevel ?: 'każdej') . ", zadania w projekcie #{$projectId}\n";
