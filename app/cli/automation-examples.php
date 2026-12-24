<?php
declare(strict_types=1);

/*
 * Przykładowe automatyzacje na koncie administratorów:
 *  1. Incydent bezpieczeństwa (ważność od wysokiej) → tablica połączeń na routerze MikroTik (skrypt RCE) → e-mail.
 *  2. Codzienny raport podatności (PDF w załączniku) → e-mail.
 * Zakłada też brakujący skrypt RCE i powiadomienie e-mail. Istniejących automatyzacji o tych nazwach nie rusza.
 *
 * Użycie (w kontenerze portalu):
 *   php app/cli/automation-examples.php --email=adres@firma.pl [--router=ID] [--hour=7] [--min-level=high] [--no-activate]
 *   --no-activate: zakłada wyłączone (do przejrzenia w edytorze przed włączeniem)
 *   --hour: godzina raportu (0-23), --min-level: ważność incydentu od (medium, high, critical; pusta = każda)
 *   --router: id urządzenia sieciowego (domyślnie pierwszy MikroTik w ewidencji)
 */

if (PHP_SAPI !== 'cli') {
    exit(1);
}
define('SYSMON_I18N_CLI', true);
require __DIR__ . '/../bootstrap.php';

$opt = getopt('', ['email:', 'router:', 'hour:', 'min-level:', 'no-activate']);
$activate = !isset($opt['no-activate']);
$email = trim((string) ($opt['email'] ?? ''));
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    fwrite(STDERR, "Podaj adres: --email=adres@firma.pl\n");
    exit(2);
}
$hour = max(0, min(23, (int) ($opt['hour'] ?? 7)));
$minLevel = in_array($opt['min-level'] ?? 'high', ['', 'medium', 'high', 'critical'], true) ? (string) ($opt['min-level'] ?? 'high') : 'high';
$pdo = db();

$routerId = (int) ($opt['router'] ?? 0);
$stmt = $routerId
    ? $pdo->prepare('SELECT id, name, vendor FROM network_devices WHERE id = ?')
    : $pdo->prepare("SELECT id, name, vendor FROM network_devices WHERE vendor LIKE '%mikrotik%' ORDER BY (type = 'router') DESC, id LIMIT 1");
$stmt->execute($routerId ? [$routerId] : []);
$router = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$router) {
    fwrite(STDERR, "Nie ma routera MikroTik w ewidencji (albo urządzenia o podanym --router).\n");
    exit(2);
}

// Skrypt RCE: tablica połączeń (tylko odczyt).
$scriptName = 'Tablica połączeń (MikroTik)';
$stmt = $pdo->prepare("SELECT id FROM rce_scripts WHERE name = ? AND device_kind = 'mikrotik'");
$stmt->execute([$scriptName]);
$scriptId = (int) $stmt->fetchColumn();
if (!$scriptId) {
    $body = ":put (\"Liczba polaczen: \" . [/ip firewall connection print count-only])\n/ip firewall connection print without-paging";
    $pdo->prepare("INSERT INTO rce_scripts (name, description, device_kind, version_pattern, connection, body, enabled, created_by, created_at, updated_by, updated_at) VALUES (?, ?, 'mikrotik', NULL, 'ssh', ?, 1, 'Automatyzacja', NOW(), 'Automatyzacja', NOW())")
        ->execute([$scriptName, 'Liczba i lista bieżących połączeń w zaporze (tylko odczyt). Używany przez przykładową automatyzację.', $body]);
    $scriptId = (int) $pdo->lastInsertId();
    echo "Skrypt RCE: dodano „{$scriptName}” (#{$scriptId})\n";
} else {
    echo "Skrypt RCE: jest „{$scriptName}” (#{$scriptId})\n";
}

// Powiadomienie e-mail (odbiorca z parametru).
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

$routerName = (string) $router['name'];
// Schemat jak z edytora: bloki w jednym rzędzie, strzałki od wyjścia 1 do wejścia następnego.
$chain = function (array $blocks): array {
    $data = [];
    foreach ($blocks as $i => [$type, $label, $cfg]) {
        $id = $i + 1;
        $data[$id] = ['id' => $id, 'name' => $type, 'data' => ['_label' => $label] + $cfg, 'pos_x' => 60 + $i * 300, 'pos_y' => 120,
            'outputs' => ['output_1' => ['connections' => isset($blocks[$i + 1]) ? [['node' => (string) ($id + 1), 'output' => 'input_1']] : []]]];
    }
    return ['drawflow' => ['Home' => ['data' => $data]]];
};

$flows = [
    [
        'name' => 'Przykład: włamanie → tablica połączeń na routerze → e-mail',
        'graph' => $chain([
            ['trigger.incident', 'Incydent bezpieczeństwa', ['events' => ['created'], 'min_level' => $minLevel, 'match' => '']],
            ['act.rce', 'Tablica połączeń na routerze', ['element_type' => 'network_devices', 'element_id' => (string) $router['id'], 'script_mode' => 'fixed',
                'script_id' => (string) $scriptId, 'wait' => 5, 'on_error' => 'continue']],
            ['act.notify', 'E-mail: ktoś się włamuje', ['notification_id' => (string) $notifyId,
                'subject' => 'SIEMDB: ktoś się włamuje - {{ trigger.title }}',
                'body' => "Wykryto incydent bezpieczeństwa - ktoś może próbować się włamać.\n\n"
                    . "Incydent: {{ trigger.title }}\nWażność: {{ trigger.level }}\n"
                    . "Element: {{ trigger.element | default:'-' }} {{ trigger.host_name }}\nAdres źródłowy: {{ trigger.source_ip | default:'-' }}\n"
                    . "Wykryto: {{ trigger.first_seen }}\nSzczegóły: {{ trigger.link | default:'-' }}\n\n"
                    . "Tablica połączeń na routerze {$routerName} (wynik skryptu: {{ prev.status | default:'błąd' }}):\n"
                    . "{{ prev.message }} {{ prev.error }}\n{{ prev.output | default:'brak wyniku' | slice:0:15000 }}"]],
        ]),
    ],
    [
        'name' => 'Przykład: codzienny raport podatności (PDF) → e-mail',
        'graph' => $chain([
            ['trigger.schedule', 'Codziennie', ['mode' => 'daily', 'time' => sprintf('%02d:00', $hour)]],
            ['data.report', 'Raport podatności (PDF)', ['title' => 'Raport podatności', 'status' => '']],
            ['act.notify', 'E-mail z raportem', ['notification_id' => (string) $notifyId,
                'subject' => 'SIEMDB: raport podatności {{ today }} - alert: {{ prev.alert }}, ostrzeżenie: {{ prev.warning }}',
                'body' => "{{ prev.text }}\n\nPełny raport jest w załączniku (PDF).", 'attachments' => '{{ prev.file }}']],
        ]),
    ],
];

$existing = array_column(flow_list(), 'id', 'name');
foreach ($flows as $f) {
    if (isset($existing[$f['name']])) {
        echo "Automatyzacja: jest „{$f['name']}” (#{$existing[$f['name']]}) - bez zmian\n";
        continue;
    }
    $id = flow_save(null, $f['name'], $activate, $f['graph']);
    echo 'Automatyzacja: dodano ' . ($activate ? 'i włączono' : '(wyłączoną)') . " „{$f['name']}” (#{$id})\n";
}
echo "Router: {$routerName} (#{$router['id']}), raport codziennie o {$hour}:00, incydenty od ważności: " . ($minLevel ?: 'każdej') . "\n";
