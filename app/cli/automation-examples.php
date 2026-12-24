<?php
declare(strict_types=1);

/*
 * Przykładowe automatyzacje (n8n) na koncie administratorów:
 *  1. Incydent bezpieczeństwa (ważność od wysokiej) → tablica połączeń na routerze MikroTik (skrypt RCE) → e-mail.
 *  2. Codzienny raport podatności (PDF w załączniku) → e-mail.
 * Zakłada też brakujący skrypt RCE i powiadomienie e-mail. Istniejących automatyzacji o tych nazwach nie rusza.
 *
 * Użycie (w kontenerze portalu):
 *   php app/cli/automation-examples.php --email=adres@firma.pl [--router=ID] [--hour=7] [--min-level=high] [--no-activate]
 *   --no-activate: zakłada wyłączone (do przejrzenia w edytorze przed włączeniem)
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

try {
    $account = automation_owner_ensure();
    $cookie = automation_owner_cookie();
    automation_credential_ensure($account, $cookie);
    $account = automation_account(0);
} catch (Throwable $e) {
    fwrite(STDERR, 'Automatyzacja (n8n) nie odpowiada: ' . $e->getMessage() . "\n");
    exit(1);
}
$credential = ['siemdbApi' => ['id' => (string) $account['credential_id'], 'name' => 'SIEMDB']];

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

$uuid = fn () => vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex(random_bytes(16)), 4));
$siemdb = fn (string $name, array $position, array $parameters, array $extra = []) => [
    'id' => $uuid(), 'name' => $name, 'type' => 'CUSTOM.siemdb', 'typeVersion' => 1, 'position' => $position, 'parameters' => $parameters, 'credentials' => $credential,
] + $extra;
$t = "\$('SIEMDB Trigger').item.json";
$routerName = (string) $router['name'];

$workflows = [
    [
        'name' => 'Przykład: włamanie → tablica połączeń na routerze → e-mail',
        'nodes' => [
            ['id' => $uuid(), 'name' => 'SIEMDB Trigger', 'type' => 'CUSTOM.siemdbTrigger', 'typeVersion' => 1, 'position' => [0, 0], 'webhookId' => $uuid(),
                'parameters' => ['events' => ['incident.created'], 'min_level' => $minLevel], 'credentials' => $credential],
            $siemdb('Tablica połączeń na routerze', [260, 0], ['resource' => 'rce', 'operation' => 'run', 'script_id' => (string) $scriptId,
                'element_type' => 'network_devices', 'element_id' => (int) $router['id'], 'wait' => true, 'wait_minutes' => 5], ['onError' => 'continueRegularOutput']),
            $siemdb('E-mail: ktoś się włamuje', [520, 0], ['resource' => 'notify', 'operation' => 'send', 'notification_id' => (string) $notifyId,
                'subject' => "=SIEMDB: ktoś się włamuje - {{ {$t}.title }}",
                'body' => "=Wykryto incydent bezpieczeństwa - ktoś może próbować się włamać.\n\n"
                    . "Incydent: {{ {$t}.title }}\nWażność: {{ {$t}.level }}\n"
                    . "Element: {{ {$t}.element || {$t}.host_name || '-' }}\nAdres źródłowy: {{ {$t}.source_ip || '-' }}\n"
                    . "Wykryto: {{ {$t}.first_seen || {$t}.time }}\nSzczegóły: {{ {$t}.link || '-' }}\n\n"
                    . "Tablica połączeń na routerze {$routerName} (wynik skryptu: {{ \$json.status || 'błąd' }}):\n"
                    . "{{ String(\$json.output || \$json.message || \$json.error || 'brak wyniku').slice(0, 15000) }}"]),
        ],
        'connections' => [
            'SIEMDB Trigger' => ['main' => [[['node' => 'Tablica połączeń na routerze', 'type' => 'main', 'index' => 0]]]],
            'Tablica połączeń na routerze' => ['main' => [[['node' => 'E-mail: ktoś się włamuje', 'type' => 'main', 'index' => 0]]]],
        ],
    ],
    [
        'name' => 'Przykład: codzienny raport podatności (PDF) → e-mail',
        'nodes' => [
            ['id' => $uuid(), 'name' => 'Codziennie', 'type' => 'n8n-nodes-base.scheduleTrigger', 'typeVersion' => 1.2, 'position' => [0, 0],
                'parameters' => ['rule' => ['interval' => [['triggerAtHour' => $hour]]]]],
            $siemdb('Raport podatności (PDF)', [260, 0], ['resource' => 'vulnerability', 'operation' => 'report', 'report_title' => 'Raport podatności', 'report_status' => '']),
            $siemdb('E-mail z raportem', [520, 0], ['resource' => 'notify', 'operation' => 'send', 'notification_id' => (string) $notifyId,
                'subject' => "=SIEMDB: raport podatności {{ \$now.toFormat('yyyy-MM-dd') }} - alert: {{ \$json.alert }}, ostrzeżenie: {{ \$json.warning }}",
                'body' => "={{ \$json.text }}\n\nPełny raport jest w załączniku (PDF).", 'attachments' => 'data']),
        ],
        'connections' => [
            'Codziennie' => ['main' => [[['node' => 'Raport podatności (PDF)', 'type' => 'main', 'index' => 0]]]],
            'Raport podatności (PDF)' => ['main' => [[['node' => 'E-mail z raportem', 'type' => 'main', 'index' => 0]]]],
        ],
    ],
];

$existing = array_column(automation_workflows($cookie), 'id', 'name');
foreach ($workflows as $wf) {
    if (isset($existing[$wf['name']])) {
        echo "Automatyzacja: jest „{$wf['name']}” - bez zmian\n";
        continue;
    }
    $created = automation_ok(automation_request('POST', '/rest/workflows', $wf + ['settings' => ['executionOrder' => 'v1'], 'active' => false], $cookie), t('zapis automatyzacji'));
    if ($activate) {
        automation_workflow_toggle($cookie, (string) $created['id'], true);
    }
    echo 'Automatyzacja: dodano ' . ($activate ? 'i włączono' : '(wyłączoną)') . " „{$wf['name']}”\n";
}
echo "Router: {$routerName} (#{$router['id']}), e-mail: {$email}, raport codziennie o {$hour}:00, incydenty od ważności: " . ($minLevel ?: 'każdej') . "\n";
