<?php

/**
 * Akcje zasilania (reboot / shutdown / power on) na wirtualizatorach, maszynach VM i urządzeniach sieciowych,
 * wykonywane zapisanym dostępem skanującym, z potwierdzeniem, kontrolą uprawnień i dziennikiem.
 *
 * Kontrakt z resztą aplikacji:
 *  - migrate_power(PDO $pdo): void
 *  - render_power_buttons(string $type, int $id): string - przyciski dostępnych akcji (pusty tekst, gdy brak akcji/uprawnień)
 *  - strona: app/pages/power.php (index.php?page=power) - wykonanie akcji (POST) i dziennik akcji (GET)
 *
 * BEZPIECZEŃSTWO: prawdziwe wykonanie jest domyślnie WYŁĄCZONE. Dopóki kontener aplikacji nie ma zmiennej
 * SYSMON_POWER_ENABLED=1, każda akcja działa w trybie próbnym: nic nie jest wysyłane do urządzenia,
 * a wynik i dziennik pokazują dokładnie polecenie / wywołanie API, które zostałoby wykonane.
 */

const POWER_RATE_LIMIT_SECONDS = 60;

function migrate_power(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS action_log (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NULL,
        user_name VARCHAR(190) NULL,
        action VARCHAR(40) NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        entity_label VARCHAR(190) NULL,
        scan_target_id INT NULL,
        command_summary TEXT NULL,
        status ENUM('ok', 'error', 'dry_run', 'denied') NOT NULL,
        message TEXT NULL,
        ip VARCHAR(60) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_action_log_entity (entity_type, entity_id, created_at),
        INDEX idx_action_log_time (created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/** Prawdziwe wykonanie akcji włącza dopiero SYSMON_POWER_ENABLED=1 w środowisku kontenera aplikacji. */
function power_enabled(): bool
{
    return in_array(strtolower((string) getenv('SYSMON_POWER_ENABLED')), ['1', 'true', 'yes', 'on'], true);
}

function power_entity_types(): array
{
    return [
        'virtual_machines' => ['name', t('Maszyna VM')],
        'hypervisors' => ['name', t('Wirtualizator')],
        'physical_servers' => ['hostname', t('Serwer fizyczny')],
        'network_devices' => ['name', t('Urządzenie sieciowe')],
    ];
}

function power_action_catalog(): array
{
    return [
        'power_on' => ['label' => t('Włącz'), 'icon' => 'fas fa-play', 'class' => 'btn-outline-success', 'need_name' => false, 'forced' => false],
        'shutdown' => ['label' => t('Wyłącz'), 'icon' => 'fas fa-power-off', 'class' => 'btn-outline-danger', 'need_name' => true, 'forced' => false],
        'reboot' => ['label' => t('Restart'), 'icon' => 'fas fa-redo', 'class' => 'btn-outline-danger', 'need_name' => true, 'forced' => false],
        'power_off' => ['label' => t('Wymuś wyłączenie'), 'icon' => 'fas fa-plug', 'class' => 'btn-danger', 'need_name' => true, 'forced' => true],
        'reset' => ['label' => t('Wymuś reset'), 'icon' => 'fas fa-bolt', 'class' => 'btn-danger', 'need_name' => true, 'forced' => true],
    ];
}

function power_action_label(string $action): string
{
    return power_action_catalog()[$action]['label'] ?? $action;
}

/* ====================== Element i jego dostępy ====================== */

function power_targets(string $linkedType, int $linkedId): array
{
    if ($linkedId <= 0) {
        return [];
    }
    $stmt = db()->prepare('SELECT * FROM scan_targets WHERE linked_type = ? AND linked_id = ? AND enabled = 1 ORDER BY id');
    $stmt->execute([$linkedType, $linkedId]);
    return $stmt->fetchAll();
}

function power_target_label(array $target): string
{
    return strtoupper((string) $target['connection_type']) . ' ' . ($target['username'] !== '' ? $target['username'] . '@' : '') . $target['host'] . ':' . (int) $target['port'] . ' („' . $target['name'] . '”)';
}

function power_short_host(?string $hostname): string
{
    $hostname = trim((string) $hostname);
    return $hostname === '' ? '' : explode('.', $hostname)[0];
}

/**
 * Element z kontekstem potrzebnym do akcji: prawdziwa nazwa (do wpisania przy potwierdzeniu), stan zasilania,
 * identyfikator na wirtualizatorze i powiązane dostępy skanujące.
 */
function power_element(string $type, int $id): ?array
{
    $types = power_entity_types();
    if (!isset($types[$type]) || $id <= 0) {
        return null;
    }
    $pdo = db();
    $el = ['type' => $type, 'id' => $id, 'kind_label' => $types[$type][1], 'state' => null, 'hv_targets' => [], 'direct_targets' => []];

    if ($type === 'virtual_machines') {
        $stmt = $pdo->prepare('SELECT vm.*, h.type AS hv_type, h.name AS hv_name, h.hostname AS hv_hostname FROM virtual_machines vm LEFT JOIN hypervisors h ON h.id = vm.hypervisor_id WHERE vm.id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            return null;
        }
        $stats = json_decode((string) ($row['stats_json'] ?? ''), true) ?: [];
        $state = strtolower((string) $row['power_state']);
        // Uwaga: "+=" nie nadpisuje istniejącego klucza, więc stan ustawiamy osobno.
        $el['state'] = in_array($state, ['poweredon', 'running'], true) ? 'on' : (in_array($state, ['poweredoff', 'stopped'], true) ? 'off' : (in_array($state, ['suspended', 'paused'], true) ? 'suspended' : null));
        $el += [
            'name' => (string) $row['name'],
            'hv_id' => (int) $row['hypervisor_id'],
            'hv_name' => (string) $row['hv_name'],
            'hv_node' => power_short_host($row['hv_hostname'] ?: $row['hv_name']),
            'hv_vm_id' => (string) ($stats['hypervisor_vm_id'] ?? ''),
            'hv_path' => (string) $row['hypervisor_path'],
            'tools' => (string) ($row['tools_status'] ?? ''),
        ];
        $el['hv_targets'] = power_targets('hypervisors', (int) $row['hypervisor_id']);
        $el['direct_targets'] = power_targets('virtual_machines', $id);
    } elseif ($type === 'hypervisors') {
        $stmt = $pdo->prepare('SELECT * FROM hypervisors WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            return null;
        }
        $el += ['name' => (string) $row['name'], 'hv_node' => power_short_host($row['hostname'] ?: $row['name']), 'vm_running' => $row['vm_running']];
        $el['hv_targets'] = power_targets('hypervisors', $id);
    } elseif ($type === 'physical_servers') {
        $stmt = $pdo->prepare('SELECT * FROM physical_servers WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            return null;
        }
        $el += ['name' => (string) $row['hostname'], 'hv_node' => ''];
        $el['direct_targets'] = power_targets('physical_servers', $id);
        $hv = $pdo->prepare('SELECT id, name, hostname, vm_running FROM hypervisors WHERE physical_server_id = ? ORDER BY id');
        $hv->execute([$id]);
        foreach ($hv->fetchAll() as $h) {
            $targets = power_targets('hypervisors', (int) $h['id']);
            if ($targets && !$el['hv_targets']) {
                $el['hv_targets'] = $targets;
                $el['hv_node'] = power_short_host($h['hostname'] ?: $h['name']);
                $el['hv_name'] = (string) $h['name'];
                $el['vm_running'] = $h['vm_running'];
            }
        }
    } else {
        $stmt = $pdo->prepare('SELECT * FROM network_devices WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            return null;
        }
        $el += ['name' => (string) $row['name']];
        $el['direct_targets'] = power_targets('network_devices', $id);
    }

    $alias = function_exists('entity_alias') ? entity_alias($type, $id) : null;
    $el['display'] = ($alias !== null && $alias !== '' && $alias !== $el['name']) ? $alias . ' (' . $el['name'] . ')' : $el['name'];
    return $el;
}

/* ====================== Plany akcji (deklaratywne - łatwe do sprawdzenia bez wykonywania) ====================== */

function power_sudo_wrap(string $command): string
{
    // root wykonuje wprost, zwykły użytkownik przez sudo bez hasła (sudo -n zwróci błąd zamiast pytać).
    return 'S=""; [ "$(id -u)" = "0" ] || S="sudo -n"; ' . str_replace('{S}', '$S', $command);
}

function power_reason(): string
{
    $user = current_user();
    $who = preg_replace('/[^A-Za-z0-9@._ -]/', '', (string) ($user['email'] ?? 'cli'));
    return 'SIEMDB - zlecil ' . ($who !== '' ? $who : 'uzytkownik');
}

/**
 * Plan akcji na VM przez wirtualizator. Zwraca null, gdy ten dostęp nie obsługuje akcji.
 * Każdy plan najpierw sprawdza, czy identyfikator na wirtualizatorze nadal wskazuje VM o oczekiwanej nazwie.
 */
function power_plan_vm_via_hypervisor(array $el, array $target, string $action): ?array
{
    $device = (string) $target['device_type'];
    $conn = (string) $target['connection_type'];

    if ($device === 'esxi' && $conn === 'ssh') {
        $vmid = $el['hv_vm_id'] ?? '';
        if (!ctype_digit((string) $vmid)) {
            return null;
        }
        $op = ['power_on' => 'power.on', 'shutdown' => 'power.shutdown', 'reboot' => 'power.reboot', 'power_off' => 'power.off', 'reset' => 'power.reset'][$action] ?? null;
        if (!$op) {
            return null;
        }
        return [
            'steps' => [
                ['type' => 'ssh', 'command' => 'vim-cmd vmsvc/get.summary ' . $vmid, 'verify' => 'vim_name', 'expect' => $el['name'], 'readonly' => true],
                ['type' => 'ssh', 'command' => 'vim-cmd vmsvc/' . $op . ' ' . $vmid, 'fail_pattern' => '/fault|failed|error/i'],
            ],
            'summary' => 'vim-cmd vmsvc/' . $op . ' ' . $vmid . ' (po sprawdzeniu, że VM nr ' . $vmid . ' to „' . $el['name'] . '”)',
        ];
    }

    if ($device === 'proxmox' && preg_match('#^(qemu|lxc)/(\d+)$#', (string) ($el['hv_path'] ?? ''), $m)) {
        [$kind, $vmid] = [$m[1], $m[2]];
        $node = (string) ($el['hv_node'] ?? '');
        $op = ['power_on' => 'start', 'shutdown' => 'shutdown', 'reboot' => 'reboot', 'power_off' => 'stop', 'reset' => 'reset'][$action] ?? null;
        if (!$op || ($kind === 'lxc' && $op === 'reset')) {
            return null;
        }
        if ($conn === 'api') {
            if ($node === '' || !preg_match('/^[A-Za-z0-9\-]+$/', $node)) {
                return null;
            }
            $base = '/api2/json/nodes/' . $node . '/' . $kind . '/' . $vmid;
            return [
                'steps' => [
                    ['type' => 'pve', 'method' => 'GET', 'path' => $base . '/status/current', 'verify' => 'pve_name', 'expect' => $el['name'], 'readonly' => true],
                    ['type' => 'pve', 'method' => 'POST', 'path' => $base . '/status/' . $op, 'form' => []],
                ],
                'summary' => 'POST ' . $base . '/status/' . $op . ' (po sprawdzeniu nazwy „' . $el['name'] . '”)',
            ];
        }
        if ($conn === 'ssh') {
            $tool = $kind === 'lxc' ? 'pct' : 'qm';
            $nameKey = $kind === 'lxc' ? 'hostname' : 'name';
            return [
                'steps' => [
                    ['type' => 'ssh', 'command' => power_sudo_wrap('{S} ' . $tool . ' config ' . $vmid), 'verify' => 'kv_name', 'key' => $nameKey, 'expect' => $el['name'], 'readonly' => true],
                    ['type' => 'ssh', 'command' => power_sudo_wrap('{S} ' . $tool . ' ' . $op . ' ' . $vmid)],
                ],
                'summary' => $tool . ' ' . $op . ' ' . $vmid . ' (po sprawdzeniu nazwy „' . $el['name'] . '”)',
            ];
        }
    }
    return null;
}

/** Plan restartu / wyłączenia systemu, do którego logujemy się bezpośrednio (Linux, Windows, ESXi, Proxmox, MikroTik, FortiGate). */
function power_plan_host(array $el, array $target, string $action): ?array
{
    if (!in_array($action, ['reboot', 'shutdown'], true)) {
        return null;
    }
    $device = (string) $target['device_type'];
    $conn = (string) $target['connection_type'];
    $reboot = $action === 'reboot';

    if ($device === 'linux' && $conn === 'ssh') {
        $inner = $reboot ? 'systemctl reboot || shutdown -r now' : 'systemctl poweroff || shutdown -h now';
        // Opóźnienie 2 s w tle, żeby sesja SSH zdążyła się zakończyć z czytelnym wynikiem.
        return [
            'steps' => [['type' => 'ssh', 'command' => power_sudo_wrap('{S} true && {S} sh -c \'nohup sh -c "sleep 2; ' . $inner . '" >/dev/null 2>&1 &\'')]],
            'summary' => ($reboot ? 'systemctl reboot' : 'systemctl poweroff') . ' (przez sudo -n, gdy konto nie jest rootem)',
        ];
    }
    if ($device === 'windows' && $conn === 'ssh') {
        $cmd = 'shutdown ' . ($reboot ? '/r' : '/s') . ' /t 5 /c "SIEMDB"';
        return ['steps' => [['type' => 'ssh', 'command' => $cmd]], 'summary' => $cmd];
    }
    if ($device === 'esxi' && $conn === 'ssh') {
        // Celowo bez wymuszania: esxcli odmówi, jeśli host nie jest w trybie maintenance.
        $cmd = 'esxcli system shutdown ' . ($reboot ? 'reboot' : 'poweroff') . ' --reason "' . power_reason() . '"';
        return ['steps' => [['type' => 'ssh', 'command' => $cmd, 'fail_pattern' => '/maintenance|error|fault/i']], 'summary' => $cmd];
    }
    if ($device === 'proxmox') {
        $node = (string) ($el['hv_node'] ?? '');
        if ($conn === 'api') {
            if ($node === '' || !preg_match('/^[A-Za-z0-9\-]+$/', $node)) {
                return null;
            }
            $path = '/api2/json/nodes/' . $node . '/status';
            return [
                'steps' => [['type' => 'pve', 'method' => 'POST', 'path' => $path, 'form' => ['command' => $reboot ? 'reboot' : 'shutdown']]],
                'summary' => 'POST ' . $path . ' command=' . ($reboot ? 'reboot' : 'shutdown'),
            ];
        }
        if ($conn === 'ssh') {
            $inner = $reboot ? 'systemctl reboot' : 'systemctl poweroff';
            return [
                'steps' => [['type' => 'ssh', 'command' => power_sudo_wrap('{S} true && {S} sh -c \'nohup sh -c "sleep 2; ' . $inner . '" >/dev/null 2>&1 &\'')]],
                'summary' => $inner . ' na węźle Proxmox',
            ];
        }
    }
    if ($device === 'mikrotik') {
        $what = $reboot ? 'reboot' : 'shutdown';
        if ($conn === 'ssh') {
            // :execute uruchamia polecenie jako skrypt, więc RouterOS nie pyta o potwierdzenie [y/N].
            $cmd = ':execute "/system ' . $what . '"';
            return ['steps' => [['type' => 'ssh', 'command' => $cmd, 'drop_ok' => true]], 'summary' => $cmd];
        }
        if ($conn === 'api') {
            return [
                'steps' => [['type' => 'http', 'method' => 'POST', 'path' => '/rest/system/' . $what, 'body' => '{}', 'auth' => 'basic', 'drop_ok' => true]],
                'summary' => 'POST /rest/system/' . $what,
            ];
        }
    }
    if ($device === 'fortigate') {
        $what = $reboot ? 'reboot' : 'shutdown';
        if ($conn === 'ssh') {
            // FortiOS pyta "Do you want to continue? (y/n)" - odpowiedź idzie standardowym wejściem.
            return [
                'steps' => [['type' => 'ssh', 'command' => '', 'stdin' => "execute {$what}\ny\n", 'drop_ok' => true]],
                'summary' => 'execute ' . $what . ' (z potwierdzeniem „y”)',
            ];
        }
        if ($conn === 'api') {
            return [
                'steps' => [['type' => 'http', 'method' => 'POST', 'path' => '/api/v2/monitor/system/os/' . $what, 'body' => json_encode(['event_log_message' => power_reason()]), 'auth' => 'bearer', 'drop_ok' => true]],
                'summary' => 'POST /api/v2/monitor/system/os/' . $what,
            ];
        }
    }
    return null;
}

function power_first_plan(array $el, array $targets, string $action, callable $builder): ?array
{
    foreach ($targets as $target) {
        $plan = $builder($el, $target, $action);
        if ($plan) {
            $plan['target'] = $target;
            $plan['transport'] = $plan['steps'][count($plan['steps']) - 1]['type'] === 'ssh' ? 'SSH' : 'API';
            $plan['summary'] = $plan['transport'] . ' ' . ($target['username'] !== '' && $plan['transport'] === 'SSH' ? $target['username'] . '@' : '') . $target['host'] . ':' . (int) $target['port'] . ' → ' . $plan['summary'];
            return $plan;
        }
    }
    return null;
}

/* ====================== Dostępne akcje ====================== */

/**
 * Akcje możliwe na elemencie: [klucz => [label, icon, class, need_name, forced, plan, access, consequence, warning]].
 * 'hints' to wyjaśnienia, czego nie da się zrobić i dlaczego (np. Cisco, włączenie hosta bez IPMI).
 */
function power_actions_for(string $type, int $id): array
{
    $el = power_element($type, $id);
    $out = ['element' => $el, 'actions' => [], 'hints' => []];
    if (!$el) {
        return $out;
    }
    $catalog = power_action_catalog();
    $add = function (string $key, ?array $plan, string $consequence, string $warning = '') use (&$out, $catalog) {
        if ($plan) {
            $out['actions'][$key] = $catalog[$key] + ['key' => $key, 'plan' => $plan, 'access' => power_target_label($plan['target']), 'consequence' => $consequence, 'warning' => $warning];
        }
    };

    if ($type === 'virtual_machines') {
        $state = $el['state'];
        $toolsOff = in_array($el['tools'], ['guestToolsNotRunning', 'guestAgentNotRunning'], true);
        $hv = fn (string $action) => power_first_plan($el, $el['hv_targets'], $action, 'power_plan_vm_via_hypervisor');
        $direct = fn (string $action) => power_first_plan($el, $el['direct_targets'], $action, 'power_plan_host');

        if ($state !== 'on') {
            $add('power_on', $hv('power_on'), t('Maszyna zostanie uruchomiona na wirtualizatorze') . ' ' . ($el['hv_name'] ?? '') . '.');
        }
        if ($state !== 'off' && $state !== 'suspended') {
            foreach (['shutdown' => t('System gościa dostanie polecenie zamknięcia - usługi na tej maszynie przestaną działać.'), 'reboot' => t('System gościa zostanie zrestartowany - usługi na tej maszynie będą przez chwilę niedostępne.')] as $action => $consequence) {
                $viaHv = $hv($action);
                $viaDirect = $direct($action);
                // Bez narzędzi gościa wirtualizator nie zamknie systemu "grzecznie" - wtedy lepszy jest dostęp bezpośredni.
                if ($viaHv && !($toolsOff && $viaDirect)) {
                    $add($action, $viaHv, $consequence, $toolsOff ? t('Narzędzia gościa (VMware Tools / guest agent) nie działają - to polecenie najpewniej się nie powiedzie. Zostaje wymuszone wyłączenie albo dostęp bezpośredni do maszyny.') : t('Wymaga działających narzędzi gościa (VMware Tools / guest agent).'));
                } else {
                    $add($action, $viaDirect, $consequence, t('Polecenie zostanie wykonane wewnątrz systemu (logowanie bezpośrednio na maszynę).'));
                }
            }
        }
        if ($state !== 'off') {
            $add('power_off', $hv('power_off'), t('Maszyna zostanie natychmiast odcięta od zasilania, bez zamykania systemu. Niezapisane dane przepadną, a system plików lub baza danych mogą ulec uszkodzeniu.'), t('Akcja wymuszona - używaj tylko, gdy zwykłe wyłączenie nie działa.'));
        }
        if ($state !== 'off' && $state !== 'suspended') {
            $add('reset', $hv('reset'), t('Twardy reset maszyny (jak przycisk RESET) - bez zamykania systemu. Niezapisane dane przepadną.'), t('Akcja wymuszona - używaj tylko, gdy zwykły restart nie działa.'));
        }
        if (!$out['actions']) {
            $out['hints'][] = (!$el['hv_targets'] && !$el['direct_targets'])
                ? t('Brak dostępu: ani wirtualizator tej maszyny, ani sama maszyna nie są dodane w „Agentach skanujących”.')
                : t('Zapisany dostęp nie obsługuje akcji zasilania dla tej maszyny (obsługiwane: ESXi przez SSH, Proxmox przez API/SSH, Linux i Windows przez SSH). Przeskanuj wirtualizator, jeśli brakuje identyfikatora maszyny.');
        }
    } elseif ($type === 'hypervisors' || $type === 'physical_servers') {
        $hostPlan = fn (string $action) => power_first_plan($el, $el['direct_targets'], $action, 'power_plan_host') ?: power_first_plan($el, $el['hv_targets'], $action, 'power_plan_host');
        $running = isset($el['vm_running']) && $el['vm_running'] !== null ? (int) $el['vm_running'] : null;
        $vmNote = $running ? ' ' . t('Działa na nim teraz {running} maszyn VM - wszystkie staną.', ['running' => $running]) : '';
        foreach (['reboot' => t('Cały host zostanie zrestartowany.'), 'shutdown' => t('Cały host zostanie wyłączony. Ponowne włączenie wymaga dostępu fizycznego albo iDRAC/iLO/IPMI.')] as $action => $consequence) {
            $plan = $hostPlan($action);
            $warning = '';
            if ($plan && $plan['target']['device_type'] === 'esxi') {
                $warning = t('ESXi wykona to tylko w trybie maintenance (bez działających VM). Jeśli host nie jest w tym trybie, polecenie zostanie odrzucone - to zamierzone zabezpieczenie, SIEMDB go nie obchodzi.');
            }
            $add($action, $plan, $consequence . $vmNote, $warning);
        }
        $out['hints'][] = t('Włączenie wyłączonego hosta wymaga iDRAC / iLO / IPMI - SIEMDB tego nie obsługuje (użyj panelu zarządzania z zakładki „Dane”).');
        if (!$out['actions']) {
            array_unshift($out['hints'], (!$el['hv_targets'] && !$el['direct_targets']) ? t('Brak dostępu: ten host nie jest dodany w „Agentach skanujących”.') : t('Zapisany dostęp nie obsługuje restartu / wyłączenia tego hosta.'));
        }
    } else {
        $devicePlan = fn (string $action) => power_first_plan($el, $el['direct_targets'], $action, 'power_plan_host');
        $add('reboot', $devicePlan('reboot'), t('Urządzenie zostanie zrestartowane - ruch sieciowy przez nie stanie na czas startu (zwykle 1-3 minuty).'), t('Jeśli przez to urządzenie łączysz się z portalem, stracisz połączenie do czasu jego startu.'));
        $add('shutdown', $devicePlan('shutdown'), t('Urządzenie zostanie wyłączone - ruch sieciowy przez nie stanie. Ponowne włączenie wymaga dostępu fizycznego.'), t('Jeśli przez to urządzenie łączysz się z portalem, stracisz połączenie.'));
        if (!$out['actions']) {
            $isCisco = (bool) array_filter($el['direct_targets'], fn ($t) => $t['device_type'] === 'cisco');
            $out['hints'][] = $isCisco
                ? t('Cisco IOS: restart (reload) wymaga interaktywnych potwierdzeń, w tym pytania o zapis konfiguracji - SIEMDB tego nie wykonuje.')
                : (!$el['direct_targets'] ? t('Brak dostępu: to urządzenie nie jest dodane w „Agentach skanujących”.') : t('Zapisany dostęp nie obsługuje restartu / wyłączenia tego urządzenia (obsługiwane: MikroTik i FortiGate przez SSH lub API).'));
        }
    }
    return $out;
}

/* ====================== Wykonanie ====================== */

function power_pve_request(array &$ctx, string $method, string $path, ?array $form = null): array
{
    if (!isset($ctx['pve_headers'])) {
        $user = (string) $ctx['target']['username'];
        if (str_contains($user, '!')) {
            $ctx['pve_headers'] = ['Authorization: PVEAPIToken=' . $user . '=' . $ctx['secret']];
        } else {
            if (!str_contains($user, '@')) {
                $user .= '@pam';
            }
            $login = scan_http($ctx, 'POST', '/api2/json/access/ticket', ['Content-Type: application/x-www-form-urlencoded'], http_build_query(['username' => $user, 'password' => $ctx['secret']]), ['allow_fail' => true]);
            $ticket = $login['json']['data']['ticket'] ?? null;
            if (!$ticket) {
                throw new RuntimeException('Proxmox odrzucił logowanie dla ' . $user . ' (HTTP ' . $login['status'] . ').');
            }
            $ctx['pve_headers'] = ['Cookie: PVEAuthCookie=' . rawurlencode($ticket), 'CSRFPreventionToken: ' . ($login['json']['data']['CSRFPreventionToken'] ?? '')];
        }
    }
    $headers = $ctx['pve_headers'];
    $body = null;
    if ($method !== 'GET') {
        $headers[] = 'Content-Type: application/x-www-form-urlencoded';
        $body = http_build_query($form ?? []);
    }
    return scan_http($ctx, $method, $path, $headers, $body);
}

/** Sprawdza wynik kroku weryfikującego: czy identyfikator nadal wskazuje element o oczekiwanej nazwie. */
function power_verify_step(array $step, string $output, ?array $json = null): ?string
{
    $expect = (string) $step['expect'];
    $actual = null;
    if ($step['verify'] === 'vim_name') {
        $actual = function_exists('vim_parse') ? (vim_parse($output)['config']['name'] ?? null) : null;
        if ($actual === null && preg_match('/^\s*name = "(.*)",?\s*$/m', $output, $m)) {
            $actual = $m[1];
        }
    } elseif ($step['verify'] === 'kv_name') {
        if (preg_match('/^' . preg_quote((string) $step['key'], '/') . ':\s*(.+)$/m', $output, $m)) {
            $actual = trim($m[1]);
        }
    } elseif ($step['verify'] === 'pve_name') {
        $actual = $json['data']['name'] ?? null;
    }
    if ($actual === null) {
        return 'Nie udało się potwierdzić nazwy elementu na urządzeniu - akcja przerwana.';
    }
    if ((string) $actual !== $expect) {
        return 'Identyfikator na urządzeniu wskazuje teraz „' . $actual . '”, a nie „' . $expect . '” - akcja przerwana. Przeskanuj wirtualizator i spróbuj ponownie.';
    }
    return null;
}

/** Wykonuje plan krok po kroku. Zwraca [ok(bool), message]. */
function power_run_plan(array $plan): array
{
    $target = $plan['target'];
    $ctx = ['target' => $target, 'secret' => scan_decrypt($target['secret_enc']), 'log' => [], 'warnings' => [], 'no_ssh_diag' => true];
    $lastOutput = '';

    foreach ($plan['steps'] as $step) {
        if ($step['type'] === 'ssh') {
            $res = scan_ssh_exec($ctx, (string) $step['command'], $step['stdin'] ?? null, 60);
            $output = trim(scan_clean_output($res['stdout'] . ($res['stderr'] !== '' ? "\n" . $res['stderr'] : '')));
            $dropped = $res['code'] === 255 && preg_match('/closed by remote host|Connection reset|Broken pipe/i', $res['stderr']);
            if (in_array($res['code'], [5, 6], true) || ($res['code'] === 255 && !(!empty($step['drop_ok']) && $dropped))) {
                return [false, scan_ssh_error($res)];
            }
            if (isset($step['verify'])) {
                $problem = power_verify_step($step, $res['stdout']);
                if ($problem) {
                    return [false, $problem];
                }
                continue;
            }
            if ($res['code'] !== 0 && $res['code'] !== 255) {
                return [false, 'Urządzenie zwróciło kod ' . $res['code'] . ': ' . mb_substr($output !== '' ? $output : '(brak komunikatu)', 0, 600)];
            }
            if (isset($step['fail_pattern']) && preg_match($step['fail_pattern'], $output)) {
                return [false, 'Urządzenie odrzuciło polecenie: ' . mb_substr($output, 0, 600)];
            }
            $lastOutput = $output;
        } elseif ($step['type'] === 'pve') {
            $res = power_pve_request($ctx, $step['method'], $step['path'], $step['form'] ?? null);
            if (isset($step['verify'])) {
                $problem = power_verify_step($step, '', $res['json']);
                if ($problem) {
                    return [false, $problem];
                }
                continue;
            }
            $lastOutput = 'Proxmox przyjął zadanie' . (isset($res['json']['data']) && is_string($res['json']['data']) ? ': ' . $res['json']['data'] : '.');
        } elseif ($step['type'] === 'http') {
            $headers = ['Content-Type: application/json', 'Accept: application/json'];
            $opts = [];
            if ($step['auth'] === 'bearer') {
                $headers[] = 'Authorization: Bearer ' . $ctx['secret'];
            } else {
                $opts['userpwd'] = $target['username'] . ':' . $ctx['secret'];
            }
            try {
                $res = scan_http($ctx, $step['method'], $step['path'], $headers, $step['body'] ?? null, $opts);
                $lastOutput = 'Urządzenie przyjęło polecenie (HTTP ' . $res['status'] . ').';
            } catch (RuntimeException $e) {
                // Restartujące się urządzenie potrafi zerwać połączenie, zanim odpowie.
                if (empty($step['drop_ok']) || !preg_match('/Empty reply|reset|closed/i', $e->getMessage())) {
                    throw $e;
                }
                $lastOutput = 'Połączenie zerwane po wysłaniu polecenia - urządzenie najpewniej już je wykonuje.';
            }
        }
    }
    return [true, $lastOutput !== '' ? mb_substr($lastOutput, 0, 600) : 'Polecenie wysłane.'];
}

function power_log(array $el, string $action, ?array $plan, string $status, string $message): int
{
    $user = current_user();
    $stmt = db()->prepare('INSERT INTO action_log (user_id, user_name, action, entity_type, entity_id, entity_label, scan_target_id, command_summary, status, message, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
    $stmt->execute([
        $user['id'] ?? null,
        isset($user['name']) ? mb_substr($user['name'] . ' <' . ($user['email'] ?? '') . '>', 0, 190) : null,
        $action,
        $el['type'],
        $el['id'],
        mb_substr((string) $el['display'], 0, 190),
        $plan['target']['id'] ?? null,
        $plan['summary'] ?? null,
        $status,
        mb_substr($message, 0, 2000),
        mb_substr((string) ($_SERVER['REMOTE_ADDR'] ?? 'cli'), 0, 60),
    ]);
    return (int) db()->lastInsertId();
}

function power_recent_action(string $type, int $id): ?array
{
    $stmt = db()->prepare("SELECT action, status, created_at, TIMESTAMPDIFF(SECOND, created_at, NOW()) AS age FROM action_log WHERE entity_type = ? AND entity_id = ? AND status IN ('ok', 'error', 'dry_run') AND created_at >= NOW() - INTERVAL " . POWER_RATE_LIMIT_SECONDS . ' SECOND ORDER BY id DESC LIMIT 1');
    $stmt->execute([$type, $id]);
    return $stmt->fetch() ?: null;
}

/**
 * Wykonuje akcję (albo tylko ją symuluje). Zwraca ['status' => ok|error|dry_run|denied, 'message', 'log_id', 'summary'].
 * $confirmName - nazwa wpisana przez użytkownika w oknie potwierdzenia (wymagana dla akcji niszczących).
 */
function power_execute(string $type, int $id, string $action, ?string $confirmName = null, bool $dryRun = false): array
{
    $info = power_actions_for($type, $id);
    $el = $info['element'];
    if (!$el) {
        return ['status' => 'error', 'message' => 'Nie znaleziono elementu.', 'log_id' => 0, 'summary' => ''];
    }
    $result = fn (string $status, string $message, ?array $plan = null, bool $log = true) => [
        'status' => $status,
        'message' => $message,
        'log_id' => $log ? power_log($el, $action, $plan, $status, $message) : 0,
        'summary' => $plan['summary'] ?? '',
    ];

    if (!user_can('power', $type, $id)) {
        return $result('denied', 'Brak uprawnień do akcji zasilania na tym elemencie.');
    }
    $def = $info['actions'][$action] ?? null;
    if (!$def) {
        return $result('error', 'Ta akcja nie jest dostępna dla tego elementu (brak pasującego dostępu albo stan na to nie pozwala).', null, false);
    }
    if ($def['need_name'] && trim((string) $confirmName) !== $el['name']) {
        return $result('error', 'Nazwa wpisana do potwierdzenia nie zgadza się z „' . $el['name'] . '” - nic nie wykonano.', null, false);
    }
    if ($recent = power_recent_action($type, $id)) {
        return $result('denied', 'Poprzednia akcja na tym elemencie („' . power_action_label($recent['action']) . '”) była ' . (int) $recent['age'] . ' s temu. Odczekaj ' . max(1, POWER_RATE_LIMIT_SECONDS - (int) $recent['age']) . ' s.', $def['plan']);
    }

    $plan = $def['plan'];
    if ($dryRun || !power_enabled()) {
        $why = power_enabled() ? 'zaznaczono „tylko sprawdź”' : 'prawdziwe wykonanie jest wyłączone (brak SYSMON_POWER_ENABLED=1)';
        return $result('dry_run', 'Tryb próbny (' . $why . ') - nic nie zostało wysłane. Wykonałbym: ' . $plan['summary'], $plan);
    }

    try {
        [$ok, $message] = power_run_plan($plan);
    } catch (Throwable $e) {
        [$ok, $message] = [false, $e->getMessage()];
    }
    return $result($ok ? 'ok' : 'error', $message, $plan);
}

/* ====================== Przyciski ====================== */

function power_csrf(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(16));
    }
    return (string) $_SESSION['csrf'];
}

function render_power_buttons(string $type, int $id): string
{
    if (!isset(power_entity_types()[$type]) || !current_user() || !user_can('power', $type, $id)) {
        return '';
    }
    $info = power_actions_for($type, $id);
    $el = $info['element'];
    if (!$el) {
        return '';
    }
    layout_add_style('assets/power.css?v=1');
    layout_add_script('assets/power.js?v=20261219-lang3');

    $modalId = 'power-modal-' . preg_replace('/[^a-z_]/', '', $type) . '-' . $id;
    $enabled = power_enabled();
    $hint = implode(' ', $info['hints']);

    ob_start();
    ?>
    <div class="power-buttons" data-power-modal="#<?= e($modalId) ?>">
        <?php if ($info['actions']): ?>
            <div class="btn-group btn-group-sm" role="group" aria-label="<?= te('Akcje zasilania') ?>">
                <?php foreach ($info['actions'] as $key => $action): ?>
                    <button type="button" class="btn <?= e($action['class']) ?> js-power-btn"
                            data-action="<?= e($key) ?>"
                            data-label="<?= e($action['label']) ?>"
                            data-access="<?= e($action['access']) ?>"
                            data-command="<?= e(td($action['plan']['summary'])) ?>"
                            data-consequence="<?= e($action['consequence']) ?>"
                            data-warning="<?= e($action['warning']) ?>"
                            data-need-name="<?= $action['need_name'] ? '1' : '0' ?>"
                            data-forced="<?= $action['forced'] ? '1' : '0' ?>"
                            title="<?= e($action['consequence']) ?>">
                        <i class="<?= e($action['icon']) ?> mr-1"></i><?= e($action['label']) ?>
                    </button>
                <?php endforeach; ?>
            </div>
        <?php else: ?>
            <span class="d-inline-block" tabindex="0" data-toggle="tooltip" title="<?= e($hint) ?>">
                <button type="button" class="btn btn-sm btn-outline-secondary" disabled style="pointer-events: none"><i class="fas fa-power-off mr-1"></i><?= te('Zasilanie niedostępne') ?></button>
            </span>
        <?php endif; ?>
        <?php if (!$enabled && $info['actions']): ?>
            <span class="badge badge-warning ml-1" data-toggle="tooltip" title="<?= te('Akcje nie są naprawdę wykonywane: zobaczysz tylko polecenie, które zostałoby wysłane. Prawdziwe wykonanie włącza zmienna SYSMON_POWER_ENABLED=1 w pliku .env.') ?>"><i class="fas fa-flask mr-1"></i><?= te('tryb próbny') ?></span>
        <?php endif; ?>
        <a class="power-log-link small ml-1" href="index.php?page=power&amp;entity_type=<?= e($type) ?>&amp;entity_id=<?= (int) $id ?>" data-toggle="tooltip" title="<?= te('Dziennik akcji tego elementu') ?>"><i class="fas fa-history"></i></a>
    </div>

    <?php if ($info['actions']): ?>
    <div class="modal fade power-modal" id="<?= e($modalId) ?>" tabindex="-1" role="dialog" aria-hidden="true" data-element-name="<?= e($el['name']) ?>">
        <div class="modal-dialog" role="document">
            <form method="post" action="index.php?page=power" class="modal-content" autocomplete="off">
                <input type="hidden" name="csrf" value="<?= e(power_csrf()) ?>">
                <input type="hidden" name="entity_type" value="<?= e($type) ?>">
                <input type="hidden" name="entity_id" value="<?= (int) $id ?>">
                <input type="hidden" name="action" value="">
                <input type="hidden" name="return" value="<?= e((string) ($_SERVER['REQUEST_URI'] ?? '')) ?>">
                <div class="modal-header">
                    <h5 class="modal-title"><i class="fas fa-exclamation-triangle text-danger mr-1"></i><span class="js-power-title"></span></h5>
                    <button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button>
                </div>
                <div class="modal-body">
                    <dl class="row mb-2">
                        <dt class="col-sm-4"><?= e($el['kind_label']) ?></dt><dd class="col-sm-8"><strong><?= e($el['display']) ?></strong></dd>
                        <dt class="col-sm-4"><?= te('Akcja') ?></dt><dd class="col-sm-8 js-power-action"></dd>
                        <dt class="col-sm-4"><?= te('Dostęp') ?></dt><dd class="col-sm-8 js-power-access"></dd>
                        <dt class="col-sm-4"><?= te('Polecenie') ?></dt><dd class="col-sm-8"><code class="js-power-command text-wrap"></code></dd>
                    </dl>
                    <div class="alert alert-danger js-power-consequence mb-2"></div>
                    <div class="alert alert-warning js-power-warning mb-2" hidden></div>
                    <div class="form-group js-power-name-group mb-2" hidden>
                        <label><?= te('Żeby potwierdzić, wpisz nazwę:') ?> <code><?= e($el['name']) ?></code></label>
                        <input class="form-control js-power-name" name="confirm_name" autocomplete="off" spellcheck="false">
                    </div>
                    <?php if ($enabled): ?>
                        <div class="custom-control custom-checkbox">
                            <input type="checkbox" class="custom-control-input" id="<?= e($modalId) ?>-dry" name="dry_run" value="1">
                            <label class="custom-control-label" for="<?= e($modalId) ?>-dry"><?= te('Tylko sprawdź (tryb próbny - nic nie wysyłaj)') ?></label>
                        </div>
                    <?php else: ?>
                        <div class="small text-muted"><i class="fas fa-flask mr-1"></i><?= th('Tryb próbny: polecenie nie zostanie wysłane, zobaczysz tylko, co by się wykonało. Prawdziwe wykonanie włącza <code>SYSMON_POWER_ENABLED=1</code> w <code>docker-compose.yml</code>.') ?></div>
                    <?php endif; ?>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-default" data-dismiss="modal"><?= te('Anuluj') ?></button>
                    <button type="submit" class="btn btn-danger js-power-submit" disabled><i class="fas fa-power-off mr-1"></i><span class="js-power-submit-label"><?= te('Wykonaj') ?></span></button>
                </div>
            </form>
        </div>
    </div>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}
