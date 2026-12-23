<?php

/**
 * Skanery hostów: Linux / ESXi / Proxmox (SSH - zdalnie uruchamiany sysmon-agent.sh),
 * Proxmox (REST API), Windows (SSH + PowerShell, w tym Hyper-V).
 */

function scan_agent_script_path(): string
{
    foreach ([dirname(__DIR__, 2) . '/agent/sysmon-agent.sh', dirname(__DIR__) . '/agent/sysmon-agent.sh', '/var/www/agent/sysmon-agent.sh'] as $path) {
        if (is_readable($path)) {
            return $path;
        }
    }
    throw new RuntimeException('Nie znaleziono agent/sysmon-agent.sh w kontenerze aplikacji.');
}

/**
 * Polecenie powłoki, które uruchamia skrypt agenta z najwyższymi dostępnymi uprawnieniami. Kolejność:
 * konto root, sudo bez hasła (sudo -n), sudo z hasłem konta skanu (sudo -S, tylko SSH z hasłem). Hasło przychodzi
 * pierwszym wierszem standardowego wejścia (nie w argumentach polecenia, więc nie widać go w liście procesów),
 * a skrypt po nim. Na stderr idzie znacznik SIEMDB_SUDO=root|u|n|p| (u: brak polecenia id, np. ESXi) - po nim skaner wie, jak się udało.
 */
function scan_agent_remote_command(array $vars, string $args = ''): string
{
    $env = implode(' ', array_map(fn ($k, $v) => $k . '=' . escapeshellarg((string) $v), array_keys($vars), $vars));
    $run = 'env ' . $env . ' sh "$T"' . ($args !== '' ? ' ' . $args : '');
    return 'IFS= read -r P || P=""; T=/tmp/sysmon-agent-$$.sh; cat > "$T" || exit 97; S=""; '
        . 'if ! type id >/dev/null 2>&1; then S=u; elif [ "$(id -u 2>/dev/null)" = "0" ]; then S=root; elif type sudo >/dev/null 2>&1; then '
        . 'if sudo -n true 2>/dev/null; then S=n; elif [ -n "$P" ] && printf \'%s\\n\' "$P" | sudo -S -p "" true >/dev/null 2>&1; then S=p; fi; fi; '
        . 'echo "SIEMDB_SUDO=$S" >&2; '
        . 'case "$S" in n) sudo -n ' . $run . ' ;; p) printf \'%s\\n\' "$P" | sudo -S -p "" ' . $run . ' ;; *) ' . $run . ' ;; esac; '
        . 'rc=$?; P=""; rm -f "$T" 2>/dev/null; exit $rc';
}

/** Hasło do sudo: tylko przy SSH z hasłem (Telnet i WinRM mają inne wejście), jeden wiersz bez znaków końca linii. */
function scan_sudo_password(array $ctx): string
{
    // Hasło nie zadziałało już w tym skanie: kolejna próba to tylko kolejny wpis o błędzie (i ryzyko blokady konta, np. faillock).
    if (($ctx['target']['connection_type'] ?? 'ssh') !== 'ssh' || ($ctx['sudo_mode'] ?? null) === '') {
        return '';
    }
    $secret = (string) ($ctx['secret'] ?? '');
    return preg_match('/[\r\n]/', $secret) ? '' : $secret;
}

/** Odczytuje znacznik uprawnień ze stderr agenta i usuwa go z tekstu. */
function scan_take_sudo_marker(string &$stderr): ?string
{
    if (!preg_match('/^SIEMDB_SUDO=(root|u|n|p|)\r?$/m', $stderr, $m)) {
        return null;
    }
    $stderr = (string) preg_replace('/^SIEMDB_SUDO=\S*\r?\n?/m', '', $stderr);
    return $m[1];
}

function scan_sudo_label(string $mode): string
{
    return ['root' => 'konto root', 'u' => 'nieznane (brak polecenia id)', 'n' => 'sudo bez hasła', 'p' => 'sudo z hasłem konta skanu', '' => 'bez roota i bez sudo'][$mode] ?? $mode;
}

/** Wysyła agenta przez SSH (stdin), uruchamia go z najwyższymi dostępnymi uprawnieniami i zwraca payload. */
function scan_run_agent_over_ssh(array &$ctx, string $role, string $hypervisorType = ''): array
{
    $script = (string) file_get_contents(scan_agent_script_path());
    $vars = [
        'SYS_MON_OUTPUT' => 'stdout',
        'SYS_MON_NONINTERACTIVE' => '1',
        'SYS_MON_NMAP' => '0',
        'SYS_MON_SCAN_NEIGHBORS' => '0',
        'SYS_MON_TOKEN' => 'scan-target-' . (int) $ctx['target']['id'],
        'SYS_MON_OUT_DIR' => '/tmp/sysmon-agent',
        'SYS_MON_HOST_ROLE' => $role,
    ];
    if ($hypervisorType !== '') {
        $vars['SYS_MON_HYPERVISOR_TYPE'] = $hypervisorType;
    }
    $sudoPassword = scan_sudo_password($ctx);
    $res = scan_ssh_exec($ctx, scan_agent_remote_command($vars), $sudoPassword . "\n" . $script, 600);
    $mode = scan_take_sudo_marker($res['stderr']);
    $ctx['sudo_mode'] = $mode;
    scan_log($ctx, 'Agent przez SSH → kod ' . $res['code'] . ', ' . strlen($res['stdout']) . ' B XML' . ($mode !== null ? ', uprawnienia: ' . scan_sudo_label($mode) : ''));
    if (in_array($res['code'], [5, 6, 255], true)) {
        throw new RuntimeException(scan_ssh_error($res));
    }

    $out = $res['stdout'];
    $start = strpos($out, '<?xml');
    $end = strrpos($out, '</sysmon_scan>');
    if ($start === false || $end === false) {
        $stderr = trim($res['stderr']);
        throw new RuntimeException('Agent nie zwrócił XML (kod ' . $res['code'] . ').' . ($stderr !== '' ? ' ' . mb_substr($stderr, 0, 400) : ''));
    }
    if (trim($res['stderr']) !== '') {
        scan_log($ctx, 'stderr agenta: ' . mb_substr(trim($res['stderr']), 0, 1500));
    }

    $payload = normalize_agent_payload(substr($out, $start, $end - $start + strlen('</sysmon_scan>')));
    $payload['token'] = 'scan-target-' . (int) $ctx['target']['id'];
    if (trim((string) $payload['primary_ip']) === '' && filter_var($ctx['target']['host'], FILTER_VALIDATE_IP)) {
        $payload['primary_ip'] = $ctx['target']['host'];
    }

    if ($mode === '') {
        $ctx['warnings'][] = 'Skan bez roota/sudo - część danych (procesy portów, firewall) może być niepełna.';
    }
    return $payload;
}

/**
 * Narzędzia bezpieczeństwa przez SSH: agent w trybie --security-ssh dostaje zlecenia z portalu ($want, jak w odpowiedzi
 * dla agenta z crona), oddaje raport i instaluje brakujące narzędzia w tle. Wymaga roota (konto root albo sudo).
 * Zwraca treść raportu albo null, gdy nie dało się go uruchomić.
 */
function scan_security_over_ssh(array &$ctx, string $want, bool $collect, string $containers = ''): ?string
{
    if (($ctx['sudo_mode'] ?? null) === '') {
        $ctx['warnings'][] = 'Narzędzia bezpieczeństwa: konto skanu nie jest rootem, a sudo nie zadziałało ani bez hasła, ani z hasłem konta - nic nie zainstalowano.';
        return null;
    }
    $vars = ['SYS_MON_NONINTERACTIVE' => '1', 'SYS_MON_OUT_DIR' => '/tmp/sysmon-agent', 'SYS_MON_SEC_WANT' => $want, 'SYS_MON_SEC_COLLECT' => $collect ? '1' : '0',
        'SYS_MON_SEC_CONTAINERS' => preg_match('/^[A-Za-z0-9_. -]*$/', $containers) ? $containers : ''];
    $script = (string) file_get_contents(scan_agent_script_path());
    $res = scan_ssh_exec($ctx, scan_agent_remote_command($vars, '--security-ssh'), scan_sudo_password($ctx) . "\n" . $script, 300);
    $mode = scan_take_sudo_marker($res['stderr']);
    $out = $res['stdout'];
    $start = strpos($out, "----SIEMDB-SECURITY----\n");
    $end = strpos($out, "----SIEMDB-SECURITY-END----");
    if ($start === false || $end === false || $end < $start) {
        $why = $res['code'] === 3 || $mode === '' ? 'brak uprawnień root' : 'kod ' . $res['code'] . (trim($res['stderr']) !== '' ? ': ' . mb_substr(trim($res['stderr']), 0, 300) : '');
        $ctx['warnings'][] = 'Narzędzia bezpieczeństwa: agent nie oddał raportu (' . $why . ').';
        return null;
    }
    $body = substr($out, $start + strlen("----SIEMDB-SECURITY----\n"), $end - $start - strlen("----SIEMDB-SECURITY----\n"));
    scan_log($ctx, 'Narzędzia bezpieczeństwa (' . scan_sudo_label((string) $mode) . '): raport ' . strlen($body) . ' B' . ($want !== '' ? ', zlecenia: ' . $want : ''));
    return $body;
}

/** Zlecenia narzędzi dla hosta w formacie odpowiedzi agenta („auditd=on:3 lynis=off:1”); pusty, gdy nic nie wybrano. */
function scan_security_want(int $agentHostId): string
{
    $list = [];
    foreach (siem_tools_for($agentHostId) as $tool => $row) {
        if ($row['wanted'] !== null) {
            $list[] = $tool . '=' . ($row['wanted'] ? 'on' : 'off') . ':' . (int) $row['revision'];
        }
    }
    return implode(' ', $list);
}

/** Po skanie Linuksa/Proxmoxa: krok bezpieczeństwa, gdy host ma zaznaczone narzędzia albo już przysyła raporty. */
function scan_security_step(array &$ctx, array $payload): void
{
    if (($ctx['target']['connection_type'] ?? 'ssh') !== 'ssh' || !empty($payload['hypervisor_type']) && $payload['hypervisor_type'] === 'esxi') {
        return;
    }
    try {
        if (!empty($ctx['collect_only'])) {
            // Sonda / agent relay: zlecenia przyszły od portalu razem z celem, raport wraca z danymi skanu.
            $want = (string) ($ctx['target']['sec_want'] ?? '');
            if ($want === '' || !preg_match('/^[a-z0-9=: ]*$/', $want)) {
                return;
            }
            $body = scan_security_over_ssh($ctx, $want, !empty($ctx['target']['sec_collect']));
            if ($body !== null) {
                $ctx['collected'][] = ['kind' => 'security', 'body' => $body];
            }
            return;
        }
        $host = siem_agent_host_for_target($ctx['target']);
        if (!$host) {
            return;
        }
        $want = scan_security_want((int) $host['id']);
        $containers = logs_syslog_config() !== null ? implode(' ', containers_log_names((int) $host['id'])) : '';
        if ($want === '' && $containers === '' && $host['security_at'] === null) {
            return;      // nikt niczego nie zaznaczył i host nie ma agenta bezpieczeństwa - nic nie zostawiamy na hoście
        }
        $body = scan_security_over_ssh($ctx, $want, logs_syslog_config() !== null, $containers);
        if ($body !== null) {
            siem_tools_ingest($body);
        }
    } catch (Throwable $e) {
        $ctx['warnings'][] = 'Narzędzia bezpieczeństwa: ' . $e->getMessage();
    }
}

function scan_import_host_payload(array &$ctx, array $payload): array
{
    if (!empty($ctx['collect_only'])) {
        // Sonda: dane tylko zebrane - zapisze je portal po odesłaniu (ta sama funkcja, już z bazą).
        $ctx['collected'][] = ['kind' => 'host', 'payload' => $payload];
        return ['message' => '', 'summary' => []];
    }
    $result = import_agent_payload($payload, (int) $ctx['target']['id']);
    if (!empty($result['hypervisor_id']) && in_array($payload['hypervisor_type'] ?? '', ['esxi', 'proxmox'], true)) {
        db()->prepare('UPDATE scan_targets SET device_type = ? WHERE id = ? AND device_type = "linux" AND connection_type = "ssh"')
            ->execute([$payload['hypervisor_type'], (int) $ctx['target']['id']]);
    }
    $summary = [
        'vms' => (int) ($result['hypervisor_vms'] ?? 0),
        'interfaces' => count($payload['interfaces'] ?? []),
        'vlans' => (int) ($result['vlans'] ?? 0),
        'ports' => (int) ($result['ports'] ?? 0),
        'partitions' => (int) ($result['partitions'] ?? 0),
        'services' => (int) ($result['services'] ?? 0),
        'packages' => (int) ($result['packages'] ?? 0),
        'local_users' => (int) ($result['local_users'] ?? 0),
    ];
    if (!$summary['vms']) {
        unset($summary['vms']);
    }

    if (!empty($result['hypervisor_id'])) {
        [$linkedType, $linkedId] = ['hypervisors', (int) $result['hypervisor_id']];
    } elseif (!empty($result['vm_id'])) {
        [$linkedType, $linkedId] = ['virtual_machines', (int) $result['vm_id']];
    } else {
        [$linkedType, $linkedId] = ['physical_servers', (int) ($result['physical_server_id'] ?? 0)];
    }

    return [
        'message' => 'Zaktualizowano ' . $ctx['target']['name'] . ($result['hostname'] !== $ctx['target']['name'] ? ' (' . $result['hostname'] . ')' : '') . '. ' . scan_summary_text($summary) . '.',
        'summary' => $summary,
        'linked_type' => $linkedType,
        'linked_id' => $linkedId ?: null,
    ];
}

function scan_host_linux_ssh(array &$ctx): array
{
    $payload = scan_run_agent_over_ssh($ctx, 'linux');
    // Urządzenie dodane jako Linux, a to ESXi albo Proxmox: skan idzie od nowa właściwym sposobem (typ we wpisie poprawia import).
    $found = agent_normalize_hypervisor_type($payload['hypervisor_type'] ?? '');
    if ($ctx['target']['connection_type'] === 'ssh' && in_array($found, ['esxi', 'proxmox'], true)) {
        scan_log($ctx, 'Wpis ma typ Linux, ale host to ' . $found . ' - skanuję go jako wirtualizator.');
        return $found === 'esxi' ? scan_host_esxi_ssh($ctx) : scan_host_proxmox_ssh($ctx);
    }
    $out = scan_import_host_payload($ctx, $payload);
    scan_security_step($ctx, $payload);
    return $out;
}

function scan_host_esxi_ssh(array &$ctx): array
{
    $payload = scan_run_agent_over_ssh($ctx, 'hypervisor', 'esxi');
    $payload['host_role'] = 'hypervisor';
    $payload['hypervisor_type'] = 'esxi';
    if (empty($payload['hypervisor_inventory']['vms']) && empty($payload['hypervisor_inventory']['datastores'])) {
        $ctx['warnings'][] = 'Nie odczytano inventory ESXi (vim-cmd/esxcli) - sprawdź, czy login to root.';
    }
    return scan_import_host_payload($ctx, $payload);
}

/* ---------- Proxmox ---------- */

function scan_host_proxmox_ssh(array &$ctx): array
{
    $payload = scan_run_agent_over_ssh($ctx, 'hypervisor', 'proxmox');
    $payload['host_role'] = 'hypervisor';
    $payload['hypervisor_type'] = 'proxmox';

    // Inventory VM/CT z pvesh (lokalne API Proxmoxa) - jeden przebieg SSH.
    $collector = <<<'SH'
N="$(hostname)"
P="pvesh"
sec() { printf '\n@@SYSMON %s\n' "$1"; shift; $P get "$@" --output-format json 2>/dev/null || printf 'null'; }
sec node "/nodes/$N/status"
sec version "/version"
sec storage "/nodes/$N/storage"
sec network "/nodes/$N/network"
sec qemu "/nodes/$N/qemu"
sec lxc "/nodes/$N/lxc"
for id in $($P get "/nodes/$N/qemu" --output-format json 2>/dev/null | grep -o '"vmid":[ ]*"*[0-9]*' | grep -o '[0-9]*$'); do
  sec "qemu_config:$id" "/nodes/$N/qemu/$id/config"
  sec "qemu_agent:$id" "/nodes/$N/qemu/$id/agent/network-get-interfaces"
done
for id in $($P get "/nodes/$N/lxc" --output-format json 2>/dev/null | grep -o '"vmid":[ ]*"*[0-9]*' | grep -o '[0-9]*$'); do
  sec "lxc_config:$id" "/nodes/$N/lxc/$id/config"
  sec "lxc_ifaces:$id" "/nodes/$N/lxc/$id/interfaces"
done
printf '\n@@SYSMON node_name\n"%s"\n' "$N"
SH;
    // Ten sam łańcuch uprawnień co agent: root, sudo bez hasła, sudo z hasłem konta skanu.
    $res = scan_ssh_exec($ctx, scan_agent_remote_command([]), scan_sudo_password($ctx) . "\n" . $collector, 300);
    scan_take_sudo_marker($res['stderr']);
    scan_log($ctx, 'pvesh inventory → kod ' . $res['code'] . ', ' . strlen($res['stdout']) . ' B');

    $sections = [];
    foreach (preg_split('/^@@SYSMON /m', $res['stdout']) as $chunk) {
        $chunk = trim($chunk);
        if ($chunk === '' || !str_contains($chunk, "\n")) {
            continue;
        }
        [$key, $json] = explode("\n", $chunk, 2);
        $sections[trim($key)] = json_decode(trim($json), true);
    }

    if (!is_array($sections['node'] ?? null)) {
        $ctx['warnings'][] = 'pvesh nie zwrócił danych węzła - inventory VM pominięte (wymagany root).';
        $out = scan_import_host_payload($ctx, $payload);
        scan_security_step($ctx, $payload);
        return $out;
    }

    $node = [
        'name' => (string) ($sections['node_name'] ?? $payload['hostname']),
        'status' => $sections['node'],
        'version' => $sections['version'] ?? [],
        'storage' => scan_list($sections['storage'] ?? []),
        'network' => scan_list($sections['network'] ?? []),
        'qemu' => scan_list($sections['qemu'] ?? []),
        'lxc' => scan_list($sections['lxc'] ?? []),
        'configs' => [],
        'ifaces' => [],
    ];
    foreach ($sections as $key => $value) {
        if (preg_match('/^(qemu|lxc)_config:(\d+)$/', $key, $m)) {
            $node['configs'][$m[1] . '/' . $m[2]] = is_array($value) ? $value : [];
        } elseif (preg_match('/^qemu_agent:(\d+)$/', $key, $m)) {
            $node['ifaces']['qemu/' . $m[1]] = is_array($value) ? ($value['result'] ?? $value) : [];
        } elseif (preg_match('/^lxc_ifaces:(\d+)$/', $key, $m)) {
            $node['ifaces']['lxc/' . $m[1]] = is_array($value) ? $value : [];
        }
    }

    $payload['hypervisor_inventory'] = proxmox_build_inventory($node);
    $payload['vlans'] = array_merge($payload['vlans'] ?? [], proxmox_network_vlans($node['network']));
    if (!empty($node['version']['version'])) {
        $payload['os']['version'] = 'pve ' . $node['version']['version'];
    }
    $out = scan_import_host_payload($ctx, $payload);
    scan_security_step($ctx, $payload);
    return $out;
}

function scan_host_proxmox_api(array &$ctx): array
{
    $user = (string) $ctx['target']['username'];
    $headers = [];
    if (str_contains($user, '!')) {
        // Token API: user@realm!tokenid + sekret
        $headers[] = 'Authorization: PVEAPIToken=' . $user . '=' . $ctx['secret'];
        scan_log($ctx, 'Logowanie tokenem API ' . $user);
    } else {
        if (!str_contains($user, '@')) {
            $user .= '@pam';
        }
        $login = scan_http($ctx, 'POST', '/api2/json/access/ticket', ['Content-Type: application/x-www-form-urlencoded'], http_build_query(['username' => $user, 'password' => $ctx['secret']]), ['allow_fail' => true]);
        $ticket = $login['json']['data']['ticket'] ?? null;
        if (!$ticket) {
            throw new RuntimeException('Proxmox odrzucił logowanie dla ' . $user . ' (HTTP ' . $login['status'] . ').');
        }
        $headers[] = 'Cookie: PVEAuthCookie=' . rawurlencode($ticket);
    }

    $get = function (string $path, bool $allowFail = false) use (&$ctx, $headers) {
        $res = scan_http($ctx, 'GET', '/api2/json' . $path, $headers, null, ['allow_fail' => $allowFail]);
        return $res['status'] < 400 ? ($res['json']['data'] ?? null) : null;
    };

    $version = $get('/version', true) ?: [];
    $nodes = scan_list($get('/nodes'));
    if (!$nodes) {
        throw new RuntimeException('API Proxmox nie zwróciło żadnego węzła.');
    }

    $summary = ['nodes' => 0, 'vms' => 0, 'vlans' => 0, 'interfaces' => 0, 'partitions' => 0];
    $firstHypervisor = null;
    $messages = [];
    foreach ($nodes as $nodeRow) {
        $name = (string) ($nodeRow['node'] ?? '');
        if ($name === '') {
            continue;
        }
        if (($nodeRow['status'] ?? 'online') !== 'online') {
            $ctx['warnings'][] = "Węzeł {$name} jest offline - pominięty.";
            continue;
        }
        $n = rawurlencode($name);
        $node = [
            'name' => $name,
            'status' => $get("/nodes/{$n}/status", true) ?: [],
            'version' => $version,
            'storage' => scan_list($get("/nodes/{$n}/storage", true)),
            'network' => scan_list($get("/nodes/{$n}/network", true)),
            'qemu' => scan_list($get("/nodes/{$n}/qemu", true)),
            'lxc' => scan_list($get("/nodes/{$n}/lxc", true)),
            'configs' => [],
            'ifaces' => [],
        ];
        foreach ($node['qemu'] as $vm) {
            $vmid = (int) ($vm['vmid'] ?? 0);
            $node['configs']["qemu/{$vmid}"] = $get("/nodes/{$n}/qemu/{$vmid}/config", true) ?: [];
            if (($vm['status'] ?? '') === 'running') {
                $agent = $get("/nodes/{$n}/qemu/{$vmid}/agent/network-get-interfaces", true);
                $node['ifaces']["qemu/{$vmid}"] = is_array($agent) ? ($agent['result'] ?? $agent) : [];
            }
        }
        foreach ($node['lxc'] as $ct) {
            $vmid = (int) ($ct['vmid'] ?? 0);
            $node['configs']["lxc/{$vmid}"] = $get("/nodes/{$n}/lxc/{$vmid}/config", true) ?: [];
            if (($ct['status'] ?? '') === 'running') {
                $node['ifaces']["lxc/{$vmid}"] = scan_list($get("/nodes/{$n}/lxc/{$vmid}/interfaces", true));
            }
        }

        $payload = proxmox_node_payload($ctx, $node);
        if (!empty($ctx['collect_only'])) {
            $ctx['collected'][] = ['kind' => 'host', 'payload' => $payload];     // sonda: zapis po stronie portalu
            $result = [];
        } else {
            $result = import_agent_payload($payload, (int) $ctx['target']['id']);
        }
        $firstHypervisor ??= $result['hypervisor_id'] ?? null;
        $summary['nodes']++;
        $summary['vms'] += (int) ($result['hypervisor_vms'] ?? 0);
        $summary['vlans'] += (int) ($result['vlans'] ?? 0);
        $summary['interfaces'] += count($payload['interfaces']);
        $summary['partitions'] += (int) ($result['partitions'] ?? 0);
        $messages[] = $name;
    }

    return [
        'message' => 'Zaktualizowano Proxmox: ' . implode(', ', $messages) . '. ' . scan_summary_text($summary) . '.',
        'summary' => $summary,
        'linked_type' => $firstHypervisor ? 'hypervisors' : null,
        'linked_id' => $firstHypervisor,
    ];
}

/** Buduje payload w formacie agenta dla węzła Proxmox odczytanego z API. */
function proxmox_node_payload(array &$ctx, array $node): array
{
    $status = $node['status'];
    $interfaces = [];
    $primaryIp = '';
    foreach ($node['network'] as $net) {
        $cidr = (string) ($net['cidr'] ?? '');
        if ($cidr === '' && !empty($net['address']) && !empty($net['netmask'])) {
            $prefix = scan_netmask_to_prefix((string) $net['netmask']);
            $cidr = $net['address'] . ($prefix !== null ? '/' . $prefix : '');
        }
        $iface = (string) ($net['iface'] ?? '');
        $vlan = (string) ($net['vlan-id'] ?? '');
        if ($vlan === '' && preg_match('/\.(\d+)$/', $iface, $m)) {
            $vlan = $m[1];
        }
        if ($cidr !== '') {
            $interfaces[] = ['name' => $iface, 'address' => $cidr, 'family' => 'inet', 'vlan' => $vlan, 'mac' => ''];
            if ($primaryIp === '' || !empty($net['gateway'])) {
                $primaryIp = explode('/', $cidr)[0];
            }
        }
    }
    if ($primaryIp === '' && filter_var($ctx['target']['host'], FILTER_VALIDATE_IP)) {
        $primaryIp = $ctx['target']['host'];
    }

    $disks = [];
    foreach ($node['storage'] as $st) {
        if (empty($st['total'])) {
            continue;
        }
        $disks[] = [
            'fs' => ($st['storage'] ?? '') . ' (' . ($st['type'] ?? '') . ')',
            'size' => scan_bytes_human((int) $st['total']),
            'used' => scan_bytes_human((int) ($st['used'] ?? 0)),
            'used_percent' => (int) round(((int) ($st['used'] ?? 0)) * 100 / max(1, (int) $st['total'])) . '%',
            'mount' => 'storage:' . ($st['storage'] ?? ''),
        ];
    }

    $cpuInfo = $status['cpuinfo'] ?? [];
    return [
        'token' => 'scan-target-' . (int) $ctx['target']['id'],
        'hostname' => $node['name'],
        'primary_ip' => $primaryIp,
        'host_role' => 'hypervisor',
        'hypervisor_type' => 'proxmox',
        'os' => ['name' => 'Proxmox VE', 'version' => (string) ($node['version']['version'] ?? ($status['pveversion'] ?? ''))],
        'kernel' => (string) ($status['kversion'] ?? ''),
        'cpu' => trim(($cpuInfo['cpus'] ?? '') . ' / ' . ($cpuInfo['model'] ?? '') . (isset($cpuInfo['sockets']) ? ' / sockets ' . $cpuInfo['sockets'] : ''), ' /'),
        'ram_mb' => (int) round(((int) ($status['memory']['total'] ?? 0)) / 1048576),
        'disks' => $disks,
        'firewall' => ['summary' => ''],
        'ports' => [],
        'interfaces' => $interfaces,
        'neighbors' => [],
        'routes' => [],
        'packages' => [],
        'services' => [],
        'local_users' => [],
        'vlans' => proxmox_network_vlans($node['network']),
        'hypervisor_inventory' => proxmox_build_inventory($node),
    ];
}

/** VLANy z konfiguracji sieci węzła Proxmox (interfejsy vlan, vmbrX.N, mostki VLAN-aware). */
function proxmox_network_vlans(array $networks): array
{
    $out = [];
    foreach ($networks as $net) {
        $iface = (string) ($net['iface'] ?? '');
        $type = (string) ($net['type'] ?? '');
        $tag = (string) ($net['vlan-id'] ?? '');
        if ($tag === '' && ($type === 'vlan' || str_contains($iface, '.')) && preg_match('/\.(\d+)$/', $iface, $m)) {
            $tag = $m[1];
        }
        if ($tag !== '') {
            $out[] = ['interface' => $iface, 'id' => $tag, 'mode' => 'subinterface'];
        }
        // Mostek VLAN-aware: bridge-vids "2-4094" to zakres dozwolony, nie realne VLANy - realne bierzemy z tagów VM.
    }
    return $out;
}

function proxmox_parse_kv(string $value): array
{
    $out = [];
    foreach (explode(',', $value) as $i => $part) {
        if (str_contains($part, '=')) {
            [$k, $v] = explode('=', $part, 2);
            $out[trim($k)] = trim($v);
        } else {
            $out['_' . $i] = trim($part);
        }
    }
    return $out;
}

function proxmox_size_bytes(string $size): int
{
    if (!preg_match('/^([\d.]+)\s*([KMGTP]?)/i', trim($size), $m)) {
        return 0;
    }
    $mult = ['' => 1, 'K' => 1024, 'M' => 1048576, 'G' => 1073741824, 'T' => 1099511627776, 'P' => 1125899906842624][strtoupper($m[2])];
    return (int) round(((float) $m[1]) * $mult);
}

function proxmox_os_label(string $ostype, string $kind): string
{
    if ($kind === 'lxc') {
        return 'Linux (LXC ' . ($ostype ?: 'container') . ')';
    }
    return match (true) {
        str_starts_with($ostype, 'win') => 'Microsoft Windows (' . $ostype . ')',
        $ostype === 'l26', $ostype === 'l24' => 'Linux',
        $ostype === 'solaris' => 'Solaris',
        default => $ostype !== '' ? 'Other (' . $ostype . ')' : '',
    };
}

/** Inventory w formacie hypervisor_inventory (to samo co ESXi z agenta). */
function proxmox_build_inventory(array $node): array
{
    $status = $node['status'] ?? [];
    $memTotal = (int) ($status['memory']['total'] ?? 0);
    $memUsed = (int) ($status['memory']['used'] ?? 0);

    $datastores = [];
    foreach ($node['storage'] ?? [] as $st) {
        $total = (int) ($st['total'] ?? 0);
        $used = (int) ($st['used'] ?? 0);
        $datastores[] = [
            'name' => (string) ($st['storage'] ?? ''),
            'type' => (string) ($st['type'] ?? ''),
            'size_bytes' => $total ?: '',
            'used_bytes' => $total ? $used : '',
            'free_bytes' => isset($st['avail']) ? (int) $st['avail'] : '',
            'used_percent' => $total ? (int) round($used * 100 / $total) : '',
            'content' => (string) ($st['content'] ?? ''),
        ];
    }

    $vms = [];
    foreach (['qemu', 'lxc'] as $kind) {
        foreach ($node[$kind] ?? [] as $vm) {
            $vmid = (int) ($vm['vmid'] ?? 0);
            $config = $node['configs']["{$kind}/{$vmid}"] ?? [];
            $name = (string) ($vm['name'] ?? ($config['name'] ?? ($config['hostname'] ?? ('vm-' . $vmid))));

            $nics = [];
            $diskBytes = 0;
            foreach ($config as $key => $value) {
                if (!is_string($value)) {
                    continue;
                }
                if (preg_match('/^net\d+$/', $key)) {
                    $kv = proxmox_parse_kv($value);
                    $mac = $kv['hwaddr'] ?? '';
                    if ($mac === '') {
                        foreach (['virtio', 'e1000', 'e1000e', 'vmxnet3', 'rtl8139'] as $model) {
                            if (isset($kv[$model])) {
                                $mac = $kv[$model];
                            }
                        }
                    }
                    $ip = isset($kv['ip']) && str_contains($kv['ip'], '/') ? explode('/', $kv['ip'])[0] : '';
                    $prefix = $ip !== '' ? (int) explode('/', $kv['ip'])[1] : 0;
                    $nics[] = ['name' => $kv['name'] ?? $key, 'mac' => strtolower($mac), 'bridge' => $kv['bridge'] ?? '', 'vlan' => $kv['tag'] ?? '', 'ip' => $ip, 'prefix' => $prefix];
                } elseif (preg_match('/^(scsi|sata|ide|virtio|efidisk|tpmstate)\d+$|^rootfs$|^mp\d+$/', $key) && !str_contains($value, 'media=cdrom')) {
                    $kv = proxmox_parse_kv($value);
                    $diskBytes += proxmox_size_bytes($kv['size'] ?? '');
                }
            }

            // IP z guest agenta (qemu) albo z interfejsów kontenera (lxc)
            $ipAddress = '';
            $prefixes = [];
            foreach (scan_list($node['ifaces']["{$kind}/{$vmid}"] ?? []) as $iface) {
                $ifName = (string) ($iface['name'] ?? '');
                if ($ifName === 'lo') {
                    continue;
                }
                $mac = strtolower((string) ($iface['hardware-address'] ?? ($iface['hwaddr'] ?? '')));
                $ips = [];
                foreach (scan_list($iface['ip-addresses'] ?? []) as $addr) {
                    if (($addr['ip-address-type'] ?? '') === 'ipv4' && !str_starts_with((string) $addr['ip-address'], '127.')) {
                        $ips[] = (string) $addr['ip-address'];
                        $prefixes[(string) $addr['ip-address']] = (int) ($addr['prefix'] ?? 0);
                    }
                }
                if (!empty($iface['inet'])) {
                    $ips[] = explode('/', (string) $iface['inet'])[0];
                }
                foreach ($nics as &$nic) {
                    if ($ips && $nic['ip'] === '' && ($nic['mac'] === $mac || $nic['name'] === $ifName)) {
                        $nic['ip'] = $ips[0];
                        $nic['prefix'] = $prefixes[$ips[0]] ?? 0;
                    }
                }
                unset($nic);
                if ($ipAddress === '' && $ips) {
                    $ipAddress = $ips[0];
                }
            }
            if ($ipAddress === '') {
                foreach ($nics as $nic) {
                    if ($nic['ip'] !== '') {
                        $ipAddress = $nic['ip'];
                        break;
                    }
                }
            }

            $cores = (int) ($config['cores'] ?? 0);
            $sockets = (int) ($config['sockets'] ?? 1);
            $cpuCount = $cores ? $cores * max(1, $sockets) : (int) ($vm['cpus'] ?? 0);
            $memoryMb = (int) ($config['memory'] ?? 0) ?: (int) round(((int) ($vm['maxmem'] ?? 0)) / 1048576);

            $vms[] = [
                'id' => (string) $vmid,
                'name' => $name,
                'power_state' => (string) ($vm['status'] ?? ''),
                'guest_os' => proxmox_os_label((string) ($config['ostype'] ?? ''), $kind),
                'ip_address' => $ipAddress,
                'cpu_count' => $cpuCount ?: '',
                'memory_mb' => $memoryMb ?: '',
                'datastore' => '',
                'vmx_path' => $kind . '/' . $vmid,
                'committed_bytes' => $diskBytes ?: (int) ($vm['maxdisk'] ?? 0),
                'uncommitted_bytes' => 0,
                'uptime_seconds' => (string) ($vm['uptime'] ?? ''),
                'nics' => array_map(fn ($nic) => $nic + ['network' => $nic['bridge'], 'ips' => $nic['ip'] !== '' ? [['ip' => $nic['ip'], 'prefix' => (int) ($nic['prefix'] ?? 0)]] : [], 'connected' => true], $nics),
                'tools_status' => $kind === 'lxc' ? 'lxc' : (!empty($node['ifaces']["{$kind}/{$vmid}"]) ? 'guestAgentRunning' : 'guestAgentNotRunning'),
                'disks' => ($kind === 'lxc' && !empty($vm['maxdisk']) && isset($vm['disk'])) ? [['path' => '/', 'capacity_bytes' => (int) $vm['maxdisk'], 'free_bytes' => max(0, (int) $vm['maxdisk'] - (int) $vm['disk']), 'used_percent' => (int) round(((int) $vm['disk']) * 100 / max(1, (int) $vm['maxdisk']))]] : [],
                'usage' => [
                    'cpu_percent' => isset($vm['cpu']) ? (int) round(((float) $vm['cpu']) * 100) : null,
                    'memory_guest_mb' => isset($vm['mem']) ? (int) round(((int) $vm['mem']) / 1048576) : null,
                    'memory_host_mb' => isset($vm['mem']) ? (int) round(((int) $vm['mem']) / 1048576) : null,
                    'memory_percent' => (!empty($vm['maxmem']) && isset($vm['mem'])) ? (int) round(((int) $vm['mem']) * 100 / (int) $vm['maxmem']) : null,
                    'disk_percent' => ($kind === 'lxc' && !empty($vm['maxdisk']) && isset($vm['disk'])) ? (int) round(((int) $vm['disk']) * 100 / (int) $vm['maxdisk']) : null,
                ],
            ];
        }
    }

    return [
        'summary' => [
            'cpu_usage_percent' => isset($status['cpu']) ? (int) round(((float) $status['cpu']) * 100) : '',
            'memory_total_mb' => $memTotal ? (int) round($memTotal / 1048576) : '',
            'memory_used_mb' => $memUsed ? (int) round($memUsed / 1048576) : '',
            'memory_usage_percent' => $memTotal ? (int) round($memUsed * 100 / $memTotal) : '',
            'vm_total' => count($vms),
        ],
        'datastores' => $datastores,
        'vms' => $vms,
        'portgroups' => [],
    ];
}

/* ---------- Windows (OpenSSH + PowerShell) ---------- */

/** Plik agenta Windows (agent/sysmon-agent.ps1) - zawiera też kod zbierający używany przy skanie przez SSH. */
function scan_windows_agent_path(): string
{
    foreach ([dirname(__DIR__, 2) . '/agent/sysmon-agent.ps1', dirname(__DIR__) . '/agent/sysmon-agent.ps1', '/var/www/agent/sysmon-agent.ps1'] as $path) {
        if (is_readable($path)) {
            return $path;
        }
    }
    throw new RuntimeException('Nie znaleziono agent/sysmon-agent.ps1 w kontenerze aplikacji.');
}

/**
 * Skrypt PowerShell zbierający dane hosta Windows (wypisuje jeden JSON).
 * Jedno źródło: część pliku agenta między znacznikami SYSMON-COLLECT - skan przez SSH i agent uruchamiany
 * na hoście wykonują dokładnie ten sam kod.
 */
function scan_windows_script(): string
{
    $agent = (string) file_get_contents(scan_windows_agent_path());
    if (!preg_match('/^# >>> SYSMON-COLLECT\n(.*)\n# <<< SYSMON-COLLECT$/ms', str_replace("\r\n", "\n", $agent), $m)) {
        throw new RuntimeException('Plik agenta Windows nie zawiera części zbierającej (znaczniki SYSMON-COLLECT).');
    }
    return $m[1];
}

function scan_host_windows_ssh(array &$ctx): array
{
    $gz = gzencode(scan_windows_script(), 9);
    $b64 = base64_encode($gz);
    // Bootstrap bez znaków $ i cudzysłowów w środku - działa i z cmd.exe, i z PowerShell jako domyślną powłoką SSH.
    $bootstrap = "iex ((New-Object IO.StreamReader((New-Object IO.Compression.GzipStream((New-Object IO.MemoryStream(,[Convert]::FromBase64String('{$b64}'))),[IO.Compression.CompressionMode]::Decompress)))).ReadToEnd())";
    $command = 'powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' . $bootstrap . '"';
    $stdin = null;
    $via = 'SSH';
    if (($ctx['target']['connection_type'] ?? '') === 'winrm') {
        // WinRM uruchamia polecenie przez cmd.exe (limit ok. 8 tys. znaków), więc skrypt idzie na wejście, a wiersz polecenia tylko go odbiera.
        $command = 'powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' . str_replace("'{$b64}'", '[Console]::In.ReadToEnd()', $bootstrap) . '"';
        $stdin = $b64;
        $via = 'WinRM';
    }

    $res = scan_ssh_exec($ctx, $command, $stdin, 300);
    scan_log($ctx, 'PowerShell przez ' . $via . ' → kod ' . $res['code'] . ', ' . strlen($res['stdout']) . ' B');
    if (in_array($res['code'], [5, 6, 255], true)) {
        throw new RuntimeException(scan_ssh_error($res));
    }

    $out = trim(preg_replace('/^\xEF\xBB\xBF/', '', $res['stdout']));
    $start = strpos($out, '{');
    $json = $start !== false ? json_decode(substr($out, $start), true) : null;
    if (!is_array($json) || empty($json['hostname'])) {
        throw new RuntimeException('PowerShell nie zwrócił poprawnego JSON. ' . mb_substr(trim($res['stderr'] . ' ' . $out), 0, 400));
    }

    $json = agent_normalize_json_lists($json);
    $json['token'] = 'scan-target-' . (int) $ctx['target']['id'];
    if (trim((string) ($json['primary_ip'] ?? '')) === '' && filter_var($ctx['target']['host'], FILTER_VALIDATE_IP)) {
        $json['primary_ip'] = $ctx['target']['host'];
    }

    return scan_import_host_payload($ctx, $json);
}

/* ---------- Pomocnicze ---------- */

function scan_netmask_to_prefix(string $mask): ?int
{
    if (ctype_digit($mask)) {
        return (int) $mask;
    }
    $long = ip2long($mask);
    if ($long === false) {
        return null;
    }
    return substr_count(decbin($long & 0xFFFFFFFF), '1');
}

function scan_bytes_human(int $bytes): string
{
    foreach (['T' => 1099511627776, 'G' => 1073741824, 'M' => 1048576] as $unit => $size) {
        if ($bytes >= $size) {
            return round($bytes / $size, 1) . $unit;
        }
    }
    return $bytes . 'B';
}
