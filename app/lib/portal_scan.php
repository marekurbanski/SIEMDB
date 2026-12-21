<?php

/**
 * Portal jako urządzenie skanujące: sam przegląda podane sieci (ping, a w sieci lokalnej ARP), sprawdza typowe porty
 * i dopisuje hosty do „Wykrytych hostów”. Domyślnie wyłączone; włącza się je w „Agentach skanujących”.
 *
 * Adresy MAC i sieci własne portal widzi tylko, gdy działa w sieci hosta (SYSMON_NETWORK=host). W sieci Dockera działa sam ping.
 */

const PORTAL_SCAN_MAX_NETWORKS = 16;
const PORTAL_SCAN_MAX_ADDRESSES = 4096;
const PORTAL_SCAN_MIN_PREFIX = 20;

function portal_scan_enabled(): bool
{
    return setting_get('portal_scan_enabled') === '1';
}

/** @return string[] */
function portal_scan_networks(): array
{
    return preg_split('/\s+/', (string) setting_get('portal_scan_networks', ''), -1, PREG_SPLIT_NO_EMPTY) ?: [];
}

/** Własne adresy portalu [ip => sieć]; puste w sieci Dockera, bo tam widać tylko wewnętrzną sieć kontenera. */
function portal_scan_interfaces(): array
{
    if (getenv('SYSMON_NETWORK') !== 'host' || !function_exists('net_get_interfaces')) {
        return [];
    }
    $out = [];
    foreach (net_get_interfaces() ?: [] as $name => $iface) {
        if (empty($iface['up']) || preg_match('/^(lo|docker|br-|veth|virbr|cni|flannel|cali)/', (string) $name)) {
            continue;
        }
        foreach ($iface['unicast'] ?? [] as $u) {
            $ip = (string) ($u['address'] ?? '');
            $prefix = scan_netmask_to_prefix((string) ($u['netmask'] ?? ''));
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && discovery_private_ipv4($ip) && $prefix !== null) {
                $out[$ip] = portal_scan_network_of($ip, $prefix);
            }
        }
    }
    return $out;
}

function portal_scan_network_of(string $ip, int $prefix): string
{
    return long2ip(ip2long($ip) & (0xFFFFFFFF << (32 - $prefix)) & 0xFFFFFFFF) . '/' . $prefix;
}

/** Podpowiedź do formularza: własne sieci, a gdy ich nie widać - sieć /24 adresu, pod którym otwarto portal. */
function portal_scan_suggest(): array
{
    $nets = array_filter(portal_scan_interfaces(), fn ($cidr) => (int) explode('/', $cidr)[1] >= PORTAL_SCAN_MIN_PREFIX);
    $host = tls_request_host();
    if (!$nets && filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && discovery_private_ipv4($host)) {
        $nets[] = portal_scan_network_of($host, 24);
    }
    return array_values(array_unique($nets));
}

/** Sieci z formularza: IPv4 (także publiczne), od /20 do /32, razem najwyżej 4096 adresów. */
function portal_scan_parse(string $text): array
{
    $nets = [];
    $total = 0;
    foreach (preg_split('/[\s,;]+/', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $item) {
        if (!preg_match('~^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$~', $item, $m) || !discovery_private_ipv4($m[1])) {
            throw new RuntimeException(t('Niepoprawna sieć: {net}. Podaj sieć IPv4, np. 192.168.1.0/24.', ['net' => $item]));
        }
        $prefix = isset($m[2]) ? (int) $m[2] : 32;
        if ($prefix < PORTAL_SCAN_MIN_PREFIX || $prefix > 32) {
            throw new RuntimeException(t('Sieć {net} jest za duża. Najwyżej /{n} – większą podziel na części.', ['net' => $item, 'n' => PORTAL_SCAN_MIN_PREFIX]));
        }
        $cidr = portal_scan_network_of($m[1], $prefix);
        if (!isset($nets[$cidr])) {
            $nets[$cidr] = true;
            $total += 2 ** (32 - $prefix);
        }
    }
    if (count($nets) > PORTAL_SCAN_MAX_NETWORKS || $total > PORTAL_SCAN_MAX_ADDRESSES) {
        throw new RuntimeException(t('Za dużo adresów: najwyżej {n} sieci i {m} adresów razem.', ['n' => PORTAL_SCAN_MAX_NETWORKS, 'm' => PORTAL_SCAN_MAX_ADDRESSES]));
    }
    return array_keys($nets);
}

/** Stan ostatniego skanu: ['status' => running|ok|error, 'at', 'message', 'hosts', 'alive', 'new', 'seconds']. */
function portal_scan_state(): array
{
    $state = json_decode((string) setting_get('portal_scan_state', ''), true) ?: [];
    // Przerwany proces (restart kontenera) nie może wisieć „w toku”.
    if (($state['status'] ?? '') === 'running' && time() - (int) ($state['ts'] ?? 0) > 1800) {
        $state = ['status' => 'error', 'message' => 'Skan został przerwany.'] + $state;
    }
    return $state;
}

function portal_scan_state_set(array $state): void
{
    setting_set('portal_scan_state', (string) json_encode($state + ['ts' => time(), 'at' => date('Y-m-d H:i:s')], JSON_UNESCAPED_UNICODE));
}

/** Uruchamia skan w tle (przycisk w panelu). */
function portal_scan_start(): void
{
    portal_scan_state_set(['status' => 'running']);
    exec('php ' . escapeshellarg(dirname(__DIR__) . '/cli/portal-scan.php') . ' > /dev/null 2>&1 &');
}

/** Wynik nmap -oX: [ip => ['mac', 'hostname', 'ttl', 'rtt']] dla hostów, które odpowiedziały. */
function portal_scan_parse_xml(string $xml): array
{
    libxml_use_internal_errors(true);
    $doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET);
    if ($doc === false) {
        throw new RuntimeException('Nieczytelny wynik programu nmap.');
    }
    $hosts = [];
    foreach ($doc->host as $host) {
        if ((string) $host->status['state'] !== 'up') {
            continue;
        }
        $ip = $mac = '';
        foreach ($host->address as $address) {
            if ((string) $address['addrtype'] === 'ipv4') {
                $ip = (string) $address['addr'];
            } elseif ((string) $address['addrtype'] === 'mac') {
                $mac = (string) $address['addr'];
            }
        }
        if ($ip !== '') {
            $ttl = (int) $host->status['reason_ttl'];
            $hosts[$ip] = ['mac' => netdev_mac($mac), 'hostname' => mb_substr((string) ($host->hostnames->hostname[0]['name'] ?? ''), 0, 190),
                'ttl' => $ttl ?: null, 'rtt' => isset($host->times['srtt']) ? round((int) $host->times['srtt'] / 1000, 2) : null];
        }
    }
    return $hosts;
}

function portal_scan_nmap(array $args, array $targets, int $timeout): array
{
    $nmap = deepscan_nmap_path();
    if ($nmap === '') {
        throw new RuntimeException('W obrazie portalu nie ma programu nmap - przebuduj kontenery (./run.sh).');
    }
    foreach (['--privileged', '--unprivileged'] as $mode) {
        $argv = array_merge([$nmap, $mode, '-sn', '-T4', '--max-retries', '2', '-oX', '-'], $args, $targets);
        [$code, $out, $err] = deepscan_exec($argv, $timeout);
        if ($code === 0 && str_contains($out, '</nmaprun>')) {
            return portal_scan_parse_xml($out);
        }
        if ($code === null) {
            throw new RuntimeException('Przekroczono limit czasu. Podaj mniej sieci.');
        }
    }
    throw new RuntimeException('Program nmap zgłosił błąd: ' . mb_substr(trim((string) preg_replace('/\s+/', ' ', $err)), 0, 200));
}

/** Pełny skan sieci z ustawień. Zwraca tekst wyniku. */
function portal_scan_run(): string
{
    $pdo = db();
    $networks = portal_scan_networks();
    if (!$networks) {
        throw new RuntimeException('Nie podano żadnej sieci do skanowania.');
    }
    $started = microtime(true);
    // Krok 1: kto jest w sieci (ARP w sieci lokalnej, ping w pozostałych) i jak się nazywa w DNS.
    $found = portal_scan_nmap(['-PE'], $networks, 900);
    // Krok 2: zwykły ping znalezionych - ARP nie mówi, czy host odpowiada na ping, ani nie daje TTL.
    $pinged = $found ? portal_scan_nmap(['-n', '-PE', '--disable-arp-ping'], array_map('strval', array_keys($found)), 600) : [];

    $candidates = [];
    $pings = [];
    foreach ($found as $ip => $h) {
        if (!discovery_scannable_ip((string) $ip)) {
            continue;
        }
        $candidates[$ip] = ['mac' => $h['mac'], 'hostname' => $h['hostname'], 'hostname_source' => $h['hostname'] !== '' ? 'DNS' : '', 'description' => '', 'via' => ''];
        $pings[$ip] = ['ok' => isset($pinged[$ip]), 'ttl' => $pinged[$ip]['ttl'] ?? null, 'rtt' => $pinged[$ip]['rtt'] ?? null];
    }
    // Hosty, które portal widział wcześniej, a teraz milczą: zapisujemy brak odpowiedzi, bez odświeżania „ostatnio widziany”.
    $known = $pdo->prepare('SELECT h.ip, h.mac FROM discovered_host_observations o JOIN discovered_hosts h ON h.id = o.discovered_host_id WHERE o.source_label = ? AND h.net = ""');
    $known->execute([DISCOVERY_PORTAL_LABEL]);
    foreach ($known->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $ip = (string) $row['ip'];
        if (!isset($candidates[$ip]) && portal_scan_covers($networks, $ip)) {
            $candidates[$ip] = ['mac' => '', 'hostname' => '', 'hostname_source' => '', 'description' => '', 'via' => '', 'silent' => true];
            $pings[$ip] = ['ok' => false, 'ttl' => null, 'rtt' => null];
        }
    }
    $alive = count(array_filter($pings, fn ($p) => $p['ok']));
    $ctx = ['target' => ['id' => null, 'name' => DISCOVERY_PORTAL_LABEL, 'probe_id' => null], 'secret' => '', 'log' => [], 'warnings' => []];
    $result = $candidates ? discovery_run_for_target($ctx, ['portal' => true, 'candidates' => $candidates, 'pings' => $pings]) : null;
    discovery_link_scanned($pdo);
    discovery_sync_known($pdo);
    $new = (int) ($result['summary']['new'] ?? 0);
    $seconds = (int) round(microtime(true) - $started);
    portal_scan_state_set(['status' => 'ok', 'hosts' => count($found), 'alive' => $alive, 'new' => $new, 'seconds' => $seconds]);
    return count($found) . ' hostów, na ping odpowiada ' . $alive . ', nowych ' . $new . ', ' . $seconds . ' s';
}

function portal_scan_covers(array $networks, string $ip): bool
{
    foreach ($networks as $cidr) {
        if (portal_scan_network_of($ip, (int) explode('/', $cidr)[1]) === $cidr) {
            return true;
        }
    }
    return false;
}

/** Karta na stronie „Agenty skanujące”. */
function render_portal_scan_card(string $csrf): string
{
    $enabled = portal_scan_enabled();
    $networks = portal_scan_networks() ?: portal_scan_suggest();
    $state = portal_scan_state();
    $can = user_has('manage_inventory');
    $minutes = max(1, (int) round((int) (getenv('SCAN_INTERVAL_SECONDS') ?: 900) / 60));
    ob_start();
    ?>
<div class="card" id="portal-scan" data-running="<?= ($state['status'] ?? '') === 'running' ? 1 : 0 ?>">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-search-location mr-1"></i><?= te('Ten portal') ?></h3></div>
    <form method="post" action="index.php?page=agents">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <div class="card-body">
            <div class="custom-control custom-checkbox mb-2">
                <input type="checkbox" class="custom-control-input" id="portal-scan-on" name="portal_scan" value="1"<?= $enabled ? ' checked' : '' ?><?= $can ? '' : ' disabled' ?>>
                <label class="custom-control-label" for="portal-scan-on"><?= te('Użyj tego portalu jako urządzenia skanującego') ?></label>
                <div class="form-help"><?= te('Portal sam przegląda podane sieci co {n} min: ping, nazwa z DNS i typowe porty TCP. Nigdzie się nie loguje. Wynik jest w „Wykrytych hostach”.', ['n' => $minutes]) ?></div>
            </div>
            <div class="form-group mb-0">
                <label for="portal-scan-nets"><?= te('Sieci do skanowania') ?></label>
                <textarea class="form-control" id="portal-scan-nets" name="networks" rows="<?= max(2, min(6, count($networks))) ?>" placeholder="192.168.1.0/24"<?= $can ? '' : ' disabled' ?>><?= e(implode("\n", $networks)) ?></textarea>
                <small class="form-text text-muted"><?= te('Jedna w wierszu, IPv4 (także publiczne adresy używane wewnątrz sieci), od /{a} do /32, razem do {n} adresów.', ['a' => PORTAL_SCAN_MIN_PREFIX, 'n' => PORTAL_SCAN_MAX_ADDRESSES]) ?><?php if (getenv('SYSMON_NETWORK') !== 'host'): ?> <?= te('Portal działa w sieci Dockera, więc nie zobaczy adresów MAC ani hostów, które nie odpowiadają na ping.') ?><?php endif; ?></small>
            </div>
            <?php if ($state): ?>
                <p class="mt-3 mb-0 small">
                    <?php if ($state['status'] === 'running'): ?><span class="badge badge-info"><?= te('w toku') ?></span>
                    <?php elseif ($state['status'] === 'error'): ?><span class="badge badge-danger"><?= te('błąd') ?></span> <?= e(td((string) ($state['message'] ?? ''))) ?> <span class="text-muted"><?= e((string) $state['at']) ?></span>
                    <?php else: ?><span class="badge badge-success">OK</span> <?= te('Ostatni skan {at}: znalezione hosty: {hosts}, odpowiada na ping: {alive}, nowe: {new} ({s} s).', ['at' => (string) $state['at'], 'hosts' => (int) $state['hosts'], 'alive' => (int) $state['alive'], 'new' => (int) $state['new'], 's' => (int) $state['seconds']]) ?> <a href="index.php?page=discovery&amp;status=all&amp;source=-1"><?= te('Wykryte hosty') ?></a><?php endif; ?>
                </p>
            <?php endif; ?>
        </div>
        <?php if ($can): ?>
            <div class="card-footer">
                <button class="btn btn-primary" name="action" value="portal_scan_save"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
                <?php if ($enabled): ?><button class="btn btn-default" name="action" value="portal_scan_now"><i class="fas fa-sync mr-1"></i><?= te('Skanuj teraz') ?></button><?php endif; ?>
            </div>
        <?php endif; ?>
    </form>
</div>
<script>
(function () {
    if (document.getElementById('portal-scan').dataset.running !== '1') return;
    var timer = setInterval(function () {
        fetch('index.php?page=agents&poll=portal', {credentials: 'same-origin'}).then(function (r) { return r.json(); }).then(function (s) {
            if (s.status !== 'running') { clearInterval(timer); location.reload(); }
        }).catch(function () {});
    }, 4000);
})();
</script>
    <?php
    return (string) ob_get_clean();
}
