<?php

/**
 * Narzędzia bezpieczeństwa na hostach Linux (auditd, AIDE, Lynis...) i zdarzenia z nich.
 *
 * Agent (sysmon-agent.sh --security, co minutę z crona albo przy każdym skanie SSH) przysyła stan narzędzi i surowe linie logów. Portal odpowiada listą narzędzi,
 * które administrator zaznaczył przy urządzeniu; agent zna tylko nazwy z własnej listy i nie wykonuje żadnych poleceń z portalu.
 * Linie są tu zamieniane na dokumenty JSON i idą do rsysloga (program "siemdb-agent"), a stamtąd przez Logstash do OpenSearch.
 */

const SIEM_TOOL_LOG_LIMIT = 4_000_000;

/** nazwa => [etykieta, czy agent umie doinstalować, czy wymaga pakietów spoza dystrybucji] */
const SIEM_TOOLS = [
    'auth' => ['Logowania (SSH, sudo)', false], 'auditd' => ['auditd', true], 'aide' => ['AIDE', true], 'lynis' => ['Lynis', true], 'openscap' => ['OpenSCAP', true],
    'mac' => ['SELinux / AppArmor', true], 'suricata' => ['Suricata', true], 'clamav' => ['ClamAV', true], 'usbguard' => ['USBGuard', true],
    'falco' => ['Falco', true], 'osquery' => ['osquery', true], 'wazuh' => ['Wazuh', false],
    'waf' => ['WAF: mod_security + OWASP CRS', true], 'fail2ban' => ['Fail2ban', true],
];

function migrate_siem_tools(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS siem_host_tools (
        agent_host_id INT NOT NULL,
        tool VARCHAR(20) NOT NULL,
        installed TINYINT(1) NOT NULL DEFAULT 0,
        version VARCHAR(80) NULL,
        running TINYINT(1) NULL,
        state VARCHAR(20) NULL,
        detail VARCHAR(500) NULL,
        result TEXT NULL,
        result_at DATETIME NULL,
        wanted TINYINT(1) NULL,
        revision INT NOT NULL DEFAULT 0,
        wanted_by VARCHAR(190) NULL,
        updated_at DATETIME NULL,
        PRIMARY KEY (agent_host_id, tool)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    if (!$pdo->query("SHOW COLUMNS FROM agent_hosts LIKE 'security_at'")->fetch()) {
        $pdo->exec('ALTER TABLE agent_hosts ADD COLUMN security_at DATETIME NULL');
    }
    if (!$pdo->query("SHOW COLUMNS FROM agent_hosts LIKE 'syslog_at'")->fetch()) {
        $pdo->exec('ALTER TABLE agent_hosts ADD COLUMN syslog_at DATETIME NULL');
    }
    // Nieudane logowania SSH z ostatnich minut: próg jest liczony ponad paczkami agenta (jedna paczka to tylko minuta).
    $pdo->exec("CREATE TABLE IF NOT EXISTS siem_auth_fails (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        agent_host_id INT NOT NULL,
        source_ip VARCHAR(80) NOT NULL,
        fails INT NOT NULL,
        users VARCHAR(500) NULL,
        alerted TINYINT(1) NOT NULL DEFAULT 0,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        KEY idx_siem_auth_fails (source_ip, created_at),
        KEY idx_siem_auth_fails_time (created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    // Programy skanujące uruchomione przez sam portal (siem_scanners.php): po nich rozpoznajemy własny skan w logach auditd.
    $pdo->exec("CREATE TABLE IF NOT EXISTS siem_own_exec (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        cmd_hash CHAR(40) NOT NULL,
        started_at INT UNSIGNED NOT NULL,
        KEY idx_siem_own_exec (cmd_hash, started_at),
        KEY idx_siem_own_exec_time (started_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/**
 * Przy każdym pobraniu wykryć: kiedy serwer ostatnio przysłał własne logi systemowe (rsyslog → SIEM).
 * Dopasowanie po adresie nadawcy, potem po nazwie hosta z nagłówka syslog. Dokumenty z wynikami narzędzi agenta się nie liczą.
 */
function siem_host_log_sync(): void
{
    $pdo = db();
    $since = max(strtotime((string) setting_get('siem_hostlog_at', '')) ?: 0, time() - 7 * 86400);
    $started = time();
    $result = siem_request('POST', 'siem-linux,siem-network/_search', ['size' => 0, 'query' => ['bool' => [
        'filter' => [['range' => ['@timestamp' => ['gte' => gmdate('Y-m-d\\TH:i:s\\Z', $since - 300)]]]],
        'must_not' => [['term' => ['program' => 'siemdb-agent']]],
    ]], 'aggs' => [
        'ip' => ['terms' => ['field' => 'host.ip', 'size' => 2000], 'aggs' => ['at' => ['max' => ['field' => '@timestamp']]]],
        'name' => ['terms' => ['field' => 'host.name', 'size' => 2000], 'aggs' => ['at' => ['max' => ['field' => '@timestamp']]]],
    ]]);
    $byIp = $byName = [];
    $hosts = $pdo->query('SELECT a.id, a.hostname, a.ip_address, v.ip_address AS vm_ip, p.management_ip AS ps_ip FROM agent_hosts a
        LEFT JOIN virtual_machines v ON v.id = a.virtual_machine_id LEFT JOIN physical_servers p ON p.id = a.physical_server_id')->fetchAll();
    foreach ($hosts as $host) {
        foreach (preg_split('/[\\s,;]+/', $host['ip_address'] . ' ' . $host['vm_ip'] . ' ' . $host['ps_ip']) as $ip) {
            $ip = explode('/', $ip)[0];
            if (filter_var($ip, FILTER_VALIDATE_IP) && !str_starts_with($ip, '127.')) {
                $byIp[$ip][(int) $host['id']] = true;
            }
        }
        $name = strtolower(trim((string) $host['hostname']));
        if ($name !== '') {
            $byName[$name][(int) $host['id']] = true;
            $byName[explode('.', $name)[0]][(int) $host['id']] = true;
        }
    }
    $mark = $pdo->prepare('UPDATE agent_hosts SET syslog_at = GREATEST(COALESCE(syslog_at, ?), ?) WHERE id = ?');
    $apply = function (array $ids, array $bucket) use ($mark): void {
        if (count($ids) === 1 && !empty($bucket['at']['value'])) {
            $at = date('Y-m-d H:i:s', (int) ($bucket['at']['value'] / 1000));
            $mark->execute([$at, $at, (int) array_key_first($ids)]);
        }
    };
    foreach ($result['aggregations']['ip']['buckets'] ?? [] as $bucket) {
        $apply($byIp[(string) ($bucket['key_as_string'] ?? $bucket['key'])] ?? [], $bucket);
    }
    foreach ($result['aggregations']['name']['buckets'] ?? [] as $bucket) {
        $name = strtolower((string) $bucket['key']);
        $apply($byName[$name] ?? $byName[explode('.', $name)[0]] ?? [], $bucket);
    }
    setting_set('siem_hostlog_at', date('Y-m-d H:i:s', $started));
}

/**
 * Zdarzenia mod_security z serwerów WWW (siem/logstash/pipeline/scripts/web.rb): portal sam robi z nich incydenty.
 * Jeden otwarty incydent na regułę i serwer zbiera kolejne trafienia (licznik). Próba skanowania ma niski poziom,
 * ale jest zgłaszana zawsze - to świadomie włączona pułapka (domyślna strona dla adresu IP, opis w Pomocy).
 */
const SIEM_WEB_EVENTS = [
    'web_scan' => ['SIEMDB: próba skanowania serwera WWW (wejście na adres IP)', 'low', true],
    'web_attack' => ['SIEMDB: mod_security - atak na serwer WWW', 'medium', false],
    'web_download' => ['SIEMDB: serwer WWW oddał wrażliwy plik', 'high', false],
    'web_exploit' => ['SIEMDB: próba włamania na serwer WWW', 'high', false],
    'web_probe' => ['SIEMDB: ataki na serwer WWW z jednego adresu', 'medium', false],
    'web_login' => ['SIEMDB: wiele prób logowania na stronie WWW', 'medium', false],
    'web_notfound' => ['SIEMDB: skanowanie adresów serwera WWW', 'medium', false],
    'web_crawl' => ['SIEMDB: skanowanie adresów serwera WWW', 'medium', false],
];

/** Zdarzenia z access.log, które są incydentem dopiero od progu trafień z jednego adresu: zdarzenie => [ustawienie, domyślnie]. */
const SIEM_WEB_THRESHOLDS = ['web_exploit' => ['siem_web_exploit_hits', 1], 'web_probe' => ['siem_web_probe_hits', 5], 'web_login' => ['siem_web_login_hits', 20],
    'web_notfound' => ['siem_web_notfound_hits', 30]];

/** Zdarzenia, które trafiają do incydentu innej reguły: błędy 404 i seria różnych adresów to jedno skanowanie. */
const SIEM_WEB_RULE = ['web_notfound' => 'web_crawl'];

/** Ten sam atak widziany dwa razy (mod_security w error.log i ładunek w access.log) ma jeden incydent na adres źródłowy. */
const SIEM_WEB_SAME_ATTACK = ['web_attack', 'web_exploit'];

function siem_web_log_sync(): void
{
    $pdo = db();
    $since = max(strtotime((string) setting_get('siem_weblog_at', '')) ?: 0, time() - 86400);
    $started = time();
    $min = SIEM_LEVELS[(string) setting_get('siem_min_level', 'medium')] ?? 2;
    $events = array_keys(array_filter(SIEM_WEB_EVENTS, fn ($e) => $e[2] || SIEM_LEVELS[$e[1]] >= $min));
    if ($events && siem_call('HEAD', 'siem-tools')[0] === 200) {
        $seen = $pdo->prepare('INSERT IGNORE INTO siem_findings (finding_id) VALUES (?)');
        // Przy zalewie zdarzeń (skaner) jedno przejście nie obejmuje wszystkiego: następne zaczyna tam, gdzie to skończyło,
        // żeby atak wysłany w cieniu skanowania też dostał incydent.
        $after = json_decode((string) setting_get('siem_weblog_cursor', ''), true) ?: null;
        $more = false;
        for ($page = 0; $page < 20; $page++) {
            $more = false;
            $hits = siem_request('POST', 'siem-tools/_search', ['size' => 500, 'sort' => [['@timestamp' => 'asc'], ['_id' => 'asc']],
                'query' => ['bool' => ['filter' => [['range' => ['@timestamp' => ['gte' => gmdate('Y-m-d\TH:i:s\Z', $since - 300)]]], ['terms' => ['event_name' => $events]]]]]]
                + ($after ? ['search_after' => $after] : []))['hits']['hits'] ?? [];
            foreach ($hits as $hit) {
                $after = $hit['sort'];
                $seen->execute([mb_substr('web:' . $hit['_id'], 0, 80)]);
                if ($seen->rowCount() > 0) {
                    isset(SIEM_WEB_THRESHOLDS[$hit['_source']['event_name'] ?? '']) ? siem_web_threshold($hit['_source']) : siem_web_incident($hit['_source']);
                }
            }
            if (count($hits) < 500) {
                break;
            }
            $more = true;
        }
        setting_set('siem_weblog_cursor', $more && $after ? json_encode($after) : null);
        if ($more) {
            return;     // okno czasu przesunie się dopiero po dogonieniu zaległości
        }
    }
    setting_set('siem_weblog_at', date('Y-m-d H:i:s', $started));
}

/** Trafienie liczone do progu: otwarty incydent tego adresu zbiera je od razu, nowy powstaje po przekroczeniu progu w oknie czasu. */
function siem_web_threshold(array $doc): void
{
    static $memo = [];
    $event = (string) $doc['event_name'];
    $source = (string) ($doc['source']['ip'] ?? '');
    if (!filter_var($source, FILTER_VALIDATE_IP)) {
        return;
    }
    [$setting, $default] = SIEM_WEB_THRESHOLDS[$event];
    $need = max(1, setting_int($setting, $default));
    $host = (string) ($doc['host']['name'] ?? '');
    if ($need === 1) {
        siem_web_incident($doc);
        return;
    }
    $open = db()->prepare("SELECT COUNT(*) FROM siem_incidents WHERE rule_id = ? AND source_ip = ? AND COALESCE(host_name, '') = ? AND status NOT IN ('closed', 'mitigated', 'accepted')");
    $open->execute(['web-' . (SIEM_WEB_RULE[$event] ?? $event), $source, $host]);
    if ($open->fetchColumn()) {
        siem_web_incident($doc);
        return;
    }
    $to = strtotime((string) ($doc['@timestamp'] ?? '')) ?: time();
    // Seria z jednego adresu: po pierwszym zapytaniu do OpenSearch kolejne trafienia z tej samej minuty liczone są w pamięci.
    $key = $event . '|' . $source . '|' . $host;
    if (isset($memo[$key]) && $to >= $memo[$key][1] && $to - $memo[$key][1] < 60) {
        $count = ++$memo[$key][0];
    } else {
        $filter = [['term' => ['event_name' => $event]], ['match' => ['source.ip' => $source]],
            ['range' => ['@timestamp' => ['gt' => gmdate('Y-m-d\TH:i:s\Z', $to - 60 * max(1, setting_int('siem_web_minutes', 10))), 'lte' => gmdate('Y-m-d\TH:i:s\Z', $to + 1)]]]];
        if ($host !== '') {
            $filter[] = ['match_phrase' => ['host.name' => $host]];
        }
        $count = (int) (siem_request('POST', 'siem-tools/_count', ['query' => ['bool' => ['filter' => $filter]]])['count'] ?? 0);
        if (count($memo) > 2000) {
            $memo = [];
        }
        $memo[$key] = [$count, $to];
    }
    if ($count >= $need) {
        unset($memo[$key]);
        siem_web_incident($doc, $count);
    }
}

function siem_web_incident(array $doc, int $hits = 1): void
{
    $event = (string) ($doc['event_name'] ?? '');
    [$title, $level] = SIEM_WEB_EVENTS[$event] ?? [null, null];
    if ($title === null) {
        return;
    }
    $rule = 'web-' . (SIEM_WEB_RULE[$event] ?? $event);
    $host = mb_substr((string) ($doc['host']['name'] ?? ''), 0, 190);
    $ip = mb_substr((string) ($doc['host']['ip'] ?? ''), 0, 80);
    [$entityType, $entityId] = siem_find_element((string) ($doc['host']['uid'] ?? ''), $host, $ip);
    $source = (string) ($doc['source']['ip'] ?? '');
    $source = filter_var($source, FILTER_VALIDATE_IP) ? $source : '';
    if ($source !== '' && in_array($event, SIEM_WEB_SAME_ATTACK, true)) {
        $same = db()->prepare("SELECT rule_id, rule_name FROM siem_incidents WHERE rule_id IN ('web-" . implode("', 'web-", SIEM_WEB_SAME_ATTACK) . "') AND source_ip = ? AND COALESCE(host_name, '') = ?"
            . " AND status NOT IN ('closed', 'mitigated', 'accepted') ORDER BY id DESC LIMIT 1");
        $same->execute([$source, $host]);
        if ($row = $same->fetch(PDO::FETCH_ASSOC)) {
            [$rule, $title] = [(string) $row['rule_id'], (string) $row['rule_name']];
        }
    }
    siem_incident_raise(['rule_id' => $rule, 'rule_name' => $title, 'level' => $level, 'log_type' => 'others_application',
        'tags' => in_array($event, ['web_scan', 'web_notfound', 'web_crawl'], true) ? 'attack.reconnaissance attack.t1595' : 'attack.initial_access attack.t1190',
        'host' => $host, 'ip' => $ip, 'entity_type' => $entityType, 'entity_id' => $entityId, 'source' => $source,
        'sample' => $doc, 'hits' => $hits, 'at' => date('Y-m-d H:i:s', strtotime((string) ($doc['@timestamp'] ?? '')) ?: time())]);
}

/** Polecenia włączające wysyłkę logów systemowych serwera Linux do SIEM (rsyslog, TCP, z kolejką na dysku). */
function siem_host_syslog_commands(array $endpoint): string
{
    $host = $endpoint['host'] !== '' ? $endpoint['host'] : 'ADRES';
    $port = (int) $endpoint['port'];
    return "command -v rsyslogd >/dev/null || { apt-get install -y rsyslog || dnf install -y rsyslog || yum install -y rsyslog; }\n"
        . "cat > /etc/rsyslog.d/90-siemdb.conf <<'EOF'\n"
        . "# Format RFC 5424: czas ze strefą, więc SIEM pokazuje go dobrze także dla serwera w innej strefie (np. UTC).\n"
        . "*.* action(type=\"omfwd\" target=\"{$host}\" port=\"{$port}\" protocol=\"tcp\" template=\"RSYSLOG_SyslogProtocol23Format\"\n"
        . "    queue.type=\"LinkedList\" queue.filename=\"siemdb_fwd\" queue.maxDiskSpace=\"256m\"\n"
        . "    queue.saveOnShutdown=\"on\" action.resumeRetryCount=\"-1\")\n"
        . "EOF\n"
        . "rsyslogd -N1 && systemctl enable rsyslog && systemctl restart rsyslog\n"
        . "logger -t siemdbtest \"SIEMDB: test wysyłki logów\"\n";
}

/** Część „Logi systemowe do SIEM” w zakładce Bezpieczeństwo. */
function render_host_syslog_status(array $host): string
{
    if (!siem_configured()) {
        return '';
    }
    $endpoint = syslog_portal_endpoint();
    $at = $host['syslog_at'] ?? null;
    $fresh = $at && strtotime((string) $at) > time() - 86400;
    $siem = user_is_admin_role() ? ' <a href="index.php?page=siem#endpoints">' . te('Ustawienia → SIEM') . '</a>' : '';
    ob_start(); ?>
    <h5 class="mt-3"><i class="fas fa-stream mr-1"></i><?= te('Logi systemowe do SIEM') ?></h5>
    <p class="mb-2"><?= $fresh ? badge(t('przychodzą'), 'success') . ' ' . te('ostatni') . ': ' . e((string) $at)
        : badge(t('nie przychodzą'), 'warning') . ($at ? ' ' . te('ostatni') . ': ' . e((string) $at) : '') . ' ' . ($host['security_at'] !== null
            ? te('Agent przysyła tylko logowania SSH, sudo i zmiany kont. Reszta logów systemu (systemd, jądro, usługi), którą sprawdzają reguły detekcji Linuksa, do SIEM nie trafia.')
            : te('Bez nich SIEM nie zobaczy logowań SSH, sudo ani błędów systemu tego hosta – reguły detekcji nie mają czego sprawdzać.')) ?></p>
    <?php if ($endpoint['host'] === ''): ?><p class="text-warning mb-2"><?= te('Portal nie zna swojego adresu w sieci. Administrator wpisuje go w ustawieniach.') ?><?= $siem ?></p><?php endif; ?>
    <details<?= $fresh ? '' : ' open' ?>><summary><?= te('Polecenia do uruchomienia na tym hoście jako root') ?></summary>
        <pre class="code-box js-copy mt-2 mb-1" title="<?= te('Kliknij, aby skopiować') ?>"><?= e(siem_host_syslog_commands($endpoint)) ?></pre>
        <p class="small text-muted mb-0"><?= te('Wysyła wszystkie logi systemu do rsysloga portalu ({addr}) po TCP. Gdy portal jest niedostępny, logi czekają na dysku hosta (do 256 MB). Ostatnie polecenie wysyła wpis testowy – stan zmieni się na „przychodzą” po kilku minutach. Logi idą bez szyfrowania, więc tylko siecią wewnętrzną albo przez VPN.', ['addr' => ($endpoint['host'] !== '' ? $endpoint['host'] : t('adres nieustawiony')) . ':' . $endpoint['port']]) ?></p>
    </details>
    <?php
    return (string) ob_get_clean();
}

/** Co robi narzędzie i co się stanie po włączeniu - pokazywane przy polu wyboru. */
function siem_tool_hint(string $tool): string
{
    return [
        'auth' => t('Udane i nieudane logowania SSH, użycie sudo, zmiany kont. Niczego nie instaluje.'),
        'auditd' => t('Zapisuje polecenia użytkowników i serwera WWW oraz zmiany kont, sudo, SSH i crona. Dokłada własny plik reguł.'),
        'aide' => t('Raz na dobę sprawdza, czy zmieniły się pliki w /etc, /boot i katalogach z programami.'),
        'lynis' => t('Raz w tygodniu ocenia zabezpieczenia systemu (wynik od 0 do 100).'),
        'openscap' => t('Raz w tygodniu sprawdza zgodność z profilem bezpieczeństwa dystrybucji.'),
        'mac' => t('Wyłączony SELinux przejdzie w tryb samego logowania (permissive), nigdy blokowania. Działa po restarcie hosta, którego agent nie robi sam.'),
        'suricata' => t('Analizuje ruch na głównej karcie sieciowej i zgłasza podejrzany. Tylko obserwuje. Potrzebuje około 500 MB RAM.'),
        'clamav' => t('Raz na dobę szuka złośliwych plików w katalogach domowych, WWW i tymczasowych. Na czas skanu zajmuje około 1,5 GB RAM.'),
        'usbguard' => t('Zgłasza nowe urządzenia USB. Niczego nie blokuje.'),
        'falco' => t('Wykrywa podejrzane zachowanie w kontenerach. Pakiet jest tylko w repozytorium producenta – najpierw dodaj je na hoście.'),
        'osquery' => t('Wyniki własnych zapytań osquery. Pakiet jest tylko w repozytorium producenta – najpierw dodaj je na hoście.'),
        'wazuh' => t('Tylko odczyt alertów, jeśli Wazuh jest już na hoście. Portal go nie instaluje, bo wymaga własnego serwera.'),
        'waf' => t('Dla Apache albo nginx: mod_security z regułami OWASP CRS w trybie samego wykrywania – niczego nie blokuje. Ataki na strony (SQL injection, XSS, skanery) trafiają do SIEM jako incydenty. Przed zmianą sprawdza konfigurację serwera i cofa ją, gdy test nie przejdzie.'),
        'fail2ban' => t('Wykrywa adresy, które zgadują hasła SSH albo atakują serwer WWW, i zgłasza je do SIEM. Działa w trybie samego zgłaszania – żadnego adresu nie blokuje.'),
    ][$tool] ?? '';
}

/* ====================== Odbiór danych od agenta ====================== */

/**
 * Przyjmuje raport trybu --security i oddaje odpowiedź dla agenta.
 * Format: linie "klucz<TAB>wartości". Wyjątek = agent nie przesuwa swoich znaczników i przyśle te same linie ponownie.
 */
function siem_tools_ingest(string $raw): array
{
    if (strlen($raw) > SIEM_TOOL_LOG_LIMIT) {
        throw new RuntimeException('too_large');
    }
    siem_auth_window_pending(null);     // resztki po raporcie, którego nie udało się przekazać dalej
    $meta = ['uid' => '', 'host' => '', 'ip' => ''];
    $tools = $results = $logs = $ctLogs = [];
    foreach (explode("\n", $raw) as $line) {
        $part = explode("\t", rtrim($line, "\r"), 3);
        if (isset($part[2]) && $part[0] === 'log' && isset(SIEM_TOOLS[$part[1]])) {
            $logs[$part[1]][] = $part[2];
        } elseif (isset($part[2]) && $part[0] === 'ctlog' && preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/', $part[1])) {
            $ctLogs[$part[1]][] = $part[2];
        } elseif (isset($part[2]) && $part[0] === 'tool' && isset(SIEM_TOOLS[$part[1]])) {
            $tools[$part[1]] = array_pad(explode("\t", $part[2], 5), 5, '');
        } elseif (isset($part[2]) && $part[0] === 'result' && isset(SIEM_TOOLS[$part[1]])) {
            $results[$part[1]] = mb_scrub(mb_substr($part[2], 0, 2000));
        } elseif (isset($part[1]) && array_key_exists($part[0], $meta)) {
            $meta[$part[0]] = mb_substr(mb_scrub(trim($part[1])), 0, 190);
        }
    }
    $pdo = db();
    $uid = agent_clean_uid($meta['uid']);
    if (agent_block_lookup($pdo, $uid, agent_host_key($meta['host'], $meta['ip']))) {
        throw new AgentBlockedException('Agent został usunięty w panelu i jest zablokowany.');
    }
    $stmt = $pdo->prepare('SELECT id, hostname, ip_address FROM agent_hosts WHERE agent_uid = ? ORDER BY last_seen_at DESC LIMIT 1');
    $stmt->execute([$uid]);
    $host = $uid !== '' ? $stmt->fetch() : false;
    if (!$host) {
        throw new RuntimeException('unknown_host');      // najpierw zwykły skan - on zakłada hosta w ewidencji
    }
    $hostId = (int) $host['id'];
    $pdo->prepare('UPDATE agent_hosts SET security_at = NOW() WHERE id = ?')->execute([$hostId]);

    $save = $pdo->prepare('INSERT INTO siem_host_tools (agent_host_id, tool, installed, version, running, state, detail, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, NOW())
        ON DUPLICATE KEY UPDATE installed = VALUES(installed), version = VALUES(version), running = VALUES(running), state = VALUES(state), detail = VALUES(detail), updated_at = NOW()');
    foreach ($tools as $tool => [$installed, $version, $running, $state, $detail]) {
        $save->execute([$hostId, $tool, $installed === '1' ? 1 : 0, mb_substr(mb_scrub($version), 0, 80) ?: null, $running === '' ? null : ($running === '1' ? 1 : 0),
            preg_match('/^[a-z_]{1,20}$/', $state) ? $state : null, mb_substr(mb_scrub($detail), 0, 500) ?: null]);
    }
    $saveResult = $pdo->prepare('UPDATE siem_host_tools SET result = ?, result_at = NOW() WHERE agent_host_id = ? AND tool = ?');
    foreach ($results as $tool => $text) {
        $saveResult->execute([$text, $hostId, $tool]);
    }

    $wanted = siem_tools_for($hostId);
    $cfg = logs_syslog_config();
    $ctNames = containers_log_names($hostId);
    if ($cfg !== null && ($logs || $ctLogs)) {
        $docs = [];
        foreach ($logs as $tool => $lines) {
            if (($wanted[$tool]['wanted'] ?? null) !== 0) {
                array_push($docs, ...siem_tool_docs($tool, $lines, $hostId));
            }
        }
        // Logi kontenerów: tylko tych, które ktoś zaznaczył przy hoście.
        array_push($docs, ...containers_log_docs(array_intersect_key($ctLogs, array_flip($ctNames))));
        siem_forward($cfg, $docs, ['name' => $meta['host'] ?: (string) $host['hostname'], 'uid' => $uid, 'ip' => filter_var($meta['ip'], FILTER_VALIDATE_IP) ? $meta['ip'] : null]);
    }
    siem_auth_window_commit();      // dopiero po udanej wysyłce: agent ponowi te same linie i liczyłyby się drugi raz
    $list = [];
    foreach ($wanted as $tool => $row) {
        if ($row['wanted'] !== null) {
            $list[] = $tool . '=' . ($row['wanted'] ? 'on' : 'off') . ':' . (int) $row['revision'];
        }
    }
    return ['ok' => true, 'collect' => $cfg !== null ? 1 : 0, 'tools' => implode(' ', $list), 'containers' => $cfg !== null ? implode(' ', $ctNames) : ''];
}

/** Wysyła dokumenty do rsysloga jednym połączeniem. Brak połączenia po TCP jest wyjątkiem, żeby agent ponowił wysyłkę. */
function siem_forward(array $cfg, array $docs, array $host): void
{
    if (!$docs) {
        return;
    }
    $tcp = $cfg['proto'] === 'tcp';
    $socket = @stream_socket_client(($tcp ? 'tcp' : 'udp') . '://' . $cfg['host'] . ':' . $cfg['port'], $errno, $errstr, 3.0);
    if ($socket === false) {
        throw new RuntimeException('syslog_unreachable');
    }
    stream_set_timeout($socket, 5);
    $name = substr(preg_replace('/[^A-Za-z0-9.\-]/', '', $host['name']) ?: 'host', 0, 60);
    $limit = $tcp ? 60000 : 8000;
    foreach ($docs as $doc) {
        $doc = ['host' => array_filter($host)] + $doc;
        $doc['message'] = siem_mask(mb_substr((string) ($doc['message'] ?? ''), 0, 2000));
        $json = json_encode($doc, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        if (strlen((string) $json) > $limit) {
            unset($doc['auditd'], $doc['user'], $doc['files']);
            $doc['message'] = mb_substr($doc['message'], 0, 1000);
            $doc['process']['command_line'] = mb_substr((string) ($doc['process']['command_line'] ?? ''), 0, 2000);
            $json = json_encode($doc, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        }
        $packet = '<134>' . date('M d H:i:s') . ' ' . $name . ' siemdb-agent: ' . $json . ($tcp ? "\n" : '');
        for ($sent = 0; $sent < strlen($packet); $sent += $wrote) {
            $wrote = @fwrite($socket, $tcp ? substr($packet, $sent) : $packet);
            if (!$wrote) {
                fclose($socket);
                throw new RuntimeException('syslog_unreachable');
            }
        }
    }
    fclose($socket);
}

/** Zasłania hasła podane w wierszu poleceń. */
function siem_mask(string $text): string
{
    // "haslo=x", "haslo: x" albo "--password x"; sama spacja bez myślnika to zwykły tekst ("Failed password for root").
    $text = (string) preg_replace('/((?:pass(?:word|wd)?|pwd|token|secret|api[_-]?key)\s*[=:]\s*|--?(?:pass(?:word|wd)?|pwd|token|secret|api[_-]?key)[\s\x00]+)("[^"]*"|\'[^\']*\'|[^\s\x00]+)/i', '$1***', $text);
    $text = (string) preg_replace('/\b(mysql\w*|mariadb\w*|sshpass)\b(.*?[\s\x00]-p)([^\s\x00]+)/is', '$1$2***', $text);
    return (string) preg_replace('~(\w+://[^\s:/@]+:)[^\s@/]+@~', '$1***@', $text);
}

/* ====================== Surowe linie → dokumenty ====================== */

function siem_tool_docs(string $tool, array $lines, int $hostId = 0): array
{
    $docs = match ($tool) {
        'auth' => siem_docs_auth($lines, $hostId),
        'auditd' => siem_docs_audit($lines),
        'aide' => siem_docs_aide($lines),
        default => array_values(array_filter(array_map(fn ($line) => siem_doc_line($tool, $line), $lines))),
    };
    foreach ($docs as &$doc) {
        $doc += ['@timestamp' => gmdate('Y-m-d\TH:i:s\Z'), 'index_kind' => 'tools', 'event_tool' => $tool, 'message' => ''];
    }
    return $docs;
}

/** Jedna linia = najwyżej jedno zdarzenie. */
function siem_doc_line(string $tool, string $line): ?array
{
    $line = trim($line);
    if ($line === '') {
        return null;
    }
    $json = $line[0] === '{' ? json_decode($line, true) : null;
    switch ($tool) {
        case 'clamav':
            return preg_match('/^(.+): (\S+) FOUND$/', $line, $m) ? ['event_name' => 'malware_found', 'tool_severity' => 'critical', 'file_path' => $m[1], 'threat' => $m[2], 'message' => $line] : null;
        case 'usbguard':
            return ['event_name' => 'usb_unknown', 'tool_severity' => 'medium', 'message' => $line];
        case 'mac':
            return preg_match('/apparmor="(DENIED|ALLOWED)"|avc:\s+denied/i', $line) ? ['event_name' => 'mac_denied', 'tool_severity' => 'low', 'message' => $line] : null;
        case 'lynis':
            return ['event_name' => 'lynis_warning', 'tool_severity' => 'low', 'message' => $line];
        case 'openscap':
            return ['event_name' => 'openscap_fail', 'tool_severity' => 'low', 'message' => $line];
        case 'suricata':
            if (($json['event_type'] ?? '') !== 'alert') {
                return null;
            }
            return siem_time($json['timestamp'] ?? null) + ['event_name' => 'ids_alert', 'tool_severity' => [1 => 'high', 2 => 'medium'][(int) ($json['alert']['severity'] ?? 3)] ?? 'low',
                'message' => ($json['alert']['signature'] ?? '') . ' (' . ($json['src_ip'] ?? '') . ' → ' . ($json['dest_ip'] ?? '') . ':' . ($json['dest_port'] ?? '') . ')',
                'signature' => (string) ($json['alert']['signature'] ?? ''), 'category' => (string) ($json['alert']['category'] ?? '')]
                + siem_ip('source', $json['src_ip'] ?? null) + siem_ip('destination', $json['dest_ip'] ?? null);
        case 'falco':
            $priority = $json['priority'] ?? (preg_match('/\b(Emergency|Alert|Critical|Error|Warning|Notice)\b/', $line, $m) ? $m[1] : '');
            if ($priority === '') {
                return null;
            }
            return siem_time($json['time'] ?? null) + ['event_name' => 'falco_alert', 'tool_severity' => in_array($priority, ['Emergency', 'Alert', 'Critical', 'Error'], true) ? 'high' : ($priority === 'Warning' ? 'medium' : 'low'),
                'signature' => (string) ($json['rule'] ?? ''), 'message' => (string) ($json['output'] ?? $line)];
        case 'waf':
            return siem_doc_modsecurity($line);
        case 'fail2ban':
            if (!preg_match('/\[([A-Za-z0-9_.-]+)\]\s+(Ban|Unban)\s+([0-9a-fA-F:.]+)/', $line, $m)) {
                return null;
            }
            // Ban przy SSH dubluje regułę "wiele nieudanych logowań SSH", więc zostaje zwykłym logiem (poziom niski).
            return ['event_name' => $m[2] === 'Ban' ? 'fail2ban_ban' : 'fail2ban_unban', 'tool_severity' => $m[2] === 'Ban' && !str_starts_with($m[1], 'sshd') ? 'medium' : 'low',
                'signature' => $m[1], 'message' => $line] + siem_ip('source', $m[3]);
        case 'osquery':
            return ['event_name' => 'osquery_result', 'tool_severity' => 'low', 'signature' => (string) ($json['name'] ?? ''), 'message' => $line];
        case 'wazuh':
            if (!isset($json['rule']['level'])) {
                return null;
            }
            $level = (int) $json['rule']['level'];
            return siem_time($json['timestamp'] ?? null) + ['event_name' => 'wazuh_alert', 'tool_severity' => $level >= 12 ? 'high' : ($level >= 7 ? 'medium' : 'low'),
                'signature' => (string) ($json['rule']['id'] ?? ''), 'message' => (string) ($json['rule']['description'] ?? '')] + siem_ip('source', $json['data']['srcip'] ?? null);
    }
    return null;
}

/**
 * Linia mod_security z dziennika błędów Apache albo nginx. Atak według CRS (949110) i wejście na domyślną stronę
 * dla adresu IP to te same zdarzenia, które Logstash robi z logów wysyłanych rsyslogiem (web_attack, web_scan).
 * Wartości pól formularza są zasłaniane - mogą w nich być hasła.
 */
function siem_doc_modsecurity(string $line): ?array
{
    if (!str_contains($line, 'ModSecurity')) {
        return null;
    }
    $line = preg_replace('/\(Value: `.*?\' \)/s', '(Value: [hidden])', $line) ?? $line;
    // nginx dopisuje całe żądanie i stronę odsyłającą - parametry adresu (np. ?pass=...) zasłonięte.
    $line = preg_replace('/((?:request|referrer): "[^"?]*\?)[^" ]*/', '$1[hidden]', $line) ?? $line;
    $line = mb_substr(preg_replace('/\[data "(?:[^"\\\\]|\\\\.)*"\]/', '[data "[hidden]"]', $line) ?? $line, 0, 4000);
    $field = static fn (string $name): string => preg_match('/\[' . $name . ' "((?:[^"\\\\]|\\\\.)*)"\]/', $line, $f) ? mb_substr(stripcslashes($f[1]), 0, 2000) : '';
    $name = match (true) {
        str_contains($line, 'SIEMDB catchall') => 'web_scan',
        $field('id') === '949110' => 'web_attack',
        default => 'web_rule',
    };
    $ip = preg_match('/\[client ([0-9a-fA-F:.]+?)(?::\d+)?\]/', $line, $m) || preg_match('/, client: ([0-9a-fA-F:.]+),/', $line, $m) ? $m[1] : null;
    return ['event_name' => $name, 'event_tool' => 'modsecurity', 'tool_severity' => $name === 'web_attack' ? 'medium' : 'low', 'signature' => $field('id'),
        'message' => $line] + array_filter(['url' => array_filter(['domain' => $field('hostname'), 'path' => $field('uri')])]) + siem_ip('source', $ip);
}

function siem_time(mixed $value): array
{
    $time = is_numeric($value) ? (int) $value : ($value ? strtotime((string) $value) : false);
    return $time ? ['@timestamp' => gmdate('Y-m-d\TH:i:s\Z', $time)] : [];
}

function siem_ip(string $field, mixed $ip): array
{
    return filter_var($ip, FILTER_VALIDATE_IP) ? [$field => ['ip' => $ip]] : [];
}

// Osiem nieudanych logowań z jednego adresu w 5 minut to próba odgadnięcia hasła; udane logowanie z tego adresu
// w ciągu 15 minut od takiej serii to prawdopodobne włamanie.
const SIEM_AUTH_FAILS = 8;
const SIEM_AUTH_WINDOW = 300;
const SIEM_AUTH_SUCCESS_WINDOW = 900;

/**
 * Jedna linia sshd: ['kind' => 'fail' | 'soft' | 'ok', 'method', 'user', 'ip', 'port', 'n'] albo null.
 * fail = odrzucone hasło (liczy się każde), soft = próba bez hasła: nieznany użytkownik, zły klucz, rozłączenie przed
 * zalogowaniem (liczy się raz na połączenie) - tak wygląda zgadywanie na serwerze, który wpuszcza tylko z kluczem.
 *
 * Nazwę użytkownika wpisuje atakujący i może ona zawierać spacje, np. „x from 198.51.100.9 port 1”. Dlatego treść zaczyna się
 * zaraz po „sshd[…]:”, a adres to ostatni w linii - inaczej automatyzacja zablokowałaby adres podany przez atakującego.
 */
function siem_ssh_line(string $line): ?array
{
    if (!preg_match('/\bsshd(?:-session)?(?:\[\d+\])?:\s+(.*)$/s', rtrim($line), $m)) {
        return null;
    }
    $text = $m[1];
    $n = 1;
    if (preg_match('/^message repeated (\d{1,4}) times: \[ ?(.*)\]$/s', $text, $m)) {
        $n = max(1, (int) $m[1]);
        $text = $m[2];
    }
    $ip = '([0-9a-fA-F:.]+)';
    [$kind, $method, $user, $from, $port] = match (1) {
        preg_match("/^Failed (\\S+) for (?:invalid user )?(.*) from {$ip} port (\\d+)(?: ssh2.*)?$/s", $text, $m) => [in_array($m[1], ['publickey', 'none'], true) ? 'soft' : 'fail', $m[1], $m[2], $m[3], $m[4]],
        preg_match("/^Accepted (\\S+) for (.*) from {$ip} port (\\d+)(?: ssh2.*)?$/s", $text, $m) => ['ok', $m[1], $m[2], $m[3], $m[4]],
        preg_match("/^Invalid user (.*) from {$ip}(?: port (\\d+))?$/s", $text, $m) => ['soft', '', $m[1], $m[2], $m[3] ?? ''],
        preg_match("/^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(.*) from {$ip} port (\\d+)(?: ssh2)?(?: \\[preauth\\])?$/s", $text, $m) => ['soft', '', $m[1], $m[2], $m[3]],
        preg_match("/^(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting) (?:invalid|authenticating) user (.*) {$ip} port (\\d+)(?:: .*)?(?: \\[preauth\\])?$/s", $text, $m) => ['soft', '', $m[1], $m[2], $m[3]],
        default => [null, '', '', '', ''],
    };
    $from = preg_replace('/^::ffff:(?=\d+\.)/i', '', $from);
    return $kind !== null && filter_var($from, FILTER_VALIDATE_IP) ? ['kind' => $kind, 'method' => $method, 'user' => $user, 'ip' => $from, 'port' => $port, 'n' => $n] : null;
}

/**
 * Logi SSH i sudo. Próg nieudanych logowań liczy się w czasie, ponad paczkami agenta: paczka z crona obejmuje minutę,
 * więc liczona osobno przepuszczałaby wolniejsze zgadywanie, a udane logowanie w następnej paczce nie łączyłoby się z serią.
 * Próby z adresu publicznego sumują się też ponad hostami (kilka haseł na każdym serwerze to ten sam atak).
 * Bez $hostId (wywołanie spoza raportu agenta) liczy się sama paczka.
 */
function siem_docs_auth(array $lines, int $hostId = 0): array
{
    $docs = $hard = $soft = $names = $success = $earlier = [];
    $before = function (string $ip) use (&$earlier, $hostId): array {
        return $earlier[$ip] ??= siem_auth_window_read($hostId, $ip);
    };
    // Nieudane próby z tej paczki: każde odrzucone hasło i każde połączenie bez hasła, którego jeszcze nie policzono.
    $count = function (string $ip) use (&$hard, &$soft): int {
        return array_sum($hard[$ip] ?? []) + count(array_diff_key($soft[$ip] ?? [], $hard[$ip] ?? []));
    };
    foreach ($lines as $i => $line) {
        $line = mb_scrub($line);
        $base = ['index_kind' => 'linux', 'message' => $line];
        if (preg_match('/\bsshd(?:-session)?(?:\[\d+\])?:\s/', $line)) {
            if (!$ssh = siem_ssh_line($line)) {
                continue;
            }
            ['kind' => $kind, 'ip' => $ip, 'user' => $user] = $ssh;
            if ($kind === 'ok') {
                $was = $before($ip);
                if ($count($ip) + max($was['long'], $was['long_all']) >= SIEM_AUTH_FAILS) {
                    $success[$ip] = $user;
                }
                $docs[] = $base + ['event_name' => 'ssh_login', 'auth_method' => $ssh['method'], 'user' => ['name' => $user]] + siem_ip('source', $ip);
                continue;
            }
            $port = $ssh['port'] !== '' ? 'p' . $ssh['port'] : 'l' . $i;
            if ($kind === 'fail') {
                $hard[$ip][$port] = ($hard[$ip][$port] ?? 0) + $ssh['n'];
            } else {
                $soft[$ip][$port] = true;
            }
            if ($user !== '') {
                $names[$ip][$user] = true;
            }
            $docs[] = $base + ['event_name' => $kind === 'fail' ? 'ssh_failed' : 'ssh_rejected', 'user' => ['name' => $user]] + siem_ip('source', $ip);
        } elseif (preg_match('/sudo(?:\[\d+\])?:\s+(\S+) : .*COMMAND=(.*)$/', $line, $m)) {
            $docs[] = $base + ['event_name' => 'sudo', 'user' => ['name' => $m[1]], 'sudo_command' => siem_mask($m[2])];
        } elseif (preg_match('/\b(useradd|userdel|usermod|groupadd|passwd|chpasswd)(?:\[\d+\])?:/', $line, $m)) {
            $docs[] = $base + ['event_name' => 'account_change', 'program' => $m[1]];
        }
    }
    foreach (array_unique(array_merge(array_map('strval', array_keys($hard + $soft)), array_map('strval', array_keys($success)))) as $ip) {
        $now = $count($ip);
        $was = $before($ip);
        $broken = isset($success[$ip]);
        // Trwająca seria jest zgłaszana raz na okno, nie w każdej minutowej paczce.
        $own = $now + $was['recent'] >= SIEM_AUTH_FAILS && !$was['alerted'];
        $spread = $now + $was['recent_all'] >= SIEM_AUTH_FAILS && !$was['alerted_all'];
        $series = $now > 0 && ($own || $spread);
        if ($broken || $series) {
            $total = $now + ($broken ? max($was['long'], $was['long_all']) : max($was['recent'], $was['recent_all']));
            $users = array_map(fn ($u) => mb_substr((string) $u, 0, 60), array_slice(array_values(array_unique(array_merge($was['users'], array_map('strval', array_keys($names[$ip] ?? []))))), 0, 10));
            $docs[] = ['event_name' => $broken ? 'ssh_bruteforce_success' : 'ssh_bruteforce', 'tool_severity' => $broken ? 'critical' : 'high', 'attempts' => $total,
                'message' => $total . ' failed SSH logins from ' . $ip . ' (users: ' . implode(', ', $users) . ')' . ($broken ? ', then login as ' . $success[$ip] : '')]
                + siem_ip('source', $ip);
        }
        if ($now > 0) {
            siem_auth_window_pending([$hostId, $ip, $now, mb_substr(implode("\n", array_slice(array_map('strval', array_keys($names[$ip] ?? [])), 0, 20)), 0, 500), $broken || $series ? 1 : 0]);
        }
    }
    return $docs;
}

/**
 * Wcześniejsze nieudane logowania z adresu: na ten host (recent = 5 min, long = 15 min) i na wszystkie hosty (…_all).
 * Suma ze wszystkich hostów tylko dla adresów publicznych - ten sam adres prywatny w innym segmencie to inne urządzenie.
 */
function siem_auth_window_read(int $hostId, string $ip): array
{
    $out = ['recent' => 0, 'long' => 0, 'alerted' => false, 'users' => [], 'recent_all' => 0, 'long_all' => 0, 'alerted_all' => false];
    if ($hostId <= 0) {
        return $out;
    }
    $public = (bool) filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
    $stmt = db()->prepare('SELECT agent_host_id, fails, users, alerted, created_at >= DATE_SUB(NOW(), INTERVAL ' . SIEM_AUTH_WINDOW . ' SECOND) AS fresh FROM siem_auth_fails
        WHERE source_ip = ? AND created_at >= DATE_SUB(NOW(), INTERVAL ' . SIEM_AUTH_SUCCESS_WINDOW . ' SECOND)');
    $stmt->execute([mb_substr($ip, 0, 80)]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $own = (int) $row['agent_host_id'] === $hostId;
        if (!$own && !$public) {
            continue;
        }
        foreach ($own ? ['', '_all'] : ['_all'] as $scope) {
            $out['long' . $scope] += (int) $row['fails'];
            if ((int) $row['fresh'] === 1) {
                $out['recent' . $scope] += (int) $row['fails'];
                $out['alerted' . $scope] = $out['alerted' . $scope] || (int) $row['alerted'] === 1;
            }
        }
        $out['users'] = array_merge($out['users'], array_filter(explode("\n", (string) $row['users']), fn ($u) => $u !== ''));
    }
    $out['users'] = array_values(array_unique($out['users']));
    return $out;
}

/** Kolejka wpisów licznika z bieżącego raportu: tablica dopisuje wpis, null czyści, bez argumentu oddaje i czyści. */
function siem_auth_window_pending(array|null|false $row = false): array
{
    static $rows = [];
    if (is_array($row)) {
        $rows[] = $row;
        return [];
    }
    $out = $rows;
    $rows = [];
    return $row === null ? [] : $out;
}

function siem_auth_window_commit(): void
{
    $rows = array_filter(siem_auth_window_pending(), fn ($r) => (int) $r[0] > 0);
    if (!$rows) {
        return;
    }
    $pdo = db();
    $save = $pdo->prepare('INSERT INTO siem_auth_fails (agent_host_id, source_ip, fails, users, alerted, created_at) VALUES (?, ?, ?, ?, ?, NOW())');
    foreach ($rows as $row) {
        $save->execute([(int) $row[0], mb_substr((string) $row[1], 0, 80), (int) $row[2], (string) $row[3], (int) $row[4]]);
    }
    if (random_int(1, 20) === 1) {
        $pdo->exec('DELETE FROM siem_auth_fails WHERE created_at < DATE_SUB(NOW(), INTERVAL 1 DAY)');
    }
}

/** AIDE: wszystkie zmiany z jednego sprawdzenia to jedno zdarzenie z listą plików. */
function siem_docs_aide(array $lines): array
{
    $updated = in_array('#updated', $lines, true);
    $files = array_values(array_filter($lines, fn ($l) => str_contains($l, '/')));
    if (!$files) {
        return [];
    }
    return [['event_name' => $updated ? 'file_changed_update' : 'file_changed', 'tool_severity' => $updated ? 'low' : 'high', 'files' => array_map('mb_scrub', array_slice($files, 0, 200)), 'files_count' => count($files),
        'message' => count($files) . ' changed files: ' . implode('; ', array_slice($files, 0, 20))]];
}

/** Dziennik auditd: rekordy o tym samym numerze to jedno zdarzenie. Nazwy pól są takie, jakich szukają gotowe reguły Sigma. */
function siem_docs_audit(array $lines): array
{
    $groups = [];
    foreach ($lines as $line) {
        if (preg_match('/^(?:node=\S+ )?type=(\S+) msg=audit\((\d+)\.\d+:(\d+)\):\s*(.*)$/s', $line, $m)) {
            $groups[$m[2] . ':' . $m[3]][] = [$m[1], (int) $m[2], explode("\x1d", $m[4])[0] . (str_ends_with($line, ' siemdb_own=1') && str_contains($m[4], "\x1d") ? ' siemdb_own=1' : '')];
        }
    }
    $docs = [];
    foreach ($groups as $records) {
        $types = $paths = $args = $audit = [];
        $doc = ['index_kind' => 'linux', 'event_name' => 'audit', '@timestamp' => gmdate('Y-m-d\TH:i:s\Z', $records[0][1])];
        $process = [];
        $keep = false;
        $text = '';
        foreach ($records as [$type, , $body]) {
            $types[] = $type;
            preg_match_all('/(\w+)=("[^"]*"|\'[^\']*\'|\S+)/', $body, $found, PREG_SET_ORDER);
            $kv = [];
            foreach ($found as [, $k, $v]) {
                $kv[$k] = $v;
            }
            if ($type === 'SYSCALL') {
                $key = siem_audit_value($kv['key'] ?? '(null)');
                $keep = $keep || ($key !== '' && $key !== '(null)');
                $process['exe'] = siem_audit_value($kv['exe'] ?? '');
                $process['pid'] = (int) ($kv['pid'] ?? 0);
                $process['real_user'] = ['id' => (string) ($kv['uid'] ?? '')];
                $audit += ['exe' => $process['exe'], 'comm' => siem_audit_value($kv['comm'] ?? ''), 'uid' => (string) ($kv['uid'] ?? ''), 'auid' => (string) ($kv['auid'] ?? '')];
                // Znacznik dopisany przez agenta: polecenie z sesji skanu SIEMDB (siem_own_noise w siem_scanners.php).
                if (str_ends_with($body, ' siemdb_own=1')) {
                    $doc['siemdb_own'] = 'yes';
                }
                $doc += ['key' => $key, 'syscall' => (string) ($kv['syscall'] ?? ''), 'success' => (string) ($kv['success'] ?? '')];
            } elseif ($type === 'EXECVE') {
                for ($i = 0; $i < 60 && isset($kv['a' . $i]); $i++) {
                    $args[] = siem_audit_value($kv['a' . $i]);
                }
            } elseif ($type === 'PATH' && isset($kv['name'])) {
                $paths[] = siem_audit_value($kv['name']);
                $doc['nametype'][] = (string) ($kv['nametype'] ?? '');
            } elseif ($type === 'CWD') {
                $doc['cwd'] = $process['working_directory'] = siem_audit_value($kv['cwd'] ?? '');
            } elseif (in_array($type, ['ADD_USER', 'DEL_USER', 'ADD_GROUP', 'DEL_GROUP', 'USER_CHAUTHTOK', 'GRP_MGMT', 'USER_MGMT'], true) || str_starts_with($type, 'ANOM_')) {
                $keep = true;
                $text = $type . ' ' . $body;
            } elseif (in_array($type, ['AVC', 'USER_AVC'], true)) {
                $docs[] = ['event_tool' => 'mac', 'index_kind' => 'tools', 'event_name' => 'mac_denied', 'tool_severity' => 'low', 'message' => mb_scrub($body), '@timestamp' => $doc['@timestamp']]
                    + (str_ends_with($body, ' siemdb_own=1') ? ['siemdb_own' => 'yes'] : []);
            }
        }
        if (!$keep) {
            continue;
        }
        if ($args) {
            $process['command_line'] = siem_mask(mb_substr(implode(' ', $args), 0, 8000));
            $masked = siem_mask(implode("\x00", $args));
            foreach (array_slice(explode("\x00", $masked), 0, 8) as $i => $arg) {
                $i === 0 ? $audit['a0'] = $arg : $doc['a' . $i] = $arg;
            }
        }
        $doc['type'] = array_values(array_unique($types));
        if ($process) {
            $doc['process'] = $process;
        }
        if ($audit) {
            $doc['auditd'] = ['log' => $audit];
        }
        if ($paths) {
            $doc['user'] = ['filesystem' => ['name' => array_values(array_unique($paths))]];
        }
        $doc['message'] = $text ?: ($process['command_line'] ?? trim(($process['exe'] ?? '') . ' ' . implode(' ', $paths)));
        $docs[] = $doc;
    }
    return $docs;
}

/** Wartość z dziennika auditd: w cudzysłowie albo - gdy ma spacje lub znaki specjalne - zapisana szesnastkowo. */
function siem_audit_value(string $value): string
{
    if ($value !== '' && ($value[0] === '"' || $value[0] === "'")) {
        return mb_scrub(substr($value, 1, -1));
    }
    if (strlen($value) % 2 === 0 && strlen($value) >= 2 && preg_match('/^[0-9A-F]+$/', $value)) {
        return mb_scrub(str_replace("\0", ' ', (string) hex2bin($value)));
    }
    return mb_scrub($value);
}

/* ====================== Wybór narzędzi przy urządzeniu ====================== */

/** [narzędzie => wiersz] */
function siem_tools_for(int $agentHostId): array
{
    $stmt = db()->prepare('SELECT * FROM siem_host_tools WHERE agent_host_id = ?');
    $stmt->execute([$agentHostId]);
    $rows = [];
    foreach ($stmt->fetchAll() as $row) {
        $row['wanted'] = $row['wanted'] === null ? null : (int) $row['wanted'];
        $rows[$row['tool']] = $row;
    }
    return $rows;
}

/**
 * Narzędzia zalecane dla hosta: [narzędzie => powód]. Na podstawie raportu agenta - serwer WWW bez WAF, brak Fail2ban i auditd.
 * Nie zaleca tego, co administrator świadomie wyłączył.
 */
function siem_tool_advice(array $rows): array
{
    $advice = [];
    $missing = fn (string $tool) => isset($rows[$tool]) && !$rows[$tool]['installed'] && $rows[$tool]['wanted'] === null;
    if ($missing('waf') && trim((string) $rows['waf']['version']) !== '') {
        $advice['waf'] = t('Na hoście działa {server} bez WAF – ataki na strony (SQL injection, XSS, skanery) nie trafiają do SIEM.', ['server' => (string) $rows['waf']['version']]);
    }
    if ($missing('fail2ban')) {
        $advice['fail2ban'] = t('Nic nie wykrywa adresów, które zgadują hasła albo przeszukują serwer WWW.');
    }
    if ($missing('auditd')) {
        $advice['auditd'] = t('Bez auditd SIEM nie widzi poleceń użytkowników i serwera WWW ani zmian ważnych plików.');
    }
    return $advice;
}

/** Pole jest zaznaczone, gdy administrator włączył narzędzie albo gdy jest na hoście i nikt go nie wyłączył. */
function siem_tool_checked(?array $row, string $tool): bool
{
    return $row === null ? $tool === 'auth' : ($row['wanted'] === null ? (bool) $row['installed'] : $row['wanted'] === 1);
}

/** Zapisuje tylko to, co administrator zmienił. Nowy numer wersji mówi agentowi, że ma wykonać (albo powtórzyć) zmianę. */
function siem_tools_save(int $agentHostId, array $checked, ?string $apply = null): int
{
    $rows = siem_tools_for($agentHostId);
    $by = (string) (current_user()['name'] ?? '');
    $save = db()->prepare('INSERT INTO siem_host_tools (agent_host_id, tool, wanted, revision, wanted_by) VALUES (?, ?, ?, 1, ?) ON DUPLICATE KEY UPDATE wanted = VALUES(wanted), revision = revision + 1, wanted_by = VALUES(wanted_by)');
    $changed = [];
    foreach (array_keys(SIEM_TOOLS) as $tool) {
        $on = in_array($tool, $checked, true);
        $row = $rows[$tool] ?? null;
        if ($apply === $tool) {
            $on = true;
        } elseif ($apply !== null || $on === siem_tool_checked($row, $tool)) {
            continue;
        }
        $save->execute([$agentHostId, $tool, $on ? 1 : 0, $by]);
        $changed[] = $tool . ($on ? ' +' : ' -');
    }
    if ($changed) {
        log_event('data', 'siem_tools', 'Narzędzia bezpieczeństwa, agent #' . $agentHostId . ': ' . implode(', ', $changed));
    }
    return count($changed);
}

/** Raport agenta przypięty do elementu (najświeższy). */
function siem_agent_host(string $type, int $id): ?array
{
    $column = ['virtual_machines' => 'virtual_machine_id', 'physical_servers' => 'physical_server_id'][$type] ?? null;
    if ($column === null) {
        return null;
    }
    $stmt = db()->prepare("SELECT * FROM agent_hosts WHERE {$column} = ? ORDER BY security_at DESC, last_seen_at DESC LIMIT 1");
    $stmt->execute([$id]);
    return $stmt->fetch() ?: null;
}

/** Cel skanu SSH (Linux, Proxmox), przez który portal albo agent relay obsłuży narzędzia na hoście. */
function siem_ssh_target(array $host): ?array
{
    if (empty($host['scan_target_id'])) {
        return null;
    }
    $target = scan_target_load((int) $host['scan_target_id']);
    return $target && $target['connection_type'] === 'ssh' && in_array($target['device_type'], ['linux', 'proxmox'], true) ? $target : null;
}

/** Po zmianie narzędzi: skan SSH hosta od razu w kolejce (portal albo sonda / agent relay przy najbliższym połączeniu). */
function siem_tools_request_scan(array $host): bool
{
    $target = siem_ssh_target($host);
    return $target && !empty($target['enabled']) && scan_queue_request((int) $target['id']);
}

/** Stan agenta bezpieczeństwa na hoście albo polecenie, które trzeba na nim raz uruchomić. */
function render_security_status(array $host): string
{
    $active = $host['security_at'] !== null;
    ob_start(); ?>
    <?php if (!$active): ?>
        <p><?= te('Agent na tym hoście nie przysyła jeszcze danych o bezpieczeństwie. Uruchom na nim raz, jako root (token weź z menu „API i tokeny”, zakres „ingest”):') ?></p>
        <pre class="code-box"><?php $base = portal_url() ?: 'http://portal:8080'; ?>curl -fsSk "<?= e($base) ?>/agent.php?download" -o /tmp/sysmon-agent.sh
SYS_MON_URL="<?= e($base) ?>/agent.php" SYS_MON_TOKEN="TOKEN" sh /tmp/sysmon-agent.sh --security-install</pre>
        <p class="text-muted"><?= te('Możesz już teraz zaznaczyć narzędzia – agent zajmie się nimi po pierwszym połączeniu.') ?></p>
        <?php if (siem_ssh_target($host)): ?>
            <p class="text-muted"><?= te('Ten host jest skanowany przez SSH, więc nie trzeba nic na nim uruchamiać: przy skanie agent sprawdzi uprawnienia (konto root, potem sudo bez hasła, potem sudo z hasłem konta skanu) i zainstaluje zaznaczone narzędzia.') ?></p>
        <?php endif; ?>
    <?php else: ?>
        <p class="text-muted"><?= te('Ostatni kontakt agenta') ?>: <?= e($host['security_at']) ?><?= logs_syslog_config() === null ? ' · ' . te('Zdarzenia nie są wysyłane: podaj serwer syslog w Ustawieniach.') : '' ?></p>
    <?php endif; ?>
    <?php
    return (string) ob_get_clean();
}

/** Tabela narzędzi z polami wyboru (bez formularza - wstawia ją zakładka "Bezpieczeństwo" i edycja urządzenia skanowanego). */
function render_security_tools(array $host): string
{
    $rows = siem_tools_for((int) $host['id']);
    $admin = user_is_admin_role();
    $advice = siem_tool_advice($rows);
    ob_start(); ?>
    <?php if ($advice): ?>
        <div class="alert alert-info"><strong><i class="fas fa-lightbulb mr-1"></i><?= te('Zalecane dla tego hosta') ?></strong>
            <ul class="mb-0 pl-3"><?php foreach ($advice as $tool => $why): ?><li><strong><?= e(td(SIEM_TOOLS[$tool][0])) ?></strong> – <?= e($why) ?></li><?php endforeach; ?></ul>
            <small><?= te('Zaznacz je niżej i zapisz – agent zainstaluje je przy najbliższym połączeniu albo skanie. Logi idą do rsysloga SIEM.') ?></small></div>
    <?php endif; ?>
    <div class="alert alert-warning"><i class="fas fa-exclamation-triangle mr-1"></i><?= te('Zaznaczenie narzędzia, którego nie ma na hoście, doinstaluje na nim dodatkowe pakiety. Odznaczenie zatrzymuje zbieranie danych, ale niczego nie odinstalowuje.') ?></div>
    <div class="table-responsive"><table class="table table-sm">
        <thead><tr><th><?= te('Narzędzie') ?></th><th><?= te('Stan na hoście') ?></th><th><?= te('Ostatni wynik') ?></th></tr></thead>
        <tbody>
        <?php foreach (SIEM_TOOLS as $tool => [$label, $installable]): ?>
            <?php $row = $rows[$tool] ?? null; $locked = !$admin || (!$installable && $tool !== 'auth' && empty($row['installed'])); ?>
            <tr>
                <td class="text-wrap"><div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="st-<?= $tool ?>" name="tools[]" value="<?= $tool ?>"<?= siem_tool_checked($row, $tool) ? ' checked' : '' ?><?= $locked ? ' disabled' : '' ?>><label class="custom-control-label" for="st-<?= $tool ?>"><?= e(td($label)) ?></label><?= isset($advice[$tool]) ? ' ' . badge(t('zalecane'), 'info') : '' ?></div>
                    <small class="text-muted d-block pl-4"><?= e(siem_tool_hint($tool)) ?></small></td>
                <td class="text-wrap"><?= siem_tool_state($row, $tool, $admin && $installable) ?></td>
                <td class="text-wrap small"><?= !empty($row['result']) ? e(td($row['result'])) . '<br><span class="text-muted">' . e((string) $row['result_at']) . '</span>' : '<span class="text-muted">–</span>' ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table></div>
    <?php
    return (string) ob_get_clean();
}

/** Raport agenta dla urządzenia z listy skanowania: z jego skanu albo przypięty do tego samego elementu. */
function siem_agent_host_for_target(array $target): ?array
{
    if (empty($target['id'])) {
        return null;
    }
    $host = !empty($target['linked_id']) ? siem_agent_host((string) $target['linked_type'], (int) $target['linked_id']) : null;
    if (!$host) {
        $stmt = db()->prepare('SELECT * FROM agent_hosts WHERE scan_target_id = ? ORDER BY security_at DESC, last_seen_at DESC LIMIT 1');
        $stmt->execute([(int) $target['id']]);
        $host = $stmt->fetch() ?: null;
    }
    return $host && siem_tools_supported($host) ? $host : null;
}

/** Narzędzia działają tylko na Linuksie (także Proxmox). */
function siem_tools_supported(array $host): bool
{
    return !preg_match('/esxi|windows/i', (string) $host['os_name']);
}

/** Część formularza edycji urządzenia skanowanego: narzędzia bezpieczeństwa albo wyjaśnienie, czemu ich nie ma. */
function render_target_security(?array $target): string
{
    $host = $target ? siem_agent_host_for_target($target) : null;
    $linux = !$target || in_array($target['device_type'], ['linux', 'proxmox'], true);
    ob_start(); ?>
    <div class="card-body border-top" id="scan-security">
        <h5><i class="fas fa-shield-alt mr-1"></i><?= te('Bezpieczeństwo') ?></h5>
        <?php if ($host): ?>
            <?php if (user_is_admin_role()): ?><input type="hidden" name="tools_form" value="1"><?php endif; ?>
            <?= render_security_status($host) ?>
            <?= render_security_tools($host) ?>
            <?php if (!user_is_admin_role()): ?><p class="text-muted mb-0"><?= te('Narzędzia włącza i wyłącza administrator.') ?></p><?php endif; ?>
        <?php elseif ($linux): ?>
            <p class="text-muted mb-0"><?= te('Narzędzia (Lynis, auditd, AIDE i inne) wybierzesz tutaj po pierwszym udanym skanie, gdy portal pozna system hosta. Działają tylko na Linuksie.') ?></p>
        <?php else: ?>
            <p class="text-muted mb-0"><?= te('Na tym urządzeniu nie da się zainstalować narzędzi bezpieczeństwa – agent obsługuje tylko Linuksa (także Proxmox).') ?></p>
        <?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Zakładka "Bezpieczeństwo" serwera i maszyny wirtualnej. Pusta dla systemów, których agent nie obsługuje (ESXi, Windows). */
function render_security_tab(string $type, int $id): string
{
    $host = siem_agent_host($type, $id);
    if (!$host || !siem_tools_supported($host)) {
        return '';
    }
    $admin = user_is_admin_role();
    $stmt = db()->prepare('SELECT * FROM siem_incidents WHERE entity_type = ? AND entity_id = ? ORDER BY status = "closed", last_seen DESC LIMIT 30');
    $stmt->execute([$type, $id]);
    $incidents = menu_allowed('incidents') ? $stmt->fetchAll() : [];
    ob_start(); ?>
    <?= siem_render_incident_rows($incidents) ?>
    <?= render_security_status($host) ?>
    <?= render_host_syslog_status($host) ?>
    <form method="post" action="index.php?page=siem" onsubmit="return this.dataset.ok || confirm(this.dataset.confirm)" data-confirm="<?= te('Agent doinstaluje na tym hoście pakiety zaznaczonych narzędzi. Zapisać?') ?>">
        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="host_tools">
        <input type="hidden" name="entity_type" value="<?= e($type) ?>"><input type="hidden" name="entity_id" value="<?= $id ?>">
        <?= render_security_tools($host) ?>
        <?php if ($admin): ?><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button><?php else: ?><p class="text-muted"><?= te('Narzędzia włącza i wyłącza administrator.') ?></p><?php endif; ?>
    </form>
    <?php
    return (string) ob_get_clean();
}

function siem_tool_state(?array $row, string $tool, bool $canApply): string
{
    if ($tool === 'auth') {
        return siem_tool_checked($row, $tool) ? badge(t('zbierane'), 'success') : badge(t('wyłączone'), 'secondary');
    }
    $pending = $row && $row['wanted'] === 1 && !in_array($row['state'], ['ok', 'failed', 'restart'], true);
    if (!$row || ($row['updated_at'] === null && !$pending)) {
        return '<span class="text-muted">' . te('nieznany') . '</span>';
    }
    $html = match (true) {
        $row['state'] === 'failed' && $row['wanted'] === 1 => badge(t('nie udało się'), 'danger'),
        $row['state'] === 'restart' => badge(t('czeka na restart hosta'), 'warning'),
        $pending => badge(t('czeka na agenta'), 'info'),
        !$row['installed'] => badge(t('brak'), 'secondary'),
        $row['wanted'] === 0 => badge(t('wyłączone'), 'secondary'),
        $row['running'] === '0' || $row['running'] === 0 => badge(t('zainstalowane, nie działa'), 'warning'),
        default => badge(t('działa'), 'success'),
    };
    if ($row['version']) {
        $html .= ' <small class="text-muted">' . e($row['version']) . '</small>';
    }
    if ($row['detail']) {
        $html .= '<div class="small">' . e(td($row['detail'])) . '</div>';
    }
    if ($canApply && (($row['wanted'] === null && $row['installed']) || $row['state'] === 'failed')) {
        $html .= '<div class="mt-1"><button class="btn btn-xs btn-default" name="apply" value="' . e($tool) . '" onclick="this.form.dataset.ok=1">' . ($row['state'] === 'failed' ? te('Spróbuj ponownie') : te('Skonfiguruj')) . '</button>'
            . ($row['state'] === 'failed' ? '' : ' <small class="text-muted">' . te('wykryte na hoście, teraz tylko odczyt') . '</small>') . '</div>';
    }
    return $html;
}
