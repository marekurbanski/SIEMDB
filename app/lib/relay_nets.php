<?php

/**
 * Sieci agenta relay: dla każdej adresacji agenta można ustawić strefę sieciową, firmę, projekt i opis.
 * Strefa należy do sieci w ewidencji (networks.zone_id) - stąd liczą się strefy elementów.
 * Firma, projekt i opis trafiają na to, co agent znajdzie w tej sieci: wykryte hosty (i ich elementy ewidencji)
 * oraz urządzenia, które agent skanuje. Nadawane raz, jak przypisanie na urządzeniu skanowanym - to, co użytkownik
 * potem świadomie zmieni albo zdejmie, nie wraca. Puste pola niczego nie zmieniają.
 */

function migrate_relay_nets(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS relay_net_rules (
        id INT AUTO_INCREMENT PRIMARY KEY,
        agent_id VARCHAR(64) NOT NULL,
        cidr VARCHAR(43) NOT NULL,
        company_id INT NULL,
        project_id INT NULL,
        description VARCHAR(500) NULL,
        updated_by VARCHAR(190) NULL,
        updated_at DATETIME NULL,
        UNIQUE KEY uq_relay_net_rule (agent_id, cidr)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    // Komu reguła już coś nadała - żeby nadać raz i nie przywracać tego, co użytkownik zdjął.
    $pdo->exec("CREATE TABLE IF NOT EXISTS relay_net_assigned (
        rule_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (rule_id, entity_type, entity_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/** Sieci, które agent zgłasza (przeszukuje), jego sieci dodatkowe i te, dla których są już reguły. */
function relay_net_cidrs(string $agentId): array
{
    $stmt = db()->prepare('SELECT networks FROM relay_agents WHERE agent_id = ?');
    $stmt->execute([$agentId]);
    $list = preg_split('/[\s,;]+/', (string) $stmt->fetchColumn(), -1, PREG_SPLIT_NO_EMPTY);
    $stmt = db()->prepare('SELECT cidr FROM relay_net_rules WHERE agent_id = ?');
    $stmt->execute([$agentId]);
    $list = array_values(array_unique(array_merge($list, relay_extra_networks($agentId), $stmt->fetchAll(PDO::FETCH_COLUMN))));
    return array_values(array_filter($list, fn ($c) => (bool) preg_match('~^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$~', $c)));
}

/** Reguły agenta: [cidr => wiersz]. */
function relay_net_rules(string $agentId): array
{
    $stmt = db()->prepare('SELECT * FROM relay_net_rules WHERE agent_id = ?');
    $stmt->execute([$agentId]);
    $out = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $out[$row['cidr']] = $row;
    }
    return $out;
}

/** Sieć z ewidencji o tym adresie (pierwsza), albo null. */
function relay_net_network(string $cidr): ?array
{
    $stmt = db()->prepare('SELECT id, name, zone_id, company_id FROM networks WHERE cidr = ? ORDER BY id LIMIT 1');
    $stmt->execute([$cidr]);
    return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Hosty wykryte przez agenta w tej sieci: [id => wiersz]. */
function relay_net_hosts(string $agentId, string $cidr): array
{
    $stmt = db()->prepare('SELECT DISTINCT h.* FROM discovered_host_observations o JOIN discovered_hosts h ON h.id = o.discovered_host_id
        WHERE o.source_label = ? AND h.status <> "ignored"');
    $stmt->execute(['agent ' . $agentId]);
    $out = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        if (ipv4_in_cidr((string) $row['ip'], $cidr)) {
            $out[(int) $row['id']] = $row;
        }
    }
    return $out;
}

/**
 * Zapis ustawień jednej sieci agenta. $in: zone ('' = bez zmian, 'none' = bez strefy, id), company, project, description.
 * Zwraca opis tego, co się zmieniło (do komunikatu).
 */
function relay_net_save(string $agentId, string $cidr, array $in, string $user): string
{
    $pdo = db();
    if (!in_array($cidr, relay_net_cidrs($agentId), true)) {
        throw new RuntimeException(t('Agent nie ma takiej sieci.'));
    }
    $company = (int) ($in['company_id'] ?? 0);
    $project = (int) ($in['project_id'] ?? 0);
    if ($company && !isset(discovery_assign_options('companies')[$company])) {
        throw new RuntimeException(t('Wybrana firma nie istnieje.'));
    }
    if ($project) {
        $owner = scan_assign_owners()['project'][$project] ?? null;
        if ($owner === null) {
            throw new RuntimeException(t('Wybrany projekt nie istnieje.'));
        }
        if ($company && $owner && $owner !== $company) {
            throw new RuntimeException(t('Wybrany projekt nie należy do tej firmy.'));
        }
        $company = $company ?: $owner;
    }
    $description = trim(preg_replace('/\s+/u', ' ', (string) ($in['description'] ?? '')) ?? '');
    $description = $description === '' ? null : mb_substr($description, 0, 500);

    // Strefa: ustawiana na sieci w ewidencji (tworzonej, gdy jej nie ma i wybrano strefę).
    $zone = (string) ($in['zone_id'] ?? '');
    $network = relay_net_network($cidr);
    if ($zone !== '') {
        $zoneId = $zone === 'none' ? null : (int) $zone;
        if ($zoneId !== null && !isset(zones_all()[$zoneId])) {
            throw new RuntimeException(t('Nie ma takiej strefy.'));
        }
        if (!$network && $zoneId !== null) {
            $pdo->prepare('INSERT INTO networks (company_id, name, cidr, purpose, notes, zone_id) VALUES (?, ?, ?, ?, ?, ?)')
                ->execute([$company ?: null, 'Agent ' . $cidr, $cidr, 'agent-discovered', 'Sieć agenta relay ' . $agentId . '.', $zoneId]);
        } elseif ($network) {
            $pdo->prepare('UPDATE networks SET zone_id = ? WHERE id = ?')->execute([$zoneId, (int) $network['id']]);
        }
    }

    $old = relay_net_rules($agentId)[$cidr] ?? null;
    if (!$company && !$description) {
        if ($old) {
            $pdo->prepare('DELETE FROM relay_net_assigned WHERE rule_id = ?')->execute([(int) $old['id']]);
            $pdo->prepare('DELETE FROM relay_net_rules WHERE id = ?')->execute([(int) $old['id']]);
        }
        return '';
    }
    $pdo->prepare('INSERT INTO relay_net_rules (agent_id, cidr, company_id, project_id, description, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, NOW())
        ON DUPLICATE KEY UPDATE company_id = VALUES(company_id), project_id = VALUES(project_id), description = VALUES(description), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)')
        ->execute([$agentId, $cidr, $company ?: null, $project ?: null, $description, mb_substr($user, 0, 190)]);
    // Zmienione przypisanie nadajemy od nowa wszystkiemu w tej sieci (dopisuje, niczego nie zdejmuje).
    if ($old && ((int) $old['company_id'] !== $company || (int) $old['project_id'] !== $project || (string) $old['description'] !== (string) $description)) {
        $pdo->prepare('DELETE FROM relay_net_assigned WHERE rule_id = ?')->execute([(int) $old['id']]);
    }
    $count = relay_net_apply($agentId);
    return $count ? t('Przypisano elementów: {n}.', ['n' => $count]) : '';
}

/**
 * Nadaje firmę, projekt i opis z reguł agenta temu, co agent znalazł w ich sieciach, a czemu jeszcze ich nie nadał.
 * Wywoływane po zapisie reguły i po każdym wyniku od agenta. Zwraca liczbę elementów, które coś dostały.
 */
function relay_net_apply(string $agentId): int
{
    $pdo = db();
    $rules = relay_net_rules($agentId);
    if (!$rules) {
        return 0;
    }
    $done = [];
    $stmt = $pdo->prepare('SELECT a.rule_id, a.entity_type, a.entity_id FROM relay_net_assigned a JOIN relay_net_rules r ON r.id = a.rule_id WHERE r.agent_id = ?');
    $stmt->execute([$agentId]);
    foreach ($stmt as $row) {
        $done[$row['rule_id'] . ':' . $row['entity_type'] . ':' . $row['entity_id']] = true;
    }
    // Urządzenia skanowane przez agenta: [ip => [typ, id]] powiązanego elementu.
    $targets = $pdo->prepare('SELECT t.host, t.linked_type, t.linked_id FROM scan_targets t JOIN scan_probes p ON p.id = t.probe_id
        WHERE p.relay_agent_id = ? AND t.linked_type IS NOT NULL AND t.linked_id IS NOT NULL');
    $targets->execute([$agentId]);
    $targets = $targets->fetchAll(PDO::FETCH_ASSOC);

    $setCompany = $pdo->prepare('UPDATE discovered_hosts SET company_id = ? WHERE id = ? AND company_id IS NULL');
    $setDescription = $pdo->prepare('UPDATE discovered_hosts SET description = ? WHERE id = ? AND (description IS NULL OR description = "")');
    $mark = $pdo->prepare('INSERT IGNORE INTO relay_net_assigned (rule_id, entity_type, entity_id) VALUES (?, ?, ?)');
    $projects = discovery_assign_options('projects');
    $count = 0;
    foreach ($rules as $cidr => $rule) {
        $ruleId = (int) $rule['id'];
        $project = isset($projects[(int) $rule['project_id']]) ? [(int) $rule['project_id']] : [];
        $subjects = [];
        foreach (relay_net_hosts($agentId, $cidr) as $id => $host) {
            $subjects['discovered_hosts:' . $id] = ['discovered_hosts', $id, $host];
        }
        foreach ($targets as $t) {
            if (ipv4_in_cidr((string) $t['host'], $cidr) && isset(sysmon_entity_types()[$t['linked_type']])) {
                $subjects[$t['linked_type'] . ':' . (int) $t['linked_id']] = [(string) $t['linked_type'], (int) $t['linked_id'], null];
            }
        }
        foreach ($subjects as $key => [$type, $id, $host]) {
            if (isset($done[$ruleId . ':' . $key])) {
                continue;
            }
            if ($type === 'discovered_hosts') {
                if ($rule['company_id']) {
                    $setCompany->execute([(int) $rule['company_id'], $id]);
                }
                if ((string) $rule['description'] !== '') {
                    $setDescription->execute([(string) $rule['description'], $id]);
                }
                $subject = $host;
            } else {
                $subject = ['id' => 0, 'entity_type' => $type, 'entity_id' => $id];
            }
            if ($project) {
                discovery_assign_change($pdo, $subject, 'project', $project, []);
            }
            $mark->execute([$ruleId, $type, $id]);
            $done[$ruleId . ':' . $key] = true;
            $count++;
        }
    }
    if ($count) {
        discovery_assign_sync($pdo);
    }
    return $count;
}

/*
 * Sieci dodatkowe agenta: adresacje, do których agent nie ma interfejsu, ale ma trasę (routing). Agent pinguje każdy
 * adres i sprawdza porty hostów, które odpowiedziały. Adresów MAC tam nie ma - ARP nie przechodzi przez router.
 */
const RELAY_EXTRA_MIN_PREFIX = 16;
const RELAY_EXTRA_MAX_NETWORKS = 64;
const RELAY_EXTRA_MAX_ADDRESSES = 262144;   // razem cztery sieci /16

/**
 * Lista sieci z pola tekstowego: jedna w wierszu (przecinki i spacje też dzielą), tekst po # to komentarz.
 * Adres bez maski = jeden host (/32). Adres hosta z maską jest zamieniany na adres sieci. Wyjątek z opisem przy błędzie.
 * @return string[]
 */
function relay_extra_networks_parse(string $text): array
{
    return discovery_sweep_parse($text, RELAY_EXTRA_MIN_PREFIX, RELAY_EXTRA_MAX_NETWORKS, RELAY_EXTRA_MAX_ADDRESSES);
}

/** Zapisane sieci dodatkowe agenta (już sprawdzone). @return string[] */
function relay_extra_networks(string $agentId): array
{
    $stmt = db()->prepare('SELECT extra_networks FROM relay_agents WHERE agent_id = ?');
    $stmt->execute([$agentId]);
    try {
        return relay_extra_networks_parse((string) $stmt->fetchColumn());
    } catch (RuntimeException $e) {
        return [];
    }
}

/** Zapisuje sieci dodatkowe agenta. Zwraca zapisaną listę. @return string[] */
function relay_extra_networks_save(string $agentId, string $text): array
{
    $list = relay_extra_networks_parse($text);
    db()->prepare('UPDATE relay_agents SET extra_networks = ? WHERE agent_id = ?')
        ->execute([$list ? implode("\n", $list) : null, $agentId]);
    log_event('relay', 'extra_networks', 'Sieci dodatkowe agenta „' . $agentId . '”: ' . ($list ? implode(', ', $list) : 'brak'));
    return $list;
}
