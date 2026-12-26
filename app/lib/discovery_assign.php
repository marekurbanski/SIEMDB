<?php

/**
 * Przypisania wykrytych hostów: firma, projekty, tagi - pojedynczo i hurtem.
 *
 * Host bez elementu w ewidencji trzyma przypisania "na zapas" (discovered_host_assignments);
 * przechodzą one na element w chwili, gdy host zostanie utworzony albo powiązany (także automatycznie przez skan).
 * Host już powiązany pokazuje i zmienia przypisania samego elementu - żeby nie było dwóch wersji prawdy.
 * Firma jest zapisana przy hoście: elementy ewidencji nie mają własnej firmy, wynika ona z projektu.
 */

function migrate_discovery_assign(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS discovered_host_assignments (
        discovered_host_id INT NOT NULL,
        kind VARCHAR(10) NOT NULL,
        target_id INT NOT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (discovered_host_id, kind, target_id),
        INDEX idx_dha_target (kind, target_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    try {
        $pdo->exec('ALTER TABLE discovered_hosts ADD COLUMN company_id INT NULL AFTER entity_id');
    } catch (Throwable $e) {
        // kolumna już istnieje
    }
    migrate_scan_assign($pdo);
}

/** Rodzaje przypisań: kod => [tabela, mianownik, biernik l.mn.]. */
function discovery_assign_kinds(): array
{
    return [
        'project' => ['projects', t('projekt'), t('projekty')],
        'tag' => ['tags', 'tag', t('tagi')],
    ];
}

/** Operacje okna "Zmień hurtem" na liście wykrytych hostów. */
function discovery_assign_ops(): array
{
    return [
        'company_assign' => t('Firma – przypisz'),
        'company_remove' => t('Firma – usuń przypisanie'),
        'project_add' => t('Projekt – przypisz (dopisz)'),
        'project_set' => t('Projekt – zmień (zastąp dotychczasowe)'),
        'project_remove' => t('Projekt – usuń przypisanie'),
        'tag_add' => t('Tagi – dodaj'),
        'tag_remove' => t('Tagi – zdejmij'),
        'guess_confirm' => t('Rodzaj / system – potwierdź przypuszczenie (tak jak jest)'),
        'guess_assign' => t('Rodzaj / system – ustaw i potwierdź'),
        'guess_unconfirm' => t('Rodzaj / system – cofnij potwierdzenie'),
        'deep_on' => t('Skan głęboki – włącz (Tak)'),
        'deep_off' => t('Skan głęboki – wyłącz (Nie)'),
        'deep_now' => t('Skan głęboki – wykonaj teraz (jednorazowo)'),
        'merge' => t('Scal – to jedno urządzenie (wybór wpisu głównego i elementu w następnym kroku)'),
        'zone_set' => t('Strefa sieciowa – ustaw ręcznie'),
        'zone_clear' => t('Strefa sieciowa – licz z sieci (usuń ręczną)'),
    ] + (user_has('manage_inventory') ? ['scan_access' => t('Dostęp do skanowania – dodaj (SSH / Telnet / SNMP / API)'), 'purge' => t('Usuń hosty i wszystko, co z nimi związane (podgląd w następnym kroku)')] : []);
}

/**
 * Potwierdzenie przypuszczenia co do rodzaju / systemu jednego hosta (kolejne skany go nie nadpiszą).
 * $kind / $os = null: zostaje to, co jest. Zwraca false, gdy nie ma czego potwierdzać albo nic by się nie zmieniło.
 */
function discovery_guess_confirm(PDO $pdo, array $host, ?string $kind, ?string $os): bool
{
    $kinds = discovery_kinds();
    $newKind = $kind !== null && isset($kinds[$kind]) ? $kind : (string) $host['device_kind'];
    $newOs = $os !== null ? mb_substr(trim($os), 0, 120) : (string) $host['os_guess'];
    if ($newKind === '' && $newOs === '') {
        return false;   // nic nie wiadomo - nie ma czego potwierdzać
    }
    $userConfirmed = $host['os_confidence'] === 'confirmed' && !empty($host['confirmed_by']);
    if ($userConfirmed && $newKind === (string) $host['device_kind'] && $newOs === (string) $host['os_guess']) {
        return false;
    }
    $pdo->prepare('UPDATE discovered_hosts SET device_kind = ?, os_guess = ?, os_confidence = "confirmed", guess_reason = ?, confirmed_by = ?, confirmed_at = NOW() WHERE id = ?')
        ->execute([$newKind !== '' ? $newKind : null, $newOs !== '' ? $newOs : null, 'potwierdzone przez: ' . (current_user()['name'] ?? ''), (int) (current_user()['id'] ?? 0), (int) $host['id']]);
    return true;
}

/** Cofnięcie potwierdzenia: rodzaj i system zostaną ponownie ocenione przy kolejnym skanie. */
function discovery_guess_unconfirm(PDO $pdo, array $host): bool
{
    if ($host['os_confidence'] !== 'confirmed') {
        return false;
    }
    $pdo->prepare('UPDATE discovered_hosts SET os_confidence = "guess", confirmed_by = NULL, confirmed_at = NULL, guess_reason = NULL WHERE id = ?')->execute([(int) $host['id']]);
    return true;
}

/** Listy do wyboru: [id => nazwa]. */
function discovery_assign_options(string $table): array
{
    static $cache = [];
    if (!isset($cache[$table])) {
        $cache[$table] = array_column(option_rows($table), 'label', 'id');
    }
    return $cache[$table];
}

function discovery_assign_linked(array $host): ?array
{
    $type = (string) ($host['entity_type'] ?? '');
    $id = (int) ($host['entity_id'] ?? 0);
    return $type !== '' && $id > 0 && isset(sysmon_entity_types()[$type]) ? [$type, $id] : null;
}

/** Bieżące przypisania jednego hosta: ['project' => [id, ...], 'tag' => [...]]. */
function discovery_assign_current(PDO $pdo, array $host): array
{
    $out = ['project' => [], 'tag' => []];
    $linked = discovery_assign_linked($host);
    if ($linked) {
        [$type, $id] = $linked;
        $stmt = $pdo->prepare('SELECT project_id FROM project_links WHERE entity_type = ? AND entity_id = ?');
        $stmt->execute([$type, $id]);
        $out['project'] = array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
        $out['tag'] = entity_tag_ids($type, $id);
        return $out;
    }
    $stmt = $pdo->prepare('SELECT kind, target_id FROM discovered_host_assignments WHERE discovered_host_id = ?');
    $stmt->execute([(int) $host['id']]);
    foreach ($stmt as $row) {
        if (isset($out[$row['kind']])) {
            $out[$row['kind']][] = (int) $row['target_id'];
        }
    }
    return $out;
}

/** Przypisania wielu hostów naraz (lista): [host_id => ['project' => [...], 'tag' => [...]]]. */
function discovery_assign_map(PDO $pdo, array $hosts, array $containerOf = []): array
{
    $map = [];
    $byType = [];
    foreach ($hosts as $host) {
        $map[(int) $host['id']] = ['project' => [], 'tag' => []];
        $linked = discovery_assign_linked($host);
        if ($linked) {
            $byType[$linked[0]][$linked[1]][] = (int) $host['id'];
        }
    }
    foreach ($pdo->query('SELECT a.discovered_host_id, a.kind, a.target_id FROM discovered_host_assignments a') as $row) {
        $hostId = (int) $row['discovered_host_id'];
        if (isset($map[$hostId][$row['kind']])) {
            $map[$hostId][$row['kind']][] = (int) $row['target_id'];
        }
    }
    foreach ($byType as $type => $elements) {
        $badges = entity_list_badges($type);
        $tags = entity_tags_map($type);
        foreach ($elements as $elementId => $hostIds) {
            foreach ($hostIds as $hostId) {
                // powiązany host pokazuje stan elementu (zapas, jeśli jeszcze jakiś został, przejdzie przy najbliższej synchronizacji)
                $map[$hostId] = [
                    'project' => array_map('intval', array_keys($badges['projects'][$elementId] ?? [])),
                    'tag' => $tags[$elementId] ?? [],
                ];
            }
        }
    }
    // Kontener (pewne powiązanie) dziedziczy przypisania hosta, na którym działa - do widoku i filtra zakresu, bez zapisu.
    $inherit = [];
    foreach ($containerOf as $hostId => $hit) {
        if (isset($map[$hostId]) && in_array($hit['how'] ?? '', ['manual', 'mac'], true) && !discovery_assign_linked($hit['row'] ?? [])) {
            $inherit[$hit['host_type']][(int) $hit['host_id']][] = (int) $hostId;
        }
    }
    foreach ($inherit as $type => $elements) {
        if (!isset(sysmon_entity_types()[$type])) {
            continue;
        }
        $badges = entity_list_badges($type);
        $tags = entity_tags_map($type);
        foreach ($elements as $elementId => $hostIds) {
            foreach ($hostIds as $hostId) {
                $map[$hostId]['project'] = array_values(array_unique(array_merge($map[$hostId]['project'], array_map('intval', array_keys($badges['projects'][$elementId] ?? [])))));
                $map[$hostId]['tag'] = array_values(array_unique(array_merge($map[$hostId]['tag'], $tags[$elementId] ?? [])));
                $map[$hostId]['via'] = [$type, $elementId];
            }
        }
    }
    return $map;
}

/**
 * Zmiana przypisań jednego hosta: dopisuje $add, zdejmuje $remove (to, co jest w obu, zostaje).
 * Zwraca true, gdy cokolwiek się zmieniło.
 */
function discovery_assign_change(PDO $pdo, array $host, string $kind, array $add, array $remove): bool
{
    if (!isset(discovery_assign_kinds()[$kind])) {
        return false;
    }
    $current = discovery_assign_current($pdo, $host)[$kind];
    $add = array_values(array_unique(array_filter(array_map('intval', $add), fn ($id) => $id > 0)));
    $remove = array_values(array_diff(array_intersect(array_map('intval', $remove), $current), $add));
    $add = array_values(array_diff($add, $current));
    if (!$add && !$remove) {
        return false;
    }
    $linked = discovery_assign_linked($host);
    if (!$linked) {
        $insert = $pdo->prepare('INSERT IGNORE INTO discovered_host_assignments (discovered_host_id, kind, target_id) VALUES (?, ?, ?)');
        $delete = $pdo->prepare('DELETE FROM discovered_host_assignments WHERE discovered_host_id = ? AND kind = ? AND target_id = ?');
        foreach ($add as $targetId) {
            $insert->execute([(int) $host['id'], $kind, $targetId]);
        }
        foreach ($remove as $targetId) {
            $delete->execute([(int) $host['id'], $kind, $targetId]);
        }
        return true;
    }
    [$type, $id] = $linked;
    if ($kind === 'project') {
        $insert = $pdo->prepare('INSERT IGNORE INTO project_links (project_id, entity_type, entity_id) VALUES (?, ?, ?)');
        $delete = $pdo->prepare('DELETE FROM project_links WHERE project_id = ? AND entity_type = ? AND entity_id = ?');
        $key = [$type, $id];
    } else {
        $insert = $pdo->prepare('INSERT IGNORE INTO entity_tags (tag_id, entity_type, entity_id) VALUES (?, ?, ?)');
        $delete = $pdo->prepare('DELETE FROM entity_tags WHERE tag_id = ? AND entity_type = ? AND entity_id = ?');
        $key = [$type, $id];
    }
    foreach ($add as $targetId) {
        $insert->execute(array_merge([$targetId], $key));
    }
    foreach ($remove as $targetId) {
        $delete->execute(array_merge([$targetId], $key));
    }
    return true;
}

/** Przenosi przypisania "na zapas" na element ewidencji, z którym host został powiązany. Zwraca liczbę przeniesionych. */
function discovery_assign_transfer(PDO $pdo, int $hostId, string $type, int $id): int
{
    $stmt = $pdo->prepare('SELECT kind, target_id FROM discovered_host_assignments WHERE discovered_host_id = ?');
    $stmt->execute([$hostId]);
    $pending = [];
    foreach ($stmt as $row) {
        $pending[$row['kind']][] = (int) $row['target_id'];
    }
    if (!$pending) {
        return 0;
    }
    $moved = 0;
    $element = ['id' => $hostId, 'entity_type' => $type, 'entity_id' => $id];
    if (discovery_assign_linked($element)) {
        foreach (discovery_assign_kinds() as $kind => [$table]) {
            // tylko to, co nadal istnieje (projekt / tag mógł zostać w międzyczasie usunięty)
            $ids = array_values(array_intersect($pending[$kind] ?? [], array_map('intval', array_keys(discovery_assign_options($table)))));
            if ($ids) {
                discovery_assign_change($pdo, $element, $kind, $ids, []);
                $moved += count($ids);
            }
        }
    }
    $pdo->prepare('DELETE FROM discovered_host_assignments WHERE discovered_host_id = ?')->execute([$hostId]);
    return $moved;
}

/** Hosty, które skan sam dopasował do elementu, a mają jeszcze przypisania na zapas - przenosi je na element. */
function discovery_assign_sync(PDO $pdo): int
{
    $moved = 0;
    $rows = $pdo->query('SELECT DISTINCT h.id, h.entity_type, h.entity_id FROM discovered_hosts h JOIN discovered_host_assignments a ON a.discovered_host_id = h.id WHERE h.entity_type IS NOT NULL AND h.entity_id IS NOT NULL')->fetchAll();
    foreach ($rows as $row) {
        $moved += discovery_assign_transfer($pdo, (int) $row['id'], (string) $row['entity_type'], (int) $row['entity_id']);
    }
    return $moved;
}

/** Usunięcie hosta z listy: razem z przypisaniami na zapas. */
function discovery_assign_forget(PDO $pdo, int $hostId): void
{
    $pdo->prepare('DELETE FROM discovered_host_assignments WHERE discovered_host_id = ?')->execute([$hostId]);
}

/** Firmy wynikające z projektów hosta: [id => nazwa]. */
function discovery_assign_implied_companies(array $assigned): array
{
    static $owners = null;
    $owners ??= array_map('intval', db()->query('SELECT id, company_id FROM projects WHERE company_id IS NOT NULL')->fetchAll(PDO::FETCH_KEY_PAIR));
    $companies = discovery_assign_options('companies');
    $out = [];
    foreach ($assigned['project'] ?? [] as $targetId) {
        $companyId = $owners[$targetId] ?? 0;
        if ($companyId && isset($companies[$companyId])) {
            $out[$companyId] = $companies[$companyId];
        }
    }
    return $out;
}

/** Komórka "Firma": przypisana wprost albo (szarym) wynikająca z projektu. */
function render_discovery_company_cell(array $host, array $assigned): string
{
    $companies = discovery_assign_options('companies');
    $companyId = (int) ($host['company_id'] ?? 0);
    if ($companyId && isset($companies[$companyId])) {
        return entity_link('companies', $companyId, (string) $companies[$companyId]);
    }
    $implied = discovery_assign_implied_companies($assigned);
    if ($implied) {
        return '<span class="text-muted" title="' . te('Wynika z przypisanego projektu') . '">' . e(implode(', ', $implied)) . '</span>';
    }
    return '';
}

/** Komórka "Projekty". */
function render_discovery_assign_cell(array $assigned): string
{
    $html = [];
    foreach (['project' => ['projects', 'badge-primary', 'fas fa-folder']] as $kind => [$table, $class, $icon]) {
        $names = discovery_assign_options($table);
        foreach ($assigned[$kind] ?? [] as $targetId) {
            if (isset($names[$targetId])) {
                $html[] = '<a class="badge ' . $class . ' font-weight-normal" href="' . e(entity_url($table, (int) $targetId)) . '"><i class="' . $icon . ' mr-1"></i>' . e((string) $names[$targetId]) . '</a>';
            }
        }
    }
    if ($html && !empty($assigned['via'])) {
        $html[] = '<div class="small text-muted" title="' . te('Kontener ma przypisania hosta, na którym działa.') . '"><i class="fab fa-docker mr-1"></i>' . te('z hosta') . ' ' . entity_link($assigned['via'][0], (int) $assigned['via'][1]) . '</div>';
    }
    return implode(' ', $html);
}

function render_discovery_tags_cell(array $assigned): string
{
    $tags = tags_all();
    $html = [];
    foreach ($assigned['tag'] ?? [] as $tagId) {
        if (isset($tags[$tagId])) {
            $html[] = tag_badge($tags[$tagId]);
        }
    }
    return implode(' ', $html);
}

/**
 * Zmiana hurtowa na zaznaczonych hostach.
 * Zwraca ['changed' => n, 'unchanged' => n, 'skipped' => n, 'error' => ?string, 'what' => opis].
 */
function discovery_assign_bulk(PDO $pdo, array $ids, string $op, array $post): array
{
    $result = ['changed' => 0, 'unchanged' => 0, 'skipped' => 0, 'error' => null, 'what' => ''];
    if (!isset(discovery_assign_ops()[$op]) || $op === 'merge' || $op === 'purge') {
        return ['error' => t('Nieznana operacja.')] + $result;
    }
    $ids = array_values(array_unique(array_filter(array_map('intval', $ids), fn ($id) => $id > 0)));
    if (!$ids) {
        return ['error' => t('Nie zaznaczono żadnego wiersza.')] + $result;
    }
    if (count($ids) > 2000) {
        return ['error' => t('Za dużo wierszy naraz (limit 2000).')] + $result;
    }
    if ($op === 'scan_access') {
        $load = $pdo->prepare('SELECT * FROM discovered_hosts WHERE id = ?');
        $items = [];
        $seen = [];
        foreach ($ids as $id) {
            $load->execute([$id]);
            $host = $load->fetch();
            if (!$host || isset($seen[$host['ip']])) {
                $result['skipped'] += $host ? 0 : 1;
                continue;
            }
            $seen[$host['ip']] = true;
            $extra = ['notes' => 'Dodane hurtowo z listy wykrytych hostów (' . date('Y-m-d') . ').'] + discovery_scan_assign_for($pdo, $host);
            $items[] = [(string) $host['ip'], (string) ($host['hostname'] ?: $host['ip']), $extra];
        }
        $bulk = scan_access_bulk($pdo, $items, $post);
        $bulk['skipped'] += $result['skipped'];
        if ($bulk['error'] === null && $bulk['errors']) {
            $bulk['what'] .= '.' . rtrim(scan_access_bulk_errors_text($bulk), '.');
        }
        return $bulk;
    }
    [$kind, $verb] = explode('_', $op, 2);
    $apply = null;

    if ($kind === 'zone') {
        $zone = false;
        if ($verb === 'set') {
            [$zone, $error] = zones_bulk_choice($post);
            if ($error !== null) {
                return ['error' => $error] + $result;
            }
        }
        $result['what'] = $verb === 'clear' ? t('strefa sieciowa liczona z sieci') : t('strefa sieciowa ustawiona ręcznie') . ': ' . ($zone === null ? t('bez strefy') : zones_all()[$zone]['name']);
        $by = (string) (current_user()['name'] ?? '');
        // Host w ewidencji: strefa trafia na sam element (tak jak projekty i tagi), host ją przejmuje.
        $apply = function (array $host) use ($zone, $by): bool {
            if ($host['entity_id'] && in_array($host['entity_type'], ZONE_TYPES, true) && user_can('edit', (string) $host['entity_type'], (int) $host['entity_id'])) {
                $changed = zones_set_override((string) $host['entity_type'], (int) $host['entity_id'], $zone, $by);
                return zones_set_override('discovered_hosts', (int) $host['id'], false, $by) || $changed;
            }
            return zones_set_override('discovered_hosts', (int) $host['id'], $zone, $by);
        };
    } elseif ($kind === 'guess') {
        $newKind = null;
        $newOs = null;
        if ($verb === 'assign') {
            $newKind = (string) ($post['guess_kind'] ?? '');
            $newOs = trim((string) ($post['guess_os'] ?? ''));
            if (($newKind === '' || !isset(discovery_kinds()[$newKind])) && $newOs === '') {
                return ['error' => t('Wybierz rodzaj albo wpisz system.')] + $result;
            }
            $newKind = $newKind !== '' && isset(discovery_kinds()[$newKind]) ? $newKind : null;     // puste = zostaw dotychczasowy
            $newOs = $newOs !== '' ? $newOs : null;
            $result['what'] = t('ustawiono i potwierdzono') . ': ' . trim(($newKind !== null ? discovery_kinds()[$newKind] : '') . ($newOs !== null ? ' · ' . $newOs : ''), ' ·');
        } else {
            $result['what'] = $verb === 'confirm' ? t('potwierdzono przypuszczenia') : t('cofnięto potwierdzenie');
        }
        $apply = fn (array $host): bool => $verb === 'unconfirm' ? discovery_guess_unconfirm($pdo, $host) : discovery_guess_confirm($pdo, $host, $newKind, $newOs);
    } elseif ($kind === 'deep') {
        $requested = [];
        if ($verb === 'now') {
            $result['what'] = t('zlecono skan głęboki (wyniki pojawią się po kilku minutach)');
            $apply = function (array $host) use (&$requested): bool {
                if (!discovery_scannable_ip((string) $host['ip'])) {
                    return false;
                }
                $requested[] = (int) $host['id'];
                return true;
            };
        } else {
            $flag = $verb === 'on' ? 1 : 0;
            $result['what'] = $flag ? t('włączono skan głęboki') : t('wyłączono skan głęboki');
            $update = $pdo->prepare('UPDATE discovered_hosts SET deep_scan = ? WHERE id = ? AND deep_scan <> ?');
            $apply = function (array $host) use ($update, $flag): bool {
                if ($flag && !discovery_scannable_ip((string) $host['ip'])) {
                    return false;
                }
                $update->execute([$flag, (int) $host['id'], $flag]);
                return $update->rowCount() > 0;
            };
        }
    } elseif ($kind === 'company') {
        $companyId = 0;
        if ($verb === 'assign') {
            $companyId = (int) ($post['company_id'] ?? 0);
            if (!isset(discovery_assign_options('companies')[$companyId])) {
                return ['error' => t('Wybierz firmę.')] + $result;
            }
            $result['what'] = t('przypisano firmę') . ': ' . discovery_assign_options('companies')[$companyId];
        } else {
            $result['what'] = t('usunięto przypisanie firmy');
        }
        $update = $pdo->prepare('UPDATE discovered_hosts SET company_id = ? WHERE id = ? AND NOT (company_id <=> ?)');
        $apply = function (array $host) use ($update, $companyId): bool {
            $update->execute([$companyId ?: null, (int) $host['id'], $companyId ?: null]);
            return $update->rowCount() > 0;
        };
    } elseif ($kind === 'tag') {
        $tagIds = array_values(array_intersect(array_map('intval', (array) ($post['tag_ids'] ?? [])), array_map('intval', array_keys(tags_assignable()))));
        if (!$tagIds) {
            return ['error' => t('Wybierz przynajmniej jeden tag.')] + $result;
        }
        $result['what'] = ($verb === 'add' ? t('dodano tagi') . ': ' : t('zdjęto tagi') . ': ') . implode(', ', array_map(fn ($tagId) => tags_all()[$tagId]['name'], $tagIds));
        $apply = fn (array $host): bool => discovery_assign_change($pdo, $host, 'tag', $verb === 'add' ? $tagIds : [], $verb === 'add' ? [] : $tagIds);
    } else {
        [$table, $one, $many] = discovery_assign_kinds()[$kind];
        $targetId = (int) ($post[$kind . '_id'] ?? 0);
        $names = discovery_assign_options($table);
        if (!isset($names[$targetId])) {
            return ['error' => t('Wybierz') . ' ' . $one . '.'] + $result;
        }
        $result['what'] = match ($verb) {
            'add' => t('przypisano') . ' ' . $one . ': ' . $names[$targetId],
            'set' => $one . ' ' . t('zmieniono na „{target_id}” (zastępując dotychczasowe)', ['target_id' => $names[$targetId]]),
            default => t('usunięto') . ' ' . $one . ': ' . $names[$targetId],
        };
        $apply = function (array $host) use ($pdo, $kind, $verb, $targetId): bool {
            if ($verb === 'remove') {
                return discovery_assign_change($pdo, $host, $kind, [], [$targetId]);
            }
            $others = $verb === 'set' ? discovery_assign_current($pdo, $host)[$kind] : [];
            return discovery_assign_change($pdo, $host, $kind, [$targetId], $others);
        };
    }

    $load = $pdo->prepare('SELECT * FROM discovered_hosts WHERE id = ?');
    $pdo->beginTransaction();
    try {
        foreach ($ids as $id) {
            $load->execute([$id]);
            $host = $load->fetch();
            $linked = $host ? discovery_assign_linked($host) : null;
            // host powiązany: zmieniamy element ewidencji, więc obowiązuje prawo jego edycji (firma zostaje przy hoście)
            if (!$host || ($linked && !in_array($kind, ['company', 'guess', 'deep'], true) && !user_can('edit', $linked[0], $linked[1]))) {
                $result['skipped']++;
                continue;
            }
            $apply($host) ? $result['changed']++ : $result['unchanged']++;
        }
        $pdo->commit();
        if (!empty($requested)) {
            deepscan_request($pdo, $requested);
        } elseif ($kind === 'deep' && $verb === 'on' && $result['changed'] > 0) {
            deepscan_kick();
        }
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        return ['changed' => 0, 'unchanged' => 0, 'skipped' => 0, 'error' => t('Zmiana nie została zapisana') . ': ' . td($e->getMessage()), 'what' => $result['what']];
    }
    return $result;
}

/** Zapis przypisań jednego hosta z formularza w szczegółach (stan dokładnie taki, jak zaznaczono). */
function discovery_assign_save(PDO $pdo, array $host, array $post): void
{
    $companyId = (int) ($post['company_id'] ?? 0);
    $pdo->prepare('UPDATE discovered_hosts SET company_id = ? WHERE id = ?')
        ->execute([isset(discovery_assign_options('companies')[$companyId]) ? $companyId : null, (int) $host['id']]);

    $linked = discovery_assign_linked($host);
    if ($linked && !user_can('edit', $linked[0], $linked[1])) {
        throw new RuntimeException(t('Firma zapisana. Projektów i tagów nie zmieniono - nie masz prawa edycji powiązanego elementu.'));
    }
    $current = discovery_assign_current($pdo, $host);
    foreach (discovery_assign_kinds() as $kind => [$table]) {
        $allowed = array_map('intval', array_keys($kind === 'tag' ? tags_assignable() : discovery_assign_options($table)));
        $wanted = array_values(array_intersect(array_map('intval', (array) ($post[$kind . '_ids'] ?? [])), $allowed));
        // zdejmujemy tylko to, czym użytkownik może zarządzać (np. tag spoza jego uprawnień zostaje)
        discovery_assign_change($pdo, $host, $kind, $wanted, array_intersect($current[$kind], $allowed));
    }
}

/** Formularz przypisań w szczegółach hosta. */
function render_discovery_assign_form(array $host, array $assigned, string $csrf, string $returnStatus): string
{
    $companies = discovery_assign_options('companies');
    $linked = discovery_assign_linked($host);
    $implied = discovery_assign_implied_companies($assigned);
    $boxes = function (string $kind, string $table, string $label, string $empty) use ($assigned): string {
        $options = $kind === 'tag' ? array_column(tags_assignable(), 'name', 'id') : discovery_assign_options($table);
        $html = '<div class="form-group col-md-6"><label class="small mb-1">' . e($label) . '</label><div class="discovery-assign-list">';
        foreach ($options as $id => $name) {
            $html .= '<label class="bulk-tag d-block"><input type="checkbox" name="' . e($kind) . '_ids[]" value="' . (int) $id . '"' . (in_array((int) $id, $assigned[$kind] ?? [], true) ? ' checked' : '') . '> ' . e((string) $name) . '</label>';
        }
        if (!$options) {
            $html .= '<span class="text-muted small">' . $empty . '</span>';
        }
        return $html . '</div></div>';
    };
    ob_start();
    ?>
    <form method="post" class="border rounded p-3 mb-3" id="host-assign">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="host_id" value="<?= (int) $host['id'] ?>">
        <input type="hidden" name="return_status" value="<?= e($returnStatus) ?>">
        <input type="hidden" name="action" value="assign">
        <h6><i class="fas fa-building mr-1"></i><?= te('Firma, projekty, tagi') ?></h6>
        <div class="form-row">
            <div class="form-group col-md-12">
                <label class="small mb-1"><?= te('Firma') ?></label>
                <select class="form-control form-control-sm" name="company_id">
                    <option value="0"><?= $implied ? te('wynika z projektu') . ': ' . e(implode(', ', $implied)) : '- ' . te('brak') . ' -' ?></option>
                    <?php foreach ($companies as $id => $name): ?><option value="<?= (int) $id ?>" <?= (int) ($host['company_id'] ?? 0) === (int) $id ? 'selected' : '' ?>><?= e((string) $name) ?></option><?php endforeach; ?>
                </select>
            </div>
            <?= $boxes('project', 'projects', t('Projekty'), te('Brak projektów') . ' – <a href="index.php?page=entity&amp;type=projects&amp;action=new">' . te('dodaj') . '</a>.') ?>
            <?= $boxes('tag', 'tags', t('Tagi'), te('Brak tagów') . ' – <a href="index.php?page=entity&amp;type=tags&amp;action=new">' . te('dodaj') . '</a>.') ?>
        </div>
        <button class="btn btn-sm btn-success"><i class="fas fa-save mr-1"></i><?= te('Zapisz przypisanie') ?></button>
        <span class="small text-muted ml-2"><?= $linked
            ? te('Host jest w ewidencji – projekty i tagi zapisują się wprost na elemencie') . ' ' . entity_link($linked[0], $linked[1]) . '.'
            : te('Przypisanie przejdzie na element, gdy utworzysz go z tego hosta albo powiążesz z istniejącym.') ?></span>
    </form>
    <?php
    return (string) ob_get_clean();
}

/** Okno "Zmień hurtem" listy wykrytych hostów (zaznaczone wiersze wpisuje do niego tables.js). */
function render_discovery_bulk_modal(string $csrf, string $returnStatus, int $sourceId): string
{
    $select = function (string $name, array $rows, string $placeholder): string {
        $html = '<select class="form-control" name="' . e($name) . '"><option value="">' . e($placeholder) . '</option>';
        foreach ($rows as $id => $label) {
            $html .= '<option value="' . (int) $id . '">' . e((string) $label) . '</option>';
        }
        return $html . '</select>';
    };
    $tags = tags_assignable();
    ob_start();
    ?>
    <div class="modal fade" id="bulk-modal" tabindex="-1" role="dialog" aria-labelledby="bulk-modal-title" aria-hidden="true">
        <div class="modal-dialog" role="document">
            <form class="modal-content" method="post" action="index.php?page=discovery">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="bulk">
                <input type="hidden" name="return_status" value="<?= e($returnStatus) ?>">
                <input type="hidden" name="return_source" value="<?= (int) $sourceId ?>">
                <input type="hidden" name="ids" value="">
                <div class="modal-header">
                    <h5 class="modal-title" id="bulk-modal-title"><i class="fas fa-layer-group mr-2"></i><?= te('Zmiany hurtowe: wykryte hosty') ?></h5>
                    <button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button>
                </div>
                <div class="modal-body">
                    <p class="mb-3"><?= te('Zaznaczone hosty:') ?> <strong class="js-bulk-count">0</strong>.</p>
                    <div class="form-group">
                        <label for="bulk-op"><?= te('Co zmienić') ?></label>
                        <select class="form-control" id="bulk-op" name="op" required>
                            <?php foreach (discovery_assign_ops() as $code => $label): ?><option value="<?= e($code) ?>"><?= e($label) ?></option><?php endforeach; ?>
                        </select>
                    </div>
                    <div class="bulk-section" data-bulk-ops="company_assign">
                        <div class="form-group"><label><?= te('Firma') ?></label><?= $select('company_id', discovery_assign_options('companies'), '- ' . t('wybierz firmę') . ' -') ?></div>
                    </div>
                    <div class="bulk-section" data-bulk-ops="project_add project_set project_remove">
                        <div class="form-group"><label><span class="bulk-only" data-bulk-ops="project_set"><?= te('Nowy projekt') ?></span><span class="bulk-only" data-bulk-ops="project_add project_remove"><?= te('Projekt') ?></span></label><?= $select('project_id', discovery_assign_options('projects'), '- ' . t('wybierz projekt') . ' -') ?></div>
                    </div>
                    <div class="bulk-section" data-bulk-ops="tag_add tag_remove">
                        <label><?= te('Tagi') ?></label>
                        <div class="bulk-tags">
                            <?php foreach ($tags as $tag): ?>
                                <label class="bulk-tag"><input type="checkbox" name="tag_ids[]" value="<?= (int) $tag['id'] ?>"> <span class="badge badge-<?= e(isset(tag_colors()[$tag['color'] ?? '']) ? $tag['color'] : 'secondary') ?> font-weight-normal"><i class="fas fa-tag mr-1"></i><?= e($tag['name']) ?></span></label>
                            <?php endforeach; ?>
                            <?php if (!$tags): ?><span class="text-muted"><?= te('Brak tagów do przypinania – zdefiniuj je w „Ustawienia → Słowniki → Tagi”.') ?></span><?php endif; ?>
                        </div>
                    </div>
                    <div class="bulk-section" data-bulk-ops="purge">
                        <p class="text-muted small mb-0"><?= te('Otworzy się podgląd: wykryte hosty, ich elementy ewidencji (urządzenia sieciowe, serwery, wirtualizatory, maszyny VM), dostępy skanujące z hasłami, raporty agentów, hosty widziane tylko przez nie i pusta po nich adresacja. Nic nie znika przed potwierdzeniem.') ?></p>
                    </div>
                    <div class="bulk-section" data-bulk-ops="merge">
                        <p class="text-muted small mb-0"><?= te('Otworzy się „Scal ręcznie” z zaznaczonymi hostami: wskażesz wpis główny i – jeśli trzeba – element ewidencji, z którym ma zostać powiązany. Nic nie zmienia się przed potwierdzeniem.') ?></p>
                    </div>
                    <?= zones_bulk_section() ?>
                    <?php if (user_has('manage_inventory')): ?><?= render_scan_access_bulk_section() ?><?php endif; ?>
                    <div class="bulk-section" data-bulk-ops="guess_assign">
                        <div class="form-group"><label><?= te('Rodzaj') ?></label>
                            <select class="form-control" name="guess_kind">
                                <?php foreach (discovery_kinds() as $key => $label): ?><option value="<?= e($key) ?>"><?= e($key === '' ? '- ' . t('bez zmian') . ' -' : $label) ?></option><?php endforeach; ?>
                            </select>
                        </div>
                        <div class="form-group"><label><?= te('System') ?></label><input class="form-control" name="guess_os" maxlength="120" list="os-list-quick" placeholder="<?= te('puste = bez zmian') ?>"></div>
                    </div>
                    <div class="bulk-section" data-bulk-ops="guess_confirm guess_assign guess_unconfirm">
                        <p class="text-muted small mb-0"><?= te('Potwierdzone dane są zapamiętane – kolejne skany ich nie nadpisują. Hosty, o których nic nie wiadomo, zostają pominięte przy „potwierdź tak jak jest”.') ?></p>
                    </div>
                    <p class="text-muted small mt-3 mb-0"><?= te('Hosty nieznane zapamiętują przypisanie i przekazują je elementowi, gdy trafią do ewidencji. Dla hostów już będących w ewidencji projekty i tagi zmieniają się na samym elemencie.') ?></p>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-default" data-dismiss="modal"><?= te('Anuluj') ?></button>
                    <button type="submit" class="btn btn-primary"><i class="fas fa-check mr-1"></i><?= te('Zastosuj do zaznaczonych') ?></button>
                </div>
            </form>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Przypisanie ustawione na urządzeniu skanowanym: nadawane wszystkiemu, co skan znajdzie ====================== */

function migrate_scan_assign(PDO $pdo): void
{
    foreach ([
        'ALTER TABLE scan_targets ADD COLUMN assign_company_id INT NULL',
        'ALTER TABLE scan_targets ADD COLUMN assign_project_id INT NULL',
        'ALTER TABLE scan_targets ADD COLUMN assign_system_id INT NULL',
        'ALTER TABLE scan_targets ADD COLUMN assign_tag_ids VARCHAR(255) NULL',
    ] as $sql) {
        try {
            $pdo->exec($sql);
        } catch (Throwable $e) {
            // kolumna już istnieje
        }
    }
    // Komu przypisanie zostało już nadane - żeby nadać je raz i nie przywracać tego, co użytkownik potem świadomie zdjął.
    $pdo->exec("CREATE TABLE IF NOT EXISTS scan_target_assigned (
        scan_target_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (scan_target_id, entity_type, entity_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/** Przypisanie urządzenia (z wiersza bazy albo z formularza): ['company' => id, 'project' => id, 'tags' => [id, ...]]. */
function scan_assign_values(array $target): array
{
    $tags = $target['assign_tag_ids'] ?? [];
    $tags = is_array($tags) ? $tags : explode(',', (string) $tags);
    return [
        'company' => (int) ($target['assign_company_id'] ?? 0),
        'project' => (int) ($target['assign_project_id'] ?? 0),
        'tags' => array_values(array_unique(array_filter(array_map('intval', $tags), fn ($id) => $id > 0))),
    ];
}

/** Firmy projektów - do sprawdzenia, czy wybór pasuje do firmy: ['project' => [id => firma|0]]. */
function scan_assign_owners(): array
{
    return ['project' => array_map('intval', db()->query('SELECT id, company_id FROM projects')->fetchAll(PDO::FETCH_KEY_PAIR))];
}

/** Pola przypisania z formularza urządzenia, sprawdzone - gotowe do zapisu w scan_targets. Bez firmy wszystko jest puste. */
function scan_assign_from_post(array $post): array
{
    $v = scan_assign_values($post);
    $empty = ['assign_company_id' => null, 'assign_project_id' => null, 'assign_tag_ids' => null];
    if (!$v['company']) {
        return $empty;
    }
    if (!isset(discovery_assign_options('companies')[$v['company']])) {
        throw new RuntimeException(t('Wybrana firma nie istnieje.'));
    }
    $owners = scan_assign_owners();
    if ($v['project'] && (!isset($owners['project'][$v['project']]) || !in_array($owners['project'][$v['project']], [0, $v['company']], true))) {
        throw new RuntimeException(t('Wybrany projekt nie należy do tej firmy.'));
    }
    $tags = array_values(array_intersect($v['tags'], array_map('intval', array_keys(tags_all()))));
    return [
        'assign_company_id' => $v['company'],
        'assign_project_id' => $v['project'] ?: null,
        'assign_tag_ids' => $tags ? mb_substr(implode(',', $tags), 0, 255) : null,
    ];
}

/** Zmiana przypisania na urządzeniu: przy następnym skanie nowe przypisanie dostanie wszystko, co urządzenie znajdzie. */
function scan_assign_forget(PDO $pdo, int $targetId): void
{
    $pdo->prepare('DELETE FROM scan_target_assigned WHERE scan_target_id = ?')->execute([$targetId]);
}

/** Co skan "znalazł": samo urządzenie w ewidencji, jego serwer i maszyny VM oraz hosty wykryte w otoczeniu. Zwraca [[typ, id], ...]. */
function scan_assign_found(PDO $pdo, int $targetId, ?string $linkedType, ?int $linkedId): array
{
    $found = [];
    if ($linkedType && $linkedId && isset(sysmon_entity_types()[$linkedType])) {
        $found[] = [$linkedType, (int) $linkedId];
        if ($linkedType === 'hypervisors') {
            $stmt = $pdo->prepare('SELECT physical_server_id FROM hypervisors WHERE id = ?');
            $stmt->execute([(int) $linkedId]);
            $serverId = (int) $stmt->fetchColumn();
            if ($serverId > 0) {
                $found[] = ['physical_servers', $serverId];
            }
            $stmt = $pdo->prepare('SELECT id FROM virtual_machines WHERE hypervisor_id = ?');
            $stmt->execute([(int) $linkedId]);
            foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $vmId) {
                $found[] = ['virtual_machines', (int) $vmId];
            }
        }
    }
    $stmt = $pdo->prepare('SELECT DISTINCT h.id FROM discovered_host_observations o JOIN discovered_hosts h ON h.id = o.discovered_host_id WHERE o.scan_target_id = ? AND h.status <> "ignored"');
    $stmt->execute([$targetId]);
    foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $hostId) {
        $found[] = ['discovered_hosts', (int) $hostId];
    }
    return $found;
}

/**
 * Po skanie: nadaje firmę / projekt / tagi urządzenia wszystkiemu, co znalazł, a czemu jeszcze ich nie nadał.
 * Dopisuje (niczego nie zastępuje); firma trafia na wykryte hosty, które nie mają własnej. Zwraca liczbę elementów, które dostały przypisanie.
 */
function scan_assign_apply(PDO $pdo, array $target, ?string $linkedType, ?int $linkedId): int
{
    $v = scan_assign_values($target);
    $targetId = (int) ($target['id'] ?? 0);
    if (!$v['company'] || !$targetId || !isset(discovery_assign_options('companies')[$v['company']])) {
        return 0;
    }
    $add = [
        'project' => isset(discovery_assign_options('projects')[$v['project']]) ? [$v['project']] : [],
        'tag' => array_values(array_intersect($v['tags'], array_map('intval', array_keys(tags_all())))),
    ];
    $stmt = $pdo->prepare('SELECT entity_type, entity_id FROM scan_target_assigned WHERE scan_target_id = ?');
    $stmt->execute([$targetId]);
    $done = [];
    foreach ($stmt as $row) {
        $done[$row['entity_type'] . ':' . $row['entity_id']] = true;
    }
    $loadHost = $pdo->prepare('SELECT * FROM discovered_hosts WHERE id = ?');
    $setCompany = $pdo->prepare('UPDATE discovered_hosts SET company_id = ? WHERE id = ? AND company_id IS NULL');
    $mark = $pdo->prepare('INSERT IGNORE INTO scan_target_assigned (scan_target_id, entity_type, entity_id) VALUES (?, ?, ?)');
    $count = 0;
    foreach (scan_assign_found($pdo, $targetId, $linkedType, $linkedId) as [$type, $id]) {
        if (isset($done[$type . ':' . $id])) {
            continue;
        }
        if ($type === 'discovered_hosts') {
            $loadHost->execute([$id]);
            $subject = $loadHost->fetch();
            if (!$subject) {
                continue;
            }
            $setCompany->execute([$v['company'], $id]);
        } else {
            $subject = ['id' => 0, 'entity_type' => $type, 'entity_id' => $id];
        }
        foreach ($add as $kind => $ids) {
            if ($ids) {
                discovery_assign_change($pdo, $subject, $kind, $ids, []);
            }
        }
        $mark->execute([$targetId, $type, $id]);
        $done[$type . ':' . $id] = true;
        $count++;
    }
    discovery_assign_sync($pdo);
    return $count;
}

/** Pola "Firma → projekt / tagi" w formularzu urządzenia skanowanego. */
function render_scan_assign_fields(array $form): string
{
    $v = scan_assign_values($form);
    $owners = scan_assign_owners();
    $tags = tags_all();
    $options = function (string $kind, string $table, int $selected) use ($owners): string {
        $html = '<option value="0">- ' . te('bez') . ' -</option>';
        foreach (discovery_assign_options($table) as $id => $name) {
            $html .= '<option value="' . (int) $id . '" data-company="' . (int) ($owners[$kind][(int) $id] ?? 0) . '"' . ((int) $id === $selected ? ' selected' : '') . '>' . e((string) $name) . '</option>';
        }
        return $html;
    };
    ob_start();
    ?>
    <div class="border rounded p-3 mb-3" id="scan-assign">
        <div class="form-group mb-0">
            <label for="scan-assign-company"><?= te('Firma') ?> <small class="text-muted font-weight-normal">(<?= te('opcjonalnie)') ?></small></label>
            <select class="form-control" name="assign_company_id" id="scan-assign-company">
                <option value="0">- <?= te('nie przypisuj') ?> -</option>
                <?php foreach (discovery_assign_options('companies') as $id => $name): ?><option value="<?= (int) $id ?>" <?= $v['company'] === (int) $id ? 'selected' : '' ?>><?= e((string) $name) ?></option><?php endforeach; ?>
            </select>
            <div class="form-help"><?= te('Wszystko, co ten skan znajdzie – samo urządzenie, jego maszyny VM i hosty wykryte w otoczeniu – dostanie od razu to przypisanie.') ?></div>
        </div>
        <div id="scan-assign-more" class="mt-3" <?= $v['company'] ? '' : 'style="display: none"' ?>>
            <div class="form-row">
                <div class="form-group col-md-12">
                    <label for="scan-assign-project"><?= te('Projekt') ?> <small class="text-muted font-weight-normal">(<?= te('opcjonalnie)') ?></small></label>
                    <select class="form-control js-scan-assign-filtered" name="assign_project_id" id="scan-assign-project"><?= $options('project', 'projects', $v['project']) ?></select>
                </div>
            </div>
            <div class="form-group mb-0">
                <label><?= te('Tagi') ?> <small class="text-muted font-weight-normal">(<?= te('opcjonalnie)') ?></small></label>
                <div class="bulk-tags">
                    <?php foreach ($tags as $tag): ?>
                        <label class="bulk-tag"><input type="checkbox" name="assign_tag_ids[]" value="<?= (int) $tag['id'] ?>" <?= in_array((int) $tag['id'], $v['tags'], true) ? 'checked' : '' ?>> <span class="badge badge-<?= e(isset(tag_colors()[$tag['color'] ?? '']) ? $tag['color'] : 'secondary') ?> font-weight-normal"><i class="fas fa-tag mr-1"></i><?= e($tag['name']) ?></span></label>
                    <?php endforeach; ?>
                    <?php if (!$tags): ?><span class="text-muted small"><?= te('Brak tagów – zdefiniuj je w „Ustawienia → Słowniki → Tagi”.') ?></span><?php endif; ?>
                </div>
                <div class="form-help"><?= te('Lista projektów pokazuje tylko te z wybranej firmy. Przypisanie jest dopisywane raz – to, co później zmienisz ręcznie, kolejne skany zostawią w spokoju.') ?></div>
            </div>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Krótki opis przypisania pod nazwą urządzenia na liście. */
function render_scan_assign_summary(array $target): string
{
    $v = scan_assign_values($target);
    $companies = discovery_assign_options('companies');
    if (!$v['company'] || !isset($companies[$v['company']])) {
        return '';
    }
    $parts = ['<i class="fas fa-building mr-1"></i>' . e((string) $companies[$v['company']])];
    if (isset(discovery_assign_options('projects')[$v['project']])) {
        $parts[] = '<i class="fas fa-folder mr-1"></i>' . e((string) discovery_assign_options('projects')[$v['project']]);
    }
    foreach ($v['tags'] as $tagId) {
        if (isset(tags_all()[$tagId])) {
            $parts[] = '<i class="fas fa-tag mr-1"></i>' . e((string) tags_all()[$tagId]['name']);
        }
    }
    return '<div class="small text-muted" title="' . te('Nadawane wszystkiemu, co ten skan znajdzie') . '">' . implode(' · ', $parts) . '</div>';
}


/** Okno otwierane dwuklikiem na "Rodzaj / system" albo "Pewność": potwierdzenie albo poprawienie przypuszczenia bez wchodzenia w szczegóły. */
function render_discovery_guess_modal(string $csrf, string $returnStatus, int $sourceId): string
{
    ob_start();
    ?>
    <datalist id="os-list-quick"><option value="Linux"><option value="Windows"><option value="Windows Server"><option value="MikroTik RouterOS"><option value="Android"><option value="iOS"><option value="macOS"><option value="VMware ESXi"><option value="Proxmox VE"><option value="system wbudowany"></datalist>
    <div class="modal fade" id="guess-modal" tabindex="-1" role="dialog" aria-labelledby="guess-modal-title" aria-hidden="true">
        <div class="modal-dialog" role="document">
            <form class="modal-content" method="post" action="index.php?page=discovery">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="return_status" value="<?= e($returnStatus) ?>">
                <input type="hidden" name="return_source" value="<?= (int) $sourceId ?>">
                <input type="hidden" name="host_id" value="">
                <div class="modal-header">
                    <h5 class="modal-title" id="guess-modal-title"><i class="fas fa-check-double mr-2"></i><?= te('Potwierdź:') ?> <span class="js-guess-host"></span></h5>
                    <button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button>
                </div>
                <div class="modal-body">
                    <p class="mb-3"><span class="js-guess-state"></span> <span class="text-muted small js-guess-reason"></span></p>
                    <div class="form-group"><label for="guess-kind"><?= te('Rodzaj') ?></label>
                        <select class="form-control" id="guess-kind" name="device_kind">
                            <?php foreach (discovery_kinds() as $key => $label): ?><option value="<?= e($key) ?>"><?= e($label) ?></option><?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group"><label for="guess-os"><?= te('System') ?></label><input class="form-control" id="guess-os" name="os_guess" maxlength="120" list="os-list-quick"></div>
                    <p class="text-muted small mb-0"><?= te('Zostaw wartości, jeśli przypuszczenie jest trafne, albo popraw je. Po potwierdzeniu kolejne skany ich nie zmienią.') ?></p>
                </div>
                <div class="modal-footer">
                    <button type="submit" class="btn btn-success order-3" name="action" value="quick_confirm"><i class="fas fa-check mr-1"></i><?= te('Potwierdź') ?></button>
                    <button type="submit" class="btn btn-outline-secondary order-1 mr-auto js-guess-unconfirm" name="action" value="quick_unconfirm"><i class="fas fa-undo mr-1"></i><?= te('Cofnij potwierdzenie') ?></button>
                    <button type="button" class="btn btn-default order-2" data-dismiss="modal"><?= te('Anuluj') ?></button>
                </div>
            </form>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}


/* ====================== Wykryty host → urządzenie skanowane (dopisanie dostępu SSH / API) ====================== */

/** Urządzenie skanowane pod adresem tego hosta (jeśli już jest). */
function discovery_scan_target_for(PDO $pdo, array $host): ?array
{
    $stmt = $pdo->prepare('SELECT * FROM scan_targets WHERE host = ? ORDER BY id LIMIT 1');
    $stmt->execute([(string) $host['ip']]);
    return $stmt->fetch() ?: null;
}

/** Podpowiedź typu urządzenia i połączenia z tego, co skan otoczenia już wie (rodzaj, system, producent, otwarte porty). */
function discovery_scan_suggest(array $host, array $openPorts): array
{
    $types = scan_device_types();
    $text = mb_strtolower(implode(' ', [(string) $host['os_guess'], (string) $host['vendor'], (string) $host['hostname'], (string) $host['description']]));
    $type = match (true) {
        str_contains($text, 'mikrotik') || str_contains($text, 'routeros') => 'mikrotik',
        str_contains($text, 'forti') => 'fortigate',
        str_contains($text, 'esxi') => 'esxi',
        str_contains($text, 'proxmox') => 'proxmox',
        str_contains($text, 'cisco') => 'cisco',
        $host['device_kind'] === 'windows' || str_contains($text, 'windows') => 'windows',
        default => 'linux',
    };
    // połączenie: to, którego domyślny port jest otwarty (SSH ma pierwszeństwo), inaczej domyślne dla typu
    $connection = array_key_first($types[$type]['connections']);
    foreach (['ssh', 'api'] as $candidate) {
        if (isset($types[$type]['connections'][$candidate]) && in_array($types[$type]['connections'][$candidate], $openPorts, true)) {
            $connection = $candidate;
            break;
        }
    }
    return ['device_type' => $type, 'connection_type' => $connection, 'port' => $types[$type]['connections'][$connection]];
}

/** Przypisanie hosta w postaci pól urządzenia skanowanego (firma wymagana; projekt tylko pasujący do firmy). */
function discovery_scan_assign_for(PDO $pdo, array $host): array
{
    $current = discovery_assign_current($pdo, $host);
    $companyId = (int) ($host['company_id'] ?? 0);
    if (!$companyId) {
        $implied = array_keys(discovery_assign_implied_companies($current));
        $companyId = count($implied) === 1 ? (int) $implied[0] : 0;
    }
    if (!$companyId || !isset(discovery_assign_options('companies')[$companyId])) {
        return [];
    }
    $owners = scan_assign_owners();
    $project = 0;
    foreach ($current['project'] as $id) {
        if (in_array($owners['project'][$id] ?? -1, [0, $companyId], true)) {
            $project = $id;
            break;
        }
    }
    return ['assign_company_id' => $companyId, 'assign_project_id' => $project, 'assign_tag_ids' => $current['tag']];
}

/** Dodaje wykryty host do urządzeń skanowanych (dostęp z formularza w szczegółach hosta). Zwraca id urządzenia. */
function discovery_scan_add(PDO $pdo, array $host, array $post): int
{
    $existing = discovery_scan_target_for($pdo, $host);
    if ($existing) {
        throw new RuntimeException(t('Ten adres jest już na liście skanowanych urządzeń („{name}”).', ['name' => $existing['name']]));
    }
    $data = [
        'target_id' => 0,
        'device_type' => (string) ($post['device_type'] ?? ''),
        'connection_type' => (string) ($post['connection_type'] ?? ''),
        'host' => (string) $host['ip'],
        'port' => (int) ($post['port'] ?? 0),
        'username' => (string) ($post['username'] ?? ''),
        'password' => (string) ($post['password'] ?? ''),
        'name' => trim((string) ($post['name'] ?? '')) ?: ((string) $host['hostname'] ?: (string) $host['ip']),
        'verify_tls' => !empty($post['verify_tls']) ? 1 : 0,
        'discover_enabled' => !empty($post['discover_enabled']) ? 1 : 0,
        'notes' => 'Dodane z listy wykrytych hostów (' . date('Y-m-d') . ').',
    ];
    if (!empty($post['copy_assign'])) {
        $data += discovery_scan_assign_for($pdo, $host);
    }
    // Kto skanuje i hop: z formularza (podpowiedź z tego, kto wykrył host), a bez tych pól - automatycznie.
    $route = scan_access_route($pdo, (string) $host['ip']);
    $data['probe_id'] = isset($post['probe_id']) && $post['probe_id'] !== 'auto' ? (string) $post['probe_id'] : $route['probe_id'];
    $data['via_target_id'] = isset($post['via_target_id']) && $post['via_target_id'] !== 'auto' ? (int) $post['via_target_id'] : $route['via_target_id'];
    $data['snmp_version'] = (string) ($post['snmp_version'] ?? '2c');
    return agents_save_target($data, scan_device_types());
}

/** Karta "Skanowanie tego hosta" w szczegółach: stan istniejącego urządzenia albo formularz dopisania dostępu. */
function render_discovery_scan_form(PDO $pdo, array $host, array $assigned, array $openPorts, string $csrf, string $returnStatus): string
{
    $existing = discovery_scan_target_for($pdo, $host);
    ob_start();
    if ($existing) {
        $statusText = ['never' => t('jeszcze nie skanowano'), 'running' => t('skan w toku'), 'ok' => t('ostatni skan OK'), 'warning' => t('ostatni skan z uwagami'), 'error' => t('ostatni skan nieudany')][$existing['last_status']] ?? $existing['last_status'];
        $statusClass = ['ok' => 'success', 'warning' => 'warning', 'error' => 'danger', 'running' => 'info'][$existing['last_status']] ?? 'secondary';
        ?>
        <div class="border rounded p-3 mb-3" id="host-scan">
            <h6><i class="fas fa-satellite-dish mr-1"></i><?= te('Skanowanie tego hosta') ?></h6>
            <p class="mb-2"><?= te('Host jest na liście skanowanych urządzeń jako') ?> <strong><?= e($existing['name']) ?></strong>
                (<?= e(strtoupper((string) $existing['connection_type'])) ?>, <?= te('port') ?> <?= (int) $existing['port'] ?>, <?= te('login') ?> <?= e((string) $existing['username']) ?>)
                <?= !empty($existing['scan_requested_at']) ? badge(t('w kolejce'), 'info') : badge($statusText, $statusClass) ?>
                <?= $existing['last_scan_at'] ? '<span class="small text-muted">' . e(substr((string) $existing['last_scan_at'], 0, 16)) . '</span>' : '' ?></p>
            <?php if ($existing['last_status'] === 'error' && $existing['last_message']): ?><p class="small text-danger mb-2"><?= e(mb_strimwidth(td((string) $existing['last_message']), 0, 220, '…')) ?></p><?php endif; ?>
            <?php if ($existing['last_status'] === 'warning' && $existing['last_message']): ?>
                <?php
                // Wynik skanu ma postać "…podsumowanie… Uwagi: …" - uwagi pokazujemy osobno, bo to o nie chodzi przy tym statusie.
                $parts = explode('Uwagi:', (string) $existing['last_message'], 2);
                ?>
                <?php if (isset($parts[1])): ?><p class="small text-warning-dark mb-1"><i class="fas fa-exclamation-triangle mr-1"></i><strong><?= te('Uwagi:') ?></strong> <?= e(trim($parts[1])) ?></p><?php endif; ?>
                <p class="small text-muted mb-2"><?= e(mb_strimwidth(trim($parts[0]), 0, 400, '…')) ?></p>
            <?php endif; ?>
            <?php if ($existing['last_scan_at']): ?><a class="btn btn-sm btn-default" href="index.php?page=agents&amp;log=<?= (int) $existing['id'] ?>#scan-log"><i class="fas fa-file-alt mr-1"></i><?= te('Log ostatniego skanu') ?></a><?php endif; ?>
            <a class="btn btn-sm btn-default" href="index.php?page=agents&amp;edit=<?= (int) $existing['id'] ?>"><i class="fas fa-pen mr-1"></i><?= te('Zmień dostęp') ?></a>
            <a class="btn btn-sm btn-default" href="index.php?page=agents#scan-targets"><i class="fas fa-list mr-1"></i><?= te('Urządzenia skanowane') ?></a>
        </div>
        <?php
        return (string) ob_get_clean();
    }

    $suggest = discovery_scan_suggest($host, $openPorts);
    $types = scan_device_types();
    $copy = discovery_scan_assign_for($pdo, $host);
    $defaultPorts = array_merge(...array_values(array_map(fn ($type) => array_values($type['connections']), $types)));
    $noPort = $host['ports_probed_at'] && !array_intersect($openPorts, $defaultPorts);
    ?>
    <form method="post" class="border rounded p-3 mb-3" id="host-scan" autocomplete="off">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="host_id" value="<?= (int) $host['id'] ?>">
        <input type="hidden" name="return_status" value="<?= e($returnStatus) ?>">
        <input type="hidden" name="action" value="add_scan">
        <h6><i class="fas fa-satellite-dish mr-1"></i><?= te('Dodaj do skanowania (dostęp SSH / Telnet / SNMP / API)') ?></h6>
        <p class="small text-muted mb-2"><?= te('Podaj dostęp, a host') ?> <?= e((string) $host['ip']) ?> <?= te('trafi na listę skanowanych urządzeń i zostanie zinwentaryzowany przy najbliższym skanie (sprzęt, system, usługi, porty, zużycie).') ?></p>
        <?php if ($noPort): ?><p class="small text-warning mb-2"><i class="fas fa-exclamation-triangle mr-1"></i><?= te('Z portalu nie widać na tym hoście otwartego portu SSH ani API – skan może się nie połączyć.') ?></p><?php endif; ?>
        <div class="form-row">
            <div class="form-group col-md-5"><label class="small mb-1"><?= te('Urządzenie') ?></label>
                <select class="form-control form-control-sm" name="device_type" id="scan-device-type">
                    <?php foreach ($types as $key => $type): ?><option value="<?= e($key) ?>" <?= $suggest['device_type'] === $key ? 'selected' : '' ?>><?= e($type['label']) ?></option><?php endforeach; ?>
                </select>
            </div>
            <div class="form-group col-md-4"><label class="small mb-1"><?= te('Połączenie') ?></label>
                <select class="form-control form-control-sm" name="connection_type" id="scan-connection-type" data-selected="<?= e($suggest['connection_type']) ?>"><option value="ssh">SSH</option><option value="api">API</option></select>
            </div>
            <div class="form-group col-md-3"><label class="small mb-1"><?= te('Port') ?></label><input class="form-control form-control-sm" type="number" min="1" max="65535" name="port" id="scan-port" value=""></div>
        </div>
        <div class="form-row">
            <div class="form-group col-md-4"><label class="small mb-1"><?= te('Login') ?></label><input class="form-control form-control-sm" name="username" autocomplete="off"></div>
            <div class="form-group col-md-4"><label class="small mb-1"><?= te('Hasło / token') ?></label><input class="form-control form-control-sm" type="password" name="password" required autocomplete="new-password"></div>
            <div class="form-group col-md-4"><label class="small mb-1"><?= te('Nazwa na liście') ?></label><input class="form-control form-control-sm" name="name" value="<?= e((string) ($host['hostname'] ?: $host['ip'])) ?>"></div>
        </div>
        <p class="form-help mb-2" id="scan-hint"></p>
        <?php $route = scan_access_route($pdo, (string) $host['ip']); ?>
        <?= render_scan_access_route_fields($route['probe_id'], (int) $route['via_target_id'], false, $route['why']) ?>
        <div class="custom-control custom-checkbox mb-1">
            <input class="custom-control-input" type="checkbox" id="host-scan-discover" name="discover_enabled" value="1" checked>
            <label class="custom-control-label small" for="host-scan-discover"><?= te('Użyj tego hosta także do skanowania jego otoczenia') ?></label>
        </div>
        <?php if ($copy): ?>
            <div class="custom-control custom-checkbox mb-1">
                <input class="custom-control-input" type="checkbox" id="host-scan-copy" name="copy_assign" value="1" checked>
                <label class="custom-control-label small" for="host-scan-copy"><?= te('Ustaw na urządzeniu przypisanie tego hosta') ?> (<?= e((string) discovery_assign_options('companies')[$copy['assign_company_id']]) ?><?= $copy['assign_project_id'] ? ' · ' . e((string) discovery_assign_options('projects')[$copy['assign_project_id']]) : '' ?><?= $copy['assign_tag_ids'] ? ' · ' . te('tagi') . ': ' . count($copy['assign_tag_ids']) : '' ?>) – <?= te('dostanie je wszystko, co ten skan znajdzie') ?></label>
            </div>
        <?php endif; ?>
        <div class="custom-control custom-checkbox mb-1" id="scan-verify-tls-wrap">
            <input class="custom-control-input" type="checkbox" id="host-scan-tls" name="verify_tls" value="1">
            <label class="custom-control-label small" for="host-scan-tls"><?= te('Weryfikuj certyfikat TLS (API)') ?></label>
        </div>
        <div class="mt-2">
            <button class="btn btn-sm btn-primary"><i class="fas fa-plus mr-1"></i><?= te('Dodaj do skanowania') ?></button>
            <button class="btn btn-sm btn-success" name="scan_now" value="1"><i class="fas fa-sync-alt mr-1"></i><?= te('Dodaj i skanuj teraz') ?></button>
            <span class="small text-muted ml-2"><i class="fas fa-lock mr-1"></i><?= te('Hasło jest szyfrowane w bazie.') ?></span>
        </div>
    </form>
    <script>window.SYSMON_SCAN_TYPES = <?= json_encode(scan_types_for_js(), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG) ?>;</script>
    <?php
    return (string) ob_get_clean();
}

/** Przypina porty i status hosta do elementu ewidencji. */
function discovery_attach_element(PDO $pdo, array $host, string $type, int $id): void
{
    $cols = discovery_element_columns(['type' => $type, 'id' => $id]);
    $pdo->prepare('UPDATE discovered_hosts SET entity_type = ?, entity_id = ?, status = "known" WHERE id = ?')->execute([$type, $id, (int) $host['id']]);
    $pdo->prepare('UPDATE discovered_ports SET virtual_machine_id = ?, physical_server_id = ?, hypervisor_id = ?, network_device_id = ? WHERE source = "scan" AND (discovered_host_id = ? OR ip_address = ?)')
        ->execute([$cols['virtual_machine_id'], $cols['physical_server_id'], $cols['hypervisor_id'], $cols['network_device_id'], (int) $host['id'], $host['ip']]);
    // Firma zostaje przy hoście; projekty i tagi przypisane "na zapas" przechodzą na element.
    discovery_assign_transfer($pdo, (int) $host['id'], $type, $id);
    vendor_fill_empty($pdo, $type, $id);
}

function discovery_load_host(int $id): ?array
{
    $stmt = db()->prepare('SELECT * FROM discovered_hosts WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetch() ?: null;
}
