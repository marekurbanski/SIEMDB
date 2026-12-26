<?php

/**
 * Wykluczenia (Automatyzacja → Wykluczenia): nazwane grupy adresów IP, sieci (CIDR) i domen.
 * Nie wpływają na incydenty ani logi SIEM - używa ich blok automatyzacji „Wykluczenia” (flow.exclusion),
 * który kieruje dane z adresem z grupy na osobne wyjście (np. żeby nie blokować własnych adresów).
 * Tabela siem_exclusions zostaje z wersji 3.3.5 (wpisy dostały group_id).
 */

function migrate_siem_exclusions(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS siem_exclusion_groups (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(190) NOT NULL,
        comment VARCHAR(500) NULL,
        created_by VARCHAR(190) NULL,
        created_at DATETIME NOT NULL,
        UNIQUE KEY uq_siem_exclusion_groups (name)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS siem_exclusions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        group_id INT NOT NULL DEFAULT 0,
        kind VARCHAR(10) NOT NULL,
        value VARCHAR(190) NOT NULL,
        scope VARCHAR(10) NOT NULL DEFAULT 'any',
        comment VARCHAR(500) NULL,
        enabled TINYINT(1) NOT NULL DEFAULT 1,
        hits INT NOT NULL DEFAULT 0,
        last_hit_at DATETIME NULL,
        created_by VARCHAR(190) NULL,
        created_at DATETIME NOT NULL,
        UNIQUE KEY uq_siem_exclusions_group (group_id, kind, value)
    ) {$charset}");
    // 3.3.5 → 3.3.6: wpisy bez grupy trafiają do grupy „Wykluczenia z incydentów”.
    if (!$pdo->query("SHOW COLUMNS FROM siem_exclusions LIKE 'group_id'")->fetch()) {
        $pdo->exec('ALTER TABLE siem_exclusions ADD COLUMN group_id INT NOT NULL DEFAULT 0 AFTER id');
    }
    if ($pdo->query("SHOW INDEX FROM siem_exclusions WHERE Key_name = 'uq_siem_exclusions'")->fetch()) {
        $pdo->exec('ALTER TABLE siem_exclusions DROP INDEX uq_siem_exclusions');
    }
    if (!$pdo->query("SHOW INDEX FROM siem_exclusions WHERE Key_name = 'uq_siem_exclusions_group'")->fetch()) {
        // Te same wartości z różnymi zakresami z 3.3.5 łączą się w jeden wpis.
        $pdo->exec('DELETE a FROM siem_exclusions a JOIN siem_exclusions b ON a.group_id = b.group_id AND a.kind = b.kind AND a.value = b.value AND a.id > b.id');
        $pdo->exec('ALTER TABLE siem_exclusions ADD UNIQUE KEY uq_siem_exclusions_group (group_id, kind, value)');
    }
    if ((int) $pdo->query('SELECT COUNT(*) FROM siem_exclusions WHERE group_id = 0')->fetchColumn() > 0) {
        $pdo->prepare('INSERT IGNORE INTO siem_exclusion_groups (name, comment, created_by, created_at) VALUES (?, ?, ?, NOW())')
            ->execute(['Wykluczenia z incydentów', 'Wpisy z Incydenty → Wykluczenia (wersja 3.3.5).', 'system']);
        $gid = (int) $pdo->query("SELECT id FROM siem_exclusion_groups WHERE name = 'Wykluczenia z incydentów'")->fetchColumn();
        $pdo->prepare('UPDATE IGNORE siem_exclusions SET group_id = ? WHERE group_id = 0')->execute([$gid]);
    }
}

/** Grupy z liczbą wpisów: id => wiersz. */
function siem_exclusion_groups(): array
{
    try {
        $rows = db()->query('SELECT g.*, (SELECT COUNT(*) FROM siem_exclusions e WHERE e.group_id = g.id) AS entries FROM siem_exclusion_groups g ORDER BY g.name')->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException) {
        return [];
    }
    return array_column($rows, null, 'id');
}

/** Włączone wpisy grupy (pamięć na czas żądania; reset po zmianie). */
function siem_exclusion_entries(int $groupId, bool $reset = false): array
{
    static $cache = [];
    if ($reset) {
        $cache = [];
    }
    if (!isset($cache[$groupId])) {
        try {
            $stmt = db()->prepare('SELECT * FROM siem_exclusions WHERE group_id = ? AND enabled = 1 ORDER BY id');
            $stmt->execute([$groupId]);
            $cache[$groupId] = $stmt->fetchAll(PDO::FETCH_ASSOC);
        } catch (PDOException) {
            $cache[$groupId] = [];
        }
    }
    return $cache[$groupId];
}

/** Sprawdza i ujednolica wpis: [kind, value] albo wyjątek z komunikatem. */
function siem_exclusion_normalize(string $raw): array
{
    $raw = trim($raw);
    $low = strtolower($raw);
    if (preg_match('~^([0-9a-f:.]+)/(\d{1,3})$~', $low, $m) && @inet_pton($m[1]) !== false) {
        if ((int) $m[2] > (str_contains($m[1], ':') ? 128 : 32)) {
            throw new RuntimeException(t('Nieprawidłowa maska sieci: {value}', ['value' => $raw]));
        }
        return ['cidr', $m[1] . '/' . (int) $m[2]];
    }
    if (filter_var($low, FILTER_VALIDATE_IP)) {
        return ['ip', $low];
    }
    // Domena: bez schematu, ścieżki, portu i „*.” na początku.
    $value = rtrim((string) preg_replace(['~^[a-z][a-z0-9+.-]*://~', '~[/?#:].*$~', '~^\*\.~'], '', $low), '.');
    if (preg_match('~^(?=.{1,190}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$~', $value)) {
        return ['domain', $value];
    }
    throw new RuntimeException(t('To nie jest adres IP, sieć CIDR ani domena: {value}', ['value' => $raw]));
}

/** Czy adres pasuje do wpisu (adres albo sieć). */
function siem_exclusion_ip_matches(array $rule, string $ip): bool
{
    $ip = trim($ip);
    if ($ip === '' || @inet_pton($ip) === false) {
        return false;
    }
    if ($rule['kind'] === 'ip') {
        return inet_pton($ip) === @inet_pton((string) $rule['value']);
    }
    return $rule['kind'] === 'cidr' && flow_ip_in_cidr($ip, (string) $rule['value']);
}

/** Czy nazwa to wykluczona domena albo jej poddomena. */
function siem_exclusion_domain_matches(string $domain, string $name): bool
{
    $name = rtrim(strtolower(trim($name)), '.');
    return $name !== '' && ($name === $domain || str_ends_with($name, '.' . $domain));
}

/** Adresy IP i nazwy domen z dowolnej wartości (tekst, lista, obiekt): ['ips' => [...], 'names' => [...]]. */
function siem_exclusion_extract(mixed $value): array
{
    $text = is_scalar($value) || $value === null ? (string) $value : (string) json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $ips = [];
    if (preg_match_all('~(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])~', $text, $m)) {
        $ips = $m[0];
    }
    if (preg_match_all('~(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])~i', $text, $m)) {
        foreach ($m[0] as $c) {
            if (filter_var($c, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                $ips[] = strtolower($c);
            }
        }
    }
    $names = [];
    if (preg_match_all('~(?<![a-z0-9.@-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?![a-z0-9-])~i', $text, $m)) {
        $names = array_map('strtolower', $m[1]);
    }
    return ['ips' => array_values(array_unique($ips)), 'names' => array_values(array_unique($names))];
}

/**
 * Blok „Wykluczenia”: które adresy / domeny z wartości są w grupie.
 * Zwraca ['excluded' => bool, 'matched' => [...], 'kept' => [...adresy spoza grupy], 'values' => [...wszystkie]].
 * $mode: any - wykluczone, gdy którykolwiek adres jest w grupie; all - gdy wszystkie są w grupie.
 */
function siem_exclusion_check(int $groupId, mixed $value, string $mode = 'any', bool $count = true): array
{
    $found = siem_exclusion_extract($value);
    $rules = siem_exclusion_entries($groupId);
    // Nazwy domen liczą się tylko, gdy grupa ma wpisy domen (w danych bywa dużo słów z kropką).
    if (!array_filter($rules, fn ($r) => $r['kind'] === 'domain')) {
        $found['names'] = [];
    }
    $matched = [];
    $kept = [];
    $hitIds = [];
    foreach ($found['ips'] as $ip) {
        $hit = null;
        foreach ($rules as $rule) {
            if ($rule['kind'] !== 'domain' && siem_exclusion_ip_matches($rule, $ip)) {
                $hit = $rule;
                break;
            }
        }
        if ($hit) {
            $matched[] = $ip;
            $hitIds[(int) $hit['id']] = true;
        } else {
            $kept[] = $ip;
        }
    }
    $namesLeft = 0;
    foreach ($found['names'] as $name) {
        $hit = null;
        foreach ($rules as $rule) {
            if ($rule['kind'] === 'domain' && siem_exclusion_domain_matches((string) $rule['value'], $name)) {
                $hit = $rule;
                break;
            }
        }
        if ($hit) {
            $matched[] = $name;
            $hitIds[(int) $hit['id']] = true;
        } else {
            $namesLeft++;
        }
    }
    $all = array_merge($found['ips'], $found['names']);
    $excluded = $mode === 'all' ? ($all !== [] && $kept === [] && $namesLeft === 0) : $matched !== [];
    if ($count && $hitIds) {
        try {
            db()->exec('UPDATE siem_exclusions SET hits = hits + 1, last_hit_at = NOW() WHERE id IN (' . implode(',', array_map('intval', array_keys($hitIds))) . ')');
        } catch (PDOException) {
        }
    }
    return ['excluded' => $excluded, 'matched' => array_values(array_unique($matched)), 'kept' => array_values(array_unique($kept)), 'values' => $all];
}

function siem_exclusion_can_edit(): bool
{
    return user_is_admin_role();
}

function siem_exclusion_require_edit(): void
{
    if (!siem_exclusion_can_edit()) {
        throw new RuntimeException(t('Brak uprawnień.'));
    }
}

function siem_exclusion_group_add(string $name, string $comment): int
{
    siem_exclusion_require_edit();
    $name = mb_substr(trim($name), 0, 190);
    if ($name === '') {
        throw new RuntimeException(t('Podaj nazwę grupy.'));
    }
    $stmt = db()->prepare('SELECT id FROM siem_exclusion_groups WHERE name = ?');
    $stmt->execute([$name]);
    if ($stmt->fetchColumn()) {
        throw new RuntimeException(t('Grupa o tej nazwie już jest.'));
    }
    db()->prepare('INSERT INTO siem_exclusion_groups (name, comment, created_by, created_at) VALUES (?, ?, ?, NOW())')
        ->execute([$name, mb_substr(trim($comment), 0, 500) ?: null, (string) (current_user()['name'] ?? '')]);
    $id = (int) db()->lastInsertId();
    log_event('data', 'exclusion_group_add', 'Wykluczenia: nowa grupa ' . $name);
    return $id;
}

function siem_exclusion_group_delete(int $id): void
{
    siem_exclusion_require_edit();
    $group = siem_exclusion_groups()[$id] ?? null;
    if (!$group) {
        throw new RuntimeException(t('Nie znaleziono wpisu.'));
    }
    db()->prepare('DELETE FROM siem_exclusions WHERE group_id = ?')->execute([$id]);
    db()->prepare('DELETE FROM siem_exclusion_groups WHERE id = ?')->execute([$id]);
    siem_exclusion_entries(0, true);
    log_event('data', 'exclusion_group_delete', 'Wykluczenia: usunięto grupę ' . $group['name']);
}

/** Dodaje wpisy do grupy (jeden na linię albo po przecinku). Zwraca liczbę dodanych. */
function siem_exclusion_add(int $groupId, string $values, string $comment): int
{
    siem_exclusion_require_edit();
    $group = siem_exclusion_groups()[$groupId] ?? null;
    if (!$group) {
        throw new RuntimeException(t('Nie znaleziono wpisu.'));
    }
    $items = array_values(array_filter(array_map('trim', preg_split('/[\s,;]+/', $values) ?: [])));
    if (!$items) {
        throw new RuntimeException(t('Wpisz adres IP, sieć albo domenę.'));
    }
    if (count($items) > 500) {
        throw new RuntimeException(t('Najwyżej 500 wpisów naraz.'));
    }
    $rules = [];
    foreach ($items as $raw) {
        [$kind, $value] = siem_exclusion_normalize($raw);
        $rules[$kind . '|' . $value] = ['kind' => $kind, 'value' => $value];
    }
    $ins = db()->prepare('INSERT INTO siem_exclusions (group_id, kind, value, comment, enabled, created_by, created_at) VALUES (?, ?, ?, ?, 1, ?, NOW())
        ON DUPLICATE KEY UPDATE enabled = 1, comment = COALESCE(VALUES(comment), comment)');
    $user = (string) (current_user()['name'] ?? '');
    foreach ($rules as $rule) {
        $ins->execute([$groupId, $rule['kind'], $rule['value'], mb_substr(trim($comment), 0, 500) ?: null, $user]);
    }
    siem_exclusion_entries(0, true);
    log_event('data', 'exclusion_add', 'Wykluczenia (' . $group['name'] . '): dodano ' . implode(', ', array_column($rules, 'value')));
    return count($rules);
}

function siem_exclusion_set(int $id, string $op): void
{
    siem_exclusion_require_edit();
    $pdo = db();
    $stmt = $pdo->prepare('SELECT value FROM siem_exclusions WHERE id = ?');
    $stmt->execute([$id]);
    $value = $stmt->fetchColumn();
    if ($value === false) {
        throw new RuntimeException(t('Nie znaleziono wpisu.'));
    }
    if ($op === 'delete') {
        $pdo->prepare('DELETE FROM siem_exclusions WHERE id = ?')->execute([$id]);
    } else {
        $pdo->prepare('UPDATE siem_exclusions SET enabled = ? WHERE id = ?')->execute([$op === 'enable' ? 1 : 0, $id]);
    }
    siem_exclusion_entries(0, true);
    log_event('data', 'exclusion_' . $op, 'Wykluczenia: ' . $op . ' ' . $value);
}

/** Automatyzacje, których blok „Wykluczenia” używa grupy: group_id => [[id, name], ...]. */
function siem_exclusion_usage(): array
{
    $out = [];
    try {
        $flows = db()->query("SELECT id, name, graph FROM flows WHERE graph LIKE '%flow.exclusion%'")->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException) {
        return [];
    }
    foreach ($flows as $f) {
        foreach ((array) (json_decode((string) $f['graph'], true)['drawflow']['Home']['data'] ?? []) as $node) {
            if (($node['name'] ?? '') === 'flow.exclusion') {
                $gid = (int) ($node['data']['group'] ?? 0);
                $out[$gid][(int) $f['id']] = [(int) $f['id'], (string) $f['name']];
            }
        }
    }
    return $out;
}

/** Strona Automatyzacja → Wykluczenia. */
function render_siem_exclusions_page(): string
{
    $groups = siem_exclusion_groups();
    $edit = siem_exclusion_can_edit();
    $usage = siem_exclusion_usage();
    $kinds = ['ip' => t('adres IP'), 'cidr' => t('sieć'), 'domain' => t('domena')];
    $url = 'index.php?page=automation&amp;view=exclusions';
    $csrf = '<input type="hidden" name="csrf" value="' . e(sysmon_csrf()) . '">';
    $entries = db()->prepare('SELECT * FROM siem_exclusions WHERE group_id = ? ORDER BY enabled DESC, kind, value');
    ob_start();
    ?>
    <p class="text-muted"><?= te('Grupy adresów IP, sieci i domen dla bloku automatyzacji „Wykluczenia”. Blok sprawdza adresy w danych i kieruje te z grupy na wyjście „wykluczone”, np. żeby automatyzacja nie blokowała własnych adresów. Incydentów i logów SIEM wykluczenia nie zmieniają.') ?></p>
    <?php if ($edit): ?>
    <div class="card mb-3"><div class="card-body">
        <form method="post" action="<?= $url ?>" class="form-row align-items-end">
            <?= $csrf ?><input type="hidden" name="action" value="excl_group_add">
            <div class="form-group col-md-4 mb-md-0"><label for="excl-group-name"><?= te('Nowa grupa') ?></label>
                <input class="form-control" id="excl-group-name" name="name" maxlength="190" required placeholder="<?= e(t('np. Nie rób reguł IP')) ?>"></div>
            <div class="form-group col-md-6 mb-md-0"><label for="excl-group-comment"><?= te('Opis') ?></label>
                <input class="form-control" id="excl-group-comment" name="comment" maxlength="500"></div>
            <div class="form-group col-md-2 mb-0"><button class="btn btn-primary btn-block"><i class="fas fa-plus mr-1"></i><?= te('Dodaj grupę') ?></button></div>
        </form>
    </div></div>
    <?php endif; ?>
    <?php if (!$groups): ?><p class="text-muted"><?= te('Nie ma jeszcze żadnej grupy wykluczeń.') ?></p><?php endif; ?>
    <?php foreach ($groups as $g):
        $entries->execute([(int) $g['id']]);
        $rows = $entries->fetchAll(PDO::FETCH_ASSOC);
        $used = $usage[(int) $g['id']] ?? [];
    ?>
    <div class="card mb-3">
        <div class="card-header d-flex align-items-center">
            <h3 class="card-title mb-0"><i class="fas fa-ban mr-2 text-muted"></i><?= e($g['name']) ?> <small class="text-muted ml-2"><?= e((string) $g['comment']) ?></small></h3>
            <span class="ml-auto small text-muted"><?php if ($used): ?><?= te('Używają:') ?> <?= implode(', ', array_map(fn ($f) => '<a href="index.php?page=automation&amp;view=editor&amp;id=' . $f[0] . '">' . e($f[1]) . '</a>', $used)) ?><?php else: ?><?= te('Żadna automatyzacja nie używa tej grupy.') ?><?php endif; ?></span>
            <?php if ($edit): ?>
            <form method="post" action="<?= $url ?>" class="d-inline ml-2"><?= $csrf ?><input type="hidden" name="group_id" value="<?= (int) $g['id'] ?>">
                <button class="btn btn-sm btn-outline-danger" name="action" value="excl_group_delete" data-confirm="<?= e(t('Usunąć grupę {name} razem z wpisami?', ['name' => $g['name']])) ?>" title="<?= e(t('Usuń grupę')) ?>"><i class="fas fa-trash"></i></button>
            </form>
            <?php endif; ?>
        </div>
        <div class="card-body">
            <?php if ($edit): ?>
            <form method="post" action="<?= $url ?>" class="form-row mb-2">
                <?= $csrf ?><input type="hidden" name="action" value="excl_add"><input type="hidden" name="group_id" value="<?= (int) $g['id'] ?>">
                <div class="form-group col-md-6 mb-md-0">
                    <textarea class="form-control" name="values" rows="2" required aria-label="<?= e(t('Adresy IP, sieci albo domeny')) ?>" placeholder="198.51.100.7&#10;192.0.2.0/24&#10;example.com"></textarea>
                    <small class="form-text text-muted"><?= te('Jeden wpis w linii albo po przecinku. Domena obejmuje też poddomeny.') ?></small>
                </div>
                <div class="form-group col-md-4 mb-md-0"><input class="form-control" name="comment" maxlength="500" aria-label="<?= e(t('Powód')) ?>" placeholder="<?= e(t('Powód (np. własna sieć VPN)')) ?>"></div>
                <div class="form-group col-md-2 mb-0"><button class="btn btn-outline-primary btn-block"><i class="fas fa-plus mr-1"></i><?= te('Dodaj') ?></button></div>
            </form>
            <?php endif; ?>
            <?php if (!$rows): ?><p class="mb-0 text-muted"><?= te('Grupa jest pusta.') ?></p><?php else: ?>
            <div class="table-responsive"><table class="table table-sm table-hover mb-0">
                <thead><tr><th><?= te('Wpis') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Powód') ?></th><th><?= te('Trafienia') ?></th><th><?= te('Dodał') ?></th><th></th></tr></thead>
                <tbody>
                <?php foreach ($rows as $r): ?>
                    <tr class="<?= (int) $r['enabled'] ? '' : 'text-muted' ?>">
                        <td class="text-nowrap"><code><?= e($r['value']) ?></code><?= (int) $r['enabled'] ? '' : ' ' . badge(t('wyłączone'), 'secondary') ?></td>
                        <td><?= e($kinds[$r['kind']] ?? $r['kind']) ?></td>
                        <td class="text-wrap"><?= e((string) $r['comment']) ?></td>
                        <td class="text-nowrap"><?= (int) $r['hits'] ?><?= $r['last_hit_at'] ? ' <small class="text-muted">' . e(t('ostatnio')) . ' ' . e(substr((string) $r['last_hit_at'], 0, 16)) . '</small>' : '' ?></td>
                        <td class="text-nowrap small"><?= e((string) $r['created_by']) ?> <span class="text-muted"><?= e(substr((string) $r['created_at'], 0, 16)) ?></span></td>
                        <td class="text-nowrap text-right">
                            <?php if ($edit): ?>
                            <form method="post" action="<?= $url ?>" class="d-inline"><?= $csrf ?><input type="hidden" name="excl_id" value="<?= (int) $r['id'] ?>">
                                <button class="btn btn-xs btn-outline-secondary" name="action" value="<?= (int) $r['enabled'] ? 'excl_disable' : 'excl_enable' ?>"><?= (int) $r['enabled'] ? te('Wyłącz') : te('Włącz') ?></button>
                                <button class="btn btn-xs btn-outline-danger" name="action" value="excl_delete" data-confirm="<?= e(t('Usunąć wykluczenie {value}?', ['value' => $r['value']])) ?>"><i class="fas fa-trash"></i></button>
                            </form>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table></div>
            <?php endif; ?>
        </div>
    </div>
    <?php endforeach; ?>
    <?php
    return (string) ob_get_clean();
}
