<?php

/**
 * Wykluczenia SIEM (Incydenty → Wykluczenia): adresy IP, sieci i domeny, z których nie powstają incydenty.
 * Te same źródła są pomijane w logach SIEM podawanych do AI (Asystent, analiza incydentu) i do automatyzacji (blok „Logi SIEM”).
 * Dopasowanie: adres IP albo sieć CIDR (źródło zdarzenia, host albo oba), domena z poddomenami (nazwa hosta i domeny w zdarzeniu).
 */

const SIEM_EXCLUSION_SCOPES = ['any', 'source', 'host'];

function migrate_siem_exclusions(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS siem_exclusions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        kind VARCHAR(10) NOT NULL,
        value VARCHAR(190) NOT NULL,
        scope VARCHAR(10) NOT NULL DEFAULT 'any',
        comment VARCHAR(500) NULL,
        enabled TINYINT(1) NOT NULL DEFAULT 1,
        hits INT NOT NULL DEFAULT 0,
        last_hit_at DATETIME NULL,
        created_by VARCHAR(190) NULL,
        created_at DATETIME NOT NULL,
        UNIQUE KEY uq_siem_exclusions (kind, value, scope)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

function siem_exclusion_scope_labels(): array
{
    return ['any' => t('źródło albo host'), 'source' => t('tylko źródło (np. atakujący)'), 'host' => t('tylko host (urządzenie, którego dotyczy zdarzenie)')];
}

/** Włączone wykluczenia (pamięć na czas żądania; reset po zmianie). */
function siem_exclusions(bool $reset = false): array
{
    static $cache = null;
    if ($reset) {
        $cache = null;
    }
    if ($cache === null) {
        try {
            $cache = db()->query('SELECT * FROM siem_exclusions WHERE enabled = 1 ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
        } catch (PDOException) {
            $cache = [];
        }
    }
    return $cache;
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

/** Czy nazwa (host, domena z adresu) to wykluczona domena albo jej poddomena. */
function siem_exclusion_domain_matches(string $domain, string $name): bool
{
    $name = rtrim(strtolower(trim($name)), '.');
    return $name !== '' && ($name === $domain || str_ends_with($name, '.' . $domain));
}

/** Nazwy domen ze zdarzenia (pola z nazwą hosta i domeną, adresy URL w treści). */
function siem_exclusion_names(array $doc, string $host): array
{
    $names = [$host];
    foreach ([['host', 'name'], ['host', 'hostname'], ['url', 'domain'], ['url', 'full'], ['http', 'host'], ['dns', 'question', 'name'], ['destination', 'domain'], ['server', 'domain'], ['source', 'domain'], ['hostname']] as $path) {
        $v = $doc;
        foreach ($path as $k) {
            $v = is_array($v) ? ($v[$k] ?? null) : null;
        }
        if (is_scalar($v) && (string) $v !== '') {
            $names[] = (string) $v;
        }
    }
    if (preg_match_all('~https?://([a-z0-9.-]+)~i', (string) ($doc['message'] ?? ''), $m)) {
        array_push($names, ...$m[1]);
    }
    return array_values(array_unique(array_map(fn ($n) => (string) preg_replace('~^[a-z]+://|[:/].*$~i', '', strtolower($n)), array_filter($names, fn ($n) => trim((string) $n) !== ''))));
}

/**
 * Wykluczenie pasujące do zdarzenia albo null. $event: source (adres źródła), ip (adres hosta), host (nazwa hosta), sample (dokument zdarzenia).
 * Trafienie jest liczone przy wpisie (licznik i czas ostatniego), żeby było widać, że wykluczenie działa.
 */
function siem_exclusion_match(array $event, bool $count = true): ?array
{
    $doc = is_array($event['sample'] ?? null) ? $event['sample'] : [];
    $source = (string) ($event['source'] ?? ($doc['source']['ip'] ?? ''));
    $hostIp = (string) ($event['ip'] ?? ($doc['host']['ip'] ?? ''));
    $names = null;
    foreach (siem_exclusions() as $rule) {
        $hit = false;
        if ($rule['kind'] === 'domain') {
            $names ??= siem_exclusion_names($doc, (string) ($event['host'] ?? ''));
            foreach ($names as $n) {
                if (siem_exclusion_domain_matches((string) $rule['value'], $n)) {
                    $hit = true;
                    break;
                }
            }
        } else {
            $hit = ($rule['scope'] !== 'host' && siem_exclusion_ip_matches($rule, $source)) || ($rule['scope'] !== 'source' && siem_exclusion_ip_matches($rule, $hostIp));
        }
        if ($hit) {
            if ($count) {
                try {
                    db()->prepare('UPDATE siem_exclusions SET hits = hits + 1, last_hit_at = NOW() WHERE id = ?')->execute([(int) $rule['id']]);
                } catch (PDOException) {
                }
            }
            return $rule;
        }
    }
    return null;
}

/** Warunki „must_not” do zapytań OpenSearch: logi z wykluczonych źródeł nie trafiają do AI ani do automatyzacji. */
function siem_exclusion_must_not(): array
{
    $out = [];
    foreach (siem_exclusions() as $rule) {
        $v = (string) $rule['value'];
        if ($rule['kind'] === 'domain') {
            foreach (['host.name', 'url.domain', 'dns.question.name'] as $field) {
                $out[] = ['term' => [$field => $v]];
                $out[] = ['wildcard' => [$field => ['value' => '*.' . $v]]];
            }
            continue;
        }
        $fields = ['source' => ['source.ip'], 'host' => ['host.ip'], 'any' => ['source.ip', 'host.ip']][$rule['scope']] ?? ['source.ip', 'host.ip'];
        foreach ($fields as $field) {
            $out[] = ['term' => [$field => $v]];
        }
    }
    return $out;
}

/** Otwarte incydenty pasujące do wpisu (adres źródła / hosta, nazwa hosta, dokument zdarzenia). */
function siem_exclusion_open_incidents(array $rule): array
{
    $found = [];
    foreach (db()->query("SELECT id, host_name, host_ip, source_ip, sample FROM siem_incidents WHERE status NOT IN ('closed', 'mitigated', 'accepted')") as $r) {
        $doc = json_decode((string) $r['sample'], true);
        $event = ['source' => (string) $r['source_ip'], 'ip' => (string) $r['host_ip'], 'host' => (string) $r['host_name'], 'sample' => is_array($doc) ? $doc : []];
        if ($rule['kind'] === 'domain') {
            foreach (siem_exclusion_names($event['sample'], $event['host']) as $n) {
                if (siem_exclusion_domain_matches((string) $rule['value'], $n)) {
                    $found[] = (int) $r['id'];
                    break;
                }
            }
        } elseif (($rule['scope'] !== 'host' && siem_exclusion_ip_matches($rule, $event['source'])) || ($rule['scope'] !== 'source' && siem_exclusion_ip_matches($rule, $event['ip']))) {
            $found[] = (int) $r['id'];
        }
    }
    return $found;
}

function siem_exclusion_can_edit(): bool
{
    return user_is_admin_role();
}

/** Dodaje wpisy (jeden na linię albo po przecinku). Zwraca [dodane, zamknięte incydenty]. */
function siem_exclusion_add(string $values, string $scope, string $comment, bool $closeOpen): array
{
    if (!siem_exclusion_can_edit()) {
        throw new RuntimeException(t('Brak uprawnień.'));
    }
    $scope = in_array($scope, SIEM_EXCLUSION_SCOPES, true) ? $scope : 'any';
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
        $rules[$kind . '|' . $value] = ['kind' => $kind, 'value' => $value, 'scope' => $kind === 'domain' ? 'any' : $scope];
    }
    $pdo = db();
    $user = (string) (current_user()['name'] ?? '');
    $ins = $pdo->prepare('INSERT INTO siem_exclusions (kind, value, scope, comment, enabled, created_by, created_at) VALUES (?, ?, ?, ?, 1, ?, NOW())
        ON DUPLICATE KEY UPDATE enabled = 1, comment = COALESCE(VALUES(comment), comment)');
    $added = 0;
    $closed = 0;
    $close = $pdo->prepare("UPDATE siem_incidents SET status = 'closed', note = CONCAT(COALESCE(CONCAT(note, '\n'), ''), ?), closed_by = ?, closed_at = COALESCE(closed_at, NOW()), resolved_at = COALESCE(resolved_at, NOW())
        WHERE id = ? AND status NOT IN ('closed', 'mitigated', 'accepted')");
    foreach ($rules as $rule) {
        $ins->execute([$rule['kind'], $rule['value'], $rule['scope'], mb_substr(trim($comment), 0, 500) ?: null, $user]);
        $added++;
        if ($closeOpen) {
            foreach (siem_exclusion_open_incidents($rule) as $id) {
                $close->execute([t('Zamknięty: źródło wykluczone ({value}).', ['value' => $rule['value']]), $user, $id]);
                $closed += $close->rowCount();
            }
        }
    }
    siem_exclusions(true);
    log_event('data', 'siem_exclusion_add', 'Wykluczenia SIEM: dodano ' . implode(', ', array_map(fn ($r) => $r['value'], $rules)) . ($closed ? ' (zamknięte incydenty: ' . $closed . ')' : ''));
    return [$added, $closed];
}

function siem_exclusion_set(int $id, string $op): void
{
    if (!siem_exclusion_can_edit()) {
        throw new RuntimeException(t('Brak uprawnień.'));
    }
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
    siem_exclusions(true);
    log_event('data', 'siem_exclusion_' . $op, 'Wykluczenia SIEM: ' . $op . ' ' . $value);
}

/** Strona Incydenty → Wykluczenia. */
function render_siem_exclusions_page(): string
{
    $rows = db()->query('SELECT * FROM siem_exclusions ORDER BY enabled DESC, kind, value')->fetchAll(PDO::FETCH_ASSOC);
    $edit = siem_exclusion_can_edit();
    $kinds = ['ip' => t('adres IP'), 'cidr' => t('sieć'), 'domain' => t('domena')];
    ob_start();
    ?>
    <p class="text-muted"><?= te('Ze źródeł z tej listy nie powstają incydenty SIEM, a ich logi nie trafiają do AI ani do automatyzacji (raporty, analizy, akcje). Logi nadal są zapisywane w SIEM.') ?></p>
    <?php if ($edit): ?>
    <div class="card mb-3"><div class="card-body">
        <form method="post" action="index.php?page=incidents&amp;view=exclusions">
            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
            <input type="hidden" name="action" value="excl_add">
            <div class="form-row">
                <div class="form-group col-md-5">
                    <label for="excl-values"><?= te('Adresy IP, sieci albo domeny') ?></label>
                    <textarea class="form-control" id="excl-values" name="values" rows="3" required placeholder="198.51.100.7&#10;192.0.2.0/24&#10;example.com"></textarea>
                    <small class="form-text text-muted"><?= te('Jeden wpis w linii albo po przecinku. Domena obejmuje też poddomeny.') ?></small>
                </div>
                <div class="form-group col-md-3">
                    <label for="excl-scope"><?= te('Adres IP pasuje, gdy jest') ?></label>
                    <select class="form-control" id="excl-scope" name="scope">
                        <?php foreach (siem_exclusion_scope_labels() as $k => $label): ?><option value="<?= e($k) ?>"><?= e($label) ?></option><?php endforeach; ?>
                    </select>
                </div>
                <div class="form-group col-md-4">
                    <label for="excl-comment"><?= te('Powód') ?></label>
                    <input class="form-control" id="excl-comment" name="comment" maxlength="500" placeholder="<?= e(t('np. własny skaner, monitoring dostawcy')) ?>">
                    <div class="custom-control custom-checkbox mt-2">
                        <input type="checkbox" class="custom-control-input" id="excl-close" name="close_open" value="1" checked>
                        <label class="custom-control-label" for="excl-close"><?= te('Zamknij otwarte incydenty z tych źródeł') ?></label>
                    </div>
                </div>
            </div>
            <button class="btn btn-primary"><i class="fas fa-plus mr-1"></i><?= te('Dodaj wykluczenie') ?></button>
        </form>
    </div></div>
    <?php endif; ?>
    <div class="card"><div class="card-body table-responsive p-0">
    <?php if (!$rows): ?><p class="p-3 mb-0 text-muted"><?= te('Brak wykluczeń - incydenty powstają ze wszystkich źródeł.') ?></p><?php else: ?>
    <table class="table table-hover mb-0 sysmon-data-table" data-page-size="50">
        <thead><tr><th><?= te('Wpis') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Zakres') ?></th><th><?= te('Powód') ?></th><th><?= te('Pominięte zdarzenia') ?></th><th><?= te('Dodał') ?></th><th></th></tr></thead>
        <tbody>
        <?php foreach ($rows as $r): ?>
            <tr class="<?= (int) $r['enabled'] ? '' : 'text-muted' ?>">
                <td class="text-nowrap"><code><?= e($r['value']) ?></code><?= (int) $r['enabled'] ? '' : ' ' . badge(t('wyłączone'), 'secondary') ?></td>
                <td><?= e($kinds[$r['kind']] ?? $r['kind']) ?></td>
                <td class="text-wrap"><?= $r['kind'] === 'domain' ? te('nazwy i adresy w zdarzeniu') : e(siem_exclusion_scope_labels()[$r['scope']] ?? $r['scope']) ?></td>
                <td class="text-wrap"><?= e((string) $r['comment']) ?></td>
                <td class="text-nowrap"><?= (int) $r['hits'] ?><?= $r['last_hit_at'] ? ' <small class="text-muted">' . e(t('ostatnio')) . ' ' . e(substr((string) $r['last_hit_at'], 0, 16)) . '</small>' : '' ?></td>
                <td class="text-nowrap small"><?= e((string) $r['created_by']) ?><br><span class="text-muted"><?= e(substr((string) $r['created_at'], 0, 16)) ?></span></td>
                <td class="text-nowrap text-right">
                    <?php if ($edit): ?>
                    <form method="post" action="index.php?page=incidents&amp;view=exclusions" class="d-inline">
                        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                        <input type="hidden" name="excl_id" value="<?= (int) $r['id'] ?>">
                        <button class="btn btn-sm btn-outline-secondary" name="action" value="<?= (int) $r['enabled'] ? 'excl_disable' : 'excl_enable' ?>"><?= (int) $r['enabled'] ? te('Wyłącz') : te('Włącz') ?></button>
                        <button class="btn btn-sm btn-outline-danger" name="action" value="excl_delete" data-confirm="<?= e(t('Usunąć wykluczenie {value}?', ['value' => $r['value']])) ?>"><i class="fas fa-trash"></i></button>
                    </form>
                    <?php endif; ?>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <?php endif; ?>
    </div></div>
    <?php
    return (string) ob_get_clean();
}
