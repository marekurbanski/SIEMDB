<?php

/**
 * IPAM sieci: siatka adresów (zajęte / rezerwacja / wolne), ręczne wpisy adresów i rezerwacje.
 * Zajęty adres = znany z ewidencji lub skanów (network_members). Wpisy ręczne i rezerwacje są w network_addresses
 * i nigdy nie są kasowane przez pojawienie się urządzenia - tylko się uzupełniają.
 */

function migrate_ipam(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS network_addresses (
        id INT AUTO_INCREMENT PRIMARY KEY,
        network_id INT NOT NULL,
        ip VARCHAR(45) NOT NULL,
        label VARCHAR(190) NULL,
        comment TEXT NULL,
        reserved TINYINT(1) NOT NULL DEFAULT 0,
        reserved_by VARCHAR(190) NULL,
        reserved_at DATETIME NULL,
        created_by VARCHAR(190) NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME NULL,
        UNIQUE KEY uq_network_addresses (network_id, ip)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $cols = [
        'networks' => [
            'description' => 'ADD COLUMN description VARCHAR(500) NULL',
            'maintainer_contact_id' => 'ADD COLUMN maintainer_contact_id INT NULL',
        ],
        'network_addresses' => [
            // 0 = ręczny komentarz, 1 = z komentarza urządzenia (skaner), 2 = z rezerwacji (kto zarezerwował)
            'comment_auto' => 'ADD COLUMN comment_auto TINYINT NOT NULL DEFAULT 0',
        ],
    ];
    foreach ($cols as $table => $list) {
        foreach ($list as $col => $ddl) {
            $has = (int) $pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '{$table}' AND COLUMN_NAME = '{$col}'")->fetchColumn();
            if (!$has) {
                $pdo->exec("ALTER TABLE {$table} {$ddl}");
            }
        }
    }
}

/** Zakres sieci: [base, first, last, capacity] w liczbach (IPv4). */
function ipam_range(string $cidr): ?array
{
    if (!str_contains($cidr, '/')) {
        return null;
    }
    [$net, $prefix] = explode('/', $cidr, 2);
    $p = (int) $prefix;
    $netLong = ip2long(trim($net));
    if ($netLong === false || $p < 1 || $p > 32) {
        return null;
    }
    $size = 2 ** (32 - $p);
    $base = $netLong & (~($size - 1) & 0xFFFFFFFF);
    if ($p >= 31) {
        $first = $base;
        $last = $base + $size - 1;
    } else {
        $first = $base + 1;
        $last = $base + $size - 2;
    }
    return ['base' => $base, 'size' => $size, 'first' => $first, 'last' => $last, 'capacity' => $last - $first + 1, 'prefix' => $p];
}

/**
 * Stan wszystkich znanych adresów sieci: [ip => info]. Info: busy (bool), members (lista), manual (label, comment),
 * reserved (bool), reserved_by, reserved_at, gateway (bool).
 */
function ipam_states(array $network): array
{
    $cidr = (string) $network['cidr'];
    $states = [];
    $ensure = function (string $ip) use (&$states) {
        if (!isset($states[$ip])) {
            $states[$ip] = ['busy' => false, 'members' => [], 'label' => null, 'comment' => null, 'manual' => false,
                'reserved' => false, 'reserved_by' => null, 'reserved_at' => null, 'gateway' => false];
        }
        return $ip;
    };

    foreach (network_members($network) as $m) {
        $ip = $ensure((string) $m['ip']);
        $states[$ip]['busy'] = true;
        $states[$ip]['members'][] = [
            'label' => (string) ($m['label'] ?: ($m['type'] === '' ? t('nieznany host') : '')),
            'type' => (string) $m['type'],
            'id' => (int) $m['id'],
            'source' => (string) $m['source'],
            'mac' => (string) $m['mac'],
        ];
    }
    $gateway = trim((string) ($network['gateway'] ?? ''));
    if ($gateway !== '' && ipv4_in_cidr($gateway, $cidr)) {
        $ip = $ensure($gateway);
        $states[$ip]['gateway'] = true;
    }

    $stmt = db()->prepare('SELECT * FROM network_addresses WHERE network_id = ?');
    $stmt->execute([(int) $network['id']]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $ip = $ensure((string) $row['ip']);
        $states[$ip]['label'] = $row['label'];
        $states[$ip]['comment'] = $row['comment'];
        $states[$ip]['manual'] = true;
        $states[$ip]['reserved'] = (bool) $row['reserved'];
        $states[$ip]['reserved_by'] = $row['reserved_by'];
        $states[$ip]['reserved_at'] = $row['reserved_at'];
        // Ręczny wpis bez rezerwacji to zarejestrowany host - liczy się jako zajęty.
        if (!$row['reserved']) {
            $states[$ip]['busy'] = true;
        }
    }
    return $states;
}

/** Komentarze z urządzeń (interfejsy, adresy VM i serwerów): [ip => komentarz], pierwszy niepusty na adres. */
function ipam_device_comments(array $network): array
{
    $cidr = (string) $network['cidr'];
    $out = [];
    $sources = [
        'network_device_interfaces',
        'physical_server_networks',
        'virtual_machine_networks',
    ];
    foreach ($sources as $table) {
        $sql = "SELECT ip_address AS ip, notes FROM {$table} WHERE notes IS NOT NULL AND TRIM(notes) <> '' AND ip_address IS NOT NULL";
        foreach (db()->query($sql)->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $ip = trim(explode('/', (string) $r['ip'])[0]);
            if ($ip === '' || !ipv4_in_cidr($ip, $cidr)) {
                continue;
            }
            if (!isset($out[$ip])) {
                $out[$ip] = trim((string) $r['notes']);
            }
        }
    }
    return $out;
}

/**
 * Skaner: przepisuje komentarz z urządzenia do adresu, jeśli adres nie ma komentarza wpisanego ręcznie.
 * Ręczny komentarz (comment_auto = 0) nigdy nie jest nadpisywany.
 */
function ipam_sync_comments(array $network): void
{
    $pdo = db();
    $netId = (int) $network['id'];
    foreach (ipam_device_comments($network) as $ip => $note) {
        $stmt = $pdo->prepare('SELECT id, comment, comment_auto FROM network_addresses WHERE network_id = ? AND ip = ?');
        $stmt->execute([$netId, $ip]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            $pdo->prepare('INSERT INTO network_addresses (network_id, ip, comment, comment_auto, reserved, created_by) VALUES (?, ?, ?, 1, 0, ?)')
                ->execute([$netId, $ip, $note, 'skaner']);
            continue;
        }
        $empty = trim((string) $row['comment']) === '';
        if (($empty || (int) $row['comment_auto'] !== 0) && (string) $row['comment'] !== $note) {
            $pdo->prepare('UPDATE network_addresses SET comment = ?, comment_auto = 1, updated_at = NOW() WHERE id = ?')
                ->execute([$note, (int) $row['id']]);
        }
    }
}

/** Po każdym przebiegu skanów: synchronizacja komentarzy we wszystkich sieciach. */
function ipam_sync_all_comments(): void
{
    foreach (db()->query('SELECT * FROM networks')->fetchAll(PDO::FETCH_ASSOC) as $network) {
        ipam_sync_comments($network);
    }
}

/** Klasyfikacja adresu: busy (zajęty, także gdy zarezerwowany), reserved, free, edge (adres sieci/rozgłoszeniowy). */
function ipam_class(string $ip, array $range, ?array $info = null): string
{
    $long = ip2long($ip);
    if ($range['prefix'] <= 30 && ($long === $range['base'] || $long === $range['base'] + $range['size'] - 1)) {
        return 'edge';
    }
    if ($info && $info['busy']) {
        return 'busy';
    }
    if ($info && $info['reserved']) {
        return 'reserved';
    }
    return 'free';
}

/** Podsumowanie sieci: [capacity, busy, reserved, free] (edge nie wlicza się). */
function ipam_summary_counts(array $network): array
{
    $range = ipam_range((string) $network['cidr']);
    if (!$range) {
        return ['capacity' => 0, 'busy' => 0, 'reserved' => 0, 'free' => 0];
    }
    $states = ipam_states($network);
    $busy = 0;
    $reserved = 0;
    foreach ($states as $ip => $info) {
        $long = ip2long((string) $ip);
        if ($long < $range['first'] || $long > $range['last']) {
            continue;
        }
        if ($info['busy']) {
            $busy++;
        } elseif ($info['reserved']) {
            $reserved++;
        }
    }
    return ['capacity' => $range['capacity'], 'busy' => $busy, 'reserved' => $reserved, 'free' => $range['capacity'] - $busy - $reserved];
}

/** Komórka listy sieci: „wszystkich/wolnych”, np. 254/200. */
function ipam_summary_html(array $row): string
{
    $sum = ipam_summary_counts($row);
    if ($sum['capacity'] === 0) {
        return '<span class="text-muted">–</span>';
    }
    return '<span title="' . tf('zajęte {busy}, zarezerwowane', ['busy' => $sum['busy']]) . ' ' . $sum['reserved'] . '">'
         . e((string) $sum['capacity']) . ' / <strong>' . e((string) $sum['free']) . '</strong></span>';
}

/** Rezerwacja, ręczny wpis, komentarz i kasowanie adresów. Zwraca [ok, komunikat]. */
function ipam_apply_action(array $network, string $action, string $ip, array $fields, string $user): array
{
    $range = ipam_range((string) $network['cidr']);
    $ip = trim($ip);
    if (!$range || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || !ipv4_in_cidr($ip, (string) $network['cidr'])) {
        return [false, t('Adres {ip} nie należy do tej sieci.', ['ip' => $ip])];
    }
    $long = ip2long($ip);
    if ($range['prefix'] <= 30 && ($long === $range['base'] || $long === $range['base'] + $range['size'] - 1)) {
        return [false, t('Adres sieci i rozgłoszeniowy nie są do przydziału.')];
    }
    $pdo = db();
    $netId = (int) $network['id'];
    $stmt = $pdo->prepare('SELECT * FROM network_addresses WHERE network_id = ? AND ip = ?');
    $stmt->execute([$netId, $ip]);
    $existing = $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
    $isAdmin = user_is_admin_role();
    $reservedText = t('Rezerwacja') . ': ' . $user;

    if ($action === 'reserve') {
        if ($existing && $existing['reserved'] && $existing['reserved_by'] !== $user && !$isAdmin) {
            return [false, t('Adres jest już zarezerwowany przez') . ': ' . $existing['reserved_by'] . '.'];
        }
        $pdo->prepare('INSERT INTO network_addresses (network_id, ip, reserved, reserved_by, reserved_at, created_by)
            VALUES (?, ?, 1, ?, NOW(), ?) ON DUPLICATE KEY UPDATE reserved = 1, reserved_by = VALUES(reserved_by), reserved_at = NOW(), updated_at = NOW()')
            ->execute([$netId, $ip, $user, $user]);
        // Komentarz na start mówi, kto zarezerwował - nie nadpisuje ręcznego komentarza.
        $pdo->prepare('UPDATE network_addresses SET comment = ?, comment_auto = 2 WHERE network_id = ? AND ip = ? AND (comment IS NULL OR TRIM(comment) = \'\' OR comment_auto <> 0)')
            ->execute([$reservedText, $netId, $ip]);
        return [true, t('Zarezerwowano {ip} dla', ['ip' => $ip]) . ': ' . $user . '.'];
    }

    if ($action === 'release') {
        if (!$existing || !$existing['reserved']) {
            return [false, t('Adres nie jest zarezerwowany.')];
        }
        if ($existing['reserved_by'] !== $user && !$isAdmin) {
            return [false, t('Zwolnić może tylko osoba, która zarezerwowała adres (albo administrator).')];
        }
        $pdo->prepare('UPDATE network_addresses SET reserved = 0, reserved_by = NULL, reserved_at = NULL, updated_at = NOW() WHERE id = ?')
            ->execute([(int) $existing['id']]);
        // Komentarz z rezerwacji znika razem z nią; ręczny i z urządzenia zostają.
        $pdo->prepare('UPDATE network_addresses SET comment = NULL, comment_auto = 0 WHERE id = ? AND comment_auto = 2')
            ->execute([(int) $existing['id']]);
        return [true, t('Zwolniono rezerwację') . ' ' . $ip . '.'];
    }

    if ($action === 'comment') {
        $comment = trim((string) ($fields['comment'] ?? '')) ?: null;
        $pdo->prepare('INSERT INTO network_addresses (network_id, ip, comment, comment_auto, reserved, created_by)
            VALUES (?, ?, ?, 0, 0, ?) ON DUPLICATE KEY UPDATE comment = VALUES(comment), comment_auto = 0, updated_at = NOW()')
            ->execute([$netId, $ip, $comment, $user]);
        return [true, t('Zapisano komentarz dla') . ' ' . $ip . '.'];
    }

    if ($action === 'save') {
        $label = trim((string) ($fields['label'] ?? '')) ?: null;
        $comment = trim((string) ($fields['comment'] ?? '')) ?: null;
        $reserve = !empty($fields['reserved']);
        $reservedBy = trim((string) ($fields['reserved_by'] ?? '')) ?: $user;
        if ($reserve && $existing && $existing['reserved'] && $existing['reserved_by'] !== $reservedBy && !$isAdmin && $existing['reserved_by'] !== $user) {
            return [false, t('Adres jest już zarezerwowany przez') . ': ' . $existing['reserved_by'] . '.'];
        }
        // Ręcznie wpisany komentarz ma pierwszeństwo; bez komentarza przy rezerwacji - kto zarezerwował.
        $commentAuto = 0;
        if ($comment === null && $reserve) {
            $comment = t('Rezerwacja') . ': ' . $reservedBy;
            $commentAuto = 2;
        }
        $pdo->prepare('INSERT INTO network_addresses (network_id, ip, label, comment, comment_auto, reserved, reserved_by, reserved_at, created_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE label = VALUES(label), comment = VALUES(comment), comment_auto = VALUES(comment_auto), reserved = VALUES(reserved),
                reserved_by = VALUES(reserved_by), reserved_at = VALUES(reserved_at), updated_at = NOW()')
            ->execute([$netId, $ip, $label, $comment, $commentAuto, $reserve ? 1 : 0,
                $reserve ? $reservedBy : null, $reserve ? date('Y-m-d H:i:s') : null, $user]);
        return [true, t('Zapisano adres') . ' ' . $ip . '.'];
    }

    if ($action === 'delete') {
        if (!$existing) {
            return [false, t('Nie ma wpisu dla') . ' ' . $ip . '.'];
        }
        $pdo->prepare('DELETE FROM network_addresses WHERE id = ?')->execute([(int) $existing['id']]);
        return [true, t('Usunięto wpis') . ' ' . $ip . '.'];
    }

    return [false, t('Nieznana akcja.')];
}

/** Siatka adresów dla bloku (dla sieci większych niż /24 - wybrany blok /24). */
function ipam_grid_block(array $range, ?int $blockStart): array
{
    if ($range['prefix'] < 24) {
        $start = $blockStart ?? $range['base'];
        $start = $start & (~255 & 0xFFFFFFFF);
        if ($start < $range['base'] || $start >= $range['base'] + $range['size']) {
            $start = $range['base'];
        }
        return [$start, $start + 255];
    }
    return [$range['base'], $range['base'] + $range['size'] - 1];
}

/** Panel IPAM: siatka kwadratów, legenda, lista wpisów ręcznych i formularz dodania adresu. */
function render_ipam_panel(int $networkId, ?int $blockParam = null): string
{
    $stmt = db()->prepare('SELECT * FROM networks WHERE id = ?');
    $stmt->execute([$networkId]);
    $network = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$network) {
        return '';
    }
    $range = ipam_range((string) $network['cidr']);
    if (!$range) {
        return '<div class="text-muted p-3">' . te('Nieprawidłowy CIDR.') . '</div>';
    }
    ipam_sync_comments($network);
    layout_add_style('assets/ipam.css?v=2');
    layout_add_script('assets/ipam.js?v=20261221-block');

    [$start, $end] = ipam_grid_block($range, $blockParam);
    $states = ipam_states($network);
    // Zajęte adresy w każdym bloku /24 (urządzenia, serwery, VM i hosty wykryte skanem) - do listy bloków.
    $blockHosts = [];
    if ($range['prefix'] < 24) {
        foreach ($states as $ipStr => $info) {
            $long = ip2long((string) $ipStr);
            if ($info['busy'] && $long !== false && $long >= $range['base'] && $long < $range['base'] + $range['size']) {
                $blockHosts[$long & (~255 & 0xFFFFFFFF)] = ($blockHosts[$long & (~255 & 0xFFFFFFFF)] ?? 0) + 1;
            }
        }
    }
    $sum = ipam_summary_counts($network);
    $canManage = user_has('manage_inventory');
    $user = (string) (current_user()['name'] ?? '');
    $csrf = sysmon_csrf();
    $returnUrl = 'index.php?page=entity&type=networks&action=edit&id=' . $networkId . ($range['prefix'] < 24 ? '&block=' . $start : '') . '#network-members';

    // Dane do dymku: tylko adresy z informacją (reszta wolna).
    $data = [];
    for ($ip = $start; $ip <= $end; $ip++) {
        $ipStr = long2ip($ip);
        $info = $states[$ipStr] ?? null;
        $class = ipam_class($ipStr, $range, $info);
        $data[$ipStr] = [
            'ip' => $ipStr,
            'class' => $class,
            'gateway' => (bool) ($info['gateway'] ?? false),
            'members' => array_map(fn ($m) => [
                'label' => $m['label'] !== '' ? $m['label'] : t('nieznany host'),
                'type' => $m['type'],
                'id' => $m['id'],
                'source' => $m['source'],
                'mac' => $m['mac'],
                'url' => $m['type'] !== '' ? 'index.php?page=entity&type=' . $m['type'] . '&id=' . $m['id'] : null,
            ], $info['members'] ?? []),
            'manual' => $info['manual'] ?? false,
            'label' => $info['label'] ?? null,
            'comment' => $info['comment'] ?? null,
            'reserved' => $info['reserved'] ?? false,
            'reservedBy' => $info['reserved_by'] ?? null,
            'reservedAt' => $info['reserved_at'] ?? null,
            'canComment' => $canManage && $class !== 'edge',
            'canReserve' => $canManage && $class !== 'edge' && $class !== 'busy' && !($info['reserved'] ?? false),
            'canRelease' => $canManage && ($info['reserved'] ?? false) && (($info['reserved_by'] ?? '') === $user || user_is_admin_role()),
        ];
    }
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    $flash = $_SESSION['ipam_flash'] ?? null;
    unset($_SESSION['ipam_flash']);

    ob_start();
    ?>
    <div class="ipam" data-network="<?= $networkId ?>" data-csrf="<?= e($csrf) ?>" data-return="<?= e($returnUrl) ?>" data-can-manage="<?= $canManage ? '1' : '0' ?>">
        <?php if ($flash): ?><div class="alert alert-<?= e($flash['class']) ?> py-2"><?= e($flash['text']) ?></div><?php endif; ?>
        <div class="d-flex flex-wrap align-items-center mb-2">
            <div class="mr-3"><strong><?= te('Wolne:') ?> <?= e((string) $sum['free']) ?></strong> <span class="text-muted"><?= te('z') ?> <?= e((string) $sum['capacity']) ?> (<?= te('zajęte') ?> <?= e((string) $sum['busy']) ?>, <?= te('rezerwacje') ?> <?= e((string) $sum['reserved']) ?>)</span></div>
            <?php if ($range['prefix'] < 24): ?>
                <form method="get" action="index.php" class="form-inline ml-auto js-ipam-block-form">
                    <input type="hidden" name="page" value="entity">
                    <input type="hidden" name="type" value="networks">
                    <input type="hidden" name="action" value="edit">
                    <input type="hidden" name="id" value="<?= $networkId ?>">
                    <label class="small mr-2 mb-0"><?= te('Blok /24:') ?></label>
                    <select class="form-control form-control-sm js-ipam-block" name="block">
                        <?php for ($b = $range['base']; $b < $range['base'] + $range['size']; $b += 256): ?>
                            <option value="<?= $b ?>"<?= $b === $start ? ' selected' : '' ?>><?= e(long2ip($b)) ?>/24<?= !empty($blockHosts[$b]) ? ' – ' . e(t('hosty: {n}', ['n' => $blockHosts[$b]])) : '' ?></option>
                        <?php endfor; ?>
                    </select>
                </form>
            <?php endif; ?>
        </div>
        <div class="ipam-legend small mb-2">
            <span class="ipam-chip ipam-free"></span><?= te('wolne') ?>

            <span class="ipam-chip ipam-busy ml-2"></span><?= te('zajęte') ?>

            <span class="ipam-chip ipam-reserved ml-2"></span><?= te('rezerwacja') ?>

            <span class="ipam-chip ipam-edge ml-2"></span><?= te('sieć / rozgłoszeniowy') ?>

        </div>
        <div class="ipam-grid">
            <?php foreach ($data as $ipStr => $cell): ?>
                <?php $last = (int) explode('.', $ipStr)[3]; ?>
                <div class="ipam-cell ipam-<?= e($cell['class']) ?>" data-ip="<?= e($ipStr) ?>"><?= $last ?></div>
            <?php endforeach; ?>
        </div>
        <script type="application/json" class="js-ipam-data"><?= $json ?></script>
        <div class="ipam-tip" hidden></div>

        <?php if ($canManage): ?>
        <div class="card card-outline card-secondary mt-3">
            <div class="card-header py-2"><strong><?= te('Dodaj / zarezerwuj adres ręcznie') ?></strong> <span class="small text-muted">– <?= te('adres nie musi istnieć w sieci') ?></span></div>
            <div class="card-body py-2">
                <form method="post" action="network_address.php">
                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                    <input type="hidden" name="network_id" value="<?= $networkId ?>">
                    <input type="hidden" name="action" value="save">
                    <input type="hidden" name="return" value="<?= e($returnUrl) ?>">
                    <div class="form-row align-items-end">
                        <div class="form-group col-md-2 mb-2"><label class="small mb-0"><?= te('Adres IP') ?></label>
                            <input class="form-control form-control-sm" name="ip" required placeholder="<?= e(long2ip($range['first'])) ?>"></div>
                        <div class="form-group col-md-3 mb-2"><label class="small mb-0"><?= te('Opis (co to jest)') ?></label>
                            <input class="form-control form-control-sm" name="label" maxlength="190"></div>
                        <div class="form-group col-md-3 mb-2"><label class="small mb-0"><?= te('Komentarz') ?></label>
                            <input class="form-control form-control-sm" name="comment"></div>
                        <div class="form-group col-md-2 mb-2"><label class="small mb-0"><?= te('Osoba rezerwująca') ?></label>
                            <input class="form-control form-control-sm" name="reserved_by" value="<?= e($user) ?>"></div>
                        <div class="form-group col-md-1 mb-2"><div class="custom-control custom-checkbox mt-3">
                            <input class="custom-control-input" type="checkbox" id="ipam-reserve-new" name="reserved" value="1">
                            <label class="custom-control-label small" for="ipam-reserve-new"><?= te('Rezerwacja') ?></label></div></div>
                    </div>
                    <button type="submit" class="btn btn-sm btn-primary"><?= te('Zapisz adres') ?></button>
                </form>
            </div>
        </div>
        <?php endif; ?>

    </div>
    <?php
    return (string) ob_get_clean();
}
