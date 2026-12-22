<?php

/**
 * Dostępy do zarządzania: wiele wpisów na element (np. jeden przez API, drugi przez SSH, trzeci iDRAC),
 * do tego automatycznie dostępy skanujące z "Agenty skanujące". Hasła zawsze szyfrowane w bazie,
 * w HTML tylko gwiazdki - odkrycie hasła idzie osobnym żądaniem (AJAX) i wymaga uprawnienia "Widzi hasła".
 */

function migrate_accesses(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS management_accesses (
        id INT AUTO_INCREMENT PRIMARY KEY,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        label VARCHAR(190) NULL,
        protocol VARCHAR(40) NULL,
        url VARCHAR(255) NULL,
        port INT NULL,
        login VARCHAR(190) NULL,
        secret_enc TEXT NULL,
        notes VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
        INDEX idx_management_accesses_entity (entity_type, entity_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    $claim = function (string $seed) use ($pdo): bool {
        try {
            $stmt = $pdo->prepare('INSERT IGNORE INTO sysmon_seed_state (seed_name) VALUES (?)');
            $stmt->execute([$seed]);
            return $stmt->rowCount() === 1;
        } catch (Throwable $e) {
            return false;
        }
    };

    // Jednorazowo: pojedynczy dostęp z kolumn mgmt_* → wpisy listy dostępów.
    if ($claim('management_accesses_from_columns')) {
        foreach (['physical_servers', 'hypervisors', 'network_devices'] as $table) {
            try {
                $rows = $pdo->query("SELECT id, mgmt_url, mgmt_protocol, mgmt_login, mgmt_secret_enc FROM {$table} WHERE mgmt_url IS NOT NULL OR mgmt_login IS NOT NULL OR mgmt_secret_enc IS NOT NULL")->fetchAll();
                $insert = $pdo->prepare('INSERT INTO management_accesses (entity_type, entity_id, label, protocol, url, login, secret_enc) VALUES (?, ?, ?, ?, ?, ?, ?)');
                foreach ($rows as $row) {
                    $insert->execute([$table, (int) $row['id'], 'Panel zarządzania', $row['mgmt_protocol'], $row['mgmt_url'], $row['mgmt_login'], $row['mgmt_secret_enc']]);
                }
            } catch (Throwable $e) {
                // brak kolumn mgmt_* - nic do przeniesienia
            }
        }
    }

    // Jednorazowo: hasła kont dostępowych zapisane jawnie → szyfrowane.
    if ($claim('encrypt_account_secrets_v1')) {
        foreach (array_merge(access_account_tables(), ['business_system_users']) as $table) {
            try {
                $rows = $pdo->query("SELECT id, password_secret FROM {$table} WHERE password_secret IS NOT NULL AND password_secret <> '' AND password_secret NOT LIKE 'v1:%'")->fetchAll();
                $update = $pdo->prepare("UPDATE {$table} SET password_secret = ? WHERE id = ?");
                foreach ($rows as $row) {
                    $update->execute([scan_encrypt((string) $row['password_secret']), (int) $row['id']]);
                }
            } catch (Throwable $e) {
                // tabela nie istnieje albo brak klucza - hasła zostają bez zmian (odczyt obsługuje oba zapisy)
            }
        }
    }
}

function access_account_tables(): array
{
    return ['physical_server_users', 'network_device_users', 'hypervisor_users', 'virtual_machine_users', 'application_users', 'project_users', 'access_credentials'];
}

function access_entity_types(): array
{
    return ['physical_servers', 'hypervisors', 'network_devices', 'virtual_machines'];
}

/** Zapisane hasło → jawny tekst (obsługuje też stare, niezaszyfrowane wpisy). */
function secret_plain(?string $stored): string
{
    $stored = (string) $stored;
    if ($stored === '') {
        return '';
    }
    return str_starts_with($stored, 'v1:') ? scan_decrypt($stored) : $stored;
}

/**
 * Hasło w HTML: zawsze gwiazdki. Uprawniony użytkownik dostaje przycisk "Pokaż" (AJAX),
 * pozostali - samą maskę z kłódką. Pusty tekst, gdy hasła nie zapisano.
 */
function secret_mask(bool $hasSecret, string $url, bool $allowed): string
{
    if (!$hasSecret) {
        return '<span class="text-muted">-</span>';
    }
    if (!$allowed) {
        return '<span class="text-muted" title="' . te('Brak uprawnienia „Widzi hasła” dla tego elementu') . '"><i class="fas fa-lock mr-1"></i>••••••••</span>';
    }
    return '<span class="text-nowrap"><code class="js-secret" data-url="' . e($url) . '">••••••••</code> <button type="button" class="btn btn-xs btn-default js-secret-show"><i class="fas fa-eye mr-1"></i>' . te('Pokaż') . '</button></span>';
}

function account_secret_mask(string $table, array $row): string
{
    if (function_exists('scan_account_password_unavailable') && scan_account_password_unavailable($row)) {
        return '<span class="text-muted text-nowrap" title="' . te('Konto odczytane ze skanu - hasła nie da się odczytać z urządzenia') . '"><i class="fas fa-ban mr-1"></i>' . te('NIEDOSTĘPNE') . '</span>';
    }
    return secret_mask(
        !empty($row['password_secret']),
        'index.php?page=secret&kind=account&table=' . rawurlencode($table) . '&id=' . (int) $row['id'],
        user_can_row('secrets', $table, $row)
    );
}

function accesses_for(string $type, int $id): array
{
    $stmt = db()->prepare('SELECT * FROM management_accesses WHERE entity_type = ? AND entity_id = ? ORDER BY id');
    $stmt->execute([$type, $id]);
    return $stmt->fetchAll();
}

function access_save(string $type, int $id, array $post): void
{
    if (!in_array($type, access_entity_types(), true)) {
        return;
    }
    $accessId = (int) ($post['access_id'] ?? 0);
    $url = trim((string) ($post['url'] ?? ''));
    $protocol = (string) ($post['protocol'] ?? '');
    if ($url !== '' && !preg_match('#^[a-z][a-z0-9+.\-]*://#i', $url) && in_array($protocol, ['', 'https', 'http', 'idrac', 'ilo', 'cimc', 'api'], true)) {
        $url = ($protocol === 'http' ? 'http://' : 'https://') . $url;
    }
    $port = (int) ($post['port'] ?? 0);
    $fields = [
        'label' => mb_substr(trim((string) ($post['label'] ?? '')), 0, 190) ?: null,
        'protocol' => isset(management_protocols()[$protocol]) ? $protocol : null,
        'url' => $url !== '' ? mb_substr($url, 0, 255) : null,
        'port' => ($port >= 1 && $port <= 65535) ? $port : null,
        'login' => mb_substr(trim((string) ($post['login'] ?? '')), 0, 190) ?: null,
        'notes' => mb_substr(trim((string) ($post['notes'] ?? '')), 0, 255) ?: null,
    ];
    $password = (string) ($post['password'] ?? '');
    if ($password !== '') {
        $fields['secret_enc'] = scan_encrypt($password);
    } elseif (!empty($post['clear_password'])) {
        $fields['secret_enc'] = null;
    }
    if (!array_filter($fields, fn ($v) => $v !== null) && !$accessId) {
        throw new RuntimeException(t('Podaj przynajmniej adres albo login.'));
    }

    $pdo = db();
    if ($accessId) {
        $sets = implode(', ', array_map(fn ($f) => "{$f} = :{$f}", array_keys($fields)));
        $fields['id'] = $accessId;
        $fields['entity_type'] = $type;
        $fields['entity_id'] = $id;
        $pdo->prepare("UPDATE management_accesses SET {$sets} WHERE id = :id AND entity_type = :entity_type AND entity_id = :entity_id")->execute($fields);
        return;
    }
    $fields['entity_type'] = $type;
    $fields['entity_id'] = $id;
    $cols = array_keys($fields);
    $pdo->prepare('INSERT INTO management_accesses (' . implode(', ', $cols) . ') VALUES (:' . implode(', :', $cols) . ')')->execute($fields);
}

function access_delete(string $type, int $id, int $accessId): void
{
    db()->prepare('DELETE FROM management_accesses WHERE id = ? AND entity_type = ? AND entity_id = ?')->execute([$accessId, $type, $id]);
}

function render_accesses_panel(string $type, int $id, array $row, bool $canEdit): string
{
    if (!in_array($type, access_entity_types(), true)) {
        return '';
    }
    $protocols = management_protocols();
    $accesses = accesses_for($type, $id);
    $canSecrets = user_can('secrets', $type, $id);
    $editId = (int) ($_GET['access_edit'] ?? 0);
    $edit = null;
    foreach ($accesses as $access) {
        if ((int) $access['id'] === $editId) {
            $edit = $access;
        }
    }
    $suggest = !empty($row['management_ip']) && filter_var($row['management_ip'], FILTER_VALIDATE_IP) ? 'https://' . $row['management_ip'] : 'https://10.0.0.10';
    $base = 'index.php?page=entity&type=' . $type . '&id=' . $id;

    ob_start();
    ?>
    <div class="card card-outline card-warning" id="management">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-key mr-1"></i><?= te('Dostępy do zarządzania') ?> <span class="badge badge-light border"><?= count($accesses) ?></span></h3>
            <div class="card-tools small text-muted"><i class="fas fa-lock mr-1"></i><?= te('hasła szyfrowane, widoczne po kliknięciu') ?><?= $canSecrets ? '' : ' (' . te('nie masz uprawnienia „Widzi hasła”') . ')' ?></div>
        </div>
        <div class="card-body table-responsive p-0">
            <table class="table table-sm table-hover mb-0">
                <thead><tr><th><?= te('Dostęp') ?></th><th><?= te('Tryb') ?></th><th><?= te('Adres') ?></th><th><?= te('Login') ?></th><th><?= te('Hasło') ?></th><th><?= te('Uwagi') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
                <tbody>
                <?php foreach ($accesses as $access): ?>
                    <tr class="<?= $edit && (int) $edit['id'] === (int) $access['id'] ? 'table-warning' : '' ?>">
                        <td><?= e((string) ($access['label'] ?: t('Dostęp'))) ?></td>
                        <td><?= e($protocols[$access['protocol'] ?? ''] ?? '') ?></td>
                        <td>
                            <?php if (!empty($access['url'])): ?>
                                <?php if (preg_match('#^https?://#i', (string) $access['url'])): ?><a href="<?= e($access['url']) ?>" target="_blank" rel="noopener noreferrer"><i class="fas fa-external-link-alt mr-1"></i><?= e($access['url']) ?></a><?php else: ?><code><?= e($access['url']) ?></code><?php endif; ?>
                            <?php endif; ?>
                            <?= $access['port'] ? '<span class="text-muted">port ' . (int) $access['port'] . '</span>' : '' ?>
                        </td>
                        <td><?= $access['login'] ? '<code class="js-copy" title="' . te('Kliknij, aby skopiować') . '">' . e($access['login']) . '</code>' : '' ?></td>
                        <td><?= secret_mask(!empty($access['secret_enc']), 'index.php?page=secret&kind=access&id=' . (int) $access['id'], $canSecrets) ?></td>
                        <td class="small text-muted text-wrap"><?= e((string) $access['notes']) ?></td>
                        <td class="text-right text-nowrap">
                            <?php if ($canEdit): ?>
                                <a class="btn btn-xs btn-default" href="<?= e($base . '&action=edit&access_edit=' . (int) $access['id']) ?>#management"><i class="fas fa-edit"></i></a>
                                <a class="btn btn-xs btn-danger" href="<?= e($base . '&action=access_delete&access_id=' . (int) $access['id']) ?>" onclick="return confirm(<?= tj('Usunąć ten dostęp?') ?>)"><i class="fas fa-trash"></i></a>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$accesses): ?>
                    <tr><td colspan="7" class="text-muted"><?= te('Brak dostępów. Dodaj poniżej (np. iDRAC, panel WWW, SSH, API). Loginy i hasła wpisane w') ?> <a href="index.php?page=agents"><?= te('Agentach skanujących') ?></a> <?= te('służą tylko do skanowania i tutaj się nie pojawiają.') ?></td></tr>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
        <?php if ($canEdit): ?>
        <div class="card-footer">
            <form method="post" action="<?= e($base . '&action=access_save') ?>" autocomplete="off">
                <input type="hidden" name="access_id" value="<?= (int) ($edit['id'] ?? 0) ?>">
                <div class="form-row">
                    <div class="form-group col-md-2 mb-2"><label class="small mb-1"><?= te('Nazwa dostępu') ?></label><input class="form-control form-control-sm" name="label" value="<?= e((string) ($edit['label'] ?? '')) ?>" placeholder="<?= te('np. iDRAC, API, SSH root') ?>"></div>
                    <div class="form-group col-md-2 mb-2"><label class="small mb-1"><?= te('Tryb') ?></label>
                        <select class="form-control form-control-sm" name="protocol">
                            <option value="">-</option>
                            <?php foreach ($protocols as $key => $label): ?><option value="<?= e($key) ?>" <?= ($edit['protocol'] ?? '') === $key ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group col-md-3 mb-2"><label class="small mb-1"><?= te('Adres (URL albo host)') ?></label><input class="form-control form-control-sm" name="url" value="<?= e((string) ($edit['url'] ?? '')) ?>" placeholder="<?= e($suggest) ?>"></div>
                    <div class="form-group col-md-1 mb-2"><label class="small mb-1"><?= te('Port') ?></label><input class="form-control form-control-sm" type="number" min="1" max="65535" name="port" value="<?= e((string) ($edit['port'] ?? '')) ?>"></div>
                    <div class="form-group col-md-2 mb-2"><label class="small mb-1"><?= te('Login') ?></label><input class="form-control form-control-sm" name="login" value="<?= e((string) ($edit['login'] ?? '')) ?>" autocomplete="off"></div>
                    <div class="form-group col-md-2 mb-2"><label class="small mb-1"><?= te('Hasło') ?></label><input class="form-control form-control-sm" type="password" name="password" autocomplete="new-password" placeholder="<?= $edit && !empty($edit['secret_enc']) ? te('bez zmian') : '' ?>"></div>
                </div>
                <div class="form-row align-items-center">
                    <div class="col-md-8"><input class="form-control form-control-sm" name="notes" value="<?= e((string) ($edit['notes'] ?? '')) ?>" placeholder="<?= te('Uwagi (np. tylko z sieci MGMT, konto tylko do odczytu)') ?>"></div>
                    <div class="col-md-4 text-right">
                        <?php if ($edit && !empty($edit['secret_enc'])): ?><label class="small mb-0 mr-2"><input type="checkbox" name="clear_password" value="1"> <?= te('usuń hasło') ?></label><?php endif; ?>
                        <?php if ($edit): ?><a class="btn btn-sm btn-default" href="<?= e($base . '&action=edit') ?>#management"><?= te('Anuluj') ?></a><?php endif; ?>
                        <button class="btn btn-sm btn-primary"><i class="fas fa-<?= $edit ? 'save' : 'plus' ?> mr-1"></i><?= $edit ? te('Zapisz dostęp') : te('Dodaj dostęp') ?></button>
                    </div>
                </div>
            </form>
        </div>
        <?php endif; ?>
    </div>
    <?php
    return (string) ob_get_clean();
}
