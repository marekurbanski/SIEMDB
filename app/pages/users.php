<?php

/**
 * Użytkownicy i uprawnienia: rola, znaczniki globalne, ograniczenie do zakresu, nadania per projekt / tag,
 * klonowanie uprawnień na innych użytkowników. Wymaga uprawnienia "Zarządza użytkownikami".
 */

if (!user_has('manage_users')) {
    render_forbidden('Użytkownicy', 'zarządzania użytkownikami i uprawnieniami', 'users');
    return;
}

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}
$csrf = $_SESSION['csrf'];
$pdo = db();
$me = current_user_record();
$iAmAdmin = $me['role'] === 'admin';
$flags = [
    'can_view_secrets' => ['Widzi hasła', 'fas fa-eye', 'odkrywa hasła wszędzie, gdzie ma podgląd'],
    'can_power' => ['Akcje zasilania', 'fas fa-power-off', 'reboot / shutdown / power on wszędzie, gdzie ma podgląd'],
    'can_manage_inventory' => ['Zarządza skanami', 'fas fa-satellite-dish', 'dodaje urządzenia do skanowania, akceptuje wykryte hosty'],
    'can_manage_users' => ['Zarządza użytkownikami', 'fas fa-users-cog', 'użytkownicy, uprawnienia, klonowanie'],
];
$scopes = [
    'project' => ['Projekty', 'fas fa-folder-open', 'SELECT id, name FROM projects ORDER BY name', 'obejmuje elementy przypięte do projektu (także dodane później), karty SIM w jego urządzeniach i zadania'],
    'tag' => ['Tagi', 'fas fa-tags', 'SELECT id, name FROM tags ORDER BY name', 'elementy oznaczone tagiem'],
];
$actionLabels = permission_action_labels();

function users_flash(string $class, string $text): void
{
    $_SESSION['users_flash'] = ['class' => $class, 'text' => $text];
}

/** Osoba bez roli admin nie może zmieniać administratorów ani nadawać roli admin. */
function users_can_touch(array $target, bool $iAmAdmin): bool
{
    return $iAmAdmin || $target['role'] !== 'admin';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    $id = (int) ($_POST['id'] ?? 0);
    $back = 'index.php?page=users' . ($id ? '&action=edit&id=' . $id : '');
    if (!hash_equals($csrf, (string) ($_POST['csrf'] ?? ''))) {
        users_flash('danger', 'Formularz wygasł - odśwież stronę i spróbuj ponownie.');
        redirect($back);
    }

    try {
        if ($action === 'save_user') {
            $name = trim((string) ($_POST['name'] ?? ''));
            $email = trim((string) ($_POST['email'] ?? ''));
            $role = (string) ($_POST['role'] ?? 'viewer');
            $role = in_array($role, ['admin', 'editor', 'viewer'], true) ? $role : 'viewer';
            $password = (string) ($_POST['password'] ?? '');
            if ($name === '' || $email === '') {
                throw new RuntimeException('Uzupełnij nazwę i e-mail.');
            }
            if ($role === 'admin' && !$iAmAdmin) {
                throw new RuntimeException('Rolę administratora może nadać tylko administrator.');
            }
            $data = [
                'name' => $name,
                'email' => $email,
                'role' => $role,
                'active' => !empty($_POST['active']) ? 1 : 0,
                'restricted' => !empty($_POST['restricted']) ? 1 : 0,
                'function_id' => isset(job_functions()[(int) ($_POST['function_id'] ?? 0)]) ? (int) $_POST['function_id'] : null,
            ];
            foreach (array_keys($flags) as $flag) {
                $data[$flag] = !empty($_POST[$flag]) ? 1 : 0;
            }

            if ($id) {
                $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');
                $stmt->execute([$id]);
                $target = $stmt->fetch();
                if (!$target || !users_can_touch($target, $iAmAdmin)) {
                    throw new RuntimeException('Nie możesz zmieniać tego użytkownika.');
                }
                if ($id === (int) $me['id']) {
                    // Nie odbieramy sobie dostępu do tej strony ani aktywności.
                    $data['active'] = 1;
                    $data['role'] = $me['role'];
                    $data['can_manage_users'] = (int) $me['can_manage_users'];
                }
                if ($password !== '') {
                    $data['password_hash'] = password_hash($password, PASSWORD_DEFAULT);
                }
                $sets = implode(', ', array_map(fn ($f) => "{$f} = :{$f}", array_keys($data)));
                $data['id'] = $id;
                $pdo->prepare("UPDATE users SET {$sets} WHERE id = :id")->execute($data);
            } else {
                if ($password === '') {
                    throw new RuntimeException('Nowy użytkownik musi mieć hasło.');
                }
                $data['password_hash'] = password_hash($password, PASSWORD_DEFAULT);
                $cols = array_keys($data);
                $pdo->prepare('INSERT INTO users (' . implode(', ', $cols) . ') VALUES (:' . implode(', :', $cols) . ')')->execute($data);
                $id = (int) $pdo->lastInsertId();
            }

            // Dwuetapowe logowanie (2FA) - ustawiane osobno, nie wchodzi w UPDATE danych konta.

            // Nadania: zaznaczenie czegokolwiek w wierszu daje podgląd tego zakresu.
            $pdo->prepare('DELETE FROM user_grants WHERE user_id = ?')->execute([$id]);
            $insert = $pdo->prepare('INSERT INTO user_grants (user_id, scope_type, scope_id, can_view, can_edit, can_delete, can_secrets, can_power) VALUES (?, ?, ?, 1, ?, ?, ?, ?)');
            foreach (array_keys($scopes) as $scopeType) {
                foreach ((array) ($_POST['grant'][$scopeType] ?? []) as $scopeId => $checked) {
                    if (!is_array($checked) || !array_filter($checked)) {
                        continue;
                    }
                    $insert->execute([$id, $scopeType, (int) $scopeId, !empty($checked['edit']) ? 1 : 0, !empty($checked['delete']) ? 1 : 0, !empty($checked['secrets']) ? 1 : 0, !empty($checked['power']) ? 1 : 0]);
                }
            }
            users_flash('success', 'Zapisano użytkownika i jego uprawnienia.');
            redirect('index.php?page=users&action=edit&id=' . $id);
        }

        if ($action === 'toggle') {
            if ($id && $id !== (int) $me['id']) {
                $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');
                $stmt->execute([$id]);
                $target = $stmt->fetch();
                if ($target && users_can_touch($target, $iAmAdmin)) {
                    $pdo->prepare('UPDATE users SET active = 1 - active WHERE id = ?')->execute([$id]);
                }
            }
            redirect('index.php?page=users');
        }

        if ($action === 'reset_2fa') {
            $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');
            $stmt->execute([$id]);
            $target = $stmt->fetch();
            if (!$target || !users_can_touch($target, $iAmAdmin)) {
                throw new RuntimeException('Nie możesz zmieniać tego użytkownika.');
            }
            $pdo->prepare('UPDATE users SET totp_secret_enc = NULL, totp_last_step = NULL WHERE id = ?')->execute([$id]);
            log_event('auth', '2fa_reset', 'Zresetowano dwuetapowe logowanie (QR zostanie pokazany ponownie)', 'warning', ['user' => $target['email']]);
            users_flash('success', 'Zresetowano 2FA dla ' . $target['name'] . '. Przy następnym logowaniu zeskanuje kod QR od nowa.');
            redirect('index.php?page=users');
        }

        if ($action === 'clone') {
            $sourceId = (int) ($_POST['source_id'] ?? 0);
            $targets = array_map('intval', (array) ($_POST['targets'] ?? []));
            $withRole = !empty($_POST['with_role']);
            $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');
            $stmt->execute([$sourceId]);
            $source = $stmt->fetch();
            if (!$source) {
                throw new RuntimeException('Wybierz użytkownika, z którego kopiujesz uprawnienia.');
            }
            if (!$iAmAdmin && ($source['role'] === 'admin' || $withRole && $source['role'] === 'admin')) {
                throw new RuntimeException('Uprawnienia administratora może kopiować tylko administrator.');
            }
            $allowedTargets = [];
            foreach ($targets as $targetId) {
                $stmt->execute([$targetId]);
                $target = $stmt->fetch();
                if ($target && $targetId !== (int) $me['id'] && $targetId !== $sourceId && users_can_touch($target, $iAmAdmin)) {
                    $allowedTargets[] = $targetId;
                }
            }
            if (!$allowedTargets) {
                throw new RuntimeException('Zaznacz przynajmniej jednego użytkownika docelowego (innego niż Ty i niż źródłowy).');
            }
            $count = permissions_clone($sourceId, $allowedTargets, $withRole);
            users_flash('success', 'Skopiowano uprawnienia użytkownika ' . $source['name'] . ' na ' . $count . ' ' . ($count === 1 ? 'osobę' : 'osoby/osób') . '.');
            redirect('index.php?page=users#clone');
        }
        throw new RuntimeException('Nieznana akcja.');
    } catch (Throwable $e) {
        $text = $e instanceof PDOException && str_contains($e->getMessage(), 'Duplicate') ? 'Użytkownik z takim adresem e-mail już istnieje.' : $e->getMessage();
        users_flash('danger', $text);
        redirect($back);
    }
}

$message = '';
if (!empty($_SESSION['users_flash'])) {
    $flash = $_SESSION['users_flash'];
    unset($_SESSION['users_flash']);
    $message = '<div class="alert alert-' . e($flash['class']) . '">' . e($flash['text']) . '</div>';
}

$users = $pdo->query('SELECT u.*, (SELECT COUNT(*) FROM user_grants g WHERE g.user_id = u.id) AS grants FROM users u ORDER BY u.name')->fetchAll();
$editId = (($_GET['action'] ?? '') === 'edit') ? (int) ($_GET['id'] ?? 0) : 0;
$isNew = ($_GET['action'] ?? '') === 'new';
$editUser = null;
foreach ($users as $user) {
    if ((int) $user['id'] === $editId) {
        $editUser = $user;
    }
}
$formUser = $editUser ?: ['id' => 0, 'name' => '', 'email' => '', 'role' => 'viewer', 'active' => 1, 'restricted' => 0, 'can_view_secrets' => 0, 'can_power' => 0, 'can_manage_users' => 0, 'can_manage_inventory' => 0];
$grants = [];
if ($editUser) {
    foreach (user_grants((int) $editUser['id']) as $grant) {
        $grants[$grant['scope_type']][(int) $grant['scope_id']] = $grant;
    }
}
$roleLabels = ['admin' => ['Administrator', 'danger'], 'editor' => ['Edytor', 'primary'], 'viewer' => ['Podgląd', 'secondary']];

ob_start();
?>
<?= $message ?>

<?php if ($editUser || $isNew): ?>
<div class="card card-primary card-outline">
    <div class="card-header">
        <h3 class="card-title"><?= $editUser ? 'Uprawnienia: ' . e($editUser['name']) : 'Nowy użytkownik' ?></h3>
        <div class="card-tools"><a class="btn btn-sm btn-default" href="index.php?page=users"><i class="fas fa-chevron-left mr-1"></i>Lista</a></div>
    </div>
    <form method="post" action="index.php?page=users" autocomplete="off">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="save_user">
        <input type="hidden" name="id" value="<?= (int) $formUser['id'] ?>">
        <div class="card-body">
            <div class="form-row">
                <div class="form-group col-md-3"><label>Imię i nazwisko</label><input class="form-control" name="name" required value="<?= e($formUser['name']) ?>"></div>
                <div class="form-group col-md-3"><label>E-mail (login)</label><input class="form-control" type="email" name="email" required value="<?= e($formUser['email']) ?>"></div>
                <div class="form-group col-md-2"><label>Hasło</label><input class="form-control" type="password" name="password" autocomplete="new-password" placeholder="<?= $editUser ? 'bez zmian' : '' ?>" <?= $editUser ? '' : 'required' ?>></div>
                <div class="form-group col-md-2"><label>Rola</label>
                    <select class="form-control" name="role">
                        <?php foreach ($roleLabels as $key => [$label]): ?>
                            <?php if ($key === 'admin' && !$iAmAdmin) { continue; } ?>
                            <option value="<?= e($key) ?>" <?= $formUser['role'] === $key ? 'selected' : '' ?>><?= e($label) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="form-group col-md-2"><label>Konto</label>
                    <div class="custom-control custom-switch mt-2"><input type="checkbox" class="custom-control-input" id="u-active" name="active" value="1" <?= !empty($formUser['active']) ? 'checked' : '' ?>><label class="custom-control-label" for="u-active">aktywne</label></div>
                </div>
            </div>
            <div class="form-row"><div class="form-group col-md-3"><label for="u-function">Funkcja</label><select class="form-control" id="u-function" name="function_id"><?= job_function_options((int) ($formUser['function_id'] ?? 0)) ?></select></div></div>
            <p class="text-muted small mb-3"><strong>Administrator</strong> może wszystko. <strong>Edytor</strong> edytuje i usuwa, <strong>Podgląd</strong> tylko ogląda - w całej bazie albo, przy zaznaczonym ograniczeniu, tylko w nadanym zakresie.</p>

            <h6>Uprawnienia globalne</h6>
            <div class="row mb-2">
                <?php foreach ($flags as $flag => [$label, $icon, $hint]): ?>
                    <div class="col-md-3 mb-2">
                        <div class="custom-control custom-checkbox">
                            <input type="checkbox" class="custom-control-input" id="f-<?= e($flag) ?>" name="<?= e($flag) ?>" value="1" <?= !empty($formUser[$flag]) ? 'checked' : '' ?>>
                            <label class="custom-control-label" for="f-<?= e($flag) ?>"><i class="<?= e($icon) ?> mr-1 text-muted"></i><?= e($label) ?></label>
                            <div class="small text-muted"><?= e($hint) ?></div>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
            <div class="custom-control custom-checkbox mb-3">
                <input type="checkbox" class="custom-control-input" id="u-restricted" name="restricted" value="1" <?= !empty($formUser['restricted']) ? 'checked' : '' ?>>
                <label class="custom-control-label" for="u-restricted"><i class="fas fa-filter mr-1 text-muted"></i><strong>Ograniczony</strong> - widzi tylko elementy z projektów i tagów zaznaczonych poniżej (i tylko z nadanymi tam prawami)</label>
            </div>

            <h6>Nadania na projekty i tagi</h6>
            <p class="text-muted small">Zaznaczenie czegokolwiek w wierszu daje podgląd tego zakresu. U użytkownika nieograniczonego nadania dodają prawa ponad rolę (np. hasła tylko w jednym projekcie).</p>
            <div class="row">
                <?php foreach ($scopes as $scopeType => [$title, $icon, $sql, $hint]): ?>
                    <?php $items = $pdo->query($sql)->fetchAll(); ?>
                    <div class="col-xl-4 mb-3">
                        <div class="grant-box">
                            <div class="grant-box-head"><i class="<?= e($icon) ?> mr-1"></i><strong><?= e($title) ?></strong><div class="small text-muted"><?= e($hint) ?></div></div>
                            <table class="table table-sm mb-0 grant-table">
                                <thead><tr><th><?= e($title) ?></th><?php foreach ($actionLabels as $label): ?><th class="text-center small"><?= e($label) ?></th><?php endforeach; ?></tr></thead>
                                <tbody>
                                <?php foreach ($items as $item): ?>
                                    <?php $g = $grants[$scopeType][(int) $item['id']] ?? null; ?>
                                    <tr>
                                        <td><?= e($item['name']) ?></td>
                                        <?php foreach (array_keys($actionLabels) as $act): ?>
                                            <td class="text-center"><input type="checkbox" name="grant[<?= e($scopeType) ?>][<?= (int) $item['id'] ?>][<?= e($act) ?>]" value="1" <?= $g && ($act === 'view' || !empty($g['can_' . $act])) ? 'checked' : '' ?> aria-label="<?= e($item['name'] . ': ' . $actionLabels[$act]) ?>"></td>
                                        <?php endforeach; ?>
                                    </tr>
                                <?php endforeach; ?>
                                <?php if (!$items): ?><tr><td colspan="6" class="text-muted small">Brak pozycji - dodaj je w menu (<?= e($title) ?>).</td></tr><?php endif; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
        <div class="card-footer">
            <button class="btn btn-primary"><i class="fas fa-save mr-1"></i>Zapisz użytkownika i uprawnienia</button>
            <a class="btn btn-default" href="index.php?page=users">Anuluj</a>
        </div>
    </form>
</div>
<?php endif; ?>

<div class="card">
    <div class="card-header">
        <h3 class="card-title">Użytkownicy</h3>
        <div class="card-tools"><a class="btn btn-sm btn-primary" href="index.php?page=users&action=new"><i class="fas fa-user-plus mr-1"></i>Dodaj użytkownika</a></div>
    </div>
    <div class="card-body table-responsive p-0">
        <table class="table table-hover mb-0 sysmon-data-table" data-view="users" data-title="Użytkownicy">
            <thead><tr><th>Użytkownik</th><th>Rola</th><th>Uprawnienia globalne</th><th>Zakres</th><th>Status</th><th class="text-right">Akcje</th></tr></thead>
            <tbody>
            <?php foreach ($users as $user): ?>
                <tr>
                    <td><strong><?= e($user['name']) ?></strong><br><small class="text-muted"><?= e($user['email']) ?></small></td>
                    <td><?= badge($roleLabels[$user['role']][0] ?? $user['role'], $roleLabels[$user['role']][1] ?? 'secondary') ?></td>
                    <td>
                        <?php if ($user['role'] === 'admin'): ?><span class="text-muted small">wszystkie</span><?php endif; ?>
                        <?php foreach ($flags as $flag => [$label, $icon]): ?>
                            <?php if ($user['role'] !== 'admin' && !empty($user[$flag])): ?><span class="badge badge-light border font-weight-normal mr-1"><i class="<?= e($icon) ?> mr-1"></i><?= e($label) ?></span><?php endif; ?>
                        <?php endforeach; ?>
                    </td>
                    <td>
                        <?php if ($user['role'] === 'admin'): ?><span class="text-muted small">cała baza</span>
                        <?php elseif (!empty($user['restricted'])): ?><span class="badge badge-warning"><i class="fas fa-filter mr-1"></i>ograniczony</span> <span class="small text-muted"><?= (int) $user['grants'] ?> nadań</span>
                        <?php else: ?><span class="small text-muted">cała baza<?= (int) $user['grants'] ? ' + ' . (int) $user['grants'] . ' nadań' : '' ?></span><?php endif; ?>
                    </td>
                    <td>
                        <?= !empty($user['active']) ? badge('aktywny', 'success') : badge('wyłączony', 'secondary') ?>
                        <?php $totp = totp_status($user); ?>
                        <br><?= $totp === 'active' ? badge('2FA aktywne', 'info') : badge('2FA: czeka na skan QR', 'warning') ?>
                    </td>
                    <td class="text-right text-nowrap">
                        <?php if (users_can_touch($user, $iAmAdmin)): ?>
                            <a class="btn btn-xs btn-default" href="index.php?page=users&action=edit&id=<?= (int) $user['id'] ?>"><i class="fas fa-user-shield mr-1"></i>Uprawnienia</a>
                            <?php if ($totp === 'active'): ?>
                                <form method="post" action="index.php?page=users" class="d-inline" onsubmit="return confirm('Zresetować 2FA? Użytkownik przy następnym logowaniu zeskanuje kod QR od nowa.');">
                                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="reset_2fa"><input type="hidden" name="id" value="<?= (int) $user['id'] ?>">
                                    <button class="btn btn-xs btn-default"><i class="fas fa-key mr-1"></i>Resetuj 2FA</button>
                                </form>
                            <?php endif; ?>
                            <?php if ((int) $user['id'] !== (int) $me['id']): ?>
                                <form method="post" action="index.php?page=users" class="d-inline">
                                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="toggle"><input type="hidden" name="id" value="<?= (int) $user['id'] ?>">
                                    <button class="btn btn-xs btn-default"><?= !empty($user['active']) ? 'Wyłącz' : 'Włącz' ?></button>
                                </form>
                            <?php endif; ?>
                        <?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<div class="card" id="clone">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-copy mr-1"></i>Klonowanie uprawnień</h3></div>
    <form method="post" action="index.php?page=users" onsubmit="return confirm('Zastąpić uprawnienia zaznaczonych użytkowników uprawnieniami wybranej osoby?')">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="clone">
        <div class="card-body">
            <div class="form-row">
                <div class="form-group col-md-4">
                    <label>Skopiuj uprawnienia z</label>
                    <select class="form-control" name="source_id" required>
                        <option value="">-- wybierz użytkownika --</option>
                        <?php foreach ($users as $user): ?>
                            <?php if ($user['role'] === 'admin' && !$iAmAdmin) { continue; } ?>
                            <option value="<?= (int) $user['id'] ?>"><?= e($user['name']) ?> (<?= e($roleLabels[$user['role']][0] ?? $user['role']) ?><?= !empty($user['restricted']) ? ', ograniczony' : '' ?>, <?= (int) $user['grants'] ?> nadań)</option>
                        <?php endforeach; ?>
                    </select>
                    <div class="custom-control custom-checkbox mt-2">
                        <input type="checkbox" class="custom-control-input" id="clone-role" name="with_role" value="1">
                        <label class="custom-control-label" for="clone-role">skopiuj też rolę</label>
                    </div>
                </div>
                <div class="form-group col-md-8">
                    <label>na użytkowników</label>
                    <div class="row">
                        <?php foreach ($users as $user): ?>
                            <?php if ((int) $user['id'] === (int) $me['id'] || !users_can_touch($user, $iAmAdmin)) { continue; } ?>
                            <div class="col-md-6">
                                <div class="custom-control custom-checkbox">
                                    <input type="checkbox" class="custom-control-input" id="clone-t-<?= (int) $user['id'] ?>" name="targets[]" value="<?= (int) $user['id'] ?>">
                                    <label class="custom-control-label" for="clone-t-<?= (int) $user['id'] ?>"><?= e($user['name']) ?> <span class="text-muted small"><?= e($user['email']) ?></span></label>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>
            <p class="text-muted small mb-0">Kopiowane są: uprawnienia globalne, ograniczenie do zakresu i wszystkie nadania na projekty i tagi. Dotychczasowe uprawnienia zaznaczonych osób są zastępowane.</p>
        </div>
        <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-copy mr-1"></i>Skopiuj uprawnienia</button></div>
    </form>
</div>
<?php
render_layout('Użytkownicy i uprawnienia', ob_get_clean(), 'users');
