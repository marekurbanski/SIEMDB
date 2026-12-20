<?php

/** Profile uprawnień: co profil może z każdym rodzajem elementu i które menu widzi. */

if (!user_is_admin_role()) {
    render_forbidden(t('Profile uprawnień'), t('ustawień aplikacji'), 'profiles');
    return;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $id = (int) ($_POST['id'] ?? 0);
    page_action('index.php?page=profiles' . ($id ? '&action=edit&id=' . $id : ''), function (string $action) use ($id): array {
        if ($action === 'save') {
            $saved = profile_save($id, $_POST);
            log_event('settings', 'profile_save', 'Zapisano profil uprawnień „' . profiles_all()[$saved]['name'] . '”', 'warning');
            return [t('Zapisano profil.'), 'index.php?page=profiles&action=edit&id=' . $saved];
        }
        if ($action === 'delete') {
            $profile = profiles_all()[$id] ?? null;
            if (!$profile || $profile['code'] !== null) {
                throw new RuntimeException(t('Wbudowanego profilu nie da się usunąć.'));
            }
            $used = db()->prepare('SELECT COUNT(*) FROM users WHERE profile_id = ?');
            $used->execute([$id]);
            if ((int) $used->fetchColumn() > 0) {
                throw new RuntimeException(t('Ten profil ma przypisane konta. Najpierw zmień im profil.'));
            }
            db()->prepare('DELETE FROM permission_profiles WHERE id = ?')->execute([$id]);
            log_event('settings', 'profile_delete', 'Usunięto profil uprawnień „' . $profile['name'] . '”', 'warning');
            return [t('Usunięto profil.'), 'index.php?page=profiles'];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

$csrf = sysmon_csrf();
$profiles = profiles_all();
$mode = (string) ($_GET['action'] ?? '');
$edit = $profiles[(int) ($_GET['id'] ?? 0)] ?? null;
$labels = profile_action_labels();
ob_start();
echo flash_render();

if (($mode === 'edit' && $edit) || $mode === 'new'):
    $source = $edit ?? ($profiles[(int) ($_GET['from'] ?? 0)] ?? null);
    if ($mode === 'new' && !$source) {
        $source = array_values(array_filter($profiles, fn ($p) => $p['code'] === 'viewer'))[0] ?? null;
    }
    $locked = $edit && $edit['is_admin'];
    $menuShown = function (string $key) use ($source): bool {
        if ($source['is_admin'] ?? false) {
            return true;
        }
        return in_array($key, PROFILE_OPT_IN_MENUS, true) ? in_array($key, $source['extra'] ?? [], true) : !in_array($key, $source['hidden'] ?? [], true);
    };
    $renderMenu = function (array $items) use (&$renderMenu, $menuShown, $locked): string {
        $html = '<ul class="profile-menu">';
        foreach ($items as [$key, $label, $icon, $target]) {
            $isGroup = is_array($target);
            if (!$isGroup && ($key === 'help' || in_array($key, PROFILE_ADMIN_MENUS, true))) {
                continue;
            }
            $id = 'pm-' . ($isGroup ? md5($label . count($target)) : $key);
            $html .= '<li><div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input' . ($isGroup ? ' js-menu-group' : '') . '" id="' . e($id) . '"' . ($isGroup ? '' : ' name="menu[' . e($key) . ']" value="1"' . ($menuShown($key) ? ' checked' : '')) . ($locked ? ' disabled' : '') . '><label class="custom-control-label" for="' . e($id) . '"><i class="' . e($icon) . ' mr-1 text-muted"></i>' . te($label) . '</label></div>' . ($isGroup ? $renderMenu($target) : '') . '</li>';
        }
        return $html . '</ul>';
    };
    $flagInfo = ['manage_inventory' => [t('Zarządza skanami'), t('dodaje urządzenia do skanowania, akceptuje wykryte hosty')], 'manage_users' => [t('Zarządza użytkownikami'), t('konta i ich uprawnienia, bez kont administratorów')], 'translate' => [t('Poprawia teksty portalu'), t('zmienia tłumaczenia i nazwy w portalu – widzą to wszyscy')]];
?>
<form method="post" action="index.php?page=profiles" id="profile-form">
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="save"><input type="hidden" name="id" value="<?= (int) ($edit['id'] ?? 0) ?>">
    <div class="card card-primary card-outline">
        <div class="card-header"><h3 class="card-title"><?= $edit ? te('Profil') . ': ' . e(profile_label($edit)) : te('Nowy profil') ?></h3><div class="card-tools"><a class="btn btn-sm btn-default" href="index.php?page=profiles"><i class="fas fa-chevron-left mr-1"></i><?= te('Lista') ?></a></div></div>
        <div class="card-body">
            <?php if ($locked): ?><div class="alert alert-info"><?= te('Administrator zawsze może wszystko. Tego profilu nie da się zmienić.') ?></div><?php endif; ?>
            <div class="form-row">
                <div class="form-group col-md-4"><label for="p-name"><?= te('Nazwa') ?></label><input class="form-control" id="p-name" name="name" maxlength="120" required value="<?= $edit ? e(profile_label($edit)) : '' ?>"<?= $edit && $edit['code'] !== null ? ' readonly' : '' ?>></div>
                <div class="form-group col-md-8"><label for="p-desc"><?= te('Opis') ?></label><input class="form-control" id="p-desc" name="description" maxlength="255" value="<?= e($edit['description'] ?? '') ?>"<?= $locked ? ' readonly' : '' ?>></div>
            </div>
            <div class="row">
                <?php foreach ($flagInfo as $flag => [$label, $hint]): ?>
                    <div class="col-md-4 mb-2"><div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="pf-<?= $flag ?>" name="flag[<?= $flag ?>]" value="1"<?= $locked || !empty($source['flags'][$flag]) ? ' checked' : '' ?><?= $locked ? ' disabled' : '' ?>><label class="custom-control-label" for="pf-<?= $flag ?>"><?= e($label) ?></label><div class="small text-muted"><?= e($hint) ?></div></div></div>
                <?php endforeach; ?>
            </div>
        </div>
    </div>
    <div class="row">
        <div class="col-xl-8">
            <div class="card">
                <div class="card-header"><h3 class="card-title"><?= te('Co może zrobić') ?></h3></div>
                <div class="card-body table-responsive p-0">
                    <table class="table table-sm mb-0 profile-rights">
                        <thead><tr><th><?= te('Rodzaj elementu') ?></th><?php foreach ($labels as $action => $label): ?><th class="text-center"><button type="button" class="btn btn-xs btn-link js-right-col" data-action="<?= $action ?>" title="<?= te('Zaznacz albo odznacz całą kolumnę') ?>"<?= $locked ? ' disabled' : '' ?>><?= e($label) ?></button></th><?php endforeach; ?></tr></thead>
                        <?php foreach (profile_type_groups() as $group => $types): ?>
                            <tbody>
                            <tr class="profile-group"><th colspan="<?= count($labels) + 1 ?>"><?= e($group) ?></th></tr>
                            <?php foreach ($types as $type => $label): ?>
                                <?php $possible = profile_actions_for($type); ?>
                                <tr>
                                    <td><?= e($label) ?></td>
                                    <?php foreach ($labels as $action => $actionLabel): ?>
                                        <td class="text-center"><?php if (in_array($action, $possible, true)): ?><input type="checkbox" data-action="<?= $action ?>" name="right[<?= e($type) ?>][<?= $action ?>]" value="1"<?= profile_allows($source, $type, $action) || ($type === 'access_paths' && !empty(($source['rights'][$type] ?? $source['rights']['*'] ?? [])[$action])) ? ' checked' : '' ?><?= $locked ? ' disabled' : '' ?> aria-label="<?= e($label . ': ' . $actionLabel) ?>"><?php endif; ?></td>
                                    <?php endforeach; ?>
                                </tr>
                            <?php endforeach; ?>
                            </tbody>
                        <?php endforeach; ?>
                    </table>
                </div>
            </div>
        </div>
        <div class="col-xl-4">
            <div class="card">
                <div class="card-header"><h3 class="card-title"><?= te('Które menu widzi') ?></h3></div>
                <div class="card-body">
                    <p class="small text-muted"><?= te('Ukryta pozycja znika z menu i nie da się na nią wejść z paska adresu. Lista elementu jest widoczna tylko z prawem „Podgląd”.') ?></p>
                    <?= $renderMenu(menu_items_all()) ?>
                    <p class="small text-muted mb-0"><?= te('Tylko administrator') ?>: <?= te('Ustawienia ogólne, Profile uprawnień, E-mail i SMS, Eksport i czyszczenie, API') ?>.</p>
                </div>
            </div>
        </div>
    </div>
    <?php if (!$locked): ?><div class="mb-4"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz profil') ?></button> <a class="btn btn-default" href="index.php?page=profiles"><?= te('Anuluj') ?></a></div><?php endif; ?>
</form>
<?php layout_add_script('assets/profiles.js?v=1'); ?>
<?php else: ?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Profile uprawnień') ?></h3><div class="card-tools"><a class="btn btn-sm btn-primary" href="index.php?page=profiles&action=new"><i class="fas fa-plus mr-1"></i><?= te('Dodaj profil') ?></a></div></div>
    <div class="card-body table-responsive p-0">
        <?php $counts = db()->query('SELECT profile_id, COUNT(*) FROM users GROUP BY profile_id')->fetchAll(PDO::FETCH_KEY_PAIR); ?>
        <table class="table table-hover mb-0 sysmon-data-table sticky-actions">
            <thead><tr><th><?= te('Profil') ?></th><th><?= te('Opis') ?></th><th><?= te('Konta') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
            <tbody>
            <?php foreach ($profiles as $profile): ?>
                <tr>
                    <td><a href="index.php?page=profiles&action=edit&id=<?= $profile['id'] ?>"><strong><?= e(profile_label($profile)) ?></strong></a><?= $profile['code'] !== null ? ' <span class="badge badge-light border">' . te('wbudowany') . '</span>' : '' ?></td>
                    <td class="text-wrap"><?= e($profile['description']) ?></td>
                    <td><?= (int) ($counts[$profile['id']] ?? 0) ?></td>
                    <td class="text-right text-nowrap">
                        <a class="btn btn-xs btn-default" href="index.php?page=profiles&action=edit&id=<?= $profile['id'] ?>"><i class="fas fa-pen mr-1"></i><?= te('Edytuj') ?></a>
                        <a class="btn btn-xs btn-default" href="index.php?page=profiles&action=new&from=<?= $profile['id'] ?>"><i class="fas fa-copy mr-1"></i><?= te('Utwórz podobny') ?></a>
                        <?php if ($profile['code'] === null): ?><form method="post" action="index.php?page=profiles" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć ten profil?') ?>);"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="<?= $profile['id'] ?>"><button class="btn btn-xs btn-outline-danger" aria-label="<?= te('Usuń') ?>"><i class="fas fa-trash"></i></button></form><?php endif; ?>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php endif;
render_layout(t('Profile uprawnień'), (string) ob_get_clean(), 'profiles');
