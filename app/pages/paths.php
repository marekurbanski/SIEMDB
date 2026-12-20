<?php

if (permission_block_restricted(t('Ścieżki dostępu'), 'paths')) {
    return;
}

/**
 * Ścieżki dostępu: wyszukiwarka (od projektu → do projektu) i graficzny edytor ciągu hopów.
 */

if (!current_user()) {
    redirect('index.php?page=login');
}

layout_add_style('assets/paths.css?v=20261130-reach1');
layout_add_script('assets/paths.js?v=2');

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}
$csrf = $_SESSION['csrf'];
$pdo = db();
$isAdmin = is_admin() || (profile_allows(current_profile(), 'access_paths', 'edit') && !user_is_restricted());
$pathId = (int) ($_GET['id'] ?? 0);

function paths_flash(string $class, string $text): void
{
    $_SESSION['paths_flash'] = ['class' => $class, 'text' => $text];
}

function paths_project_id(mixed $value): ?int
{
    $id = (int) $value;
    if ($id <= 0) {
        return null;
    }
    $stmt = db()->prepare('SELECT id FROM projects WHERE id = ?');
    $stmt->execute([$id]);
    return $stmt->fetchColumn() ? $id : null;
}

/* ---------- Zapis (tylko administrator) ---------- */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    $back = 'index.php?page=paths' . ($pathId ? '&id=' . $pathId . '&edit=1' : '');
    // Zakładki "Droga między urządzeniami" i "Dostęp między sieciami" wracają do siebie.
    if (($_GET['view'] ?? '') === 'rules') {
        $back = 'index.php?page=paths&view=rules' . (!empty($_GET['device']) ? '&device=' . urlencode((string) $_GET['device']) : '');
    } elseif (($_GET['view'] ?? '') === 'route') {
        $back = 'index.php?page=paths&view=route&a=' . urlencode((string) ($_POST['a'] ?? '')) . '&b=' . urlencode((string) ($_POST['b'] ?? ''));
    }

    if (!$isAdmin) {
        paths_flash('warning', t('Tylko administrator może zmieniać ścieżki.'));
        redirect('index.php?page=paths' . ($pathId ? '&id=' . $pathId : ''));
    }
    if (!hash_equals($csrf, (string) ($_POST['csrf'] ?? ''))) {
        paths_flash('danger', t('Formularz wygasł - odśwież stronę i spróbuj ponownie.'));
        redirect($back);
    }

    try {
        if ($action === 'create_path') {
            $fromId = paths_project_id($_POST['from_project_id'] ?? 0);
            $toId = paths_project_id($_POST['to_project_id'] ?? 0);
            $name = trim((string) ($_POST['name'] ?? ''));
            if ($name === '') {
                $name = trim(($fromId ? row_label($fromId, 'projects') : '') . ' → ' . ($toId ? row_label($toId, 'projects') : ''), ' →');
            }
            if ($name === '') {
                throw new RuntimeException(t('Podaj nazwę ścieżki albo wybierz projekty „od” i „do”.'));
            }
            $pdo->prepare('INSERT INTO access_paths (name, description, from_project_id, to_project_id) VALUES (?, ?, ?, ?)')
                ->execute([mb_substr($name, 0, 190), trim((string) ($_POST['description'] ?? '')) ?: null, $fromId, $toId]);
            $newId = (int) $pdo->lastInsertId();
            $blank = ['label' => null, 'method' => null, 'protocol' => null, 'port' => null, 'notes' => null];
            if ($fromId) {
                access_path_add_hop($pdo, $newId, ['entity_type' => 'projects', 'entity_id' => $fromId] + $blank);
            }
            if ($toId) {
                access_path_add_hop($pdo, $newId, ['entity_type' => 'projects', 'entity_id' => $toId] + $blank);
            }
            paths_flash('success', t('Utworzono ścieżkę. Dodaj kolejne hopy między początkiem a końcem.'));
            redirect('index.php?page=paths&id=' . $newId . '&edit=1');
        }

        if ($action === 'save_route') {
            $newId = reach_save_as_path($pdo, (string) ($_POST['a'] ?? ''), (string) ($_POST['b'] ?? ''), (string) ($_POST['sig'] ?? ''));
            paths_flash('success', t('Zapisano drogę jako ścieżkę dostępu. Możesz teraz dopisać przy hopach protokoły i uwagi.'));
            redirect('index.php?page=paths&id=' . $newId . '&edit=1');
        }
        if ($action === 'rule_save') {
            reach_rule_save($pdo, $_POST);
            paths_flash('success', t('Dodano wpis o dostępie między sieciami.'));
            redirect($back);
        }
        if ($action === 'rule_delete') {
            $pdo->prepare('DELETE FROM network_access_rules WHERE id = ?')->execute([(int) ($_POST['rule_id'] ?? 0)]);
            paths_flash('warning', t('Usunięto wpis.'));
            redirect($back);
        }

        $path = $pathId ? access_path_load($pathId) : null;
        if (!$path) {
            throw new RuntimeException(t('Nie znaleziono ścieżki.'));
        }

        if ($action === 'update_path') {
            $name = trim((string) ($_POST['name'] ?? ''));
            if ($name === '') {
                throw new RuntimeException(t('Nazwa ścieżki nie może być pusta.'));
            }
            $pdo->prepare('UPDATE access_paths SET name = ?, description = ?, from_project_id = ?, to_project_id = ? WHERE id = ?')
                ->execute([mb_substr($name, 0, 190), trim((string) ($_POST['description'] ?? '')) ?: null, paths_project_id($_POST['from_project_id'] ?? 0), paths_project_id($_POST['to_project_id'] ?? 0), $pathId]);
            paths_flash('success', t('Zapisano ustawienia ścieżki.'));
            redirect($back);
        }

        if ($action === 'delete_path') {
            access_path_delete($pdo, $pathId);
            paths_flash('warning', t('Usunięto ścieżkę „{name}”.', ['name' => $path['name']]));
            redirect('index.php?page=paths');
        }

        if ($action === 'add_hop') {
            $before = (int) ($_POST['before_seq'] ?? 0);
            access_path_add_hop($pdo, $pathId, access_path_hop_input($_POST), $before > 0 ? $before : null);
            paths_flash('success', t('Dodano hop.'));
            redirect($back . '#path-chain');
        }

        $hopId = (int) ($_POST['hop_id'] ?? 0);
        if ($action === 'update_hop') {
            $hop = access_path_hop_input($_POST);
            $stmt = $pdo->prepare('UPDATE access_path_hops SET entity_type = ?, entity_id = ?, label = ?, method = ?, protocol = ?, port = ?, notes = ? WHERE id = ? AND access_path_id = ?');
            $stmt->execute([$hop['entity_type'], $hop['entity_id'], $hop['label'], $hop['method'], $hop['protocol'], $hop['port'], $hop['notes'], $hopId, $pathId]);
            access_path_sync_endpoints($pdo, $pathId);
            paths_flash('success', t('Zapisano hop.'));
            redirect($back . '#path-chain');
        }
        if ($action === 'delete_hop') {
            $pdo->prepare('DELETE FROM access_path_hops WHERE id = ? AND access_path_id = ?')->execute([$hopId, $pathId]);
            access_path_renumber($pdo, $pathId);
            access_path_sync_endpoints($pdo, $pathId);
            paths_flash('warning', t('Usunięto hop.'));
            redirect($back . '#path-chain');
        }
        if ($action === 'move_up' || $action === 'move_down') {
            access_path_move_hop($pdo, $pathId, $hopId, $action === 'move_up' ? 'up' : 'down');
            redirect($back . '#path-chain');
        }
        if ($action === 'reorder') {
            access_path_apply_order($pdo, $pathId, explode(',', (string) ($_POST['order'] ?? '')));
            redirect($back . '#path-chain');
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    } catch (Throwable $e) {
        paths_flash('danger', td($e->getMessage()));
        $_SESSION['paths_form'] = array_diff_key($_POST, ['csrf' => 1]);
        $suffix = in_array($action, ['add_hop', 'update_hop'], true)
            ? ($action === 'update_hop' ? '&hop=' . (int) ($_POST['hop_id'] ?? 0) : ((int) ($_POST['before_seq'] ?? 0) > 0 ? '&insert_before=' . (int) $_POST['before_seq'] : '')) . '#hop-form'
            : '';
        redirect($back . $suffix);
    }
}

$message = '';
if (!empty($_SESSION['paths_flash'])) {
    $flash = $_SESSION['paths_flash'];
    unset($_SESSION['paths_flash']);
    $message = '<div class="alert alert-' . e($flash['class']) . '">' . e($flash['text']) . '</div>';
}
$oldForm = $_SESSION['paths_form'] ?? [];
unset($_SESSION['paths_form']);

$projects = $pdo->query('SELECT id, name FROM projects ORDER BY name')->fetchAll();
$projectOptions = function (?int $selected, ?string $empty = null) use ($projects): string {
    $empty ??= '— ' . t('dowolny') . ' —';
    $html = '<option value="">' . e($empty) . '</option>';
    foreach ($projects as $project) {
        $html .= '<option value="' . (int) $project['id'] . '"' . ((int) $project['id'] === (int) $selected ? ' selected' : '') . '>' . e($project['name']) . '</option>';
    }
    return $html;
};
$endpointBadges = function (array $path): string {
    $from = $path['from_name'] ? '<a href="index.php?page=project&id=' . (int) $path['from_project_id'] . '">' . e($path['from_name']) . '</a>' : '<span class="text-muted">' . te('dowolne źródło') . '</span>';
    $to = $path['to_name'] ? '<a href="index.php?page=project&id=' . (int) $path['to_project_id'] . '">' . e($path['to_name']) . '</a>' : '<span class="text-muted">' . te('nie wskazano') . '</span>';
    return '<span class="ap-endpoints"><span class="text-muted">' . te('od') . '</span> ' . $from . ' <i class="fas fa-long-arrow-alt-right mx-1 text-muted"></i> <span class="text-muted">' . te('do') . '</span> ' . $to . '</span>';
};

/* ====================== Widok jednej ścieżki ====================== */

if ($pathId) {
    $path = access_path_load($pathId);
    if (!$path) {
        http_response_code(404);
        render_layout(t('Ścieżki dostępu'), $message . '<div class="alert alert-danger">' . te('Nie znaleziono ścieżki.') . ' <a href="index.php?page=paths">' . te('Wróć do listy') . '</a>.</div>', 'paths');
        return;
    }
    $edit = $isAdmin && !empty($_GET['edit']);
    $hops = access_path_hops($pathId);

    // Formularz hopa: edycja istniejącego, wstawienie przed wskazanym albo dopisanie na końcu.
    $editHop = null;
    if ($edit && isset($_GET['hop'])) {
        foreach ($hops as $hop) {
            if ((int) $hop['id'] === (int) $_GET['hop']) {
                $editHop = $hop;
            }
        }
    }
    $insertBefore = $edit && !$editHop ? max(0, (int) ($_GET['insert_before'] ?? 0)) : 0;
    if ($insertBefore > count($hops)) {
        $insertBefore = 0;
    }
    $form = $oldForm ?: ($editHop ? [
        'element' => $editHop['entity_type'] ? $editHop['entity_type'] . ':' . $editHop['entity_id'] : '',
        'label' => $editHop['label'], 'method' => $editHop['method'], 'protocol' => $editHop['protocol'], 'port' => $editHop['port'], 'notes' => $editHop['notes'],
    ] : []);
    $formElement = (string) ($form['element'] ?? '');
    $formType = str_contains($formElement, ':') ? explode(':', $formElement)[0] : ((string) ($form['label'] ?? '') !== '' ? '' : 'network_devices');
    $hopTypes = access_path_hop_types();

    ob_start();
    ?>
    <?= $message ?>
    <div class="d-flex flex-wrap align-items-center mb-3">
        <a class="btn btn-sm btn-default mr-3" href="index.php?page=paths"><i class="fas fa-chevron-left mr-1"></i><?= te('Ścieżki dostępu') ?></a>
        <h4 class="mb-0 mr-3"><?= e($path['name']) ?></h4>
        <?= $endpointBadges($path) ?>
        <div class="ml-auto">
            <?php if ($isAdmin && !$edit): ?>
                <a class="btn btn-sm btn-primary" href="index.php?page=paths&id=<?= (int) $pathId ?>&edit=1"><i class="fas fa-pen mr-1"></i><?= te('Edytuj ścieżkę') ?></a>
            <?php elseif ($edit): ?>
                <a class="btn btn-sm btn-success" href="index.php?page=paths&id=<?= (int) $pathId ?>"><i class="fas fa-check mr-1"></i><?= te('Zakończ edycję') ?></a>
            <?php endif; ?>
        </div>
    </div>
    <?php if (trim((string) $path['description']) !== ''): ?><p class="text-muted"><?= nl2br(e((string) $path['description'])) ?></p><?php endif; ?>

    <div class="card" id="path-chain">
        <div class="card-header">
            <h3 class="card-title"><i class="fas fa-route mr-1"></i><?= te('Przebieg ścieżki') ?> (<?= count($hops) ?> <?= count($hops) === 1 ? 'hop' : te('hopów') ?>)</h3>
            <?php if ($edit): ?><div class="card-tools text-muted small"><?= te('Przeciągnij kafelek, żeby zmienić kolejność, albo użyj strzałek.') ?></div><?php endif; ?>
        </div>
        <div class="card-body">
            <?= render_access_path_chain($pathId, $edit) ?>
        </div>
    </div>

    <?php if ($edit): ?>
    <div class="row">
        <div class="col-xl-7">
            <div class="card card-primary card-outline" id="hop-form">
                <div class="card-header">
                    <h3 class="card-title">
                        <?php if ($editHop): ?><?= te('Edycja hopa') ?>

                        <?php elseif ($insertBefore): ?><?= te('Nowy hop - wstaw przed pozycją') ?> <?= (int) $insertBefore ?>
                        <?php else: ?><?= te('Nowy hop - na końcu ścieżki') ?><?php endif; ?>
                    </h3>
                </div>
                <form method="post" action="index.php?page=paths&id=<?= (int) $pathId ?>&edit=1" autocomplete="off">
                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                    <input type="hidden" name="action" value="<?= $editHop ? 'update_hop' : 'add_hop' ?>">
                    <?php if ($editHop): ?><input type="hidden" name="hop_id" value="<?= (int) $editHop['id'] ?>"><?php endif; ?>
                    <div class="card-body">
                        <div class="form-row">
                            <div class="form-group col-md-4">
                                <label for="ap-type"><?= te('Rodzaj elementu') ?></label>
                                <select class="form-control" id="ap-type" data-selected="<?= e($formType) ?>">
                                    <option value=""><?= te('Własny opis (np. Użytkownik VPN, Jumper)') ?></option>
                                    <?php foreach ($hopTypes as $type => [, $kind]): ?>
                                        <option value="<?= e($type) ?>" <?= $formType === $type ? 'selected' : '' ?>><?= e($kind) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="form-group col-md-8" id="ap-element-group">
                                <label for="ap-element"><?= te('Element z bazy') ?></label>
                                <select class="form-control" name="element" id="ap-element">
                                    <option value="">— <?= te('brak (hop opisowy)') ?> —</option>
                                    <?php foreach (access_path_element_options() as $type => [$kind, $rows]): ?>
                                        <optgroup label="<?= e($kind) ?>" data-type="<?= e($type) ?>">
                                            <?php foreach ($rows as [$elementId, $label]): ?>
                                                <option value="<?= e($type . ':' . $elementId) ?>" <?= $formElement === $type . ':' . $elementId ? 'selected' : '' ?>><?= e($label) ?></option>
                                            <?php endforeach; ?>
                                        </optgroup>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                        </div>
                        <div class="form-group">
                            <label for="ap-label"><?= te('Własny opis hopa') ?></label>
                            <input class="form-control" name="label" id="ap-label" maxlength="190" value="<?= e((string) ($form['label'] ?? '')) ?>" placeholder="<?= te('np. Użytkownik VPN, Jumper z PDMenu, Internet') ?>">
                            <small class="form-help"><?= te('Wymagany dla hopa opisowego. Przy elemencie z bazy jest opcjonalny.') ?></small>
                        </div>
                        <div class="form-row">
                            <div class="form-group col-md-5">
                                <label for="ap-method"><?= te('Jak się tu dostajemy z poprzedniego hopa') ?></label>
                                <input class="form-control" name="method" id="ap-method" list="ap-methods" maxlength="80" value="<?= e((string) ($form['method'] ?? '')) ?>" placeholder="<?= te('np. routing, tunel SSH, PDMenu') ?>">
                                <datalist id="ap-methods">
                                    <?php foreach (access_path_methods() as $method): ?><option value="<?= e($method) ?>"></option><?php endforeach; ?>
                                </datalist>
                            </div>
                            <div class="form-group col-md-4">
                                <label for="ap-protocol"><?= te('Protokół') ?></label>
                                <input class="form-control" name="protocol" id="ap-protocol" maxlength="40" value="<?= e((string) ($form['protocol'] ?? '')) ?>" placeholder="<?= te('np. HTTPS, SSH, MSSQL') ?>">
                            </div>
                            <div class="form-group col-md-3">
                                <label for="ap-port"><?= te('Port') ?></label>
                                <input class="form-control" type="number" min="1" max="65535" name="port" id="ap-port" value="<?= e((string) ($form['port'] ?? '')) ?>">
                            </div>
                        </div>
                        <div class="form-group mb-0">
                            <label for="ap-notes"><?= te('Opis / uwagi') ?></label>
                            <textarea class="form-control" name="notes" id="ap-notes" rows="2" placeholder="<?= te('np. PDMenu z tokenem, tunel SSH -L 8443:10.0.0.5:443, wymaga konta w AD') ?>"><?= e((string) ($form['notes'] ?? '')) ?></textarea>
                        </div>
                        <?php if (!$editHop): ?>
                            <div class="form-group mt-3 mb-0">
                                <label for="ap-before"><?= te('Pozycja w ścieżce') ?></label>
                                <select class="form-control" name="before_seq" id="ap-before">
                                    <option value="0"><?= te('na końcu') ?></option>
                                    <?php foreach ($hops as $index => $hop): ?>
                                        <option value="<?= $index + 1 ?>" <?= $insertBefore === $index + 1 || (int) ($oldForm['before_seq'] ?? 0) === $index + 1 ? 'selected' : '' ?>><?= te('przed') ?> <?= $index + 1 ?>. <?= e(access_path_hop_view($hop)['title']) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                        <?php endif; ?>
                    </div>
                    <div class="card-footer">
                        <button class="btn btn-primary"><i class="fas fa-<?= $editHop ? 'save' : 'plus' ?> mr-1"></i><?= $editHop ? te('Zapisz hop') : te('Dodaj hop') ?></button>
                        <?php if ($editHop || $insertBefore): ?><a class="btn btn-default" href="index.php?page=paths&id=<?= (int) $pathId ?>&edit=1#hop-form"><?= te('Anuluj') ?></a><?php endif; ?>
                    </div>
                </form>
            </div>
        </div>
        <div class="col-xl-5">
            <div class="card card-outline card-secondary">
                <div class="card-header"><h3 class="card-title"><?= te('Ustawienia ścieżki') ?></h3></div>
                <form method="post" action="index.php?page=paths&id=<?= (int) $pathId ?>&edit=1">
                    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                    <input type="hidden" name="action" value="update_path">
                    <div class="card-body">
                        <div class="form-group"><label><?= te('Nazwa') ?></label><input class="form-control" name="name" required maxlength="190" value="<?= e($path['name']) ?>"></div>
                        <div class="form-row">
                            <div class="form-group col-md-6"><label><?= te('Od projektu') ?></label><select class="form-control" name="from_project_id"><?= $projectOptions((int) $path['from_project_id'], '— ' . t('nie wskazano') . ' —') ?></select></div>
                            <div class="form-group col-md-6"><label><?= te('Do projektu') ?></label><select class="form-control" name="to_project_id"><?= $projectOptions((int) $path['to_project_id'], '— ' . t('nie wskazano') . ' —') ?></select></div>
                        </div>
                        <small class="form-help d-block mb-2"><?= te('Po tych polach szuka wyszukiwarka. Gdy pierwszy lub ostatni hop jest projektem, pole ustawia się samo.') ?></small>
                        <div class="form-group mb-0"><label><?= te('Opis') ?></label><textarea class="form-control" name="description" rows="2"><?= e((string) $path['description']) ?></textarea></div>
                    </div>
                    <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button></div>
                </form>
                <div class="card-footer border-top">
                    <form method="post" action="index.php?page=paths&id=<?= (int) $pathId ?>" onsubmit="return confirm(<?= tj('Usunąć całą ścieżkę razem z hopami?') ?>)">
                        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                        <input type="hidden" name="action" value="delete_path">
                        <button class="btn btn-sm btn-outline-danger"><i class="fas fa-trash mr-1"></i><?= te('Usuń ścieżkę') ?></button>
                    </form>
                </div>
            </div>
        </div>
    </div>
    <?php endif; ?>

    <?php if ($hops): ?>
    <div class="card">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-list-ol mr-1"></i><?= te('Opis hopów') ?></h3></div>
        <div class="card-body p-0"><?= render_access_path_table($pathId) ?></div>
    </div>
    <?php endif; ?>
    <?php
    render_layout(t('Ścieżki dostępu'), (string) ob_get_clean(), 'paths');
    return;
}

/* ====================== Wyszukiwarka i lista ====================== */

$view = (string) ($_GET['view'] ?? '');
if ($view === 'route' || $view === 'rules') {
    render_layout(t('Ścieżki dostępu'), $message . render_reach_tabs($view) . ($view === 'route' ? render_reach_page($csrf, $isAdmin) : render_reach_rules_page($csrf, $isAdmin)), 'paths');
    return;
}

$fromId = paths_project_id($_GET['from'] ?? 0);
$toId = paths_project_id($_GET['to'] ?? 0);
$query = trim((string) ($_GET['q'] ?? ''));
$paths = access_paths_search($fromId, $toId, $query);
$direct = array_filter($paths, fn ($p) => !(int) $p['reversed']);
$showNew = $isAdmin && (!empty($_GET['new']) || ($oldForm && ($oldForm['action'] ?? '') === 'create_path'));

ob_start();
?>
<?= $message ?>
<?= render_reach_tabs('') ?>
<div class="card card-primary card-outline">
    <div class="card-body">
        <form method="get" action="index.php" class="ap-search">
            <input type="hidden" name="page" value="paths">
            <div class="form-row align-items-end">
                <div class="col-lg-3 col-md-6 mb-2">
                    <label class="small mb-1" for="ap-from"><?= te('Od projektu') ?></label>
                    <select class="form-control" name="from" id="ap-from"><?= $projectOptions($fromId) ?></select>
                </div>
                <div class="col-auto mb-2 d-none d-lg-block"><i class="fas fa-long-arrow-alt-right fa-lg text-muted mb-2"></i></div>
                <div class="col-lg-3 col-md-6 mb-2">
                    <label class="small mb-1" for="ap-to"><?= te('Do projektu') ?></label>
                    <select class="form-control" name="to" id="ap-to"><?= $projectOptions($toId) ?></select>
                </div>
                <div class="col-lg-3 col-md-6 mb-2">
                    <label class="small mb-1" for="ap-q"><?= te('Szukaj w nazwie i opisach') ?></label>
                    <input class="form-control" type="search" name="q" id="ap-q" value="<?= e($query) ?>" placeholder="<?= te('np. PDMenu, VPN, nazwa ścieżki') ?>">
                </div>
                <div class="col-auto mb-2">
                    <button class="btn btn-primary"><i class="fas fa-search mr-1"></i><?= te('Szukaj') ?></button>
                    <?php if ($fromId || $toId || $query !== ''): ?><a class="btn btn-default" href="index.php?page=paths"><?= te('Wyczyść') ?></a><?php endif; ?>
                </div>
                <?php if ($isAdmin): ?>
                    <div class="col-auto mb-2 ml-auto">
                        <a class="btn btn-success" href="index.php?page=paths&new=1<?= $fromId ? '&from=' . $fromId : '' ?><?= $toId ? '&to=' . $toId : '' ?>#path-new"><i class="fas fa-plus mr-1"></i><?= te('Nowa ścieżka') ?></a>
                    </div>
                <?php endif; ?>
            </div>
        </form>
    </div>
</div>

<?php if ($showNew): ?>
<div class="card card-success card-outline" id="path-new">
    <div class="card-header"><h3 class="card-title"><?= te('Nowa ścieżka') ?></h3></div>
    <form method="post" action="index.php?page=paths">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="create_path">
        <div class="card-body">
            <div class="form-row">
                <div class="form-group col-md-4"><label><?= te('Nazwa') ?></label><input class="form-control" name="name" maxlength="190" value="<?= e((string) ($oldForm['name'] ?? '')) ?>" placeholder="<?= te('puste = „Od → Do”') ?>"></div>
                <div class="form-group col-md-4"><label><?= te('Od projektu (pierwszy hop)') ?></label><select class="form-control" name="from_project_id"><?= $projectOptions((int) ($oldForm['from_project_id'] ?? $fromId), '— ' . t('inny początek, dodam ręcznie') . ' —') ?></select></div>
                <div class="form-group col-md-4"><label><?= te('Do projektu (ostatni hop)') ?></label><select class="form-control" name="to_project_id"><?= $projectOptions((int) ($oldForm['to_project_id'] ?? $toId), '— ' . t('inny koniec, dodam ręcznie') . ' —') ?></select></div>
            </div>
            <div class="form-group mb-0"><label><?= te('Opis') ?></label><textarea class="form-control" name="description" rows="2" placeholder="<?= te('Do czego służy ta ścieżka, kto z niej korzysta') ?>"><?= e((string) ($oldForm['description'] ?? '')) ?></textarea></div>
        </div>
        <div class="card-footer">
            <button class="btn btn-success"><i class="fas fa-plus mr-1"></i><?= te('Utwórz i dodaj hopy') ?></button>
            <a class="btn btn-default" href="index.php?page=paths"><?= te('Anuluj') ?></a>
        </div>
    </form>
</div>
<?php endif; ?>

<?php if ($fromId && $toId && !$direct): ?>
    <div class="alert alert-light border">
        <i class="fas fa-info-circle mr-1 text-info"></i>
        <?= tf('Nie ma jeszcze opisanej ścieżki z {from} do {to}', ['from' => '<strong>' . e(row_label($fromId, 'projects')) . '</strong>', 'to' => '<strong>' . e(row_label($toId, 'projects')) . '</strong>']) ?><?= $paths ? ' (' . te('poniżej jest ścieżka w odwrotnym kierunku') . ')' : '' ?>.
        <?php if ($isAdmin): ?>
            <form method="post" action="index.php?page=paths" class="d-inline ml-2">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="create_path">
                <input type="hidden" name="from_project_id" value="<?= (int) $fromId ?>">
                <input type="hidden" name="to_project_id" value="<?= (int) $toId ?>">
                <button class="btn btn-sm btn-success"><i class="fas fa-plus mr-1"></i><?= te('Utwórz ścieżkę') ?></button>
            </form>
        <?php endif; ?>
    </div>
<?php elseif (!$paths): ?>
    <div class="alert alert-light border"><i class="fas fa-info-circle mr-1 text-info"></i><?= ($fromId || $toId || $query !== '') ? te('Żadna ścieżka nie pasuje do wybranych kryteriów.') : te('Nie ma jeszcze żadnej ścieżki.') ?><?= $isAdmin ? ' ' . te('Użyj przycisku „Nowa ścieżka”.') : '' ?></div>
<?php endif; ?>

<?php foreach ($paths as $path): ?>
    <div class="card ap-path-card">
        <div class="card-header">
            <h3 class="card-title">
                <a href="index.php?page=paths&id=<?= (int) $path['id'] ?>"><i class="fas fa-route mr-1"></i><?= e($path['name']) ?></a>
                <?php if ((int) $path['reversed']): ?><span class="badge badge-warning ml-2"><i class="fas fa-exchange-alt mr-1"></i><?= te('kierunek odwrotny') ?></span><?php endif; ?>
            </h3>
            <span class="ml-3 small"><?= $endpointBadges($path) ?></span>
            <div class="card-tools">
                <span class="text-muted small mr-2"><?= (int) $path['hop_count'] ?> <?= te('hopów') ?></span>
                <a class="btn btn-xs btn-default" href="index.php?page=paths&id=<?= (int) $path['id'] ?>"><i class="fas fa-eye mr-1"></i><?= te('Szczegóły') ?></a>
                <?php if ($isAdmin): ?><a class="btn btn-xs btn-primary" href="index.php?page=paths&id=<?= (int) $path['id'] ?>&edit=1"><i class="fas fa-pen mr-1"></i><?= te('Edytuj') ?></a><?php endif; ?>
            </div>
        </div>
        <div class="card-body">
            <?php if (trim((string) $path['description']) !== ''): ?><p class="text-muted small mb-2"><?= e((string) $path['description']) ?></p><?php endif; ?>
            <?= render_access_path_chain((int) $path['id']) ?>
        </div>
    </div>
<?php endforeach; ?>
<?php
render_layout(t('Ścieżki dostępu'), (string) ob_get_clean(), 'paths');
