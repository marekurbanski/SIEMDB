<?php

/** Szablony planów naprawczych: wbudowane kroki można zmienić (zapis w bazie) i przywrócić do domyślnych. Tylko administrator. */

if (!user_is_admin_role()) {
    render_forbidden(t('Szablony planów naprawczych'), t('ustawień aplikacji'), 'remediation_templates');
    return;
}

$templates = remediation_templates();
$key = (string) ($_GET['key'] ?? ($_POST['key'] ?? ''));

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action('index.php?page=remediation_templates&key=' . rawurlencode($key), function (string $action) use ($key, $templates): array {
        if (!isset($templates[$key])) {
            throw new RuntimeException(t('Nieznany szablon.'));
        }
        if ($action === 'reset') {
            db()->prepare('DELETE FROM remediation_templates WHERE template_key = ?')->execute([$key]);
            log_event('settings', 'remediation_template', 'Przywrócono domyślny szablon planu: ' . $key);
            return [t('Przywrócono kroki domyślne.')];
        }
        if ($action !== 'save') {
            throw new RuntimeException(t('Nieznana akcja.'));
        }
        $steps = [];
        $titles = (array) ($_POST['title'] ?? []);
        foreach ($titles as $index => $title) {
            $title = trim((string) $title);
            if ($title === '') {
                continue;
            }
            $number = count($steps) + 1;
            $steps[] = [
                'title' => mb_substr($title, 0, 190),
                'description' => mb_substr(trim((string) ($_POST['description'][$index] ?? '')), 0, 2000),
                'days' => max(1, min(365, (int) ($_POST['days'][$index] ?? 1))),
                'after' => array_values(array_filter(array_map('intval', preg_split('/[^0-9]+/', (string) ($_POST['after'][$index] ?? '')) ?: []), fn ($n) => $n >= 1 && $n < $number)),
                'role' => isset(remediation_roles()[$_POST['role'][$index] ?? '']) ? (string) $_POST['role'][$index] : 'none',
            ];
        }
        if (!$steps) {
            throw new RuntimeException(t('Szablon musi mieć przynajmniej jeden krok.'));
        }
        db()->prepare('INSERT INTO remediation_templates (template_key, name, steps, updated_by) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE steps = VALUES(steps), updated_by = VALUES(updated_by)')
            ->execute([$key, $templates[$key]['name'], json_encode($steps, JSON_UNESCAPED_UNICODE), (string) (current_user()['name'] ?? '')]);
        log_event('settings', 'remediation_template', 'Zmieniono szablon planu: ' . $key);
        return [t('Zapisano.')];
    });
}

ob_start();
echo flash_render();
if (!isset($templates[$key])) {
    ?>
    <div class="card"><div class="card-body p-0">
        <p class="small text-muted px-3 pt-3"><?= te('Szablon dobiera się sam: do incydentu według rodzaju, do ryzyka według źródła propozycji albo kategorii, do luki w przeglądzie zgodności – szablon „Luka w przeglądzie zgodności”. Przy planie można też wybrać inny szablon ręcznie.') ?></p>
        <table class="table table-sm mb-0"><thead><tr><th><?= te('Szablon') ?></th><th><?= te('Kroki') ?></th><th><?= te('Dni łącznie (bez równoległych)') ?></th><th></th></tr></thead><tbody>
        <?php foreach ($templates as $templateKey => $template): ?>
            <tr><td><a href="index.php?page=remediation_templates&amp;key=<?= e($templateKey) ?>"><?= e($template['name']) ?></a></td><td><?= count($template['steps']) ?></td>
                <td><?= array_sum(array_column($template['steps'], 'days')) ?></td><td><?= $template['custom'] ? badge(t('zmieniony'), 'info') : '<span class="text-muted small">' . te('domyślny') . '</span>' ?></td></tr>
        <?php endforeach; ?>
        </tbody></table>
    </div></div>
    <?php
    render_layout(t('Szablony planów naprawczych'), (string) ob_get_clean(), 'remediation_templates');
    return;
}
$template = $templates[$key];
$roleOptions = function (string $selected): string {
    $html = '';
    foreach (remediation_roles() as $value => $label) {
        $html .= '<option value="' . e($value) . '"' . ($value === $selected ? ' selected' : '') . '>' . e($label) . '</option>';
    }
    return $html;
};
$steps = $template['steps'];
$steps[] = ['title' => '', 'description' => '', 'days' => 1, 'after' => [], 'role' => 'none'];
?>
<p><a href="index.php?page=remediation_templates"><i class="fas fa-arrow-left mr-1"></i><?= te('Wszystkie szablony') ?></a></p>
<form method="post" action="index.php?page=remediation_templates">
    <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="save"><input type="hidden" name="key" value="<?= e($key) ?>">
    <div class="card"><div class="card-header"><h3 class="card-title"><?= e($template['name']) ?> <?= $template['custom'] ? badge(t('zmieniony'), 'info') . ' <small class="text-muted">' . e((string) ($template['updated_by'] ?? '')) . ', ' . e((string) ($template['updated_at'] ?? '')) . '</small>' : '' ?></h3></div>
    <div class="card-body p-0 table-responsive">
        <table class="table table-sm mb-0" id="tpl-steps"><thead><tr><th>#</th><th><?= te('Krok') ?></th><th><?= te('Opis') ?></th><th><?= te('Dni') ?></th><th><?= te('Po krokach') ?></th><th><?= te('Kto') ?></th></tr></thead><tbody>
        <?php foreach ($steps as $index => $step): ?>
            <tr>
                <td class="small text-muted"><?= $index + 1 ?></td>
                <td style="min-width:260px"><input class="form-control form-control-sm" name="title[]" maxlength="190" value="<?= e((string) $step['title']) ?>" aria-label="<?= te('Krok') ?>"></td>
                <td style="min-width:220px"><input class="form-control form-control-sm" name="description[]" maxlength="2000" value="<?= e((string) $step['description']) ?>" aria-label="<?= te('Opis') ?>"></td>
                <td><input type="number" min="1" max="365" class="form-control form-control-sm" style="width:5em" name="days[]" value="<?= (int) $step['days'] ?>" aria-label="<?= te('Dni') ?>"></td>
                <td><input class="form-control form-control-sm" style="width:6em" name="after[]" value="<?= e(implode(',', (array) $step['after'])) ?>" aria-label="<?= te('Po krokach') ?>"></td>
                <td><select class="form-control form-control-sm" name="role[]" aria-label="<?= te('Kto') ?>"><?= $roleOptions((string) $step['role']) ?></select></td>
            </tr>
        <?php endforeach; ?>
        </tbody></table>
    </div>
    <div class="card-footer">
        <small class="text-muted d-block mb-2"><?= te('Pusty tytuł usuwa krok. Ostatni wiersz służy do dodania kroku – po zapisie pojawi się kolejny pusty. „Po krokach” to numery wcześniejszych kroków, np. 1,2.') ?></small>
        <button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
        <?php if ($template['custom']): ?><button class="btn btn-default ml-2" name="action" value="reset" onclick="return confirm(this.getAttribute('data-q'))" data-q="<?= te('Przywrócić kroki domyślne?') ?>"><?= te('Przywróć domyślny') ?></button><?php endif; ?>
    </div></div>
</form>
<?php
render_layout(t('Szablon planu: {name}', ['name' => $template['name']]), (string) ob_get_clean(), 'remediation_templates');
