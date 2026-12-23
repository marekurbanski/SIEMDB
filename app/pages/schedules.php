<?php

/** Harmonogramy: kiedy wolno wysyłać powiadomienia (zapis crona). */

if (!menu_allowed('schedules')) {
    render_forbidden(t('Harmonogramy'), t('tej strony'), 'schedules');
    return;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $id = (int) ($_POST['id'] ?? 0);
    page_action('index.php?page=schedules' . ($id ? '&action=edit&id=' . $id : ''), function (string $action) use ($id): array {
        if ($action === 'save') {
            $saved = schedule_save($id, $_POST);
            log_event('settings', 'schedule_save', 'Zapisano harmonogram powiadomień „' . schedules_all()[$saved]['name'] . '”');
            return [t('Zapisano harmonogram.'), 'index.php?page=schedules&action=edit&id=' . $saved];
        }
        if ($action === 'delete') {
            if ((int) (schedules_all()[$id]['used'] ?? 0) > 0) {
                throw new RuntimeException(t('Tego harmonogramu używa powiadomienie. Najpierw ustaw mu inny.'));
            }
            db()->prepare('DELETE FROM notify_schedules WHERE id = ?')->execute([$id]);
            return [t('Usunięto harmonogram.'), 'index.php?page=schedules'];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}
if (($_GET['action'] ?? '') === 'preview') {
    $rules = mb_substr((string) ($_GET['rules'] ?? ''), 0, 4000);
    foreach (schedule_lines($rules) as $line) {
        if (cron_parse($line) === null) {
            exit('<p class="text-danger mb-0">' . te('Błędny wiersz harmonogramu: {line}', ['line' => mb_substr($line, 0, 80)]) . '</p>');
        }
    }
    exit(render_schedule_week($rules));
}

$csrf = sysmon_csrf();
$mode = (string) ($_GET['action'] ?? '');
$edit = schedules_all()[(int) ($_GET['id'] ?? 0)] ?? null;
ob_start();
echo flash_render();
if (($mode === 'edit' && $edit) || $mode === 'new'):
    $rules = $edit['rules'] ?? '* 8-15 * * 1-5';
?>
<form method="post" action="index.php?page=schedules" id="schedule-form">
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="save"><input type="hidden" name="id" value="<?= (int) ($edit['id'] ?? 0) ?>">
    <div class="card card-primary card-outline">
        <div class="card-header"><h3 class="card-title"><?= $edit ? te('Harmonogram') . ': ' . e($edit['name']) : te('Nowy harmonogram') ?></h3><div class="card-tools"><a class="btn btn-sm btn-default" href="index.php?page=schedules"><i class="fas fa-chevron-left mr-1"></i><?= te('Lista') ?></a></div></div>
        <div class="card-body">
            <div class="form-row">
                <div class="form-group col-md-4"><label for="s-name"><?= te('Nazwa') ?></label><input class="form-control" id="s-name" name="name" maxlength="120" required value="<?= e($edit['name'] ?? '') ?>" placeholder="<?= te('np. Godziny pracy') ?>"></div>
                <div class="form-group col-md-8"><label for="s-notes"><?= te('Opis') ?></label><input class="form-control" id="s-notes" name="notes" maxlength="255" value="<?= e((string) ($edit['notes'] ?? '')) ?>"></div>
            </div>
            <div class="row">
                <div class="col-lg-5">
                    <fieldset class="schedule-builder mb-3">
                        <legend><?= te('Złóż z dni i godzin') ?></legend>
                        <div class="mb-2"><?php foreach (schedule_day_labels() as $day => $label): ?><div class="custom-control custom-checkbox custom-control-inline"><input type="checkbox" class="custom-control-input js-day" id="sd-<?= $day ?>" value="<?= $day ?>"<?= $day <= 5 ? ' checked' : '' ?>><label class="custom-control-label" for="sd-<?= $day ?>"><?= e($label) ?></label></div><?php endforeach; ?></div>
                        <div class="custom-control custom-checkbox mb-2"><input type="checkbox" class="custom-control-input" id="s-allday" checked><label class="custom-control-label" for="s-allday"><?= te('Cały dzień') ?></label></div>
                        <div class="form-inline mb-2"><label class="mr-2" for="s-from"><?= te('od') ?></label><input type="time" class="form-control form-control-sm mr-2" id="s-from" value="08:00" disabled><label class="mr-2" for="s-to"><?= te('do') ?></label><input type="time" class="form-control form-control-sm" id="s-to" value="16:00" disabled></div>
                        <div class="small text-muted"><?= te('Schemat crona') ?>:</div>
                        <pre class="schedule-cron-preview text-monospace small bg-light border rounded px-2 py-1 mb-2" id="s-cron-preview"></pre>
                        <button type="button" class="btn btn-sm btn-default js-schedule-add"><i class="fas fa-plus mr-1"></i><?= te('Dodaj') ?></button>
                    </fieldset>
                    <div class="form-group"><label for="s-rules"><?= te('Zapis crona, po jednym w wierszu') ?></label><textarea class="form-control text-monospace" id="s-rules" name="rules" rows="6" required spellcheck="false"><?= e($rules) ?></textarea>
                        <small class="form-text text-muted"><?= th('Kolejność: <code>minuta godzina dzień miesiąc dzień-tygodnia</code>. Wiersz oznacza minuty, w których wolno wysyłać, np. <code>* 8-15 * * 1-5</code> = od 8:00 do 15:59 w dni robocze.') ?></small></div>
                </div>
                <div class="col-lg-7"><label><?= te('Najbliższe 7 dni') ?></label><div id="schedule-preview"><?= render_schedule_week($rules) ?></div>
                    <p class="small text-muted mt-2"><span class="schedule-legend on"></span><?= te('wysyła') ?> <span class="schedule-legend part ml-3"></span><?= te('część godziny') ?> <span class="schedule-legend ml-3"></span><?= te('nie wysyła') ?></p>
                    <p class="small text-muted mb-0"><?= te('Alarm poza tymi godzinami nie ginie. Powiadomienie wyjdzie, gdy harmonogram pozwoli, o ile alarm nadal trwa.') ?></p></div>
            </div>
        </div>
        <div class="card-footer"><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button> <a class="btn btn-default" href="index.php?page=schedules"><?= te('Anuluj') ?></a></div>
    </div>
</form>
<?php else: ?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Harmonogramy') ?></h3><div class="card-tools"><a class="btn btn-sm btn-primary" href="index.php?page=schedules&action=new"><i class="fas fa-plus mr-1"></i><?= te('Dodaj harmonogram') ?></a></div></div>
    <div class="card-body table-responsive p-0">
        <table class="table table-hover mb-0 sysmon-data-table sticky-actions">
            <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Zapis') ?></th><th><?= te('Teraz') ?></th><th><?= te('Powiadomienia') ?></th><th><?= te('Opis') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
            <tbody>
            <?php foreach (schedules_all() as $row): ?>
                <tr>
                    <td><a href="index.php?page=schedules&action=edit&id=<?= (int) $row['id'] ?>"><strong><?= e($row['name']) ?></strong></a></td>
                    <td><?php foreach (schedule_lines($row['rules']) as $line): ?><code class="d-block"><?= e($line) ?></code><?php endforeach; ?></td>
                    <td><?= schedule_open((int) $row['id']) ? badge(t('wysyła'), 'success') : badge(t('nie wysyła'), 'secondary') ?></td>
                    <td><?= (int) $row['used'] ?></td>
                    <td class="text-wrap"><?= e((string) $row['notes']) ?></td>
                    <td class="text-right text-nowrap"><a class="btn btn-xs btn-default" href="index.php?page=schedules&action=edit&id=<?= (int) $row['id'] ?>"><i class="fas fa-pen mr-1"></i><?= te('Edytuj') ?></a>
                        <form method="post" action="index.php?page=schedules" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć ten harmonogram?') ?>);"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="<?= (int) $row['id'] ?>"><button class="btn btn-xs btn-outline-danger" aria-label="<?= te('Usuń') ?>"><i class="fas fa-trash"></i></button></form></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<p class="text-muted"><?= te('Powiadomienie bez harmonogramu jest wysyłane o każdej porze.') ?></p>
<?php endif;
monitor_assets();
render_layout(t('Harmonogramy'), (string) ob_get_clean(), 'schedules');
