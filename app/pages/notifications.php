<?php

/** Powiadomienia: do kogo, jak (e-mail, SMS, POST, GET), temat, treść albo parametry i harmonogram. */

if (!menu_allowed('notifications')) {
    render_forbidden(t('Powiadomienia'), t('tej strony'), 'notifications');
    return;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $id = (int) ($_POST['id'] ?? 0);
    page_action('index.php?page=notifications' . ($id ? '&action=edit&id=' . $id : ''), function (string $action) use ($id): array {
        if ($action === 'save') {
            try {
                $saved = notification_save($id, $_POST);
            } catch (Throwable $e) {
                $_SESSION['notification_draft'] = array_diff_key($_POST, ['csrf' => 1, 'action' => 1]);
                flash_set('danger', $e instanceof PDOException ? t('Nie udało się zapisać.') : $e->getMessage());
                return ['', 'index.php?page=notifications&action=' . ($id ? 'edit&id=' . $id : 'new')];
            }
            log_event('settings', 'notification_save', 'Zapisano powiadomienie „' . notifications_all()[$saved]['name'] . '”');
            return [t('Zapisano powiadomienie.'), 'index.php?page=notifications&action=edit&id=' . $saved];
        }
        $notification = notifications_all()[$id] ?? throw new RuntimeException(t('Nie ma takiego powiadomienia.'));
        if ($action === 'delete') {
            notification_delete($id);
            log_event('settings', 'notification_delete', 'Usunięto powiadomienie „' . $notification['name'] . '”');
            return [t('Usunięto powiadomienie.'), 'index.php?page=notifications'];
        }
        if ($action === 'test') {
            $ids = notification_queue($notification, notification_sample_values(), 'test');
            if (!$ids) {
                throw new RuntimeException(t('Żaden z wybranych odbiorców nie ma adresu albo numeru telefonu.'));
            }
            $rows = db()->query('SELECT * FROM outbox WHERE id IN (' . implode(',', $ids) . ')')->fetchAll();
            $errors = array_filter(array_map('outbox_process', $rows));
            if ($errors) {
                db()->exec("UPDATE outbox SET status = 'failed' WHERE status = 'queued' AND id IN (" . implode(',', $ids) . ')');       // próba nie ma się ponawiać sama
                throw new RuntimeException(t('Próba nie wyszła') . ': ' . td((string) reset($errors)));
            }
            return [t('Wysłano próbne powiadomienie ({n}).', ['n' => count($ids)])];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

$csrf = sysmon_csrf();
$mode = (string) ($_GET['action'] ?? '');
$edit = notifications_all()[(int) ($_GET['id'] ?? 0)] ?? null;
$schedules = schedules_all();
ob_start();
echo flash_render();
if (($mode === 'edit' && $edit) || $mode === 'new'):
    $draft = $_SESSION['notification_draft'] ?? null;
    unset($_SESSION['notification_draft']);
    $f = $draft !== null
        ? ['user_ids' => array_map('intval', (array) ($draft['user_ids'] ?? [])), 'http' => $draft, 'active' => !empty($draft['active']), 'on_recovery' => !empty($draft['on_recovery'])] + $draft
        : ($edit ? ['user_ids' => array_map('intval', explode(',', (string) $edit['user_ids']))] + $edit
            : ['name' => '', 'channel' => 'email', 'user_ids' => [], 'recipients' => '', 'subject' => notification_default_subject(), 'body' => notification_default_body(), 'http' => ['format' => 'json', 'params' => "element=[element]\nparam=[param]\nvalue=[value]\nstate=[state]\ntime=[time]"], 'schedule_id' => null, 'on_recovery' => 1, 'repeat_minutes' => 0, 'active' => 1]);
    $http = $f['http'] ?? [];
    $users = db()->query('SELECT id, name, email, phone FROM users WHERE active = 1 ORDER BY name')->fetchAll();
?>
<form method="post" action="index.php?page=notifications" id="notification-form">
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="id" value="<?= (int) ($edit['id'] ?? 0) ?>">
    <div class="card card-primary card-outline">
        <div class="card-header"><h3 class="card-title"><?= $edit ? te('Powiadomienie') . ': ' . e($edit['name']) : te('Nowe powiadomienie') ?></h3><div class="card-tools"><a class="btn btn-sm btn-default" href="index.php?page=notifications"><i class="fas fa-chevron-left mr-1"></i><?= te('Lista') ?></a></div></div>
        <div class="card-body">
            <div class="form-row">
                <div class="form-group col-md-4"><label for="n-name"><?= te('Nazwa') ?></label><input class="form-control" id="n-name" name="name" maxlength="120" required value="<?= e($f['name']) ?>"></div>
                <div class="form-group col-md-3"><label for="n-channel"><?= te('Sposób') ?></label><select class="form-control" id="n-channel" name="channel"><?php foreach (NOTIFICATION_CHANNELS as $channel): ?><option value="<?= $channel ?>"<?= $f['channel'] === $channel ? ' selected' : '' ?>><?= e(outbox_channel_label($channel)) ?></option><?php endforeach; ?></select></div>
                <div class="form-group col-md-3"><label for="n-schedule"><?= te('Harmonogram') ?></label><select class="form-control" id="n-schedule" name="schedule_id"><option value=""><?= te('zawsze') ?></option><?php foreach ($schedules as $schedule): ?><option value="<?= (int) $schedule['id'] ?>"<?= (int) ($f['schedule_id'] ?? 0) === (int) $schedule['id'] ? ' selected' : '' ?>><?= e($schedule['name']) ?></option><?php endforeach; ?></select></div>
                <div class="form-group col-md-2"><label><?= te('Stan') ?></label><div class="custom-control custom-switch mt-2"><input type="checkbox" class="custom-control-input" id="n-active" name="active" value="1"<?= !empty($f['active']) ? ' checked' : '' ?>><label class="custom-control-label" for="n-active"><?= te('aktywne') ?></label></div></div>
            </div>
            <?php if (!mail_configured()): ?><div class="alert alert-warning" data-channel="email"><?= te('Poczta nie jest jeszcze skonfigurowana.') ?><?php if (menu_allowed('messaging')): ?> <a href="index.php?page=messaging"><?= te('E-mail i SMS') ?></a><?php endif; ?></div><?php endif; ?>
            <?php if (!sms_configured()): ?><div class="alert alert-warning" data-channel="sms"><?= te('SMS nie jest jeszcze skonfigurowany.') ?><?php if (menu_allowed('messaging')): ?> <a href="index.php?page=messaging"><?= te('E-mail i SMS') ?></a><?php endif; ?></div><?php endif; ?>
            <div class="form-row" data-channel="email sms">
                <div class="form-group col-md-6"><label><?= te('Do kogo: użytkownicy') ?></label><div class="notification-users">
                    <?php foreach ($users as $user): ?><div class="custom-control custom-checkbox"><input type="checkbox" class="custom-control-input" id="nu-<?= (int) $user['id'] ?>" name="user_ids[]" value="<?= (int) $user['id'] ?>"<?= in_array((int) $user['id'], $f['user_ids'], true) ? ' checked' : '' ?>><label class="custom-control-label" for="nu-<?= (int) $user['id'] ?>"><?= e($user['name']) ?> <span class="small text-muted"><span data-channel="email"><?= e($user['email']) ?></span><span data-channel="sms"><?= $user['phone'] ? e('+' . $user['phone']) : te('brak telefonu') ?></span></span></label></div><?php endforeach; ?>
                </div></div>
                <div class="form-group col-md-6"><label for="n-rec"><?= te('Inne adresy albo numery') ?></label><textarea class="form-control" id="n-rec" name="recipients" rows="5"><?= e((string) ($f['recipients'] ?? '')) ?></textarea><small class="form-text text-muted"><?= te('Po jednym w wierszu.') ?></small></div>
            </div>
            <div class="form-group" data-channel="email"><label for="n-subject"><?= te('Temat') ?></label><input class="form-control js-fill" id="n-subject" name="subject" maxlength="255" placeholder="<?= e(notification_default_subject()) ?>" value="<?= e((string) ($f['subject'] ?? '')) ?>"></div>
            <div class="form-group" data-channel="email sms"><label for="n-body"><?= te('Treść') ?></label><textarea class="form-control js-fill" id="n-body" name="body" rows="7"><?= e((string) ($f['body'] ?? '')) ?></textarea></div>
            <div data-channel="post get">
                <div class="form-group"><label for="n-url"><?= te('Adres URL') ?></label><input class="form-control js-fill" id="n-url" name="url" value="<?= e((string) ($http['url'] ?? '')) ?>" placeholder="https://example.com/hook"></div>
                <div class="form-row">
                    <div class="form-group col-md-6"><label for="n-headers"><?= te('Nagłówki (opcjonalnie)') ?></label><textarea class="form-control text-monospace js-fill" id="n-headers" name="headers" rows="3" spellcheck="false" placeholder="Authorization: Bearer ..."><?= e((string) ($http['headers'] ?? '')) ?></textarea></div>
                    <div class="form-group col-md-6" data-channel="post"><label for="n-format"><?= te('Postać danych') ?></label><select class="form-control" id="n-format" name="format"><?php foreach (['json' => t('JSON z parametrów'), 'form' => t('Formularz (nazwa=wartość)'), 'raw' => t('Własny JSON')] as $key => $label): ?><option value="<?= $key ?>"<?= ($http['format'] ?? 'json') === $key ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
                </div>
                <div class="form-group js-params"><label for="n-params"><?= te('Parametry') ?></label><textarea class="form-control text-monospace js-fill" id="n-params" name="params" rows="6" spellcheck="false"><?= e((string) ($http['params'] ?? '')) ?></textarea><small class="form-text text-muted"><?= te('Po jednym w wierszu: nazwa=wartość.') ?></small></div>
                <div class="form-group js-raw"><label for="n-raw"><?= te('Treść JSON') ?></label><textarea class="form-control text-monospace js-fill" id="n-raw" name="raw" rows="8" spellcheck="false" placeholder='{"text": "[state] [element]: [param] = [value]"}'><?= e((string) ($http['raw'] ?? '')) ?></textarea></div>
            </div>
            <div class="notification-fields mb-3"><span class="small text-muted"><?= te('Wstaw pole:') ?></span> <?php foreach (notification_fields() as $field => $label): ?><button type="button" class="btn btn-xs btn-light border js-field" data-field="[<?= e($field) ?>]" title="<?= e($label) ?>">[<?= e($field) ?>]</button> <?php endforeach; ?></div>
            <div class="form-row align-items-end">
                <div class="form-group col-md-4"><label for="n-repeat"><?= te('Przypominaj, dopóki alarm trwa, co') ?></label><div class="input-group"><input class="form-control" type="number" id="n-repeat" name="repeat_minutes" min="0" max="10080" value="<?= (int) ($f['repeat_minutes'] ?? 0) ?>"><div class="input-group-append"><span class="input-group-text"><?= te('min (0 = raz)') ?></span></div></div></div>
                <div class="form-group col-md-8"><div class="custom-control custom-checkbox mb-2"><input type="checkbox" class="custom-control-input" id="n-rec-ok" name="on_recovery" value="1"<?= !empty($f['on_recovery']) ? ' checked' : '' ?>><label class="custom-control-label" for="n-rec-ok"><?= te('Wyślij też, gdy wartość wróci do normy') ?></label></div></div>
            </div>
        </div>
        <div class="card-footer"><button class="btn btn-primary" name="action" value="save"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button> <a class="btn btn-default" href="index.php?page=notifications"><?= te('Anuluj') ?></a>
            <?php if ($edit): ?><button class="btn btn-default float-right" name="action" value="test" formnovalidate title="<?= te('Wysyła zapisaną wersję z przykładowymi danymi') ?>"><i class="fas fa-paper-plane mr-1"></i><?= te('Wyślij próbnie') ?></button><?php endif; ?></div>
    </div>
</form>
<?php else: ?>
<div class="card">
    <div class="card-header"><h3 class="card-title"><?= te('Powiadomienia') ?></h3><div class="card-tools"><a class="btn btn-sm btn-primary" href="index.php?page=notifications&action=new"><i class="fas fa-plus mr-1"></i><?= te('Dodaj powiadomienie') ?></a></div></div>
    <div class="card-body table-responsive p-0">
        <?php $used = db()->query('SELECT notification_id, COUNT(*) FROM monitor_notifications GROUP BY notification_id')->fetchAll(PDO::FETCH_KEY_PAIR); ?>
        <table class="table table-hover mb-0 sysmon-data-table sticky-actions">
            <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Sposób') ?></th><th><?= te('Do kogo') ?></th><th><?= te('Harmonogram') ?></th><th><?= te('Monitorów') ?></th><th><?= te('Stan') ?></th><th class="text-right"><?= te('Akcje') ?></th></tr></thead>
            <tbody>
            <?php foreach (notifications_all() as $row): ?>
                <tr>
                    <td><a href="index.php?page=notifications&action=edit&id=<?= (int) $row['id'] ?>"><strong><?= e($row['name']) ?></strong></a></td>
                    <td><?= e(outbox_channel_label($row['channel'])) ?></td>
                    <td class="text-wrap text-break"><?= e($row['http'] ? (string) parse_url($row['http']['url'], PHP_URL_HOST) : implode(', ', notification_targets($row))) ?></td>
                    <td><?= $row['schedule_id'] && isset($schedules[(int) $row['schedule_id']]) ? e($schedules[(int) $row['schedule_id']]['name']) : te('zawsze') ?></td>
                    <td><?= (int) ($used[$row['id']] ?? 0) ?></td>
                    <td><?= $row['active'] ? badge(t('aktywne'), 'success') : badge(t('wyłączone'), 'secondary') ?></td>
                    <td class="text-right text-nowrap"><a class="btn btn-xs btn-default" href="index.php?page=notifications&action=edit&id=<?= (int) $row['id'] ?>"><i class="fas fa-pen mr-1"></i><?= te('Edytuj') ?></a>
                        <form method="post" action="index.php?page=notifications" class="d-inline" onsubmit="return confirm(<?= tj('Usunąć to powiadomienie? Monitorowane wartości zostaną, ale przestaną je wysyłać.') ?>);"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="<?= (int) $row['id'] ?>"><button class="btn btn-xs btn-outline-danger" aria-label="<?= te('Usuń') ?>"><i class="fas fa-trash"></i></button></form></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<p class="text-muted"><?= te('Powiadomienie podpina się do wartości dzwonkiem na karcie urządzenia.') ?></p>
<?php endif;
monitor_assets();
render_layout(t('Powiadomienia'), (string) ob_get_clean(), 'notifications');
