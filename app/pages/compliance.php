<?php

/** Ustawienia zgodności (NIS2 / DORA): kim jest podmiot, komu zgłasza incydenty, powiadomienia o terminach. Tylko administrator. */

if (!user_is_admin_role()) {
    render_forbidden(t('Ustawienia zgodności'), t('ustawień aplikacji'), 'compliance_settings');
    return;
}

$authorities = ['CSIRT NASK', 'CSIRT GOV', 'CSIRT MON', 'KNF'];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action('index.php?page=compliance', function (string $action) use ($authorities): array {
        if ($action !== 'save') {
            throw new RuntimeException(t('Nieznana akcja.'));
        }
        $regime = (string) ($_POST['regime'] ?? '');
        if (!isset(compliance_regime_labels()[$regime])) {
            throw new RuntimeException(t('Wybierz, jakim przepisom podlega podmiot.'));
        }
        $authority = (string) ($_POST['authority'] ?? '');
        if ($authority === 'other') {
            $authority = trim((string) ($_POST['authority_other'] ?? ''));
        } elseif (!in_array($authority, $authorities, true)) {
            $authority = '';
        }
        $notification = (int) ($_POST['notification'] ?? 0);
        $project = (int) ($_POST['task_project'] ?? 0);
        $hours = (int) ($_POST['remind_hours'] ?? 6);
        if ($hours < 1 || $hours > 72) {
            throw new RuntimeException(t('Przypomnienie: od 1 do 72 godzin przed terminem.'));
        }
        $values = [
            'compliance_regime' => $regime,
            'compliance_entity_name' => mb_substr(trim((string) ($_POST['entity_name'] ?? '')), 0, 255) ?: null,
            'compliance_entity_contact' => mb_substr(trim((string) ($_POST['entity_contact'] ?? '')), 0, 500) ?: null,
            'compliance_authority' => mb_substr($authority, 0, 190) ?: null,
            'compliance_nis2_category' => in_array($_POST['nis2_category'] ?? '', ['essential', 'important'], true) ? (string) $_POST['nis2_category'] : 'essential',
            'compliance_trust_provider' => !empty($_POST['trust_provider']) ? '1' : '0',
            'compliance_dora_strict' => !empty($_POST['dora_strict']) ? '1' : '0',
            'compliance_notification' => $notification > 0 && isset(notifications_all(true)[$notification]) ? (string) $notification : null,
            'compliance_remind_hours' => (string) $hours,
            'compliance_task_project' => $project > 0 ? (string) $project : null,
        ];
        foreach ($values as $name => $value) {
            setting_set($name, $value);
        }
        log_event('settings', 'compliance_save', 'Zmieniono ustawienia zgodności (' . $regime . ')');
        return [t('Zapisano.')];
    });
}

$s = compliance_settings();
$projects = db()->query('SELECT id, name FROM projects ORDER BY name')->fetchAll();
$customAuthority = $s['authority'] !== '' && !in_array($s['authority'], $authorities, true);
ob_start();
?>
<?= flash_render() ?>
<div class="alert alert-light border small">
    <i class="fas fa-info-circle mr-1"></i><?= te('SIEMDB wspiera spełnienie wymagań NIS2 (dyrektywa 2022/2555, ustawa o KSC) i DORA (rozporządzenie 2022/2554): prowadzi ewidencję usług i incydentów, podpowiada klasyfikację, pilnuje terminów zgłoszeń i przygotowuje ich treść. Nie wysyła niczego do urzędów i nie zastępuje oceny prawnej – decyzje podejmuje i zgłoszenia wysyła człowiek.') ?>
</div>
<form method="post" action="index.php?page=compliance">
    <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="save">
    <div class="card card-primary card-outline">
        <div class="card-header"><h3 class="card-title"><?= te('Podmiot') ?></h3></div>
        <div class="card-body">
            <div class="form-group"><label><?= te('Jakim przepisom o zgłaszaniu incydentów podlega podmiot') ?></label>
                <?php foreach (compliance_regime_labels() as $value => $label): ?>
                <div class="custom-control custom-radio"><input type="radio" class="custom-control-input" id="cr-<?= $value ?>" name="regime" value="<?= $value ?>"<?= $s['regime'] === $value ? ' checked' : '' ?>><label class="custom-control-label" for="cr-<?= $value ?>"><?= e($label) ?></label></div>
                <?php endforeach; ?>
                <small class="form-text text-muted"><?= te('Podmiot sektora finansowego objęty DORA zgłasza incydenty według DORA, nie według NIS2 (art. 4 ust. 1 NIS2).') ?></small>
            </div>
            <div class="form-row">
                <div class="form-group col-md-6"><label for="c-name"><?= te('Nazwa podmiotu (do treści zgłoszeń)') ?></label><input class="form-control" id="c-name" name="entity_name" value="<?= e($s['entity_name']) ?>"></div>
                <div class="form-group col-md-6"><label for="c-contact"><?= te('Osoba kontaktowa w sprawie incydentów (imię, telefon, e-mail)') ?></label><input class="form-control" id="c-contact" name="entity_contact" value="<?= e($s['entity_contact']) ?>"></div>
            </div>
            <div class="form-row">
                <div class="form-group col-md-6"><label for="c-auth"><?= te('Komu zgłaszane są incydenty') ?></label>
                    <select class="form-control" id="c-auth" name="authority">
                        <option value=""><?= te('wybierz') ?></option>
                        <?php foreach ($authorities as $authority): ?><option value="<?= e($authority) ?>"<?= $s['authority'] === $authority ? ' selected' : '' ?>><?= e($authority) ?></option><?php endforeach; ?>
                        <option value="other"<?= $customAuthority ? ' selected' : '' ?>><?= te('inny (wpisz)') ?></option>
                    </select>
                    <input class="form-control mt-1" name="authority_other" value="<?= $customAuthority ? e($s['authority']) : '' ?>" placeholder="<?= te('np. właściwy CSIRT sektorowy') ?>">
                    <small class="form-text text-muted"><?= te('W Polsce: CSIRT NASK (większość podmiotów), CSIRT GOV (administracja publiczna), CSIRT MON (podmioty wojskowe), KNF (DORA).') ?></small></div>
                <div class="form-group col-md-6"><label for="c-cat"><?= te('Kategoria podmiotu NIS2') ?></label>
                    <select class="form-control" id="c-cat" name="nis2_category"><option value="essential"<?= $s['nis2_category'] === 'essential' ? ' selected' : '' ?>><?= te('kluczowy') ?></option><option value="important"<?= $s['nis2_category'] === 'important' ? ' selected' : '' ?>><?= te('ważny') ?></option></select>
                    <div class="custom-control custom-checkbox mt-2"><input type="checkbox" class="custom-control-input" id="c-trust" name="trust_provider" value="1"<?= $s['trust_provider'] ? ' checked' : '' ?>><label class="custom-control-label" for="c-trust"><?= te('Dostawca usług zaufania (zgłoszenie w 24 h zamiast 72 h)') ?></label></div>
                    <div class="custom-control custom-checkbox mt-1"><input type="checkbox" class="custom-control-input" id="c-strict" name="dora_strict" value="1"<?= $s['dora_strict'] ? ' checked' : '' ?>><label class="custom-control-label" for="c-strict"><?= te('DORA: terminy biegną także w weekendy i święta') ?></label></div>
                    <small class="form-text text-muted"><?= te('Odznacz tylko, jeśli podmiot może przesunąć termin z weekendu lub święta na południe następnego dnia roboczego (art. 5 ust. 4 i 5 rozporządzenia 2025/301). Nie mogą tego instytucje kredytowe, CCP, systemy obrotu i podmioty kluczowe lub ważne NIS2 – dla nich ulga dotyczy tylko raportu końcowego.') ?></small></div>
            </div>
        </div>
    </div>
    <div class="card card-outline card-secondary">
        <div class="card-header"><h3 class="card-title"><?= te('Powiadomienia i zadania') ?></h3></div>
        <div class="card-body">
            <div class="form-row">
                <div class="form-group col-md-5"><label for="c-notify"><?= te('Powiadomienie o incydentach i terminach zgłoszeń') ?></label>
                    <select class="form-control" id="c-notify" name="notification"><option value=""><?= te('nie wysyłaj') ?></option><?php foreach (notifications_all() as $n): ?><option value="<?= (int) $n['id'] ?>"<?= (int) $n['id'] === $s['notification_id'] ? ' selected' : '' ?>><?= e($n['name']) ?></option><?php endforeach; ?></select>
                    <small class="form-text text-muted"><?= te('Do tego dochodzi powiadomienie firmy, której elementów dotyczy incydent (pole w karcie firmy), a e-mail lub SMS trafia też do osoby prowadzącej incydent.') ?></small></div>
                <div class="form-group col-md-3"><label for="c-hours"><?= te('Przypomnij przed terminem (godziny)') ?></label><input type="number" min="1" max="72" class="form-control" id="c-hours" name="remind_hours" value="<?= (int) $s['remind_hours'] ?>"></div>
                <div class="form-group col-md-4"><label for="c-project"><?= te('Projekt na zadania z planów naprawczych') ?></label>
                    <select class="form-control" id="c-project" name="task_project"><option value=""><?= te('wybierz') ?></option><?php foreach ($projects as $p): ?><option value="<?= (int) $p['id'] ?>"<?= (int) $p['id'] === $s['task_project'] ? ' selected' : '' ?>><?= e($p['name']) ?></option><?php endforeach; ?></select></div>
            </div>
        </div>
    </div>
    <button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
</form>
<?php
render_layout(t('Ustawienia zgodności (NIS2 / DORA)'), (string) ob_get_clean(), 'compliance_settings');
