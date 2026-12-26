<?php

/**
 * Incydenty bezpieczeństwa: lista (otwarte, wszystkie, zmitygowane / zaakceptowane, do zgłoszenia), ręczne dodawanie,
 * szczegóły z klasyfikacją NIS2 / DORA, terminami i treścią zgłoszeń, wnioskami i zadaniem.
 */

/* Hurtem z listy: stan, poziom i kasowanie (kasuje tylko administrator). Po skasowaniu kolejne wykrycie założy nowy incydent. */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && in_array($_POST['action'] ?? '', ['incidents_status', 'incidents_level', 'incidents_delete'], true)) {
    $from = preg_replace('/[^a-z]/', '', (string) ($_GET['view'] ?? 'open'));
    page_action('index.php?page=incidents&view=' . $from, function (string $action): array {
        if (!menu_allowed('incidents') || ($action === 'incidents_delete' && !user_is_admin_role())) {
            throw new RuntimeException(t('Brak uprawnień.'));
        }
        $ids = array_values(array_unique(array_filter(array_map('intval', explode(',', (string) ($_POST['ids'] ?? ''))))));
        if (!$ids) {
            throw new RuntimeException(t('Zaznacz incydenty.'));
        }
        $status = (string) ($_POST['status'] ?? '');
        $level = (string) ($_POST['level'] ?? '');
        $note = mb_substr(trim((string) ($_POST['note'] ?? '')), 0, 4000);
        if ($action === 'incidents_status') {
            if (!isset(incident_status_labels()[$status])) {
                throw new RuntimeException(t('Nieznana akcja.'));
            }
            if (in_array($status, ['mitigated', 'accepted'], true) && $note === '') {
                throw new RuntimeException(t('Przy stanie „zmitygowany” albo „ryzyko zaakceptowane” wpisz w notatce, co zrobiono albo dlaczego ryzyko jest akceptowalne.'));
            }
        }
        if ($action === 'incidents_level' && !in_array($level, ['low', 'medium', 'high', 'critical'], true)) {
            throw new RuntimeException(t('Nieznana akcja.'));
        }
        $ok = [];
        foreach ($ids as $id) {
            $incident = siem_incident($id);
            if ($incident && siem_can_view($incident) && siem_can_edit($incident)) {
                $ok[] = $id;
            }
        }
        $pdo = db();
        if ($action === 'incidents_status') {
            foreach ($ok as $id) {
                incident_set_status($id, $status, $note, true);
            }
        } elseif ($ok) {
            $in = implode(',', $ok);
            if ($action === 'incidents_level') {
                $pdo->prepare("UPDATE siem_incidents SET level = ? WHERE id IN ($in)")->execute([$level]);
                log_event('data', 'incidents_level', 'Poziom ' . $level . ' dla incydentów: ' . implode(', ', $ok));
            } else {
                foreach (['incident_links', 'incident_reports', 'incident_ai'] as $table) {
                    try {
                        $pdo->exec("DELETE FROM {$table} WHERE incident_id IN ($in)");
                    } catch (PDOException) {
                    }
                }
                $pdo->exec("DELETE FROM siem_incidents WHERE id IN ($in)");
                log_event('data', 'incidents_delete', 'Usunięto incydenty: ' . implode(', ', $ok));
            }
        }
        $skipped = count($ids) - count($ok);
        $done = $action === 'incidents_delete' ? t('Usunięto incydenty: {n}.', ['n' => count($ok)]) : t('Zmieniono incydenty: {n}.', ['n' => count($ok)]);
        return [$done . ($skipped ? ' ' . t('Pominięte (brak uprawnień albo już nie istnieją): {n}.', ['n' => $skipped]) : '')];
    });
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $id = (int) ($_POST['id'] ?? 0);
    $tab = preg_replace('/[^a-z-]/', '', (string) ($_POST['tab'] ?? ''));
    page_action('index.php?page=incidents' . ($id ? '&id=' . $id . ($tab ? '#tab-' . $tab : '') : '&action=new'), function (string $action) use ($id, $tab): array {
        if ($action === 'save' && !$id) {
            if (!menu_allowed('incidents')) {
                throw new RuntimeException(t('Brak uprawnień.'));
            }
            $newId = incident_save(0, $_POST);
            compliance_notify_incident(siem_incident($newId), t('Dodano incydent'));
            return [t('Dodano incydent. Oceń teraz, czy jest poważny (zakładka „Klasyfikacja”).'), 'index.php?page=incidents&id=' . $newId . '#tab-classification'];
        }
        $incident = siem_incident($id);
        if (!$incident || !siem_can_view($incident) || !siem_can_edit($incident)) {
            throw new RuntimeException(t('Brak uprawnień.'));
        }
        $back = 'index.php?page=incidents&id=' . $id . ($tab ? '#tab-' . $tab : '');
        if ($action === 'status') {
            $status = (string) ($_POST['status'] ?? '');
            if (!isset(incident_status_labels()[$status])) {
                throw new RuntimeException(t('Nieznana akcja.'));
            }
            $note = mb_substr(trim((string) ($_POST['note'] ?? '')), 0, 4000);
            if (in_array($status, ['mitigated', 'accepted'], true) && $note === '') {
                throw new RuntimeException(t('Przy stanie „zmitygowany” albo „ryzyko zaakceptowane” wpisz w notatce, co zrobiono albo dlaczego ryzyko jest akceptowalne.'));
            }
            incident_set_status($id, $status, $note);
            return [t('Zapisano.'), $back];
        }
        if ($action === 'save') {
            incident_save($id, $_POST);
            return [t('Zapisano.'), $back];
        }
        if ($action === 'classify') {
            $result = incident_classify($id, $_POST);
            return [t('Zapisano klasyfikację.'), 'index.php?page=incidents&id=' . $id . '#tab-' . (($result['nis2'] || $result['dora'] || ($_POST['decision'] ?? '') === 'yes') ? 'reports' : 'classification')];
        }
        if ($action === 'report') {
            incident_report_save($id, $_POST);
            return [t('Zapisano.'), 'index.php?page=incidents&id=' . $id . '#tab-reports'];
        }
        if ($action === 'report_add') {
            incident_report_add_intermediate($id, (string) ($_POST['due_at'] ?? ''));
            return [t('Dodano etap.'), 'index.php?page=incidents&id=' . $id . '#tab-reports'];
        }
        if ($action === 'wrapup_ai') {
            incident_ai_queue($id);
            return [t('AI analizuje incydent. Wynik pojawi się w tej zakładce za minutę lub dwie.'), 'index.php?page=incidents&id=' . $id . '#tab-wrapup'];
        }
        if ($action === 'wrapup') {
            incident_wrapup_save($id, $_POST);
            return [t('Zapisano.'), 'index.php?page=incidents&id=' . $id . '#tab-wrapup'];
        }
        if ($action === 'task') {
            $project = (int) ($_POST['project_id'] ?? 0);
            if ($incident['task_id'] && entity_exists_task((int) $incident['task_id'])) {
                throw new RuntimeException(t('Ten incydent ma już zadanie.'));
            }
            if (!user_can('edit', 'projects', $project)) {
                throw new RuntimeException(t('Brak uprawnień.'));
            }
            return [t('Utworzono zadanie.'), entity_url('tasks', siem_create_task($incident, $project))];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

function entity_exists_task(int $id): bool
{
    $stmt = db()->prepare('SELECT 1 FROM tasks WHERE id = ?');
    $stmt->execute([$id]);
    return (bool) $stmt->fetchColumn();
}

$elementLink = function (array $r): string {
    if ($r['entity_id']) {
        return '<a href="' . e(entity_url((string) $r['entity_type'], (int) $r['entity_id'])) . '"><strong>' . e(entity_display_name((string) $r['entity_type'], (int) $r['entity_id'])) . '</strong></a>';
    }
    return e((string) ($r['host_name'] ?: '–')) . ($r['host_ip'] ? ' <small class="text-muted">' . e($r['host_ip']) . '</small>' : '');
};
$users = db()->query('SELECT id, name, active FROM users ORDER BY name')->fetchAll();
$userOptions = function (?int $selected) use ($users): string {
    $html = '<option value="">- ' . te('wybierz') . ' -</option>';
    foreach ($users as $user) {
        $html .= '<option value="' . (int) $user['id'] . '"' . ((int) $user['id'] === $selected ? ' selected' : '') . '>' . e((string) $user['name']) . ((int) $user['active'] ? '' : ' (' . te('nieaktywny') . ')') . '</option>';
    }
    return $html;
};
$dt = fn (?string $value) => $value ? date('Y-m-d\TH:i', strtotime($value)) : '';
$regime = compliance_regime();

/** Formularz danych incydentu: nowy (ręczny) albo edycja. */
$incidentForm = function (?array $incident) use ($userOptions, $dt): string {
    $id = $incident ? (int) $incident['id'] : 0;
    $manual = !$incident || $incident['source'] === 'manual';
    $draft = $_SESSION['incident_draft'] ?? null;
    unset($_SESSION['incident_draft']);
    $v = fn (string $field) => (string) ($draft[$field] ?? ($incident[$field] ?? ''));
    $elements = $incident ? incident_links_of($id) : array_filter([(string) ($_GET['element'] ?? '')]);
    $flag = function (string $field) use ($v): string {
        $html = '';
        foreach (['' => t('nie ustalono'), '1' => t('tak'), '0' => t('nie')] as $value => $label) {
            $html .= '<option value="' . $value . '"' . ($v($field) === (string) $value ? ' selected' : '') . '>' . e($label) . '</option>';
        }
        return $html;
    };
    ob_start();
    ?>
    <form method="post" action="index.php?page=incidents">
        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="save"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="tab" value="overview">
        <div class="form-row">
            <div class="form-group col-md-8"><label for="inc-title"><?= te('Co się stało') ?></label>
                <input class="form-control" id="inc-title" name="title" maxlength="255" <?= $manual ? 'required' : 'readonly' ?> value="<?= e($incident ? siem_rule_label($incident) : $v('title')) ?>" placeholder="<?= te('np. Zaszyfrowane pliki na serwerze plików') ?>"></div>
            <div class="form-group col-md-4"><label for="inc-type"><?= te('Rodzaj incydentu') ?></label>
                <select class="form-control" id="inc-type" name="incident_type"><option value="">- <?= te('wybierz') ?> -</option><?php foreach (incident_types() as $key => $label): ?><option value="<?= e($key) ?>"<?= $v('incident_type') === $key ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
        </div>
        <div class="form-row">
            <div class="form-group col-md-3"><label for="inc-level"><?= te('Poziom') ?></label>
                <select class="form-control" id="inc-level" name="level"><?php foreach (['low', 'medium', 'high', 'critical'] as $level): ?><option value="<?= $level ?>"<?= ($v('level') ?: 'medium') === $level ? ' selected' : '' ?>><?= e(siem_level_label($level)) ?></option><?php endforeach; ?></select></div>
            <div class="form-group col-md-3"><label for="inc-detected"><?= te('Wykryto (od tej chwili biegną terminy)') ?></label>
                <input type="datetime-local" class="form-control" id="inc-detected" name="detected_at" value="<?= e($dt($v('detected_at') ?: ($incident['first_seen'] ?? date('Y-m-d H:i')))) ?>"></div>
            <div class="form-group col-md-3"><label for="inc-resolved"><?= te('Przywrócono normalne działanie') ?></label>
                <input type="datetime-local" class="form-control" id="inc-resolved" name="resolved_at" value="<?= e($dt($v('resolved_at'))) ?>"></div>
            <div class="form-group col-md-3"><label for="inc-handler"><?= te('Prowadzi incydent') ?></label>
                <select class="form-control" id="inc-handler" name="handler_user_id"><?= $userOptions((int) $v('handler_user_id') ?: null) ?></select></div>
        </div>
        <div class="form-group"><label for="inc-elements"><?= te('Dotknięte usługi, firmy, urządzenia i aplikacje') ?></label>
            <select class="form-control js-picker" id="inc-elements" name="elements[]" multiple data-placeholder="<?= te('Szukaj usługi, urządzenia, aplikacji…') ?>"><?= element_options(incident_link_types(), $elements) ?></select>
            <?php if ($incident && $incident['entity_id'] && $incident['source'] !== 'manual'): ?><small class="form-text text-muted"><?= te('Urządzenie wykryte przez SIEM') ?>: <?= e(entity_display_name((string) $incident['entity_type'], (int) $incident['entity_id'])) ?></small><?php endif; ?></div>
        <div class="form-group"><label for="inc-desc"><?= te('Opis') ?></label><textarea class="form-control" id="inc-desc" name="description" rows="3"><?= e($v('description')) ?></textarea></div>
        <div class="form-row">
            <div class="form-group col-md-3"><label for="inc-mal"><?= te('Podejrzenie działania złośliwego') ?></label><select class="form-control" id="inc-mal" name="malicious"><?= $flag('malicious') ?></select></div>
            <div class="form-group col-md-3"><label for="inc-cb"><?= te('Możliwy wpływ transgraniczny') ?></label><select class="form-control" id="inc-cb" name="cross_border"><?= $flag('cross_border') ?></select></div>
            <div class="form-group col-md-3"><label for="inc-ms"><?= te('Państwa UE, których dotyczy') ?></label><input class="form-control" id="inc-ms" name="member_states" value="<?= e($v('member_states')) ?>" placeholder="PL, DE"></div>
            <div class="form-group col-md-3"><label for="inc-users"><?= te('Dotkniętych użytkowników / klientów') ?></label><input type="number" min="0" class="form-control" id="inc-users" name="affected_users" value="<?= e($v('affected_users')) ?>"></div>
        </div>
        <div class="form-row">
            <div class="form-group col-md-3"><label for="inc-eur"><?= te('Koszty i straty (EUR)') ?></label><input class="form-control" id="inc-eur" name="economic_eur" value="<?= e($v('economic_eur')) ?>"></div>
            <div class="form-group col-md-9"><label for="inc-impact"><?= te('Waga i skutki (wstępna ocena)') ?></label><input class="form-control" id="inc-impact" name="impact" value="<?= e($v('impact')) ?>"></div>
        </div>
        <div class="form-group"><label for="inc-ioc"><?= te('Wskaźniki naruszenia (IoC): adresy, domeny, skróty plików') ?></label><textarea class="form-control text-monospace" id="inc-ioc" name="ioc" rows="2"><?= e($v('ioc')) ?></textarea></div>
        <button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= $id ? te('Zapisz') : te('Dodaj incydent') ?></button>
    </form>
    <?php
    return (string) ob_get_clean();
};

/* ---------------- Nowy incydent ---------------- */
if (($_GET['action'] ?? '') === 'new') {
    ob_start();
    echo flash_render();
    ?>
    <p><a href="index.php?page=incidents"><i class="fas fa-arrow-left mr-1"></i><?= te('Wszystkie incydenty') ?></a></p>
    <div class="card card-primary card-outline"><div class="card-header"><h3 class="card-title"><?= te('Nowy incydent') ?></h3></div><div class="card-body">
        <p class="text-muted small"><?= te('Incydenty z SIEM powstają same. Tu dopisujesz incydent zgłoszony przez ludzi, dostawcę albo wykryty poza SIEM. Po zapisaniu oceń, czy jest poważny – od tego zależą obowiązkowe zgłoszenia.') ?></p>
        <?= $incidentForm(null) ?>
    </div></div>
    <?php
    render_layout(t('Nowy incydent'), (string) ob_get_clean(), 'incidents_new');
    return;
}

/* ---------------- Szczegóły ---------------- */
$id = (int) ($_GET['id'] ?? 0);
if ($id > 0) {
    $incident = siem_incident($id);
    if (!$incident || !siem_can_view($incident)) {
        render_forbidden(t('Incydenty'), t('tego incydentu'), 'incidents');
        return;
    }
    $canEdit = siem_can_edit($incident);
    $hasTask = $incident['task_id'] && entity_exists_task((int) $incident['task_id']);
    $projects = $canEdit && !$hasTask ? array_filter(db()->query('SELECT id, name FROM projects ORDER BY name')->fetchAll(), fn ($p) => user_can('edit', 'projects', (int) $p['id'])) : [];
    $services = incident_services($incident);
    $stages = incident_stages($incident);
    $answers = incident_classification($incident);
    $hints = compliance_hints($incident);
    $significant = $regime === 'dora' ? $incident['dora_major'] : $incident['nis2_significant'];
    $settings = compliance_settings();
    $lateCount = count(array_filter($stages, fn ($s) => in_array(incident_stage_state($s), ['late', 'soon'], true)));
    ob_start();
    ?>
    <?= flash_render() ?>
    <p><a href="index.php?page=incidents"><i class="fas fa-arrow-left mr-1"></i><?= te('Wszystkie incydenty') ?></a></p>
    <div class="card">
        <div class="card-header"><h3 class="card-title text-wrap"><?= siem_level_badge($incident['level']) ?> <?= siem_status_badge($incident['status']) ?> <?= e(siem_rule_label($incident)) ?>
            <?php if ((int) $significant === 1): ?> <span class="badge badge-dark"><?= $regime === 'dora' ? te('DORA: poważny') : te('NIS2: poważny') ?></span><?php endif; ?></h3></div>
        <div class="card-body pb-0">
            <ul class="nav nav-tabs sysmon-tabs" role="tablist">
                <li class="nav-item"><a class="nav-link active" data-toggle="pill" href="#tab-overview"><i class="fas fa-info-circle mr-1"></i><?= te('Przegląd') ?></a></li>
                <?php if ($regime !== 'none'): ?>
                <li class="nav-item"><a class="nav-link" data-toggle="pill" href="#tab-classification"><i class="fas fa-balance-scale mr-1"></i><?= te('Klasyfikacja') ?><?= $significant === null ? ' <span class="badge badge-warning">!</span>' : '' ?></a></li>
                <li class="nav-item"><a class="nav-link" data-toggle="pill" href="#tab-reports"><i class="fas fa-flag mr-1"></i><?= te('Zgłoszenia') ?><?= $lateCount ? ' <span class="badge badge-danger">' . $lateCount . '</span>' : '' ?></a></li>
                <?php endif; ?>
                <li class="nav-item"><a class="nav-link" data-toggle="pill" href="#tab-plan"><i class="fas fa-route mr-1"></i><?= te('Plan naprawczy') ?><?= ($planCount = count(remediation_plan_tasks('incident', (string) $id))) ? ' <span class="badge badge-light border">' . $planCount . '</span>' : '' ?></a></li>
                <li class="nav-item"><a class="nav-link" data-toggle="pill" href="#tab-wrapup"><i class="fas fa-clipboard-check mr-1"></i><?= te('Przyczyna i wnioski') ?></a></li>
                <?php if ($incident['source'] !== 'manual'): ?><li class="nav-item"><a class="nav-link" data-toggle="pill" href="#tab-event"><i class="fas fa-file-code mr-1"></i><?= te('Ostatnie zdarzenie') ?></a></li><?php endif; ?>
            </ul>
        </div>
        <div class="card-body tab-content">
            <!-- Przegląd -->
            <div class="tab-pane fade show active" id="tab-overview">
                <div class="row">
                    <div class="col-xl-5">
                        <dl class="row mb-3">
                            <dt class="col-sm-5"><?= te('Źródło') ?></dt><dd class="col-sm-7"><?= $incident['source'] === 'manual' ? te('dodany ręcznie') : 'SIEM' ?></dd>
                            <dt class="col-sm-5"><?= te('Stan') ?></dt><dd class="col-sm-7"><?= siem_status_badge($incident['status']) ?><?= $incident['closed_by'] ? ' ' . e($incident['closed_by']) . ', ' . e($incident['closed_at']) : '' ?></dd>
                            <dt class="col-sm-5"><?= te('Urządzenie') ?></dt><dd class="col-sm-7"><?= $elementLink($incident) ?></dd>
                            <dt class="col-sm-5"><?= te('Dotknięte usługi') ?></dt><dd class="col-sm-7"><?= $services ? implode(' ', array_map(fn ($s) => entity_link('services', (int) $s['id'], (string) $s['name']) . ' ' . service_criticality_badge((string) $s['criticality']), $services)) : '<span class="text-muted">' . te('brak – wskaż usługi albo dopisz urządzenia do usług') . '</span>' ?></dd>
                            <?php if ($incident['source_ip']): ?><dt class="col-sm-5"><?= te('Adres źródłowy') ?></dt><dd class="col-sm-7"><?= e($incident['source_ip']) ?></dd><?php endif; ?>
                            <?php if ($incident['source'] !== 'manual'): ?><dt class="col-sm-5"><?= te('Ile razy') ?></dt><dd class="col-sm-7"><?= (int) $incident['hits'] ?></dd><?php endif; ?>
                            <dt class="col-sm-5"><?= te('Wykryto') ?></dt><dd class="col-sm-7"><?= e(incident_detected_at($incident)) ?></dd>
                            <dt class="col-sm-5"><?= te('Ostatni raz') ?></dt><dd class="col-sm-7"><?= e($incident['last_seen']) ?></dd>
                            <?php if ($incident['tags']): ?><dt class="col-sm-5">MITRE ATT&amp;CK</dt><dd class="col-sm-7"><?= e(str_replace('attack.', '', $incident['tags'])) ?></dd><?php endif; ?>
                            <dt class="col-sm-5"><?= te('Zadanie') ?></dt><dd class="col-sm-7"><?= $hasTask ? '<a href="' . e(entity_url('tasks', (int) $incident['task_id'])) . '">#' . (int) $incident['task_id'] . '</a>' : '–' ?></dd>
                        </dl>
                        <?php if ($canEdit): ?>
                        <form method="post" action="index.php?page=incidents" class="border rounded p-2 mb-3">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="status"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="tab" value="overview">
                            <div class="form-group mb-2"><label for="i-status"><?= te('Stan') ?></label><select class="form-control" id="i-status" name="status"><?php foreach (incident_status_labels() as $value => $label): ?><option value="<?= $value ?>"<?= $value === $incident['status'] ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
                            <div class="form-group mb-2"><label for="i-note"><?= te('Notatka') ?></label><textarea class="form-control" id="i-note" name="note" rows="3" placeholder="<?= te('Przy „zmitygowany” i „ryzyko zaakceptowane” – obowiązkowo: co zrobiono albo dlaczego ryzyko jest akceptowalne.') ?>"><?= e((string) $incident['note']) ?></textarea></div>
                            <button class="btn btn-primary btn-sm"><i class="fas fa-save mr-1"></i><?= te('Zapisz stan') ?></button>
                        </form>
                        <?php if ($projects): ?>
                        <form method="post" action="index.php?page=incidents" class="border rounded p-2">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="task"><input type="hidden" name="id" value="<?= $id ?>">
                            <label for="i-project"><?= te('Utwórz zadanie w projekcie') ?></label>
                            <div class="input-group"><select class="form-control" id="i-project" name="project_id"><?php foreach ($projects as $p): ?><option value="<?= (int) $p['id'] ?>"<?= (int) $p['id'] === setting_int('siem_task_project', 0) ? ' selected' : '' ?>><?= e($p['name']) ?></option><?php endforeach; ?></select>
                            <div class="input-group-append"><button class="btn btn-default"><i class="fas fa-tasks mr-1"></i><?= te('Utwórz zadanie') ?></button></div></div>
                        </form>
                        <?php endif; ?>
                        <?php endif; ?>
                    </div>
                    <div class="col-xl-7"><?= $canEdit ? $incidentForm($incident) : '<p class="mb-0">' . nl2br(e((string) $incident['description'])) . '</p>' ?></div>
                </div>
                <?php if (menu_allowed('automation')): $flowRuns = flow_runs_for_incident($id); ?>
                <h5 class="mt-3"><i class="fas fa-project-diagram mr-1"></i><?= te('Przebiegi automatyzacji') ?></h5>
                <?php if (!$flowRuns): ?>
                <p class="small text-muted mb-0"><?= te('Żadna automatyzacja nie obsłużyła tego incydentu (albo historia przebiegu została już usunięta).') ?></p>
                <?php else: ?>
                <div class="table-responsive">
                    <table class="table table-sm table-striped mb-0">
                        <thead><tr><th>#</th><th><?= te('Automatyzacja') ?></th><th><?= te('Wynik') ?></th><th><?= te('Start') ?></th><th><?= te('Kroki') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($flowRuns as $run): $runUrl = 'index.php?page=automation&view=run&id=' . (int) $run['id']; ?>
                            <?php [$runClass, $runLabel] = match ((string) $run['status']) {
                                'ok' => ['success', t('udane')], 'error' => ['danger', t('błąd')], 'running' => ['info', t('trwa')], 'queued' => ['secondary', t('w kolejce')],
                                'waiting' => ['warning', t('czeka')], 'cancelled' => ['secondary', t('przerwane')], default => ['secondary', (string) $run['status']],
                            }; ?>
                            <tr>
                                <td><a href="<?= e($runUrl) ?>">#<?= (int) $run['id'] ?></a></td>
                                <td><a href="<?= e($runUrl) ?>"><?= e((string) $run['flow_name']) ?></a><?php if ($run['test']): ?> <span class="badge badge-light"><?= te('test') ?></span><?php endif; ?></td>
                                <td><span class="badge badge-<?= $runClass ?>"><?= e($runLabel) ?></span><?php if ($run['error']): ?><div class="small text-danger"><?= e(mb_strimwidth(td((string) $run['error']), 0, 140, '…')) ?></div><?php endif; ?></td>
                                <td><?= e(substr((string) $run['created_at'], 0, 19)) ?></td>
                                <td><?= (int) $run['steps'] ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <?php endif; ?>
                <?php endif; ?>
            </div>

            <?php if ($regime !== 'none'): ?>
            <!-- Klasyfikacja -->
            <div class="tab-pane fade" id="tab-classification">
                <?php $questions = compliance_questions()[$regime]; $result = compliance_evaluate($answers); ?>
                <p class="small text-muted"><?= $regime === 'dora'
                    ? te('DORA, rozporządzenie delegowane (UE) 2024/1772: incydent jest poważny, gdy dotknął usług krytycznych (art. 6) i spełnia próg art. 9 ust. 5 lit. b albo co najmniej dwa inne progi z art. 9. Zaznacz to, co jest prawdą albo prawdopodobne. Podpowiedzi z danych systemu są obok pytań – nic nie zaznacza się samo.')
                    : te('NIS2, art. 23 ust. 3 dyrektywy (UE) 2022/2555 i ustawa o KSC: incydent jest poważny, gdy spełnia którykolwiek z warunków poniżej. Podpowiedzi z danych systemu są obok pytań – nic nie zaznacza się samo.') ?></p>
                <form method="post" action="index.php?page=incidents" id="cls-form">
                    <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="classify"><input type="hidden" name="id" value="<?= $id ?>">
                    <?php $group = null; foreach ($questions as $key => [$qGroup, $label, $ref]): ?>
                        <?php if ($regime === 'dora' && $qGroup !== $group): $group = $qGroup; ?>
                            <h6 class="mt-3 mb-1"><?= e(['critical' => t('Usługi krytyczne (art. 6) – warunek konieczny'), '9.1' => t('Klienci, kontrahenci, transakcje (art. 9 ust. 1)'), '9.2' => t('Reputacja (art. 9 ust. 2)'), '9.3' => t('Czas trwania i niedostępność (art. 9 ust. 3)'), '9.4' => t('Zasięg geograficzny (art. 9 ust. 4)'), '9.5a' => t('Utrata danych (art. 9 ust. 5 lit. a)'), '9.5b' => t('Złośliwy dostęp (art. 9 ust. 5 lit. b) – wystarcza razem z usługami krytycznymi'), '9.6' => t('Skutki ekonomiczne (art. 9 ust. 6)')][$qGroup] ?? $qGroup) ?></h6>
                        <?php endif; ?>
                        <div class="custom-control custom-checkbox mb-1">
                            <input type="checkbox" class="custom-control-input js-cls" data-group="<?= e($qGroup) ?>" id="cls-<?= e($key) ?>" name="cls[<?= e($key) ?>]" value="1"<?= !empty($answers[$key]) ? ' checked' : '' ?><?= $canEdit ? '' : ' disabled' ?>>
                            <label class="custom-control-label" for="cls-<?= e($key) ?>"><?= e($label) ?> <small class="text-muted">(<?= e($ref) ?>)</small>
                            <?php if (isset($hints[$key])): ?><span class="badge badge-light border text-wrap text-left ml-1"><i class="fas fa-lightbulb text-warning mr-1"></i><?= e($hints[$key]) ?></span><?php endif; ?></label>
                        </div>
                    <?php endforeach; ?>
                    <div class="alert alert-secondary mt-3 mb-2" id="cls-result" data-regime="<?= e($regime) ?>"
                         data-yes="<?= e($regime === 'dora' ? t('Według zaznaczonych kryteriów incydent JEST poważny (DORA) – trzeba go zgłosić do KNF.') : t('Według zaznaczonych kryteriów incydent JEST poważny (NIS2) – trzeba go zgłosić do CSIRT.')) ?>"
                         data-no="<?= e(t('Według zaznaczonych kryteriów incydent NIE jest poważny – zgłoszenie nie jest obowiązkowe (można zgłosić dobrowolnie).')) ?>"></div>
                    <div class="form-row">
                        <div class="form-group col-md-4"><label for="cls-decision"><?= te('Decyzja') ?></label>
                            <select class="form-control" id="cls-decision" name="decision"<?= $canEdit ? '' : ' disabled' ?>>
                                <?php foreach (['auto' => t('zgodnie z kryteriami'), 'yes' => t('poważny (mimo kryteriów)'), 'no' => t('niepoważny (mimo kryteriów)')] as $value => $label): ?><option value="<?= $value ?>"<?= ($answers['_decision'] ?? 'auto') === $value ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                            </select></div>
                        <div class="form-group col-md-8"><label for="cls-note"><?= te('Uzasadnienie (zostaje jako dowód dla audytora)') ?></label><input class="form-control" id="cls-note" name="cls_note" value="<?= e((string) ($answers['_note'] ?? '')) ?>"<?= $canEdit ? '' : ' disabled' ?>></div>
                    </div>
                    <?php if (!empty($answers['_at'])): ?><p class="small text-muted"><?= te('Ostatnia klasyfikacja') ?>: <?= e((string) $answers['_at']) ?>, <?= e((string) ($answers['_by'] ?? '')) ?><?= $incident['classified_at'] ? ' · ' . te('uznany za poważny') . ': ' . e((string) $incident['classified_at']) : '' ?></p><?php endif; ?>
                    <?php if ($canEdit): ?><button class="btn btn-primary"><i class="fas fa-check mr-1"></i><?= te('Zatwierdź klasyfikację') ?></button><?php endif; ?>
                </form>
                <script>
                (function () {
                    var box = document.getElementById('cls-result');
                    function evaluate() {
                        var groups = {}, critical = false, nis2 = false;
                        document.querySelectorAll('.js-cls').forEach(function (cb) {
                            if (!cb.checked) { return; }
                            var g = cb.getAttribute('data-group');
                            if (g === '') { nis2 = true; } else if (g === 'critical') { critical = true; } else { groups[g] = true; }
                        });
                        var other = Object.keys(groups).filter(function (g) { return g !== '9.5b'; }).length;
                        var yes = box.getAttribute('data-regime') === 'dora' ? (critical && (groups['9.5b'] || other >= 2)) : nis2;
                        box.className = 'alert mt-3 mb-2 ' + (yes ? 'alert-danger' : 'alert-success');
                        box.textContent = box.getAttribute(yes ? 'data-yes' : 'data-no');
                    }
                    document.querySelectorAll('.js-cls').forEach(function (cb) { cb.addEventListener('change', evaluate); });
                    evaluate();
                })();
                </script>
            </div>

            <!-- Zgłoszenia -->
            <div class="tab-pane fade" id="tab-reports">
                <?php if ((int) $significant !== 1): ?>
                    <div class="alert alert-info mb-0"><?= $significant === null ? te('Incydent nie jest jeszcze sklasyfikowany. Oceń go w zakładce „Klasyfikacja” – jeśli okaże się poważny, tu pojawią się etapy zgłoszeń z terminami.') : te('Incydent uznano za niepoważny – zgłoszenie do urzędu nie jest obowiązkowe.') ?></div>
                <?php else: ?>
                    <p class="small text-muted mb-2"><?= $regime === 'dora'
                        ? te('Zgłoszenia DORA wysyła się do właściwego organu nadzoru (w Polsce KNF) w jego systemie albo formularzu. Poniżej jest gotowa treść do skopiowania. Po wysłaniu wpisz datę i numer nadany przez organ – to dowód dotrzymania terminu.')
                        : te('Zgłoszenia NIS2 wysyła się do właściwego CSIRT (NASK, GOV albo MON) w jego formularzu lub systemie. Poniżej jest gotowa treść do skopiowania. Po wysłaniu wpisz datę i numer nadany przez CSIRT – to dowód dotrzymania terminu.') ?>
                        <?= $settings['authority'] !== '' ? '<br>' . te('Odbiorca zgłoszeń') . ': <strong>' . e($settings['authority']) . '</strong>' : '' ?></p>
                    <?php foreach ($stages as $index => $stage): $row = $stage['row']; ?>
                        <div class="card card-outline <?= ['sent' => 'card-success', 'late' => 'card-danger', 'soon' => 'card-warning', 'open' => 'card-info', 'waiting' => 'card-secondary'][incident_stage_state($stage)] ?> mb-3">
                            <div class="card-header"><h3 class="card-title"><?= e($stage['label']) ?> <?= incident_stage_badge($stage) ?></h3>
                                <div class="card-tools small text-muted"><?= $stage['due'] ? te('Termin') . ': <strong>' . e(date('Y-m-d H:i', $stage['due'])) . '</strong> · ' : '' ?><?= e($stage['basis']) ?></div></div>
                            <div class="card-body">
                                <div class="row">
                                    <div class="col-lg-7">
                                        <label class="small mb-1"><?= te('Treść do skopiowania') ?></label>
                                        <textarea class="form-control text-monospace small" rows="10" readonly id="rep-<?= $index ?>"><?= e(compliance_report_text($incident, $stage)) ?></textarea>
                                        <button type="button" class="btn btn-xs btn-default mt-1 js-copy" data-target="rep-<?= $index ?>"><i class="fas fa-copy mr-1"></i><?= te('Kopiuj') ?></button>
                                    </div>
                                    <div class="col-lg-5">
                                        <?php if ($canEdit): ?>
                                        <form method="post" action="index.php?page=incidents">
                                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="report"><input type="hidden" name="id" value="<?= $id ?>">
                                            <input type="hidden" name="regime" value="<?= e($stage['regime']) ?>"><input type="hidden" name="stage" value="<?= e($stage['stage']) ?>"><input type="hidden" name="seq" value="<?= (int) $stage['seq'] ?>">
                                            <?php if ($stage['stage'] === 'intermediate' && $stage['regime'] === 'nis2'): ?><div class="form-group mb-2"><label class="small mb-1"><?= te('Termin z wezwania CSIRT') ?></label><input type="datetime-local" class="form-control form-control-sm" name="due_at" value="<?= e($dt($row['due_at'] ?? null)) ?>"></div><?php endif; ?>
                                            <div class="form-group mb-2"><label class="small mb-1"><?= te('Wysłano (data i godzina)') ?></label><input type="datetime-local" class="form-control form-control-sm" name="sent_at" value="<?= e($dt($row['sent_at'] ?? null)) ?>"></div>
                                            <div class="form-group mb-2"><label class="small mb-1"><?= te('Numer zgłoszenia nadany przez urząd') ?></label><input class="form-control form-control-sm" name="reference" value="<?= e((string) ($row['reference'] ?? '')) ?>"></div>
                                            <div class="form-group mb-2"><label class="small mb-1"><?= te('Uwagi') ?></label><input class="form-control form-control-sm" name="notes" value="<?= e((string) ($row['notes'] ?? '')) ?>"></div>
                                            <button class="btn btn-sm btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button>
                                            <?php if (!empty($row['sent_by'])): ?><span class="small text-muted ml-2"><?= te('wpisał') ?>: <?= e((string) $row['sent_by']) ?></span><?php endif; ?>
                                        </form>
                                        <?php else: ?>
                                            <p class="small mb-0"><?= te('Numer zgłoszenia') ?>: <?= e((string) ($row['reference'] ?? '–')) ?></p>
                                        <?php endif; ?>
                                    </div>
                                </div>
                            </div>
                        </div>
                    <?php endforeach; ?>
                    <?php if ($canEdit): ?>
                    <form method="post" action="index.php?page=incidents" class="form-inline">
                        <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="report_add"><input type="hidden" name="id" value="<?= $id ?>">
                        <?php if ($regime === 'nis2'): ?><label class="mr-2 small" for="rep-due"><?= te('CSIRT wezwał do sprawozdania pośredniego, termin') ?></label><input type="datetime-local" class="form-control form-control-sm mr-2" id="rep-due" name="due_at"><?php endif; ?>
                        <button class="btn btn-sm btn-outline-secondary"><i class="fas fa-plus mr-1"></i><?= $regime === 'nis2' ? te('Dodaj sprawozdanie pośrednie') : te('Dodaj zaktualizowany raport pośredni') ?></button>
                    </form>
                    <?php endif; ?>
                <?php endif; ?>
            </div>
            <?php endif; ?>

            <!-- Plan naprawczy -->
            <div class="tab-pane fade" id="tab-plan"><?= render_remediation_panel('incident', (string) $id) ?></div>

            <!-- Przyczyna i wnioski -->
            <div class="tab-pane fade" id="tab-wrapup">
                <p class="small text-muted"><?= te('Te pola trafiają do sprawozdania końcowego (przyczyna źródłowa, działania zastosowane i trwające) i są dowodem, że incydent wyciągnięto wnioski.') ?></p>
                <?= render_incident_ai_status($incident, $canEdit) ?>
                <form method="post" action="index.php?page=incidents">
                    <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="wrapup"><input type="hidden" name="id" value="<?= $id ?>">
                    <div class="form-group"><label for="w-root"><?= te('Przyczyna źródłowa / rodzaj zagrożenia') ?></label><textarea class="form-control" id="w-root" name="root_cause" rows="7"<?= $canEdit ? '' : ' readonly' ?>><?= e((string) $incident['root_cause']) ?></textarea></div>
                    <div class="form-group"><label for="w-mit"><?= te('Działania zastosowane i trwające') ?></label><textarea class="form-control" id="w-mit" name="mitigation" rows="7"<?= $canEdit ? '' : ' readonly' ?>><?= e((string) $incident['mitigation']) ?></textarea></div>
                    <div class="form-group"><label for="w-les"><?= te('Wnioski na przyszłość') ?></label><textarea class="form-control" id="w-les" name="lessons" rows="7"<?= $canEdit ? '' : ' readonly' ?>><?= e((string) $incident['lessons']) ?></textarea></div>
                    <?php if ($canEdit): ?><button class="btn btn-primary"><i class="fas fa-save mr-1"></i><?= te('Zapisz') ?></button><?php endif; ?>
                </form>
            </div>

            <?php if ($incident['source'] !== 'manual'): ?>
            <div class="tab-pane fade" id="tab-event">
                <?php if ($incident['entity_type'] === 'network_devices' && $incident['entity_id']): ?><p><a class="btn btn-sm btn-default" href="<?= e(entity_url('network_devices', (int) $incident['entity_id'], 'tab-nd-security')) ?>"><?= te('Bezpieczeństwo urządzenia') ?></a></p><?php endif; ?>
                <pre class="code-box mb-0"><?= e((string) $incident['sample']) ?></pre>
            </div>
            <?php endif; ?>
        </div>
    </div>
    <script>
    (function () {
        // Kopiowanie treści zgłoszenia.
        document.querySelectorAll('.js-copy').forEach(function (button) {
            button.addEventListener('click', function () {
                var area = document.getElementById(button.getAttribute('data-target'));
                area.select();
                (navigator.clipboard ? navigator.clipboard.writeText(area.value) : Promise.reject()).catch(function () { document.execCommand('copy'); });
                button.classList.add('btn-success');
                setTimeout(function () { button.classList.remove('btn-success'); }, 1200);
            });
        });
    })();
    </script>
    <?php
    render_layout(t('Incydent bezpieczeństwa nr {id}', ['id' => $id]), (string) ob_get_clean(), 'incidents');
    return;
}

/* ---------------- Lista ---------------- */
$view = (string) ($_GET['view'] ?? (($_GET['show'] ?? '') === 'all' ? 'all' : 'open'));
$view = in_array($view, ['open', 'all', 'resolved', 'report'], true) ? $view : 'open';
$where = [
    'open' => " WHERE status IN ('open', 'ack')",
    'all' => '',
    'resolved' => " WHERE status IN ('mitigated', 'accepted')",
    'report' => ' WHERE nis2_significant = 1 OR dora_major = 1',
][$view];
$rows = array_values(array_filter(db()->query('SELECT * FROM siem_incidents' . $where . " ORDER BY status IN ('mitigated', 'accepted', 'closed'), FIELD(level, 'critical', 'high', 'medium', 'low'), last_seen DESC LIMIT 2000")->fetchAll(), 'siem_can_view'));
$canBulk = user_is_admin_role() || (bool) array_filter($rows, 'siem_can_edit');
$deadlineCell = function (array $r): string {
    if ((int) ($r['nis2_significant'] ?? 0) !== 1 && (int) ($r['dora_major'] ?? 0) !== 1) {
        return '';
    }
    $open = array_filter(incident_stages($r), fn ($s) => !in_array(incident_stage_state($s), ['sent', 'waiting'], true));
    usort($open, fn ($a, $b) => $a['due'] <=> $b['due']);
    $next = $open[0] ?? null;
    return '<span class="badge badge-dark mr-1">' . ((int) $r['dora_major'] === 1 ? 'DORA' : 'NIS2') . '</span>' . ($next ? e($next['label']) . ' ' . incident_stage_badge($next) : badge(t('zgłoszenia wysłane lub czekają'), 'success'));
};
ob_start();
?>
    <?php if (!$rows): ?><p class="p-3 mb-0 text-muted"><?= $view !== 'open' || siem_configured() ? te('Brak incydentów.') : te('SIEM nie jest jeszcze połączony. Administrator ustawia go w Ustawienia → SIEM. Incydenty można też dodawać ręcznie.') ?></p><?php else: ?>
    <table class="table table-hover mb-0 sysmon-data-table" data-page-size="50"<?= $canBulk ? ' data-bulk="#incidents-bulk"' : '' ?>>
        <thead><tr><th><?= te('Poziom') ?></th><th><?= te('Stan') ?></th><th><?= te('Co się stało') ?></th><th><?= te('Urządzenie') ?></th><th><?= te('Źródło') ?></th><th><?= te('Wykryto') ?></th><th><?= te('Zgłoszenia NIS2 / DORA') ?></th><th><?= te('Zadanie') ?></th></tr></thead>
        <tbody>
        <?php foreach ($rows as $r): ?>
            <tr data-id="<?= (int) $r['id'] ?>">
                <td><?= siem_level_badge($r['level']) ?></td>
                <td><?= siem_status_badge($r['status']) ?></td>
                <td class="text-wrap"><a href="index.php?page=incidents&amp;id=<?= (int) $r['id'] ?>"><?= e(siem_rule_label($r)) ?></a><?= $r['incident_type'] ? ' <small class="text-muted">' . e(incident_types()[$r['incident_type']] ?? '') . '</small>' : '' ?></td>
                <td class="text-wrap"><?= $elementLink($r) ?></td>
                <td><?= $r['source'] === 'manual' ? te('ręczny') : 'SIEM' . ((int) $r['hits'] > 1 ? ' <small class="text-muted">' . (int) $r['hits'] . '×</small>' : '') ?></td>
                <td class="text-nowrap"><?= e(substr(incident_detected_at($r), 0, 16)) ?></td>
                <td class="text-wrap"><?= $deadlineCell($r) ?></td>
                <td><?= $r['task_id'] ? '<a href="' . e(entity_url('tasks', (int) $r['task_id'])) . '">#' . (int) $r['task_id'] . '</a>' : '' ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <?php endif; ?>
<?php
$list = (string) ob_get_clean();
if (($_GET['partial'] ?? '') === '1') {
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    echo $list;
    exit;
}
$partialUrl = 'index.php?page=incidents&view=' . $view . '&partial=1';
$menuKey = ['open' => 'incidents', 'all' => 'incidents', 'resolved' => 'incidents_resolved', 'report' => 'incidents_report'][$view];
ob_start();
?>
<?= flash_render() ?>
<ul class="nav nav-pills mb-3">
    <li class="nav-item"><a class="nav-link<?= $view === 'open' ? ' active' : '' ?>" href="index.php?page=incidents"><?= te('Otwarte') ?></a></li>
    <li class="nav-item"><a class="nav-link<?= $view === 'resolved' ? ' active' : '' ?>" href="index.php?page=incidents&amp;view=resolved"><?= te('Zmitygowane / zaakceptowane') ?></a></li>
    <li class="nav-item"><a class="nav-link<?= $view === 'report' ? ' active' : '' ?>" href="index.php?page=incidents&amp;view=report"><?= te('Do zgłoszenia (NIS2 / DORA)') ?></a></li>
    <li class="nav-item"><a class="nav-link<?= $view === 'all' ? ' active' : '' ?>" href="index.php?page=incidents&amp;view=all"><?= te('Wszystkie') ?></a></li>
    <li class="nav-item ml-auto align-self-center"><a class="btn btn-sm btn-primary" href="index.php?page=incidents&amp;action=new"><i class="fas fa-plus mr-1"></i><?= te('Dodaj incydent') ?></a></li>
    <li class="nav-item small text-muted align-self-center ml-3"><i class="fas fa-sync-alt mr-1"></i><?= te('odświeżane co 30 sekund') ?></li>
</ul>
<div class="card" id="incidents-live" data-url="<?= e($partialUrl) ?>"><div class="card-body table-responsive p-0"><?= $list ?></div></div>
<?php if ($canBulk): ?>
<div class="modal fade" id="incidents-bulk" tabindex="-1" role="dialog" aria-labelledby="incidents-bulk-title" aria-hidden="true">
    <div class="modal-dialog" role="document">
        <form class="modal-content" method="post" action="index.php?page=incidents&amp;view=<?= e($view) ?>">
            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
            <input type="hidden" name="ids" value="">
            <div class="modal-header">
                <h5 class="modal-title" id="incidents-bulk-title"><i class="fas fa-layer-group mr-2"></i><?= te('Zmiany hurtowe: incydenty') ?></h5>
                <button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button>
            </div>
            <div class="modal-body">
                <p><?= te('Zaznaczone wiersze:') ?> <strong class="js-bulk-count">0</strong>.</p>
                <div class="form-group"><label for="incidents-bulk-op"><?= te('Co zmienić') ?></label>
                    <select class="form-control" id="incidents-bulk-op" name="action">
                        <option value="incidents_status"><?= te('Ustaw stan') ?></option>
                        <option value="incidents_level"><?= te('Ustaw poziom') ?></option>
                        <?php if (user_is_admin_role()): ?><option value="incidents_delete"><?= te('Usuń incydenty') ?></option><?php endif; ?>
                    </select></div>
                <div data-op="incidents_status">
                    <div class="form-group"><label for="incidents-bulk-status"><?= te('Stan') ?></label>
                        <select class="form-control" id="incidents-bulk-status" name="status"><?php foreach (incident_status_labels() as $key => $label): ?><option value="<?= e($key) ?>"><?= e($label) ?></option><?php endforeach; ?></select></div>
                    <div class="form-group mb-0"><label for="incidents-bulk-note"><?= te('Notatka') ?></label>
                        <textarea class="form-control" id="incidents-bulk-note" name="note" rows="3" maxlength="4000"></textarea>
                        <small class="form-text text-muted"><?= te('Wymagana przy stanie „zmitygowany” i „ryzyko zaakceptowane”. Pusta notatka nie kasuje dotychczasowych.') ?></small></div>
                </div>
                <div data-op="incidents_level" hidden>
                    <div class="form-group mb-0"><label for="incidents-bulk-level"><?= te('Poziom') ?></label>
                        <select class="form-control" id="incidents-bulk-level" name="level"><?php foreach (['low', 'medium', 'high', 'critical'] as $key): ?><option value="<?= $key ?>"><?= e(siem_level_label($key)) ?></option><?php endforeach; ?></select></div>
                </div>
                <?php if (user_is_admin_role()): ?><div data-op="incidents_delete" hidden>
                    <p class="text-muted small mb-0"><?= te('Incydenty znikną na stałe razem z wnioskami, zgłoszeniami i analizą AI. Jeśli problem nadal występuje, kolejne wykrycie założy nowy incydent.') ?></p>
                </div><?php endif; ?>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-default" data-dismiss="modal"><?= te('Anuluj') ?></button>
                <button class="btn btn-primary" data-not-op="incidents_delete"><i class="fas fa-check mr-1"></i><?= te('Zapisz') ?></button>
                <button class="btn btn-danger" data-op="incidents_delete" hidden data-confirm="<?= e(t('Usunąć zaznaczone incydenty na stałe?')) ?>"><i class="fas fa-trash mr-1"></i><?= te('Usuń') ?></button>
            </div>
        </form>
    </div>
</div>
<script>
(function () {
    var modal = document.getElementById('incidents-bulk');
    var op = document.getElementById('incidents-bulk-op');
    function sync() {
        modal.querySelectorAll('[data-op]').forEach(function (el) { el.hidden = el.getAttribute('data-op') !== op.value; });
        modal.querySelector('[data-not-op]').hidden = op.value === 'incidents_delete';
    }
    op.addEventListener('change', sync);
    sync();
})();
</script>
<?php endif; ?>
<script>
(function () {
    // Odświeżanie w tle; pomijane, gdy ktoś właśnie pisze w filtrze tabeli albo karta jest ukryta.
    var box = document.getElementById('incidents-live');
    setInterval(function () {
        if (document.hidden || box.querySelector('tbody input[type="checkbox"]:checked') || (document.activeElement && box.contains(document.activeElement) && document.activeElement.tagName === 'INPUT')) {
            return;
        }
        fetch(box.getAttribute('data-url'), { credentials: 'same-origin', cache: 'no-store' })
            .then(function (r) { if (!r.ok || r.redirected) { throw new Error(r.status); } return r.text(); })
            .then(function (html) {
                box.innerHTML = '<div class="card-body table-responsive p-0">' + html + '</div>';
                if (window.sysmonEnhanceTables) { window.sysmonEnhanceTables(box); }
            })
            .catch(function () { /* zostaje poprzedni stan */ });
    }, 30000);
})();
</script>
<?php
render_layout(t('Incydenty'), (string) ob_get_clean(), $menuKey);
