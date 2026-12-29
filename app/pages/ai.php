<?php

/** Asystent AI: wnioski, priorytety i plan naprawczy z danych portalu oraz rozmowa o nich. Tylko doradza. */

require_once __DIR__ . '/../lib/diagram.php';

$userId = (int) (current_user()['id'] ?? 0);
$runParam = (int) ($_GET['run'] ?? 0);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $runId = (int) ($_POST['run_id'] ?? 0);
    page_action('index.php?page=ai' . ($runId ? '&run=' . $runId : ''), function (string $action) use ($runId): array {
        if (!ai_configured()) {
            throw new RuntimeException(t('Asystent AI nie ma klucza API (Ustawienia → Asystent AI).'));
        }
        if ($action === 'refresh') {
            ai_queue_analysis(!empty($_POST['detail']));
            return [t('Analiza ruszyła – wynik pojawi się tu sam, zwykle po 1–3 minutach.'), 'index.php?page=ai'];
        }
        if ($action === 'ask') {
            ai_ask($runId, (string) ($_POST['question'] ?? ''));
            return ['', 'index.php?page=ai&run=' . $runId . '#ai-last'];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

$pending = ai_pending_run();
$run = ai_latest_run($runParam ?: null);
if ($run && $run['status'] !== 'done') {
    $run = ai_latest_run();
}
$lastError = db()->query("SELECT * FROM ai_runs ORDER BY id DESC LIMIT 1")->fetch() ?: null;

// Odpytywanie stanu przez stronę (analiza w tle, odpowiedź w rozmowie).
if (isset($_GET['state'])) {
    header('Content-Type: application/json');
    $chatPending = false;
    if ($run) {
        $stmt = db()->prepare("SELECT COUNT(*) FROM ai_messages WHERE run_id = ? AND user_id = ? AND status = 'pending'");
        $stmt->execute([(int) $run['id'], $userId]);
        $chatPending = (bool) $stmt->fetchColumn();
    }
    echo json_encode(['analysis' => (bool) $pending, 'chat' => $chatPending]);
    exit;
}

$map = $run ? (json_decode((string) $run['ip_map'], true) ?: []) : [];
$result = $run && $run['status'] === 'done' ? (json_decode((string) $run['result_json'], true) ?: []) : [];
$history = db()->query("SELECT id, created_at, model, status, cost_usd, detail FROM ai_runs ORDER BY id DESC LIMIT 20")->fetchAll();
$messages = [];
if ($run && $run['status'] === 'done') {
    $stmt = db()->prepare('SELECT * FROM ai_messages WHERE run_id = ? AND user_id = ? ORDER BY id');
    $stmt->execute([(int) $run['id'], $userId]);
    $messages = $stmt->fetchAll();
}
$chatPending = (bool) array_filter($messages, fn ($m) => $m['status'] === 'pending');
$csrf = sysmon_csrf();
$tx = fn (?string $text) => ai_text_html((string) $text, $map);
$refs = fn (array $list) => ai_refs_html($list, $map);

$count = fn (string $key) => count($result[$key] ?? []);
$tabs = [
    'summary' => [t('Podsumowanie'), 'fa-clipboard-check', $count('findings')],
    'plan' => [t('Plan naprawczy'), 'fa-list-ol', $count('plan')],
    'cve' => [t('Priorytety CVE'), 'fa-bug', $count('cve_priorities')],
    'changes' => [t('Zmiany i zadania'), 'fa-calendar-check', $count('change_risks')],
    'paths' => [t('Zasięg i ścieżki ataku'), 'fa-project-diagram', $count('blast_radius') + $count('attack_paths')],
    'graph' => [t('Schemat zależności'), 'fa-sitemap', count($result['dependency_graph']['nodes'] ?? [])],
    'data' => [t('Jakość danych i szum'), 'fa-filter', $count('data_gaps') + $count('noise')],
];

ob_start();
?>
<div class="d-flex flex-wrap align-items-center mb-3">
    <div class="small text-muted mr-auto">
        <i class="fas fa-user-shield mr-1"></i><?= te('Asystent tylko doradza: niczego nie zmienia w portalu ani na urządzeniach. Każdy wniosek wskazuje źródło w danych i to, czy jest faktem, czy przypuszczeniem.') ?>
    </div>
    <?php if ($history): ?>
        <form method="get" class="form-inline mr-2 mb-1">
            <input type="hidden" name="page" value="ai">
            <select name="run" class="form-control form-control-sm" onchange="this.form.submit()" aria-label="<?= te('Poprzednie analizy') ?>">
                <?php foreach ($history as $h): ?>
                    <option value="<?= (int) $h['id'] ?>" <?= $run && (int) $run['id'] === (int) $h['id'] ? 'selected' : '' ?> <?= $h['status'] !== 'done' ? 'disabled' : '' ?>>
                        <?= e($h['created_at'] . ' · ' . ($h['detail'] ? t('szczegółowy') : t('priorytety')) . ' · ' . (AI_MODELS[$h['model']][0] ?? $h['model']) . ($h['status'] !== 'done' ? ' · ' . $h['status'] : '')) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </form>
    <?php endif; ?>
    <?php /* Bez klucza przycisk zostaje, wyszarzony z dymkiem (ai_button). */ ?>
        <form method="post" class="mb-1">
            <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
            <input type="hidden" name="action" value="refresh">
            <div class="custom-control custom-checkbox d-inline-block mr-2 align-middle" title="<?= te('Plan naprawczy krok po kroku, priorytety CVE, ryzyko zadań, zasięg i ścieżki ataku, schemat zależności, jakość danych. Dłużej i drożej.') ?>">
                <input type="checkbox" class="custom-control-input" id="ai-detail" name="detail" value="1" <?= $pending || !ai_configured() ? 'disabled' : '' ?>>
                <label class="custom-control-label small" for="ai-detail"><?= te('Raport szczegółowy') ?></label>
            </div>
            <?= ai_button('<button type="submit" class="btn btn-primary btn-sm"' . ($pending ? ' disabled' : '') . '><i class="fas fa-sync-alt mr-1' . ($pending ? ' fa-spin' : '') . '"></i>' . te('Odśwież sugestie') . '</button>') ?>
        </form>
</div>

<?php if (!ai_configured()): ?>
    <div class="callout callout-info">
        <p class="mb-1"><?= te('Asystent AI potrzebuje klucza API: Claude, ChatGPT albo DeepSeek.') ?></p>
        <?php if (user_is_admin_role()): ?>
            <a href="index.php?page=settings#ai-settings" class="btn btn-sm btn-primary"><i class="fas fa-key mr-1"></i><?= te('Ustaw klucz') ?></a>
        <?php else: ?>
            <p class="mb-0 small text-muted"><?= te('Klucz ustawia administrator w Ustawieniach.') ?></p>
        <?php endif; ?>
    </div>
<?php endif; ?>

<?php if ($pending): ?>
    <div class="alert alert-info" id="ai-pending"><i class="fas fa-spinner fa-spin mr-2"></i><?= te('AI analizuje dane portalu (zlecił: {name}, {x}). Zwykle trwa to 1–3 minuty – strona odświeży się sama.', ['name' => (string) $pending['requested_by'], 'x' => (string) $pending['created_at']]) ?></div>
<?php elseif ($lastError && $lastError['status'] === 'error' && (!$run || (int) $lastError['id'] > (int) $run['id'])): ?>
    <div class="alert alert-warning"><i class="fas fa-exclamation-triangle mr-2"></i><?= te('Ostatnia analiza się nie udała: {x}', ['x' => td((string) $lastError['error'])]) ?></div>
<?php endif; ?>

<?php if ($run && $result): ?>
    <?php [$postureClass, $postureLabel] = ai_posture_label((string) ($result['posture'] ?? '')); ?>
    <div class="card card-outline card-<?= e($postureClass) ?>">
        <div class="card-header">
            <h3 class="card-title"><span class="badge badge-<?= e($postureClass) ?> mr-2"><?= e($postureLabel) ?></span><?= te('Analiza z {x}', ['x' => (string) $run['finished_at']]) ?></h3>
            <div class="card-tools small text-muted">
                <?= e(AI_MODELS[$run['model']][0] ?? $run['model']) ?> · <?= te('tokeny: wejście {a}, wyjście {b}', ['a' => number_format((int) $run['input_tokens'] + (int) $run['cache_read_tokens'] + (int) $run['cache_write_tokens'], 0, ',', ' '), 'b' => number_format((int) $run['output_tokens'], 0, ',', ' ')]) ?>
                · <?= te('koszt około {x} USD', ['x' => number_format((float) $run['cost_usd'], 2, ',', ' ')]) ?>
            </div>
        </div>
        <div class="card-body">
            <div class="mb-3 p-3 rounded" style="background: rgba(0,0,0,.03); line-height: 1.55"><?= ai_summary_html((string) ($result['summary'] ?? ''), $map) ?></div>
            <?php if (empty($run['detail'])): ?>
                <?php $urgency = ['today' => ['danger', t('dziś')], 'this_week' => ['warning', t('w tym tygodniu')], 'this_month' => ['info', t('w tym miesiącu')]]; ?>
                <h5 class="mb-3"><i class="fas fa-flag mr-1"></i><?= te('Rady priorytetowe') ?></h5>
                <?php if (empty($result['priorities'])): ?><p class="text-muted"><?= te('Brak ustaleń.') ?></p><?php endif; ?>
                <?php foreach ($result['priorities'] ?? [] as $n => $pr): ?>
                    <?php [$uClass, $uLabel] = $urgency[$pr['urgency'] ?? ''] ?? ['secondary', (string) ($pr['urgency'] ?? '')]; ?>
                    <div class="card card-outline card-<?= e($uClass) ?> mb-3">
                        <div class="card-header py-2">
                            <h3 class="card-title"><span class="badge badge-dark mr-2"><?= $n + 1 ?></span><strong><?= e(ai_unmask((string) ($pr['title'] ?? ''), $map)) ?></strong></h3>
                            <div class="card-tools"><span class="badge badge-<?= e($uClass) ?>"><?= e($uLabel) ?></span>
                                <span class="badge <?= ($pr['basis'] ?? '') === 'fact' ? 'badge-success' : 'badge-secondary' ?>" title="<?= ($pr['basis'] ?? '') === 'fact' ? te('wynika wprost z danych portalu') : te('wniosek modelu – sprawdź przed działaniem') ?>"><?= ($pr['basis'] ?? '') === 'fact' ? te('fakt z danych') : te('przypuszczenie') ?></span></div>
                        </div>
                        <div class="card-body py-2">
                            <div class="row">
                                <div class="col-lg-6 mb-2"><div class="small text-uppercase text-muted font-weight-bold mb-1"><i class="fas fa-tools mr-1"></i><?= te('Co zrobić') ?></div><?= $tx($pr['action'] ?? '') ?></div>
                                <div class="col-lg-6 mb-2"><div class="small text-uppercase text-danger font-weight-bold mb-1"><i class="fas fa-exclamation-triangle mr-1"></i><?= te('Skutek, jeśli tego nie zrobisz') ?></div><?= $tx($pr['consequence'] ?? '') ?>
                                    <div class="small text-uppercase text-muted font-weight-bold mt-2 mb-1"><i class="fas fa-skull-crossbones mr-1"></i><?= te('Zagrożenia') ?></div><?= $tx($pr['threats'] ?? '') ?></div>
                            </div>
                            <?php if (!empty($pr['threat_path'])): ?>
                                <div class="small text-uppercase text-muted font-weight-bold mb-1"><i class="fas fa-route mr-1"></i><?= te('Ścieżka zagrożenia') ?></div>
                                <div class="mb-2"><?= implode(' <i class="fas fa-long-arrow-alt-right text-danger mx-1"></i> ', array_map(fn ($r) => ai_ref_html((string) $r, $map), array_slice((array) $pr['threat_path'], 0, 12))) ?></div>
                            <?php endif; ?>
                            <div class="small"><?= $refs($pr['refs'] ?? []) ?></div>
                        </div>
                    </div>
                <?php endforeach; ?>
                <p class="small text-muted mb-0"><i class="fas fa-info-circle mr-1"></i><?= te('Pełny raport (plan krok po kroku, priorytety CVE, zadania, zasięg, schemat zależności, jakość danych): zaznacz „Raport szczegółowy” i kliknij „Odśwież sugestie”.') ?></p>
            <?php else: ?>
            <ul class="nav nav-tabs" role="tablist">
                <?php $first = true; foreach ($tabs as $key => [$label, $icon, $n]): ?>
                    <li class="nav-item"><a class="nav-link <?= $first ? 'active' : '' ?>" data-toggle="tab" href="#ai-tab-<?= $key ?>" role="tab"><i class="fas <?= $icon ?> mr-1"></i><?= e($label) ?> <span class="badge badge-light"><?= (int) $n ?></span></a></li>
                <?php $first = false; endforeach; ?>
            </ul>
            <div class="tab-content pt-3">
                <div class="tab-pane fade show active" id="ai-tab-summary" role="tabpanel">
                    <?php if (empty($result['findings'])): ?><p class="text-muted"><?= te('Brak ustaleń.') ?></p><?php endif; ?>
                    <?php foreach ($result['findings'] ?? [] as $f): ?>
                        <div class="border-left pl-3 mb-3" style="border-width: 3px !important">
                            <div><?= ai_severity_badge((string) $f['severity']) ?> <span class="badge badge-light border"><?= e(ai_category_label((string) $f['category'])) ?></span>
                                <span class="badge <?= ($f['basis'] ?? '') === 'fact' ? 'badge-success' : 'badge-secondary' ?>" title="<?= ($f['basis'] ?? '') === 'fact' ? te('wynika wprost z danych portalu') : te('wniosek modelu – sprawdź przed działaniem') ?>"><?= ($f['basis'] ?? '') === 'fact' ? te('fakt z danych') : te('przypuszczenie') ?></span>
                                <strong class="ml-1"><?= e(ai_unmask((string) $f['title'], $map)) ?></strong></div>
                            <div class="mt-1"><?= $tx($f['detail'] ?? '') ?></div>
                            <div class="small"><?= $refs($f['refs'] ?? []) ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>
                <div class="tab-pane fade" id="ai-tab-plan" role="tabpanel">
                    <table class="table table-sm">
                        <thead><tr><th>#</th><th><?= te('Krok') ?></th><th><?= te('Po kroku') ?></th><th><?= te('Nakład') ?></th><th><?= te('Gdy pominąć') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($result['plan'] ?? [] as $step): ?>
                            <tr>
                                <td><?= (int) $step['step'] ?></td>
                                <td><strong><?= e(ai_unmask((string) $step['title'], $map)) ?></strong><div><?= $tx($step['detail'] ?? '') ?></div><div class="small"><?= $refs($step['refs'] ?? []) ?></div></td>
                                <td><?= e(implode(', ', array_map('intval', $step['wait_for'] ?? []))) ?: '–' ?></td>
                                <td><?= e(['small' => t('mały'), 'medium' => t('średni'), 'large' => t('duży')][$step['effort'] ?? ''] ?? '') ?></td>
                                <td class="small"><?= $tx($step['risk_if_skipped'] ?? '') ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <div class="tab-pane fade" id="ai-tab-cve" role="tabpanel">
                    <table class="table table-sm">
                        <thead><tr><th>CVE</th><th><?= te('Kiedy') ?></th><th><?= te('Dlaczego') ?></th><th><?= te('Obejście, gdy łatka musi poczekać') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($result['cve_priorities'] ?? [] as $c): ?>
                            <tr>
                                <td><?= ai_ref_html((string) $c['cve']) ?><div class="small"><?= $refs($c['refs'] ?? []) ?></div></td>
                                <td><?= ai_priority_badge((string) $c['priority']) ?></td>
                                <td><?= $tx($c['reason'] ?? '') ?></td>
                                <td class="small"><?= $tx($c['compensating_control'] ?? '') ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <div class="tab-pane fade" id="ai-tab-changes" role="tabpanel">
                    <?php if (empty($result['change_risks'])): ?><p class="text-muted"><?= te('Brak uwag do planowanych prac.') ?></p><?php endif; ?>
                    <?php foreach ($result['change_risks'] ?? [] as $c): ?>
                        <div class="mb-3"><?= ai_severity_badge((string) $c['risk']) ?> <?= $refs($c['refs'] ?? []) ?><div class="mt-1"><?= $tx($c['advice'] ?? '') ?></div></div>
                    <?php endforeach; ?>
                </div>
                <div class="tab-pane fade" id="ai-tab-paths" role="tabpanel">
                    <h6><?= te('Zasięg skutków incydentów') ?></h6>
                    <?php if (empty($result['blast_radius'])): ?><p class="text-muted small"><?= te('Brak.') ?></p><?php endif; ?>
                    <?php foreach ($result['blast_radius'] ?? [] as $b): ?>
                        <div class="mb-2"><?= ai_ref_html((string) $b['incident'], $map) ?> → <?= $refs($b['affected'] ?? []) ?><div><?= $tx($b['note'] ?? '') ?></div></div>
                    <?php endforeach; ?>
                    <h6 class="mt-3"><?= te('Możliwe ścieżki ataku') ?></h6>
                    <?php if (empty($result['attack_paths'])): ?><p class="text-muted small"><?= te('Brak.') ?></p><?php endif; ?>
                    <?php foreach ($result['attack_paths'] ?? [] as $p): ?>
                        <div class="mb-3"><strong><?= e(ai_unmask((string) $p['title'], $map)) ?></strong>
                            <div><?= implode(' <i class="fas fa-long-arrow-alt-right text-muted"></i> ', array_map(fn ($r) => ai_ref_html((string) $r, $map), $p['path'] ?? [])) ?></div>
                            <div class="small text-muted"><?= te('Słabe wykrywanie:') ?> <?= $tx($p['weak_detection'] ?? '') ?></div></div>
                    <?php endforeach; ?>
                </div>
                <div class="tab-pane fade" id="ai-tab-graph" role="tabpanel">
                    <?= ai_render_graph($result['dependency_graph'] ?? [], $map) ?>
                </div>
                <div class="tab-pane fade" id="ai-tab-data" role="tabpanel">
                    <h6><?= te('Luki w danych') ?></h6>
                    <?php foreach ($result['data_gaps'] ?? [] as $g): ?>
                        <div class="mb-2"><strong><?= e(ai_unmask((string) $g['title'], $map)) ?></strong><div><?= $tx($g['detail'] ?? '') ?></div><div class="small"><?= $refs($g['refs'] ?? []) ?></div></div>
                    <?php endforeach; ?>
                    <h6 class="mt-3"><?= te('Powtarzalny szum') ?></h6>
                    <?php foreach ($result['noise'] ?? [] as $n): ?>
                        <div class="mb-2"><strong><?= e(ai_unmask((string) $n['title'], $map)) ?></strong><div><?= $tx($n['detail'] ?? '') ?></div>
                            <div class="small text-muted"><?= te('Prawdopodobna przyczyna:') ?> <?= $tx($n['likely_cause'] ?? '') ?></div><div class="small"><?= $refs($n['refs'] ?? []) ?></div></div>
                    <?php endforeach; ?>
                </div>
            </div>
            <?php endif; ?>
        </div>
    </div>

    <div class="card" id="ai-chat">
        <div class="card-header"><h3 class="card-title"><i class="fas fa-comments mr-2"></i><?= te('Rozmowa o tej analizie') ?></h3>
            <div class="card-tools small text-muted"><?= te('AI widzi te same dane co przy analizie i swoje wnioski; rozmowa jest widoczna tylko dla Ciebie.') ?></div></div>
        <div class="card-body">
            <?php $lastUser = null; foreach ($messages as $i => $m) { if ($m['role'] === 'user') { $lastUser = $i; } } ?>
            <?php foreach ($messages as $i => $m): ?>
                <?php if ($m['role'] === 'user'): ?>
                    <div class="d-flex justify-content-end mb-2"<?= $i === $lastUser ? ' id="ai-last" style="scroll-margin-top: 70px"' : '' ?>><div class="p-2 rounded bg-light border" style="max-width: 80%; white-space: pre-wrap"><?= e((string) $m['content']) ?></div></div>
                <?php elseif ($m['status'] === 'pending'): ?>
                    <div class="mb-2 text-muted"><i class="fas fa-spinner fa-spin mr-1"></i><?= te('AI pisze odpowiedź…') ?></div>
                <?php elseif ($m['status'] === 'error'): ?>
                    <div class="mb-2 text-danger small"><i class="fas fa-exclamation-triangle mr-1"></i><?= e(td((string) $m['error'])) ?></div>
                <?php else: ?>
                    <div class="mb-3 p-2 rounded" style="max-width: 90%; background: rgba(0,123,255,.05)"><i class="fas fa-robot text-primary mr-1"></i><?= $tx((string) $m['content']) ?>
                        <div class="small text-muted text-right"><?= te('koszt około {x} USD', ['x' => number_format((float) $m['cost_usd'], 3, ',', ' ')]) ?></div></div>
                <?php endif; ?>
            <?php endforeach; ?>
            <?php if (!$messages && !empty($result['questions'])): ?>
                <p class="small text-muted mb-1"><?= te('Możesz zapytać na przykład:') ?></p>
                <div class="mb-2">
                    <?php foreach ($result['questions'] as $q): ?>
                        <button type="button" class="btn btn-xs btn-outline-secondary mb-1 js-ai-question"><?= e(ai_unmask((string) $q, $map)) ?></button>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
            <form method="post" class="mt-2">
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <input type="hidden" name="action" value="ask">
                <input type="hidden" name="run_id" value="<?= (int) $run['id'] ?>">
                <textarea name="question" id="ai-question" class="form-control" rows="3" maxlength="8000" placeholder="<?= te('Zapytaj o rekomendacje, poproś o szczegóły albo dopisz, czego AI nie wie (np. „ten router jest za firewallem”)…') ?>" <?= $chatPending ? 'disabled' : '' ?> required></textarea>
                <div class="d-flex mt-2"><span class="small text-muted mr-auto"><?= te('Nie wpisuj haseł ani kluczy – treść trafia do zewnętrznego API.') ?></span>
                    <button type="submit" class="btn btn-primary btn-sm" <?= $chatPending ? 'disabled' : '' ?>><i class="fas fa-paper-plane mr-1"></i><?= te('Wyślij') ?></button></div>
            </form>
        </div>
    </div>
<?php elseif (!$pending && ai_configured()): ?>
    <div class="callout callout-info"><?= te('Brak analizy. Kliknij „Odśwież sugestie”, żeby AI przejrzało incydenty, alarmy, stan urządzeń, podatności, zmiany i zaplanowane zadania.') ?></div>
<?php endif; ?>

<script>
(function () {
    // Schemat w ukrytej zakładce rysuje się dopiero po jej pokazaniu (diagram.js czeka na sysmon:tab-shown).
    document.addEventListener('DOMContentLoaded', function () {
        if (!window.jQuery) { return; }
        jQuery('a[href="#ai-tab-graph"]').on('shown.bs.tab', function () {
            jQuery(document).trigger('sysmon:tab-shown', [jQuery('#ai-tab-graph')]);
        });
    });
    function bindQuestions(root) {
        root.querySelectorAll('.js-ai-question').forEach(function (b) {
            b.addEventListener('click', function () { var q = document.getElementById('ai-question'); if (q) { q.value = b.textContent.trim(); q.focus(); } });
        });
    }
    bindQuestions(document);
    var waitAnalysis = <?= $pending ? 'true' : 'false' ?>, waitChat = <?= $chatPending ? 'true' : 'false' ?>;
    if (!waitAnalysis && !waitChat) { return; }
    var url = 'index.php?page=ai&state=1<?= $run ? '&run=' . (int) $run['id'] : '' ?>';
    var busy = false;
    var timer = setInterval(function () {
        if (busy) { return; }
        fetch(url, {credentials: 'same-origin'}).then(function (r) { return r.json(); }).then(function (s) {
            // Odpowiedź w rozmowie: podmieniamy tylko kartę rozmowy, bez przeładowania - strona nie skacze na górę.
            if (waitChat && !s.chat && !waitAnalysis) {
                busy = true;
                return fetch(window.location.href.split('#')[0], {credentials: 'same-origin'}).then(function (r) { return r.text(); }).then(function (html) {
                    var fresh = new DOMParser().parseFromString(html, 'text/html').getElementById('ai-chat');
                    var old = document.getElementById('ai-chat');
                    if (!fresh || !old) { window.location.reload(); return; }
                    old.replaceWith(fresh);
                    bindQuestions(fresh);
                    clearInterval(timer);
                    var last = document.getElementById('ai-last');
                    if (last) { last.scrollIntoView({behavior: 'smooth', block: 'start'}); }
                    var q = document.getElementById('ai-question');
                    if (q) { q.focus({preventScroll: true}); }
                });
            }
            if ((waitAnalysis && !s.analysis) || (waitChat && !s.chat)) {
                var target = 'index.php?page=ai<?= $run && !$pending ? '&run=' . (int) $run['id'] : '' ?>';
                if (window.location.href.split('#')[0].slice(-target.length) === target) {
                    window.location.reload();
                } else {
                    window.location.href = target + (waitChat ? '#ai-chat' : '');
                }
            }
        }).catch(function () {});
    }, 4000);
})();
</script>
<?php
render_layout(t('Asystent AI'), (string) ob_get_clean(), 'ai');
