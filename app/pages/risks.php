<?php

/** Rejestr ryzyk: macierz 5×5 (przed i po działaniach), zaległe przeglądy i propozycje ryzyk z danych systemu. */

if (!user_type_visible('risks')) {
    render_forbidden(t('Rejestr ryzyk'), t('rejestru ryzyk'), 'risks_matrix');
    return;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    page_action('index.php?page=risks#proposals', function (string $action): array {
        if (!user_can_create('risks')) {
            throw new RuntimeException(t('Brak uprawnień.'));
        }
        $key = (string) ($_POST['key'] ?? '');
        if ($action === 'add') {
            $id = risk_from_proposal($key);
            return [t('Dodano do rejestru. Uzupełnij właściciela, decyzję i plan postępowania.'), entity_url('risks', $id)];
        }
        if ($action === 'add_all') {
            $count = 0;
            foreach (array_keys(risk_proposals()) as $proposalKey) {
                risk_from_proposal($proposalKey);
                $count++;
            }
            return [tf('Dodano do rejestru: {n}.', ['n' => $count]), 'index.php?page=entity&type=risks'];
        }
        if ($action === 'dismiss') {
            risk_dismiss($key, (string) ($_POST['note'] ?? ''));
            return [t('Zapisano: propozycja nie dotyczy.')];
        }
        throw new RuntimeException(t('Nieznana akcja.'));
    });
}

$risks = risks_visible("status <> 'closed'");
$proposals = risk_proposals();
$due = risks_review_due();
$noDecision = array_filter($risks, fn ($r) => $r['decision'] === null);
$canAdd = user_can_create('risks');
ob_start();
?>
<?= flash_render() ?>
<div class="row">
    <div class="col-md-3 col-6"><div class="small-box bg-light border"><div class="inner"><h3><?= count($risks) ?></h3><p><?= te('Otwarte ryzyka') ?></p></div><a class="small-box-footer text-dark" href="index.php?page=entity&amp;type=risks"><?= te('rejestr') ?> <i class="fas fa-arrow-circle-right"></i></a></div></div>
    <div class="col-md-3 col-6"><div class="small-box <?= count(array_filter($risks, fn ($r) => risk_level($r['probability'] * $r['impact']) === 'critical')) ? 'bg-danger' : 'bg-light border' ?>"><div class="inner"><h3><?= count(array_filter($risks, fn ($r) => risk_level($r['probability'] * $r['impact']) === 'critical')) ?></h3><p><?= te('Krytyczne (15–25)') ?></p></div></div></div>
    <div class="col-md-3 col-6"><div class="small-box <?= $noDecision ? 'bg-warning' : 'bg-light border' ?>"><div class="inner"><h3><?= count($noDecision) ?></h3><p><?= te('Bez decyzji') ?></p></div></div></div>
    <div class="col-md-3 col-6"><div class="small-box <?= $due ? 'bg-danger' : 'bg-light border' ?>"><div class="inner"><h3><?= count($due) ?></h3><p><?= te('Zaległe przeglądy') ?></p></div></div></div>
</div>
<div class="card">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-th mr-1"></i><?= te('Macierz ryzyka 5×5') ?></h3>
        <div class="card-tools"><div class="btn-group btn-group-sm" role="group">
            <button type="button" class="btn btn-default active js-matrix" data-show="inherent"><?= te('Przed działaniami') ?></button>
            <button type="button" class="btn btn-default js-matrix" data-show="residual"><?= te('Po działaniach (ryzyko rezydualne)') ?></button>
        </div></div></div>
    <div class="card-body">
        <div id="matrix-inherent"><?= render_risk_matrix($risks) ?></div>
        <div id="matrix-residual" class="d-none"><?= render_risk_matrix($risks, true) ?></div>
        <p class="small text-muted mb-0"><?= te('Wynik = prawdopodobieństwo × skutek: 1–4 niskie, 5–9 średnie, 10–14 wysokie, 15–25 krytyczne. Zamknięte ryzyka nie są pokazywane.') ?></p>
    </div>
</div>
<?php if ($due): ?>
<div class="card card-outline card-danger"><div class="card-header"><h3 class="card-title"><?= te('Zaległe przeglądy ryzyk') ?></h3></div>
    <div class="card-body p-0"><table class="table table-sm mb-0"><tbody>
    <?php foreach ($due as $risk): ?><tr><td><?= entity_link('risks', (int) $risk['id'], (string) $risk['title']) ?></td><td><?= risk_score_badge((int) $risk['probability'], (int) $risk['impact']) ?></td><td><?= e(risk_user_name($risk['owner_user_id'] !== null ? (int) $risk['owner_user_id'] : null)) ?></td><td class="text-danger"><?= e((string) $risk['review_date']) ?></td></tr><?php endforeach; ?>
    </tbody></table></div></div>
<?php endif; ?>
<div class="card" id="proposals">
    <div class="card-header"><h3 class="card-title"><i class="fas fa-lightbulb text-warning mr-1"></i><?= te('Propozycje ryzyk z danych systemu') ?> <span class="badge badge-light border"><?= count($proposals) ?></span></h3>
        <?php if ($proposals && $canAdd): ?><div class="card-tools"><form method="post" action="index.php?page=risks" class="d-inline"><input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="add_all"><button class="btn btn-sm btn-outline-primary" onclick="return confirm(this.getAttribute('data-q'))" data-q="<?= te('Dodać wszystkie propozycje do rejestru?') ?>"><i class="fas fa-plus mr-1"></i><?= te('Dodaj wszystkie') ?></button></form></div><?php endif; ?></div>
    <div class="card-body p-0">
        <p class="small text-muted px-3 pt-2 mb-2"><?= te('System sprawdza podatności (CVE), koniec wsparcia systemów, niebezpieczne ustawienia sieci, kończące się licencje i umowy, usługi bez RTO / RPO lub właściciela oraz konta bez 2FA. Dodaj propozycję do rejestru albo zapisz, dlaczego nie dotyczy – oba wybory zostają jako dowód.') ?></p>
        <?php if (!$proposals): ?><p class="text-muted px-3 pb-3 mb-0"><?= te('Brak nowych propozycji.') ?></p><?php else: ?>
        <table class="table table-sm mb-0"><thead><tr><th><?= te('Ryzyko') ?></th><th><?= te('Ocena') ?></th><th><?= te('Podstawa') ?></th><th></th></tr></thead><tbody>
        <?php foreach ($proposals as $key => $p): ?>
            <tr>
                <td class="text-wrap"><strong><?= e($p['title']) ?></strong><br><small class="text-muted"><?= e($p['threat']) ?></small></td>
                <td><?= risk_score_badge($p['probability'], $p['impact']) ?></td>
                <td class="small text-wrap"><?= e($p['basis']) ?></td>
                <td class="text-nowrap"><?php if ($canAdd): ?>
                    <form method="post" action="index.php?page=risks" class="d-inline"><input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="add"><input type="hidden" name="key" value="<?= e($key) ?>"><button class="btn btn-xs btn-primary"><i class="fas fa-plus mr-1"></i><?= te('Do rejestru') ?></button></form>
                    <form method="post" action="index.php?page=risks" class="d-inline js-dismiss"><input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="dismiss"><input type="hidden" name="key" value="<?= e($key) ?>"><input type="hidden" name="note" value=""><button class="btn btn-xs btn-default" data-q="<?= te('Dlaczego to nie dotyczy? (zostaje jako dowód)') ?>"><?= te('Nie dotyczy') ?></button></form>
                <?php endif; ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody></table>
        <?php endif; ?>
    </div>
</div>
<script>
(function () {
    document.querySelectorAll('.js-matrix').forEach(function (button) {
        button.addEventListener('click', function () {
            document.querySelectorAll('.js-matrix').forEach(function (b) { b.classList.toggle('active', b === button); });
            document.getElementById('matrix-inherent').classList.toggle('d-none', button.getAttribute('data-show') !== 'inherent');
            document.getElementById('matrix-residual').classList.toggle('d-none', button.getAttribute('data-show') !== 'residual');
        });
    });
    document.querySelectorAll('.js-dismiss').forEach(function (form) {
        form.addEventListener('submit', function (e) {
            var note = window.prompt(form.querySelector('button').getAttribute('data-q'), '');
            if (!note || !note.trim()) { e.preventDefault(); return; }
            form.querySelector('input[name=note]').value = note.trim();
        });
    });
})();
</script>
<?php
render_layout(t('Rejestr ryzyk – macierz i propozycje'), (string) ob_get_clean(), 'risks_matrix');
