<?php

/**
 * Podatności (CVE) - widoki: znaczek na listach, okno ze szczegółami (co to za podatność, jakie zagrożenie,
 * jak ją usunąć), zakładka "Podatności" na stronie wersji. Silnik: cve.php.
 */

function cve_level_meta(): array
{
    return [
        'alert' => [t('Alert'), 'danger', 'fas fa-exclamation-circle', t('Potwierdzona podatność o wysokiej lub krytycznej ważności albo aktywnie wykorzystywana w atakach')],
        'warning' => ['Warning', 'warning', 'fas fa-exclamation-triangle', t('Podatności o mniejszej ważności albo wymagające weryfikacji (np. zależne od modelu lub poziomu poprawek)')],
        'ok' => ['OK', 'success', 'fas fa-check-circle', t('Sprawdzono – brak znanych podatności dla tej wersji i brak zaległych poprawek bezpieczeństwa w pakietach')],
        'pending' => [t('czeka na bazę'), 'secondary', 'fas fa-hourglass-half', t('Baza podatności dla tego produktu albo dystrybucji nie została jeszcze pobrana')],
        'none' => [t('nie sprawdzono'), 'light', 'fas fa-minus', t('Brak danych do sprawdzenia')],
    ];
}

function cve_severity_meta(?string $severity): array
{
    return [
        'CRITICAL' => [t('krytyczna'), 'danger'],
        'HIGH' => [t('wysoka'), 'danger'],
        'MEDIUM' => [t('średnia'), 'warning'],
        'LOW' => [t('niska'), 'info'],
    ][(string) $severity] ?? [t('nieokreślona'), 'secondary'];
}

function cve_review_states(): array
{
    return [
        'in_progress' => t('W trakcie naprawy'),
        'fixed' => t('Naprawione ręcznie'),
        'not_affected' => t('Nie dotyczy tego urządzenia'),
        'mitigated' => t('Zabezpieczone inaczej'),
        'accepted' => t('Ryzyko zaakceptowane'),
    ];
}

/** Tekst statusu do filtrowania i eksportu list: "Alert (3)", "Warning (5)", "OK", "nie sprawdzono". */
function cve_badge_text(array $report): string
{
    $meta = cve_level_meta()[$report['level']];
    $count = $report['level'] === 'alert' ? $report['alerts'] : ($report['level'] === 'warning' ? $report['warnings'] : 0);
    return $meta[0] . ($count > 0 ? ' (' . $count . ')' : '');
}

/** Jedno zdanie o końcu wsparcia systemu: "System CentOS 7 nie dostaje poprawek bezpieczeństwa od 2024-06-30". */
function cve_eol_text(array $eol): string
{
    return $eol['state'] === 'ended'
        ? t('System {label} nie dostaje poprawek bezpieczeństwa od {date} (koniec wsparcia producenta)', ['label' => $eol['label'], 'date' => $eol['date']])
        : t('Wsparcie systemu {label} kończy się', ['label' => $eol['label']]) . ' ' . $eol['date'];
}

/** Znaczek w kolumnie "CVE": kliknięcie otwiera szczegóły. */
function render_cve_badge(string $type, int $id, ?array $report): string
{
    if ($report === null) {
        return '';
    }
    [$label, $class, $icon, $hint] = cve_level_meta()[$report['level']];
    $count = $report['level'] === 'alert' ? $report['alerts'] : ($report['level'] === 'warning' ? $report['warnings'] : 0);
    $title = $hint;
    if ($report['level'] === 'alert' && $report['warnings'] > 0) {
        $title .= '. ' . t('Dodatkowo do weryfikacji / mniej groźnych') . ': ' . $report['warnings'];
    }
    if ($report['level'] === 'none' && $report['skipped']) {
        $title = implode('; ', array_map(fn ($item) => td($item[0]) . ' – ' . td($item[1]), $report['skipped']));
    }
    // System bez wsparcia producenta: osobna informacja w podpowiedzi i mały znak przy statusie.
    $eol = $report['eol'] ?? null;
    $eolMark = '';
    if ($eol && !$eol['review']) {
        $eolText = cve_eol_text($eol);
        $onlyEol = $eol['state'] === 'ended' && $report['alerts'] === 0 && $report['warnings'] === 1;
        $title = $onlyEol || $report['level'] === 'none' ? $eolText : $title . '. ' . $eolText;
        if ($eol['state'] === 'ended') {
            $eolMark = '<i class="fas fa-hourglass-end ml-1"></i>';
        }
    }
    if ($report['reviewed'] > 0) {
        $title .= '. ' . t('Rozpatrzone przez człowieka') . ': ' . $report['reviewed'];
    }
    $url = 'index.php?page=cve&entity=' . urlencode($type . ':' . $id);
    return '<a class="badge badge-' . e($class) . ' cve-badge js-cve-open' . ($report['level'] === 'none' ? ' border text-muted' : '') . '" href="' . e($url) . '" title="' . e($title) . '">'
        . '<i class="' . e($icon) . ' mr-1"></i>' . e($label) . ($count > 0 ? ' · ' . (int) $count : '') . $eolMark . '</a>';
}

/** Wektor CVSS po polsku: skąd można zaatakować, co trzeba mieć i co grozi. Zwraca listę zdań. */
function cve_vector_text(string $vector): array
{
    $parts = [];
    foreach (explode('/', $vector) as $chunk) {
        if (str_contains($chunk, ':')) {
            [$key, $value] = explode(':', $chunk, 2);
            $parts[$key] = $value;
        }
    }
    if (!$parts) {
        return [];
    }
    $out = [];
    $out[] = ['N' => t('Atak możliwy zdalnie, przez sieć.'), 'A' => t('Atak z sąsiedniej sieci (ten sam segment albo zasięg radiowy).'), 'L' => t('Atak lokalny – napastnik musi mieć już dostęp do systemu.'), 'P' => t('Atak wymaga fizycznego dostępu do urządzenia.')][$parts['AV'] ?? ''] ?? null;
    $out[] = ['L' => t('Łatwy do przeprowadzenia – nie wymaga szczególnych warunków.'), 'M' => t('Wymaga pewnych sprzyjających warunków.'), 'H' => t('Trudny – wymaga szczególnych warunków albo wiedzy o celu.')][$parts['AC'] ?? ''] ?? null;
    if (isset($parts['PR'])) {
        $out[] = ['N' => t('Nie wymaga logowania.'), 'L' => t('Wymaga zwykłego konta.'), 'H' => t('Wymaga konta z uprawnieniami administratora.')][$parts['PR']] ?? null;
    } elseif (isset($parts['Au'])) {
        $out[] = ['N' => t('Nie wymaga logowania.'), 'S' => t('Wymaga zalogowania.'), 'M' => t('Wymaga kilkukrotnego uwierzytelnienia.')][$parts['Au']] ?? null;
    }
    if (isset($parts['UI'])) {
        $out[] = ['N' => t('Bez udziału użytkownika.'), 'R' => t('Wymaga działania użytkownika (np. kliknięcia odsyłacza).'), 'P' => t('Wymaga biernego udziału użytkownika.'), 'A' => t('Wymaga świadomego działania użytkownika.')][$parts['UI']] ?? null;
    }
    // Skutki: wersja 3 (C/I/A), wersja 4 (VC/VI/VA), wersja 2 (C/I/A z wartościami N/P/C).
    $impact = [];
    $levels = ['H' => t('wysoki'), 'C' => t('pełny'), 'L' => t('ograniczony'), 'P' => t('częściowy')];
    foreach ([['C', 'VC', t('poufność (odczyt danych)')], ['I', 'VI', t('integralność (zmiana danych lub konfiguracji)')], ['A', 'VA', t('dostępność (zatrzymanie usługi)')]] as [$v3, $v4, $label]) {
        $value = $parts[$v3] ?? ($parts[$v4] ?? 'N');
        if (isset($levels[$value])) {
            $impact[] = $label . ' – ' . t('wpływ') . ' ' . $levels[$value];
        }
    }
    $out[] = $impact ? t('Skutki') . ': ' . implode('; ', $impact) . '.' : t('Bez bezpośredniego wpływu na poufność, integralność i dostępność.');
    return array_values(array_filter($out));
}

/** Rodzaj błędu (CWE) po polsku - najczęstsze; reszta pokazywana samym numerem. */
function cve_cwe_text(string $cwe): string
{
    $names = [
        'CWE-20' => t('niewłaściwa walidacja danych wejściowych'), 'CWE-22' => t('wyjście poza dozwolony katalog (path traversal)'), 'CWE-77' => t('wstrzyknięcie polecenia'), 'CWE-78' => t('wstrzyknięcie polecenia systemowego'),
        'CWE-79' => 'cross-site scripting (XSS)', 'CWE-88' => t('wstrzyknięcie argumentów polecenia'), 'CWE-89' => t('wstrzyknięcie SQL'), 'CWE-94' => t('wstrzyknięcie kodu'), 'CWE-119' => t('błąd obsługi pamięci (przepełnienie bufora)'), 'CWE-120' => t('przepełnienie bufora'),
        'CWE-121' => t('przepełnienie bufora na stosie'), 'CWE-122' => t('przepełnienie bufora na stercie'), 'CWE-125' => t('odczyt poza buforem'), 'CWE-190' => t('przepełnienie liczby całkowitej'), 'CWE-200' => t('ujawnienie informacji'),
        'CWE-269' => t('niewłaściwe zarządzanie uprawnieniami'), 'CWE-284' => t('niewłaściwa kontrola dostępu'), 'CWE-287' => t('niewłaściwe uwierzytelnianie'), 'CWE-295' => t('niewłaściwa weryfikacja certyfikatu'), 'CWE-306' => t('brak uwierzytelnienia dla ważnej funkcji'),
        'CWE-312' => t('przechowywanie danych wrażliwych jawnym tekstem'), 'CWE-319' => t('przesyłanie danych wrażliwych jawnym tekstem'), 'CWE-326' => t('zbyt słabe szyfrowanie'), 'CWE-327' => t('użycie złamanego algorytmu kryptograficznego'), 'CWE-352' => 'cross-site request forgery (CSRF)',
        'CWE-362' => t('wyścig (race condition)'), 'CWE-400' => t('niekontrolowane zużycie zasobów (odmowa usługi)'), 'CWE-401' => t('wyciek pamięci'), 'CWE-416' => t('użycie pamięci po zwolnieniu (use after free)'), 'CWE-434' => t('przesłanie niebezpiecznego pliku'),
        'CWE-476' => t('odwołanie do pustego wskaźnika'), 'CWE-502' => t('niebezpieczna deserializacja'), 'CWE-522' => t('niewystarczająco chronione dane logowania'), 'CWE-601' => t('otwarte przekierowanie'), 'CWE-611' => t('przetwarzanie zewnętrznych encji XML (XXE)'),
        'CWE-665' => t('niewłaściwa inicjalizacja'), 'CWE-668' => t('udostępnienie zasobu niewłaściwej strefie'), 'CWE-732' => t('niewłaściwe uprawnienia zasobu'), 'CWE-770' => t('przydział zasobów bez limitu'), 'CWE-787' => t('zapis poza buforem'),
        'CWE-798' => t('dane logowania zapisane na stałe w kodzie'), 'CWE-835' => t('pętla nieskończona'), 'CWE-862' => t('brak sprawdzenia uprawnień'), 'CWE-863' => t('niewłaściwe sprawdzenie uprawnień'), 'CWE-918' => 'server-side request forgery (SSRF)',
    ];
    return isset($names[$cwe]) ? $cwe . ' – ' . $names[$cwe] : $cwe;
}

function cve_reference_label(array $tags): string
{
    $labels = ['Vendor Advisory' => t('biuletyn producenta'), 'Patch' => t('poprawka'), 'Mitigation' => t('obejście / ograniczenie ryzyka'), 'Release Notes' => t('opis wydania'), 'Third Party Advisory' => t('opis zewnętrzny')];
    return implode(', ', array_map(fn ($tag) => $labels[$tag] ?? $tag, $tags));
}

/** Rekordy podatności o podanych identyfikatorach: [cve_id => wiersz]. */
function cve_records(array $ids): array
{
    $ids = array_values(array_unique(array_filter($ids, fn ($id) => preg_match('/^CVE-[\dA-Za-z-]+$/', (string) $id))));
    if (!$ids) {
        return [];
    }
    $pdo = db();
    $out = [];
    foreach (array_chunk($ids, 400) as $chunk) {
        $stmt = $pdo->query('SELECT * FROM cve_records WHERE cve_id IN (' . implode(',', array_map([$pdo, 'quote'], $chunk)) . ')');
        foreach ($stmt as $row) {
            $out[$row['cve_id']] = $row;
        }
    }
    // Podatności znane tylko z bazy dystrybucji nie mają rekordu NVD: opis bierzemy z Debian Security Trackera, wpis KEV z listy CISA.
    foreach (cve_distro_texts($ids) as $id => [$text, $source]) {
        if (empty($out[$id]['description'])) {
            $out[$id] = ($out[$id] ?? []) + ['cve_id' => $id];
            $out[$id]['description'] = $text;
            $out[$id]['text_source'] = $source;
        }
    }
    foreach (cve_kev_entries($ids) as $id => $kev) {
        if (empty($out[$id]['kev_added'])) {
            $out[$id] = ($out[$id] ?? []) + ['cve_id' => $id];
            $out[$id]['kev_added'] = $kev['added'];
            $out[$id]['kev_name'] = $kev['name'];
            $out[$id]['kev_action'] = $kev['action'];
        }
    }
    return $out;
}

/**
 * Szczegóły dla jednego urządzenia: każdy sprawdzany składnik i jego podatności -
 * co to jest, jakie zagrożenie, jak usunąć, oraz decyzja człowieka (nie dotyczy / zabezpieczone / zaakceptowane).
 */
function render_cve_report(string $type, int $id, string $name, array $report, bool $canEdit): string
{
    [$label, $class, $icon, $hint] = cve_level_meta()[$report['level']];
    $ids = [];
    foreach ($report['components'] as $component) {
        foreach ($component['hits'] as $hit) {
            $ids[] = $hit['cve_id'];
        }
    }
    $records = cve_records($ids);
    $states = cve_review_states();
    $entity = $type . ':' . $id;
    $rank = ['alert' => 0, 'warning' => 1];
    $eol = $report['eol'] ?? null;

    ob_start();
    ?>
    <div class="cve-report">
        <div class="d-flex flex-wrap align-items-center mb-3">
            <span class="badge badge-<?= e($class) ?> cve-level mr-2"><i class="<?= e($icon) ?> mr-1"></i><?= e($label) ?></span>
            <strong class="mr-2"><?= e($name) ?></strong>
            <span class="text-muted"><?= e($hint) ?>.</span>
        </div>
        <?php if ($report['alerts'] + $report['warnings'] + $report['reviewed'] > 0): ?>
            <p class="mb-3"><?= te('Groźne i potwierdzone:') ?> <strong><?= (int) $report['alerts'] ?></strong> · <?= te('mniej groźne albo do weryfikacji:') ?> <strong><?= (int) $report['warnings'] ?></strong><?= $report['reviewed'] ? ' · ' . tf(th('rozpatrzone: <strong>{n}</strong>'), ['n' => (int) $report['reviewed']]) : '' ?><?= $eol && $eol['state'] === 'ended' && !$eol['review'] ? ' <span class="text-muted">(' . te('w tym brak wsparcia systemu') . ')</span>' : '' ?></p>
        <?php endif; ?>

        <?php if ($eol): ?>
            <?php $eolReview = $eol['review']; $eolEnded = $eol['state'] === 'ended'; ?>
            <div class="cve-eol cve-eol-<?= $eolReview ? 'reviewed' : e($eol['state']) ?>">
                <p class="mb-1"><i class="fas fa-hourglass-<?= $eolEnded ? 'end' : 'half' ?> mr-1"></i><strong><?= $eolEnded ? te('System bez wsparcia producenta') : te('Wsparcie systemu wkrótce się kończy') ?>: <?= e($eol['label']) ?></strong>
                    <?php if ($eolEnded): ?>
                        – <?= te('producent przestał wydawać poprawki bezpieczeństwa') ?> <strong><?= e($eol['date']) ?></strong>.
                    <?php else: ?>
                        – <?= te('poprawki bezpieczeństwa będą wydawane do') ?> <strong><?= e($eol['date']) ?></strong> (<?= te('zostało') ?> <?= (int) max(0, ceil((strtotime($eol['date']) - time()) / 86400)) ?> <?= te('dni).') ?>

                    <?php endif; ?>
                    <?php if ($eolReview): ?><span class="badge badge-secondary font-weight-normal ml-1"><?= e($states[$eolReview['state']] ?? $eolReview['state']) ?></span><?php endif; ?>
                </p>
                <?php if ($eolEnded): ?>
                    <p class="mb-1"><?= th('<strong>Jakie jest zagrożenie:</strong> podatności odkryte po tej dacie nie są już w tym systemie naprawiane. Lista poniżej pokazuje tylko to, co da się porównać z bazami – brak pozycji nie oznacza, że system jest bezpieczny, a zaległości będzie z czasem przybywać.') ?></p>
                <?php endif; ?>
                <p class="mb-0"><strong><?= $eolEnded ? te('Jak to usunąć') : te('Co zaplanować') ?>:</strong> <?= e($eol['advice']) ?><?= $eol['extended'] ? ' ' . te('Płatne wsparcie przedłużone producenta jest dostępne do') . ' ' . e($eol['extended']) . '.' : '' ?></p>
                <?php if ($eolEnded): ?>
                    <?php if ($eolReview): ?>
                        <p class="small text-muted mt-2 mb-0"><?= te('Decyzja:') ?> <strong><?= e($states[$eolReview['state']] ?? $eolReview['state']) ?></strong><?= $eolReview['note'] ? ' – ' . e((string) $eolReview['note']) : '' ?> (<?= e((string) $eolReview['reviewed_by']) ?>, <?= e(substr((string) $eolReview['reviewed_at'], 0, 16)) ?>). <?= te('Brak wsparcia nie wpływa na status urządzenia.') ?></p>
                    <?php endif; ?>
                    <?php if ($canEdit): ?>
                        <form method="post" action="index.php?page=cve" class="form-inline cve-review mt-2">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                            <input type="hidden" name="action" value="review">
                            <input type="hidden" name="entity" value="<?= e($entity) ?>">
                            <input type="hidden" name="cve_id" value="EOL">
                            <label class="small text-muted mr-2"><?= te('Po sprawdzeniu:') ?></label>
                            <select class="form-control form-control-sm mr-2" name="state" aria-label="<?= te('Decyzja w sprawie końca wsparcia') ?>">
                                <option value=""><?= $eolReview ? te('cofnij decyzję (znów liczy się do statusu)') : '- ' . te('wybierz') . ' -' ?></option>
                                <?php foreach (['mitigated' => t('Zabezpieczone inaczej (np. płatne poprawki, odcięcie od sieci)'), 'accepted' => t('Ryzyko zaakceptowane')] as $key => $stateLabel): ?><option value="<?= e($key) ?>" <?= $eolReview && $eolReview['state'] === $key ? 'selected' : '' ?>><?= e($stateLabel) ?></option><?php endforeach; ?>
                            </select>
                            <input class="form-control form-control-sm mr-2 flex-fill" name="note" maxlength="255" placeholder="<?= te('uzasadnienie, np. termin migracji') ?>" value="<?= e((string) ($eolReview['note'] ?? '')) ?>" aria-label="<?= te('Uzasadnienie') ?>">
                            <button class="btn btn-sm btn-default"><?= te('Zapisz') ?></button>
                        </form>
                    <?php endif; ?>
                <?php endif; ?>
            </div>
        <?php endif; ?>

        <?php foreach ($report['components'] as $component): ?>
            <?php
            $hits = $component['hits'];
            usort($hits, fn ($a, $b) => [(int) (bool) $a['review'], $rank[$a['level']], -(float) $a['score']] <=> [(int) (bool) $b['review'], $rank[$b['level']], -(float) $b['score']]);
            ?>
            <?php
            $isPackages = $component['kind'] === 'packages';
            $total = count($hits);
            // Zaniedbany host potrafi mieć setki zaległych poprawek - okno pokazuje najgroźniejsze, reszta znika po aktualizacji systemu.
            $hits = $isPackages ? array_slice($hits, 0, 150) : $hits;
            // RHEL / CentOS: menedżer yum (od wydania 8 to nazwa zastępcza dnf); część poprawek bywa tylko w płatnym wsparciu ELS.
            $isRpm = $isPackages && !empty($component['rpm']);
            $rpmVendor = ($component['distro'] ?? '') === 'alma' ? 'AlmaLinux' : 'Red Hat';
            $rebuild = $isRpm ? (string) ($component['rebuild'] ?? '') : '';      // "CentOS 7", "Rocky Linux 9": przebudowany RHEL
            $rpmUpdate = $isRpm && (int) ($component['release'] ?? 0) >= 8 ? 'sudo dnf upgrade' : 'sudo yum update';
            $isCentos = $isRpm && !empty($component['centos']);
            $noOwnFix = $rebuild !== '';      // poprawki z płatnego ELS do takiej dystrybucji nie trafiają
            $elsCount = $isRpm ? count(array_filter($component['hits'], fn ($hit) => !empty($hit['els']) && !$hit['review'])) : 0;
            $fixable = $isRpm ? count(array_filter($component['hits'], fn ($hit) => empty($hit['els']) && !$hit['review'])) : 0;
            ?>
            <h6 class="cve-component"><i class="fas fa-<?= $component['kind'] === 'system' ? 'microchip' : ($isPackages ? 'box-open' : 'cube') ?> mr-1 text-muted"></i><?= e(td($component['label'])) ?>
                <?php if ($component['state'] === 'pending'): ?>
                    <span class="badge badge-secondary font-weight-normal ml-1"><?= $isPackages ? te('baza poprawek tej dystrybucji nie jest jeszcze pobrana') : te('baza tego produktu nie jest jeszcze pobrana') ?></span>
                <?php elseif (!$hits): ?>
                    <span class="badge badge-success font-weight-normal ml-1"><?= $isPackages ? te('wszystkie wydane poprawki bezpieczeństwa są zainstalowane') : te('brak znanych podatności dla tej wersji') ?></span>
                <?php else: ?>
                    <span class="badge badge-light border font-weight-normal ml-1"><?= $isPackages && $elsCount === 0 ? te('podatności z gotową poprawką') : te('podatności') ?>: <?= (int) $total ?></span>
                <?php endif; ?>
                <?php if ($component['mode'] === 'line'): ?><span class="text-muted small font-weight-normal ml-1">– <?= te('znana jest tylko linia wersji, bez poziomu poprawek') ?></span><?php endif; ?>
                <?php if ($isPackages && $component['state'] !== 'pending'): ?><span class="text-muted small font-weight-normal ml-1">– <?= te('sprawdzono pakietów:') ?> <?= (int) $component['packages'] ?></span><?php endif; ?>
            </h6>
            <?php if ($isPackages && $hits): ?>
                <?php $shown = $total > count($hits) ? ' ' . t('Pokazano {n} najgroźniejszych z', ['n' => count($hits)]) . ' ' . (int) $total . '.' : ''; ?>
                <?php if ($elsCount > 0): ?>
                    <p class="small mb-2"><?= $fixable > 0
                        ? tf(th('Aktualizacja systemu (<code>{rpm_update}</code>) usunie <strong>{n}</strong> z tych podatności – po aktualizacji jądra albo bibliotek potrzebny jest restart usług lub hosta.'), ['rpm_update' => $rpmUpdate, 'n' => (int) $fixable])
                        : tf(th('Wszystkie poprawki wydane przed końcem wsparcia są zainstalowane – zwykła aktualizacja (<code>{rpm_update}</code>) niczego już tu nie zmieni.'), ['rpm_update' => $rpmUpdate]) ?><?= $shown ?></p>
                    <p class="small text-warning-dark mb-2"><i class="fas fa-exclamation-triangle mr-1"></i><?= $noOwnFix
                        ? tf(th('<strong>{n}</strong> podatności Red Hat naprawił dopiero po zakończeniu wsparcia wydania, w płatnym dodatku ELS do RHEL. {rebuild} tych poprawek nie dostał – <strong>zwykła aktualizacja ich nie usunie</strong>; pozostaje migracja systemu albo płatne poprawki.'), ['n' => (int) $elsCount, 'rebuild' => e($rebuild)])
                        : tf(th('Dla <strong>{n}</strong> podatności poprawka jest tylko w płatnym dodatku Extended Life Cycle Support (ELS) – bez niego zwykła aktualizacja ich nie usunie.'), ['n' => (int) $elsCount]) ?></p>
                <?php else: ?>
                    <p class="small mb-2"><?= $isRpm ? e($rpmVendor) . ' ' . te('wydał już poprawki') . (str_starts_with($rebuild, 'Rocky') ? ' (' . te('Rocky Linux publikuje je zwykle w ciągu kilku dni po Red Hacie') . ')' : '') : te('Dystrybucja wydała już poprawki') ?> – <?= te('wystarczy zaktualizować system:') ?> <code><?= $isRpm ? $rpmUpdate : 'sudo apt update &amp;&amp; sudo apt upgrade' ?></code>. <?= te('Po aktualizacji jądra albo bibliotek potrzebny jest restart usług lub hosta; lista odświeży się po następnym skanie.') ?><?= $shown ?></p>
                <?php endif; ?>
                <?php if ($isCentos && $eol && $eol['state'] === 'ended'): ?>
                    <p class="small text-muted mb-2"><?= th('Repozytoria wydania po końcu wsparcia zostały przeniesione do archiwum <code>vault.centos.org</code> – jeśli <code>yum</code> zgłasza błąd listy serwerów, trzeba wskazać to archiwum w plikach <code>/etc/yum.repos.d/</code>.') ?></p>
                <?php endif; ?>
            <?php endif; ?>
            <?php if ($isPackages && !empty($component['paid_hidden'])): ?>
                <p class="small text-muted mb-2"><i class="fas fa-eye-slash mr-1"></i><?= tf('Ukryte podatności z poprawką tylko w płatnym wsparciu: {n}. Zmienisz to w ustawieniach bazy podatności.', ['n' => (int) $component['paid_hidden']]) ?></p>
            <?php endif; ?>
            <?php if ($isPackages && !empty($component['incomplete'])): ?>
                <p class="small text-warning-dark mb-2"><i class="fas fa-exclamation-triangle mr-1"></i><?= $isRpm
                    ? te('Raport pochodzi ze starszego agenta, który nie podaje modułów pakietów (AppStream) – pakiety z modułów nie są oceniane, wynik może być niepełny.')
                    : te('Raport pochodzi ze starszego agenta, który nie podaje pakietów źródłowych – wynik może być niepełny.') ?> <?= te('Pobierz aktualnego agenta (Skany → Agenci) albo wykonaj skan przez SSH.') ?></p>
            <?php endif; ?>
            <?php foreach ($hits as $hit): ?>
                <?php
                $record = $records[$hit['cve_id']] ?? [];
                [$severityLabel, $severityClass] = cve_severity_meta($hit['severity']);
                $refs = json_decode((string) ($record['refs'] ?? ''), true) ?: [];
                $review = $hit['review'];
                $chosen = $review ?? $hit['progress'] ?? null;
                ?>
                <details class="cve-item cve-item-<?= e($review ? 'reviewed' : $hit['level']) ?>" <?= !$review && $hit['level'] === 'alert' && count($hits) <= 3 ? 'open' : '' ?>>
                    <summary>
                        <span class="badge badge-<?= e($severityClass) ?> font-weight-normal"><?= e($severityLabel) ?><?= $hit['score'] !== null ? ' ' . e(number_format((float) $hit['score'], 1)) : '' ?></span>
                        <strong class="cve-id"><?= e($hit['cve_id']) ?></strong>
                        <?php if ($hit['kev']): ?><span class="badge badge-dark font-weight-normal" title="<?= te('Na liście CISA KEV – podatność jest wykorzystywana w prawdziwych atakach') ?>"><?= te('aktywnie wykorzystywana') ?></span><?php endif; ?>
                        <?php if ($hit['certainty'] !== 'confirmed'): ?><span class="badge badge-light border font-weight-normal"><?= te('do weryfikacji') ?></span><?php endif; ?>
                        <?php if (!empty($hit['els'])): ?><span class="badge badge-light border font-weight-normal" title="<?= te('Poprawka wyszła po zakończeniu wsparcia wydania – tylko w płatnym dodatku ELS') ?>"><?= $noOwnFix ? te('bez poprawki dla') . ' ' . e(preg_replace('/\s+\d+$/', '', $rebuild)) : te('poprawka tylko w ELS') ?></span><?php endif; ?>
                        <?php if ($review): ?><span class="badge badge-secondary font-weight-normal"><?= e($states[$review['state']] ?? $review['state']) ?></span><?php endif; ?>
                        <span class="cve-short text-muted"><?= e(mb_strimwidth((string) ($record['description'] ?? ''), 0, 120, '…')) ?></span>
                    </summary>
                    <div class="cve-item-body">
                        <?php if ($hit['certainty'] !== 'confirmed'): ?>
                            <p class="text-warning-dark mb-2"><i class="fas fa-question-circle mr-1"></i><strong><?= te('Do weryfikacji:') ?></strong> <?= e($hit['note'] !== '' ? td($hit['note']) : t('dopasowanie nie jest pewne')) ?>.</p>
                        <?php endif; ?>
                        <div class="row">
                            <div class="col-lg-6">
                                <h6><?= te('Co to za podatność') ?></h6>
                                <p class="cve-description"><?= e((string) ($record['description'] ?? '') !== '' ? (string) $record['description'] : t('Brak opisu w pobranych bazach – pełny opis jest pod odsyłaczem poniżej.')) ?></p>
                                <?php if (!empty($record['cwe'])): ?>
                                    <p class="small text-muted mb-2"><?= te('Rodzaj błędu:') ?> <?= e(implode('; ', array_map('cve_cwe_text', explode(',', (string) $record['cwe'])))) ?></p>
                                <?php endif; ?>
                                <p class="small text-muted mb-0">
                                    <?php if (($record['text_source'] ?? '') === 'debian'): ?>
                                        <?= te('Opis pochodzi z bazy Debiana (po angielsku)') ?> ·
                                    <?php elseif (in_array($record['text_source'] ?? '', ['redhat', 'alma'], true)): ?>
                                        <?= te('Opis pochodzi z biuletynu') ?> <?= $record['text_source'] === 'alma' ? 'AlmaLinux' : te('Red Hata') ?> (<?= te('po angielsku)') ?> ·
                                    <?php elseif (!empty($record['description'])): ?>
                                        <?= te('Opublikowano:') ?> <?= e((string) ($record['published'] ?? '')) ?> · <?= te('opis pochodzi z bazy NVD (po angielsku)') ?> ·
                                    <?php endif; ?>
                                    <?php if (($hit['origin'] ?? '') === 'debian'): ?><a href="https://security-tracker.debian.org/tracker/<?= e($hit['cve_id']) ?>" target="_blank" rel="noopener"><?= te('wpis w Debian Security Tracker') ?></a> ·<?php endif; ?>
                                    <?php if (($hit['origin'] ?? '') === 'ubuntu'): ?><a href="https://ubuntu.com/security/<?= e($hit['cve_id']) ?>" target="_blank" rel="noopener"><?= te('wpis w Ubuntu Security') ?></a> ·<?php endif; ?>
                                    <?php if (in_array($hit['origin'] ?? '', ['rhel', 'alma'], true)): ?><a href="https://access.redhat.com/security/cve/<?= e($hit['cve_id']) ?>" target="_blank" rel="noopener"><?= te('wpis w bazie Red Hata') ?></a> ·<?php endif; ?>
                                    <a href="https://nvd.nist.gov/vuln/detail/<?= e($hit['cve_id']) ?>" target="_blank" rel="noopener"><?= te('pełny wpis w NVD') ?></a></p>
                            </div>
                            <div class="col-lg-6">
                                <h6><?= te('Jakie jest zagrożenie') ?></h6>
                                <p class="mb-1"><?= te('Ważność:') ?> <span class="badge badge-<?= e($severityClass) ?> font-weight-normal"><?= e($severityLabel) ?><?= $hit['score'] !== null ? ' ' . e(number_format((float) $hit['score'], 1)) . ' / 10' : '' ?></span></p>
                                <?php if ($hit['kev']): ?>
                                    <p class="mb-1"><i class="fas fa-fire text-danger mr-1"></i><?= th('<strong>Wykorzystywana w prawdziwych atakach</strong> (lista CISA KEV') ?><?= !empty($record['kev_added']) ? ' ' . te('od') . ' ' . e((string) $record['kev_added']) : '' ?>)<?= !empty($record['kev_name']) ? ': ' . e((string) $record['kev_name']) : '' ?>.</p>
                                <?php endif; ?>
                                <?php if ($hit['severity'] === null): ?>
                                    <p class="small text-muted mb-1"><?= te('Dystrybucja nie podaje oceny tej podatności') ?><?= cve_nvd_details() ? ', ' . te('a NVD jeszcze jej nie opublikowało') : ' – ' . te('ocenę (CVSS) i pełny opis można dociągać z NVD: Wersje i oprogramowanie → Podatności → ustawienia') ?>. <?= te('Bez oceny podatność liczy się jako Warning.') ?></p>
                                <?php endif; ?>
                                <ul class="cve-threat mb-2">
                                    <?php foreach (cve_vector_text((string) (($record['vector'] ?? '') !== '' ? $record['vector'] : ($hit['vector'] ?? ''))) as $line): ?><li><?= e($line) ?></li><?php endforeach; ?>
                                </ul>
                                <h6><?= te('Jak ją usunąć') ?></h6>
                                <ul class="cve-fix mb-0">
                                    <?php if ($isPackages): ?>
                                        <?php if ($isRpm): ?>
                                            <?php $noFix = !empty($hit['els']) && $noOwnFix; ?>
                                            <?php foreach ($hit['packages'] as [$package, $installed, $fixed]): ?>
                                                <li><?= $noFix ? tf(th('Pakiet <strong>{package}</strong> – Red Hat naprawił w wersji'), ['package' => e($package)]) . ' ' . e($fixed) : '<strong>' . tf('Zaktualizuj pakiet {package} do wersji {fixed} lub nowszej', ['package' => e($package), 'fixed' => e($fixed)]) . '</strong>' ?> <span class="text-muted">(<?= te('zainstalowana:') ?> <?= e($installed) ?>)</span></li>
                                            <?php endforeach; ?>
                                            <?php if (!$noFix): ?><li><code><?= $rpmUpdate ?> <?= e(implode(' ', array_column($hit['packages'], 0))) ?></code></li><?php endif; ?>
                                            <?php if ($hit['note'] !== '' && $hit['certainty'] === 'confirmed'): ?><li class="<?= $noFix ? 'text-warning-dark' : 'text-muted' ?>"><?= e(td($hit['note'])) ?>.</li><?php endif; ?>
                                            <?php if (($hit['advisory'] ?? '') !== ''): ?>
                                                <?php $advisoryUrl = match ($hit['origin'] ?? '') {
                                                    'alma' => 'https://errata.almalinux.org/' . (int) ($component['release'] ?? 0) . '/' . str_replace(':', '-', $hit['advisory']) . '.html',
                                                    default => 'https://access.redhat.com/errata/' . $hit['advisory'],
                                                }; ?>
                                                <li><?= te('Biuletyn') ?> <?= $rpmVendor === 'Red Hat' ? te('Red Hata') : e($rpmVendor) ?>: <a href="<?= e($advisoryUrl) ?>" target="_blank" rel="noopener"><?= e($hit['advisory']) ?></a></li>
                                            <?php endif; ?>
                                        <?php else: ?>
                                            <?php foreach ($hit['packages'] as [$package, $installed, $fixed, $binaries]): ?>
                                                <li><strong><?= te('Zaktualizuj pakiet') ?> <?= e($package) ?> <?= te('do wersji') ?> <?= e($fixed) ?> <?= te('lub nowszej') ?></strong> <span class="text-muted">(<?= te('zainstalowana:') ?> <?= e($installed) ?>)</span>
                                                    <br><code><?= te('sudo apt update && sudo apt install --only-upgrade') ?> <?= e(implode(' ', $binaries ?: [$package])) ?></code></li>
                                            <?php endforeach; ?>
                                            <?php if ($hit['note'] !== ''): ?><li class="text-muted"><?= e(td($hit['note'])) ?></li><?php endif; ?>
                                        <?php endif; ?>
                                    <?php elseif ($hit['fix']): ?>
                                        <li><strong><?= te('Zaktualizuj') ?> <?= e(td($component['product'])) ?> <?= e(td($hit['fix'])) ?>.</strong></li>
                                    <?php else: ?>
                                        <li><?= te('NVD nie podaje wersji naprawionej – sprawdź biuletyn producenta poniżej.') ?></li>
                                    <?php endif; ?>
                                    <?php if (!empty($record['kev_action'])): ?><li><?= te('Zalecenie CISA:') ?> <?= e((string) $record['kev_action']) ?></li><?php endif; ?>
                                    <?php foreach ($refs as $ref): ?>
                                        <li><a href="<?= e($ref['url']) ?>" target="_blank" rel="noopener"><?= e(mb_strimwidth((string) preg_replace('/^https?:\/\//', '', $ref['url']), 0, 70, '…')) ?></a> <span class="text-muted small">(<?= e(cve_reference_label((array) $ref['tags'])) ?>)</span></li>
                                    <?php endforeach; ?>
                                </ul>
                            </div>
                        </div>
                        <?php if ($review): ?>
                            <p class="small text-muted mt-2 mb-1"><?= te('Decyzja:') ?> <strong><?= e($states[$review['state']] ?? $review['state']) ?></strong><?= $review['note'] ? ' – ' . e((string) $review['note']) : '' ?> (<?= e((string) $review['reviewed_by']) ?>, <?= e(substr((string) $review['reviewed_at'], 0, 16)) ?><?= !empty($review['global']) ? ', ' . te('dla wszystkich urządzeń') : '' ?>). <?= te('Podatność nie wpływa na status urządzenia.') ?></p>
                        <?php endif; ?>
                        <?php if (($chosen['state'] ?? '') === 'fixed' && !$review): ?>
                            <p class="small text-warning mt-2 mb-1"><?= te('nadal wykrywana po naprawie') ?> (<?= e((string) $chosen['reviewed_by']) ?>, <?= e(substr((string) $chosen['reviewed_at'], 0, 16)) ?>)</p>
                        <?php endif; ?>
                        <?php if ($canEdit): ?>
                            <form method="post" action="index.php?page=cve" class="form-inline cve-review mt-2">
                                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                                <input type="hidden" name="action" value="review">
                                <input type="hidden" name="entity" value="<?= e($entity) ?>">
                                <input type="hidden" name="cve_id" value="<?= e($hit['cve_id']) ?>">
                                <label class="small text-muted mr-2"><?= te('Po sprawdzeniu:') ?></label>
                                <select class="form-control form-control-sm mr-2" name="state" aria-label="<?= te('Decyzja') ?>">
                                    <option value=""><?= $review ? te('cofnij decyzję (znów liczy się do statusu)') : '- ' . te('wybierz') . ' -' ?></option>
                                    <?php foreach ($states as $key => $stateLabel): ?><option value="<?= e($key) ?>" <?= $chosen && $chosen['state'] === $key ? 'selected' : '' ?>><?= e($stateLabel) ?></option><?php endforeach; ?>
                                </select>
                                <input class="form-control form-control-sm mr-2 flex-fill" name="note" maxlength="255" placeholder="<?= te('uzasadnienie (opcjonalnie)') ?>" value="<?= e((string) ($chosen['note'] ?? '')) ?>" aria-label="<?= te('Uzasadnienie') ?>">
                                <?php if (user_has('manage_inventory')): ?>
                                    <label class="small mr-2 mb-0" title="<?= te('Decyzja obejmie tę podatność na każdym urządzeniu – przydatne, gdy wpis w NVD jest nieaktualny albo nie dotyczy Twojego środowiska') ?>"><input type="checkbox" name="for_all" value="1" <?= !empty($review['global']) ? 'checked' : '' ?>> <?= te('dla wszystkich urządzeń') ?></label>
                                <?php endif; ?>
                                <button class="btn btn-sm btn-default"><?= te('Zapisz') ?></button>
                            </form>
                        <?php endif; ?>
                    </div>
                </details>
            <?php endforeach; ?>
        <?php endforeach; ?>

        <?php if (!$report['components'] && !$eol): ?>
            <p class="text-muted"><?= te('W tym urządzeniu nie ma jeszcze niczego, co da się sprawdzić w bazie podatności.') ?></p>
        <?php endif; ?>
        <?php if ($report['skipped']): ?>
            <h6 class="cve-component"><i class="fas fa-info-circle mr-1 text-muted"></i><?= te('Nie sprawdzono') ?></h6>
            <ul class="small text-muted mb-0">
                <?php foreach ($report['skipped'] as [$what, $why]): ?><li><strong><?= e(td($what)) ?></strong> – <?= e(td($why)) ?>.</li><?php endforeach; ?>
            </ul>
        <?php endif; ?>
        <p class="small text-muted mt-3 mb-0"><?= te('Źródła: baza NVD (NIST) dla systemów urządzeń i programów, bazy poprawek Debiana, Ubuntu, Red Hata (RHEL, CentOS, Rocky Linux) i AlmaLinux dla pakietów systemu, lista CISA KEV, wbudowany kalendarz końca wsparcia systemów. „OK” oznacza brak znanych podatności w tych bazach dla sprawdzonych składników – nowe podatności są opisywane z opóźnieniem, a status nie obejmuje konfiguracji urządzenia ani podatności, na które dystrybucja nie wydała jeszcze poprawki.') ?></p>
    </div>
    <?php
    return (string) ob_get_clean();
}

/** Raport jednego urządzenia do wyświetlenia: [nazwa, raport] albo null, gdy nie istnieje / brak dostępu. */
function cve_entity_view(string $entity): ?array
{
    if (!preg_match('/^([a-z_]+):(\d+)$/', $entity, $m) || !isset(versions_types()[$m[1]])) {
        return null;
    }
    [$type, $id] = [$m[1], (int) $m[2]];
    if (!user_can('view', $type, $id)) {
        return null;
    }
    $rows = cve_entity_rows($type, $id);
    if (!isset($rows[$id])) {
        return null;
    }
    $report = cve_reports($type, $id)[$id] ?? null;
    return $report === null ? null : ['type' => $type, 'id' => $id, 'name' => entity_display_name($type, $id, (string) $rows[$id]['name']), 'report' => $report];
}

/** Zapis decyzji człowieka o podatności na urządzeniu (pusty stan = cofnięcie decyzji). */
function cve_review_save(string $type, int $id, string $cveId, string $state, string $note, string $who, bool $forAll = false): void
{
    $pdo = db();
    if ($forAll) {
        // Jedna decyzja dla wszystkich urządzeń: zastępuje decyzje pojedynczych urządzeń w tej samej sprawie.
        $pdo->prepare('DELETE FROM cve_reviews WHERE cve_id = ?')->execute([$cveId]);
        [$type, $id] = ['*', 0];
    }
    if ($state === '' || !isset(cve_review_states()[$state])) {
        $pdo->prepare('DELETE FROM cve_reviews WHERE entity_type = ? AND entity_id = ? AND cve_id = ?')->execute([$type, $id, $cveId]);
        return;
    }
    $pdo->prepare('INSERT INTO cve_reviews (entity_type, entity_id, cve_id, state, note, reviewed_by, reviewed_at) VALUES (?, ?, ?, ?, ?, ?, NOW())
        ON DUPLICATE KEY UPDATE state = VALUES(state), note = VALUES(note), reviewed_by = VALUES(reviewed_by), reviewed_at = NOW()')
        ->execute([$type, $id, $cveId, $state, trim($note) !== '' ? mb_substr(trim($note), 0, 255) : null, $who]);
}

/* ====================== Zakładka "Podatności" na stronie wersji ====================== */

function render_cve_overview(): string
{
    $devices = versions_devices();
    $types = versions_types();
    $reports = [];
    foreach (array_keys($types) as $type) {
        $reports[$type] = cve_reports($type);
    }
    // Wiersz = podatność w składniku (produkt + wersja); obok urządzenia, których dotyczy.
    $groups = [];
    $unsupported = [];      // urządzenia z systemem po końcu wsparcia albo tuż przed nim
    $counts = ['alert' => 0, 'warning' => 0, 'ok' => 0, 'pending' => 0, 'none' => 0];
    foreach ($devices as $key => $device) {
        $report = $reports[$device['type']][$device['id']] ?? null;
        if ($report === null) {
            continue;
        }
        $counts[$report['level']]++;
        if (!empty($report['eol'])) {
            $unsupported[$key] = [$device, $report['eol']];
        }
        foreach ($report['components'] as $component) {
            foreach ($component['hits'] as $hit) {
                if ($hit['review']) {
                    continue;
                }
                $id = $hit['cve_id'] . '|' . $component['label'];
                $groups[$id] ??= ['cve_id' => $hit['cve_id'], 'component' => td($component['label']), 'product' => $component['product'], 'fix' => $hit['fix'], 'severity' => $hit['severity'], 'score' => $hit['score'], 'kev' => $hit['kev'], 'level' => 'warning', 'devices' => [], 'uncertain' => 0];
                $groups[$id]['devices'][$key] = $device;
                if ($hit['level'] === 'alert') {
                    $groups[$id]['level'] = 'alert';
                }
                if ($hit['certainty'] !== 'confirmed') {
                    $groups[$id]['uncertain']++;
                }
            }
        }
    }
    uasort($groups, fn ($a, $b) => [$a['level'] === 'alert' ? 0 : 1, -(float) $a['score'], $b['cve_id']] <=> [$b['level'] === 'alert' ? 0 : 1, -(float) $b['score'], $a['cve_id']]);
    // Host z dawno nieaktualizowanym jądrem ma tysiące zaległych poprawek - tabela pokazuje najgroźniejsze pozycje, komplet jest w API.
    $groupsTotal = count($groups);
    $groups = array_slice($groups, 0, 600, true);
    $records = cve_records(array_column($groups, 'cve_id'));
    $feeds = cve_feeds(true);
    $meta = cve_level_meta();
    $isAdmin = user_is_admin_role();
    $lastRun = (string) setting_get('cve_last_run', '');

    ob_start();
    ?>
    <div class="row">
        <?php foreach (['alert', 'warning', 'ok', 'none'] as $level): ?>
            <?php $number = $counts[$level] + ($level === 'none' ? $counts['pending'] : 0); ?>
            <div class="col-md-3 col-6">
                <div class="small-box bg-<?= e($level === 'none' ? 'light' : $meta[$level][1]) ?> cve-summary">
                    <div class="inner"><h3><?= (int) $number ?></h3><p><?= e($level === 'none' ? t('nie sprawdzono') : $meta[$level][0]) ?></p></div>
                    <div class="icon"><i class="<?= e($meta[$level][2]) ?>"></i></div>
                </div>
            </div>
        <?php endforeach; ?>
    </div>

    <?php if ($unsupported): ?>
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-hourglass-end mr-1 text-muted"></i><?= te('Systemy bez wsparcia producenta') ?></h3><div class="card-tools text-muted small"><?= te('urządzeń:') ?> <strong><?= count($unsupported) ?></strong></div></div>
            <div class="card-body table-responsive p-0">
                <table class="table table-sm table-hover mb-0">
                    <thead><tr><th><?= te('Urządzenie') ?></th><th><?= te('System') ?></th><th><?= te('Poprawki bezpieczeństwa') ?></th><th><?= te('Co zrobić') ?></th></tr></thead>
                    <tbody>
                    <?php foreach ($unsupported as $key => [$device, $eol]): ?>
                        <tr>
                            <td class="text-nowrap"><a class="js-cve-open" href="index.php?page=cve&amp;entity=<?= e(urlencode($key)) ?>"><?= e($device['alias'] ?? $device['name']) ?></a></td>
                            <td class="text-nowrap"><?= e($eol['label']) ?></td>
                            <td class="text-nowrap">
                                <?php if ($eol['state'] === 'ended'): ?><span class="badge badge-warning font-weight-normal"><?= te('koniec') ?> <?= e($eol['date']) ?></span>
                                <?php else: ?><span class="badge badge-light border font-weight-normal"><?= te('do') ?> <?= e($eol['date']) ?></span><?php endif; ?>
                                <?= $eol['review'] ? ' <span class="badge badge-secondary font-weight-normal">' . te('rozpatrzone') . '</span>' : '' ?>
                            </td>
                            <td class="small text-muted"><?= e($eol['advice']) ?><?= $eol['extended'] ? ' ' . te('Płatne wsparcie przedłużone: do') . ' ' . e($eol['extended']) . '.' : '' ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>

    <div class="card">
        <div class="card-header"><h3 class="card-title"><?= te('Podatności w Twoich urządzeniach') ?></h3><div class="card-tools text-muted small"><?= te('pozycji:') ?> <strong><?= (int) $groupsTotal ?></strong><?= $groupsTotal > count($groups) ? ' · ' . tf('pokazano {n} najgroźniejszych (komplet: okno urządzenia albo API)', ['n' => count($groups)]) : '' ?></div></div>
        <div class="card-body table-responsive p-0">
            <table class="table table-hover sysmon-data-table" data-view="cve-list" data-title="<?= te('Podatności') ?>" data-page-size="50">
                <thead><tr><th data-col="level"><?= te('Status') ?></th><th data-col="cve">CVE</th><th data-col="severity"><?= te('Ważność') ?></th><th data-col="component"><?= te('Składnik') ?></th><th data-col="devices"><?= te('Urządzenia') ?></th><th data-col="fix"><?= te('Jak usunąć') ?></th><th data-col="description"><?= te('Opis') ?></th></tr></thead>
                <tbody>
                <?php foreach ($groups as $group): ?>
                    <?php
                    $record = $records[$group['cve_id']] ?? [];
                    [$severityLabel, $severityClass] = cve_severity_meta($group['severity']);
                    ?>
                    <tr>
                        <td><span class="badge badge-<?= e($meta[$group['level']][1]) ?> font-weight-normal"><?= e($meta[$group['level']][0]) ?></span><?= $group['uncertain'] ? ' <span class="badge badge-light border font-weight-normal">' . te('do weryfikacji') . '</span>' : '' ?></td>
                        <td class="text-nowrap"><a href="https://nvd.nist.gov/vuln/detail/<?= e($group['cve_id']) ?>" target="_blank" rel="noopener"><?= e($group['cve_id']) ?></a><?= $group['kev'] ? ' <span class="badge badge-dark font-weight-normal" title="' . te('Wykorzystywana w prawdziwych atakach (CISA KEV)') . '">KEV</span>' : '' ?></td>
                        <td class="text-nowrap" data-export="<?= e($severityLabel . ' ' . $group['score']) ?>"><span class="badge badge-<?= e($severityClass) ?> font-weight-normal"><?= e($severityLabel) ?><?= $group['score'] !== null ? ' ' . e(number_format((float) $group['score'], 1)) : '' ?></span></td>
                        <td class="text-nowrap"><?= e($group['component']) ?></td>
                        <td>
                            <?php foreach ($group['devices'] as $key => $device): ?>
                                <a class="js-cve-open d-block text-nowrap" href="index.php?page=cve&amp;entity=<?= e(urlencode($key)) ?>"><?= e($device['alias'] ?? $device['name']) ?></a>
                            <?php endforeach; ?>
                        </td>
                        <td><?= $group['fix'] ? te('Aktualizacja') . ' ' . e(td($group['fix'])) : '<span class="text-muted">' . te('sprawdź biuletyn producenta') . '</span>' ?></td>
                        <td class="small text-muted"><?= e(mb_strimwidth((string) ($record['description'] ?? ''), 0, 180, '…')) ?></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$groups): ?><tr class="sysmon-note-row"><td colspan="7" class="text-muted"><?= te('Brak nierozpatrzonych podatności w sprawdzonych urządzeniach.') ?></td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <div class="row">
        <div class="col-lg-7">
            <div class="card">
                <div class="card-header"><h3 class="card-title"><?= te('Pobrane bazy podatności') ?></h3>
                    <div class="card-tools text-muted small"><?= $lastRun !== '' ? te('ostatnie sprawdzenie') . ': ' . e(substr($lastRun, 0, 16)) : te('jeszcze nie pobierano') ?></div>
                </div>
                <div class="card-body table-responsive p-0">
                    <table class="table table-sm table-hover mb-0">
                        <thead><tr><th><?= te('Produkt') ?></th><th><?= te('Źródło') ?></th><th><?= te('Podatności') ?></th><th><?= te('Pobrano') ?></th><th><?= te('Stan') ?></th></tr></thead>
                        <tbody>
                        <?php foreach ($feeds as $feed): ?>
                            <?php $stateClass = ['ok' => 'success', 'error' => 'danger', 'empty' => 'warning'][$feed['status']] ?? 'secondary'; ?>
                            <tr>
                                <td><strong><?= e(td($feed['label'])) ?></strong></td>
                                <td>
                                    <?php if (cve_feed_is_distro((string) $feed['cpe'])): ?>
                                        <?= e(['debian' => 'Debian Security Tracker', 'ubuntu' => 'Ubuntu Security (OVAL)', 'rhel' => 'Red Hat Security (OVAL)', 'alma' => 'AlmaLinux Errata (OVAL)'][explode(':', (string) $feed['cpe'])[1] ?? ''] ?? t('baza dystrybucji')) ?> <span class="text-muted small">– <?= te('poprawki pakietów') ?></span>
                                    <?php else: ?>
                                        NVD <code><?= e($feed['cpe']) ?></code>
                                    <?php endif; ?>
                                </td>
                                <td><?= (int) $feed['cve_count'] ?></td>
                                <td class="text-muted small"><?= $feed['synced_at'] ? e(substr((string) $feed['synced_at'], 0, 16)) : te('jeszcze nie') ?></td>
                                <td><span class="badge badge-<?= e($stateClass) ?> font-weight-normal"><?= e(['ok' => t('aktualna'), 'error' => t('błąd'), 'empty' => cve_feed_is_distro((string) $feed['cpe']) ? t('brak danych') : t('brak danych w NVD'), 'new' => t('czeka na pobranie')][$feed['status']] ?? $feed['status']) ?></span><?= $feed['requested'] ? ' <span class="badge badge-info font-weight-normal">' . te('zlecone') . '</span>' : '' ?>
                                    <?= $feed['message'] ? '<div class="small text-muted text-wrap">' . e(td((string) $feed['message'])) . '</div>' : '' ?></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php if (!$feeds): ?><tr><td colspan="5" class="text-muted"><?= te('Żadne urządzenie nie ma jeszcze produktu, który da się sprawdzić (np. RouterOS, Cisco IOS, FortiOS, ESXi, host z Debianem, Ubuntu, RHEL, CentOS, AlmaLinux albo Rocky Linux).') ?></td></tr><?php endif; ?>
                        </tbody>
                    </table>
                </div>
                <?php if (user_has('manage_inventory')): ?>
                    <div class="card-footer">
                        <form method="post" action="index.php?page=cve" class="d-inline">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="sync">
                            <button class="btn btn-sm btn-primary" <?= cve_enabled() ? '' : 'disabled' ?>><i class="fas fa-download mr-1"></i><?= te('Pobierz teraz') ?></button>
                        </form>
                        <span class="text-muted small ml-2"><?= te('Pobieranie wykonuje harmonogram w tle (zwykle w ciągu minuty); baza odświeża się sama co') ?> <?= (int) cve_interval_hours() ?> h.</span>
                    </div>
                <?php endif; ?>
            </div>
        </div>
        <div class="col-lg-5">
            <div class="card">
                <div class="card-header"><h3 class="card-title"><?= te('Jak to działa') ?></h3></div>
                <div class="card-body small">
                    <ul class="pl-3 mb-2">
                        <li><?= th('System pobiera z bazy <strong>NVD (NIST)</strong> podatności tylko tych produktów, które są w ewidencji. Do NVD wysyłana jest sama nazwa produktu – <strong>wersje i dane urządzeń zostają u Ciebie</strong>, dopasowanie wersji odbywa się lokalnie.') ?></li>
                        <li><?= th('Hosty z <strong>Debianem, Ubuntu, RHEL, CentOS, AlmaLinux i Rocky Linux</strong>: lista zainstalowanych pakietów jest porównywana z bazą poprawek dystrybucji (pobieraną w całości). Status pokazuje podatności, na które poprawka już wyszła, a host jej nie ma.') ?></li>
                        <li><?= th('<strong>System bez wsparcia producenta</strong> (np. CentOS 7, ESXi 6.7) liczy się jako ostrzeżenie: nowe podatności nie są w nim już naprawiane. Okno urządzenia podaje datę i co z tym zrobić.') ?></li>
                        <li><span class="badge badge-danger font-weight-normal"><?= te('Alert') ?></span> – <?= te('potwierdzona podatność o ważności wysokiej lub krytycznej albo aktywnie wykorzystywana w atakach.') ?></li>
                        <li><span class="badge badge-warning font-weight-normal"><?= te('Warning') ?></span> – <?= te('podatności o mniejszej ważności albo „do weryfikacji” (zależne od modelu, poziomu poprawek).') ?></li>
                        <li><span class="badge badge-success font-weight-normal">OK</span> – <?= te('sprawdzono i nie ma znanych podatności dla tej wersji.') ?></li>
                        <li><?= te('Po sprawdzeniu podatność można oznaczyć jako „nie dotyczy”, „zabezpieczone inaczej” albo „ryzyko zaakceptowane” – przestaje wtedy wpływać na status.') ?></li>
                    </ul>
                    <?php if ($isAdmin): ?>
                        <form method="post" action="index.php?page=cve">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="settings">
                            <div class="custom-control custom-switch mb-2">
                                <input type="checkbox" class="custom-control-input" id="cve-enabled" name="enabled" value="1" <?= cve_enabled() ? 'checked' : '' ?>>
                                <label class="custom-control-label" for="cve-enabled"><?= te('Pobieraj bazę podatności z NVD') ?></label>
                            </div>
                            <div class="custom-control custom-switch mb-2">
                                <input type="checkbox" class="custom-control-input" id="cve-paid" name="paid_fixes" value="1" <?= cve_paid_fixes() ? 'checked' : '' ?>>
                                <label class="custom-control-label" for="cve-paid"><?= te('Pokazuj podatności z poprawką tylko w płatnym wsparciu (Ubuntu Pro, ELS)') ?></label>
                                <div class="text-muted"><?= te('Po wyłączeniu nie liczą się do statusu ani do listy. Host, który ma już pakiety z Ubuntu Pro, pokazuje je zawsze.') ?></div>
                            </div>
                            <div class="custom-control custom-switch mb-2">
                                <input type="checkbox" class="custom-control-input" id="cve-details" name="nvd_details" value="1" <?= cve_nvd_details() ? 'checked' : '' ?>>
                                <label class="custom-control-label" for="cve-details"><?= te('Dociągaj z NVD ocenę (CVSS) i pełny opis podatności znalezionych w pakietach') ?></label>
                                <div class="text-muted"><?= th('Debian nie podaje ocen, więc bez tej opcji jego podatności są najwyżej Warning (Alert tylko dla wykorzystywanych w atakach). Po włączeniu do NVD trafia <strong>numer CVE</strong> każdej znalezionej podatności – bez nazw hostów, pakietów i wersji.') ?></div>
                            </div>
                            <div class="form-row">
                                <div class="col-5 form-group mb-2"><label for="cve-hours" class="mb-1"><?= te('Odświeżaj co (godzin)') ?></label><input class="form-control form-control-sm" type="number" min="6" max="720" id="cve-hours" name="interval_hours" value="<?= (int) cve_interval_hours() ?>"></div>
                                <div class="col-7 form-group mb-2"><label for="cve-key" class="mb-1"><?= te('Klucz API NVD (opcjonalnie)') ?></label><input class="form-control form-control-sm" type="password" id="cve-key" name="nvd_key" autocomplete="new-password" placeholder="<?= cve_nvd_key() !== '' ? te('zapisany – zostaw puste = bez zmian') : te('bez klucza: wolniej, ale działa') ?>"></div>
                            </div>
                            <button class="btn btn-sm btn-default"><?= te('Zapisz') ?></button>
                        </form>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}
