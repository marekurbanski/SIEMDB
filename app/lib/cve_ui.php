<?php

/**
 * Podatności (CVE) - widoki: znaczek na listach, okno ze szczegółami (co to za podatność, jakie zagrożenie,
 * jak ją usunąć), zakładka "Podatności" na stronie wersji. Silnik: cve.php.
 */

function cve_level_meta(): array
{
    return [
        'alert' => ['Alert', 'danger', 'fas fa-exclamation-circle', 'Potwierdzona podatność o wysokiej lub krytycznej ważności albo aktywnie wykorzystywana w atakach'],
        'warning' => ['Warning', 'warning', 'fas fa-exclamation-triangle', 'Podatności o mniejszej ważności albo wymagające weryfikacji (np. zależne od modelu lub poziomu poprawek)'],
        'ok' => ['OK', 'success', 'fas fa-check-circle', 'Sprawdzono – brak znanych podatności dla tej wersji i brak zaległych poprawek bezpieczeństwa w pakietach'],
        'pending' => ['czeka na bazę', 'secondary', 'fas fa-hourglass-half', 'Baza podatności dla tego produktu albo dystrybucji nie została jeszcze pobrana'],
        'none' => ['nie sprawdzono', 'light', 'fas fa-minus', 'Brak danych do sprawdzenia'],
    ];
}

function cve_severity_meta(?string $severity): array
{
    return [
        'CRITICAL' => ['krytyczna', 'danger'],
        'HIGH' => ['wysoka', 'danger'],
        'MEDIUM' => ['średnia', 'warning'],
        'LOW' => ['niska', 'info'],
    ][(string) $severity] ?? ['nieokreślona', 'secondary'];
}

function cve_review_states(): array
{
    return [
        'not_affected' => 'Nie dotyczy tego urządzenia',
        'mitigated' => 'Zabezpieczone inaczej',
        'accepted' => 'Ryzyko zaakceptowane',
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
        ? 'System ' . $eol['label'] . ' nie dostaje poprawek bezpieczeństwa od ' . $eol['date'] . ' (koniec wsparcia producenta)'
        : 'Wsparcie systemu ' . $eol['label'] . ' kończy się ' . $eol['date'];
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
        $title .= '. Dodatkowo do weryfikacji / mniej groźnych: ' . $report['warnings'];
    }
    if ($report['level'] === 'none' && $report['skipped']) {
        $title = implode('; ', array_map(fn ($item) => $item[0] . ' – ' . $item[1], $report['skipped']));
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
        $title .= '. Rozpatrzone przez człowieka: ' . $report['reviewed'];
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
    $out[] = ['N' => 'Atak możliwy zdalnie, przez sieć.', 'A' => 'Atak z sąsiedniej sieci (ten sam segment albo zasięg radiowy).', 'L' => 'Atak lokalny – napastnik musi mieć już dostęp do systemu.', 'P' => 'Atak wymaga fizycznego dostępu do urządzenia.'][$parts['AV'] ?? ''] ?? null;
    $out[] = ['L' => 'Łatwy do przeprowadzenia – nie wymaga szczególnych warunków.', 'M' => 'Wymaga pewnych sprzyjających warunków.', 'H' => 'Trudny – wymaga szczególnych warunków albo wiedzy o celu.'][$parts['AC'] ?? ''] ?? null;
    if (isset($parts['PR'])) {
        $out[] = ['N' => 'Nie wymaga logowania.', 'L' => 'Wymaga zwykłego konta.', 'H' => 'Wymaga konta z uprawnieniami administratora.'][$parts['PR']] ?? null;
    } elseif (isset($parts['Au'])) {
        $out[] = ['N' => 'Nie wymaga logowania.', 'S' => 'Wymaga zalogowania.', 'M' => 'Wymaga kilkukrotnego uwierzytelnienia.'][$parts['Au']] ?? null;
    }
    if (isset($parts['UI'])) {
        $out[] = ['N' => 'Bez udziału użytkownika.', 'R' => 'Wymaga działania użytkownika (np. kliknięcia odsyłacza).', 'P' => 'Wymaga biernego udziału użytkownika.', 'A' => 'Wymaga świadomego działania użytkownika.'][$parts['UI']] ?? null;
    }
    // Skutki: wersja 3 (C/I/A), wersja 4 (VC/VI/VA), wersja 2 (C/I/A z wartościami N/P/C).
    $impact = [];
    $levels = ['H' => 'wysoki', 'C' => 'pełny', 'L' => 'ograniczony', 'P' => 'częściowy'];
    foreach ([['C', 'VC', 'poufność (odczyt danych)'], ['I', 'VI', 'integralność (zmiana danych lub konfiguracji)'], ['A', 'VA', 'dostępność (zatrzymanie usługi)']] as [$v3, $v4, $label]) {
        $value = $parts[$v3] ?? ($parts[$v4] ?? 'N');
        if (isset($levels[$value])) {
            $impact[] = $label . ' – wpływ ' . $levels[$value];
        }
    }
    $out[] = $impact ? 'Skutki: ' . implode('; ', $impact) . '.' : 'Bez bezpośredniego wpływu na poufność, integralność i dostępność.';
    return array_values(array_filter($out));
}

/** Rodzaj błędu (CWE) po polsku - najczęstsze; reszta pokazywana samym numerem. */
function cve_cwe_text(string $cwe): string
{
    $names = [
        'CWE-20' => 'niewłaściwa walidacja danych wejściowych', 'CWE-22' => 'wyjście poza dozwolony katalog (path traversal)', 'CWE-77' => 'wstrzyknięcie polecenia', 'CWE-78' => 'wstrzyknięcie polecenia systemowego',
        'CWE-79' => 'cross-site scripting (XSS)', 'CWE-88' => 'wstrzyknięcie argumentów polecenia', 'CWE-89' => 'wstrzyknięcie SQL', 'CWE-94' => 'wstrzyknięcie kodu', 'CWE-119' => 'błąd obsługi pamięci (przepełnienie bufora)', 'CWE-120' => 'przepełnienie bufora',
        'CWE-121' => 'przepełnienie bufora na stosie', 'CWE-122' => 'przepełnienie bufora na stercie', 'CWE-125' => 'odczyt poza buforem', 'CWE-190' => 'przepełnienie liczby całkowitej', 'CWE-200' => 'ujawnienie informacji',
        'CWE-269' => 'niewłaściwe zarządzanie uprawnieniami', 'CWE-284' => 'niewłaściwa kontrola dostępu', 'CWE-287' => 'niewłaściwe uwierzytelnianie', 'CWE-295' => 'niewłaściwa weryfikacja certyfikatu', 'CWE-306' => 'brak uwierzytelnienia dla ważnej funkcji',
        'CWE-312' => 'przechowywanie danych wrażliwych jawnym tekstem', 'CWE-319' => 'przesyłanie danych wrażliwych jawnym tekstem', 'CWE-326' => 'zbyt słabe szyfrowanie', 'CWE-327' => 'użycie złamanego algorytmu kryptograficznego', 'CWE-352' => 'cross-site request forgery (CSRF)',
        'CWE-362' => 'wyścig (race condition)', 'CWE-400' => 'niekontrolowane zużycie zasobów (odmowa usługi)', 'CWE-401' => 'wyciek pamięci', 'CWE-416' => 'użycie pamięci po zwolnieniu (use after free)', 'CWE-434' => 'przesłanie niebezpiecznego pliku',
        'CWE-476' => 'odwołanie do pustego wskaźnika', 'CWE-502' => 'niebezpieczna deserializacja', 'CWE-522' => 'niewystarczająco chronione dane logowania', 'CWE-601' => 'otwarte przekierowanie', 'CWE-611' => 'przetwarzanie zewnętrznych encji XML (XXE)',
        'CWE-665' => 'niewłaściwa inicjalizacja', 'CWE-668' => 'udostępnienie zasobu niewłaściwej strefie', 'CWE-732' => 'niewłaściwe uprawnienia zasobu', 'CWE-770' => 'przydział zasobów bez limitu', 'CWE-787' => 'zapis poza buforem',
        'CWE-798' => 'dane logowania zapisane na stałe w kodzie', 'CWE-835' => 'pętla nieskończona', 'CWE-862' => 'brak sprawdzenia uprawnień', 'CWE-863' => 'niewłaściwe sprawdzenie uprawnień', 'CWE-918' => 'server-side request forgery (SSRF)',
    ];
    return isset($names[$cwe]) ? $cwe . ' – ' . $names[$cwe] : $cwe;
}

function cve_reference_label(array $tags): string
{
    $labels = ['Vendor Advisory' => 'biuletyn producenta', 'Patch' => 'poprawka', 'Mitigation' => 'obejście / ograniczenie ryzyka', 'Release Notes' => 'opis wydania', 'Third Party Advisory' => 'opis zewnętrzny'];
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
            <p class="mb-3">Groźne i potwierdzone: <strong><?= (int) $report['alerts'] ?></strong> · mniej groźne albo do weryfikacji: <strong><?= (int) $report['warnings'] ?></strong><?= $report['reviewed'] ? ' · rozpatrzone: <strong>' . (int) $report['reviewed'] . '</strong>' : '' ?><?= $eol && $eol['state'] === 'ended' && !$eol['review'] ? ' <span class="text-muted">(w tym brak wsparcia systemu)</span>' : '' ?></p>
        <?php endif; ?>

        <?php if ($eol): ?>
            <?php $eolReview = $eol['review']; $eolEnded = $eol['state'] === 'ended'; ?>
            <div class="cve-eol cve-eol-<?= $eolReview ? 'reviewed' : e($eol['state']) ?>">
                <p class="mb-1"><i class="fas fa-hourglass-<?= $eolEnded ? 'end' : 'half' ?> mr-1"></i><strong><?= $eolEnded ? 'System bez wsparcia producenta' : 'Wsparcie systemu wkrótce się kończy' ?>: <?= e($eol['label']) ?></strong>
                    <?php if ($eolEnded): ?>
                        – producent przestał wydawać poprawki bezpieczeństwa <strong><?= e($eol['date']) ?></strong>.
                    <?php else: ?>
                        – poprawki bezpieczeństwa będą wydawane do <strong><?= e($eol['date']) ?></strong> (zostało <?= (int) max(0, ceil((strtotime($eol['date']) - time()) / 86400)) ?> dni).
                    <?php endif; ?>
                    <?php if ($eolReview): ?><span class="badge badge-secondary font-weight-normal ml-1"><?= e($states[$eolReview['state']] ?? $eolReview['state']) ?></span><?php endif; ?>
                </p>
                <?php if ($eolEnded): ?>
                    <p class="mb-1"><strong>Jakie jest zagrożenie:</strong> podatności odkryte po tej dacie nie są już w tym systemie naprawiane. Lista poniżej pokazuje tylko to, co da się porównać z bazami – brak pozycji nie oznacza, że system jest bezpieczny, a zaległości będzie z czasem przybywać.</p>
                <?php endif; ?>
                <p class="mb-0"><strong><?= $eolEnded ? 'Jak to usunąć' : 'Co zaplanować' ?>:</strong> <?= e($eol['advice']) ?><?= $eol['extended'] ? ' Płatne wsparcie przedłużone producenta jest dostępne do ' . e($eol['extended']) . '.' : '' ?></p>
                <?php if ($eolEnded): ?>
                    <?php if ($eolReview): ?>
                        <p class="small text-muted mt-2 mb-0">Decyzja: <strong><?= e($states[$eolReview['state']] ?? $eolReview['state']) ?></strong><?= $eolReview['note'] ? ' – ' . e((string) $eolReview['note']) : '' ?> (<?= e((string) $eolReview['reviewed_by']) ?>, <?= e(substr((string) $eolReview['reviewed_at'], 0, 16)) ?>). Brak wsparcia nie wpływa na status urządzenia.</p>
                    <?php endif; ?>
                    <?php if ($canEdit): ?>
                        <form method="post" action="index.php?page=cve" class="form-inline cve-review mt-2">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                            <input type="hidden" name="action" value="review">
                            <input type="hidden" name="entity" value="<?= e($entity) ?>">
                            <input type="hidden" name="cve_id" value="EOL">
                            <label class="small text-muted mr-2">Po sprawdzeniu:</label>
                            <select class="form-control form-control-sm mr-2" name="state" aria-label="Decyzja w sprawie końca wsparcia">
                                <option value=""><?= $eolReview ? 'cofnij decyzję (znów liczy się do statusu)' : '- wybierz -' ?></option>
                                <?php foreach (['mitigated' => 'Zabezpieczone inaczej (np. płatne poprawki, odcięcie od sieci)', 'accepted' => 'Ryzyko zaakceptowane'] as $key => $stateLabel): ?><option value="<?= e($key) ?>" <?= $eolReview && $eolReview['state'] === $key ? 'selected' : '' ?>><?= e($stateLabel) ?></option><?php endforeach; ?>
                            </select>
                            <input class="form-control form-control-sm mr-2 flex-fill" name="note" maxlength="255" placeholder="uzasadnienie, np. termin migracji" value="<?= e((string) ($eolReview['note'] ?? '')) ?>" aria-label="Uzasadnienie">
                            <button class="btn btn-sm btn-default">Zapisz</button>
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
            <h6 class="cve-component"><i class="fas fa-<?= $component['kind'] === 'system' ? 'microchip' : ($isPackages ? 'box-open' : 'cube') ?> mr-1 text-muted"></i><?= e($component['label']) ?>
                <?php if ($component['state'] === 'pending'): ?>
                    <span class="badge badge-secondary font-weight-normal ml-1"><?= $isPackages ? 'baza poprawek tej dystrybucji nie jest jeszcze pobrana' : 'baza tego produktu nie jest jeszcze pobrana' ?></span>
                <?php elseif (!$hits): ?>
                    <span class="badge badge-success font-weight-normal ml-1"><?= $isPackages ? 'wszystkie wydane poprawki bezpieczeństwa są zainstalowane' : 'brak znanych podatności dla tej wersji' ?></span>
                <?php else: ?>
                    <span class="badge badge-light border font-weight-normal ml-1"><?= $isPackages && $elsCount === 0 ? 'podatności z gotową poprawką' : 'podatności' ?>: <?= (int) $total ?></span>
                <?php endif; ?>
                <?php if ($component['mode'] === 'line'): ?><span class="text-muted small font-weight-normal ml-1">– znana jest tylko linia wersji, bez poziomu poprawek</span><?php endif; ?>
                <?php if ($isPackages && $component['state'] !== 'pending'): ?><span class="text-muted small font-weight-normal ml-1">– sprawdzono pakietów: <?= (int) $component['packages'] ?></span><?php endif; ?>
            </h6>
            <?php if ($isPackages && $hits): ?>
                <?php $shown = $total > count($hits) ? ' Pokazano ' . count($hits) . ' najgroźniejszych z ' . (int) $total . '.' : ''; ?>
                <?php if ($elsCount > 0): ?>
                    <p class="small mb-2"><?= $fixable > 0
                        ? 'Aktualizacja systemu (<code>' . $rpmUpdate . '</code>) usunie <strong>' . (int) $fixable . '</strong> z tych podatności – po aktualizacji jądra albo bibliotek potrzebny jest restart usług lub hosta.'
                        : 'Wszystkie poprawki wydane przed końcem wsparcia są zainstalowane – zwykła aktualizacja (<code>' . $rpmUpdate . '</code>) niczego już tu nie zmieni.' ?><?= $shown ?></p>
                    <p class="small text-warning-dark mb-2"><i class="fas fa-exclamation-triangle mr-1"></i><?= $noOwnFix
                        ? '<strong>' . (int) $elsCount . '</strong> podatności Red Hat naprawił dopiero po zakończeniu wsparcia wydania, w płatnym dodatku ELS do RHEL. ' . e($rebuild) . ' tych poprawek nie dostał – <strong>zwykła aktualizacja ich nie usunie</strong>; pozostaje migracja systemu albo płatne poprawki.'
                        : 'Dla <strong>' . (int) $elsCount . '</strong> podatności poprawka jest tylko w płatnym dodatku Extended Life Cycle Support (ELS) – bez niego zwykła aktualizacja ich nie usunie.' ?></p>
                <?php else: ?>
                    <p class="small mb-2"><?= $isRpm ? e($rpmVendor) . ' wydał już poprawki' . (str_starts_with($rebuild, 'Rocky') ? ' (Rocky Linux publikuje je zwykle w ciągu kilku dni po Red Hacie)' : '') : 'Dystrybucja wydała już poprawki' ?> – wystarczy zaktualizować system: <code><?= $isRpm ? $rpmUpdate : 'sudo apt update &amp;&amp; sudo apt upgrade' ?></code>. Po aktualizacji jądra albo bibliotek potrzebny jest restart usług lub hosta; lista odświeży się po następnym skanie.<?= $shown ?></p>
                <?php endif; ?>
                <?php if ($isCentos && $eol && $eol['state'] === 'ended'): ?>
                    <p class="small text-muted mb-2">Repozytoria wydania po końcu wsparcia zostały przeniesione do archiwum <code>vault.centos.org</code> – jeśli <code>yum</code> zgłasza błąd listy serwerów, trzeba wskazać to archiwum w plikach <code>/etc/yum.repos.d/</code>.</p>
                <?php endif; ?>
            <?php endif; ?>
            <?php if ($isPackages && !empty($component['incomplete'])): ?>
                <p class="small text-warning-dark mb-2"><i class="fas fa-exclamation-triangle mr-1"></i><?= $isRpm
                    ? 'Raport pochodzi ze starszego agenta, który nie podaje modułów pakietów (AppStream) – pakiety z modułów nie są oceniane, wynik może być niepełny.'
                    : 'Raport pochodzi ze starszego agenta, który nie podaje pakietów źródłowych – wynik może być niepełny.' ?> Pobierz aktualnego agenta (Skany → Agenci) albo wykonaj skan przez SSH.</p>
            <?php endif; ?>
            <?php foreach ($hits as $hit): ?>
                <?php
                $record = $records[$hit['cve_id']] ?? [];
                [$severityLabel, $severityClass] = cve_severity_meta($hit['severity']);
                $refs = json_decode((string) ($record['refs'] ?? ''), true) ?: [];
                $review = $hit['review'];
                ?>
                <details class="cve-item cve-item-<?= e($review ? 'reviewed' : $hit['level']) ?>" <?= !$review && $hit['level'] === 'alert' && count($hits) <= 3 ? 'open' : '' ?>>
                    <summary>
                        <span class="badge badge-<?= e($severityClass) ?> font-weight-normal"><?= e($severityLabel) ?><?= $hit['score'] !== null ? ' ' . e(number_format((float) $hit['score'], 1)) : '' ?></span>
                        <strong class="cve-id"><?= e($hit['cve_id']) ?></strong>
                        <?php if ($hit['kev']): ?><span class="badge badge-dark font-weight-normal" title="Na liście CISA KEV – podatność jest wykorzystywana w prawdziwych atakach">aktywnie wykorzystywana</span><?php endif; ?>
                        <?php if ($hit['certainty'] !== 'confirmed'): ?><span class="badge badge-light border font-weight-normal">do weryfikacji</span><?php endif; ?>
                        <?php if (!empty($hit['els'])): ?><span class="badge badge-light border font-weight-normal" title="Poprawka wyszła po zakończeniu wsparcia wydania – tylko w płatnym dodatku ELS"><?= $noOwnFix ? 'bez poprawki dla ' . e(preg_replace('/\s+\d+$/', '', $rebuild)) : 'poprawka tylko w ELS' ?></span><?php endif; ?>
                        <?php if ($review): ?><span class="badge badge-secondary font-weight-normal"><?= e($states[$review['state']] ?? $review['state']) ?></span><?php endif; ?>
                        <span class="cve-short text-muted"><?= e(mb_strimwidth((string) ($record['description'] ?? ''), 0, 120, '…')) ?></span>
                    </summary>
                    <div class="cve-item-body">
                        <?php if ($hit['certainty'] !== 'confirmed'): ?>
                            <p class="text-warning-dark mb-2"><i class="fas fa-question-circle mr-1"></i><strong>Do weryfikacji:</strong> <?= e($hit['note'] !== '' ? $hit['note'] : 'dopasowanie nie jest pewne') ?>.</p>
                        <?php endif; ?>
                        <div class="row">
                            <div class="col-lg-6">
                                <h6>Co to za podatność</h6>
                                <p class="cve-description"><?= e((string) ($record['description'] ?? '') !== '' ? (string) $record['description'] : 'Brak opisu w pobranych bazach – pełny opis jest pod odsyłaczem poniżej.') ?></p>
                                <?php if (!empty($record['cwe'])): ?>
                                    <p class="small text-muted mb-2">Rodzaj błędu: <?= e(implode('; ', array_map('cve_cwe_text', explode(',', (string) $record['cwe'])))) ?></p>
                                <?php endif; ?>
                                <p class="small text-muted mb-0">
                                    <?php if (($record['text_source'] ?? '') === 'debian'): ?>
                                        Opis pochodzi z bazy Debiana (po angielsku) ·
                                    <?php elseif (in_array($record['text_source'] ?? '', ['redhat', 'alma'], true)): ?>
                                        Opis pochodzi z biuletynu <?= $record['text_source'] === 'alma' ? 'AlmaLinux' : 'Red Hata' ?> (po angielsku) ·
                                    <?php elseif (!empty($record['description'])): ?>
                                        Opublikowano: <?= e((string) ($record['published'] ?? '')) ?> · opis pochodzi z bazy NVD (po angielsku) ·
                                    <?php endif; ?>
                                    <?php if (($hit['origin'] ?? '') === 'debian'): ?><a href="https://security-tracker.debian.org/tracker/<?= e($hit['cve_id']) ?>" target="_blank" rel="noopener">wpis w Debian Security Tracker</a> ·<?php endif; ?>
                                    <?php if (($hit['origin'] ?? '') === 'ubuntu'): ?><a href="https://ubuntu.com/security/<?= e($hit['cve_id']) ?>" target="_blank" rel="noopener">wpis w Ubuntu Security</a> ·<?php endif; ?>
                                    <?php if (in_array($hit['origin'] ?? '', ['rhel', 'alma'], true)): ?><a href="https://access.redhat.com/security/cve/<?= e($hit['cve_id']) ?>" target="_blank" rel="noopener">wpis w bazie Red Hata</a> ·<?php endif; ?>
                                    <a href="https://nvd.nist.gov/vuln/detail/<?= e($hit['cve_id']) ?>" target="_blank" rel="noopener">pełny wpis w NVD</a></p>
                            </div>
                            <div class="col-lg-6">
                                <h6>Jakie jest zagrożenie</h6>
                                <p class="mb-1">Ważność: <span class="badge badge-<?= e($severityClass) ?> font-weight-normal"><?= e($severityLabel) ?><?= $hit['score'] !== null ? ' ' . e(number_format((float) $hit['score'], 1)) . ' / 10' : '' ?></span></p>
                                <?php if ($hit['kev']): ?>
                                    <p class="mb-1"><i class="fas fa-fire text-danger mr-1"></i><strong>Wykorzystywana w prawdziwych atakach</strong> (lista CISA KEV<?= !empty($record['kev_added']) ? ' od ' . e((string) $record['kev_added']) : '' ?>)<?= !empty($record['kev_name']) ? ': ' . e((string) $record['kev_name']) : '' ?>.</p>
                                <?php endif; ?>
                                <?php if ($hit['severity'] === null): ?>
                                    <p class="small text-muted mb-1">Dystrybucja nie podaje oceny tej podatności<?= cve_nvd_details() ? ', a NVD jeszcze jej nie opublikowało' : ' – ocenę (CVSS) i pełny opis można dociągać z NVD: Wersje i oprogramowanie → Podatności → ustawienia' ?>. Bez oceny podatność liczy się jako Warning.</p>
                                <?php endif; ?>
                                <ul class="cve-threat mb-2">
                                    <?php foreach (cve_vector_text((string) (($record['vector'] ?? '') !== '' ? $record['vector'] : ($hit['vector'] ?? ''))) as $line): ?><li><?= e($line) ?></li><?php endforeach; ?>
                                </ul>
                                <h6>Jak ją usunąć</h6>
                                <ul class="cve-fix mb-0">
                                    <?php if ($isPackages): ?>
                                        <?php if ($isRpm): ?>
                                            <?php $noFix = !empty($hit['els']) && $noOwnFix; ?>
                                            <?php foreach ($hit['packages'] as [$package, $installed, $fixed]): ?>
                                                <li><?= $noFix ? 'Pakiet <strong>' . e($package) . '</strong> – Red Hat naprawił w wersji ' . e($fixed) : '<strong>Zaktualizuj pakiet ' . e($package) . ' do wersji ' . e($fixed) . ' lub nowszej</strong>' ?> <span class="text-muted">(zainstalowana: <?= e($installed) ?>)</span></li>
                                            <?php endforeach; ?>
                                            <?php if (!$noFix): ?><li><code><?= $rpmUpdate ?> <?= e(implode(' ', array_column($hit['packages'], 0))) ?></code></li><?php endif; ?>
                                            <?php if ($hit['note'] !== '' && $hit['certainty'] === 'confirmed'): ?><li class="<?= $noFix ? 'text-warning-dark' : 'text-muted' ?>"><?= e($hit['note']) ?>.</li><?php endif; ?>
                                            <?php if (($hit['advisory'] ?? '') !== ''): ?>
                                                <?php $advisoryUrl = match ($hit['origin'] ?? '') {
                                                    'alma' => 'https://errata.almalinux.org/' . (int) ($component['release'] ?? 0) . '/' . str_replace(':', '-', $hit['advisory']) . '.html',
                                                    default => 'https://access.redhat.com/errata/' . $hit['advisory'],
                                                }; ?>
                                                <li>Biuletyn <?= $rpmVendor === 'Red Hat' ? 'Red Hata' : e($rpmVendor) ?>: <a href="<?= e($advisoryUrl) ?>" target="_blank" rel="noopener"><?= e($hit['advisory']) ?></a></li>
                                            <?php endif; ?>
                                        <?php else: ?>
                                            <?php foreach ($hit['packages'] as [$package, $installed, $fixed, $binaries]): ?>
                                                <li><strong>Zaktualizuj pakiet <?= e($package) ?> do wersji <?= e($fixed) ?> lub nowszej</strong> <span class="text-muted">(zainstalowana: <?= e($installed) ?>)</span>
                                                    <br><code>sudo apt update &amp;&amp; sudo apt install --only-upgrade <?= e(implode(' ', $binaries ?: [$package])) ?></code></li>
                                            <?php endforeach; ?>
                                            <?php if ($hit['note'] !== ''): ?><li class="text-muted"><?= e($hit['note']) ?></li><?php endif; ?>
                                        <?php endif; ?>
                                    <?php elseif ($hit['fix']): ?>
                                        <li><strong>Zaktualizuj <?= e($component['product']) ?> <?= e($hit['fix']) ?>.</strong></li>
                                    <?php else: ?>
                                        <li>NVD nie podaje wersji naprawionej – sprawdź biuletyn producenta poniżej.</li>
                                    <?php endif; ?>
                                    <?php if (!empty($record['kev_action'])): ?><li>Zalecenie CISA: <?= e((string) $record['kev_action']) ?></li><?php endif; ?>
                                    <?php foreach ($refs as $ref): ?>
                                        <li><a href="<?= e($ref['url']) ?>" target="_blank" rel="noopener"><?= e(mb_strimwidth((string) preg_replace('/^https?:\/\//', '', $ref['url']), 0, 70, '…')) ?></a> <span class="text-muted small">(<?= e(cve_reference_label((array) $ref['tags'])) ?>)</span></li>
                                    <?php endforeach; ?>
                                </ul>
                            </div>
                        </div>
                        <?php if ($review): ?>
                            <p class="small text-muted mt-2 mb-1">Decyzja: <strong><?= e($states[$review['state']] ?? $review['state']) ?></strong><?= $review['note'] ? ' – ' . e((string) $review['note']) : '' ?> (<?= e((string) $review['reviewed_by']) ?>, <?= e(substr((string) $review['reviewed_at'], 0, 16)) ?><?= !empty($review['global']) ? ', dla wszystkich urządzeń' : '' ?>). Podatność nie wpływa na status urządzenia.</p>
                        <?php endif; ?>
                        <?php if ($canEdit): ?>
                            <form method="post" action="index.php?page=cve" class="form-inline cve-review mt-2">
                                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                                <input type="hidden" name="action" value="review">
                                <input type="hidden" name="entity" value="<?= e($entity) ?>">
                                <input type="hidden" name="cve_id" value="<?= e($hit['cve_id']) ?>">
                                <label class="small text-muted mr-2">Po sprawdzeniu:</label>
                                <select class="form-control form-control-sm mr-2" name="state" aria-label="Decyzja">
                                    <option value=""><?= $review ? 'cofnij decyzję (znów liczy się do statusu)' : '- wybierz -' ?></option>
                                    <?php foreach ($states as $key => $stateLabel): ?><option value="<?= e($key) ?>" <?= $review && $review['state'] === $key ? 'selected' : '' ?>><?= e($stateLabel) ?></option><?php endforeach; ?>
                                </select>
                                <input class="form-control form-control-sm mr-2 flex-fill" name="note" maxlength="255" placeholder="uzasadnienie (opcjonalnie)" value="<?= e((string) ($review['note'] ?? '')) ?>" aria-label="Uzasadnienie">
                                <?php if (user_has('manage_inventory')): ?>
                                    <label class="small mr-2 mb-0" title="Decyzja obejmie tę podatność na każdym urządzeniu – przydatne, gdy wpis w NVD jest nieaktualny albo nie dotyczy Twojego środowiska"><input type="checkbox" name="for_all" value="1" <?= !empty($review['global']) ? 'checked' : '' ?>> dla wszystkich urządzeń</label>
                                <?php endif; ?>
                                <button class="btn btn-sm btn-default">Zapisz</button>
                            </form>
                        <?php endif; ?>
                    </div>
                </details>
            <?php endforeach; ?>
        <?php endforeach; ?>

        <?php if (!$report['components'] && !$eol): ?>
            <p class="text-muted">W tym urządzeniu nie ma jeszcze niczego, co da się sprawdzić w bazie podatności.</p>
        <?php endif; ?>
        <?php if ($report['skipped']): ?>
            <h6 class="cve-component"><i class="fas fa-info-circle mr-1 text-muted"></i>Nie sprawdzono</h6>
            <ul class="small text-muted mb-0">
                <?php foreach ($report['skipped'] as [$what, $why]): ?><li><strong><?= e($what) ?></strong> – <?= e($why) ?>.</li><?php endforeach; ?>
            </ul>
        <?php endif; ?>
        <p class="small text-muted mt-3 mb-0">Źródła: baza NVD (NIST) dla systemów urządzeń i programów, bazy poprawek Debiana, Ubuntu, Red Hata (RHEL, CentOS, Rocky Linux) i AlmaLinux dla pakietów systemu, lista CISA KEV, wbudowany kalendarz końca wsparcia systemów. „OK” oznacza brak znanych podatności w tych bazach dla sprawdzonych składników – nowe podatności są opisywane z opóźnieniem, a status nie obejmuje konfiguracji urządzenia ani podatności, na które dystrybucja nie wydała jeszcze poprawki.</p>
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
                $groups[$id] ??= ['cve_id' => $hit['cve_id'], 'component' => $component['label'], 'product' => $component['product'], 'fix' => $hit['fix'], 'severity' => $hit['severity'], 'score' => $hit['score'], 'kev' => $hit['kev'], 'level' => 'warning', 'devices' => [], 'uncertain' => 0];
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
                    <div class="inner"><h3><?= (int) $number ?></h3><p><?= e($level === 'none' ? 'nie sprawdzono' : $meta[$level][0]) ?></p></div>
                    <div class="icon"><i class="<?= e($meta[$level][2]) ?>"></i></div>
                </div>
            </div>
        <?php endforeach; ?>
    </div>

    <?php if ($unsupported): ?>
        <div class="card">
            <div class="card-header"><h3 class="card-title"><i class="fas fa-hourglass-end mr-1 text-muted"></i>Systemy bez wsparcia producenta</h3><div class="card-tools text-muted small">urządzeń: <strong><?= count($unsupported) ?></strong></div></div>
            <div class="card-body table-responsive p-0">
                <table class="table table-sm table-hover mb-0">
                    <thead><tr><th>Urządzenie</th><th>System</th><th>Poprawki bezpieczeństwa</th><th>Co zrobić</th></tr></thead>
                    <tbody>
                    <?php foreach ($unsupported as $key => [$device, $eol]): ?>
                        <tr>
                            <td class="text-nowrap"><a class="js-cve-open" href="index.php?page=cve&amp;entity=<?= e(urlencode($key)) ?>"><?= e($device['alias'] ?? $device['name']) ?></a></td>
                            <td class="text-nowrap"><?= e($eol['label']) ?></td>
                            <td class="text-nowrap">
                                <?php if ($eol['state'] === 'ended'): ?><span class="badge badge-warning font-weight-normal">koniec <?= e($eol['date']) ?></span>
                                <?php else: ?><span class="badge badge-light border font-weight-normal">do <?= e($eol['date']) ?></span><?php endif; ?>
                                <?= $eol['review'] ? ' <span class="badge badge-secondary font-weight-normal">rozpatrzone</span>' : '' ?>
                            </td>
                            <td class="small text-muted"><?= e($eol['advice']) ?><?= $eol['extended'] ? ' Płatne wsparcie przedłużone: do ' . e($eol['extended']) . '.' : '' ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    <?php endif; ?>

    <div class="card">
        <div class="card-header"><h3 class="card-title">Podatności w Twoich urządzeniach</h3><div class="card-tools text-muted small">pozycji: <strong><?= (int) $groupsTotal ?></strong><?= $groupsTotal > count($groups) ? ' · pokazano ' . count($groups) . ' najgroźniejszych (komplet: okno urządzenia albo API)' : '' ?></div></div>
        <div class="card-body table-responsive p-0">
            <table class="table table-hover sysmon-data-table" data-view="cve-list" data-title="Podatności" data-page-size="50">
                <thead><tr><th data-col="level">Status</th><th data-col="cve">CVE</th><th data-col="severity">Ważność</th><th data-col="component">Składnik</th><th data-col="devices">Urządzenia</th><th data-col="fix">Jak usunąć</th><th data-col="description">Opis</th></tr></thead>
                <tbody>
                <?php foreach ($groups as $group): ?>
                    <?php
                    $record = $records[$group['cve_id']] ?? [];
                    [$severityLabel, $severityClass] = cve_severity_meta($group['severity']);
                    ?>
                    <tr>
                        <td><span class="badge badge-<?= e($meta[$group['level']][1]) ?> font-weight-normal"><?= e($meta[$group['level']][0]) ?></span><?= $group['uncertain'] ? ' <span class="badge badge-light border font-weight-normal">do weryfikacji</span>' : '' ?></td>
                        <td class="text-nowrap"><a href="https://nvd.nist.gov/vuln/detail/<?= e($group['cve_id']) ?>" target="_blank" rel="noopener"><?= e($group['cve_id']) ?></a><?= $group['kev'] ? ' <span class="badge badge-dark font-weight-normal" title="Wykorzystywana w prawdziwych atakach (CISA KEV)">KEV</span>' : '' ?></td>
                        <td class="text-nowrap" data-export="<?= e($severityLabel . ' ' . $group['score']) ?>"><span class="badge badge-<?= e($severityClass) ?> font-weight-normal"><?= e($severityLabel) ?><?= $group['score'] !== null ? ' ' . e(number_format((float) $group['score'], 1)) : '' ?></span></td>
                        <td class="text-nowrap"><?= e($group['component']) ?></td>
                        <td>
                            <?php foreach ($group['devices'] as $key => $device): ?>
                                <a class="js-cve-open d-block text-nowrap" href="index.php?page=cve&amp;entity=<?= e(urlencode($key)) ?>"><?= e($device['alias'] ?? $device['name']) ?></a>
                            <?php endforeach; ?>
                        </td>
                        <td><?= $group['fix'] ? 'Aktualizacja ' . e($group['fix']) : '<span class="text-muted">sprawdź biuletyn producenta</span>' ?></td>
                        <td class="small text-muted"><?= e(mb_strimwidth((string) ($record['description'] ?? ''), 0, 180, '…')) ?></td>
                    </tr>
                <?php endforeach; ?>
                <?php if (!$groups): ?><tr class="sysmon-note-row"><td colspan="7" class="text-muted">Brak nierozpatrzonych podatności w sprawdzonych urządzeniach.</td></tr><?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <div class="row">
        <div class="col-lg-7">
            <div class="card">
                <div class="card-header"><h3 class="card-title">Pobrane bazy podatności</h3>
                    <div class="card-tools text-muted small"><?= $lastRun !== '' ? 'ostatnie sprawdzenie: ' . e(substr($lastRun, 0, 16)) : 'jeszcze nie pobierano' ?></div>
                </div>
                <div class="card-body table-responsive p-0">
                    <table class="table table-sm table-hover mb-0">
                        <thead><tr><th>Produkt</th><th>Źródło</th><th>Podatności</th><th>Pobrano</th><th>Stan</th></tr></thead>
                        <tbody>
                        <?php foreach ($feeds as $feed): ?>
                            <?php $stateClass = ['ok' => 'success', 'error' => 'danger', 'empty' => 'warning'][$feed['status']] ?? 'secondary'; ?>
                            <tr>
                                <td><strong><?= e($feed['label']) ?></strong></td>
                                <td>
                                    <?php if (cve_feed_is_distro((string) $feed['cpe'])): ?>
                                        <?= e(['debian' => 'Debian Security Tracker', 'ubuntu' => 'Ubuntu Security (OVAL)', 'rhel' => 'Red Hat Security (OVAL)', 'alma' => 'AlmaLinux Errata (OVAL)'][explode(':', (string) $feed['cpe'])[1] ?? ''] ?? 'baza dystrybucji') ?> <span class="text-muted small">– poprawki pakietów</span>
                                    <?php else: ?>
                                        NVD <code><?= e($feed['cpe']) ?></code>
                                    <?php endif; ?>
                                </td>
                                <td><?= (int) $feed['cve_count'] ?></td>
                                <td class="text-muted small"><?= $feed['synced_at'] ? e(substr((string) $feed['synced_at'], 0, 16)) : 'jeszcze nie' ?></td>
                                <td><span class="badge badge-<?= e($stateClass) ?> font-weight-normal"><?= e(['ok' => 'aktualna', 'error' => 'błąd', 'empty' => cve_feed_is_distro((string) $feed['cpe']) ? 'brak danych' : 'brak danych w NVD', 'new' => 'czeka na pobranie'][$feed['status']] ?? $feed['status']) ?></span><?= $feed['requested'] ? ' <span class="badge badge-info font-weight-normal">zlecone</span>' : '' ?>
                                    <?= $feed['message'] ? '<div class="small text-muted text-wrap">' . e((string) $feed['message']) . '</div>' : '' ?></td>
                            </tr>
                        <?php endforeach; ?>
                        <?php if (!$feeds): ?><tr><td colspan="5" class="text-muted">Żadne urządzenie nie ma jeszcze produktu, który da się sprawdzić (np. RouterOS, Cisco IOS, FortiOS, ESXi, host z Debianem, Ubuntu, RHEL, CentOS, AlmaLinux albo Rocky Linux).</td></tr><?php endif; ?>
                        </tbody>
                    </table>
                </div>
                <?php if (user_has('manage_inventory')): ?>
                    <div class="card-footer">
                        <form method="post" action="index.php?page=cve" class="d-inline">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="sync">
                            <button class="btn btn-sm btn-primary" <?= cve_enabled() ? '' : 'disabled' ?>><i class="fas fa-download mr-1"></i>Pobierz teraz</button>
                        </form>
                        <span class="text-muted small ml-2">Pobieranie wykonuje harmonogram w tle (zwykle w ciągu minuty); baza odświeża się sama co <?= (int) cve_interval_hours() ?> h.</span>
                    </div>
                <?php endif; ?>
            </div>
        </div>
        <div class="col-lg-5">
            <div class="card">
                <div class="card-header"><h3 class="card-title">Jak to działa</h3></div>
                <div class="card-body small">
                    <ul class="pl-3 mb-2">
                        <li>System pobiera z bazy <strong>NVD (NIST)</strong> podatności tylko tych produktów, które są w ewidencji. Do NVD wysyłana jest sama nazwa produktu – <strong>wersje i dane urządzeń zostają u Ciebie</strong>, dopasowanie wersji odbywa się lokalnie.</li>
                        <li>Hosty z <strong>Debianem, Ubuntu, RHEL, CentOS, AlmaLinux i Rocky Linux</strong>: lista zainstalowanych pakietów jest porównywana z bazą poprawek dystrybucji (pobieraną w całości). Status pokazuje podatności, na które poprawka już wyszła, a host jej nie ma.</li>
                        <li><strong>System bez wsparcia producenta</strong> (np. CentOS 7, ESXi 6.7) liczy się jako ostrzeżenie: nowe podatności nie są w nim już naprawiane. Okno urządzenia podaje datę i co z tym zrobić.</li>
                        <li><span class="badge badge-danger font-weight-normal">Alert</span> – potwierdzona podatność o ważności wysokiej lub krytycznej albo aktywnie wykorzystywana w atakach.</li>
                        <li><span class="badge badge-warning font-weight-normal">Warning</span> – podatności o mniejszej ważności albo „do weryfikacji” (zależne od modelu, poziomu poprawek).</li>
                        <li><span class="badge badge-success font-weight-normal">OK</span> – sprawdzono i nie ma znanych podatności dla tej wersji.</li>
                        <li>Po sprawdzeniu podatność można oznaczyć jako „nie dotyczy”, „zabezpieczone inaczej” albo „ryzyko zaakceptowane” – przestaje wtedy wpływać na status.</li>
                    </ul>
                    <?php if ($isAdmin): ?>
                        <form method="post" action="index.php?page=cve">
                            <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>"><input type="hidden" name="action" value="settings">
                            <div class="custom-control custom-switch mb-2">
                                <input type="checkbox" class="custom-control-input" id="cve-enabled" name="enabled" value="1" <?= cve_enabled() ? 'checked' : '' ?>>
                                <label class="custom-control-label" for="cve-enabled">Pobieraj bazę podatności z NVD</label>
                            </div>
                            <div class="custom-control custom-switch mb-2">
                                <input type="checkbox" class="custom-control-input" id="cve-details" name="nvd_details" value="1" <?= cve_nvd_details() ? 'checked' : '' ?>>
                                <label class="custom-control-label" for="cve-details">Dociągaj z NVD ocenę (CVSS) i pełny opis podatności znalezionych w pakietach</label>
                                <div class="text-muted">Debian nie podaje ocen, więc bez tej opcji jego podatności są najwyżej Warning (Alert tylko dla wykorzystywanych w atakach). Po włączeniu do NVD trafia <strong>numer CVE</strong> każdej znalezionej podatności – bez nazw hostów, pakietów i wersji.</div>
                            </div>
                            <div class="form-row">
                                <div class="col-5 form-group mb-2"><label for="cve-hours" class="mb-1">Odświeżaj co (godzin)</label><input class="form-control form-control-sm" type="number" min="6" max="720" id="cve-hours" name="interval_hours" value="<?= (int) cve_interval_hours() ?>"></div>
                                <div class="col-7 form-group mb-2"><label for="cve-key" class="mb-1">Klucz API NVD (opcjonalnie)</label><input class="form-control form-control-sm" type="password" id="cve-key" name="nvd_key" autocomplete="new-password" placeholder="<?= cve_nvd_key() !== '' ? 'zapisany – zostaw puste = bez zmian' : 'bez klucza: wolniej, ale działa' ?>"></div>
                            </div>
                            <button class="btn btn-sm btn-default">Zapisz</button>
                        </form>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}
