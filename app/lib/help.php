<?php

/**
 * Pomoc: dokumentacja użytkownika w panelu.
 * Tematy to pliki Markdown w app/help/ (kolejność = nazwa pliku, np. 04-skanowanie.md). Pierwsza linia "# Tytuł",
 * druga - komentarz z opisem:  <!-- grupa: Skanowanie | strony: agent_hosts, discovery | opis: jedno zdanie -->
 * "strony" to klucze pozycji menu / typy list, z których ikona "?" w górnym pasku prowadzi do tego tematu.
 * Dopisanie tematu = dodanie pliku; pojawia się w menu Pomocy i w wyszukiwarce bez zmian w kodzie.
 * Tłumaczenie: app/help/<język>/<ta sama nazwa pliku>, z tą samą liczbą nagłówków w tej samej kolejności - identyfikatory
 * sekcji (odnośniki "help:temat#sekcja") i "strony" są zawsze z wersji polskiej. Bez pliku tłumaczenia temat jest po polsku.
 */

function help_slugify(string $text): string
{
    return trim(strtolower((string) preg_replace('/[^a-zA-Z0-9]+/', '-', sysmon_ascii($text))), '-');
}

/** Wszystkie tematy: [slug => ['slug', 'title', 'group', 'pages', 'summary', 'markdown']]. */
function help_topics(): array
{
    static $topics = null;
    if ($topics !== null) {
        return $topics;
    }
    $topics = [];
    $files = glob(dirname(__DIR__) . '/help/*.md') ?: [];
    sort($files);
    foreach ($files as $file) {
        $source = (string) file_get_contents($file);
        $markdown = $source;
        foreach (i18n_lang() !== 'pl' ? [i18n_lang(), 'en'] : [] as $lang) {
            if (is_file($translated = dirname($file) . '/' . $lang . '/' . basename($file))) {
                $markdown = (string) file_get_contents($translated);
                break;
            }
        }
        $slug = (string) preg_replace('/^\d+[a-z]?-/', '', basename($file, '.md'));
        $title = preg_match('/^#\s+(.+)$/m', $markdown, $m) ? trim($m[1]) : $slug;
        $meta = ['grupa' => t('Pomoc'), 'strony' => '', 'opis' => ''];
        if (preg_match('/<!--(.*?)-->/s', $markdown, $m)) {
            foreach (explode('|', $m[1]) as $part) {
                if (str_contains($part, ':')) {
                    [$key, $value] = array_map('trim', explode(':', $part, 2));
                    $meta[mb_strtolower($key)] = $value;
                }
            }
        }
        if ($markdown !== $source && preg_match('/<!--.*?\bstrony:([^|]*)\|/s', $source, $m)) {
            $meta['strony'] = trim($m[1]);
        }
        $body = (string) preg_replace('/<!--.*?-->\s*/s', '', (string) preg_replace('/^#[ \t]+[^\n]+\n/m', '', $markdown, 1), 1);
        $topics[$slug] = [
            'slug' => $slug, 'title' => $title, 'group' => $meta['grupa'], 'summary' => $meta['opis'],
            'pages' => array_values(array_filter(array_map('trim', explode(',', $meta['strony'])))), 'markdown' => trim($body),
            'ids' => $markdown !== $source ? help_heading_ids($source) : [],
        ];
    }
    return $topics;
}

/** Identyfikatory nagłówków ## i ### w kolejności (z polskiej wersji tematu), poza blokami kodu. */
function help_heading_ids(string $markdown): array
{
    $ids = [];
    $markdown = (string) preg_replace('/^```.*?^```/ms', '', str_replace("\r", '', $markdown));
    preg_match_all('/^#{2,3}[ \t]+(.+)$/m', $markdown, $m);
    foreach ($m[1] as $title) {
        $id = help_slugify(trim($title)) ?: 'sekcja';
        while (in_array($id, $ids, true)) {
            $id .= '-2';
        }
        $ids[] = $id;
    }
    return $ids;
}

function help_url(string $slug = '', string $anchor = ''): string
{
    return 'index.php?page=help' . ($slug !== '' ? '&topic=' . urlencode($slug) : '') . ($anchor !== '' ? '#' . $anchor : '');
}

/** Temat pasujący do bieżącej strony (ikona "?" w górnym pasku); pusty = spis treści Pomocy. */
function help_topic_for_page(?string $active): string
{
    if ($active === null || $active === '') {
        return '';
    }
    foreach (help_topics() as $topic) {
        if (in_array($active, $topic['pages'], true)) {
            return $topic['slug'];
        }
    }
    return function_exists('entity_definition') && entity_definition($active) && isset(help_topics()['ewidencja']) ? 'ewidencja' : '';
}

/** Formatowanie w linii: `kod`, **pogrubienie**, [tekst](adres); adres "help:temat" prowadzi do innego tematu Pomocy. */
function help_inline(string $text): string
{
    $codes = [];
    $text = (string) preg_replace_callback('/`([^`]+)`/', function ($m) use (&$codes) {
        $codes[] = '<code>' . e($m[1]) . '</code>';
        return "\x01" . (count($codes) - 1) . "\x02";
    }, $text);
    $text = e($text);
    $text = (string) preg_replace('/\*\*(.+?)\*\*/u', '<strong>$1</strong>', $text);
    $text = (string) preg_replace_callback('/\[([^\]]+)\]\(([^)\s]+)\)/u', function ($m) {
        $url = html_entity_decode($m[2], ENT_QUOTES, 'UTF-8');
        if (str_starts_with($url, 'help:')) {
            [$slug, $anchor] = array_pad(explode('#', substr($url, 5), 2), 2, '');
            $url = help_url($slug, $anchor);
        } elseif (!preg_match('/^(index\.php|https?:\/\/|#|mailto:)/', $url)) {
            return $m[0];
        }
        $external = preg_match('/^https?:\/\//', $url) ? ' target="_blank" rel="noopener"' : '';
        return '<a href="' . e($url) . '"' . $external . '>' . $m[1] . '</a>';
    }, $text);
    return (string) preg_replace_callback('/\x01(\d+)\x02/', fn ($m) => $codes[(int) $m[1]], $text);
}

/**
 * Markdown → HTML (podzbiór używany w Pomocy: nagłówki ## i ###, akapity, listy z jednym poziomem zagnieżdżenia,
 * tabele, bloki kodu, cytat jako wyróżniona uwaga). Zwraca [html, sekcje], sekcje: [['id', 'title', 'level', 'text']].
 */
function help_render(string $markdown, array $ids = []): array
{
    // Jawne \n zamiast \R: w trybie bajtowym \R łapie też bajt 0x85, czyli drugą połowę litery "ą".
    $lines = explode("\n", str_replace(["\r\n", "\r"], "\n", $markdown));
    $html = '';
    $sections = [['id' => '', 'title' => '', 'level' => 1, 'text' => '']];
    $usedIds = [];
    $paragraph = [];
    $list = null;       // ['type' => 'ul'|'ol', 'items' => [[tekst, [podpunkty]]]]
    $flushParagraph = function () use (&$paragraph, &$html, &$sections) {
        if ($paragraph) {
            $text = implode(' ', $paragraph);
            $html .= '<p>' . help_inline($text) . '</p>';
            $sections[count($sections) - 1]['text'] .= ' ' . $text;
            $paragraph = [];
        }
    };
    $flushList = function () use (&$list, &$html, &$sections) {
        if ($list === null) {
            return;
        }
        $html .= '<' . $list['type'] . '>';
        foreach ($list['items'] as [$text, $children]) {
            $html .= '<li>' . help_inline($text);
            $sections[count($sections) - 1]['text'] .= ' ' . $text;
            if ($children) {
                $html .= '<ul>';
                foreach ($children as $child) {
                    $html .= '<li>' . help_inline($child) . '</li>';
                    $sections[count($sections) - 1]['text'] .= ' ' . $child;
                }
                $html .= '</ul>';
            }
            $html .= '</li>';
        }
        $html .= '</' . $list['type'] . '>';
        $list = null;
    };
    $count = count($lines);
    for ($i = 0; $i < $count; $i++) {
        $line = rtrim($lines[$i]);
        if (preg_match('/^```/', $line)) {
            $flushParagraph();
            $flushList();
            $code = [];
            for ($i++; $i < $count && !preg_match('/^```/', $lines[$i]); $i++) {
                $code[] = $lines[$i];
            }
            $html .= '<pre class="code-box"><code>' . e(implode("\n", $code)) . '</code></pre>';
            $sections[count($sections) - 1]['text'] .= ' ' . implode(' ', $code);
            continue;
        }
        if (preg_match('/^(#{2,3})\s+(.+)$/', $line, $m)) {
            $flushParagraph();
            $flushList();
            $level = strlen($m[1]);
            $title = trim($m[2]);
            $id = $ids[count($sections) - 1] ?? (help_slugify($title) ?: 'sekcja');
            while (isset($usedIds[$id])) {
                $id .= '-2';
            }
            $usedIds[$id] = true;
            $html .= '<h' . ($level + 2) . ' id="' . e($id) . '">' . help_inline($title) . '</h' . ($level + 2) . '>';
            $sections[] = ['id' => $id, 'title' => $title, 'level' => $level, 'text' => ''];
            continue;
        }
        if (preg_match('/^\|.*\|$/', $line)) {
            $flushParagraph();
            $flushList();
            $rows = [];
            for (; $i < $count && preg_match('/^\|.*\|$/', rtrim($lines[$i])); $i++) {
                $rows[] = array_map('trim', explode('|', trim(rtrim($lines[$i]), '|')));
            }
            $i--;
            $head = array_shift($rows);
            if ($rows && !array_filter($rows[0], fn ($cell) => !preg_match('/^:?-{2,}:?$/', $cell))) {
                array_shift($rows);
            }
            $html .= '<div class="table-responsive"><table class="table table-sm table-bordered help-table"><thead><tr>';
            foreach ($head as $cell) {
                $html .= '<th>' . help_inline($cell) . '</th>';
            }
            $html .= '</tr></thead><tbody>';
            foreach ($rows as $row) {
                $html .= '<tr>';
                foreach ($row as $cell) {
                    $html .= '<td>' . help_inline($cell) . '</td>';
                }
                $html .= '</tr>';
                $sections[count($sections) - 1]['text'] .= ' ' . implode(' ', $row);
            }
            $html .= '</tbody></table></div>';
            continue;
        }
        if (preg_match('/^>\s?(.*)$/', $line, $m)) {
            $flushParagraph();
            $flushList();
            $quote = [$m[1]];
            for ($i++; $i < $count && preg_match('/^>\s?(.*)$/', rtrim($lines[$i]), $q); $i++) {
                $quote[] = $q[1];
            }
            $i--;
            $text = implode(' ', $quote);
            $html .= '<div class="help-note"><i class="fas fa-info-circle mr-2"></i><div>' . help_inline($text) . '</div></div>';
            $sections[count($sections) - 1]['text'] .= ' ' . $text;
            continue;
        }
        if (preg_match('/^(\s*)(-|\d+\.)\s+(.+)$/', $line, $m)) {
            $flushParagraph();
            $type = $m[2] === '-' ? 'ul' : 'ol';
            if (strlen($m[1]) >= 2 && $list !== null && $list['items']) {
                $list['items'][count($list['items']) - 1][1][] = $m[3];
                continue;
            }
            if ($list !== null && $list['type'] !== $type) {
                $flushList();
            }
            $list ??= ['type' => $type, 'items' => []];
            $list['items'][] = [$m[3], []];
            continue;
        }
        if (trim($line) === '') {
            $flushParagraph();
            $flushList();
            continue;
        }
        if ($list !== null && preg_match('/^\s{2,}\S/', $line)) {
            // dalszy ciąg punktu listy
            $last = count($list['items']) - 1;
            if ($list['items'][$last][1]) {
                $list['items'][$last][1][count($list['items'][$last][1]) - 1] .= ' ' . trim($line);
            } else {
                $list['items'][$last][0] .= ' ' . trim($line);
            }
            continue;
        }
        $flushList();
        $paragraph[] = trim($line);
    }
    $flushParagraph();
    $flushList();
    return [$html, $sections];
}

function help_plain(string $text): string
{
    return trim((string) preg_replace('/\s+/', ' ', str_replace(['`', '**'], '', (string) preg_replace('/\[([^\]]+)\]\([^)]+\)/', '$1', $text))));
}

/**
 * Szuka frazy w Pomocy (wszystkie słowa muszą wystąpić w sekcji). Wynik: [['topic', 'title', 'section', 'anchor', 'snippet', 'score']],
 * najtrafniejsze najpierw - trafienie w tytule tematu albo sekcji liczy się wyżej niż w treści.
 */
function help_search(string $q, int $limit = 20): array
{
    $words = array_values(array_filter(preg_split('/\s+/u', mb_strtolower(trim($q))) ?: [], fn ($word) => mb_strlen($word) >= 2));
    if (!$words) {
        return [];
    }
    // Odmiana: dłuższe słowa dopasowujemy bez ostatniej litery ("sonda" znajduje też "sondy", "sondzie").
    $stems = array_map(fn ($word) => mb_strlen($word) >= 5 ? mb_substr($word, 0, -1) : $word, $words);
    $results = [];
    foreach (help_topics() as $topic) {
        [, $sections] = help_render($topic['markdown'], $topic['ids']);
        $topicTitle = mb_strtolower($topic['title']);
        $summary = mb_strtolower($topic['summary']);
        foreach ($sections as $section) {
            $text = help_plain($section['text']);
            $sectionTitle = mb_strtolower($section['title']);
            $body = mb_strtolower($text);
            $score = 0;
            foreach ($stems as $stem) {
                $inSection = $sectionTitle !== '' && str_contains($sectionTitle, $stem);
                $inTopic = str_contains($topicTitle, $stem);
                if (!$inSection && !$inTopic && !str_contains($summary, $stem) && !str_contains($body, $stem)) {
                    continue 2;     // każde słowo musi wystąpić
                }
                // Trafienie w tytule sekcji waży najwięcej, potem tytuł tematu, opis, treść.
                $score += $inSection ? 30 + ($inTopic ? 10 : 0) : ($inTopic ? 20 : (str_contains($summary, $stem) ? 10 : 5));
                if ($sectionTitle === '' && $inTopic) {
                    $score += 5;     // wstęp tematu, którego tytuł pasuje
                }
            }
            $pos = mb_stripos($text, $stems[0]);
            $start = max(0, ($pos === false ? 0 : $pos) - 60);
            $snippet = ($start > 0 ? '…' : '') . mb_substr($text, $start, 180) . (mb_strlen($text) > $start + 180 ? '…' : '');
            $results[] = ['topic' => $topic['slug'], 'title' => $topic['title'], 'section' => $section['title'], 'anchor' => $section['id'], 'snippet' => $snippet, 'score' => $score];
        }
    }
    usort($results, fn ($a, $b) => [$b['score'], $a['title'], $a['section']] <=> [$a['score'], $b['title'], $b['section']]);
    return array_slice($results, 0, $limit);
}

function help_highlight(string $text, string $q): string
{
    $html = e($text);
    foreach (array_filter(preg_split('/\s+/u', trim($q)) ?: [], fn ($word) => mb_strlen($word) >= 2) as $word) {
        $stem = mb_strlen($word) >= 5 ? mb_substr($word, 0, -1) : $word;
        $html = (string) preg_replace('/(' . preg_quote(e($stem), '/') . '[\p{L}]{0,3})/iu', '<mark>$1</mark>', $html);
    }
    return $html;
}

function render_help_page(string $slug, string $q): string
{
    $topics = help_topics();
    $topic = $topics[$slug] ?? null;
    $menu = function_exists('search_menu_paths') ? search_menu_paths() : [];
    $groups = [];
    foreach ($topics as $item) {
        $groups[$item['group']][] = $item;
    }

    ob_start();
    ?>
    <div class="row help-page">
        <div class="col-lg-3">
            <div class="card help-nav">
                <div class="card-body p-2">
                    <form method="get" action="index.php" role="search" class="mb-2">
                        <input type="hidden" name="page" value="help">
                        <div class="input-group input-group-sm">
                            <input class="form-control" type="search" name="q" value="<?= e($q) ?>" placeholder="<?= te('Szukaj w pomocy…') ?>" aria-label="<?= te('Szukaj w pomocy') ?>">
                            <div class="input-group-append"><button class="btn btn-default" aria-label="<?= te('Szukaj') ?>"><i class="fas fa-search"></i></button></div>
                        </div>
                    </form>
                    <?php foreach ($groups as $groupName => $items): ?>
                        <div class="help-nav-group"><?= e($groupName) ?></div>
                        <?php foreach ($items as $item): ?>
                            <a class="help-nav-item <?= $topic && $item['slug'] === $topic['slug'] && $q === '' ? 'active' : '' ?>" href="<?= e(help_url($item['slug'])) ?>"><?= e($item['title']) ?></a>
                        <?php endforeach; ?>
                    <?php endforeach; ?>
                </div>
            </div>
        </div>
        <div class="col-lg-9">
            <?php if ($q !== ''): ?>
                <?php $found = help_search($q, 40); ?>
                <div class="card">
                    <div class="card-header"><h3 class="card-title"><?= te('Wyniki dla') ?> <?= te('„') ?><?= e($q) ?><?= te('”') ?>: <?= count($found) ?></h3></div>
                    <div class="card-body">
                        <?php foreach ($found as $hit): ?>
                            <div class="help-hit">
                                <a href="<?= e(help_url($hit['topic'], $hit['anchor'])) ?>"><strong><?= help_highlight($hit['title'] . ($hit['section'] !== '' ? ' → ' . $hit['section'] : ''), $q) ?></strong></a>
                                <div class="text-muted small"><?= help_highlight($hit['snippet'], $q) ?></div>
                            </div>
                        <?php endforeach; ?>
                        <?php if (!$found): ?><p class="text-muted mb-0"><?= te('Nic nie znaleziono. Spróbuj krótszego słowa albo przejrzyj tematy po lewej.') ?></p><?php endif; ?>
                    </div>
                </div>
            <?php elseif ($topic): ?>
                <?php [$html, $sections] = help_render($topic['markdown'], $topic['ids']); $toc = array_values(array_filter($sections, fn ($section) => $section['level'] === 2)); ?>
                <div class="card">
                    <div class="card-body help-content">
                        <div class="d-flex flex-wrap align-items-start mb-2">
                            <div class="mr-3">
                                <h2 class="help-title"><?= e($topic['title']) ?></h2>
                                <?php if ($topic['summary'] !== ''): ?><p class="text-muted mb-2"><?= e($topic['summary']) ?></p><?php endif; ?>
                            </div>
                            <div class="ml-auto help-open">
                                <?php foreach ($topic['pages'] as $pageKey): ?>
                                    <?php if (isset($menu[$pageKey])): ?><a class="btn btn-sm btn-default mb-1" href="<?= e($menu[$pageKey]['url']) ?>"><i class="<?= e($menu[$pageKey]['icon']) ?> mr-1"></i><?= e($menu[$pageKey]['label']) ?></a><?php endif; ?>
                                <?php endforeach; ?>
                            </div>
                        </div>
                        <?php if (count($toc) > 2): ?>
                            <div class="help-toc"><strong><?= te('W tym temacie:') ?></strong>
                                <?php foreach ($toc as $index => $section): ?><?= $index ? ' · ' : ' ' ?><a href="#<?= e($section['id']) ?>"><?= e(help_plain($section['title'])) ?></a><?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                        <?= $html ?>
                    </div>
                </div>
            <?php else: ?>
                <div class="card">
                    <div class="card-body help-content">
                        <h2 class="help-title"><?= te('Pomoc') ?></h2>
                        <p class="text-muted"><?= te('Dokumentacja wszystkich części systemu: co do czego służy i jak tego użyć. Ikona') ?> <i class="far fa-question-circle"></i> <?= th('w górnym pasku otwiera temat pasujący do strony, na której jesteś, a wyszukiwarka u góry (skrót <code>/</code>) przeszukuje także Pomoc.') ?></p>
                        <?php foreach ($groups as $groupName => $items): ?>
                            <h4><?= e($groupName) ?></h4>
                            <div class="row">
                                <?php foreach ($items as $item): ?>
                                    <div class="col-md-6 mb-2">
                                        <a class="help-card" href="<?= e(help_url($item['slug'])) ?>"><strong><?= e($item['title']) ?></strong><span><?= e($item['summary']) ?></span></a>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            <?php endif; ?>
        </div>
    </div>
    <?php
    return (string) ob_get_clean();
}
