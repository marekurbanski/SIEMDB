<?php

/**
 * Teksty interfejsu i języki.
 *
 * W kodzie stoi tekst polski - jest zarazem kluczem tłumaczenia:
 *   t('Zapisano {n} wierszy', ['n' => 5])   zwykły tekst (nieuciekany)
 *   te('Wykryte hosty')                     to samo, gotowe do wstawienia w HTML
 *   th('Wpisz <strong>hasło</strong>')      tekst z prostymi znacznikami (strong, em, b, i, u, code, kbd, small, br)
 *   tf('Pokaż {n} więcej', ['n' => $html])  jak th(), ale wstawki są gotowym HTML-em (ucieka je wywołujący)
 *   tj('Usunąć wpis?')                      napis dla JavaScriptu w atrybucie: onsubmit="return confirm(...)"
 *   T('Eksport'), TE('Eksport')             w plikach JavaScript (TE - do sklejania HTML)
 *
 * Tłumaczenia fabryczne: app/lang/<kod>.php (aktualizowane razem z portalem). W bazie (tabela translations) są tylko
 * poprawki wpisane przez użytkowników; mają pierwszeństwo, także dla polskiego. Brak tłumaczenia = tekst polski.
 * Listę wszystkich tekstów (app/lang/_sources.php) odświeża: php app/cli/lang-scan.php
 *
 * Nie tłumaczymy tego, co trafia do bazy i logów - zapis nie może zależeć od języka osoby, która akurat kliknęła.
 */

const I18N_DEFAULT = 'pl';
const I18N_TAGS = 'strong|em|b|i|u|code|kbd|small|br';

function migrate_i18n(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS translations (
        lang VARCHAR(10) NOT NULL,
        source_hash CHAR(32) CHARACTER SET ascii NOT NULL,
        source TEXT NOT NULL,
        text TEXT NOT NULL,
        updated_by INT NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        PRIMARY KEY (lang, source_hash)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    foreach (['lang' => 'VARCHAR(10) NULL', 'can_translate' => 'TINYINT(1) NOT NULL DEFAULT 0'] as $column => $type) {
        if (!$pdo->query("SHOW COLUMNS FROM users LIKE '{$column}'")->fetch()) {
            $pdo->exec("ALTER TABLE users ADD COLUMN {$column} {$type}");
        }
    }
}

/* ====================== Języki ====================== */

/** Dostępne języki: [kod => ['name' => nazwa własna, 'flag' => svg]]. Nowy język = nowy plik app/lang/<kod>.php. */
function i18n_languages(): array
{
    static $out = null;
    if ($out === null) {
        $out = [I18N_DEFAULT => ['name' => 'Polski', 'flag' => '<rect width="16" height="11" fill="#fff"/><rect y="5.5" width="16" height="5.5" fill="#dc143c"/>']];
        foreach (glob(dirname(__DIR__) . '/lang/*.php') ?: [] as $file) {
            $code = basename($file, '.php');
            if ($code[0] !== '_') {
                $out[$code] = ['name' => i18n_file($code)['name'] ?? $code, 'flag' => i18n_file($code)['flag'] ?? ''];
            }
        }
    }
    return $out;
}

/** Plik języka: ['name', 'flag', 'phrases' => [tekst polski => tłumaczenie]]. */
function i18n_file(string $lang): array
{
    static $cache = [];
    if (!isset($cache[$lang])) {
        $file = dirname(__DIR__) . '/lang/' . $lang . '.php';
        $cache[$lang] = $lang !== I18N_DEFAULT && preg_match('/^[a-z]{2}(-[a-z]{2})?$/', $lang) && is_file($file) ? (array) require $file : [];
    }
    return $cache[$lang];
}

/** Język bieżącej osoby: konto, potem ciasteczko (strona logowania), potem polski. Zadania w tle zawsze po polsku. */
function i18n_lang(): string
{
    if (isset($GLOBALS['sysmon_lang'])) {
        return $GLOBALS['sysmon_lang'];
    }
    $lang = '';
    if (PHP_SAPI !== 'cli') {
        if (current_user()) {
            $lang = (string) (current_user_record()['lang'] ?? '');
        }
        $lang = $lang ?: (string) ($_COOKIE['sysmon_lang'] ?? '');
    }
    return $GLOBALS['sysmon_lang'] = isset(i18n_languages()[$lang]) ? $lang : I18N_DEFAULT;
}

function i18n_set_lang(string $lang): bool
{
    if (!isset(i18n_languages()[$lang])) {
        return false;
    }
    setcookie('sysmon_lang', $lang, ['expires' => time() + 31536000, 'path' => '/', 'samesite' => 'Lax', 'httponly' => true]);
    if ($user = current_user()) {
        db()->prepare('UPDATE users SET lang = ? WHERE id = ?')->execute([$lang, (int) $user['id']]);
    }
    return true;
}

/** Wykonuje funkcję w podanym języku (wiadomości wysyłane w tle, w języku odbiorcy albo powiadomienia). */
function i18n_with(string $lang, callable $fn): mixed
{
    $previous = $GLOBALS['sysmon_lang'] ?? null;
    $GLOBALS['sysmon_lang'] = isset(i18n_languages()[$lang]) ? $lang : I18N_DEFAULT;
    try {
        return $fn();
    } finally {
        $GLOBALS['sysmon_lang'] = $previous;
        if ($previous === null) {
            unset($GLOBALS['sysmon_lang']);
        }
    }
}

/* ====================== Tłumaczenie ====================== */

function i18n_key(string $source): string
{
    return md5($source);
}

/** Poprawki użytkowników dla języka: [tekst polski => tekst]. */
function i18n_overrides(string $lang, bool $refresh = false): array
{
    static $cache = [];
    if (!isset($cache[$lang]) || $refresh) {
        $cache[$lang] = [];
        if (PHP_SAPI !== 'cli' || defined('SYSMON_I18N_CLI')) {
            try {
                $stmt = db()->prepare('SELECT source, text FROM translations WHERE lang = ?');
                $stmt->execute([$lang]);
                $cache[$lang] = $stmt->fetchAll(PDO::FETCH_KEY_PAIR);
            } catch (Throwable $e) {
                // tabela jeszcze nie istnieje (pierwsza migracja) - teksty fabryczne
            }
        }
    }
    return $cache[$lang];
}

/** Tłumaczenie fabryczne; '' = brak. */
function i18n_factory(string $source, string $lang): string
{
    return $lang === I18N_DEFAULT ? $source : (string) (i18n_file($lang)['phrases'][$source] ?? '');
}

function t(string $source, array $params = []): string
{
    if ($source === '') {
        return '';
    }
    $lang = i18n_lang();
    $text = i18n_overrides($lang)[$source] ?? (i18n_factory($source, $lang) ?: ($lang !== I18N_DEFAULT ? i18n_factory($source, 'en') : '') ?: $source);     // nowy tekst bez tłumaczenia: po angielsku
    if ($params) {
        $map = [];
        foreach ($params as $name => $value) {
            $map['{' . $name . '}'] = (string) $value;
        }
        $text = strtr($text, $map);
    }
    if (!empty($GLOBALS['sysmon_i18n_collect'])) {
        $GLOBALS['sysmon_i18n_used'][$source][$text] = true;
    }
    return $text;
}

function te(string $source, array $params = []): string
{
    return e(t($source, $params));
}

/** Tekst z prostymi znacznikami bez atrybutów; wszystko inne jest uciekane, także to, co wpisze użytkownik w poprawce. */
function th(string $source, array $params = []): string
{
    return preg_replace('~&lt;(/?(?:' . I18N_TAGS . '))&gt;~', '<$1>', e(t($source, $params)));
}

/** Tekst z wstawkami, które są już gotowym HTML-em (np. e($nazwa) albo odsyłacz). Sam tekst jest uciekany jak w th(). */
function tf(string $source, array $html = []): string
{
    $map = [];
    foreach ($html as $name => $value) {
        $map['{' . $name . '}'] = (string) $value;
    }
    if (!empty($GLOBALS['sysmon_i18n_collect'])) {
        t($source, array_map(fn ($v) => html_entity_decode(strip_tags((string) $v), ENT_QUOTES | ENT_HTML5, 'UTF-8'), $html));
    }
    return strtr(th($source), $map);
}

/** Znak dziesiętny w liczbach na ekranie: po polsku przecinek, niemiecku, hiszpańsku i francusku przecinek, po angielsku kropka. */
function i18n_dec(): string
{
    return i18n_lang() === 'en' ? '.' : ',';
}

/** Napis JavaScript (z cudzysłowami) do wstawienia w atrybut HTML. */
function tj(string $source, array $params = []): string
{
    return e((string) json_encode(t($source, $params), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP));
}

/** Oznacza tekst do listy tłumaczeń, nie zmieniając go (stałe i tablice tłumaczone dopiero przy wyświetlaniu przez t($zmienna)). */
function tm(string $source): string
{
    return $source;
}

/** Tłumaczy etykiety w definicjach elementów (tytuły, nazwy pól, opcje list). Klucze i wartości w bazie bez zmian. */
function i18n_definitions(array $defs): array
{
    $walk = function (array $node, bool $all) use (&$walk): array {
        foreach ($node as $key => $value) {
            if (is_array($value)) {
                $node[$key] = $walk($value, $key === 'options' || $key === 'column_labels');
            } elseif (is_string($value) && ($all || in_array($key, ['title', 'singular', 'label', 'list_label', 'placeholder', 'help'], true))) {
                $node[$key] = t($value);
            }
        }
        return $node;
    };
    return $walk($defs, false);
}

/* ====================== Lista tekstów i poprawki ====================== */

/** Wszystkie teksty znane portalowi: [tekst polski => [pliki, w których występuje]]. */
function i18n_sources(): array
{
    static $cache = null;
    $file = dirname(__DIR__) . '/lang/_sources.php';
    return $cache ??= is_file($file) ? (array) require $file : [];
}

/** Teksty używane w JavaScripcie, w bieżącym języku - tylko te, które różnią się od polskich. */
function i18n_js_phrases(): array
{
    $lang = i18n_lang();
    $out = [];
    foreach (i18n_sources() as $source => $files) {
        if (preg_grep('/\.js$/', $files)) {
            $text = i18n_overrides($lang)[$source] ?? (i18n_factory((string) $source, $lang) ?: $source);
            if ($text !== (string) $source) {
                $out[$source] = $text;
            }
        }
    }
    return $out;
}

function i18n_placeholders(string $text): array
{
    preg_match_all('/\{[a-z_]+\}/', $text, $m);
    $found = array_values(array_unique($m[0]));
    sort($found);
    return $found;
}

/** Zapisuje poprawkę; pusty tekst albo tekst równy fabrycznemu = powrót do fabrycznego. Zwraca obowiązujący tekst. */
function i18n_save(string $lang, string $source, string $text): string
{
    if (!isset(i18n_languages()[$lang])) {
        throw new RuntimeException(t('Nieznany język.'));
    }
    if (!isset(i18n_sources()[$source])) {
        throw new RuntimeException(t('Nie ma takiego tekstu w portalu.'));
    }
    $text = trim(str_replace("\r\n", "\n", $text));
    if (mb_strlen($text) > 5000) {
        throw new RuntimeException(t('Tekst jest za długi.'));
    }
    $factory = i18n_factory($source, $lang);
    $old = i18n_overrides($lang)[$source] ?? null;
    $pdo = db();
    if ($text === '' || $text === $factory) {
        $pdo->prepare('DELETE FROM translations WHERE lang = ? AND source_hash = ?')->execute([$lang, i18n_key($source)]);
        $text = $factory;
        $new = null;
    } else {
        // Część tekstów trafia do fragmentów HTML i atrybutów - poprawka nie może wprowadzić znaczników, których nie ma w oryginale.
        if (preg_match('/[<>]/', $text) && !preg_match('/[<>]/', $source)) {
            throw new RuntimeException(t('Znaków < i > można użyć tylko wtedy, gdy są w tekście oryginalnym.'));
        }
        if (!str_contains($source, '"')) {
            $text = str_replace('"', '”', (string) preg_replace('/"([^"]*)"/u', '“$1”', $text));
        }
        if (i18n_placeholders($text) !== i18n_placeholders($source)) {
            throw new RuntimeException(t('Zostaw w tekście te same pola w klamrach: {fields}', ['fields' => implode(' ', i18n_placeholders($source)) ?: '–']));
        }
        $pdo->prepare('REPLACE INTO translations (lang, source_hash, source, text, updated_by) VALUES (?, ?, ?, ?, ?)')
            ->execute([$lang, i18n_key($source), $source, $text, (int) (current_user()['id'] ?? 0) ?: null]);
        $new = $text;
    }
    if ($new !== $old) {
        log_event('settings', 'translation', 'Zmiana tekstu interfejsu (' . $lang . '): „' . mb_substr($source, 0, 120) . '”', 'info', ['przed' => $old, 'po' => $new]);
    }
    i18n_overrides($lang, true);
    return $text !== '' ? $text : $source;
}

/* ====================== Elementy strony ====================== */

function i18n_flag(string $lang): string
{
    return '<svg class="sysmon-flag" viewBox="0 0 16 11" width="20" height="14" aria-hidden="true">' . (i18n_languages()[$lang]['flag'] ?? '') . '</svg>';
}

/** Flagi do zmiany języka. Wysyłane POST-em; po zmianie wraca na tę samą stronę. */
function render_language_switch(string $class = ''): string
{
    $languages = i18n_languages();
    if (count($languages) < 2) {
        return '';
    }
    $html = '<form method="post" action="index.php?page=lang" class="sysmon-lang ' . e($class) . '"><input type="hidden" name="csrf" value="' . e(sysmon_csrf()) . '">'
        . '<input type="hidden" name="back" value="' . e(i18n_back_url()) . '">';
    // Górny pasek: jedna flaga z rozwijaną listą, bo kilka flag obok siebie nie mieści się na węższym ekranie. Strona logowania: wszystkie w rzędzie.
    $menu = $class === 'menu';
    if ($menu) {
        $current = $languages[i18n_lang()];
        $html .= '<div class="dropdown"><button type="button" class="btn btn-sm btn-default dropdown-toggle sysmon-lang-toggle" data-toggle="dropdown" aria-haspopup="true" aria-expanded="false" title="' . te('Język') . ': ' . e($current['name']) . '" aria-label="' . te('Język') . ': ' . e($current['name']) . '">'
            . i18n_flag(i18n_lang()) . '</button><div class="dropdown-menu dropdown-menu-right">';
    }
    foreach ($languages as $code => $meta) {
        $active = $code === i18n_lang();
        $html .= '<button type="submit" name="lang" value="' . e($code) . '" class="' . ($menu ? 'dropdown-item sysmon-lang-option' : 'sysmon-lang-btn') . ($active ? ' active' : '') . '" lang="' . e($code) . '"'
            . ($menu ? '' : ' title="' . e($meta['name']) . '" aria-label="' . e($meta['name']) . '"') . ($active ? ' aria-current="true"' : '') . '>' . i18n_flag($code) . ($menu ? ' <span>' . e($meta['name']) . '</span>' : '') . '</button>';
    }
    if ($menu) {
        $html .= '</div></div>';
    }
    return $html . '</form>';
}

/** Adres bieżącej strony do powrotu (tylko własny index.php; po POST-cie - bez parametrów akcji formularza). */
function i18n_back_url(?string $query = null): string
{
    $query ??= (string) ($_SERVER['QUERY_STRING'] ?? '');
    return preg_match('/^[^\r\n\\\\]*$/', $query) && !str_starts_with($query, 'page=log') ? 'index.php' . ($query !== '' ? '?' . $query : '') : 'index.php';
}

function i18n_edit_mode(): bool
{
    return !empty($_SESSION['i18n_edit']) && function_exists('user_has') && user_has('translate');
}

/** Dane dla trybu poprawiania: teksty użyte na tej stronie. */
function i18n_edit_payload(): array
{
    $lang = i18n_lang();
    $list = [];
    $used = $GLOBALS['sysmon_i18n_used'] ?? [];
    // Teksty z JavaScriptu też mogą być na stronie.
    foreach (i18n_sources() as $source => $files) {
        if (preg_grep('/\.js$/', $files)) {
            $used[$source][i18n_overrides($lang)[$source] ?? (i18n_factory((string) $source, $lang) ?: $source)] = true;
        }
    }
    foreach ($used as $source => $shown) {
        $source = (string) $source;
        $list[] = ['source' => $source, 'text' => i18n_overrides($lang)[$source] ?? (i18n_factory($source, $lang) ?: $source), 'factory' => i18n_factory($source, $lang), 'shown' => array_map('strval', array_keys($shown))];
    }
    return ['lang' => $lang, 'name' => i18n_languages()[$lang]['name'], 'list' => $list];
}
