<?php
declare(strict_types=1);

/*
 * Prosty generator PDF (bez bibliotek): tekst Helvetica / Helvetica-Bold, prostokąty i linie.
 * Polskie litery przez własne kodowanie (Differences na kodach 128-143), reszta przez CP1252.
 * Współrzędne podawane od lewego górnego rogu strony, w punktach (1/72 cala).
 */

const PDF_POLISH = ['ą' => 128, 'ć' => 129, 'ę' => 130, 'ł' => 131, 'ń' => 132, 'ś' => 133, 'ź' => 134, 'ż' => 135,
    'Ą' => 136, 'Ć' => 137, 'Ę' => 138, 'Ł' => 139, 'Ń' => 140, 'Ś' => 141, 'Ź' => 142, 'Ż' => 143];
const PDF_POLISH_GLYPHS = '/aogonek /cacute /eogonek /lslash /nacute /sacute /zacute /zdotaccent /Aogonek /Cacute /Eogonek /Lslash /Nacute /Sacute /Zacute /Zdotaccent';

/** Szerokości znaków Helvetica (na 1000 jednostek) dla ASCII 32-126; reszta ~556. */
function pdf_char_width(string $ch): int
{
    static $w = null;
    $w ??= array_combine(range(32, 126), [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
        556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611,
        778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278,
        469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278,
        556, 500, 722, 500, 500, 500, 334, 260, 334, 584]);
    $code = strlen($ch) === 1 ? ord($ch) : 0;
    return $w[$code] ?? (in_array($ch, ['ł', 'ś', 'ź', 'ż', 'ć', 'ń'], true) ? 500 : 556);
}

function pdf_text_width(string $text, float $size, bool $bold = false): float
{
    $sum = 0;
    foreach (mb_str_split($text) as $ch) {
        $sum += pdf_char_width($ch);
    }
    return $sum * $size / 1000 * ($bold ? 1.06 : 1.0);
}

/** Skraca tekst do szerokości (z "..." na końcu). */
function pdf_fit(string $text, float $width, float $size, bool $bold = false): string
{
    $text = trim((string) preg_replace('/\s+/u', ' ', $text));
    if (pdf_text_width($text, $size, $bold) <= $width) {
        return $text;
    }
    $chars = mb_str_split($text);
    while ($chars && pdf_text_width(implode('', $chars) . '...', $size, $bold) > $width) {
        array_pop($chars);
    }
    return rtrim(implode('', $chars)) . '...';
}

/** Dzieli tekst na wiersze mieszczące się w szerokości. */
function pdf_wrap(string $text, float $width, float $size, bool $bold = false): array
{
    $lines = [];
    foreach (preg_split('/\R/u', $text) ?: [] as $paragraph) {
        $line = '';
        foreach (preg_split('/\s+/u', trim($paragraph), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $word) {
            $try = $line === '' ? $word : $line . ' ' . $word;
            if ($line !== '' && pdf_text_width($try, $size, $bold) > $width) {
                $lines[] = $line;
                $line = $word;
            } else {
                $line = $try;
            }
        }
        $lines[] = pdf_fit($line, $width, $size, $bold);
    }
    return $lines;
}

/** Tekst w kodowaniu czcionki, gotowy do wstawienia w nawiasy (...). */
function pdf_encode(string $text): string
{
    $out = '';
    foreach (mb_str_split(str_replace(['€', '–', '—', '…', '„', '”', '→'], ['EUR', '-', '-', '...', '"', '"', '->'], $text)) as $ch) {
        if (isset(PDF_POLISH[$ch])) {
            $out .= chr(PDF_POLISH[$ch]);
            continue;
        }
        $byte = (string) @iconv('UTF-8', 'CP1252//TRANSLIT//IGNORE', $ch);
        $out .= ($byte === '' || (strlen($byte) === 1 && ord($byte) >= 128 && ord($byte) <= 143)) ? '?' : $byte;
    }
    return strtr($out, ['\\' => '\\\\', '(' => '\\(', ')' => '\\)', "\r" => '', "\n" => ' ']);
}

function pdf_new(bool $landscape = false): array
{
    return ['w' => $landscape ? 842.0 : 595.0, 'h' => $landscape ? 595.0 : 842.0, 'pages' => [], 'cur' => -1];
}

function pdf_page(array &$doc): void
{
    $doc['pages'][] = '';
    $doc['cur'] = count($doc['pages']) - 1;
}

function pdf_num(float $v): string
{
    return rtrim(rtrim(number_format($v, 2, '.', ''), '0'), '.');
}

function pdf_color(array $rgb): string
{
    return implode(' ', array_map(fn ($c) => pdf_num($c / 255), $rgb));
}

function pdf_text(array &$doc, float $x, float $y, string $text, float $size = 9, bool $bold = false, array $rgb = [33, 37, 41]): void
{
    $doc['pages'][$doc['cur']] .= 'BT ' . pdf_color($rgb) . ' rg /' . ($bold ? 'F2' : 'F1') . ' ' . pdf_num($size) . ' Tf '
        . pdf_num($x) . ' ' . pdf_num($doc['h'] - $y - $size) . ' Td (' . pdf_encode($text) . ") Tj ET\n";
}

function pdf_rect(array &$doc, float $x, float $y, float $w, float $h, array $fill): void
{
    $doc['pages'][$doc['cur']] .= pdf_color($fill) . ' rg ' . pdf_num($x) . ' ' . pdf_num($doc['h'] - $y - $h) . ' ' . pdf_num($w) . ' ' . pdf_num($h) . " re f\n";
}

function pdf_line(array &$doc, float $x1, float $y1, float $x2, float $y2, array $rgb = [222, 226, 230], float $width = 0.5): void
{
    $doc['pages'][$doc['cur']] .= pdf_color($rgb) . ' RG ' . pdf_num($width) . ' w ' . pdf_num($x1) . ' ' . pdf_num($doc['h'] - $y1) . ' m '
        . pdf_num($x2) . ' ' . pdf_num($doc['h'] - $y2) . " l S\n";
}

/** Gotowy plik PDF. $footer(int $page, int $pages): string - tekst stopki każdej strony (opcjonalnie). */
function pdf_output(array $doc, string $title = '', ?callable $footer = null): string
{
    $total = count($doc['pages']);
    if ($footer) {
        foreach (array_keys($doc['pages']) as $i) {
            $doc['cur'] = $i;
            pdf_text($doc, 36, $doc['h'] - 26, $footer($i + 1, $total), 7.5, false, [108, 117, 125]);
        }
    }
    $objects = [];
    $objects[1] = '<< /Type /Catalog /Pages 2 0 R >>';
    $encoding = '<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [128 ' . PDF_POLISH_GLYPHS . '] >>';
    $objects[3] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding 5 0 R >>';
    $objects[4] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding 5 0 R >>';
    $objects[5] = $encoding;
    $objects[6] = '<< /Title (' . pdf_encode($title) . ') /Producer (SIEMDB) /CreationDate (D:' . date('YmdHis') . ') >>';
    $kids = [];
    $n = 7;
    foreach ($doc['pages'] as $content) {
        $stream = (string) gzcompress($content, 6);
        $objects[$n] = '<< /Length ' . strlen($stream) . " /Filter /FlateDecode >>\nstream\n" . $stream . "\nendstream";
        $objects[$n + 1] = '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ' . pdf_num($doc['w']) . ' ' . pdf_num($doc['h']) . '] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ' . $n . ' 0 R >>';
        $kids[] = ($n + 1) . ' 0 R';
        $n += 2;
    }
    $objects[2] = '<< /Type /Pages /Kids [' . implode(' ', $kids) . '] /Count ' . $total . ' >>';
    ksort($objects);
    $out = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
    $offsets = [];
    foreach ($objects as $id => $body) {
        $offsets[$id] = strlen($out);
        $out .= $id . " 0 obj\n" . $body . "\nendobj\n";
    }
    $xref = strlen($out);
    $out .= "xref\n0 " . (count($objects) + 1) . "\n0000000000 65535 f \n";
    foreach ($offsets as $offset) {
        $out .= sprintf("%010d 00000 n \n", $offset);
    }
    return $out . 'trailer << /Size ' . (count($objects) + 1) . " /Root 1 0 R /Info 6 0 R >>\nstartxref\n" . $xref . "\n%%EOF\n";
}
