<?php

/**
 * Dokumentacja: dokumenty z treścią pisaną w edytorze, załącznikami dowolnego typu i powiązaniami z projektami i urządzeniami.
 * Dokument może też dotyczyć wszystkich urządzeń danego typu / modelu - wtedy pokazuje się na karcie każdego z nich.
 * Treść HTML przechodzi przez listę dozwolonych znaczników przy zapisie i przy wyświetlaniu.
 */

const DOCUMENT_MAX_FILE = 100 * 1024 * 1024;

function migrate_documents(PDO $pdo): void
{
    $charset = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    $pdo->exec("CREATE TABLE IF NOT EXISTS document_types (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(120) NOT NULL,
        description VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_document_types_name (name)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS documents (
        id INT AUTO_INCREMENT PRIMARY KEY,
        title VARCHAR(190) NOT NULL,
        document_type_id INT NULL,
        device_kind VARCHAR(40) NULL,
        device_model VARCHAR(190) NULL,
        version VARCHAR(60) NULL,
        author VARCHAR(190) NULL,
        content_html MEDIUMTEXT NULL,
        content_text MEDIUMTEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        KEY idx_documents_type (document_type_id)
    ) {$charset}");
    $pdo->exec("CREATE TABLE IF NOT EXISTS document_links (
        id INT AUTO_INCREMENT PRIMARY KEY,
        document_id INT NOT NULL,
        entity_type VARCHAR(40) NOT NULL,
        entity_id INT NOT NULL,
        UNIQUE KEY uq_document_links (document_id, entity_type, entity_id),
        KEY idx_document_links_entity (entity_type, entity_id)
    ) {$charset}");
    $length = (int) $pdo->query("SELECT CHARACTER_MAXIMUM_LENGTH FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'attachments' AND COLUMN_NAME = 'mime'")->fetchColumn();
    if ($length > 0 && $length < 120) {
        $pdo->exec('ALTER TABLE attachments MODIFY mime VARCHAR(120) NOT NULL');      // np. typy plików Office mają ponad 70 znaków
    }
    if (project_seed_claim($pdo, 'document_types_v1')) {
        $insert = $pdo->prepare('INSERT IGNORE INTO document_types (name) VALUES (?)');
        foreach (['Instrukcja wdrożenia', 'Rozwiązanie', 'Manual', 'Rozwiązanie problemu', 'Schemat', 'Procedura', 'Protokół odbioru', 'Umowa / gwarancja'] as $name) {
            $insert->execute([$name]);
        }
    }
}

/** Rodzaje urządzeń, których może dotyczyć dokument. */
function document_device_kinds(): array
{
    return ['router' => t('Router'), 'switch' => t('Switch'), 'firewall' => t('Firewall'), 'physical_servers' => t('Serwer fizyczny'), 'hypervisors' => t('Wirtualizator'), 'virtual_machines' => t('Maszyna VM'), 'licenses' => t('Licencja'), 'sim_cards' => t('Karta SIM'), 'racks' => t('Szafa rack'), 'other' => t('Inne')];
}

/** Elementy, do których można przypiąć dokument. */
function document_element_types(): array
{
    return project_element_types();
}

/** Czy użytkownik ograniczony do projektów / tagów ma prawo do dokumentu (przez jego projekt albo element). */
function document_allowed_scoped(string $action, int $documentId): bool
{
    static $links = null;
    static $general = null;
    if ($links === null) {
        $links = [];
        foreach (db()->query("SELECT document_id, entity_type, entity_id FROM document_links UNION ALL SELECT entity_id, 'projects', project_id FROM project_links WHERE entity_type = 'documents'") as $row) {
            $links[(int) $row['document_id']][] = [(string) $row['entity_type'], (int) $row['entity_id']];
        }
        $general = array_flip(permission_ids(db(), "SELECT id FROM documents WHERE device_kind IS NOT NULL OR device_model IS NOT NULL"));
    }
    foreach ($links[$documentId] ?? [] as [$type, $id]) {
        if (user_can($action, $type, $id)) {
            return true;
        }
    }
    return $action === 'view' && empty($links[$documentId]) && isset($general[$documentId]);      // ogólny manual do modelu, bez przypisań
}

/** Powiązania dokumentu: ['projects' => [id, ...], 'elements' => ["typ:id", ...]]. */
function document_links_of(int $id): array
{
    static $projects = null;
    static $elements = null;
    if ($projects === null) {
        $projects = $elements = [];
        foreach (db()->query("SELECT pl.entity_id, pl.project_id FROM project_links pl JOIN projects p ON p.id = pl.project_id WHERE pl.entity_type = 'documents' ORDER BY p.name") as $row) {
            $projects[(int) $row['entity_id']][] = (int) $row['project_id'];
        }
        foreach (db()->query('SELECT document_id, entity_type, entity_id FROM document_links ORDER BY entity_type, entity_id') as $row) {
            $elements[(int) $row['document_id']][] = $row['entity_type'] . ':' . (int) $row['entity_id'];
        }
    }
    return ['projects' => $projects[$id] ?? [], 'elements' => $elements[$id] ?? []];
}

/** Dokumenty elementu; serwer fizyczny i wirtualizator na nim to jedna maszyna, więc pokazują też dokumenty drugiego wpisu. */
function documents_for(string $type, int $id): array
{
    $out = documents_for_entry($type, $id);
    [$otherType, $otherIds] = machine_other_entry($type, $id);
    foreach ($otherIds as $otherId) {
        $out += documents_for_entry($otherType, $otherId);
    }
    return array_values(array_filter($out, fn ($row) => user_can('view', 'documents', (int) $row['id'])));
}

/** Dokumenty jednego wpisu [id => wiersz]: przypięte wprost oraz ogólne dla jego typu / modelu (pole "via" mówi skąd). */
function documents_for_entry(string $type, int $id): array
{
    $pdo = db();
    $out = [];
    $base = 'SELECT d.id, d.title, d.document_type_id, d.version, d.author, d.updated_at, d.device_kind, d.device_model FROM documents d ';
    $stmt = $type === 'projects'
        ? $pdo->prepare($base . "JOIN project_links pl ON pl.entity_type = 'documents' AND pl.entity_id = d.id WHERE pl.project_id = ? ORDER BY d.title")
        : $pdo->prepare($base . 'JOIN document_links l ON l.document_id = d.id AND l.entity_type = ? WHERE l.entity_id = ? ORDER BY d.title');
    $stmt->execute($type === 'projects' ? [$id] : [$type, $id]);
    foreach ($stmt as $row) {
        $out[(int) $row['id']] = $row + ['via' => ''];
    }
    if ($type !== 'projects') {
        $stmt = $pdo->prepare("SELECT * FROM {$type} WHERE id = ?");
        $stmt->execute([$id]);
        $element = $stmt->fetch() ?: [];
        $kind = $type === 'network_devices' ? (string) ($element['type'] ?? '') : $type;
        $model = mb_strtolower(trim(($element['vendor'] ?? '') . ' ' . ($element['model'] ?? '')));
        foreach ($pdo->query($base . 'WHERE d.device_kind IS NOT NULL OR d.device_model IS NOT NULL ORDER BY d.title') as $row) {
            $wanted = mb_strtolower(trim((string) $row['device_model']));
            if (isset($out[(int) $row['id']]) || ($row['device_kind'] && $row['device_kind'] !== $kind) || ($wanted !== '' && !str_contains($model, $wanted))) {
                continue;
            }
            $out[(int) $row['id']] = $row + ['via' => trim((document_device_kinds()[$row['device_kind']] ?? '') . ' ' . $row['device_model'])];
        }
    }
    return $out;
}

function render_documents_panel(string $type, int $id, array $docs): string
{
    $prefill = $type === 'projects' ? 'project_id=' . $id : 'element=' . $type . ':' . $id;
    ob_start();
    ?>
    <?php if (user_can_create('documents')): ?><div class="mb-3"><a class="btn btn-sm btn-primary" href="index.php?page=entity&type=documents&action=new&<?= e($prefill) ?>"><i class="fas fa-plus mr-1"></i><?= te('Nowy dokument') ?></a></div><?php endif; ?>
    <div class="table-responsive">
        <table class="table table-sm table-hover mb-0 sysmon-data-table" data-page-size="50" data-view="element-documents" data-title="<?= te('Dokumentacja') ?>">
            <thead><tr><th data-col="title"><?= te('Tytuł') ?></th><th data-col="kind"><?= te('Rodzaj') ?></th><th data-col="version"><?= te('Wersja') ?></th><th data-col="files"><?= te('Załączniki') ?></th><th data-col="author"><?= te('Autor') ?></th><th data-col="updated"><?= te('Zmieniono') ?></th></tr></thead>
            <tbody>
            <?php foreach ($docs as $doc): ?>
                <tr>
                    <td class="text-wrap"><?= entity_link('documents', (int) $doc['id'], $doc['title']) ?><?= $doc['via'] !== '' ? ' <span class="text-muted small">' . te('ogólny') . ': ' . e($doc['via']) . '</span>' : '' ?></td>
                    <td><?= e($doc['document_type_id'] ? row_label((int) $doc['document_type_id'], 'document_types') : '') ?></td>
                    <td><?= e((string) $doc['version']) ?></td>
                    <td><?= document_files_cell((int) $doc['id']) ?></td>
                    <td><?= e((string) $doc['author']) ?></td>
                    <td><?= e(substr((string) $doc['updated_at'], 0, 16)) ?></td>
                </tr>
            <?php endforeach; ?>
            <?php if (!$docs): ?><tr class="sysmon-note-row"><td colspan="6" class="text-muted"><?= te('Brak dokumentów.') ?></td></tr><?php endif; ?>
            </tbody>
        </table>
    </div>
    <?php
    return (string) ob_get_clean();
}

/* ====================== Pliki ====================== */

/** Typy obrazów pokazywane wprost (SVG i HTML nie - mogą zawierać skrypty). */
function document_image_mimes(): array
{
    return ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
}

/** Zapis pliku dowolnego typu; zwraca id załącznika. Nazwa na dysku nie ma rozszerzenia użytkownika. */
function document_file_store(string $entityType, int $entityId, array $file, ?string $caption = null): int
{
    $error = (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE);
    $name = mb_substr(trim((string) preg_replace('/[\x00-\x1f\x7f\/\\\\]+/u', ' ', (string) ($file['name'] ?? ''))), 0, 190) ?: 'plik';
    if ($error === UPLOAD_ERR_INI_SIZE || $error === UPLOAD_ERR_FORM_SIZE || (int) ($file['size'] ?? 0) > DOCUMENT_MAX_FILE) {
        throw new RuntimeException(t('Plik „{name}” jest za duży (limit', ['name' => $name]) . ' ' . ini_get('upload_max_filesize') . ').');
    }
    if ($error !== UPLOAD_ERR_OK || !is_uploaded_file((string) $file['tmp_name'])) {
        throw new RuntimeException(t('Nie udało się wgrać pliku „{name}”.', ['name' => $name]));
    }
    $mime = (string) (new finfo(FILEINFO_MIME_TYPE))->file($file['tmp_name']);
    $stored = bin2hex(random_bytes(16)) . '.bin';
    if (!move_uploaded_file($file['tmp_name'], attachments_dir() . '/' . $stored)) {
        throw new RuntimeException(t('Nie mogę zapisać pliku w app/storage/uploads.'));
    }
    db()->prepare('INSERT INTO attachments (entity_type, entity_id, file_name, stored_name, mime, size_bytes, caption) VALUES (?, ?, ?, ?, ?, ?, ?)')
        ->execute([$entityType, $entityId, $name, $stored, mb_substr($mime, 0, 120) ?: 'application/octet-stream', (int) $file['size'], $caption !== null && trim($caption) !== '' ? mb_substr(trim($caption), 0, 255) : null]);
    return (int) db()->lastInsertId();
}

/** $_FILES z pola wielokrotnego → lista pojedynczych plików (bez pustych). */
function document_uploaded_files(array $files): array
{
    $out = [];
    foreach ((array) ($files['name'] ?? []) as $index => $name) {
        if (($files['error'][$index] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $out[] = ['name' => $name, 'tmp_name' => $files['tmp_name'][$index] ?? '', 'size' => $files['size'][$index] ?? 0, 'error' => $files['error'][$index]];
        }
    }
    return $out;
}

/** Zapisuje wszystkie wysłane pliki; błąd jednego nie blokuje pozostałych. Zwraca listę komunikatów. */
function document_store_uploads(int $documentId, array $files, ?string $caption = null): array
{
    $errors = [];
    foreach (document_uploaded_files($files) as $file) {
        try {
            document_file_store('documents', $documentId, $file, $caption);
        } catch (RuntimeException $e) {
            $errors[] = td($e->getMessage());
        }
    }
    return $errors;
}

/** [idDokumentu => liczba załączników] - jedno zapytanie na całą listę. */
function document_files_cell(int $id): string
{
    static $counts = null;
    $counts ??= db()->query("SELECT entity_id, COUNT(*) FROM attachments WHERE entity_type = 'documents' GROUP BY entity_id")->fetchAll(PDO::FETCH_KEY_PAIR);
    return !empty($counts[$id]) ? '<a href="' . e(entity_url('documents', $id, 'tab-files')) . '"><i class="fas fa-paperclip mr-1"></i>' . (int) $counts[$id] . '</a>' : '<span class="text-muted">–</span>';
}

function document_file_icon(string $mime, string $name): string
{
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    return match (true) {
        $mime === 'application/pdf' => 'fas fa-file-pdf',
        in_array($ext, ['doc', 'docx', 'odt', 'rtf'], true) => 'fas fa-file-word',
        in_array($ext, ['xls', 'xlsx', 'ods', 'csv'], true) => 'fas fa-file-excel',
        in_array($ext, ['ppt', 'pptx', 'odp'], true) => 'fas fa-file-powerpoint',
        in_array($ext, ['zip', 'gz', 'tgz', 'rar', '7z', 'tar'], true) => 'fas fa-file-archive',
        str_starts_with($mime, 'image/') => 'fas fa-file-image',
        str_starts_with($mime, 'video/') => 'fas fa-file-video',
        str_starts_with($mime, 'text/') => 'fas fa-file-alt',
        default => 'fas fa-file',
    };
}

/** Kafelki załączników: zdjęcia jako miniatury z powiększeniem, reszta jako ikona z nazwą. */
function render_document_tiles(array $files, bool $canEdit): string
{
    $html = '<div class="doc-files">';
    foreach ($files as $file) {
        $url = attachment_url((int) $file['id']);
        $name = (string) $file['file_name'];
        $title = (string) ($file['caption'] ?: $name);
        $html .= '<div class="doc-file">' . (in_array($file['mime'], document_image_mimes(), true)
            ? '<a class="doc-file-preview js-lightbox" href="' . e($url) . '" data-caption="' . e($title) . '"><img src="' . e($url) . '" alt="' . e($title) . '" loading="lazy"></a>'
            : '<a class="doc-file-preview" href="' . e($url) . '"' . ($file['mime'] === 'application/pdf' ? ' target="_blank" rel="noopener"' : '') . ' aria-label="' . e($name) . '"><i class="' . document_file_icon((string) $file['mime'], $name) . '"></i></a>')
             . '<div class="doc-file-name" title="' . e($name) . '">' . e($title) . '</div><div class="d-flex align-items-center small text-muted"><span class="mr-auto">' . e(format_bytes_short($file['size_bytes'])) . '</span>'
             . '<a class="btn btn-xs btn-default" href="' . e($url) . '&download=1" title="' . te('Pobierz') . '" aria-label="' . te('Pobierz') . ' ' . e($name) . '"><i class="fas fa-download"></i></a>'
             . ($canEdit ? '<form method="post" action="index.php?page=document&id=' . (int) $file['entity_id'] . '" class="ml-1" onsubmit="return confirm(' . tj('Usunąć załącznik?') . ')"><input type="hidden" name="csrf" value="' . e(sysmon_csrf()) . '"><input type="hidden" name="action" value="file_delete"><input type="hidden" name="file_id" value="' . (int) $file['id'] . '"><button class="btn btn-xs btn-danger" title="' . te('Usuń') . '" aria-label="' . te('Usuń') . ' ' . e($name) . '"><i class="fas fa-trash"></i></button></form>' : '')
             . '</div></div>';
    }
    return $html . '</div>';
}

function render_document_files(int $id, array $files): string
{
    $canEdit = user_can('edit', 'documents', $id);
    $html = $files ? render_document_tiles($files, $canEdit) : '<p class="text-muted">' . te('Brak załączników.') . '</p>';
    if ($canEdit) {
        $html .= '<form method="post" enctype="multipart/form-data" action="index.php?page=document&id=' . $id . '" class="border-top pt-3 mt-3">'
             . '<input type="hidden" name="csrf" value="' . e(sysmon_csrf()) . '"><input type="hidden" name="action" value="file_add"><div class="form-row align-items-end">'
             . '<div class="col-md-5"><label class="small mb-1" for="doc-files">' . tf('Pliki (dowolny typ, do {x} każdy)', ['x' => e((string) ini_get('upload_max_filesize'))]) . '</label><input class="form-control form-control-sm" type="file" id="doc-files" name="files[]" multiple required></div>'
             . '<div class="col-md-5"><label class="small mb-1" for="doc-caption">' . te('Opis') . '</label><input class="form-control form-control-sm" id="doc-caption" name="caption" maxlength="255"></div>'
             . '<div class="col-md-2"><button class="btn btn-sm btn-primary btn-block"><i class="fas fa-upload mr-1"></i>' . te('Wgraj') . '</button></div></div></form>';
    }
    return $html;
}

/* ====================== Treść ====================== */

/** Czyści HTML z edytora: zostają tylko znaczniki i atrybuty z listy, obrazki wyłącznie z załączników portalu. */
function document_sanitize(?string $html): string
{
    $html = trim((string) $html);
    if ($html === '') {
        return '';
    }
    $allowed = [
        'p' => [], 'div' => [], 'br' => [], 'hr' => [], 'h1' => [], 'h2' => [], 'h3' => [], 'h4' => [], 'b' => [], 'strong' => [], 'i' => [], 'em' => [], 'u' => [], 's' => [], 'strike' => [],
        'sub' => [], 'sup' => [], 'ul' => [], 'ol' => [], 'li' => [], 'blockquote' => [], 'pre' => [], 'code' => [], 'a' => ['href'], 'img' => ['src', 'alt'],
        'table' => [], 'thead' => [], 'tbody' => [], 'tr' => [], 'th' => ['colspan', 'rowspan'], 'td' => ['colspan', 'rowspan'],
    ];
    $drop = ['script', 'style', 'iframe', 'object', 'embed', 'template', 'noscript', 'svg', 'math', 'form', 'input', 'button', 'textarea', 'select', 'link', 'meta', 'base', 'title', 'head', 'video', 'audio', 'canvas', 'frame', 'frameset', 'applet', 'xmp', 'plaintext'];
    $dom = new DOMDocument();
    $previous = libxml_use_internal_errors(true);
    $dom->loadHTML('<?xml encoding="UTF-8"><html><body><div id="sysmon-root">' . $html . '</div></body></html>', LIBXML_NONET | LIBXML_COMPACT);
    libxml_clear_errors();
    libxml_use_internal_errors($previous);
    $root = $dom->getElementsByTagName('body')->item(0);
    if (!$root) {
        return '';
    }
    $clean = function (DOMNode $node) use (&$clean, $allowed, $drop): void {
        foreach (iterator_to_array($node->childNodes) as $child) {
            if ($child instanceof DOMText && !$child instanceof DOMCdataSection) {
                continue;
            }
            if (!$child instanceof DOMElement || in_array(strtolower($child->nodeName), $drop, true)) {
                $node->removeChild($child);
                continue;
            }
            $tag = strtolower($child->nodeName);
            $clean($child);
            if (!isset($allowed[$tag])) {
                while ($child->firstChild) {
                    $node->insertBefore($child->firstChild, $child);
                }
                $node->removeChild($child);
                continue;
            }
            foreach (iterator_to_array($child->attributes) as $attribute) {
                if (!in_array(strtolower($attribute->nodeName), $allowed[$tag], true)) {
                    $child->removeAttributeNode($attribute);
                }
            }
            if ($tag === 'a') {
                $href = trim($child->getAttribute('href'));
                if (!preg_match('~^(https?://|mailto:|index\.php\?)~i', $href)) {
                    $child->removeAttribute('href');
                } elseif (!str_starts_with(strtolower($href), 'index.php')) {
                    $child->setAttribute('target', '_blank');
                    $child->setAttribute('rel', 'noopener noreferrer');
                }
            }
            if ($tag === 'img' && !preg_match('~^index\.php\?page=file&id=\d+$~', $child->getAttribute('src'))) {
                $node->removeChild($child);
            }
            foreach (['colspan', 'rowspan'] as $span) {
                if ($child->hasAttribute($span)) {
                    $child->setAttribute($span, (string) max(1, min(50, (int) $child->getAttribute($span))));
                }
            }
        }
    };
    $clean($root);
    $out = '';
    $wrapper = $root->firstChild;      // nasz <div id="sysmon-root"> - już bez atrybutów
    foreach (iterator_to_array($root->childNodes) as $child) {
        if ($child === $wrapper && $child instanceof DOMElement && $child->nodeName === 'div') {
            foreach ($child->childNodes as $inner) {
                $out .= $dom->saveHTML($inner);
            }
        } else {
            $out .= $dom->saveHTML($child);
        }
    }
    return trim($out);
}

/** Sam tekst do wyszukiwarki (bloki rozdzielone spacją, żeby słowa się nie sklejały). */
function document_plain_text(string $html): string
{
    $text = html_entity_decode(strip_tags((string) preg_replace('~<(/?(p|div|br|li|tr|td|th|h[1-4]|pre|blockquote|hr)\b)~i', ' <$1', $html)), ENT_QUOTES | ENT_HTML5, 'UTF-8');
    return trim((string) preg_replace('/[\s\x{00A0}]+/u', ' ', $text));
}

/** Pole edytora. Bez JavaScriptu zostaje zwykłe pole tekstowe z kodem HTML. */
function render_html_editor(string $field, ?string $value): string
{
    return '<div class="doc-editor js-doc-editor" data-upload="index.php?page=document" data-csrf="' . e(sysmon_csrf()) . '">'
        . '<textarea class="form-control" rows="14" name="' . e($field) . '" id="' . e($field) . '">' . e(document_sanitize($value)) . '</textarea></div>';
}

function render_document_view(int $id, array $row): string
{
    $links = document_links_of($id);
    $facts = [
        t('Rodzaj') => $row['document_type_id'] ? badge(row_label((int) $row['document_type_id'], 'document_types'), 'info') : '',
        t('Projekty i urządzenia') => document_links_html($id),
        t('Ogólny dla') => e(trim((document_device_kinds()[$row['device_kind']] ?? '') . ' ' . $row['device_model'])),
        t('Wersja') => e((string) $row['version']),
        t('Autor') => e((string) $row['author']),
        t('Zmieniono') => e(substr((string) $row['updated_at'], 0, 16)),
    ];
    $html = '<div class="doc-facts">';
    foreach ($facts as $label => $value) {
        $html .= $value !== '' ? '<div><span class="text-muted small">' . e($label) . '</span><div>' . $value . '</div></div>' : '';
    }
    $content = document_sanitize($row['content_html'] ?? '');
    $html .= '</div><div class="doc-content">' . ($content !== '' ? $content : '<p class="text-muted">' . te('Dokument nie ma treści.') . '</p>') . '</div>';
    $files = attachments_for('documents', $id);
    return $html . ($files ? '<h6 class="mt-4">' . te('Załączniki') . '</h6>' . render_document_tiles($files, false) : '');
}

function document_links_html(int $id): string
{
    $links = document_links_of($id);
    $html = '';
    foreach ($links['projects'] as $projectId) {
        $html .= user_can('view', 'projects', $projectId) ? '<a class="badge badge-light border font-weight-normal mr-1" href="' . e(entity_url('projects', $projectId)) . '"><i class="fas fa-folder-open mr-1"></i>' . e(row_label($projectId, 'projects')) . '</a>' : '';
    }
    foreach ($links['elements'] as $element) {
        [$type, $elementId] = explode(':', $element);
        $html .= user_can('view', $type, (int) $elementId) ? '<span class="mr-2">' . entity_link($type, (int) $elementId) . '</span>' : '';
    }
    return $html;
}

/* ---------- Formularz i zapis (haki encji) ---------- */

function document_before_save(array $data, array $post, int $id): array
{
    if ($data['title'] === null) {
        throw new RuntimeException(t('Wpisz tytuł dokumentu.'));
    }
    $data['title'] = mb_substr($data['title'], 0, 190);
    $data['content_html'] = document_sanitize($data['content_html']) ?: null;
    $data['content_text'] = document_plain_text((string) $data['content_html']) ?: null;
    if (($newType = license_document_type_from_post($post, '', 'document_type_new')) !== null) {
        $data['document_type_id'] = $newType;      // nowy rodzaj wpisany przy dokumencie trafia do słownika
    }
    if ($data['device_kind'] !== null && !isset(document_device_kinds()[$data['device_kind']])) {
        $data['device_kind'] = null;
    }
    if (!$id && $data['author'] === null) {
        $data['author'] = current_user()['name'] ?? null;
    }
    $data['updated_at'] = date('Y-m-d H:i:s');
    return $data;
}

function document_after_save(int $id, array $post): void
{
    $pdo = db();
    project_links_sync('documents', $id, (array) ($post['projects'] ?? []));

    element_links_sync('document_links', 'document_id', $id, (array) ($post['elements'] ?? []), document_element_types());

    // Obrazki wstawione w edytorze przed pierwszym zapisem czekają jako robocze pliki użytkownika.
    $stmt = $pdo->prepare('SELECT content_html FROM documents WHERE id = ?');
    $stmt->execute([$id]);
    preg_match_all('~index\.php\?page=file&amp;id=(\d+)~', (string) $stmt->fetchColumn(), $m);
    $bind = $pdo->prepare("UPDATE attachments SET entity_type = 'documents', entity_id = ? WHERE id = ? AND entity_type = 'documents_draft' AND entity_id = ?");
    foreach (array_unique($m[1]) as $fileId) {
        $bind->execute([$id, (int) $fileId, (int) (current_user()['id'] ?? 0)]);
    }
    if ($errors = document_store_uploads($id, $_FILES['files'] ?? [])) {
        $_SESSION['entity_error'] = t('Dokument zapisany, ale nie wszystkie pliki') . ': ' . implode(' ', $errors);
    }
    // Robocze obrazki, których nikt nie zapisał w dokumencie przez dwa dni.
    foreach ($pdo->query("SELECT id, entity_id FROM attachments WHERE entity_type = 'documents_draft' AND created_at < NOW() - INTERVAL 2 DAY")->fetchAll() as $file) {
        attachment_delete('documents_draft', (int) $file['entity_id'], (int) $file['id']);
    }
}

function document_form_extra(int $id, array $row): string
{
    $posted = $_SERVER['REQUEST_METHOD'] === 'POST';
    $links = $id ? document_links_of($id) : ['projects' => array_filter([(int) ($_GET['project_id'] ?? 0)]), 'elements' => array_filter([(string) ($_GET['element'] ?? '')])];
    $projects = $posted ? array_map('intval', (array) ($_POST['projects'] ?? [])) : $links['projects'];
    $elements = $posted ? array_map('strval', (array) ($_POST['elements'] ?? [])) : $links['elements'];
    ob_start();
    ?>
    <?php if (user_can_create('document_types')): ?>
    <div class="row"><div class="col-md-6"><div class="form-group"><label for="doc-type-new"><?= te('Nowy rodzaj dokumentu') ?></label>
        <input class="form-control" id="doc-type-new" name="document_type_new" placeholder="<?= te('…albo nowy rodzaj (dopisze się do słownika)') ?>">
        <small class="form-text text-muted"><?= te('Wpisany rodzaj zastąpi wybrany z listy i trafi do Ustawienia → Słowniki → Rodzaje dokumentów.') ?></small></div></div></div>
    <?php endif; ?>
    <div class="row">
        <div class="col-md-6"><div class="form-group"><label for="doc-projects"><?= te('Projekty') ?></label>
            <select class="form-control js-picker" id="doc-projects" name="projects[]" multiple data-placeholder="<?= te('Szukaj projektu…') ?>"><?= project_options($projects) ?></select></div></div>
        <div class="col-md-6"><div class="form-group"><label for="doc-elements"><?= te('Konkretne urządzenia i inne elementy') ?></label>
            <select class="form-control js-picker" id="doc-elements" name="elements[]" multiple data-placeholder="<?= te('Szukaj urządzenia, serwera, aplikacji…') ?>"><?= element_options(document_element_types(), $elements) ?></select></div></div>
        <div class="col-12"><div class="form-group mb-0"><label for="doc-form-files"><?= te('Dodaj załączniki') ?></label>
            <input class="form-control" type="file" id="doc-form-files" name="files[]" multiple>
            <small class="form-text text-muted"><?= te('Dowolne pliki i zdjęcia, do') ?> <?= e((string) ini_get('upload_max_filesize')) ?> <?= te('każdy, razem do') ?> <?= e((string) ini_get('post_max_size')) ?>. <?= te('Zapisane pliki są w zakładce „Załączniki”.') ?></small></div></div>
    </div>
    <?php
    return (string) ob_get_clean();
}

function document_cell(string $column, mixed $value, array $row): ?string
{
    return match ($column) {
        'links' => document_links_html((int) $row['id']) ?: '<span class="text-muted">–</span>',
        'files' => document_files_cell((int) $row['id']),
        'updated_at' => e(substr((string) $value, 0, 16)),
        default => null,
    };
}
