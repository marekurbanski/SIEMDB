<?php

/**
 * Pliki dokumentów: wgranie obrazka z edytora (AJAX, odpowiedź JSON), dodanie i usunięcie załączników.
 */

$id = (int) ($_GET['id'] ?? 0);
$isAjax = ($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') === 'XMLHttpRequest';

if ($isAjax) {
    header('Content-Type: application/json; charset=utf-8');
    $reply = function (int $code, array $data): void {
        http_response_code($code);
        echo json_encode($data, JSON_UNESCAPED_UNICODE);
    };
    if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
        $reply(403, ['error' => empty($_POST) ? t('Obrazek jest za duży (limit') . ' ' . ini_get('upload_max_filesize') . ').' : t('Sesja wygasła – odśwież stronę.')]);
        return;
    }
    // Nowy dokument nie ma jeszcze id: obrazek czeka jako roboczy plik użytkownika i zostaje podpięty przy zapisie.
    if (!user_can_create('documents') && user_is_restricted() && !array_filter(permission_ids(db(), 'SELECT id FROM documents'), fn ($docId) => user_can('edit', 'documents', $docId))) {
        $reply(403, ['error' => t('Nie masz prawa dodawania plików.')]);
        return;
    }
    try {
        $file = $_FILES['file'] ?? [];
        if (($file['error'] ?? 1) === UPLOAD_ERR_OK && !in_array((string) (new finfo(FILEINFO_MIME_TYPE))->file((string) $file['tmp_name']), document_image_mimes(), true)) {
            throw new RuntimeException(t('W treść można wstawić tylko zdjęcie JPG, PNG, WebP lub GIF. Inne pliki dodaj jako załączniki.'));
        }
        $fileId = document_file_store('documents_draft', (int) current_user()['id'], $file);
        $reply(200, ['url' => attachment_url($fileId)]);
    } catch (RuntimeException $e) {
        $reply(422, ['error' => td($e->getMessage())]);
    }
    return;
}

$back = entity_url('documents', $id, 'tab-files');
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || $id <= 0) {
    redirect('index.php?page=entity&type=documents');
}
if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
    $_SESSION['entity_error'] = empty($_POST) ? t('Wysłane pliki są za duże (razem do') . ' ' . ini_get('post_max_size') . ').' : t('Sesja wygasła – spróbuj ponownie.');
    redirect($back);
}
if (!user_can('edit', 'documents', $id)) {
    $_SESSION['entity_error'] = t('Nie masz uprawnień do tej zmiany.');
    redirect($back);
}
$stmt = db()->prepare('SELECT 1 FROM documents WHERE id = ?');
$stmt->execute([$id]);
if (!$stmt->fetchColumn()) {
    redirect('index.php?page=entity&type=documents');
}
if (($_POST['action'] ?? '') === 'file_add') {
    $errors = document_store_uploads($id, $_FILES['files'] ?? [], $_POST['caption'] ?? null);
    $_SESSION[$errors ? 'entity_error' : 'entity_notice'] = $errors ? implode(' ', $errors) : t('Dodano załączniki.');
} elseif (($_POST['action'] ?? '') === 'file_delete') {
    attachment_delete('documents', $id, (int) ($_POST['file_id'] ?? 0));
    $_SESSION['entity_notice'] = t('Usunięto załącznik.');
}
redirect($back);
