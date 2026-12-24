<?php

// Zmiany hurtowe na zaznaczonych wierszach listy (tagi, projekty, osoby, wartość pola).
$type = (string) ($_POST['type'] ?? '');
$def = entity_definition($type);
$back = 'index.php?page=entity&type=' . urlencode($type);

if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !$def) {
    redirect($def ? $back : 'index.php');
}
if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
    $_SESSION['entity_error'] = t('Sesja formularza wygasła – odśwież listę i spróbuj ponownie.');
    redirect($back);
}

$ids = array_filter(array_map('intval', explode(',', (string) ($_POST['ids'] ?? ''))));
if ($type === 'virtual_machines' && ($_POST['op'] ?? '') === 'vm_merge') {
    redirect('index.php?page=vm_merge&ids=' . implode(',', array_slice($ids, 0, 11)));
}
if (($_POST['op'] ?? '') === 'element_merge' && in_array($type, entitymerge_types(), true)) {
    if (count($ids) < 2) {
        $_SESSION['entity_error'] = t('Do scalenia zaznacz przynajmniej dwa elementy.');
        redirect($back);
    }
    redirect('index.php?page=hostmerge&elements=' . rawurlencode(implode(',', array_map(fn ($id) => $type . ':' . $id, array_slice($ids, 0, 20)))) . '#manual');
}
$result = bulk_apply($type, $ids, (string) ($_POST['op'] ?? ''), $_POST);

if ($result['error'] !== null) {
    $_SESSION['entity_error'] = $result['error'];
} else {
    $_SESSION['entity_notice'] = t('Zmiana hurtowa: {what}. Zmienione wiersze', ['what' => $result['what']]) . ': ' . $result['changed']
         . ($result['unchanged'] > 0 ? ', ' . t('bez zmian (nie miały zamienianego przypisania albo już mają docelowe)') . ': ' . $result['unchanged'] : '')
         . ($result['skipped'] > 0 ? ', ' . t('pominięte (brak prawa edycji albo wiersz już nie istnieje)') . ': ' . $result['skipped'] : '') . '.';
}
redirect($back);
