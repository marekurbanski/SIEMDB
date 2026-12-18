<?php

// Zapis filtra globalnego z górnego paska (firma / projekt / tagi) i powrót na stronę, z której przyszedł wybór.
if (!current_user()) {
    redirect('index.php?page=login');
}
$back = scope_filter_back((string) ($_POST['back'] ?? 'index.php'));
if ($_SERVER['REQUEST_METHOD'] === 'POST' && sysmon_csrf_ok($_POST['csrf'] ?? null)) {
    scope_filter_handle_post($_POST);
}
redirect($back);
