<?php

/** Sugestia z okienka w stopce - odpowiedź JSON. */

header('Content-Type: application/json; charset=utf-8');
$reply = static function (int $code, string $message): never {
    http_response_code($code);
    exit(json_encode(['ok' => $code === 200, 'message' => $message], JSON_UNESCAPED_UNICODE));
};

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    $reply(405, t('Nie znaleziono strony.'));
}
if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
    $reply(403, t('Formularz wygasł - odśwież stronę i spróbuj ponownie.'));
}
try {
    feedback_send(current_user_record(), (string) ($_POST['text'] ?? ''), (string) ($_POST['reply'] ?? ''));
} catch (InvalidArgumentException $e) {
    $reply(422, $e->getMessage());
} catch (Throwable $e) {
    log_event('settings', 'feedback', 'Nie wysłano sugestii do autora: ' . $e->getMessage(), 'error');
    $reply(502, t('Nie udało się wysłać wiadomości.'));
}
log_event('ui', 'feedback', 'Wysłano sugestię do autora');
$reply(200, t('Dziękuję! Wiadomość wysłana.'));
