<?php

/**
 * Stopka z wersją i autorem oraz okienko „O programie” z formularzem sugestii.
 * Sugestia idzie e-mailem przez pocztę skonfigurowaną w portalu. Gdy jej nie ma, okienko otwiera program pocztowy użytkownika.
 */

const AUTHOR_NAME = 'Marek Urbański';
const AUTHOR_ROLE = 'DevOps';
const AUTHOR_EMAIL = 'marek@www2.pl';
const FEEDBACK_MAX = 4000;

/** Wysyła sugestię od razu, żeby użytkownik wiedział, czy doszła. Błąd = wyjątek z tekstem dla użytkownika. */
function feedback_send(array $user, string $text, string $reply): void
{
    $text = trim($text);
    $reply = trim($reply);
    if (mb_strlen($text) < 5) {
        throw new InvalidArgumentException(t('Napisz, co warto poprawić albo dodać.'));
    }
    if (mb_strlen($text) > FEEDBACK_MAX) {
        throw new InvalidArgumentException(t('Wiadomość jest za długa (najwyżej {n} znaków).', ['n' => FEEDBACK_MAX]));
    }
    if ($reply !== '' && !filter_var($reply, FILTER_VALIDATE_EMAIL)) {
        throw new InvalidArgumentException(t('Niepoprawny adres e-mail.'));
    }
    if (!throttle_ok('feedback:' . (int) $user['id'], 5, 3600)) {
        throw new InvalidArgumentException(t('Za dużo wiadomości. Spróbuj ponownie za godzinę.'));
    }
    $body = $text . "\n\n--\n" . 'Od: ' . ($user['name'] ?? '') . ($reply !== '' ? ' <' . $reply . '>' : '') . "\n" . app_name() . ' ' . app_version();
    mail_send(AUTHOR_EMAIL, app_name() . ' – sugestia', $body, null, $reply);
}

function render_footer_author(array $user): string
{
    $version = app_version();
    ob_start(); ?>
    <footer class="main-footer app-footer">
        <button type="button" class="btn btn-link" data-toggle="modal" data-target="#about-modal">© <?= e(date('Y')) ?> · <?= te('wersja {v}', ['v' => $version]) ?> · <?= e(AUTHOR_NAME . ' – ' . AUTHOR_ROLE) ?></button>
    </footer>
    <?php return (string) ob_get_clean();
}

function render_about_modal(array $user): string
{
    $ready = mail_configured();
    $subject = app_name() . ' ' . app_version() . ' – ' . t('sugestia');
    ob_start(); ?>
    <div class="modal fade" id="about-modal" tabindex="-1" role="dialog" aria-labelledby="about-title" aria-hidden="true">
        <div class="modal-dialog" role="document">
            <form class="modal-content" id="about-form" method="post" action="index.php?page=feedback" data-ready="<?= $ready ? '1' : '0' ?>" data-mail="<?= e(AUTHOR_EMAIL) ?>" data-subject="<?= e($subject) ?>">
                <input type="hidden" name="csrf" value="<?= e(sysmon_csrf()) ?>">
                <div class="modal-header">
                    <h2 class="modal-title h5" id="about-title"><?= e(app_name()) ?> <small class="text-muted"><?= te('wersja {v}', ['v' => app_version()]) ?></small></h2>
                    <button type="button" class="close" data-dismiss="modal" aria-label="<?= te('Zamknij') ?>"><span aria-hidden="true">&times;</span></button>
                </div>
                <div class="modal-body">
                    <p><?= te('Ewidencja i monitoring infrastruktury: serwery, maszyny wirtualne, sieci, projekty i podatności w jednym miejscu. Portal sam skanuje urządzenia i łączy zebrane dane ze sobą.') ?></p>
                    <p class="mb-3"><?= te('Autor') ?>: <strong><?= e(AUTHOR_NAME) ?></strong>, <?= e(AUTHOR_ROLE) ?> · <a href="mailto:<?= e(AUTHOR_EMAIL) ?>"><?= e(AUTHOR_EMAIL) ?></a></p>
                    <div class="form-group">
                        <label for="about-text"><?= te('Twoja sugestia') ?></label>
                        <textarea class="form-control" id="about-text" name="text" rows="5" minlength="5" maxlength="<?= FEEDBACK_MAX ?>" required placeholder="<?= te('Co warto poprawić albo dodać?') ?>"></textarea>
                    </div>
                    <?php if ($ready): ?>
                        <div class="form-group mb-2">
                            <label for="about-reply"><?= te('E-mail do odpowiedzi (opcjonalnie)') ?></label>
                            <input class="form-control" type="email" id="about-reply" name="reply" maxlength="190" autocomplete="off" value="<?= e((string) ($user['email'] ?? '')) ?>">
                        </div>
                        <p class="text-muted small mb-0"><?= te('Do autora trafi ta treść, Twoje imię, podany e-mail i wersja portalu.') ?></p>
                    <?php else: ?>
                        <p class="text-muted small mb-0"><?= te('Portal nie ma ustawionej poczty, więc wiadomość otworzy się w Twoim programie pocztowym.') ?></p>
                    <?php endif; ?>
                    <div id="about-result" class="mt-3" role="status" aria-live="polite"></div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-outline-secondary" data-dismiss="modal"><?= te('Zamknij') ?></button>
                    <button type="submit" class="btn btn-primary"><i class="fas fa-paper-plane mr-1" aria-hidden="true"></i><?= $ready ? te('Wyślij') : te('Otwórz w poczcie') ?></button>
                </div>
            </form>
        </div>
    </div>
    <?php return (string) ob_get_clean();
}
