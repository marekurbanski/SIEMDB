<?php

/** Wykres Gantta zadań ze wszystkich projektów widocznych dla użytkownika (z uwzględnieniem filtra globalnego). */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=utf-8');
    try {
        if (!sysmon_csrf_ok($_POST['csrf'] ?? null)) {
            throw new RuntimeException(t('Sesja wygasła – odśwież stronę.'));
        }
        echo json_encode(['ok' => true] + task_gantt_post($_POST), JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    } catch (RuntimeException $e) {
        http_response_code(422);
        echo json_encode(['ok' => false, 'error' => $e instanceof PDOException ? t('Nie udało się zapisać.') : td($e->getMessage())], JSON_UNESCAPED_UNICODE);
    }
    return;
}

task_order_normalize(db());
$tasks = array_values(array_filter(
    scope_filter_rows('tasks', db()->query('SELECT * FROM tasks')->fetchAll()),
    fn ($task) => user_can_row('view', 'tasks', $task)
));

ob_start();
?>
<div class="card">
    <div class="card-header d-flex align-items-center flex-wrap">
        <h3 class="card-title mr-auto mb-0"><i class="fas fa-stream mr-2"></i><?= te('Zadania w czasie') ?></h3>
        <a class="btn btn-sm btn-default" href="index.php?page=entity&type=tasks"><i class="fas fa-tasks mr-1"></i><?= te('Lista zadań') ?></a>
        <?php if (user_can_create('tasks')): ?><a class="btn btn-sm btn-primary ml-2" href="index.php?page=entity&type=tasks&action=new"><i class="fas fa-plus mr-1"></i><?= te('Nowe zadanie') ?></a><?php endif; ?>
    </div>
    <div class="card-body"><?= $tasks ? render_gantt($tasks, true) : '<p class="text-muted mb-0">' . te('Nie ma jeszcze żadnych zadań. Wykres pojawi się po dodaniu pierwszego.') . '</p>' ?></div>
</div>
<?php
render_layout(t('Wykres Gantta'), (string) ob_get_clean(), 'gantt');
