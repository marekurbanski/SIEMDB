<?php

// Pomoc: dokumentacja użytkownika (tematy z app/help/*.md), z wyszukiwaniem w treści.
if (!current_user()) {
    redirect('index.php?page=login');
}

$helpTopic = (string) ($_GET['topic'] ?? '');
$helpQuery = trim((string) ($_GET['q'] ?? ''));
$helpTitle = help_topics()[$helpTopic]['title'] ?? null;

layout_add_style('assets/help.css?v=20261201-1');
render_layout($helpTitle !== null && $helpQuery === '' ? t('Pomoc') . ': ' . $helpTitle : t('Pomoc'), render_help_page($helpTopic, $helpQuery), 'help');
