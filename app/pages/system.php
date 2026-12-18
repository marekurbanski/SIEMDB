<?php

/** Dawna mapa systemu: systemy zostały scalone z projektami - stare linki prowadzą do projektu, którym stał się system. */
$projectId = project_for_old_system((int) ($_GET['id'] ?? 0));
redirect($projectId ? 'index.php?page=project&id=' . $projectId : 'index.php?page=entity&type=projects');
