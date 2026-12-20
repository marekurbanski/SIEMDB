<?php

// Dokumentacja API: lista operacji z przykładami w kilku językach, formularz "Wypróbuj", specyfikacja OpenAPI do pobrania.
if (!current_user()) {
    redirect('index.php?page=login');
}

if (($_GET['download'] ?? '') === 'openapi') {
    header('Content-Type: application/json; charset=utf-8');
    header('Content-Disposition: attachment; filename="sysmon-openapi.json"');
    echo json_encode(apidocs_openapi(apidocs_base_urls()[1]), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    return;
}

layout_add_style('assets/apidocs.css?v=20261201-1');
layout_add_script('assets/apidocs.js?v=20261219-lang3');
render_layout(t('Dokumentacja API'), render_apidocs_page(), 'apidocs');
