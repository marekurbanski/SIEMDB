<?php

/**
 * Agenty w trybie listen (serwer): portal sam odpytuje agenta co minutę (POST /v1/relay/sync).
 * Wysyła dane dostępowe i zlecenia tego agenta, potwierdza poprzednią paczkę, odbiera nową kolejkę.
 * Każde połączenie podpisuje KLUCZEM TEGO AGENTA. Odcięte agenty są pomijane.
 */
function relay_pull_listen_agents(): array
{
    $log = [];
    $agents = db()->query("SELECT agent_id FROM relay_agents WHERE mode = 'listen' AND active = 1 AND address IS NOT NULL AND address <> '' ORDER BY agent_id")->fetchAll(PDO::FETCH_COLUMN);
    foreach ($agents as $agentId) {
        try {
            $log[] = $agentId . ': ' . relay_pull_one((string) $agentId);
        } catch (Throwable $e) {
            relay_pull_mark((string) $agentId, $e->getMessage());
            $log[] = $agentId . ': błąd - ' . $e->getMessage();
        }
    }
    return $log;
}

function relay_pull_mark(string $agentId, ?string $error, ?array $ack = null): void
{
    $pdo = db();
    if ($ack !== null) {
        $pdo->prepare('UPDATE relay_agents SET pending_ack = ?, last_pull_at = NOW(), last_seen_at = NOW(), last_pull_error = NULL WHERE agent_id = ?')
            ->execute([json_encode($ack), $agentId]);
        return;
    }
    $pdo->prepare('UPDATE relay_agents SET last_pull_at = NOW(), last_pull_error = ? WHERE agent_id = ?')
        ->execute([$error === null ? null : mb_substr($error, 0, 500), $agentId]);
}

function relay_pull_one(string $agentId): string
{
    $row = relay_agent_row($agentId);
    $secret = relay_agent_secret($row);
    if ($secret === null) {
        throw new RuntimeException('agent nie ma klucza - pobierz paczkę ponownie');
    }
    $url = rtrim((string) $row['address'], '/') . '/v1/relay/sync';
    $ack = json_decode((string) ($row['pending_ack'] ?? ''), true);
    $ack = is_array($ack) ? array_values(array_filter($ack, 'is_string')) : [];
    $body = json_encode([
        'credentials' => relay_credentials_for_agents($agentId),
        'jobs' => rce_jobs_for_agents($agentId),
        'ack' => $ack,
    ], JSON_UNESCAPED_UNICODE);

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => $body,
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json',
            'X-Sysmon-Agent: portal',
            'Authorization: Bearer ' . relay_token('portal', $secret, time()),
        ],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 60,
        // Agent ma certyfikat samopodpisany (domyślnie); łączność idzie w obrębie Twojej sieci.
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => 0,
    ]);
    $raw = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $err = curl_error($ch);
    curl_close($ch);
    if ($raw === false) {
        throw new RuntimeException('brak połączenia: ' . $err);
    }
    $reply = json_decode((string) $raw, true);
    if ($code !== 200 || !is_array($reply)) {
        $msg = is_array($reply) ? (string) ($reply['message'] ?? '') : '';
        throw new RuntimeException('HTTP ' . $code . ($msg !== '' ? ': ' . $msg : ''));
    }

    $records = is_array($reply['records'] ?? null) ? $reply['records'] : [];
    $keys = is_array($reply['keys'] ?? null) ? array_values(array_filter($reply['keys'], 'is_string')) : [];
    $result = $records ? relay_store_packet($agentId, ['records' => $records]) : ['accepted' => 0, 'rejected' => 0];
    // Klucze wracają jako potwierdzenie w następnym połączeniu - agent usuwa je z kolejki dopiero wtedy.
    relay_pull_mark($agentId, null, $keys);
    return 'odebrano ' . count($records) . ' rekordów (zapisano ' . (int) ($result['accepted'] ?? 0) . ')';
}
