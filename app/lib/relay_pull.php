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

/** Żądanie portalu do agenta w trybie serwer: zawsze ten sam adres i port, podpisane kluczem tego agenta. */
function relay_agent_request(array $row, string $path, array $body, int $timeout): array
{
    $secret = relay_agent_secret($row);
    if ($secret === null) {
        throw new RuntimeException('agent nie ma klucza - pobierz paczkę ponownie');
    }
    if (empty($row['address'])) {
        throw new RuntimeException('agent nie ma wpisanego adresu (Agent relay → Adres / port)');
    }
    $ch = curl_init(rtrim((string) $row['address'], '/') . $path);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($body, JSON_UNESCAPED_UNICODE),
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json',
            'X-Sysmon-Agent: portal',
            'Authorization: Bearer ' . relay_token('portal', $secret, time()),
        ],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => min(10, $timeout),
        CURLOPT_TIMEOUT => $timeout,
        // Agent ma certyfikat samopodpisany (domyślnie); hasła, paczki i konsola są dodatkowo chronione jego kluczem.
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
    return $reply;
}

/** Wysyła agentowi nową wersję, gdy na nią pora. Agent uruchomi ją po zakończeniu skanów, zleceń i konsol. */
function relay_push_update(string $agentId): string
{
    $row = relay_agent_row($agentId);
    if (!$row || !relay_update_due($row) || (empty($row['update_requested']) && !empty($row['update_sent_at']) && strtotime((string) $row['update_sent_at']) > time() - 1800)) {
        return '';
    }
    $package = relay_update_package($agentId, (string) relay_agent_secret($row));
    $reply = relay_agent_request($row, '/v1/relay/update', $package, 180);
    relay_mark_update_sent($agentId);
    relay_note_version($agentId, is_array($reply['agent'] ?? null) ? $reply['agent'] : null);
    $text = 'wysłano wersję ' . $package['version'] . ' (' . $package['build'] . ')' . (empty($reply['accepted']) ? ' - agent jej nie przyjął' : '');
    log_event('relay', 'version', 'Agent „' . $agentId . '”: ' . $text, empty($reply['accepted']) ? 'warning' : 'info');
    return ', ' . $text;
}

function relay_pull_one(string $agentId): string
{
    $row = relay_agent_row($agentId);
    $ack = json_decode((string) ($row['pending_ack'] ?? ''), true);
    $ack = is_array($ack) ? array_values(array_filter($ack, 'is_string')) : [];
    $reply = relay_agent_request((array) $row, '/v1/relay/sync', [
        'credentials' => relay_credentials_for_agents($agentId),
        'jobs' => rce_jobs_for_agents($agentId),
        'ack' => $ack,
    ], 60);
    relay_note_version($agentId, is_array($reply['agent'] ?? null) ? $reply['agent'] : null);

    $records = is_array($reply['records'] ?? null) ? $reply['records'] : [];
    $keys = is_array($reply['keys'] ?? null) ? array_values(array_filter($reply['keys'], 'is_string')) : [];
    $result = $records ? relay_store_packet($agentId, ['records' => $records]) : ['accepted' => 0, 'rejected' => 0];
    // Klucze wracają jako potwierdzenie w następnym połączeniu - agent usuwa je z kolejki dopiero wtedy.
    relay_pull_mark($agentId, null, $keys);
    return 'odebrano ' . count($records) . ' rekordów (zapisano ' . (int) ($result['accepted'] ?? 0) . ')' . relay_push_update($agentId);
}
