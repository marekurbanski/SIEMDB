<?php

/**
 * Konsola SSH/Telnet przez agenta relay - tym samym portem, którym agent wymienia dane z portalem:
 *  - tryb serwer (listen): portal wysyła polecenie wprost do agenta (POST /v1/relay/term na jego adres),
 *  - tryb klient (uplink): portal nie może połączyć się z agentem, więc zostawia polecenie w usłudze sysmon_term,
 *    a agent odbiera je czekającym zapytaniem do portalu (POST /v1/relay/term-poll) i odsyła wynik (term-reply).
 *
 * Polecenie i odpowiedź są zaszyfrowane kluczem agenta (relay_crypto.php), bo w terminalu wpisuje się hasła,
 * a agent ma zwykle certyfikat samopodpisany. Każde polecenie ma jednorazowy identyfikator - nie da się go powtórzyć.
 */

/** Wysyła polecenie (open, read, input, resize, close) do agenta i zwraca jego odpowiedź. */
function relay_term_call(string $agentId, array $message, int $wait = 15): array
{
    $row = relay_agent_row($agentId);
    $secret = relay_agent_secret($row);
    if ($secret === null || empty($row['active'])) {
        throw new RuntimeException('Agent „' . $agentId . '” jest odcięty albo nie ma klucza.');
    }
    $id = bin2hex(random_bytes(12));
    $payload = relay_pack_secret((string) json_encode(['id' => $id, 'ts' => time()] + $message), relay_derive_key($secret, 'sysmon-relay-term-request'));
    if ($row['mode'] === 'listen') {
        try {
            $raw = relay_agent_request($row, '/v1/relay/term', ['payload' => $payload], $wait);
        } catch (RuntimeException $e) {
            throw new RuntimeException('Agent „' . $agentId . '”: ' . $e->getMessage());
        }
    } else {
        $raw = term_call('POST', '/rpc/' . rawurlencode($agentId), ['payload' => $payload, 'wait' => $wait], $wait);
    }
    $plain = relay_unpack_secret((string) ($raw['payload'] ?? ''), relay_derive_key($secret, 'sysmon-relay-term-reply'));
    $reply = $plain === null ? null : json_decode($plain, true);
    if (!is_array($reply) || ($reply['id'] ?? '') !== $id) {
        throw new RuntimeException('Agent „' . $agentId . '” odesłał nieczytelną odpowiedź.');
    }
    if (empty($reply['ok'])) {
        throw new RuntimeException(term_error_message((string) ($reply['error'] ?? '')));
    }
    return $reply;
}

/** Strona agenta w trybie klient: odbiór poleceń i odesłanie odpowiedzi. Portal tylko przekazuje zaszyfrowaną treść. */
function relay_term_mailbox(string $agentId, string $action, array $body): array
{
    $box = '/rpc/' . rawurlencode($agentId);
    try {
        if ($action === 'term-reply') {
            term_call('POST', $box . '/reply', ['id' => (string) ($body['id'] ?? ''), 'payload' => (string) ($body['payload'] ?? '')]);
            return ['status' => 'ok'];
        }
        $wait = max(1, min(25, (int) ($body['wait'] ?? 20)));
        $reply = term_call('GET', $box . '/next?wait=' . $wait, null, $wait);
        return ['status' => 'ok', 'commands' => array_values((array) ($reply['commands'] ?? []))];
    } catch (RuntimeException $e) {
        throw new ApiError(503, 'term_unavailable', $e->getMessage());
    }
}

/** Agenci, przez których da się otworzyć konsolę: nowa wersja, aktywni, w trybie serwer z wpisanym adresem. */
function relay_term_agents(): array
{
    static $agents = null;
    return $agents ??= db()->query("SELECT agent_id FROM relay_agents WHERE active = 1 AND secret_enc IS NOT NULL AND build IS NOT NULL
        AND (mode = 'uplink' OR (address IS NOT NULL AND address <> ''))")->fetchAll(PDO::FETCH_COLUMN);
}
