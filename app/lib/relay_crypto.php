<?php

/**
 * Szyfrowanie haseł w łańcuchu agentów (transport). Wspólny szyfr dla wszystkich: klucz z SYSMON_RELAY_SECRET.
 * Konstrukcja tylko z HMAC-SHA256 (strumień CTR + znacznik MAC, encrypt-then-MAC), więc da się ją odtworzyć
 * w Pythonie bez zewnętrznych bibliotek. Format: "v2:" + base64(nonce[16] | szyfrogram | tag[32]).
 */

function relay_crypto_keys(string $secret): array
{
    return [
        hash_hmac('sha256', 'sysmon-relay-creds-enc', $secret, true),
        hash_hmac('sha256', 'sysmon-relay-creds-mac', $secret, true),
    ];
}

function relay_crypto_stream(string $key, string $nonce, int $length): string
{
    $out = '';
    for ($counter = 0; strlen($out) < $length; $counter++) {
        $out .= hash_hmac('sha256', $nonce . pack('N', $counter), $key, true);
    }
    return substr($out, 0, $length);
}

/** Szyfruje tekst hasła kluczem łańcucha (wspólnym dla wszystkich agentów). */
function relay_pack_secret(string $plain, string $secret): string
{
    [$encKey, $macKey] = relay_crypto_keys($secret);
    $nonce = random_bytes(16);
    $cipher = $plain ^ relay_crypto_stream($encKey, $nonce, strlen($plain));
    $tag = hash_hmac('sha256', $nonce . $cipher, $macKey, true);
    return 'v2:' . base64_encode($nonce . $cipher . $tag);
}

/** Odszyfrowuje wartość z relay_pack_secret. Zwraca null, gdy klucz się nie zgadza albo dane są uszkodzone. */
function relay_unpack_secret(?string $packed, string $secret): ?string
{
    if ($packed === null || $packed === '' || !str_starts_with($packed, 'v2:') || $secret === '') {
        return null;
    }
    $raw = base64_decode(substr($packed, 3), true);
    if ($raw === false || strlen($raw) < 48) {
        return null;
    }
    [$encKey, $macKey] = relay_crypto_keys($secret);
    $nonce = substr($raw, 0, 16);
    $tag = substr($raw, -32);
    $cipher = substr($raw, 16, -32);
    if (!hash_equals(hash_hmac('sha256', $nonce . $cipher, $macKey, true), $tag)) {
        return null;
    }
    return $cipher ^ relay_crypto_stream($encKey, $nonce, strlen($cipher));
}
