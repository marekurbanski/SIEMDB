<?php
declare(strict_types=1);

/*
 * Dostawcy AI obok Claude: OpenAI (ChatGPT) i DeepSeek. Oba mają ten sam interfejs („chat completions”), więc jedna
 * funkcja tłumaczy zapytanie portalu (zapisane w kształcie API Claude) i oddaje odpowiedź w tym samym kształcie,
 * w jakim czyta ją reszta portalu (content, usage, stopReason).
 * Model innego dostawcy ma w nazwie przedrostek, np. „openai:nazwa” - po nim zapytanie trafia do właściwego API także
 * wtedy, gdy zadanie zlecono przed zmianą ustawień. Listy modeli i cen nie ma w kodzie: lista przychodzi z API dostawcy
 * („Zapisz i sprawdź połączenie”), ceny do szacunku kosztu wpisuje administrator.
 */

/** id => [nazwa, adres API, kraj przetwarzania (do opisu), wzór klucza]. */
const AI_PROVIDERS = [
    'anthropic' => ['Claude (Anthropic)', 'https://api.anthropic.com', 'USA'],
    'openai' => ['ChatGPT (OpenAI)', 'https://api.openai.com/v1', 'USA'],
    'deepseek' => ['DeepSeek', 'https://api.deepseek.com', 'Chiny'],
];

final class AiProviderError extends RuntimeException
{
    public function __construct(public string $provider, public int $status, string $message, public string $errorCode = '')
    {
        parent::__construct($message);
    }
}

function ai_provider(): string
{
    $p = (string) setting_get('ai_provider', 'anthropic');
    return isset(AI_PROVIDERS[$p]) ? $p : 'anthropic';
}

/** Dostawca z nazwy modelu („openai:x” → openai; bez przedrostka Claude). */
function ai_model_provider(string $model): string
{
    $p = strstr($model, ':', true);
    return $p !== false && $p !== 'anthropic' && isset(AI_PROVIDERS[$p]) ? $p : 'anthropic';
}

/** Nazwa modelu tak, jak zna ją API dostawcy. */
function ai_model_bare(string $model): string
{
    return ai_model_provider($model) === 'anthropic' ? $model : substr($model, strlen(ai_model_provider($model)) + 1);
}

function ai_provider_model(string $provider): string
{
    return mb_substr(trim((string) setting_get('ai_model_' . $provider, '')), 0, 50);
}

/** [cena wejścia, cena wyjścia] w USD za milion tokenów, wpisane w Ustawieniach. */
function ai_provider_prices(string $provider): array
{
    return [max(0.0, (float) setting_get('ai_price_in_' . $provider, '0')), max(0.0, (float) setting_get('ai_price_out_' . $provider, '0'))];
}

/** Modele pobrane z API dostawcy przy ostatnim sprawdzeniu połączenia. */
function ai_provider_models(string $provider): array
{
    $list = json_decode((string) setting_get('ai_models_' . $provider, '[]'), true);
    return is_array($list) ? array_values(array_filter($list, 'is_string')) : [];
}

function ai_provider_base(string $provider): string
{
    // Zmienna tylko do testów (atrapa API); w normalnej pracy pusta.
    return rtrim(getenv('SIEMDB_AI_COMPAT_BASE_URL') ?: AI_PROVIDERS[$provider][1], '/');
}

function ai_provider_http(string $provider, bool $stream): \GuzzleHttp\Client
{
    $key = ai_api_key($provider);
    if ($key === '') {
        throw new RuntimeException(t('Nie podano klucza API dla {x} (Ustawienia → Asystent AI).', ['x' => AI_PROVIDERS[$provider][0]]));
    }
    return new \GuzzleHttp\Client(['http_errors' => false, 'connect_timeout' => 20, 'timeout' => $stream ? 1200 : 60, 'read_timeout' => 300, 'stream' => $stream,
        'headers' => ['Authorization' => 'Bearer ' . $key, 'Content-Type' => 'application/json', 'User-Agent' => 'SIEMDB']]);
}

/** Błąd z odpowiedzi API (JSON {"error": {"message", "code"|"type"}}). */
function ai_provider_fail(string $provider, int $status, string $body): AiProviderError
{
    $data = json_decode($body, true);
    $err = is_array($data['error'] ?? null) ? $data['error'] : [];
    $message = is_string($err['message'] ?? null) ? $err['message'] : mb_substr(trim($body), 0, 300);
    return new AiProviderError($provider, $status, $message, (string) ($err['code'] ?? ($err['type'] ?? '')));
}

/** Czytelny opis błędu dostawcy (bez treści klucza). */
function ai_provider_error_text(AiProviderError $e): string
{
    $name = AI_PROVIDERS[$e->provider][0];
    $low = strtolower($e->errorCode . ' ' . $e->getMessage());
    if ($e->status === 402 || str_contains($low, 'insufficient') || str_contains($low, 'billing') || str_contains($low, 'exceeded your current quota')) {
        return t('Na koncie API {x} brak środków – doładuj je u dostawcy.', ['x' => $name]);
    }
    if ($e->status === 401 || $e->status === 403) {
        return t('API odrzuciło klucz (brak dostępu). Sprawdź klucz w Ustawieniach → Asystent AI.');
    }
    if ($e->status === 429) {
        return t('Przekroczony limit zapytań API – spróbuj za kilka minut.');
    }
    if ($e->status === 404 || str_contains($low, 'model_not_found') || str_contains($low, 'model not exist')) {
        return t('API {x} nie zna tego modelu. Wybierz model z listy w Ustawieniach → Asystent AI.', ['x' => $name]);
    }
    return t('API zwróciło błąd: {x}', ['x' => trim($e->status . ' ' . mb_substr($e->getMessage(), 0, 300))]);
}

/** Sprawdza klucz bez kosztu (lista modeli) i zapamiętuje listę do podpowiedzi. Zwraca [ok, komunikat]. */
function ai_provider_test(string $provider): array
{
    try {
        $resp = ai_provider_http($provider, false)->get(ai_provider_base($provider) . '/models');
        $body = (string) $resp->getBody();
        if ($resp->getStatusCode() !== 200) {
            throw ai_provider_fail($provider, $resp->getStatusCode(), $body);
        }
        $ids = [];
        foreach ((array) (json_decode($body, true)['data'] ?? []) as $m) {
            if (is_string($m['id'] ?? null) && preg_match('/^[A-Za-z0-9._:\/-]{1,50}$/', $m['id'])) {
                $ids[] = $m['id'];
            }
        }
        sort($ids);
        setting_set('ai_models_' . $provider, (string) json_encode(array_slice($ids, 0, 300)));
        $model = ai_provider_model($provider);
        if ($model === '') {
            return [true, t('Połączenie działa. Wybierz teraz model z listy ({n}) i zapisz.', ['n' => count($ids)])];
        }
        if ($ids && !in_array($model, $ids, true)) {
            return [false, t('Połączenie działa, ale API {x} nie zna tego modelu. Wybierz model z listy w Ustawieniach → Asystent AI.', ['x' => AI_PROVIDERS[$provider][0]])];
        }
        return [true, t('Połączenie działa: {x} ({y}).', ['x' => $model, 'y' => AI_PROVIDERS[$provider][0]])];
    } catch (Throwable $e) {
        return [false, ai_error_text($e)];
    }
}

/** Treść wiadomości w kształcie Claude (tekst albo bloki) → zwykły tekst. */
function ai_provider_flatten(mixed $content): string
{
    if (!is_array($content)) {
        return (string) $content;
    }
    $text = '';
    foreach ($content as $block) {
        if (is_array($block) && ($block['type'] ?? '') === 'text') {
            $text .= ($text !== '' ? "\n\n" : '') . (string) ($block['text'] ?? '');
        }
    }
    return $text;
}

/**
 * Zapytanie do OpenAI / DeepSeek. $params jak dla API Claude (model z przedrostkiem, maxTokens, system, messages,
 * outputConfig). Zwraca obiekt o polach content, usage, stopReason, stopDetails - jak wiadomość Claude.
 */
function ai_provider_request(array $params): object
{
    $provider = ai_model_provider((string) $params['model']);
    $messages = [];
    $system = ai_provider_flatten($params['system'] ?? '');
    if ($system !== '') {
        $messages[] = ['role' => 'system', 'content' => $system];
    }
    foreach ((array) ($params['messages'] ?? []) as $m) {
        $messages[] = ['role' => $m['role'] === 'assistant' ? 'assistant' : 'user', 'content' => ai_provider_flatten($m['content'] ?? '')];
    }
    $body = ['model' => ai_model_bare((string) $params['model']), 'messages' => $messages, 'stream' => true, 'stream_options' => ['include_usage' => true]];
    // Pola opcjonalne: gdy model któregoś nie przyjmuje (400 z jego nazwą), zapytanie idzie jeszcze raz bez niego.
    $optional = [];
    if (!empty($params['maxTokens'])) {
        $optional[$provider === 'openai' ? 'max_completion_tokens' : 'max_tokens'] = (int) $params['maxTokens'];
    }
    if (isset($params['outputConfig']['format'])) {
        $optional['response_format'] = ['type' => 'json_object'];
    }
    $effort = (string) ($params['outputConfig']['effort'] ?? '');
    if ($provider === 'openai' && $effort !== '') {
        $optional['reasoning_effort'] = in_array($effort, ['low', 'medium'], true) ? $effort : 'high';
    }
    $http = ai_provider_http($provider, true);
    for ($try = 0; ; $try++) {
        try {
            $resp = $http->post(ai_provider_base($provider) . '/chat/completions', ['body' => json_encode($body + $optional, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)]);
        } catch (\GuzzleHttp\Exception\ConnectException $e) {
            throw new AiProviderError($provider, 0, 'connection');
        }
        $status = $resp->getStatusCode();
        if ($status === 200) {
            break;
        }
        $error = ai_provider_fail($provider, $status, (string) $resp->getBody());
        $dropped = false;
        if ($status === 400 || $status === 422) {
            foreach (array_keys($optional) as $name) {
                // „max_tokens” w komunikacie dotyczy też max_completion_tokens (za duży limit dla modelu).
                if (str_contains($error->getMessage(), $name) || (str_contains($name, 'max_') && str_contains($error->getMessage(), 'max_tokens'))) {
                    unset($optional[$name]);
                    $dropped = true;
                }
            }
        }
        if (!$dropped || $try >= 3) {
            throw $error;
        }
    }
    $text = '';
    $finish = '';
    $usage = [];
    $done = false;
    $buffer = '';
    $stream = $resp->getBody();
    while (!$stream->eof()) {
        $buffer .= $stream->read(8192);
        while (($pos = strpos($buffer, "\n")) !== false) {
            $line = trim(substr($buffer, 0, $pos));
            $buffer = substr($buffer, $pos + 1);
            if (!str_starts_with($line, 'data:')) {
                continue;
            }
            $payload = trim(substr($line, 5));
            if ($payload === '[DONE]') {
                $done = true;
                continue;
            }
            $event = json_decode($payload, true);
            if (!is_array($event)) {
                continue;
            }
            if (is_array($event['error'] ?? null)) {
                throw new AiProviderError($provider, 500, (string) ($event['error']['message'] ?? 'error'), (string) ($event['error']['code'] ?? ''));
            }
            $choice = $event['choices'][0] ?? null;
            if (is_array($choice)) {
                $text .= (string) ($choice['delta']['content'] ?? '');     // tok myślenia (reasoning_content) pomijamy
                $finish = (string) ($choice['finish_reason'] ?? '') ?: $finish;
            }
            if (is_array($event['usage'] ?? null)) {
                $usage = $event['usage'];
            }
        }
    }
    if (!$done && $finish === '') {
        throw new RuntimeException('Połączenie z API przerwało się przed końcem odpowiedzi.');
    }
    $cached = (int) ($usage['prompt_tokens_details']['cached_tokens'] ?? ($usage['prompt_cache_hit_tokens'] ?? 0));
    return (object) [
        'content' => [(object) ['type' => 'text', 'text' => $text]],
        'stopReason' => match ($finish) { 'length' => 'max_tokens', 'content_filter' => 'refusal', default => 'end_turn' },
        'stopDetails' => null,
        'usage' => (object) ['inputTokens' => max(0, (int) ($usage['prompt_tokens'] ?? 0) - $cached), 'outputTokens' => (int) ($usage['completion_tokens'] ?? 0),
            'cacheReadInputTokens' => $cached, 'cacheCreationInputTokens' => 0],
    ];
}
