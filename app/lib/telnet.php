<?php

/**
 * Telnet jako drugi, obok SSH, sposób wykonywania komend na urządzeniu.
 *
 * Skany nie wiedzą, czym idzie komenda: scan_ssh_exec() przekazuje ją tutaj, gdy urządzenie ma połączenie "telnet",
 * i dostaje ten sam wynik ['code', 'stdout', 'stderr']. Jedno logowanie na cały skan (sesja w $ctx['telnet']).
 *
 * Dwa tryby pracy po zalogowaniu:
 *  - powłoka (Linux / Unix): komendy idą do nieinteraktywnego "sh" czytającego z terminala, a wynik i kod wyjścia
 *    wycinają znaczniki - dzięki temu działa też skrypt podawany na wejście (agent, pingi otoczenia);
 *  - konsola urządzenia (Cisco, MikroTik, FortiGate): komenda → czytanie do powrotu znaku zachęty, stronicowanie
 *    ("--More--") przewijane spacją.
 *
 * Telnet nie szyfruje: login i hasło idą przez sieć jawnym tekstem. Formularz o tym uprzedza.
 */

const TELNET_IAC = "\xFF";

function telnet_is_shell(string $deviceType): bool
{
    return in_array($deviceType, ['linux', 'proxmox', 'esxi'], true);
}

/** Czy ostatni wiersz bufora to znak zachęty danego rodzaju urządzenia. */
function telnet_prompt_match(string $deviceType, string $buffer): bool
{
    $line = (string) preg_replace('/^.*[\r\n]/s', '', $buffer);
    if ($line === '' || strlen($line) > 200) {
        return false;
    }
    return match ($deviceType) {
        'cisco' => (bool) preg_match('/^[\w.\-@\/:()+~]{1,80}[>#]\s?$/', $line),
        'fortigate' => (bool) preg_match('/^[\w.\-]{1,80}(?: \([\w.\-: ]+\))? [#$] ?$/', $line),
        'mikrotik' => (bool) preg_match('/\[[^\]\r\n]{1,80}\]\s(?:\/[^>\r\n]*)?>\s?$/', $line),
        default => (bool) preg_match('/[$#>%]\s?$/', $line) && !preg_match('/(login|username|password)\s*:\s*$/i', $line),
    };
}

/** Usuwa sekwencje sterujące terminala i wykonuje cofnięcia (backspace), zostawiając czysty tekst. */
function telnet_clean(string $text): string
{
    $text = (string) preg_replace('/\x1B\[[0-9;?]*[ -\/]*[@-~]|\x1B[()][0-9A-B]|\x1B[=>78cDEHM]/', '', $text);
    if (str_contains($text, "\x08")) {
        $out = '';
        $length = strlen($text);
        for ($i = 0; $i < $length; $i++) {
            if ($text[$i] === "\x08") {
                $out = $out !== '' && !in_array($out[-1], ["\n", "\r"], true) ? substr($out, 0, -1) : $out;
            } else {
                $out .= $text[$i];
            }
        }
        $text = $out;
    }
    $text = str_replace(["\r\n", "\x00", "\x07"], ["\n", '', ''], $text);
    // Samotny powrót karetki = urządzenie nadpisuje wiersz od początku (np. po "--More--"): zostaje to, co po nim.
    $text = (string) preg_replace('/^[^\n]*\r(?!\n)/m', '', $text);
    return str_replace("\r", '', $text);
}

/** Wycina z początku wyniku echo wysłanej komendy (urządzenie może je zawinąć w kilka wierszy). */
function telnet_strip_echo(string $out, string $command): string
{
    $command = (string) preg_replace('/\s+/', '', $command);
    if ($command === '') {
        return $out;
    }
    $j = 0;
    $n = strlen($command);
    $length = strlen($out);
    for ($i = 0; $i < $length && $j < $n; $i++) {
        $c = $out[$i];
        if ($c === ' ' || $c === "\n" || $c === "\t") {
            continue;
        }
        if ($c !== $command[$j]) {
            return $out;
        }
        $j++;
    }
    if ($j < $n) {
        return $out;
    }
    $rest = substr($out, $i);
    $nl = strpos($rest, "\n");
    return $nl === false ? '' : substr($rest, $nl + 1);
}

/* ====================== Transport ====================== */

/** Wysyła tekst: znaki 0xFF podwojone, koniec wiersza jako CR LF (wymóg protokołu). */
function telnet_send(array &$session, string $text): void
{
    $data = str_replace(TELNET_IAC, TELNET_IAC . TELNET_IAC, $text);
    $data = str_replace("\n", "\r\n", str_replace("\r\n", "\n", $data));
    $deadline = microtime(true) + 60;
    while ($data !== '') {
        $written = @fwrite($session['sock'], $data);
        if ($written === false || feof($session['sock'])) {
            throw new RuntimeException('Urządzenie zamknęło połączenie Telnet.');
        }
        if ($written === 0) {
            if (microtime(true) > $deadline) {
                throw new RuntimeException('Urządzenie nie przyjmuje danych przez Telnet (przepełniony bufor).');
            }
            $read = null;
            $write = [$session['sock']];
            $except = null;
            @stream_select($read, $write, $except, 1);
            // W trakcie wysyłania dużego skryptu urządzenie już odpowiada - odbieramy, żeby nie zablokować obu stron.
            telnet_receive($session, 0.0);
            continue;
        }
        $data = (string) substr($data, $written);
    }
}

/**
 * Odbiera to, co jest gotowe (czekając najwyżej $wait sekund), odpowiada na negocjację opcji i dopisuje tekst do bufora.
 * Zwraca liczbę odebranych bajtów tekstu; -1, gdy druga strona zamknęła połączenie.
 */
function telnet_receive(array &$session, float $wait): int
{
    $read = [$session['sock']];
    $write = null;
    $except = null;
    $ready = @stream_select($read, $write, $except, (int) floor($wait), (int) (($wait - floor($wait)) * 1000000));
    if (!$ready) {
        return 0;
    }
    $chunk = @fread($session['sock'], 65536);
    if ($chunk === false || $chunk === '') {
        return feof($session['sock']) ? -1 : 0;
    }
    $data = $session['pending'] . $chunk;
    $session['pending'] = '';
    $text = '';
    $reply = '';
    $length = strlen($data);
    for ($i = 0; $i < $length; $i++) {
        $c = $data[$i];
        if ($c !== TELNET_IAC) {
            $text .= $c;
            continue;
        }
        if ($i + 1 >= $length) {
            $session['pending'] = substr($data, $i);
            break;
        }
        $command = ord($data[$i + 1]);
        if ($command === 255) {                    // podwojone 0xFF = zwykły bajt danych
            $text .= TELNET_IAC;
            $i++;
        } elseif ($command >= 251 && $command <= 254) {   // WILL / WONT / DO / DONT + opcja
            if ($i + 2 >= $length) {
                $session['pending'] = substr($data, $i);
                break;
            }
            $option = $data[$i + 2];
            $code = ord($option);
            if ($command === 253) {                // DO: niczego po swojej stronie nie włączamy
                $reply .= TELNET_IAC . chr(252) . $option;
            } elseif ($command === 251) {          // WILL: zgoda na echo i tryb znakowy serwera, reszta nie
                $reply .= TELNET_IAC . chr(in_array($code, [1, 3], true) ? 253 : 254) . $option;
            }
            $i += 2;
        } elseif ($command === 250) {              // podnegocjacja: pomijamy do IAC SE
            $end = strpos($data, TELNET_IAC . chr(240), $i);
            if ($end === false) {
                $session['pending'] = substr($data, $i);
                break;
            }
            $i = $end + 1;
        } else {
            $i++;                                   // pozostałe komendy są dwubajtowe
        }
    }
    if ($reply !== '') {
        @fwrite($session['sock'], $reply);
    }
    $session['buffer'] .= $text;
    return strlen($text);
}

/**
 * Czyta, aż $done(bufor) zwróci prawdę. Gdy $done wymaga ciszy, sprawdzany jest dopiero po $quiet sekundach bez danych.
 * Rzuca wyjątek po przekroczeniu czasu albo zerwaniu połączenia.
 */
function telnet_read_until(array &$session, callable $done, float $timeout, float $quiet = 0.0, string $what = 'odpowiedź urządzenia'): void
{
    $deadline = microtime(true) + $timeout;
    while (true) {
        if ($quiet <= 0.0 && $done($session['buffer'])) {
            return;
        }
        $left = $deadline - microtime(true);
        if ($left <= 0) {
            throw new RuntimeException('Przekroczono czas ' . (int) $timeout . ' s (Telnet: ' . $what . ').');
        }
        $got = telnet_receive($session, $quiet > 0.0 ? min($quiet, $left) : min(1.0, $left));
        if ($got < 0) {
            if ($done($session['buffer'])) {
                return;
            }
            throw new RuntimeException('Urządzenie zamknęło połączenie Telnet (' . $what . ').');
        }
        if ($quiet > 0.0 && $got === 0 && $done($session['buffer'])) {
            return;
        }
        if (strlen($session['buffer']) > 64 * 1024 * 1024) {
            throw new RuntimeException('Urządzenie zwróciło zbyt dużo danych przez Telnet.');
        }
    }
}

/* ====================== Logowanie ====================== */

/** Otwiera połączenie i loguje się. Zwraca sesję; rzuca RuntimeException z kodem 5 (złe hasło) albo 255 (brak połączenia). */
function telnet_open(array $target, string $secret, ?callable $log = null): array
{
    $type = (string) $target['device_type'];
    $sock = @stream_socket_client('tcp://' . $target['host'] . ':' . (int) $target['port'], $errno, $errstr, 12);
    if (!$sock) {
        throw new RuntimeException('Brak połączenia Telnet z ' . $target['host'] . ':' . (int) $target['port'] . ($errstr !== '' ? ' (' . $errstr . ')' : '') . '.', 255);
    }
    stream_set_blocking($sock, false);
    $session = ['sock' => $sock, 'buffer' => '', 'pending' => '', 'type' => $type, 'seq' => 0, 'shell' => false];

    $username = (string) $target['username'];
    if ($type === 'mikrotik' && $username !== '' && !str_contains($username, '+')) {
        $username .= '+cte511w';      // RouterOS: bez kolorów, bez wykrywania terminala, tryb prosty, szeroki wiersz
    }
    $sentUser = 0;
    $sentPass = 0;
    $nudged = false;
    $started = microtime(true);
    $lastData = microtime(true);
    $transcript = '';

    while (true) {
        if (microtime(true) - $started > 30) {
            fclose($sock);
            throw new RuntimeException('Logowanie Telnet nie zakończyło się w 30 s. Ostatnia odpowiedź urządzenia: ' . mb_substr(trim(telnet_clean($transcript . $session['buffer'])), -200), 255);
        }
        $got = telnet_receive($session, 0.5);
        if ($got < 0) {
            $tail = trim(telnet_clean($transcript . $session['buffer']));
            fclose($sock);
            $bad = $sentPass > 0;
            throw new RuntimeException(($bad ? 'Urządzenie odrzuciło logowanie Telnet (zły login albo hasło)' : 'Urządzenie zamknęło połączenie Telnet przed logowaniem') . ($tail !== '' ? ': ' . mb_substr($tail, -200) : '.'), $bad ? 5 : 255);
        }
        if ($got > 0) {
            $lastData = microtime(true);
            continue;       // czekamy na chwilę ciszy - dopiero wtedy widać cały znak zachęty
        }
        $clean = telnet_clean($session['buffer']);
        $tail = substr($clean, -400);
        $line = rtrim((string) preg_replace('/^.*\n/s', '', $tail), ' ');

        if ($sentPass > 0 && preg_match('/login incorrect|authentication fail|access denied|login invalid|bad password|invalid (?:login|password|user)|login failed|permission denied|% (?:bad|authentication)|incorrect (?:login|password)/i', $tail)) {
            fclose($sock);
            throw new RuntimeException('Urządzenie odrzuciło logowanie Telnet (zły login albo hasło).', 5);
        }
        if (preg_match('/(?:login|username|user ?name|user|account)\s*:$/i', $line)) {
            if ($sentUser >= 1 && $sentPass >= 1) {
                fclose($sock);
                throw new RuntimeException('Urządzenie odrzuciło logowanie Telnet (zły login albo hasło).', 5);
            }
            $transcript .= $session['buffer'];
            $session['buffer'] = '';
            telnet_send($session, $username . "\n");
            $sentUser++;
            continue;
        }
        if (preg_match('/pass(?:word|code)[^:\n]*:$/i', $line)) {
            if ($sentPass >= 1) {
                fclose($sock);
                throw new RuntimeException('Urządzenie odrzuciło logowanie Telnet (złe hasło).', 5);
            }
            $transcript .= $session['buffer'];
            $session['buffer'] = '';
            telnet_send($session, $secret . "\n");
            $sentPass++;
            continue;
        }
        if (preg_match('/\[y\/n\]:?$/i', $line)) {                    // RouterOS: "Do you want to see the software license? [Y/n]"
            $session['buffer'] = '';
            telnet_send($session, 'n');
            continue;
        }
        if (preg_match("/press 'a' to accept/i", $line)) {            // FortiGate: baner przed logowaniem
            $session['buffer'] = '';
            telnet_send($session, 'a');
            continue;
        }
        if (telnet_prompt_match($type, $clean) && microtime(true) - $lastData >= 0.5) {
            break;
        }
        if (!$nudged && microtime(true) - $lastData > 3) {
            $nudged = true;              // część urządzeń czeka na Enter ("Press RETURN to get started")
            telnet_send($session, "\n");
        }
    }
    if ($log) {
        $log('Telnet: zalogowano' . ($sentPass ? '' : ' (urządzenie nie pytało o hasło)') . ', znak zachęty „' . trim((string) preg_replace('/^.*\n/s', '', telnet_clean($session['buffer']))) . '”.');
    }
    $session['buffer'] = '';

    if (telnet_is_shell($type)) {
        telnet_shell_start($session, $log);
    } elseif ($type === 'cisco') {
        telnet_cisco_start($session, $secret, $log);
    }
    return $session;
}

/**
 * Powłoka: wyłącza echo i tryb wierszowy terminala, po czym uruchamia nieinteraktywne "sh" czytające z terminala
 * (dd | sh). Powłoka interaktywna ma własną edycję wiersza z limitem długości i echem - skryptów nie da się przez nią podać.
 * Komendy idą pojedynczo, z czekaniem na ciszę: wysłane jednym pakietem potrafią zginąć przy zmianie trybu terminala.
 * "dd", nie "cat": na nowych jądrach Linuksa cat kopiuje z terminala przez sendfile i oddaje wiersz dopiero po następnym.
 */
function telnet_shell_start(array &$session, ?callable $log): void
{
    $quiet = function (float $seconds = 0.4) use (&$session): void {
        $deadline = microtime(true) + 6;
        while (microtime(true) < $deadline && telnet_receive($session, $seconds) > 0) {
            // czekamy, aż urządzenie skończy pisać
        }
    };
    $piped = false;
    foreach (['dd bs=1024 2>/dev/null | sh', 'cat | sh'] as $attempt => $feeder) {
        if ($piped) {
            break;
        }
        foreach (['stty -echo', 'stty -icanon -isig -ixon min 1 time 0', $feeder] as $line) {
            telnet_send($session, $line . "\n");
            $quiet();
        }
        // Czy komendy wykonuje już powłoka czytająca z potoku (wejście nie jest terminalem)?
        $session['buffer'] = '';
        telnet_send($session, 'if [ -t 0 ]; then echo __SM_"TTY"__; else echo __SM_"READY"__; fi' . "\n");
        $answered = fn ($b) => (bool) preg_match('/__SM_(READY|TTY)__/', $b);
        try {
            telnet_read_until($session, $answered, 5, 0.0, 'start powłoki');
        } catch (RuntimeException $e) {
            if (str_starts_with($e->getMessage(), 'Urządzenie zamknęło')) {
                throw $e;
            }
            // Brak odpowiedzi: pusty wiersz popycha pośrednika, który trzyma ostatni wiersz do następnych danych.
            telnet_send($session, "\n");
            telnet_read_until($session, $answered, 10, 0.0, 'start powłoki');
        }
        $piped = str_contains($session['buffer'], '__SM_READY__');
        $quiet(0.3);
    }
    if (!$piped && $log) {
        $log('Telnet: nie udało się uruchomić powłoki pomocniczej (dd | sh) - komendy wykonuje powłoka interaktywna; długie skrypty mogą zostać ucięte.');
    }
    $session['buffer'] = '';
    $session['shell'] = true;
}

/** Cisco: przejście do trybu uprzywilejowanego (tym samym hasłem) i wyłączenie stronicowania na czas sesji. */
function telnet_cisco_start(array &$session, string $secret, ?callable $log): void
{
    $prompt = fn ($b) => telnet_prompt_match('cisco', telnet_clean($b));
    $session['buffer'] = '';
    telnet_send($session, "\n");
    telnet_read_until($session, $prompt, 15, 0.4, 'znak zachęty');
    if (str_ends_with(rtrim(telnet_clean($session['buffer'])), '>')) {
        $session['buffer'] = '';
        telnet_send($session, "enable\n");
        telnet_read_until($session, fn ($b) => $prompt($b) || preg_match('/password:\s*$/i', telnet_clean($b)), 15, 0.4, 'enable');
        if (preg_match('/password:\s*$/i', telnet_clean($session['buffer']))) {
            $session['buffer'] = '';
            telnet_send($session, $secret . "\n");
            telnet_read_until($session, fn ($b) => $prompt($b) || preg_match('/password:\s*$/i', telnet_clean($b)), 15, 0.4, 'enable');
            if (!$prompt($session['buffer'])) {
                // Hasło konta nie jest hasłem "enable": dwa razy Enter kończy pytanie, zostajemy w trybie użytkownika.
                telnet_send($session, "\n\n");
                telnet_read_until($session, $prompt, 20, 0.6, 'enable');
            }
        }
        if ($log) {
            $log('Telnet: tryb uprzywilejowany ' . (str_ends_with(rtrim(telnet_clean($session['buffer'])), '#') ? 'włączony.' : 'niedostępny (hasło konta nie jest hasłem enable) - część komend może zostać odrzucona.'));
        }
    }
    foreach (['terminal length 0', 'terminal width 511'] as $command) {
        $session['buffer'] = '';
        telnet_send($session, $command . "\n");
        telnet_read_until($session, $prompt, 15, 0.3, $command);
    }
    $session['buffer'] = '';
}

function telnet_close(array &$session): void
{
    if (is_resource($session['sock'] ?? null)) {
        try {
            @fwrite($session['sock'], $session['shell'] ? "exit\r\n" : "\r\n");
        } catch (Throwable $e) {
            // połączenie już zamknięte
        }
        @fclose($session['sock']);
    }
    $session['sock'] = null;
}

/* ====================== Komendy ====================== */

/** Powłoka: komenda (i opcjonalny skrypt na jej wejście) → [kod, stdout, stderr]. */
function telnet_shell_exec(array &$session, string $command, ?string $stdin, int $timeout): array
{
    $n = ++$session['seq'];
    $err = '/tmp/.sysmon-telnet-$$.err';
    $tail = '; __sm_rc=$?; echo; echo __SM_"S' . $n . '"__; cat ' . $err . ' 2>/dev/null; rm -f ' . $err . '; echo; echo __SM_"E' . $n . '"_"$__sm_rc"__';
    $head = 'echo __SM_"B' . $n . '"__; ( ' . ($command !== '' ? $command : 'sh -s') . ' ) 2>' . $err;
    if ($stdin !== null && $stdin !== '') {
        $mark = '__SM_EOF_' . bin2hex(random_bytes(6)) . '__';
        $block = $head . " <<'" . $mark . "'" . $tail . "\n" . rtrim(str_replace("\r\n", "\n", $stdin), "\n") . "\n" . $mark . "\n";
    } else {
        $block = $head . ' </dev/null' . $tail . "\n";
    }
    $session['buffer'] = '';
    telnet_send($session, $block);
    telnet_read_until($session, fn ($b) => (bool) preg_match('/__SM_E' . $n . '_(\d+)__/', $b), $timeout, 0.0, 'wynik komendy');

    $out = str_replace("\r\n", "\n", $session['buffer']);
    $session['buffer'] = '';
    if (!preg_match('/__SM_B' . $n . '__\n(.*?)\n__SM_S' . $n . '__\n(.*?)\n?__SM_E' . $n . '_(\d+)__/s', $out, $m)) {
        return ['code' => 1, 'stdout' => $out, 'stderr' => 'Telnet: nie udało się wyciąć wyniku komendy.'];
    }
    return ['code' => (int) $m[3], 'stdout' => $m[1], 'stderr' => rtrim($m[2], "\n")];
}

/** Konsola urządzenia: jedna komenda → tekst do powrotu znaku zachęty (stronicowanie przewijane spacją). */
function telnet_cli_exec(array &$session, string $command, int $timeout): string
{
    $type = $session['type'];
    $session['buffer'] = '';
    telnet_send($session, $command . "\n");
    $deadline = microtime(true) + $timeout;
    $collected = '';
    while (true) {
        $left = $deadline - microtime(true);
        if ($left <= 0) {
            throw new RuntimeException('Przekroczono czas ' . $timeout . ' s (Telnet: ' . mb_substr($command, 0, 60) . ').');
        }
        $got = telnet_receive($session, min(0.35, $left));
        if ($got < 0) {
            $collected .= $session['buffer'];
            $session['buffer'] = '';
            break;
        }
        if ($got > 0) {
            continue;
        }
        $clean = telnet_clean($session['buffer']);
        if (preg_match('/(?:-+\s?\(?more\)?\s?-+|<-+ ?more ?-+>|--more-- or \(q\)uit[^\n]*)\s*$/i', $clean, $m)) {
            // Strona wyniku: zapamiętujemy ją bez napisu stronicowania i prosimy o następną.
            $collected .= substr($clean, 0, -strlen($m[0])) ;
            $session['buffer'] = '';
            telnet_send($session, ' ');
            continue;
        }
        if (telnet_prompt_match($type, $clean)) {
            $collected .= $clean;
            $session['buffer'] = '';
            break;
        }
    }
    $out = telnet_clean($collected);
    $out = telnet_strip_echo($out, $command);
    // Ostatni wiersz to znak zachęty.
    $out = (string) preg_replace('/\n?[^\n]*$/', '', $out, 1);
    return ltrim($out, "\n") . ($out !== '' ? "\n" : '');
}

/**
 * Odpowiednik scan_ssh_exec() dla połączenia Telnet. Sesja jest otwierana przy pierwszej komendzie i zostaje do końca skanu.
 * Błąd połączenia / logowania wraca jak z SSH: kod 255 albo 5 i opis w stderr.
 */
function scan_telnet_exec(array &$ctx, string $command, ?string $stdin = null, int $timeout = 120): array
{
    if (empty($ctx['telnet']) || !is_resource($ctx['telnet']['sock'] ?? null)) {
        try {
            $target = $ctx['target'];
            if (!empty($ctx['hop'])) {
                // Hop: Telnet przez lokalny port przekierowany przez urządzenie pośredniczące.
                [$target['host'], $target['port']] = scan_hop_forward($ctx, (string) $target['host'], (int) $target['port']);
            }
            $ctx['telnet'] = telnet_open($target, (string) $ctx['secret'], function (string $line) use (&$ctx) {
                scan_log($ctx, $line);
            });
        } catch (RuntimeException $e) {
            unset($ctx['telnet']);
            $code = in_array($e->getCode(), [5, 255], true) ? $e->getCode() : 255;
            scan_log($ctx, 'Telnet: ' . $e->getMessage());
            return ['code' => $code, 'stdout' => '', 'stderr' => $e->getMessage()];
        }
    }
    $session = &$ctx['telnet'];
    try {
        if ($session['shell']) {
            return telnet_shell_exec($session, $command, $stdin, $timeout);
        }
        // Konsola urządzenia: komenda albo kilka wierszy podanych "na wejście" (FortiGate). Końcowe "exit" pomijamy - sesja zostaje.
        $lines = $command !== '' ? [$command] : [];
        foreach (preg_split('/\r?\n/', (string) $stdin) ?: [] as $line) {
            if (trim($line) !== '') {
                $lines[] = $line;
            }
        }
        while ($lines && in_array(strtolower(trim((string) end($lines))), ['exit', 'quit'], true)) {
            array_pop($lines);
        }
        $stdout = '';
        foreach ($lines as $line) {
            $stdout .= telnet_cli_exec($session, $line, $timeout);
        }
        return ['code' => 0, 'stdout' => $stdout, 'stderr' => ''];
    } catch (RuntimeException $e) {
        // Po przekroczeniu czasu albo zerwaniu sesja jest w nieznanym stanie - następna komenda zaloguje się od nowa.
        scan_telnet_close($ctx);
        if (str_starts_with($e->getMessage(), 'Przekroczono czas')) {
            throw $e;
        }
        return ['code' => 255, 'stdout' => '', 'stderr' => $e->getMessage()];
    }
}

function scan_telnet_close(array &$ctx): void
{
    if (!empty($ctx['telnet'])) {
        telnet_close($ctx['telnet']);
        unset($ctx['telnet']);
    }
}
