<?php

/**
 * Automatyzacja: katalog bloków (opis dla edytora) i ich wykonanie w silniku (app/lib/flow.php).
 *
 * Blok: cat (trigger / flow / data / ai / action), ikona, nazwa, opis, wejścia (0 albo 1), wyjścia (lista etykiet
 * albo "dynamic" = jedno wyjście na linię pola + "inne"), pola ustawień i "out" - podpowiedź pól wyniku dla edytora.
 * Typy pól: text, textarea, code, number, select, multiselect, checkbox, conditions, pairs, vars.
 * Pole z tpl = true przyjmuje wyrażenia {{ … }}.
 */

/** Reguły dla zmiennych skryptu RCE podstawianych z automatyzacji ([FLOW:nazwa]). */
function flow_var_rules(): array
{
    return [
        'ip' => [t('adres IP'), '/^[0-9a-fA-F:.]{2,45}$/'],
        'cidr' => [t('sieć (IP/maska)'), '~^[0-9a-fA-F:.]{2,45}/\d{1,3}$~'],
        'number' => [t('liczba'), '/^-?\d{1,12}$/'],
        'word' => [t('słowo (litery, cyfry, _ . -)'), '/^[A-Za-z0-9_.\-]{1,120}$/'],
        'host' => [t('nazwa hosta'), '/^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$/'],
        'mac' => [t('adres MAC'), '/^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$/'],
        'text' => [t('krótki tekst (bez znaków specjalnych powłoki)'), '/^[^\r\n;|&`$<>\\\\"\']{0,200}$/u'],
    ];
}

function flow_level_options(bool $any = true): array
{
    $out = $any ? [['', t('dowolna')]] : [];
    foreach (['low' => t('niska'), 'medium' => t('średnia'), 'high' => t('wysoka'), 'critical' => t('krytyczna')] as $k => $v) {
        $out[] = [$k, $v];
    }
    return $out;
}

/** Wspólne pola kroków wykonujących działanie. */
function flow_common_fields(bool $approval = false): array
{
    $fields = [];
    if ($approval) {
        $fields[] = ['name' => 'approval', 'type' => 'checkbox', 'label' => t('Wymagaj zgody przed wykonaniem'), 'help' => t('Krok czeka na decyzję w Automatyzacja → Do zatwierdzenia.')];
        $fields[] = ['name' => 'approval_minutes', 'type' => 'number', 'label' => t('Zgoda wygasa po (min)'), 'default' => 60, 'show' => ['approval' => [true]]];
    }
    $fields[] = ['name' => 'on_error', 'type' => 'select', 'label' => t('Przy błędzie'), 'default' => 'stop',
        'options' => [['stop', t('zatrzymaj automatyzację')], ['continue', t('idź dalej (wynik: error)')]]];
    return $fields;
}

/** Katalog bloków (etykiety w bieżącym języku). */
function flow_catalog(): array
{
    static $cache = [];
    $key = t('Ręcznie');
    if (isset($cache[$key])) {
        return $cache[$key];
    }
    $one = [['label' => '']];
    $any = [['', t('dowolny')]];
    $incidentOut = ['id', 'title', 'level', 'status', 'event', 'host_name', 'host_ip', 'source_ip', 'element', 'entity_type', 'entity_id', 'first_seen', 'description', 'link'];
    $c = [];

    /* ---------- Wyzwalacze ---------- */
    $c['trigger.manual'] = ['cat' => 'trigger', 'icon' => 'fa-hand-pointer', 'label' => t('Ręcznie'), 'help' => t('Start przyciskiem „Uruchom” w portalu albo testem w edytorze.'),
        'inputs' => 0, 'outputs' => $one, 'out' => [], 'fields' => [
            ['name' => 'sample', 'type' => 'code', 'label' => t('Dane testowe (JSON)'), 'default' => '{}', 'help' => t('Te dane dostanie automatyzacja przy teście z edytora jako {{ trigger }}.')],
        ]];
    $c['trigger.schedule'] = ['cat' => 'trigger', 'icon' => 'fa-clock', 'label' => t('Harmonogram'), 'help' => t('Start o stałej porze albo co określony czas.'),
        'inputs' => 0, 'outputs' => $one, 'out' => ['time', 'date'], 'sum' => ['mode', 'time', 'every', 'cron'], 'fields' => [
            ['name' => 'mode', 'type' => 'select', 'label' => t('Kiedy'), 'default' => 'daily', 'options' => [['interval', t('co N minut')], ['daily', t('codziennie')], ['weekly', t('w wybrane dni tygodnia')], ['cron', t('wyrażenie cron')]]],
            ['name' => 'every', 'type' => 'number', 'label' => t('Co ile minut'), 'default' => 60, 'show' => ['mode' => ['interval']]],
            ['name' => 'time', 'type' => 'text', 'label' => t('Godzina (GG:MM)'), 'default' => '07:00', 'show' => ['mode' => ['daily', 'weekly']]],
            ['name' => 'days', 'type' => 'multiselect', 'label' => t('Dni'), 'default' => ['1', '2', '3', '4', '5'], 'show' => ['mode' => ['weekly']],
                'options' => [['1', t('pon')], ['2', t('wt')], ['3', t('śr')], ['4', t('czw')], ['5', t('pt')], ['6', t('sob')], ['0', t('niedz')]]],
            ['name' => 'cron', 'type' => 'text', 'label' => t('Wyrażenie cron'), 'default' => '0 7 * * 1-5', 'show' => ['mode' => ['cron']],
                'help' => t('minuta godzina dzień miesiąc dzień-tygodnia, np. */15 * * * * albo 0 7 * * 1-5')],
        ]];
    $c['trigger.incident'] = ['cat' => 'trigger', 'icon' => 'fa-shield-alt', 'label' => t('Incydent bezpieczeństwa'), 'help' => t('Nowy albo zmieniony incydent (SIEM, zgłoszenie ręczne, NIS2 / DORA).'),
        'inputs' => 0, 'outputs' => $one, 'out' => $incidentOut, 'sum' => ['events', 'min_level', 'match'], 'fields' => [
            ['name' => 'events', 'type' => 'multiselect', 'label' => t('Zdarzenia'), 'default' => ['created'], 'options' => [['created', t('nowy incydent')], ['updated', t('zmiana incydentu')]]],
            ['name' => 'min_level', 'type' => 'select', 'label' => t('Ważność od'), 'default' => 'high', 'options' => flow_level_options()],
            ['name' => 'match', 'type' => 'text', 'label' => t('Tylko gdy zawiera (nazwa, host, IP)'), 'default' => ''],
            flow_test_field('test_incident'),
        ]];
    $c['trigger.alert'] = ['cat' => 'trigger', 'icon' => 'fa-bell', 'label' => t('Alarm z urządzenia lub serwera'), 'help' => t('Monitorowana wartość przekroczyła próg albo wróciła do normy.'),
        'inputs' => 0, 'outputs' => $one, 'out' => ['monitor_id', 'entity_type', 'entity_id', 'element', 'label', 'param', 'value', 'reason', 'event'], 'sum' => ['events', 'entity_type', 'match'], 'fields' => [
            ['name' => 'events', 'type' => 'multiselect', 'label' => t('Zdarzenia'), 'default' => ['raised'], 'options' => [['raised', t('alarm')], ['resolved', t('powrót do normy')]]],
            ['name' => 'entity_type', 'type' => 'select', 'label' => t('Rodzaj elementu'), 'default' => '', 'opts' => 'element_types_any'],
            ['name' => 'match', 'type' => 'text', 'label' => t('Tylko gdy zawiera (element, parametr)'), 'default' => ''],
            flow_test_field('test_alert'),
        ]];
    $c['trigger.scan'] = ['cat' => 'trigger', 'icon' => 'fa-satellite-dish', 'label' => t('Wynik skanowania'), 'help' => t('Koniec skanu urządzenia (udany albo z błędem).'),
        'inputs' => 0, 'outputs' => $one, 'out' => ['target_id', 'name', 'host', 'type', 'status', 'message', 'summary', 'duration_ms', 'element', 'element_type', 'element_id'], 'sum' => ['status', 'match'], 'fields' => [
            ['name' => 'status', 'type' => 'select', 'label' => t('Wynik'), 'default' => '', 'options' => [['', t('dowolny')], ['ok', t('udany')], ['error', t('błąd')]]],
            ['name' => 'match', 'type' => 'text', 'label' => t('Tylko urządzenia zawierające (nazwa, adres)'), 'default' => ''],
            flow_test_field('test_scan'),
        ]];
    $c['trigger.health'] = ['cat' => 'trigger', 'icon' => 'fa-heartbeat', 'label' => t('Dostępność urządzenia'), 'help' => t('Szybkie sprawdzenie (ping / port) zmieniło stan: urządzenie przestało albo zaczęło odpowiadać.'),
        'inputs' => 0, 'outputs' => $one, 'out' => ['target_id', 'name', 'host', 'state', 'previous', 'detail', 'element'], 'sum' => ['state', 'match'], 'fields' => [
            ['name' => 'state', 'type' => 'select', 'label' => t('Nowy stan'), 'default' => 'down', 'options' => [['', t('dowolna zmiana')], ['down', t('nie odpowiada')], ['up', t('znów odpowiada')]]],
            ['name' => 'match', 'type' => 'text', 'label' => t('Tylko urządzenia zawierające (nazwa, adres)'), 'default' => ''],
            flow_test_field('test_health'),
        ]];
    $c['trigger.rce'] = ['cat' => 'trigger', 'icon' => 'fa-terminal', 'label' => t('Koniec skryptu RCE'), 'help' => t('Skrypt RCE skończył się na urządzeniu.'),
        'inputs' => 0, 'outputs' => $one, 'out' => ['id', 'script_id', 'script_name', 'element_type', 'element_id', 'element_name', 'status', 'output', 'message'], 'sum' => ['status', 'script_id'], 'fields' => [
            ['name' => 'status', 'type' => 'select', 'label' => t('Wynik'), 'default' => '', 'options' => [['', t('dowolny')], ['ok', t('udany')], ['error', t('błąd')]]],
            ['name' => 'script_id', 'type' => 'select', 'label' => t('Skrypt'), 'default' => '0', 'opts' => 'scripts_any'],
            flow_test_field('test_rce'),
        ]];
    $c['trigger.api'] = ['cat' => 'trigger', 'icon' => 'fa-plug', 'label' => t('Wywołanie API'), 'help' => t('Start z zewnątrz: POST /api.php/v1/automation/flows/{id}/run z tokenem API (zakres automation). Treść JSON trafia do {{ trigger }}.'),
        'inputs' => 0, 'outputs' => $one, 'out' => [], 'fields' => [
            ['name' => 'sample', 'type' => 'code', 'label' => t('Dane testowe (JSON)'), 'default' => '{}'],
        ]];

    /* ---------- Przepływ ---------- */
    $c['flow.if'] = ['cat' => 'flow', 'icon' => 'fa-code-branch', 'label' => t('Warunek'), 'help' => t('Jeśli warunek jest spełniony - wyjście „tak”, w przeciwnym razie „nie”. Dane idą dalej bez zmian.'),
        'inputs' => 1, 'outputs' => [['label' => t('tak'), 'color' => 'yes'], ['label' => t('nie'), 'color' => 'no']], 'out' => [], 'sum' => ['conditions'], 'fields' => [
            ['name' => 'mode', 'type' => 'select', 'label' => t('Spełnione gdy'), 'default' => 'all', 'options' => [['all', t('wszystkie warunki')], ['any', t('którykolwiek warunek')]]],
            ['name' => 'conditions', 'type' => 'conditions', 'label' => t('Warunki'), 'default' => [['left' => '{{ prev.level }}', 'op' => 'eq', 'right' => 'critical']]],
        ]];
    $c['flow.switch'] = ['cat' => 'flow', 'icon' => 'fa-random', 'label' => t('Wybór drogi'), 'help' => t('Porównuje wartość z listą przypadków - każdy przypadek ma własne wyjście, ostatnie wyjście to „inne”.'),
        'inputs' => 1, 'outputs' => [], 'dynamic' => 'cases', 'dynamic_extra' => t('inne'), 'out' => [], 'sum' => ['value'], 'fields' => [
            ['name' => 'value', 'type' => 'text', 'tpl' => true, 'label' => t('Wartość'), 'default' => '{{ prev.level }}'],
            ['name' => 'match', 'type' => 'select', 'label' => t('Porównanie'), 'default' => 'eq', 'options' => [['eq', t('równa się')], ['contains', t('zawiera')], ['regex', t('wzorzec (regex)')]]],
            ['name' => 'cases', 'type' => 'textarea', 'label' => t('Przypadki (jeden w linii, max 10)'), 'default' => "critical\nhigh"],
        ]];
    $c['flow.exclusion'] = ['cat' => 'flow', 'icon' => 'fa-ban', 'label' => t('Wykluczenia'), 'help' => t('Szuka adresów IP i domen w wartości i sprawdza je w grupie z Automatyzacja → Wykluczenia. Adres z grupy - wyjście „wykluczone” (np. pomiń blokadę), inaczej „dalej”. Dane idą dalej bez zmian, z dopisanymi polami excluded, matched (adresy z grupy) i kept (adresy spoza grupy).'),
        'inputs' => 1, 'outputs' => [['label' => t('dalej'), 'color' => 'yes'], ['label' => t('wykluczone'), 'color' => 'no']], 'out' => ['excluded', 'matched', 'kept', 'values', 'data'], 'sum' => ['group', 'value'], 'fields' => [
            ['name' => 'group', 'type' => 'select', 'label' => t('Grupa wykluczeń'), 'default' => '', 'opts' => 'exclusion_groups'],
            ['name' => 'value', 'type' => 'text', 'tpl' => true, 'label' => t('Wartość z adresem IP albo domeną'), 'default' => '{{ prev }}'],
            ['name' => 'mode', 'type' => 'select', 'label' => t('Wykluczone, gdy'), 'default' => 'any', 'options' => [['any', t('którykolwiek adres jest w grupie')], ['all', t('wszystkie adresy są w grupie')]]],
        ]];
    $c['flow.threat'] = ['cat' => 'flow', 'icon' => 'fa-balance-scale', 'label' => t('Ocena zagrożenia (bez AI)'), 'help' => t('Decyduje bez AI, czy adres blokować: liczy punkty z poziomu incydentu, oznaczeń ataku, liczby trafień i historii adresu w SIEM (30 dni), a potem porównuje je z progami wybranej czułości. Wyjście „blokuj” albo „nie blokuj”, gdy wynik jest wyraźny; „niepewne”, gdy leży między progami - tam podłącz krok AI. Adres własny, prywatny, z wykluczeń albo skanera SIEMDB zawsze daje „nie blokuj”. Dane idą dalej bez zmian, z dopisanymi polami verdict (block, allow, unsure), score, reasons i ip.'),
        'inputs' => 1, 'outputs' => [['label' => t('blokuj'), 'color' => 'no'], ['label' => t('nie blokuj'), 'color' => 'yes'], ['label' => t('niepewne')]], 'out' => ['verdict', 'score', 'reasons', 'reason_text', 'ip', 'sensitivity', 'data'], 'sum' => ['sensitivity', 'ip'], 'fields' => [
            ['name' => 'sensitivity', 'type' => 'select', 'label' => t('Czułość'), 'default' => 'balanced', 'options' => [
                ['trusting', t('ufny - blokuje tylko oczywiste ataki')], ['calm', t('spokojny')], ['balanced', t('zrównoważony')], ['alert', t('czujny')], ['panic', t('paniczny - blokuje każdy obcy adres z incydentu')]]],
            ['name' => 'ip', 'type' => 'text', 'tpl' => true, 'label' => t('Adres IP do oceny'), 'default' => '{{ trigger.source_ip }}'],
            ['name' => 'incident', 'type' => 'text', 'tpl' => true, 'label' => t('Incydent (poziom, oznaczenia, trafienia)'), 'default' => '{{ trigger }}'],
        ]];
    $c['flow.loop'] = ['cat' => 'flow', 'icon' => 'fa-redo', 'label' => t('Pętla'), 'help' => t('Wyjście „powtórz” prowadzi do kroków pętli - ostatni z nich połącz z powrotem z wejściem pętli. Po ostatnim powtórzeniu idzie wyjście „gotowe”.'),
        'inputs' => 1, 'outputs' => [['label' => t('powtórz'), 'color' => 'loop'], ['label' => t('gotowe')]], 'out' => ['index', 'item', 'count'], 'sum' => ['mode', 'count'], 'fields' => [
            ['name' => 'mode', 'type' => 'select', 'label' => t('Rodzaj'), 'default' => 'count', 'options' => [['count', t('powtórz N razy (n < N)')], ['each', t('dla każdej pozycji listy')], ['while', t('dopóki warunek jest spełniony')]]],
            ['name' => 'count', 'type' => 'text', 'tpl' => true, 'label' => t('Ile razy (N)'), 'default' => '3', 'show' => ['mode' => ['count']]],
            ['name' => 'items', 'type' => 'text', 'tpl' => true, 'label' => t('Lista'), 'default' => '{{ prev.items }}', 'show' => ['mode' => ['each']]],
            ['name' => 'conditions', 'type' => 'conditions', 'label' => t('Warunki'), 'default' => [], 'show' => ['mode' => ['while']]],
            ['name' => 'max', 'type' => 'number', 'label' => t('Najwięcej powtórzeń'), 'default' => 100, 'help' => t('Bezpiecznik: najwyżej {n}.', ['n' => FLOW_MAX_LOOP])],
        ]];
    $c['flow.wait'] = ['cat' => 'flow', 'icon' => 'fa-hourglass-half', 'label' => t('Pauza'), 'help' => t('Czeka określony czas i idzie dalej z tymi samymi danymi.'),
        'inputs' => 1, 'outputs' => $one, 'out' => [], 'sum' => ['amount', 'unit'], 'fields' => [
            ['name' => 'amount', 'type' => 'number', 'label' => t('Ile'), 'default' => 5],
            ['name' => 'unit', 'type' => 'select', 'label' => t('Jednostka'), 'default' => 'minutes', 'options' => [['seconds', t('sekund')], ['minutes', t('minut')], ['hours', t('godzin')]]],
        ]];
    $c['flow.approval'] = ['cat' => 'flow', 'icon' => 'fa-user-check', 'label' => t('Zgoda człowieka'), 'help' => t('Czeka na decyzję w Automatyzacja → Do zatwierdzenia: zgoda - pierwsze wyjście, odmowa albo brak decyzji - drugie.'),
        'inputs' => 1, 'outputs' => [['label' => t('zgoda'), 'color' => 'yes'], ['label' => t('odmowa'), 'color' => 'no']], 'out' => ['approved', 'decided_by'], 'sum' => ['message'], 'fields' => [
            ['name' => 'message', 'type' => 'textarea', 'tpl' => true, 'label' => t('Treść prośby'), 'default' => t('Czy wykonać dalsze kroki?')],
            ['name' => 'minutes', 'type' => 'number', 'label' => t('Wygasa po (min)'), 'default' => 60],
        ]];
    $c['flow.end'] = ['cat' => 'flow', 'icon' => 'fa-stop-circle', 'label' => t('Koniec'), 'help' => t('Kończy uruchomienie (pozostałe gałęzie też).'),
        'inputs' => 1, 'outputs' => [], 'out' => [], 'sum' => ['status'], 'fields' => [
            ['name' => 'status', 'type' => 'select', 'label' => t('Wynik'), 'default' => 'ok', 'options' => [['ok', t('udane')], ['error', t('błąd')]]],
            ['name' => 'message', 'type' => 'text', 'tpl' => true, 'label' => t('Komunikat'), 'default' => ''],
        ]];

    /* ---------- Dane ---------- */
    $c['data.siemdb'] = ['cat' => 'data', 'icon' => 'fa-database', 'label' => t('Pobierz dane SIEMDB'), 'help' => t('Incydenty i ich urządzenia oraz zadania, przeglądy dzienne, alarmy, elementy ewidencji, urządzenia, podatności (z urządzeniem), logi SIEM, wynik RCE.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['items', 'count', 'item', 'main', 'devices', 'text', 'total'], 'sum' => ['operation'], 'fields' => array_merge([
            ['name' => 'operation', 'type' => 'select', 'label' => t('Co pobrać'), 'default' => 'incident.list', 'options' => [
                ['incident.list', t('Incydenty: lista')], ['incident.get', t('Incydenty: szczegóły')], ['incident.devices', t('Incydenty: powiązane urządzenia')],
                ['incident.tasks', t('Incydenty: zadania i ich postęp')], ['incident.digest', t('Incydenty: przegląd (nowe, podjęte, stare)')],
                ['incident.progress', t('Incydenty: postęp zadań per incydent')], ['alert.list', t('Alarmy: aktywne')],
                ['element.list', t('Elementy: lista')], ['element.get', t('Elementy: szczegóły')], ['device.list', t('Urządzenia: wyszukaj')],
                ['vulnerability.list', t('Podatności: lista z urządzeniami')], ['siem.logs', t('SIEM: logi')], ['rce.result', t('RCE: wynik')]]],
            ['name' => 'id', 'type' => 'text', 'tpl' => true, 'label' => t('Id'), 'default' => '{{ trigger.id }}', 'show' => ['operation' => ['incident.get', 'incident.devices', 'incident.tasks', 'element.get', 'rce.result']]],
            ['name' => 'rce_only', 'type' => 'checkbox', 'label' => t('Tylko urządzenia obsługujące RCE'), 'default' => true, 'show' => ['operation' => ['incident.devices']]],
            ['name' => 'type', 'type' => 'select', 'label' => t('Rodzaj elementu'), 'default' => 'network_devices', 'opts' => 'api_types', 'show' => ['operation' => ['element.list', 'element.get']]],
            ['name' => 'status', 'type' => 'select', 'label' => t('Status'), 'default' => 'unresolved', 'show' => ['operation' => ['incident.list']],
                'options' => [['unresolved', t('nierozwiązane')], ['all', t('wszystkie')], ['open', t('nowe')], ['ack', t('w toku')], ['closed', t('zamknięte')]]],
            ['name' => 'min_level', 'type' => 'select', 'label' => t('Ważność od'), 'default' => '', 'options' => flow_level_options(), 'show' => ['operation' => ['incident.list', 'incident.digest', 'incident.progress']]],
            ['name' => 'since_minutes', 'type' => 'number', 'label' => t('Z ostatnich minut (0 = bez limitu)'), 'default' => 0, 'show' => ['operation' => ['incident.list']]],
            ['name' => 'hours', 'type' => 'number', 'label' => t('„Nowe” = z ostatnich godzin'), 'default' => 24, 'show' => ['operation' => ['incident.digest']]],
            ['name' => 'only_with_tasks', 'type' => 'checkbox', 'label' => t('Tylko incydenty z zadaniami'), 'default' => false, 'show' => ['operation' => ['incident.progress']]],
            ['name' => 'elements', 'type' => 'text', 'tpl' => true, 'label' => t('Tylko urządzenia (rodzaj:id, po przecinku)'), 'default' => '', 'show' => ['operation' => ['vulnerability.list']],
                'help' => t('Np. {{ trigger.entity_type }}:{{ trigger.entity_id }} albo lista z kroku „powiązane urządzenia”. Puste = wszystkie.')],
            ['name' => 'vuln_status', 'type' => 'select', 'label' => t('Status'), 'default' => '', 'show' => ['operation' => ['vulnerability.list']],
                'options' => [['', t('alerty i ostrzeżenia')], ['alert', t('tylko alerty')], ['warning', t('tylko ostrzeżenia')]]],
            ['name' => 'kev_only', 'type' => 'checkbox', 'label' => t('Tylko aktywnie wykorzystywane (KEV)'), 'default' => false, 'show' => ['operation' => ['vulnerability.list']]],
            ['name' => 'query', 'type' => 'text', 'tpl' => true, 'label' => t('Zapytanie (np. host:router AND message:failed)'), 'default' => '{{ trigger.source_ip }}', 'show' => ['operation' => ['siem.logs']]],
            ['name' => 'minutes', 'type' => 'number', 'label' => t('Z ostatnich minut'), 'default' => 60, 'show' => ['operation' => ['siem.logs']]],
            ['name' => 'index', 'type' => 'select', 'label' => t('Logi'), 'default' => '', 'show' => ['operation' => ['siem.logs']],
                'options' => [['', t('wszystkie')], ['linux', t('serwery (Linux)')], ['network', t('sieć i inne programy')]]],
            ['name' => 'search', 'type' => 'text', 'tpl' => true, 'label' => t('Szukaj'), 'default' => '', 'show' => ['operation' => ['incident.list', 'element.list', 'device.list', 'vulnerability.list']]],
            ['name' => 'limit', 'type' => 'number', 'label' => t('Najwięcej pozycji'), 'default' => 50, 'show' => ['operation' => ['incident.list', 'element.list', 'device.list', 'vulnerability.list', 'siem.logs']]],
        ], flow_common_fields())];
    $c['data.parse'] = ['cat' => 'data', 'icon' => 'fa-stream', 'label' => t('Parsowanie danych'), 'help' => t('Zamienia tekst na dane: JSON, CSV, linie, tabela tekstowa (np. wynik print z MikroTika), klucz: wartość albo wyrażenie regularne.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['items', 'count', 'data'], 'sum' => ['format'], 'fields' => array_merge([
            ['name' => 'source', 'type' => 'text', 'tpl' => true, 'label' => t('Dane wejściowe'), 'default' => '{{ prev.output }}'],
            ['name' => 'format', 'type' => 'select', 'label' => t('Format'), 'default' => 'table', 'options' => [
                ['json', 'JSON'], ['csv', 'CSV'], ['lines', t('linie')], ['table', t('tabela tekstowa (kolumny)')], ['keyvalue', t('klucz: wartość')], ['regex', t('wyrażenie regularne')]]],
            ['name' => 'regex', 'type' => 'text', 'label' => t('Wzorzec (grupy nazwane: (?<ip>…))'), 'default' => '', 'show' => ['format' => ['regex']]],
            ['name' => 'delimiter', 'type' => 'select', 'label' => t('Separator'), 'default' => 'auto', 'show' => ['format' => ['csv']], 'options' => [['auto', t('automatycznie')], [';', ';'], [',', ','], ["\t", 'TAB']]],
            ['name' => 'header', 'type' => 'checkbox', 'label' => t('Pierwszy wiersz to nagłówek'), 'default' => true, 'show' => ['format' => ['csv']]],
        ], flow_common_fields())];
    $c['data.filter'] = ['cat' => 'data', 'icon' => 'fa-filter', 'label' => t('Filtr i sortowanie listy'), 'help' => t('Zostawia pozycje listy spełniające warunki (pole pozycji: {{ item.nazwa }}), sortuje i przycina.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['items', 'count', 'total'], 'sum' => ['source', 'limit'], 'fields' => array_merge([
            ['name' => 'source', 'type' => 'text', 'tpl' => true, 'label' => t('Lista'), 'default' => '{{ prev.items }}'],
            ['name' => 'mode', 'type' => 'select', 'label' => t('Zostaw gdy'), 'default' => 'all', 'options' => [['all', t('wszystkie warunki')], ['any', t('którykolwiek warunek')]]],
            ['name' => 'conditions', 'type' => 'conditions', 'label' => t('Warunki'), 'default' => []],
            ['name' => 'sort', 'type' => 'text', 'label' => t('Sortuj po polu (np. score)'), 'default' => ''],
            ['name' => 'desc', 'type' => 'checkbox', 'label' => t('Malejąco'), 'default' => false],
            ['name' => 'limit', 'type' => 'number', 'label' => t('Najwięcej pozycji (0 = wszystkie)'), 'default' => 0],
        ], flow_common_fields())];
    $c['data.digest'] = ['cat' => 'data', 'icon' => 'fa-compress-alt', 'label' => t('Skrót danych dla AI'), 'help' => t('Wyciąga z dużych danych (logi, incydenty, wyniki skryptów) to, co potrzebne: adresy IP z liczbą wystąpień (zewnętrzne osobno), powtarzające się komunikaty z przykładem, hosty, programy i zakres czasu. Wynik jest wielokrotnie mniejszy - podaj go do AI zamiast surowych danych. Najczęstszy zewnętrzny adres jest w {{ prev.top_ip }}.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['top_ip', 'ips', 'internal_ips', 'messages', 'hosts', 'programs', 'fields', 'rows', 'time_from', 'time_to', 'text'], 'sum' => ['source', 'exclude'], 'fields' => array_merge([
            ['name' => 'source', 'type' => 'text', 'tpl' => true, 'label' => t('Dane wejściowe'), 'default' => '{{ prev }}', 'help' => t('Może być kilka kroków naraz, np. {{ steps }} albo lista {{ steps.5.items }}.')],
            ['name' => 'exclude', 'type' => 'textarea', 'tpl' => true, 'label' => t('Sieci wewnętrzne (nie są atakującym)'), 'default' => "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n127.0.0.0/8\n100.64.0.0/10\n169.254.0.0/16\nfc00::/7\nfe80::/10\n::1/128", 'help' => t('Jedna sieć w linii albo po przecinku. Adresy z tych sieci trafiają do internal_ips.')],
            ['name' => 'max_items', 'type' => 'number', 'label' => t('Najwięcej pozycji na listę'), 'default' => 20],
        ], flow_common_fields())];
    $c['data.set'] = ['cat' => 'data', 'icon' => 'fa-equals', 'label' => t('Ustaw zmienne'), 'help' => t('Zapisuje wartości pod nazwami: dostępne dalej jako {{ vars.nazwa }} (np. licznik w pętli: {{ vars.n | number }} + 1 → użyj filtra).'),
        'inputs' => 1, 'outputs' => $one, 'out' => [], 'sum' => ['vars'], 'fields' => [
            ['name' => 'vars', 'type' => 'pairs', 'label' => t('Zmienne'), 'default' => [['name' => 'n', 'value' => '1']]],
            ['name' => 'increment', 'type' => 'text', 'label' => t('Zwiększ o 1 zmienną (nazwa)'), 'default' => ''],
        ]];
    $c['data.template'] = ['cat' => 'data', 'icon' => 'fa-align-left', 'label' => t('Tekst z szablonu'), 'help' => t('Składa tekst z danych poprzednich kroków.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['text'], 'fields' => [
            ['name' => 'template', 'type' => 'textarea', 'tpl' => true, 'label' => t('Szablon'), 'default' => "{{ trigger.title }}\n{{ prev.text }}"],
        ]];
    $c['data.portal_report'] = ['cat' => 'data', 'icon' => 'fa-chart-bar', 'label' => t('Raport z menu Raporty'), 'help' => t('Gotowy albo zapisany raport: incydenty i ataki, podatności, system, zadania, zużycie AI. Wynik: tekst do wiadomości, liczby, dane sekcji i plik do załącznika.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['file', 'text', 'summary', 'title', 'period', 'from', 'to', 'numbers', 'sections', 'link', 'cost_usd', 'ai_error'], 'sum' => ['report', 'period'], 'fields' => array_merge([
            ['name' => 'report', 'type' => 'select', 'label' => t('Raport'), 'default' => 'attacks', 'opts' => 'reports', 'help' => t('Sekcje i filtry ustawisz w menu Raporty: „Dostosuj”, potem „Zapisz raport”.')],
            ['name' => 'period', 'type' => 'text', 'tpl' => true, 'label' => t('Okres (puste = z raportu)'), 'default' => '', 'help' => t('Np. 24h, 3d, today, yesterday, week, month, prev_month.')],
            ['name' => 'title', 'type' => 'text', 'tpl' => true, 'label' => t('Tytuł (pusty = z raportu)'), 'default' => ''],
            ['name' => 'ai', 'type' => 'select', 'label' => t('Podpowiedzi AI'), 'default' => '', 'options' => [['', t('jak w raporcie')], ['yes', t('tak (płatne)')], ['no', t('nie')]]],
            ['name' => 'format', 'type' => 'select', 'label' => t('Plik'), 'default' => 'pdf', 'options' => [['pdf', 'PDF'], ['csv', 'CSV'], ['md', 'Markdown'], ['none', t('bez pliku')]]],
        ], flow_common_fields())];
    $c['data.report'] = ['cat' => 'data', 'icon' => 'fa-file-pdf', 'label' => t('Raport podatności (PDF)'), 'help' => t('Liczby, krótki tekst do wiadomości i plik PDF z pełną listą podatności.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['file', 'text', 'summary', 'total', 'alert', 'warning', 'actively_exploited', 'devices'], 'sum' => ['status'], 'fields' => array_merge([
            ['name' => 'title', 'type' => 'text', 'tpl' => true, 'label' => t('Tytuł'), 'default' => t('Raport podatności')],
            ['name' => 'status', 'type' => 'select', 'label' => t('Status'), 'default' => '', 'options' => [['', t('alerty i ostrzeżenia')], ['alert', t('tylko alerty')], ['warning', t('tylko ostrzeżenia')]]],
            ['name' => 'kev_only', 'type' => 'checkbox', 'label' => t('Tylko aktywnie wykorzystywane (KEV)'), 'default' => false],
            ['name' => 'include_reviewed', 'type' => 'checkbox', 'label' => t('Z przejrzanymi'), 'default' => false],
        ], flow_common_fields())];
    $c['data.file'] = ['cat' => 'data', 'icon' => 'fa-file-alt', 'label' => t('Utwórz plik'), 'help' => t('Plik z tekstu (TXT, CSV, JSON, Markdown albo PDF) - np. do załącznika e-mail.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['file', 'name', 'size'], 'sum' => ['format', 'name'], 'fields' => array_merge([
            ['name' => 'name', 'type' => 'text', 'tpl' => true, 'label' => t('Nazwa pliku (bez rozszerzenia)'), 'default' => 'raport-{{ today }}'],
            ['name' => 'format', 'type' => 'select', 'label' => t('Format'), 'default' => 'pdf', 'options' => [['pdf', 'PDF'], ['txt', 'TXT'], ['csv', 'CSV'], ['json', 'JSON'], ['md', 'Markdown']]],
            ['name' => 'title', 'type' => 'text', 'tpl' => true, 'label' => t('Tytuł (PDF)'), 'default' => '', 'show' => ['format' => ['pdf']]],
            ['name' => 'content', 'type' => 'textarea', 'tpl' => true, 'label' => t('Treść'), 'default' => '{{ prev.text }}'],
        ], flow_common_fields())];

    /* ---------- AI ---------- */
    $c['ai.run'] = ['cat' => 'ai', 'icon' => 'fa-robot', 'label' => t('AI: przetwórz'), 'help' => t('AI dostaje polecenie i dane z poprzednich kroków. Wynik: tekst, dane JSON dla następnych kroków, kod albo plik. Adresy IP są maskowane jak w Asystencie AI.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['text', 'data', 'code', 'file', 'cost_usd'], 'sum' => ['format', 'prompt'], 'fields' => array_merge([
            ['name' => 'prompt', 'type' => 'textarea', 'tpl' => true, 'label' => t('Polecenie'), 'default' => t('Przeanalizuj dane i napisz krótko, co wygląda podejrzanie i co zrobić.'), 'help' => t('Pisz zwykłymi słowami. AI zna SIEMDB, kroki tej automatyzacji i to, co następne kroki zrobią z odpowiedzią; o adresach IP z danych dostaje fakty z portalu (własny, wykluczony, wcześniejsze incydenty).')],
            ['name' => 'data', 'type' => 'text', 'tpl' => true, 'label' => t('Dane dla AI'), 'default' => '{{ prev }}', 'help' => t('Puste = bez danych. Limit ok. 200 tys. znaków.')],
            ['name' => 'format', 'type' => 'select', 'label' => t('Wynik'), 'default' => 'text', 'options' => [['text', t('tekst')], ['json', t('dane JSON (pola dla następnych kroków)')], ['code', t('kod')], ['file', t('plik')]]],
            ['name' => 'fields', 'type' => 'textarea', 'label' => t('Pola JSON (nazwa: opis, jedno w linii)'), 'default' => "verdict: attack | scan | noise\nsummary: krótki opis\nblock_ip: adres IP do zablokowania albo pusto", 'show' => ['format' => ['json']]],
            ['name' => 'language', 'type' => 'text', 'label' => t('Język kodu'), 'default' => 'MikroTik RouterOS', 'show' => ['format' => ['code']]],
            ['name' => 'file_name', 'type' => 'text', 'tpl' => true, 'label' => t('Nazwa pliku (bez rozszerzenia)'), 'default' => 'ai-{{ today }}', 'show' => ['format' => ['file']]],
            ['name' => 'file_format', 'type' => 'select', 'label' => t('Format pliku'), 'default' => 'pdf', 'show' => ['format' => ['file']], 'options' => [['pdf', 'PDF'], ['txt', 'TXT'], ['csv', 'CSV'], ['json', 'JSON'], ['md', 'Markdown']]],
        ], flow_common_fields())];
    $c['ai.classify'] = ['cat' => 'ai', 'icon' => 'fa-sitemap', 'label' => t('AI: wybierz drogę'), 'help' => t('AI przypisuje dane do jednej z kategorii - każda kategoria ma własne wyjście, ostatnie to „inne”.'),
        'inputs' => 1, 'outputs' => [], 'dynamic' => 'categories', 'dynamic_extra' => t('inne'), 'out' => ['category', 'index', 'reason'], 'sum' => ['categories'], 'fields' => array_merge([
            ['name' => 'question', 'type' => 'textarea', 'tpl' => true, 'label' => t('Pytanie'), 'default' => t('Czy to prawdziwy atak?'), 'help' => t('Pisz zwykłymi słowami. AI zna SIEMDB, kroki tej automatyzacji i to, co następne kroki zrobią z odpowiedzią; o adresach IP z danych dostaje fakty z portalu (własny, wykluczony, wcześniejsze incydenty).')],
            ['name' => 'data', 'type' => 'text', 'tpl' => true, 'label' => t('Dane dla AI'), 'default' => '{{ prev }}'],
            ['name' => 'categories', 'type' => 'textarea', 'label' => t('Kategorie (jedna w linii, max 10)'), 'default' => t("atak - trzeba reagować\nskanowanie z internetu\nfałszywy alarm")],
        ], flow_common_fields())];
    $c['ai.filter'] = ['cat' => 'ai', 'icon' => 'fa-magic', 'label' => t('AI: filtruj listę'), 'help' => t('AI zostawia z listy tylko pozycje spełniające opisane kryterium (z krótkim powodem).'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['items', 'kept', 'total'], 'sum' => ['criteria'], 'fields' => array_merge([
            ['name' => 'items', 'type' => 'text', 'tpl' => true, 'label' => t('Lista'), 'default' => '{{ prev.items }}'],
            ['name' => 'criteria', 'type' => 'textarea', 'tpl' => true, 'label' => t('Kryterium'), 'default' => t('Tylko pozycje, które wyglądają na zagrożenie dla firmy.'), 'help' => t('Pisz zwykłymi słowami. AI zna SIEMDB, kroki tej automatyzacji i to, co następne kroki zrobią z odpowiedzią; o adresach IP z danych dostaje fakty z portalu (własny, wykluczony, wcześniejsze incydenty).')],
        ], flow_common_fields())];

    /* ---------- Akcje ---------- */
    $c['act.rce'] = ['cat' => 'action', 'icon' => 'fa-terminal', 'label' => t('Skrypt RCE na urządzeniu'), 'help' => t('Uruchamia skrypt RCE na elemencie. Skrypt może wskazać AI - tylko z listy dozwolonych. Zmienne z automatyzacji trafiają do skryptu w miejsce [FLOW:nazwa] i są sprawdzane wzorcem.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['run_id', 'status', 'output', 'message', 'element_name', 'finished'], 'sum' => ['script_id', 'element_type'], 'fields' => array_merge([
            ['name' => 'element_type', 'type' => 'select', 'label' => t('Rodzaj elementu'), 'default' => 'network_devices', 'opts' => 'rce_types_ref'],
            ['name' => 'element_id', 'type' => 'text', 'tpl' => true, 'label' => t('Id elementu'), 'default' => '{{ trigger.entity_id }}', 'show' => ['element_type' => ['network_devices', 'physical_servers', 'hypervisors', 'virtual_machines', 'discovered_hosts']]],
            ['name' => 'element_ref', 'type' => 'text', 'tpl' => true, 'label' => t('Urządzenie (rodzaj:id)'), 'default' => '{{ loop.item.ref }}', 'show' => ['element_type' => ['_ref']],
                'help' => t('Np. {{ loop.item.ref }} w pętli po urządzeniach incydentu, {{ prev.main.ref }} albo {{ item.device_ref }} z listy podatności.')],
            ['name' => 'script_mode', 'type' => 'select', 'label' => t('Skrypt'), 'default' => 'fixed', 'options' => [['fixed', t('stały')], ['kind', t('dobrany do rodzaju urządzenia (z listy dozwolonych)')], ['expr', t('wskazany przez wcześniejszy krok (np. AI)')]]],
            ['name' => 'script_id', 'type' => 'select', 'label' => t('Skrypt'), 'default' => '', 'opts' => 'scripts', 'show' => ['script_mode' => ['fixed']]],
            ['name' => 'script_expr', 'type' => 'text', 'tpl' => true, 'label' => t('Id albo nazwa skryptu'), 'default' => '{{ prev.data.script }}', 'show' => ['script_mode' => ['expr']]],
            ['name' => 'scripts_allowed', 'type' => 'multiselect', 'label' => t('Dozwolone skrypty'), 'default' => [], 'opts' => 'scripts', 'show' => ['script_mode' => ['expr', 'kind']],
                'help' => t('Wcześniejszy krok może wybrać tylko jeden z tych skryptów. Przy doborze do rodzaju: pierwszy skrypt dla rodzaju urządzenia (MikroTik, Linux, Windows…).')],
            ['name' => 'variables', 'type' => 'vars', 'label' => t('Zmienne skryptu [FLOW:nazwa]'), 'default' => []],
            ['name' => 'credential_id', 'type' => 'select', 'label' => t('Dane logowania'), 'default' => '0', 'opts' => 'credentials'],
            ['name' => 'wait', 'type' => 'number', 'label' => t('Czekaj na wynik (min, 0 = nie czekaj)'), 'default' => 5],
        ], flow_common_fields(true))];
    $c['act.notify'] = ['cat' => 'action', 'icon' => 'fa-envelope', 'label' => t('E-mail / SMS'), 'help' => t('Wysyła wiadomość przez powiadomienie z Ustawienia → Powiadomienia (odbiorcy i kanał stamtąd). Załączniki tylko w e-mailu.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['queued', 'channel', 'attachments'], 'sum' => ['notification_id', 'subject'], 'fields' => array_merge([
            ['name' => 'notification_id', 'type' => 'select', 'label' => t('Powiadomienie'), 'default' => '', 'opts' => 'notifications'],
            ['name' => 'subject', 'type' => 'text', 'tpl' => true, 'label' => t('Temat'), 'default' => 'SIEMDB: {{ trigger.title }}'],
            ['name' => 'body', 'type' => 'textarea', 'tpl' => true, 'label' => t('Treść'), 'default' => "{{ prev.text }}"],
            ['name' => 'attachments', 'type' => 'text', 'tpl' => true, 'label' => t('Załączniki (plik albo lista plików)'), 'default' => ''],
        ], flow_common_fields(true))];
    $c['act.incident'] = ['cat' => 'action', 'icon' => 'fa-exclamation-triangle', 'label' => t('Incydent: dodaj / zmień'), 'help' => t('Zakłada incydent albo zmienia istniejący (status, ważność, opis).'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['item'], 'sum' => ['mode', 'title'], 'fields' => array_merge([
            ['name' => 'mode', 'type' => 'select', 'label' => t('Działanie'), 'default' => 'create', 'options' => [['create', t('dodaj incydent')], ['update', t('zmień incydent')]]],
            ['name' => 'id', 'type' => 'text', 'tpl' => true, 'label' => t('Id incydentu'), 'default' => '{{ trigger.id }}', 'show' => ['mode' => ['update']]],
            ['name' => 'title', 'type' => 'text', 'tpl' => true, 'label' => t('Tytuł'), 'default' => '', 'show' => ['mode' => ['create']]],
            ['name' => 'level', 'type' => 'select', 'label' => t('Ważność'), 'default' => '', 'options' => array_merge([['', t('bez zmian / średnia')]], flow_level_options(false))],
            ['name' => 'status', 'type' => 'select', 'label' => t('Status'), 'default' => '', 'opts' => 'incident_status', 'show' => ['mode' => ['update']]],
            ['name' => 'description', 'type' => 'textarea', 'tpl' => true, 'label' => t('Opis (przy zmianie dopisywany)'), 'default' => ''],
            ['name' => 'root_cause', 'type' => 'textarea', 'tpl' => true, 'label' => t('Przyczyny'), 'default' => '', 'show' => ['mode' => ['update']]],
            ['name' => 'mitigation', 'type' => 'textarea', 'tpl' => true, 'label' => t('Działania'), 'default' => '', 'show' => ['mode' => ['update']]],
            ['name' => 'lessons', 'type' => 'textarea', 'tpl' => true, 'label' => t('Wnioski'), 'default' => '', 'show' => ['mode' => ['update']]],
            ['name' => 'elements', 'type' => 'text', 'tpl' => true, 'label' => t('Powiązane elementy (rodzaj:id, po przecinku)'), 'default' => '', 'show' => ['mode' => ['create']]],
        ], flow_common_fields(true))];
    $c['act.task'] = ['cat' => 'action', 'icon' => 'fa-tasks', 'label' => t('Zadanie w projekcie'), 'help' => t('Dodaje zadanie (albo zadania z listy, np. z AI) w wybranym projekcie. Z id incydentu zadania trafiają do jego planu naprawczego i raportów postępu.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['id', 'ids', 'count'], 'sum' => ['mode', 'title'], 'fields' => array_merge([
            ['name' => 'project_id', 'type' => 'select', 'label' => t('Projekt'), 'default' => '', 'opts' => 'projects'],
            ['name' => 'mode', 'type' => 'select', 'label' => t('Ile zadań'), 'default' => 'one', 'options' => [['one', t('jedno zadanie')], ['list', t('po jednym dla każdej pozycji listy')]]],
            ['name' => 'items', 'type' => 'text', 'tpl' => true, 'label' => t('Lista'), 'default' => '{{ prev.data.tasks }}', 'show' => ['mode' => ['list']],
                'help' => t('W tytule i opisie pozycja to {{ item }}, np. {{ item.title }}. Najwięcej 30 zadań.')],
            ['name' => 'title', 'type' => 'text', 'tpl' => true, 'label' => t('Tytuł'), 'default' => ''],
            ['name' => 'description', 'type' => 'textarea', 'tpl' => true, 'label' => t('Opis'), 'default' => ''],
            ['name' => 'due_days', 'type' => 'text', 'tpl' => true, 'label' => t('Termin za (dni, 0 = bez)'), 'default' => '0'],
            ['name' => 'start', 'type' => 'text', 'tpl' => true, 'label' => t('Start (RRRR-MM-DD, puste = dziś)'), 'default' => '', 'help' => t('Np. {{ item.start }} z listy od AI.')],
            ['name' => 'end', 'type' => 'text', 'tpl' => true, 'label' => t('Koniec (RRRR-MM-DD, zastępuje termin w dniach)'), 'default' => '', 'help' => t('Np. {{ item.end }} z listy od AI.')],
            ['name' => 'assignees', 'type' => 'multiselect', 'label' => t('Osoby odpowiedzialne'), 'default' => [], 'opts' => 'users'],
            ['name' => 'depends', 'type' => 'text', 'tpl' => true, 'label' => t('Zależy od (tytuły wcześniejszych zadań z tej listy)'), 'default' => '', 'show' => ['mode' => ['list']],
                'help' => t('Np. {{ item.depends_on }} - lista albo tytuły po przecinku. Zadanie dostaje te zadania jako nadrzędne (zależności w planie).')],
            ['name' => 'incident_id', 'type' => 'text', 'tpl' => true, 'label' => t('Incydent (id) - plan naprawczy'), 'default' => '', 'help' => t('Np. {{ trigger.id }}. Zadanie dostaje też urządzenia incydentu.')],
            ['name' => 'elements', 'type' => 'text', 'tpl' => true, 'label' => t('Powiązane urządzenia (rodzaj:id, po przecinku)'), 'default' => ''],
        ], flow_common_fields(true))];
    $c['act.analyze'] = ['cat' => 'action', 'icon' => 'fa-brain', 'label' => t('Analiza AI incydentu'), 'help' => t('Uruchamia analizę AI incydentu (przyczyna, działania, plan) - wynik w karcie incydentu.'),
        'inputs' => 1, 'outputs' => $one, 'out' => ['analysis_id'], 'fields' => array_merge([
            ['name' => 'id', 'type' => 'text', 'tpl' => true, 'label' => t('Id incydentu'), 'default' => '{{ trigger.id }}'],
        ], flow_common_fields())];

    return $cache[$key] = $c;
}

/** Kategorie palety w edytorze. */
function flow_categories(): array
{
    return ['trigger' => t('Wyzwalacze'), 'flow' => t('Przepływ'), 'data' => t('Dane'), 'ai' => t('AI'), 'action' => t('Akcje')];
}

/** Listy do pól wyboru w edytorze. */
/** Wyzwalacze zdarzeń, dla których test z edytora bierze prawdziwe zdarzenie; wartość: czego brakuje, gdy nie ma żadnego. */
function flow_test_triggers(): array
{
    return ['trigger.incident' => t('incydentu'), 'trigger.alert' => t('alarmu'), 'trigger.scan' => t('wyniku skanowania'),
        'trigger.health' => t('sprawdzenia dostępności'), 'trigger.rce' => t('zakończonego skryptu RCE')];
}

/** Blok wyzwalacza w zapisie schematu z edytora. */
function flow_test_trigger_node(array $graph): ?array
{
    foreach ((array) ($graph['drawflow']['Home']['data'] ?? []) as $node) {
        if (str_starts_with((string) ($node['name'] ?? ''), 'trigger.')) {
            return $node;
        }
    }
    return null;
}

/** Pole wyzwalacza: zdarzenie, które dostanie test z edytora. */
function flow_test_field(string $opts): array
{
    return ['name' => 'test_id', 'type' => 'select', 'label' => t('Dane do testu z edytora'), 'default' => '', 'opts' => $opts,
        'help' => t('Test z edytora dostaje to zdarzenie jako {{ trigger }}, tak jak prawdziwe, i działa naprawdę - skrypty RCE i wiadomości czekają na zgodę tylko w blokach z zaznaczonym „Wymagaj zgody przed wykonaniem”.')];
}

/** Ostatnie zdarzenia do wyboru w polu „Dane do testu” (najwyżej 30 na rodzaj). */
function flow_test_options(): array
{
    $pdo = db();
    $latest = [['', t('najnowsze')]];
    $inc = $pdo->query("SELECT * FROM siem_incidents ORDER BY (status IN ('open', 'ack')) DESC, id DESC LIMIT 30")->fetchAll(PDO::FETCH_ASSOC);
    $alerts = $pdo->query("SELECT id, entity_type, entity_id, label, state, created_at FROM alert_events ORDER BY id DESC LIMIT 30")->fetchAll(PDO::FETCH_ASSOC);
    $scans = $pdo->query("SELECT r.id, r.status, r.finished_at, t.name FROM scan_runs r JOIN scan_targets t ON t.id = r.scan_target_id WHERE r.status <> 'running' ORDER BY r.id DESC LIMIT 30")->fetchAll(PDO::FETCH_ASSOC);
    $health = $pdo->query("SELECT id, name, host, health_state FROM scan_targets WHERE health_state IS NOT NULL AND health_state <> '' ORDER BY (health_state = 'down') DESC, health_at DESC, id DESC LIMIT 30")->fetchAll(PDO::FETCH_ASSOC);
    $rce = $pdo->query("SELECT id, script_name, element_name, status FROM rce_runs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 30")->fetchAll(PDO::FETCH_ASSOC);
    return [
        'test_incident' => array_merge([['', t('najnowszy nierozwiązany incydent')]], array_map(fn ($r) => [(string) $r['id'], mb_strimwidth(automation_incident_line($r), 0, 110, '…')], $inc)),
        'test_alert' => array_merge($latest, array_map(fn ($r) => [(string) $r['id'], substr((string) $r['created_at'], 0, 16) . ' ' . entity_display_name((string) $r['entity_type'], (int) $r['entity_id'])
            . ' - ' . $r['label'] . ' (' . ($r['state'] === 'alert' ? t('alarm') : t('powrót do normy')) . ')'], $alerts)),
        'test_scan' => array_merge($latest, array_map(fn ($r) => [(string) $r['id'], substr((string) $r['finished_at'], 0, 16) . ' ' . $r['name'] . ' (' . $r['status'] . ')'], $scans)),
        'test_health' => array_merge($latest, array_map(fn ($r) => [(string) $r['id'], $r['name'] . ' ' . $r['host'] . ' (' . ($r['health_state'] === 'down' ? t('nie odpowiada') : t('znów odpowiada')) . ')'], $health)),
        'test_rce' => array_merge($latest, array_map(fn ($r) => [(string) $r['id'], '#' . $r['id'] . ' ' . $r['script_name'] . ' - ' . $r['element_name'] . ' (' . $r['status'] . ')'], $rce)),
    ];
}

/**
 * Dane wyzwalacza dla testu z edytora - takie same, jakie daje prawdziwe zdarzenie. Puste id = najnowsze zdarzenie.
 * Zwraca [dane, opis] albo null, gdy nie ma żadnego zdarzenia tego rodzaju.
 */
function flow_test_trigger(string $type, string $id): ?array
{
    $pdo = db();
    $id = (int) $id;
    $one = function (string $sql, string $fallback) use ($pdo, $id): ?array {
        $stmt = $pdo->prepare($id > 0 ? $sql : $fallback);
        $stmt->execute($id > 0 ? [$id] : []);
        return $stmt->fetch(PDO::FETCH_ASSOC) ?: null;
    };
    $portal = portal_url();
    switch ($type) {
        case 'trigger.incident':
            $row = $one('SELECT id FROM siem_incidents WHERE id = ?', "SELECT id FROM siem_incidents ORDER BY (status IN ('open', 'ack')) DESC, id DESC LIMIT 1");
            $incident = $row ? siem_incident((int) $row['id']) : null;
            if (!$incident) {
                return null;
            }
            $data = automation_incident_out($incident);
            return [$data, flow_trigger_label('incident.created', $data)];
        case 'trigger.alert':
            $r = $one('SELECT * FROM alert_events WHERE id = ?', "SELECT * FROM alert_events ORDER BY (state = 'alert') DESC, id DESC LIMIT 1");
            if (!$r) {
                return null;
            }
            $data = ['monitor_id' => (int) $r['monitor_id'], 'entity_type' => $r['entity_type'], 'entity_id' => (int) $r['entity_id'],
                'element' => entity_display_name((string) $r['entity_type'], (int) $r['entity_id']), 'label' => $r['label'], 'param' => $r['label'], 'value' => $r['value'],
                'reason' => $r['reason'], 'condition' => $r['reason'], 'event' => $r['state'] === 'alert' ? 'raised' : 'resolved',
                'link' => $portal !== '' ? $portal . '/index.php?page=entity&type=' . $r['entity_type'] . '&action=edit&id=' . (int) $r['entity_id'] : ''];
            return [$data, flow_trigger_label('alert.raised', $data)];
        case 'trigger.scan':
            $r = $one('SELECT r.*, t.name, t.host, t.device_type, t.linked_type, t.linked_id FROM scan_runs r JOIN scan_targets t ON t.id = r.scan_target_id WHERE r.id = ?',
                "SELECT r.*, t.name, t.host, t.device_type, t.linked_type, t.linked_id FROM scan_runs r JOIN scan_targets t ON t.id = r.scan_target_id WHERE r.status <> 'running' ORDER BY r.id DESC LIMIT 1");
            if (!$r) {
                return null;
            }
            $type = (string) ($r['linked_type'] ?? '');
            $lid = (int) ($r['linked_id'] ?? 0);
            $data = ['target_id' => (int) $r['scan_target_id'], 'name' => (string) $r['name'], 'host' => (string) $r['host'], 'type' => (string) $r['device_type'],
                'status' => (string) $r['status'], 'message' => mb_substr((string) $r['message'], 0, 2000), 'summary' => json_decode((string) $r['summary_json'], true) ?: [],
                'duration_ms' => $r['started_at'] && $r['finished_at'] ? max(0, (strtotime((string) $r['finished_at']) - strtotime((string) $r['started_at'])) * 1000) : 0,
                'element_type' => $type ?: null, 'element_id' => $lid ?: null, 'element' => $type && $lid ? entity_display_name($type, $lid) : null];
            return [$data, flow_trigger_label('scan.finished', $data)];
        case 'trigger.health':
            $r = $one("SELECT * FROM scan_targets WHERE id = ? AND health_state IS NOT NULL", "SELECT * FROM scan_targets WHERE health_state IS NOT NULL AND health_state <> '' ORDER BY (health_state = 'down') DESC, health_at DESC, id DESC LIMIT 1");
            if (!$r) {
                return null;
            }
            $type = (string) ($r['linked_type'] ?? '');
            $lid = (int) ($r['linked_id'] ?? 0);
            $data = ['target_id' => (int) $r['id'], 'name' => (string) $r['name'], 'host' => (string) $r['host'], 'state' => (string) $r['health_state'],
                'previous' => $r['health_state'] === 'down' ? 'up' : 'down', 'detail' => (string) $r['health_detail'], 'ms' => $r['health_ms'] !== null ? (int) $r['health_ms'] : null,
                'element_type' => $type ?: null, 'element_id' => $lid ?: null, 'element' => $type && $lid ? entity_display_name($type, $lid) : null];
            return [$data, flow_trigger_label('health.changed', $data)];
        case 'trigger.rce':
            $r = $one('SELECT id, script_id, script_name, element_type, element_id, element_name, ip, status, message, requested_by, finished_at, output FROM rce_runs WHERE id = ?',
                'SELECT id, script_id, script_name, element_type, element_id, element_name, ip, status, message, requested_by, finished_at, output FROM rce_runs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1');
            if (!$r) {
                return null;
            }
            $r['output'] = rce_clip((string) $r['output']);
            return [$r, flow_trigger_label('rce.finished', $r)];
    }
    return null;
}

function flow_options(): array
{
    $pdo = db();
    $scripts = $pdo->query('SELECT id, name, device_kind FROM rce_scripts WHERE enabled = 1 ORDER BY name')->fetchAll(PDO::FETCH_ASSOC);
    $scriptOpts = array_map(fn ($s) => [(string) $s['id'], $s['name'] . ' (' . $s['device_kind'] . ')'], $scripts);
    $types = [];
    foreach (RCE_ELEMENT_TYPES as $type) {
        $types[] = [$type, entity_label($type)];
    }
    $notifications = [];
    foreach (notifications_all(true) as $n) {
        if ($n['active']) {
            $notifications[] = [(string) $n['id'], $n['name'] . ' (' . $n['channel'] . ')'];
        }
    }
    $apiTypes = [];
    foreach (api_describe_types() as $t) {
        $apiTypes[] = [(string) $t['type'], (string) ($t['label'] ?? $t['type'])];
    }
    $status = [['', t('bez zmian')]];
    foreach (incident_status_labels() as $k => $v) {
        $status[] = [(string) $k, (string) $v];
    }
    return [
        'scripts' => array_merge([['', '-']], $scriptOpts),
        'scripts_any' => array_merge([['0', t('dowolny')]], $scriptOpts),
        'rce_types' => $types,
        'rce_types_ref' => array_merge([['_ref', t('urządzenie z danych (rodzaj:id)')]], $types),
        'element_types_any' => array_merge([['', t('dowolny')]], $types),
        'credentials' => array_merge([['0', t('z urządzenia')]], array_map(fn ($r) => [(string) $r['id'], $r['name']], $pdo->query('SELECT id, name FROM rce_credentials ORDER BY name')->fetchAll(PDO::FETCH_ASSOC))),
        'notifications' => array_merge([['', '-'], ['siem', t('powiadomienia o nowych incydentach (ustawienia SIEM)')]], $notifications),
        'projects' => array_merge([['', '-']], array_map(fn ($r) => [(string) $r['id'], $r['name']], $pdo->query('SELECT id, name FROM projects ORDER BY name')->fetchAll(PDO::FETCH_ASSOC))),
        'api_types' => $apiTypes,
        'exclusion_groups' => array_merge([['', '-']], array_map(fn ($g) => [(string) $g['id'], $g['name']], array_values(siem_exclusion_groups()))),
        'incident_status' => $status,
        'reports' => array_values(array_map(fn ($d) => [(string) $d['id'], $d['name'] . ($d['builtin'] ? '' : ' (' . report_types()[$d['type']]['label'] . ')')], report_defs())),
        'users' => array_map(fn ($r) => [(string) $r['id'], $r['name']], $pdo->query('SELECT id, name FROM users WHERE active = 1 ORDER BY name')->fetchAll(PDO::FETCH_ASSOC)),
    ] + flow_test_options();
}

function entity_label(string $type): string
{
    return match ($type) {
        'network_devices' => t('Urządzenia sieciowe'), 'physical_servers' => t('Serwery fizyczne'), 'hypervisors' => t('Hypervisory'),
        'virtual_machines' => t('Maszyny wirtualne'), 'discovered_hosts' => t('Wykryte hosty'), default => $type,
    };
}

/* ====================== Wykonanie bloków ====================== */

/** Plik w danych przepływu. */
function flow_file(string $name, string $mime, string $data): array
{
    return ['_file' => true, 'name' => $name, 'mime' => $mime, 'size' => strlen($data), 'data' => base64_encode($data)];
}

/** PDF z tekstu (A4, łamanie linii, numery stron). */
function flow_pdf_text(string $title, string $text): string
{
    $doc = pdf_new(false);
    pdf_page($doc);
    $y = 40.0;
    if ($title !== '') {
        foreach (pdf_wrap($title, $doc['w'] - 80, 15, true) as $line) {
            pdf_text($doc, 40, $y, $line, 15, true);
            $y += 20;
        }
        $y += 6;
    }
    foreach (preg_split('/\r?\n/', $text) as $para) {
        $bold = (bool) preg_match('/^#{1,3}\s+/', $para);
        $para = preg_replace('/^#{1,3}\s+/', '', $para);
        $lines = trim($para) === '' ? [''] : pdf_wrap($para, $doc['w'] - 80, 9.5, $bold);
        foreach ($lines as $line) {
            if ($y > $doc['h'] - 50) {
                pdf_page($doc);
                $y = 40.0;
            }
            pdf_text($doc, 40, $y, $line, 9.5, $bold);
            $y += 13;
        }
    }
    return pdf_output($doc, $title ?: 'SIEMDB', fn ($p, $n) => 'SIEMDB · ' . date('Y-m-d H:i') . ' · ' . t('strona {p} z {n}', ['p' => $p, 'n' => $n]));
}

/** Plik o formacie z bloku (pdf / txt / csv / json / md) z tekstu. */
function flow_make_file(string $name, string $format, string $content, string $title = ''): array
{
    $name = trim(preg_replace('/[^\p{L}\p{N}_.\- ]+/u', '_', $name), ' ._') ?: 'plik';
    $name = mb_substr($name, 0, 100);
    return match ($format) {
        'pdf' => flow_file($name . '.pdf', 'application/pdf', flow_pdf_text($title, $content)),
        'csv' => flow_file($name . '.csv', 'text/csv', $content),
        'json' => flow_file($name . '.json', 'application/json', ($j = json_decode($content, true)) !== null ? flow_json($j) : $content),
        'md' => flow_file($name . '.md', 'text/plain', $content),
        default => flow_file($name . '.txt', 'text/plain', $content),
    };
}

/** Pliki z wartości (plik, lista plików, wynik kroku z polem file) → załączniki dla powiadomienia. */
function flow_collect_files(mixed $v, int $depth = 0): array
{
    if (!is_array($v) || $depth > 3) {
        return [];
    }
    if (flow_is_file($v)) {
        return [['name' => $v['name'], 'mime' => $v['mime'], 'data' => $v['data']]];
    }
    if (isset($v['file']) && flow_is_file($v['file'])) {
        return flow_collect_files($v['file'], $depth + 1);
    }
    $out = [];
    if (array_is_list($v)) {
        foreach ($v as $item) {
            $out = array_merge($out, flow_collect_files($item, $depth + 1));
        }
    }
    return $out;
}

/** Lista z wartości (lista, obiekt z items, tekst w liniach). */
function flow_as_list(mixed $v): array
{
    if (is_array($v)) {
        if (isset($v['items']) && is_array($v['items'])) {
            return array_values($v['items']);
        }
        return array_is_list($v) ? $v : [$v];
    }
    if ($v === null || $v === '') {
        return [];
    }
    return array_values(array_filter(array_map('trim', preg_split('/\r?\n/', (string) $v)), fn ($s) => $s !== ''));
}

/** Krok z "Wymagaj zgody": najpierw prośba i czekanie, po zgodzie działanie z parametrami z chwili prośby. */
function flow_with_approval(array $cfg, ?array $state, array $run, array $node, string $operation, array $params, string $summary, callable $do): array
{
    // Test z edytora traktuje zgodę tak samo jak zwykłe uruchomienie: tylko gdy blok ma ją zaznaczoną (decyzja Marka, 3.2.4).
    if (empty($cfg['approval'])) {
        return ['done' => $do($params)];
    }
    if (empty($state['approval'])) {
        $minutes = max(1, min(7 * 24 * 60, (int) ($cfg['approval_minutes'] ?? 60)));
        $display = $params;
        if (isset($display['attachments'])) {
            $display['attachments'] = array_map(fn ($f) => (string) ($f['name'] ?? ''), (array) $display['attachments']);
        }
        db()->prepare('INSERT INTO automation_approvals (run_id, node_id, user_id, workflow, operation, params, summary, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, NOW(), DATE_ADD(NOW(), INTERVAL ? MINUTE))')
            ->execute([(int) $run['id'], (int) $node['id'], automation_is_system() ? null : (int) ($_SESSION['user']['id'] ?? 0), (string) $run['flow_name'], $operation,
                json_encode(flow_strip_files($display), JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
                mb_substr($summary, 0, 500), $minutes]);
        $id = (int) db()->lastInsertId();
        log_event('data', 'automation_approval_wait', 'Automatyzacja „' . $run['flow_name'] . '” czeka na zgodę #' . $id . ': ' . $operation);
        return ['wait' => 60, 'state' => ['approval' => $id, 'params' => $params], 'note' => t('Czeka na zgodę #{id} (Automatyzacja → Do zatwierdzenia).', ['id' => $id])];
    }
    $approval = automation_approval((int) $state['approval']);
    $status = (string) ($approval['status'] ?? 'expired');
    if ($status === 'pending' && strtotime((string) $approval['expires_at']) >= time()) {
        return ['wait' => 60, 'state' => $state, 'note' => t('Czeka na zgodę #{id} (Automatyzacja → Do zatwierdzenia).', ['id' => (int) $state['approval']])];
    }
    if ($status !== 'approved') {
        db()->prepare("UPDATE automation_approvals SET status = 'expired' WHERE id = ? AND status = 'pending'")->execute([(int) $state['approval']]);
        throw new RuntimeException($status === 'rejected' ? t('Odrzucono w portalu ({name}).', ['name' => (string) $approval['decided_by']]) : t('Nikt nie zatwierdził na czas.'));
    }
    try {
        $result = $do((array) $state['params']);
        db()->prepare("UPDATE automation_approvals SET status = 'done', result = ? WHERE id = ?")->execute([flow_output_preview($result), (int) $state['approval']]);
        return ['done' => $result];
    } catch (Throwable $e) {
        db()->prepare("UPDATE automation_approvals SET status = 'error', result = ? WHERE id = ?")->execute([json_encode(['error' => $e->getMessage()], JSON_UNESCAPED_UNICODE), (int) $state['approval']]);
        throw $e;
    }
}

/**
 * Jeden krok. Zwraca ['out' => wynik, 'port' => numer wyjścia | lista | null] albo ['wait' => sekundy, 'state' => …],
 * albo ['end' => ['status', 'message']].
 */
function flow_exec(array $node, array $cfg, array $e, ?array $state, array &$ctx, array $run): array
{
    $type = (string) $node['name'];
    $def = flow_catalog()[$type] ?? null;
    if (!$def) {
        throw new RuntimeException(t('Nieznany blok: {type}', ['type' => $type]));
    }
    if ($def['cat'] === 'trigger') {
        return ['out' => $e['trigger'], 'port' => 1];
    }
    $tpl = fn (string $key, string $default = '') => flow_tpl($cfg[$key] ?? $default, $e);
    $txt = fn (string $key, string $default = '') => flow_text($cfg[$key] ?? $default, $e);

    switch ($type) {
        case 'flow.if':
            return ['out' => $e['prev'], 'port' => flow_conds((array) ($cfg['conditions'] ?? []), (string) ($cfg['mode'] ?? 'all'), $e) ? 1 : 2];

        case 'flow.exclusion':
            $gid = (int) ($cfg['group'] ?? 0);
            if (!$gid || !isset(siem_exclusion_groups()[$gid])) {
                throw new RuntimeException(t('Wybierz grupę wykluczeń (Automatyzacja → Wykluczenia).'));
            }
            $check = siem_exclusion_check($gid, $tpl('value', '{{ prev }}'), (string) ($cfg['mode'] ?? 'any'));
            // Dane idą dalej bez zmian (jak w bloku „Warunek”), z dopisanym wynikiem sprawdzenia.
            $prev = $e['prev'];
            $out = is_array($prev) && !array_is_list($prev) ? array_merge($prev, $check) : $check + ['data' => $prev];
            return ['out' => $out, 'port' => $check['excluded'] ? 2 : 1];

        case 'flow.threat':
            $inc = $tpl('incident', '{{ trigger }}');
            $verdict = flow_threat($txt('ip', '{{ trigger.source_ip }}'), is_array($inc) ? $inc : [], (string) ($cfg['sensitivity'] ?? 'balanced'));
            $prev = $e['prev'];
            $out = is_array($prev) && !array_is_list($prev) ? array_merge($prev, $verdict) : $verdict + ['data' => $prev];
            return ['out' => $out, 'port' => ['block' => 1, 'allow' => 2, 'unsure' => 3][$verdict['verdict']]];

        case 'flow.switch':
            $value = $txt('value');
            $cases = array_slice(array_values(array_filter(array_map('trim', preg_split('/\r?\n/', (string) ($cfg['cases'] ?? ''))), fn ($s) => $s !== '')), 0, 10);
            foreach ($cases as $i => $case) {
                $hit = match ((string) ($cfg['match'] ?? 'eq')) {
                    'contains' => mb_stripos($value, $case) !== false,
                    'regex' => flow_regex_match($case, $value),
                    default => mb_strtolower($value) === mb_strtolower($case),
                };
                if ($hit) {
                    return ['out' => $e['prev'], 'port' => $i + 1];
                }
            }
            return ['out' => $e['prev'], 'port' => count($cases) + 1];

        case 'flow.loop':
            $id = (int) $node['id'];
            $max = max(1, min(FLOW_MAX_LOOP, (int) ($cfg['max'] ?? 100)));
            $l = $ctx['loops'][$id] ?? null;
            $mode = (string) ($cfg['mode'] ?? 'count');
            if ($l === null) {
                $l = ['index' => 0];
                if ($mode === 'each') {
                    $l['items'] = flow_as_list($tpl('items'));
                }
            }
            $more = match ($mode) {
                'each' => $l['index'] < min($max, count($l['items'])),
                'while' => $l['index'] < $max && flow_conds((array) ($cfg['conditions'] ?? []), 'all', $e),
                default => $l['index'] < min($max, (int) flow_text($cfg['count'] ?? '0', $e)),
            };
            if (!$more) {
                unset($ctx['loops'][$id]);
                $ctx['loop'] = null;
                return ['out' => ['index' => $l['index'], 'count' => $l['index'], 'done' => true], 'port' => 2];
            }
            $loop = ['index' => $l['index'], 'n' => $l['index'] + 1, 'node' => $id];
            if ($mode === 'each') {
                $loop['item'] = $l['items'][$l['index']];
                $loop['count'] = count($l['items']);
            }
            $l['index']++;
            $ctx['loops'][$id] = $l;
            $ctx['loop'] = $loop;
            return ['out' => $loop, 'port' => 1];

        case 'flow.wait':
            $mult = ['seconds' => 1, 'minutes' => 60, 'hours' => 3600][$cfg['unit'] ?? 'minutes'] ?? 60;
            $until = (int) ($state['until'] ?? (time() + max(1, min(7 * 86400, (int) ((float) ($cfg['amount'] ?? 1) * $mult)))));
            if (time() < $until) {
                return ['wait' => $until - time(), 'state' => ['until' => $until], 'note' => t('Pauza do {time}', ['time' => date('Y-m-d H:i:s', $until)])];
            }
            return ['out' => $e['prev'], 'port' => 1];

        case 'flow.approval':
            try {
                $r = flow_with_approval(['approval' => true, 'approval_minutes' => $cfg['minutes'] ?? 60], $state, $run, $node, 'flow.approval',
                    ['message' => $txt('message')], $txt('message'), fn ($p) => ['approved' => true]);
            } catch (RuntimeException $ex) {
                return ['out' => (is_array($e['prev']) ? $e['prev'] : ['value' => $e['prev']]) + ['approved' => false, 'reason' => $ex->getMessage()], 'port' => 2];
            }
            if (isset($r['wait'])) {
                return $r;
            }
            $approval = automation_approval((int) $state['approval']);
            return ['out' => (is_array($e['prev']) ? $e['prev'] : ['value' => $e['prev']]) + ['approved' => true, 'decided_by' => (string) ($approval['decided_by'] ?? '')], 'port' => 1];

        case 'flow.end':
            return ['out' => ['status' => $cfg['status'] ?? 'ok', 'message' => $txt('message')], 'end' => ['status' => (string) ($cfg['status'] ?? 'ok'), 'message' => $txt('message')]];

        case 'data.set':
            $set = [];
            foreach ((array) ($cfg['vars'] ?? []) as $row) {
                $name = (string) ($row['name'] ?? '');
                if (preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,40}$/', $name)) {
                    $set[$name] = flow_tpl((string) ($row['value'] ?? ''), $e);
                }
            }
            $inc = trim((string) ($cfg['increment'] ?? ''));
            if (preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,40}$/', $inc)) {
                $set[$inc] = (int) ($ctx['vars'][$inc] ?? 0) + 1;
            }
            $ctx['vars'] = array_merge((array) ($ctx['vars'] ?? []), $set);
            return ['out' => $set, 'port' => 1];

        case 'data.template':
            return ['out' => ['text' => $txt('template')], 'port' => 1];

        case 'data.parse':
            return ['out' => flow_parse($tpl('source'), (string) ($cfg['format'] ?? 'lines'), $cfg), 'port' => 1];

        case 'data.filter':
            $items = flow_as_list($tpl('source'));
            $total = count($items);
            $mode = (string) ($cfg['mode'] ?? 'all');
            $items = array_values(array_filter($items, fn ($it) => flow_conds((array) ($cfg['conditions'] ?? []), $mode, $e + ['item' => $it])));
            $sort = trim((string) ($cfg['sort'] ?? ''));
            if ($sort !== '') {
                $key = fn ($it) => flow_path('x.' . $sort, ['x' => $it]);
                usort($items, function ($a, $b) use ($key) {
                    $x = $key($a);
                    $y = $key($b);
                    return is_numeric($x) && is_numeric($y) ? (float) $x <=> (float) $y : strcmp(flow_str($x), flow_str($y));
                });
                if (!empty($cfg['desc'])) {
                    $items = array_reverse($items);
                }
            }
            if ((int) ($cfg['limit'] ?? 0) > 0) {
                $items = array_slice($items, 0, (int) $cfg['limit']);
            }
            return ['out' => ['items' => $items, 'count' => count($items), 'total' => $total], 'port' => 1];

        case 'data.digest':
            return ['out' => flow_digest($tpl('source'), (string) flow_text($cfg['exclude'] ?? '', $e), max(1, min(200, (int) ($cfg['max_items'] ?? 20)))), 'port' => 1];

        case 'data.siemdb':
            $op = (string) ($cfg['operation'] ?? 'incident.list');
            if (!in_array($op, ['incident.list', 'incident.get', 'incident.devices', 'incident.tasks', 'incident.digest', 'incident.progress', 'alert.list', 'element.list',
                'element.get', 'device.list', 'vulnerability.list', 'siem.logs', 'rce.result'], true)) {
                throw new RuntimeException(t('Nieznane działanie: {op}', ['op' => $op]));
            }
            $id = (int) flow_text($cfg['id'] ?? '', $e);
            $search = $txt('search');
            $params = match ($op) {
                'incident.list' => ['status' => $cfg['status'] ?? 'unresolved', 'min_level' => $cfg['min_level'] ?? '', 'since_minutes' => (int) ($cfg['since_minutes'] ?? 0), 'search' => $search, 'limit' => (int) ($cfg['limit'] ?? 50)],
                'incident.get', 'incident.tasks' => ['id' => $id],
                'incident.devices' => ['id' => $id, 'rce_only' => !empty($cfg['rce_only'])],
                'incident.digest' => ['hours' => (int) ($cfg['hours'] ?? 24), 'min_level' => $cfg['min_level'] ?? ''],
                'incident.progress' => ['min_level' => $cfg['min_level'] ?? '', 'only_with_tasks' => !empty($cfg['only_with_tasks'])],
                'element.list' => ['type' => $cfg['type'] ?? '', 'search' => $search, 'limit' => (int) ($cfg['limit'] ?? 50)],
                'element.get' => ['type' => $cfg['type'] ?? '', 'id' => $id],
                'device.list' => ['filters' => array_filter(['q' => $search, 'limit' => (string) (int) ($cfg['limit'] ?? 50)], fn ($v) => $v !== '')],
                'vulnerability.list' => ['filters' => array_filter(['q' => $search, 'limit' => (string) (int) ($cfg['limit'] ?? 50), 'status' => (string) ($cfg['vuln_status'] ?? '')], fn ($v) => $v !== ''),
                    'elements' => flow_refs_text($tpl('elements')), 'kev_only' => !empty($cfg['kev_only'])],
                'siem.logs' => ['query' => $txt('query'), 'minutes' => (int) ($cfg['minutes'] ?? 60), 'limit' => (int) ($cfg['limit'] ?? 50), 'index' => (string) ($cfg['index'] ?? '')],
                'rce.result' => ['run_id' => $id],
                default => [],
            };
            return ['out' => automation_perform($op, $params), 'port' => 1];

        case 'data.portal_report':
            return ['out' => automation_perform('report.run', ['report' => (string) ($cfg['report'] ?? ''), 'period' => $txt('period'), 'title' => $txt('title'), 'ai' => (string) ($cfg['ai'] ?? ''),
                'format' => (string) ($cfg['format'] ?? 'pdf')]), 'port' => 1];

        case 'data.report':
            $r = automation_perform('vulnerability.report', ['title' => $txt('title') ?: t('Raport podatności'), 'status' => $cfg['status'] ?? '',
                'kev_only' => !empty($cfg['kev_only']), 'include_reviewed' => !empty($cfg['include_reviewed'])]);
            $r['file'] = flow_file((string) $r['file']['name'], 'application/pdf', (string) base64_decode((string) $r['file']['data']));
            return ['out' => $r, 'port' => 1];

        case 'data.file':
            $file = flow_make_file($txt('name') ?: 'plik', (string) ($cfg['format'] ?? 'txt'), $txt('content'), $txt('title'));
            return ['out' => ['file' => $file, 'name' => $file['name'], 'size' => $file['size']], 'port' => 1];

        case 'ai.run':
            return ['out' => flow_ai_run($cfg, $e), 'port' => 1];

        case 'ai.classify':
            $cats = array_slice(array_values(array_filter(array_map('trim', preg_split('/\r?\n/', (string) ($cfg['categories'] ?? ''))), fn ($s) => $s !== '')), 0, 10);
            if (!$cats) {
                throw new RuntimeException(t('Podaj kategorie.'));
            }
            $list = '';
            foreach ($cats as $i => $cat) {
                $list .= ($i + 1) . '. ' . $cat . "\n";
            }
            $nonce = bin2hex(random_bytes(4));
            $r = flow_ai_call(flow_ai_system('In this step you decide which category the data belongs to; every category leads to a different way in the automation. Reply with the requested JSON only.'),
                flow_ai_prompt((string) ($cfg['question'] ?? ''), $e, $nonce) . "\n\nCategories (each one leads to its own output of this step):\n" . $list
                    . "\nReply with one JSON object only: {\"category\": number of the best category (0 only if none fits at all), \"reason\": \"one short sentence with the evidence\"}",
                $tpl('data'), $nonce);
            $parsed = flow_json_from_text($r['text']);
            $n = (int) ($parsed['category'] ?? 0);
            $port = $n >= 1 && $n <= count($cats) ? $n : count($cats) + 1;
            return ['out' => ['category' => $cats[$port - 1] ?? (string) (flow_catalog()['ai.classify']['dynamic_extra']), 'index' => $port, 'reason' => (string) ($parsed['reason'] ?? ''), 'cost_usd' => $r['cost_usd']], 'port' => $port];

        case 'ai.filter':
            $items = flow_as_list($tpl('items'));
            return ['out' => automation_perform('ai.filter', ['items' => flow_strip_files($items), 'criteria' => $txt('criteria')]), 'port' => 1];

        case 'act.rce':
            return flow_exec_rce($node, $cfg, $e, $state, $run);

        case 'act.notify':
            $chosen = (string) ($cfg['notification_id'] ?? '');
            if ($chosen === '' || $chosen === '0') {
                throw new RuntimeException(t('W bloku nie wybrano powiadomienia.'));
            }
            $params = ['notification_id' => $chosen === 'siem' ? 'siem' : (int) $chosen, 'subject' => $txt('subject'), 'body' => $txt('body'),
                'attachments' => flow_collect_files($tpl('attachments'))];
            $name = $chosen === 'siem' ? t('powiadomienia o nowych incydentach (ustawienia SIEM)') : (string) (notifications_all(true)[(int) $chosen]['name'] ?? '');
            $r = flow_with_approval($cfg, $state, $run, $node, 'notify.send', $params, t('Wysłać „{subject}” przez „{name}”?', ['subject' => $params['subject'], 'name' => $name]),
                fn ($p) => $p['notification_id'] === 'siem' ? flow_notify_siem($p) : automation_perform('notify.send', $p));
            return isset($r['wait']) ? $r : ['out' => $r['done'], 'port' => 1];

        case 'act.incident':
            if (($cfg['mode'] ?? 'create') === 'update') {
                $params = array_filter(['id' => (int) flow_text($cfg['id'] ?? '', $e), 'status' => (string) ($cfg['status'] ?? ''), 'level' => (string) ($cfg['level'] ?? ''),
                    'description' => $txt('description'), 'root_cause' => trim($txt('root_cause')), 'mitigation' => trim($txt('mitigation')), 'lessons' => trim($txt('lessons')),
                    'append' => true], fn ($v) => $v !== '');
                $op = 'incident.update';
                $summary = t('Zmienić incydent #{id}?', ['id' => $params['id'] ?? 0]);
            } else {
                $params = ['title' => $txt('title'), 'level' => (string) ($cfg['level'] ?? '') ?: 'medium', 'description' => $txt('description'), 'elements' => $txt('elements')];
                $op = 'incident.create';
                $summary = t('Dodać incydent „{title}”?', ['title' => $params['title']]);
            }
            $r = flow_with_approval($cfg, $state, $run, $node, $op, $params, $summary, fn ($p) => automation_perform($op, $p));
            return isset($r['wait']) ? $r : ['out' => $r['done'], 'port' => 1];

        case 'act.task':
            $rows = ($cfg['mode'] ?? 'one') === 'list' ? array_slice(flow_as_list($tpl('items')), 0, 30) : [null];
            $tasks = [];
            foreach ($rows as $item) {
                $ee = $item === null ? $e : $e + ['item' => $item];
                if ($item !== null && !is_array($item)) {
                    $ee['item'] = ['title' => flow_str($item), 'value' => $item];
                }
                $title = trim(flow_text($cfg['title'] ?? '', $ee));
                if ($title === '' && is_array($ee['item'] ?? null)) {
                    $title = trim(flow_str($ee['item']['title'] ?? $ee['item']['name'] ?? ''));
                }
                if ($title === '') {
                    continue;
                }
                $days = (int) flow_text((string) ($cfg['due_days'] ?? '0'), $ee);
                if ($days <= 0 && is_array($ee['item'] ?? null) && is_numeric($ee['item']['days'] ?? null)) {
                    $days = (int) $ee['item']['days'];
                }
                $date = fn (string $field) => preg_match('/^\d{4}-\d{2}-\d{2}/', trim(flow_text((string) ($cfg[$field] ?? ''), $ee)), $m) ? $m[0] : '';
                $depends = flow_tpl((string) ($cfg['depends'] ?? ''), $ee);
                $depends = is_array($depends) ? $depends : preg_split('/\s*[,;\n]\s*/', flow_str($depends));
                $tasks[] = ['project_id' => (int) ($cfg['project_id'] ?? 0), 'title' => mb_substr($title, 0, 190), 'description' => flow_text($cfg['description'] ?? '', $ee),
                    'due_date' => $date('end') ?: ($days > 0 ? date('Y-m-d', strtotime('+' . min(365, $days) . ' days')) : ''), 'start_date' => $date('start'),
                    'assignees' => array_values(array_filter(array_map('intval', (array) ($cfg['assignees'] ?? [])))),
                    'depends' => array_values(array_filter(array_map(fn ($d) => mb_strtolower(trim(flow_str(is_array($d) ? ($d['title'] ?? '') : $d))), (array) $depends))),
                    'incident_id' => (int) flow_text($cfg['incident_id'] ?? '', $ee), 'elements' => flow_refs_text(flow_tpl($cfg['elements'] ?? '', $ee))];
            }
            if (!$tasks) {
                throw new RuntimeException(t('Brak zadań do dodania (pusty tytuł albo pusta lista).'));
            }
            $summary = count($tasks) === 1 ? t('Dodać zadanie „{title}”?', ['title' => $tasks[0]['title']])
                : t('Dodać {n} zadań: {titles}?', ['n' => count($tasks), 'titles' => implode('; ', array_map(fn ($t) => $t['title'], array_slice($tasks, 0, 5))) . (count($tasks) > 5 ? '…' : '')]);
            $r = flow_with_approval($cfg, $state, $run, $node, 'task.create', ['tasks' => $tasks], $summary, function ($p) {
                $ids = [];
                $byTitle = [];
                $deps = 0;
                foreach ((array) ($p['tasks'] ?? [$p]) as $one) {
                    $res = automation_perform('task.create', (array) $one);
                    $taskId = (int) ($res['id'] ?? $res['item']['id'] ?? 0);
                    $ids[] = $taskId;
                    // Zależności: tytuły wcześniejszych zadań z tej samej listy stają się zadaniami nadrzędnymi.
                    foreach ((array) ($one['depends'] ?? []) as $parentTitle) {
                        if ($taskId && isset($byTitle[$parentTitle]) && $byTitle[$parentTitle] !== $taskId) {
                            db()->prepare('INSERT IGNORE INTO task_dependencies (task_id, parent_id) VALUES (?, ?)')->execute([$taskId, $byTitle[$parentTitle]]);
                            $deps++;
                        }
                    }
                    if ($taskId) {
                        $byTitle[mb_strtolower(trim((string) ($one['title'] ?? '')))] = $taskId;
                    }
                }
                return ['id' => $ids[0] ?? 0, 'ids' => $ids, 'count' => count($ids), 'dependencies' => $deps];
            });
            return isset($r['wait']) ? $r : ['out' => $r['done'], 'port' => 1];

        case 'act.analyze':
            return ['out' => automation_perform('incident.analyze', ['id' => (int) flow_text($cfg['id'] ?? '', $e)]), 'port' => 1];
    }
    throw new RuntimeException(t('Nieznany blok: {type}', ['type' => $type]));
}

/** Skrypt RCE: wybór skryptu (stały albo z listy dozwolonych), zmienne ze sprawdzeniem, zgoda, czekanie na wynik. */
function flow_exec_rce(array $node, array $cfg, array $e, ?array $state, array $run): array
{
    $pdo = db();
    if (empty($state['rce_run'])) {
        if (empty($state['approval'])) {
            $type = (string) ($cfg['element_type'] ?? 'network_devices');
            $refText = $type === '_ref' ? trim(flow_text($cfg['element_ref'] ?? '', $e)) : trim(flow_text($cfg['element_id'] ?? '', $e));
            if (preg_match('/^([a-z_]{2,40}):(\d{1,10})$/', $refText, $m)) {
                [$type, $elementId] = [$m[1], (int) $m[2]];
            } elseif ($type === '_ref') {
                throw new RuntimeException(t('Pole „Urządzenie” dało „{value}” - oczekiwane rodzaj:id, np. network_devices:5.', ['value' => mb_substr($refText, 0, 60)]));
            } else {
                $elementId = (int) $refText;
            }
            if (!in_array($type, RCE_ELEMENT_TYPES, true)) {
                throw new RuntimeException(t('Ten rodzaj elementu nie obsługuje RCE.'));
            }
            if ($elementId <= 0) {
                throw new RuntimeException(t('Brak id elementu (pole „Id elementu” dało pustą wartość).'));
            }
            if (($cfg['script_mode'] ?? 'fixed') === 'kind') {
                $allowed = array_map('intval', (array) ($cfg['scripts_allowed'] ?? []));
                $row = rce_element_row($type, $elementId);
                $kind = $row ? rce_kind($type, $row) : '';
                $scriptId = 0;
                if ($allowed && $kind !== '') {
                    $stmt = $pdo->prepare('SELECT id FROM rce_scripts WHERE enabled = 1 AND device_kind = ? AND id IN (' . implode(',', $allowed) . ') ORDER BY FIELD(id, ' . implode(',', $allowed) . ') LIMIT 1');
                    $stmt->execute([$kind]);
                    $scriptId = (int) $stmt->fetchColumn();
                }
                if (!$scriptId) {
                    throw new RuntimeException(t('Na liście dozwolonych nie ma skryptu dla rodzaju „{kind}” ({element}).', ['kind' => $kind !== '' ? (RCE_KINDS[$kind] ?? $kind) : t('nieznany'), 'element' => entity_display_name($type, $elementId)]));
                }
            } elseif (($cfg['script_mode'] ?? 'fixed') === 'expr') {
                $allowed = array_map('intval', (array) ($cfg['scripts_allowed'] ?? []));
                $want = trim(flow_text($cfg['script_expr'] ?? '', $e));
                $scriptId = ctype_digit($want) ? (int) $want : 0;
                if (!$scriptId && $want !== '' && $allowed) {
                    $stmt = $pdo->prepare('SELECT id FROM rce_scripts WHERE name = ? AND id IN (' . implode(',', $allowed) . ') LIMIT 1');
                    $stmt->execute([$want]);
                    $scriptId = (int) $stmt->fetchColumn();
                }
                if (!$scriptId || !in_array($scriptId, $allowed, true)) {
                    throw new RuntimeException(t('Wskazany skrypt „{name}” nie jest na liście dozwolonych w tym kroku.', ['name' => mb_substr($want, 0, 80)]));
                }
            } else {
                $scriptId = (int) ($cfg['script_id'] ?? 0);
            }
            $rules = flow_var_rules();
            $vars = [];
            foreach ((array) ($cfg['variables'] ?? []) as $row) {
                $name = (string) ($row['name'] ?? '');
                if (!preg_match('/^[A-Za-z0-9_]{1,40}$/', $name)) {
                    continue;
                }
                $value = trim(flow_text((string) ($row['value'] ?? ''), $e));
                $rule = $rules[$row['rule'] ?? 'word'] ?? $rules['word'];
                if (!preg_match($rule[1], $value)) {
                    throw new RuntimeException(t('Zmienna {name} = „{value}” nie pasuje do reguły „{rule}” - skrypt nie został uruchomiony.', ['name' => $name, 'value' => mb_substr($value, 0, 60), 'rule' => $rule[0]]));
                }
                $vars[$name] = $value;
            }
            $stmt = $pdo->prepare('SELECT name FROM rce_scripts WHERE id = ?');
            $stmt->execute([$scriptId]);
            $scriptName = (string) $stmt->fetchColumn();
            $params = ['element_type' => $type, 'element_id' => $elementId, 'script_id' => $scriptId, 'credential_id' => (int) ($cfg['credential_id'] ?? 0), 'variables' => $vars];
            $summary = t('Uruchomić „{script}” na {element}?', ['script' => $scriptName, 'element' => entity_display_name($type, $elementId)]) . ($vars ? ' ' . flow_json($vars, false) : '');
        } else {
            $params = (array) $state['params'];
            $summary = '';
        }
        $r = flow_with_approval($cfg, $state, $run, $node, 'rce.run', $params, $summary, fn ($p) => automation_perform('rce.run', $p));
        if (isset($r['wait'])) {
            return $r;
        }
        $queued = $r['done'];
        if (empty($queued['run_id'])) {
            $reasons = array_map(fn ($s) => $s['element'] . ': ' . $s['reason'], (array) ($queued['skipped'] ?? []));
            throw new RuntimeException(t('Skrypt nie trafił do kolejki.') . ($reasons ? ' ' . implode('; ', $reasons) : ''));
        }
        $wait = max(0, min(120, (int) ($cfg['wait'] ?? 5)));
        if ($wait === 0) {
            return ['out' => ['run_id' => (int) $queued['run_id'], 'status' => 'queued', 'finished' => false], 'port' => 1];
        }
        $state = ['rce_run' => (int) $queued['run_id'], 'until' => time() + $wait * 60];
    }
    $stmt = $pdo->prepare('SELECT id, script_name, element_type, element_id, element_name, status, message, output, finished_at FROM rce_runs WHERE id = ?');
    $stmt->execute([(int) $state['rce_run']]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if ($row && in_array($row['status'], ['ok', 'error'], true)) {
        $out = ['run_id' => (int) $row['id'], 'status' => $row['status'], 'output' => (string) $row['output'], 'message' => (string) $row['message'],
            'script_name' => $row['script_name'], 'element_name' => $row['element_name'], 'finished' => true];
        if ($row['status'] === 'error') {
            throw new RuntimeException(t('Skrypt zakończył się błędem: {msg}', ['msg' => mb_substr((string) $row['message'], 0, 300)]));
        }
        return ['out' => $out, 'port' => 1];
    }
    if (time() >= (int) $state['until']) {
        throw new RuntimeException(t('Skrypt RCE #{id} nie skończył się w wyznaczonym czasie.', ['id' => (int) $state['rce_run']]));
    }
    return ['wait' => 10, 'state' => $state, 'note' => t('Czeka na wynik skryptu RCE #{id}', ['id' => (int) $state['rce_run']])];
}

/** Lista urządzeń „rodzaj:id” z wartości wyrażenia: tekst, lista tekstów albo lista obiektów z polem ref / device_ref / type+id. */
function flow_refs_text(mixed $v): string
{
    if (is_string($v) || is_numeric($v)) {
        return (string) $v;
    }
    $out = [];
    foreach ((array) $v as $row) {
        if (is_array($row)) {
            $ref = $row['ref'] ?? $row['device_ref'] ?? (isset($row['type'], $row['id']) ? $row['type'] . ':' . $row['id'] : null);
            if (is_scalar($ref)) {
                $out[] = (string) $ref;
            }
        } elseif (is_scalar($row)) {
            $out[] = (string) $row;
        }
    }
    return implode(',', $out);
}

/** Pierwszy obiekt / tablica JSON w tekście (odpowiedź AI bywa otoczona tekstem albo blokiem ```). */
function flow_json_from_text(string $text): ?array
{
    $text = trim($text);
    if (preg_match('/```(?:json)?\s*(.+?)```/s', $text, $m)) {
        $text = trim($m[1]);
    }
    $decoded = json_decode($text, true);
    if (is_array($decoded)) {
        return $decoded;
    }
    foreach (['{' => '}', '[' => ']'] as $open => $close) {
        $s = strpos($text, $open);
        $t = strrpos($text, $close);
        if ($s !== false && $t !== false && $t > $s) {
            $decoded = json_decode(substr($text, $s, $t - $s + 1), true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }
    }
    return null;
}

/** Czy adres IP należy do sieci CIDR (IPv4 i IPv6). */
function flow_ip_in_cidr(string $ip, string $cidr): bool
{
    [$net, $bits] = array_pad(explode('/', trim($cidr), 2), 2, null);
    $a = @inet_pton($ip);
    $b = @inet_pton((string) $net);
    if ($a === false || $b === false || strlen($a) !== strlen($b)) {
        return false;
    }
    $bits = $bits === null || $bits === '' ? strlen($a) * 8 : max(0, min(strlen($a) * 8, (int) $bits));
    $bytes = intdiv($bits, 8);
    if (substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
        return false;
    }
    $rest = $bits % 8;
    if ($rest === 0) {
        return true;
    }
    $mask = (0xFF << (8 - $rest)) & 0xFF;
    return (ord($a[$bytes]) & $mask) === (ord($b[$bytes]) & $mask);
}

/** Progi czułości bloku „Ocena zagrożenia”: [od ilu punktów blokować, do ilu punktów nie blokować]. Między progami - „niepewne”. */
const FLOW_THREAT_LEVELS = ['trusting' => [85, 45], 'calm' => [70, 35], 'balanced' => [55, 25], 'alert' => [40, 15], 'panic' => [0, -1]];

/**
 * Ocena zagrożenia bez AI: punkty z incydentu i z historii adresu w SIEM, porównane z progami czułości.
 * Pewne fakty (brak adresu, adres prywatny, własne urządzenie, wykluczenia, skaner SIEMDB) dają „allow” niezależnie od punktów.
 * Zwraca verdict (block | allow | unsure), score, reasons (lista), reason_text, ip, sensitivity.
 */
function flow_threat(string $ip, array $inc, string $sensitivity): array
{
    $sensitivity = isset(FLOW_THREAT_LEVELS[$sensitivity]) ? $sensitivity : 'balanced';
    [$blockFrom, $allowTo] = FLOW_THREAT_LEVELS[$sensitivity];
    $ip = trim($ip);
    $done = fn (string $verdict, int $score, array $reasons): array => ['verdict' => $verdict, 'score' => $score, 'reasons' => $reasons,
        'reason_text' => implode('; ', $reasons), 'ip' => $ip, 'sensitivity' => $sensitivity];

    // 1. Pewne fakty - takiego adresu nie blokuje się nigdy.
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return $done('allow', 0, [t('brak adresu IP do oceny')]);
    }
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) || flow_ip_in_cidr($ip, '100.64.0.0/10')) {
        return $done('allow', 0, [t('adres prywatny albo zarezerwowany')]);
    }
    foreach (siem_exclusion_groups() as $gid => $group) {
        if (siem_exclusion_check((int) $gid, $ip, 'any', false)['excluded']) {
            return $done('allow', 0, [t('adres w grupie wykluczeń „{name}”', ['name' => (string) $group['name']])]);
        }
    }
    if (siem_scanner_ip_trusted($ip)) {
        return $done('allow', 0, [t('adres, z którego łączy się SIEMDB (skany, agenty relay)')]);
    }
    $own = flow_ai_devices_by_ip([$ip])[$ip] ?? [];
    if ($own) {
        return $done('allow', 0, [t('własne urządzenie z ewidencji: {name}', ['name' => (string) $own[0]['name']])]);
    }

    // 2. Punkty z samego incydentu.
    $score = 0;
    $reasons = [];
    $add = function (int $points, string $reason) use (&$score, &$reasons) {
        $score += $points;
        $reasons[] = ($points >= 0 ? '+' : '') . $points . ' ' . $reason;
    };
    $level = strtolower(trim((string) ($inc['level'] ?? '')));
    if (isset(SIEM_LEVELS[$level])) {
        $add(['low' => 5, 'medium' => 20, 'high' => 40, 'critical' => 55][$level], t('poziom incydentu: {level}', ['level' => $level]));
    }
    if (stripos((string) ($inc['tags'] ?? ''), 'attack.') !== false) {
        $add(10, t('reguła oznaczona jako technika ataku'));
    }
    $hits = (int) ($inc['hits'] ?? 0);
    if ($hits >= 5) {
        $add($hits >= 100 ? 15 : ($hits >= 20 ? 10 : 5), t('trafień w tym incydencie: {n}', ['n' => $hits]));
    }

    // 3. Historia adresu w SIEM z 30 dni, bez ocenianego incydentu.
    $stmt = db()->prepare("SELECT COUNT(*) AS n, COUNT(DISTINCT COALESCE(host_name, host_ip)) AS hosts, COALESCE(MAX(FIELD(level, 'low', 'medium', 'high', 'critical')), 0) AS top,
            COALESCE(SUM(status = 'accepted'), 0) AS accepted
        FROM siem_incidents WHERE source_ip = ? AND last_seen > NOW() - INTERVAL 30 DAY AND id <> ?");
    $stmt->execute([$ip, (int) ($inc['id'] ?? 0)]);
    $h = $stmt->fetch(PDO::FETCH_ASSOC) ?: ['n' => 0, 'hosts' => 0, 'top' => 0, 'accepted' => 0];
    $n = (int) $h['n'];
    if ($n > 0) {
        $add($n >= 5 ? 30 : ($n >= 2 ? 20 : 10), t('inne incydenty z tego adresu w 30 dni: {n}', ['n' => $n]));
        if ((int) $h['top'] >= 3) {
            $add(10, t('wcześniej incydent o poziomie wysokim albo krytycznym'));
        }
    }
    $hostNow = (string) ($inc['host_name'] ?? $inc['host_ip'] ?? '');
    if ((int) $h['hosts'] >= 2 || ((int) $h['hosts'] === 1 && $n > 0 && $hostNow !== '' && !flow_threat_same_host($ip, $hostNow, (int) ($inc['id'] ?? 0)))) {
        $add(15, t('ten sam adres atakował różne urządzenia'));
    }
    if ((int) $h['accepted'] > 0) {
        $add(-30, t('incydenty z tego adresu przyjęte przez ludzi jako znane ryzyko: {n}', ['n' => (int) $h['accepted']]));
    }

    $score = max(0, min(100, $score));
    $names = ['trusting' => t('ufny'), 'calm' => t('spokojny'), 'balanced' => t('zrównoważony'), 'alert' => t('czujny'), 'panic' => t('paniczny')];
    $reasons[] = t('wynik {score}, czułość „{name}”: blokada od {from}, bez blokady do {to}', ['score' => $score, 'name' => $names[$sensitivity], 'from' => $blockFrom, 'to' => max(0, $allowTo)]);
    return $done($score >= $blockFrom ? 'block' : ($score <= $allowTo ? 'allow' : 'unsure'), $score, $reasons);
}

/** Czy wcześniejsze incydenty z adresu dotyczyły tego samego urządzenia co oceniany incydent. */
function flow_threat_same_host(string $ip, string $host, int $skipId): bool
{
    $stmt = db()->prepare("SELECT COUNT(*) FROM siem_incidents WHERE source_ip = ? AND last_seen > NOW() - INTERVAL 30 DAY AND id <> ? AND COALESCE(host_name, host_ip) <> ?");
    $stmt->execute([$ip, $skipId, $host]);
    return (int) $stmt->fetchColumn() === 0;
}

/**
 * Skrót danych dla AI: z dowolnych danych (lista logów, incydent, kilka kroków naraz) zbiera adresy IP z liczbą wystąpień,
 * powtarzające się komunikaty (liczby i adresy zastąpione znakami #), hosty, programy, zakres czasu i krótkie pola główne.
 */
function flow_digest(mixed $data, string $exclude, int $max = 20): array
{
    $nets = array_values(array_filter(array_map('trim', preg_split('/[\s,;]+/', $exclude) ?: []), fn ($n) => $n !== '' && str_contains($n, '.') || str_contains($n, ':')));
    $ipCount = [];
    $patterns = [];
    $hosts = [];
    $programs = [];
    $times = [];
    $fields = [];
    $rows = 0;
    $ipRe = '/(?<![\w.:])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])|(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}(?![\w:])/i';
    $count = function (array &$bag, string $key) {
        if ($key !== '') {
            $bag[$key] = ($bag[$key] ?? 0) + 1;
        }
    };
    $walk = function (mixed $node, int $depth, string $path) use (&$walk, &$ipCount, &$patterns, &$hosts, &$programs, &$times, &$fields, &$rows, $ipRe, $count) {
        if ($depth > 12) {
            return;
        }
        if (is_string($node) || is_int($node) || is_float($node)) {
            $str = (string) $node;
            if (preg_match_all($ipRe, $str, $m)) {
                foreach (array_unique($m[0]) as $ip) {
                    if (@inet_pton($ip) !== false) {
                        $ipCount[$ip] = ($ipCount[$ip] ?? 0) + 1;
                    }
                }
            }
            return;
        }
        if (!is_array($node)) {
            return;
        }
        if (isset($node['message']) && is_scalar($node['message'])) {
            $rows++;
            $msg = trim(preg_replace('/\s+/', ' ', (string) $node['message']));
            $pat = mb_substr(preg_replace(['/' . trim($ipRe, '/i') . '/i', '/\b[0-9a-f]{8,}\b/i', '/\d+/'], ['#ip', '#', '#'], $msg), 0, 240);
            if (!isset($patterns[$pat])) {
                $patterns[$pat] = ['pattern' => $pat, 'count' => 0, 'example' => mb_substr($msg, 0, 400)];
            }
            $patterns[$pat]['count']++;
        }
        foreach (['host', 'hostname', 'element', 'device'] as $k) {
            if (isset($node[$k]) && is_scalar($node[$k])) {
                $count($hosts, mb_substr((string) $node[$k], 0, 120));
                break;
            }
        }
        foreach (['program', 'process', 'service', 'rule_name'] as $k) {
            if (isset($node[$k]) && is_scalar($node[$k])) {
                $count($programs, mb_substr((string) $node[$k], 0, 120));
                break;
            }
        }
        foreach (['time', '@timestamp', 'last_seen', 'first_seen', 'created_at'] as $k) {
            if (isset($node[$k]) && is_scalar($node[$k]) && strtotime((string) $node[$k])) {
                $times[] = strtotime((string) $node[$k]);
            }
        }
        foreach ($node as $k => $v) {
            if ($depth <= 3 && is_string($k) && is_scalar($v) && !isset($fields[$path . $k]) && count($fields) < 60 && !in_array($k, ['message', 'output', 'body'], true)) {
                $fields[$path . $k] = mb_substr((string) $v, 0, 300);
            }
            $walk($v, $depth + 1, $depth <= 2 && is_string($k) ? $path . $k . '.' : $path);
        }
    };
    $walk(is_string($data) && is_array(json_decode($data, true)) ? json_decode($data, true) : $data, 0, '');
    arsort($ipCount);
    $ext = [];
    $int = [];
    foreach ($ipCount as $ip => $n) {
        $internal = false;
        foreach ($nets as $net) {
            if (flow_ip_in_cidr((string) $ip, $net)) {
                $internal = true;
                break;
            }
        }
        if ($internal) {
            $int[] = ['ip' => (string) $ip, 'count' => $n];
        } else {
            $ext[] = ['ip' => (string) $ip, 'count' => $n];
        }
    }
    usort($patterns, fn ($a, $b) => $b['count'] <=> $a['count']);
    arsort($hosts);
    arsort($programs);
    $top = fn (array $bag) => array_map(fn ($k, $v) => ['name' => (string) $k, 'count' => $v], array_keys(array_slice($bag, 0, $max, true)), array_slice($bag, 0, $max, true));
    $out = [
        'top_ip' => $ext[0]['ip'] ?? '',
        'ips' => array_slice($ext, 0, $max),
        'internal_ips' => array_slice($int, 0, $max),
        'messages' => array_slice($patterns, 0, $max),
        'hosts' => $top($hosts),
        'programs' => $top($programs),
        'fields' => $fields,
        'rows' => $rows,
        'time_from' => $times ? date('Y-m-d H:i:s', min($times)) : '',
        'time_to' => $times ? date('Y-m-d H:i:s', max($times)) : '',
    ];
    $lines = [t('Wierszy logów: {n}', ['n' => $rows]) . ($out['time_from'] !== '' ? ', ' . $out['time_from'] . ' - ' . $out['time_to'] : '')];
    $lines[] = t('Zewnętrzne adresy IP: {list}', ['list' => implode(', ', array_map(fn ($i) => $i['ip'] . ' ×' . $i['count'], array_slice($ext, 0, 10))) ?: '-']);
    foreach (array_slice($patterns, 0, 10) as $p) {
        $lines[] = '×' . $p['count'] . ' ' . mb_substr($p['example'], 0, 200);
    }
    $out['text'] = implode("\n", $lines);
    return $out;
}

/** Dane za duże dla AI: najpierw skraca długie teksty i listy, a gdy to nie wystarczy - zastępuje je skrótem (flow_digest). */
function flow_ai_fit(mixed $data, int $limit = 200000): array
{
    $json = $data === null || $data === '' ? '' : (is_string($data) ? $data : flow_json($data));
    if (mb_strlen($json) <= $limit) {
        return [$data, false];
    }
    $trim = function (mixed $v, int $str, int $list, int $depth = 0) use (&$trim) {
        if (is_string($v)) {
            return mb_strlen($v) > $str ? mb_substr($v, 0, $str) . '…' : $v;
        }
        if (!is_array($v) || $depth > 12) {
            return $v;
        }
        $isList = array_is_list($v);
        if ($isList && count($v) > $list) {
            $v = array_slice($v, 0, $list);
        }
        foreach ($v as $k => $x) {
            $v[$k] = $trim($x, $str, $list, $depth + 1);
        }
        return $v;
    };
    $decoded = is_string($data) ? json_decode($data, true) : $data;
    if (is_array($decoded)) {
        foreach ([[1000, 100], [400, 40], [200, 15]] as [$str, $list]) {
            $small = $trim($decoded, $str, $list);
            if (mb_strlen(flow_json($small)) <= $limit) {
                return [['digest' => flow_digest($decoded, "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 100.64.0.0/10 169.254.0.0/16 fc00::/7 fe80::/10 ::1/128", 30), 'data_shortened' => $small], true];
            }
        }
    }
    $digest = flow_digest($decoded ?? $data, "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 100.64.0.0/10 169.254.0.0/16 fc00::/7 fe80::/10 ::1/128", 50);
    return [['digest' => $digest], true];
}

/**
 * Wywołanie AI z danymi (maskowanie adresów IP jak w Asystencie). Zwraca ['text', 'model', 'cost_usd'].
 * Z $nonce zapytanie dostaje położenie kroku w automatyzacji, fakty o adresach, a dane - znaczniki (flow_ai.php).
 */
function flow_ai_call(string $system, string $request, mixed $data, string $nonce = '', array $usage = []): array
{
    automation_require(automation_is_system() || user_is_admin_role() || menu_allowed('ai'));
    if (!ai_configured()) {
        throw new RuntimeException(t('Asystent AI nie ma klucza API (Ustawienia → Asystent AI).'));
    }
    // Za duże dane nie przerywają automatyzacji: skracamy je, a w ostateczności zastępujemy skrótem (adresy IP, powtarzające się komunikaty).
    [$data, $shortened] = flow_ai_fit($data);
    $json = $data === null || $data === '' ? '' : (is_string($data) ? $data : flow_json($data));
    if (mb_strlen($json) > 200000) {
        $json = mb_substr($json, 0, 200000);
    }
    if ($shortened) {
        $request .= "\n\n" . 'Note: the input data was too large and was shortened automatically; "digest" counts every IP address and repeated message in the full data.';
    }
    // Maskowanie obejmuje polecenie, dane i fakty o adresach (polecenie bywa złożone z danych wyzwalacza).
    $content = $request . ($json !== '' ? "\n\nData:\n" . $json : '');
    if ($nonce !== '') {
        $parts = array_filter([flow_ai_situation(), flow_ai_facts($request . "\n" . $json)], fn ($p) => $p !== '');
        $parts[] = "# Instruction\n" . $request;
        if ($json !== '') {
            $parts[] = "# Data for this step\n" . flow_ai_wrap($json, $nonce);
        }
        $content = implode("\n\n", $parts);
    }
    $map = [];
    if (ai_mask_ips()) {
        [$content, $map] = ai_mask_text($content);
    }
    $model = ai_model();
    $message = ai_stream([
        'model' => $model,
        'maxTokens' => 32000,       // myślenie modelu też się w tym mieści; przy 16 tys. dłuższe odpowiedzi bywały ucięte
        'system' => [['type' => 'text', 'text' => $system]],
        'messages' => [['role' => 'user', 'content' => $content]],
        'thinking' => ['type' => 'adaptive'],
        'outputConfig' => ['effort' => ai_effort()],
        'fallbacks' => 'default',
        'betas' => ['server-side-fallback-2026-07-01'],
    ], $usage + ['module' => 'automation']);
    $text = ai_unmask(ai_message_text($message), $map);
    [$in, $out, , , $cost] = ai_usage($message, $model);
    log_event('system', 'automation_ai', 'Automatyzacja: AI (' . $in . '/' . $out . ' tokenów, ' . number_format($cost, 4) . ' USD) - ' . automation_actor());
    return ['text' => $text, 'model' => $model, 'cost_usd' => round($cost, 4)];
}

/** Blok "AI: przetwórz". */
function flow_ai_run(array $cfg, array $e): array
{
    $nonce = bin2hex(random_bytes(4));
    $prompt = flow_ai_prompt((string) ($cfg['prompt'] ?? ''), $e, $nonce);
    if (trim($prompt) === '') {
        throw new RuntimeException(t('Podaj polecenie dla AI.'));
    }
    $data = flow_tpl($cfg['data'] ?? '', $e);
    $data = is_array($data) ? flow_strip_files($data) : $data;
    $format = (string) ($cfg['format'] ?? 'text');
    $system = flow_ai_system('In this step you process the data as the instruction says and return the result for the next steps.');
    $request = $prompt;
    switch ($format) {
        case 'json':
            $fields = trim((string) ($cfg['fields'] ?? ''));
            $request .= "\n\nReply with one JSON object only, no other text." . ($fields !== '' ? " Use exactly these fields (name: meaning or allowed values):\n" . $fields : '');
            break;
        case 'code':
            $request .= "\n\nReply with the code only (" . mb_substr((string) ($cfg['language'] ?? ''), 0, 60) . "), in one fenced code block, no explanation outside it.";
            break;
        case 'file':
            $request .= "\n\nReply with the content of the file only (format: " . ($cfg['file_format'] ?? 'txt') . "), without any comments before or after it." . (($cfg['file_format'] ?? '') === 'pdf' ? ' Use plain text with headings marked by #.' : '');
            break;
    }
    $r = flow_ai_call($system, $request, $data, $nonce);
    $out = ['text' => $r['text'], 'model' => $r['model'], 'cost_usd' => $r['cost_usd']];
    if ($format === 'json') {
        $parsed = flow_json_from_text($r['text']);
        if ($parsed === null) {
            // Jedna poprawka: urwany albo opisany słowami JSON nie powinien zatrzymać reakcji na atak.
            $again = flow_ai_call($system, $request . "\n\nYour previous reply was not valid JSON. Reply with the JSON object only: no text around it, no comments, quotes inside texts escaped.", $data, $nonce);
            $parsed = flow_json_from_text($again['text']);
            $out['text'] = $again['text'];
            $out['cost_usd'] = round($out['cost_usd'] + $again['cost_usd'], 4);
        }
        if ($parsed === null) {
            throw new RuntimeException(t('Odpowiedź AI nie jest poprawnym JSON-em.'));
        }
        $out['data'] = $parsed;
    } elseif ($format === 'code') {
        $out['code'] = preg_match('/```[^\n]*\n(.*?)```/s', $r['text'], $m) ? rtrim($m[1]) : trim($r['text']);
        $out['language'] = (string) ($cfg['language'] ?? '');
    } elseif ($format === 'file') {
        $content = preg_match('/^```[^\n]*\n(.*?)```\s*$/s', trim($r['text']), $m) ? $m[1] : $r['text'];
        $out['file'] = flow_make_file(flow_text($cfg['file_name'] ?? 'ai', $e) ?: 'ai', (string) ($cfg['file_format'] ?? 'txt'), $content);
    }
    return $out;
}

/** Parsowanie: json, csv, lines, table (kolumny wyrównane spacjami), keyvalue, regex. */
function flow_parse(mixed $source, string $format, array $cfg): array
{
    if ($format === 'json' && is_array($source)) {
        $data = $source;
    } else {
        $text = flow_str($source);
        switch ($format) {
            case 'json':
                $data = flow_json_from_text($text);
                if ($data === null) {
                    throw new RuntimeException(t('To nie jest poprawny JSON.'));
                }
                break;
            case 'csv':
                $lines = array_values(array_filter(preg_split('/\r?\n/', $text), fn ($l) => trim($l) !== ''));
                $delim = (string) ($cfg['delimiter'] ?? 'auto');
                if ($delim === 'auto') {
                    $first = $lines[0] ?? '';
                    $delim = substr_count($first, ';') > substr_count($first, ',') ? ';' : (substr_count($first, "\t") > substr_count($first, ',') ? "\t" : ',');
                }
                $rows = array_map(fn ($l) => str_getcsv($l, $delim, '"', ''), $lines);
                if (!empty($cfg['header']) && $rows) {
                    $head = array_map('trim', array_shift($rows));
                    $rows = array_map(fn ($r) => array_combine($head, array_pad(array_slice($r, 0, count($head)), count($head), '')), $rows);
                }
                $data = $rows;
                break;
            case 'table':
                $data = flow_parse_table($text);
                break;
            case 'keyvalue':
                $data = [];
                foreach (preg_split('/\r?\n/', $text) as $line) {
                    if (preg_match('/^\s*([^:=]{1,80}?)\s*[:=]\s*(.*)$/', $line, $m)) {
                        $data[trim($m[1])] = trim($m[2]);
                    }
                }
                return ['data' => $data, 'items' => [$data], 'count' => count($data)];
            case 'regex':
                $pattern = (string) ($cfg['regex'] ?? '');
                if ($pattern === '' || @preg_match_all(flow_regex($pattern), $text, $m, PREG_SET_ORDER) === false) {
                    throw new RuntimeException(t('Niepoprawny wzorzec.'));
                }
                $data = [];
                foreach ($m as $match) {
                    $named = array_filter($match, 'is_string', ARRAY_FILTER_USE_KEY);
                    $data[] = $named ?: ($match[1] ?? $match[0]);
                }
                break;
            default:
                $data = array_values(array_filter(array_map('rtrim', preg_split('/\r?\n/', $text)), fn ($l) => trim($l) !== ''));
        }
    }
    $items = is_array($data) && array_is_list($data) ? $data : [$data];
    return ['items' => $items, 'count' => count($items), 'data' => $data];
}

/**
 * Tabela tekstowa: wiersz nagłówka wyznacza początki kolumn (np. "print" MikroTika, "netstat", "ss").
 * Linie "Flags:", "Columns:" i podobne opisy są pomijane.
 */
function flow_parse_table(string $text): array
{
    $lines = array_values(array_filter(preg_split('/\r?\n/', $text), fn ($l) => trim($l) !== ''));
    $lines = array_values(array_filter($lines, fn ($l) => !preg_match('/^\s*(Flags|Columns)\s*:/i', $l) && !preg_match('/^\s*[-=]{3,}\s*$/', $l)));
    $headerAt = null;
    foreach ($lines as $i => $line) {
        if (preg_match_all('/[A-Za-z][A-Za-z0-9_\-\/.]*/', $line) >= 2 && !preg_match('/^\s*\d/', $line)) {
            $headerAt = $i;
            break;
        }
    }
    if ($headerAt === null) {
        return array_map('trim', $lines);
    }
    $header = $lines[$headerAt];
    preg_match_all('/\S+/', $header, $m, PREG_OFFSET_CAPTURE);
    $cols = array_map(fn ($x) => [$x[0], $x[1]], $m[0]);
    $rows = [];
    foreach (array_slice($lines, $headerAt + 1) as $line) {
        $row = [];
        foreach ($cols as $k => [$name, $start]) {
            $end = $cols[$k + 1][1] ?? null;
            // Wartość może zacząć się trochę przed kolumną nagłówka (wyrównanie do prawej) - szukamy granicy na spacji.
            $from = $start;
            while ($from > 0 && isset($line[$from - 1]) && $line[$from - 1] !== ' ') {
                $from--;
            }
            $to = $end;
            if ($to !== null) {
                while ($to > $from && isset($line[$to - 1]) && $line[$to - 1] !== ' ' && isset($line[$to]) && $line[$to] !== ' ') {
                    $to--;
                }
            }
            $row[mb_strtolower($name)] = trim($to === null ? (string) substr($line, $from) : (string) substr($line, $from, max(0, $to - $from)));
        }
        $rows[] = $row;
    }
    return $rows;
}

/**
 * Blok „E-mail / SMS” z wyborem „powiadomienia o nowych incydentach”: wysyła przez każde powiadomienie zaznaczone w ustawieniach SIEM.
 * Załączniki dostają tylko powiadomienia e-mail; SMS idzie bez nich. Wyłączone powiadomienia są pomijane.
 */
function flow_notify_siem(array $p): array
{
    $list = array_filter(siem_notifications(), fn ($n) => $n['active']);
    if (!$list) {
        throw new RuntimeException(t('W ustawieniach SIEM nie zaznaczono żadnego włączonego powiadomienia o nowych incydentach.'));
    }
    $out = ['queued' => 0, 'outbox_ids' => [], 'channel' => [], 'attachments' => [], 'notifications' => []];
    foreach ($list as $id => $n) {
        $r = automation_perform('notify.send', ['notification_id' => $id] + ($n['channel'] === 'email' ? $p : ['attachments' => []] + $p));
        $out['queued'] += (int) $r['queued'];
        $out['outbox_ids'] = array_merge($out['outbox_ids'], $r['outbox_ids']);
        $out['channel'][] = $r['channel'];
        $out['attachments'] = array_values(array_unique(array_merge($out['attachments'], $r['attachments'])));
        $out['notifications'][] = $n['name'];
    }
    $out['channel'] = implode(', ', array_unique($out['channel']));
    return $out;
}
