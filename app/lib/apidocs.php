<?php

/**
 * Dokumentacja API: jeden opis operacji (apidocs_operations), z którego powstają
 *  - strona "Dokumentacja API" (lista operacji z przykładami w kilku językach i formularzem "Wypróbuj"),
 *  - specyfikacja OpenAPI 3 do pobrania (Swagger UI, Postman, generatory klientów),
 *  - wyniki wyszukiwarki.
 * Sama obsługa żądań jest w api.php / probe.php - przy dodawaniu ścieżki dopisz ją także tutaj.
 */

function apidocs_groups(): array
{
    return [
        'basics' => [t('Podstawy'), t('Sprawdzenie tokenu i opis danych. Od tego warto zacząć integrację.')],
        'entities' => [t('Elementy ewidencji'), t('Odczyt i zapis wszystkich list z panelu (urządzenia, serwery, maszyny, sieci, osoby…). Te same typy i pola co w formularzach – wybierz typ, żeby zobaczyć jego pola i przykłady.')],
        'versions' => [t('Wersje i oprogramowanie'), t('Pytania przekrojowe: które urządzenia mają dany system, firmware albo program w danej wersji i kto za nie odpowiada.')],
        'scans' => [t('Skany i agenty'), t('Przyjmowanie wyników skanów hostów – to, co wysyła agent.')],
        'probe' => [t('Sonda'), t('Protokół między sondą a portalem. Używa go program sondy (app/cli/probe.php); opis przydaje się przy diagnozie albo pisaniu własnej sondy.')],
    ];
}

function apidocs_errors(array $extra = []): array
{
    return $extra + [
        401 => t('unauthorized – brak tokenu albo token nieprawidłowy, odwołany lub po terminie'),
        403 => t('forbidden – token nie ma wymaganego zakresu'),
    ];
}

function apidocs_operations(): array
{
    $device = ['type' => 'network_devices', 'id' => 39, 'name' => 'sw-biuro-01', 'vendor' => 'Cisco', 'model' => 'WS-C2960X-24TS-L', 'serial_number' => 'FOC1234X0AB', 'hardware_version' => 'V05',
        'os_name' => 'Cisco IOS', 'os_version' => '15.2(7)E9', 'os_source' => 'skan', 'firmware_version' => '15.2(7r)E2',
        'maintainer' => ['id' => 4, 'name' => 'Jan Kowalski', 'email' => 'jan.kowalski@example.com', 'phone' => '+48 600 100 200'],
        'cve' => ['status' => 'alert', 'alerts' => 3, 'warnings' => 1, 'reviewed' => 0, 'end_of_support' => null], 'projects' => ['ERP Produkcja'], 'systems' => ['ERP Produkcja'], 'last_scan_at' => '2026-12-01 10:15:00'];
    $paging = [
        ['name' => 'limit', 'in' => 'query', 'type' => 'integer', 'required' => false, 'description' => t('Ile pozycji zwrócić (domyślnie 100, najwyżej 1000).')],
        ['name' => 'offset', 'in' => 'query', 'type' => 'integer', 'required' => false, 'description' => t('Od której pozycji zacząć (stronicowanie).')],
    ];

    return [
        [
            'id' => 'ping', 'group' => 'basics', 'method' => 'GET', 'path' => '/ping', 'scope' => t('dowolny'),
            'summary' => t('Sprawdź token'),
            'description' => t('Zwraca nazwę tokenu, jego zakresy i termin ważności. Dobre pierwsze żądanie: potwierdza adres portalu i token.'),
            'params' => [],
            'response' => ['ok' => true, 'name' => t('Zespół NOC – synchronizacja'), 'source' => 'noc', 'scopes' => ['read', 'write'], 'expires_at' => null, 'time' => '2026-12-01T12:00:00+01:00'],
            'errors' => [401 => apidocs_errors()[401]],
        ],
        [
            'id' => 'types', 'group' => 'basics', 'method' => 'GET', 'path' => '/types', 'scope' => 'read',
            'summary' => t('Typy elementów i ich pola'),
            'description' => t('Lista typów dostępnych pod /{typ} z polami: nazwa, etykieta z panelu, rodzaj pola, czy wymagane, dozwolone wartości albo typ, na który pole wskazuje.'),
            'params' => [],
            'response' => ['ok' => true, 'types' => [['type' => 'network_devices', 'title' => t('Urządzenia sieciowe'), 'fields' => [
                ['name' => 'name', 'label' => t('Nazwa'), 'type' => 'text', 'required' => true],
                ['name' => 'type', 'label' => t('Typ'), 'type' => 'select_static', 'required' => false, 'options' => ['switch', 'router', 'firewall']],
                ['name' => 'rack_id', 'label' => t('Szafa'), 'type' => 'select', 'required' => false, 'references' => 'racks'],
            ]]]],
            'errors' => apidocs_errors(),
        ],
        [
            'id' => 'openapi', 'group' => 'basics', 'method' => 'GET', 'path' => '/openapi.json', 'scope' => t('dowolny'),
            'summary' => t('Specyfikacja OpenAPI 3'),
            'description' => t('Pełny opis API w formacie OpenAPI 3 – do wczytania w Swagger UI, Postmanie albo generatorze klienta. Zawiera wszystkie typy elementów z polami.'),
            'params' => [],
            'response' => ['openapi' => '3.0.3', 'info' => ['title' => 'SIEMDB API', 'version' => '1'], 'paths' => ['/ping' => ['get' => ['summary' => t('Sprawdź token')]]]],
            'errors' => [401 => apidocs_errors()[401]],
        ],

        [
            'id' => 'list', 'group' => 'entities', 'method' => 'GET', 'path' => '/{typ}', 'scope' => 'read', 'generic' => true,
            'summary' => t('Lista elementów'),
            'description' => t('Elementy wybranego typu, posortowane po id. Filtry można łączyć. Synchronizacja przyrostowa: zapamiętaj czas ostatniego pobrania i podawaj go w updated_since.'),
            'params' => array_merge([
                ['name' => 'typ', 'in' => 'path', 'type' => 'string', 'required' => true, 'description' => t('Nazwa typu, np. network_devices (pełna lista: GET /types).')],
                ['name' => '{pole}', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Dowolne pole typu: zwraca elementy, w których pole ma dokładnie tę wartość, np. vendor=Cisco.')],
                ['name' => 'q', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Szuka fragmentu tekstu we wszystkich polach tekstowych.')],
                ['name' => 'updated_since', 'in' => 'query', 'type' => 'date-time', 'required' => false, 'description' => t('Tylko elementy zmienione od tej chwili (2026-12-01 albo 2026-12-01T10:30:00+01:00). Zmianą jest też każdy skan urządzenia.')],
                ['name' => 'external_id', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Element o tym identyfikatorze zewnętrznym.')],
                ['name' => 'source', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Zawęża external_id do jednego źródła (etykieta tokenu, który go zapisał).')],
            ], $paging),
            'example' => ['query' => ['q' => 'biuro', 'limit' => '50']],
            'errors' => apidocs_errors([400 => t('bad_parameter – np. data w updated_since nie daje się odczytać'), 404 => t('not_found – nie ma takiego typu')]),
        ],
        [
            'id' => 'get', 'group' => 'entities', 'method' => 'GET', 'path' => '/{typ}/{id}', 'scope' => 'read', 'generic' => true,
            'summary' => t('Jeden element'),
            'description' => t('Element o podanym id ze wszystkimi polami, znacznikiem ostatniej zmiany i identyfikatorami zewnętrznymi.'),
            'params' => [
                ['name' => 'typ', 'in' => 'path', 'type' => 'string', 'required' => true, 'description' => t('Nazwa typu.')],
                ['name' => 'id', 'in' => 'path', 'type' => 'integer', 'required' => true, 'description' => t('Identyfikator elementu w SIEMDB.')],
            ],
            'errors' => apidocs_errors([404 => t('not_found – nie ma takiego elementu')]),
        ],
        [
            'id' => 'create', 'group' => 'entities', 'method' => 'POST', 'path' => '/{typ}', 'scope' => 'write', 'generic' => true, 'writes' => true,
            'summary' => t('Dodaj albo zaktualizuj element'),
            'description' => t('Tworzy element. Żeby kolejne synchronizacje nie tworzyły duplikatów, podaj external_id (Twój identyfikator elementu) – następny POST z tym samym external_id zaktualizuje ten sam element. Pole match wskazuje pola, po których szukać elementu, który już jest w ewidencji (np. utworzonego przez skan). Odpowiedź: 201 gdy utworzono, 200 gdy zaktualizowano.'),
            'params' => [
                ['name' => 'typ', 'in' => 'path', 'type' => 'string', 'required' => true, 'description' => t('Nazwa typu.')],
                ['name' => 'external_id', 'in' => 'body', 'type' => 'string', 'required' => false, 'description' => t('Identyfikator elementu w Twoim systemie. Zapisywany razem ze źródłem tokenu, więc różne zespoły mogą używać tych samych numerów.')],
                ['name' => 'match', 'in' => 'body', 'type' => 'array', 'required' => false, 'description' => t('Pola, po których dopasować istniejący element, np. ["name"] albo ["management_ip"]. Gdy pasuje więcej niż jeden – błąd 409.')],
                ['name' => t('{pola typu}'), 'in' => 'body', 'type' => 'object', 'required' => true, 'description' => t('Pola elementu. Przy tworzeniu wymagane są pola oznaczone jako wymagane; przy aktualizacji wystarczą zmieniane.')],
            ],
            'errors' => apidocs_errors([400 => t('bad_json – treść nie jest obiektem JSON'), 409 => t('ambiguous_match – do pól z match pasuje kilka elementów'), 422 => t('validation_failed – błędne pola (opis każdego w "fields") albo not_saved – baza odrzuciła zapis')]),
        ],
        [
            'id' => 'update', 'group' => 'entities', 'method' => 'PATCH', 'path' => '/{typ}/{id}', 'scope' => 'write', 'generic' => true, 'writes' => true,
            'summary' => t('Zmień pola elementu'),
            'description' => t('Zmienia tylko podane pola (PUT działa tak samo). Pusta wartość albo null czyści pole. Z external_id przypisuje elementowi Twój identyfikator. Pola uzupełniane przez skany zostaną nadpisane przy następnym skanie urządzenia.'),
            'params' => [
                ['name' => 'typ', 'in' => 'path', 'type' => 'string', 'required' => true, 'description' => t('Nazwa typu.')],
                ['name' => 'id', 'in' => 'path', 'type' => 'integer', 'required' => true, 'description' => t('Identyfikator elementu w SIEMDB.')],
                ['name' => t('{pola typu}'), 'in' => 'body', 'type' => 'object', 'required' => true, 'description' => t('Zmieniane pola.')],
            ],
            'errors' => apidocs_errors([404 => t('not_found – nie ma takiego elementu'), 405 => t('method_not_allowed – DELETE: usuwanie odbywa się tylko w panelu'), 422 => 'validation_failed / not_saved']),
        ],

        [
            'id' => 'devices', 'group' => 'versions', 'method' => 'GET', 'path' => '/devices', 'scope' => 'read',
            'summary' => t('Urządzenia z systemem, firmware i osobą odpowiedzialną'),
            'description' => t('Jedna lista dla urządzeń sieciowych, serwerów, wirtualizatorów i maszyn VM: producent, model, wersja sprzętu, system, wersja, firmware, osoba odpowiedzialna z kontaktem oraz status podatności (cve.status: alert, warning, ok, pending – baza jeszcze nie pobrana, none – nie ma czego sprawdzić; cve.end_of_support – system po końcu wsparcia producenta albo do pół roku przed nim: state ended / soon, system, date, extended_support_until). Filtry szukają fragmentu tekstu (bez rozróżniania wielkości liter).'),
            'params' => array_merge([
                ['name' => 'type', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('network_devices, physical_servers, hypervisors albo virtual_machines.')],
                ['name' => 'vendor', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Producent, np. cisco.')],
                ['name' => 'model', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => 'Model.'],
                ['name' => 'os_name', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => 'System, np. RouterOS.'],
                ['name' => 'os_version', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Wersja systemu, np. 15.2.')],
                ['name' => 'firmware_version', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => 'Firmware (BIOS / bootloader).'],
                ['name' => 'hardware_version', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Wersja sprzętu.')],
                ['name' => 'maintainer_contact_id', 'in' => 'query', 'type' => 'integer', 'required' => false, 'description' => t('Urządzenia jednej osoby odpowiedzialnej (id z /contacts).')],
            ], $paging),
            'example' => ['query' => ['vendor' => 'cisco', 'os_version' => '15.2']],
            'response' => ['ok' => true, 'total' => 1, 'limit' => 1000, 'offset' => 0, 'items' => [$device]],
            'errors' => apidocs_errors(),
        ],
        [
            'id' => 'software', 'group' => 'versions', 'method' => 'GET', 'path' => '/software', 'scope' => 'read',
            'summary' => t('Wykryte oprogramowanie z wersjami'),
            'description' => t('Programy wykryte przez skany (pakiety, programy, firmware) – jeden wiersz na program na urządzeniu, razem z urządzeniem i osobą odpowiedzialną. Typowe użycie: komunikat o podatności → kto ma tę wersję.'),
            'params' => array_merge([
                ['name' => 'product', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Fragment nazwy produktu, np. openssl, apache, php.')],
                ['name' => 'version', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Fragment wersji, np. 3.0. albo 2.4.5')],
                ['name' => 'category', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Kategoria, np. Baza danych, Serwer WWW, Firmware.')],
                ['name' => 'entity_type', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Tylko jeden rodzaj urządzeń (jak w /devices).')],
            ], $paging),
            'example' => ['query' => ['product' => 'openssl', 'version' => '3.0.']],
            'response' => ['ok' => true, 'total' => 1, 'limit' => 500, 'offset' => 0, 'items' => [[
                'product' => 'OpenSSL', 'version' => '3.0.11', 'category' => t('Biblioteka systemowa'), 'detail' => t('pakiet openssl 3.0.11-1~deb12u2'), 'source' => 'pakiet', 'running' => null,
                'first_seen_at' => '2026-11-02 03:00:11', 'last_seen_at' => '2026-12-01 10:15:02', 'device' => ['type' => 'virtual_machines', 'id' => 17, 'name' => 'web01', 'os_name' => 'Debian GNU/Linux', 'os_version' => '12.5', 'maintainer' => $device['maintainer']],
            ]]],
            'errors' => apidocs_errors(),
        ],
        [
            'id' => 'vulnerabilities', 'group' => 'versions', 'method' => 'GET', 'path' => '/vulnerabilities', 'scope' => 'read',
            'summary' => t('Podatności (CVE) urządzeń'),
            'description' => t('Znane podatności dopasowane do wersji systemów i oprogramowania w ewidencji (baza NVD) oraz do pakietów hostów z Debianem, Ubuntu, RHEL, CentOS, AlmaLinux i Rocky Linux (bazy poprawek dystrybucji): jeden wiersz na podatność w składniku urządzenia, z ważnością, znacznikiem aktywnego wykorzystywania, zalecaną aktualizacją i osobą odpowiedzialną. Pole source mówi, skąd pochodzi dopasowanie (nvd, debian, ubuntu, rhel – także CentOS i Rocky Linux, alma); dla pakietów pole packages podaje nazwę pakietu, wersję zainstalowaną i wersję z poprawką, advisory – numer biuletynu Red Hata albo AlmaLinux, a paid_support_only = true oznacza poprawkę dostępną tylko w płatnym wsparciu ELS (CentOS jej nie dostaje). Podatności rozpatrzone przez człowieka (nie dotyczy / zabezpieczone / zaakceptowane) są pomijane, chyba że podasz include_reviewed=1. Pole certain = false oznacza dopasowanie „do weryfikacji” (powód w polu note).'),
            'params' => array_merge([
                ['name' => 'status', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('alert (potwierdzone, ważność wysoka / krytyczna albo aktywnie wykorzystywane) albo warning.')],
                ['name' => 'severity', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('CRITICAL, HIGH, MEDIUM albo LOW.')],
                ['name' => 'cve_id', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Jedna podatność, np. CVE-2025-41244 – które urządzenia jej podlegają.')],
                ['name' => 'type', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Tylko jeden rodzaj urządzeń (jak w /devices).')],
                ['name' => 'include_reviewed', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('1 = także podatności rozpatrzone przez człowieka.')],
            ], $paging),
            'example' => ['query' => ['status' => 'alert']],
            'response' => ['ok' => true, 'total' => 1, 'limit' => 500, 'offset' => 0, 'items' => [[
                'cve_id' => 'CVE-2025-41244', 'status' => 'alert', 'severity' => 'HIGH', 'score' => 7.8, 'actively_exploited' => true, 'certain' => true, 'note' => null,
                'component' => 'VMware Tools 12.5.0', 'fix' => t('aktualizacja do wersji 12.5.4 lub nowszej'), 'reviewed' => null,
                'device' => ['type' => 'virtual_machines', 'id' => 17, 'name' => 'web01', 'maintainer' => $device['maintainer']],
                'description' => 'VMware Aria Operations and VMware Tools contain a local privilege escalation vulnerability…', 'published' => '2025-09-29', 'url' => 'https://nvd.nist.gov/vuln/detail/CVE-2025-41244',
            ]]],
            'errors' => apidocs_errors(),
        ],
        [
            'id' => 'version-changes', 'group' => 'versions', 'method' => 'GET', 'path' => '/version-changes', 'scope' => 'read',
            'summary' => t('Zmiany wersji'),
            'description' => t('Co i kiedy się zmieniło między skanami: aktualizacja (old → new), nowy program (old = null), usunięty program (new = null). Zmiana systemu ma product = "System operacyjny".'),
            'params' => array_merge([['name' => 'since', 'in' => 'query', 'type' => 'date-time', 'required' => false, 'description' => t('Tylko zmiany od tej chwili.')]], $paging),
            'example' => ['query' => ['since' => date('Y-m-d', time() - 7 * 86400)]],
            'response' => ['ok' => true, 'limit' => 500, 'offset' => 0, 'items' => [['changed_at' => '2026-11-28 03:00:14', 'entity_type' => 'network_devices', 'entity_id' => 39, 'entity_name' => 'sw-biuro-01', 'product' => t('System operacyjny'), 'old_version' => 'Cisco IOS 15.2(4)E10', 'new_version' => 'Cisco IOS 15.2(7)E9']]],
            'errors' => apidocs_errors([400 => t('bad_parameter – data w since nie daje się odczytać')]),
        ],

        [
            'id' => 'scans-host', 'group' => 'scans', 'method' => 'POST', 'path' => '/scans/host', 'scope' => 'ingest', 'writes' => true,
            'summary' => t('Wyślij wynik skanu hosta'),
            'description' => t('Przyjmuje raport w formacie agenta (XML z sysmon-agent.sh albo JSON o tych samych polach) i zapisuje go tak jak raport agenta: host, system, pakiety, usługi, interfejsy, porty. Host rozpoznawany jest po agent_uid, potem po nazwie i adresie.'),
            'params' => [
                ['name' => 'hostname', 'in' => 'body', 'type' => 'string', 'required' => true, 'description' => t('Nazwa hosta.')],
                ['name' => 'agent_uid', 'in' => 'body', 'type' => 'string', 'required' => false, 'description' => t('Stały identyfikator hosta – dzięki niemu kolejne raporty trafiają w ten sam wpis.')],
                ['name' => 'primary_ip', 'in' => 'body', 'type' => 'string', 'required' => false, 'description' => t('Główny adres IP.')],
                ['name' => 'os', 'in' => 'body', 'type' => 'object', 'required' => false, 'description' => '{"name": "...", "version": "..."}'],
                ['name' => 'packages', 'in' => 'body', 'type' => 'array', 'required' => false, 'description' => t('Pakiety jako "nazwa wersja" – z nich powstaje lista oprogramowania z wersjami.')],
                ['name' => 'services', 'in' => 'body', 'type' => 'array', 'required' => false, 'description' => t('Działające usługi.')],
            ],
            'body' => ['hostname' => 'web01', 'agent_uid' => '4f2c9d1e-web01', 'primary_ip' => '10.10.20.11', 'host_role' => 'linux', 'os' => ['name' => 'Debian GNU/Linux', 'version' => '12.5'],
                'kernel' => 'Linux web01 6.1.0-18-amd64 #1 SMP x86_64', 'packages' => ['apache2 2.4.57-2', 'openssl 3.0.11-1~deb12u2'], 'services' => ['apache2.service']],
            'response' => ['ok' => true, 'agent_id' => 12, 'vm_id' => 17, 'physical_server_id' => null, 'hypervisor_id' => null, 'ports' => 0, 'hostname' => 'web01'],
            'errors' => apidocs_errors([400 => t('bad_payload – raport nie jest poprawnym XML / JSON albo nie ma hostname'), 403 => t('forbidden – brak zakresu ingest; agent_blocked – host usunięty w panelu jest zablokowany')]),
        ],
        [
            'id' => 'agent', 'group' => 'scans', 'method' => 'POST', 'path' => '/agent.php', 'scope' => 'ingest', 'writes' => true, 'absolute' => true,
            'summary' => t('Adres, na który wysyła agent'),
            'description' => t('Ten sam import co /scans/host, pod adresem używanym przez agentów (poza /api.php/v1): sysmon-agent.sh wysyła raport XML, sysmon-agent.ps1 (Windows) – JSON. Token idzie w nagłówku Authorization; starsze wersje agenta dla Linuksa mają go w atrybucie token raportu – oba sposoby są przyjmowane. Agenta można stąd pobrać: GET /agent.php?download (sh) albo ?download=windows (PowerShell).'),
            'params' => [],
            'body_raw' => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<sysmon_scan token=\"\" agent_uid=\"4f2c9d1e-web01\">\n  <host role=\"linux\"><hostname>web01</hostname><primary_ip>10.10.20.11</primary_ip></host>\n  <os><name>Debian GNU/Linux</name><version>12.5</version></os>\n  <packages><package>apache2 2.4.57-2</package></packages>\n</sysmon_scan>",
            'content_type' => 'application/xml',
            'response' => ['ok' => true, 'agent_id' => 12, 'vm_id' => 17, 'hostname' => 'web01'],
            'errors' => apidocs_errors([400 => t('raport nie daje się odczytać'), 403 => t('forbidden albo agent_blocked')]),
        ],

        [
            'id' => 'relay-ingest', 'group' => 'relay', 'method' => 'POST', 'path' => '/relay/ingest', 'scope' => t('dowolny'), 'writes' => true,
            'summary' => t('Paczka wyników od agenta relay'),
            'description' => t('Wewnętrzny adres agentów relay: działa tylko przez ich tunel SSH, bezpośrednie wywołanie dostaje 403 tunnel_only. Nagłówek X-Sysmon-Agent podaje ID agenta, a Authorization: Bearer ma token HMAC-SHA256(klucz agenta, "ID|RRRRMMDDGG" w UTC), ważny bieżącą i poprzednią godzinę.'),
            'params' => [
                ['name' => 'records', 'in' => 'body', 'type' => 'array', 'required' => true, 'description' => t('Lista rekordów: origin, path, target, status, message, warnings, log, collected, duration_ms.')],
            ],
            'response' => ['status' => 'ok', 'accepted' => 2, 'rejected' => 0, 'errors' => [], 'time' => '2026-12-04T11:00:00+01:00'],
            'errors' => apidocs_errors(),
        ],
        [
            'id' => 'probe-jobs', 'group' => 'probe', 'method' => 'GET', 'path' => '/probe/jobs', 'scope' => 'probe',
            'summary' => t('Zlecenia dla sondy'),
            'description' => t('Urządzenia przypisane do tej sondy, na które przyszła pora: zlecone z panelu („Aktualizuj”) albo jeszcze nieskanowane w bieżącym oknie harmonogramu. Wydane zlecenie jest oznaczane jako „w toku”. Odpowiedź zawiera hasło urządzenia, chyba że jest ono trzymane tylko na sondzie. Samo odpytanie odświeża stan „połączona”.'),
            'params' => [
                ['name' => 'version', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Wersja programu sondy (pokazywana w panelu).')],
                ['name' => 'hostname', 'in' => 'query', 'type' => 'string', 'required' => false, 'description' => t('Nazwa maszyny sondy.')],
            ],
            'example' => ['query' => ['version' => '1.0', 'hostname' => 'sonda-krakow']],
            'response' => ['ok' => true, 'probe' => ['id' => 2, 'name' => t('Biuro Kraków')], 'poll_seconds' => 30, 'interval_seconds' => 900, 'jobs' => [[
                'reason' => 'queued', 'secret_on_probe' => false, 'secret' => '(' . t('hasło urządzenia') . ')',
                'target' => ['id' => 40, 'name' => 'LAB-CCR', 'device_type' => 'mikrotik', 'connection_type' => 'ssh', 'host' => '10.1.0.1', 'port' => 22, 'username' => 'skaner', 'discover_enabled' => 1],
            ]]],
            'errors' => apidocs_errors([403 => t('forbidden – token bez zakresu probe; no_probe – token nie należy do żadnej sondy')]),
        ],
        [
            'id' => 'probe-results', 'group' => 'probe', 'method' => 'POST', 'path' => '/probe/results', 'scope' => 'probe', 'writes' => true,
            'summary' => t('Wynik skanu z sondy'),
            'description' => t('Dane zebrane przez sondę. Portal zapisuje je tymi samymi funkcjami co przy własnym skanie i zamyka przebieg (stan urządzenia, log, historia dostępności). Gdy urządzenie służy do skanu otoczenia, odpowiedź zawiera plan drugiego kroku: kogo pingować i gdzie sprawdzić porty. Treść może być spakowana (nagłówek X-Sysmon-Encoding: gzip).'),
            'params' => [
                ['name' => 'target_id', 'in' => 'body', 'type' => 'integer', 'required' => true, 'description' => t('Urządzenie ze zlecenia (musi należeć do tej sondy).')],
                ['name' => 'status', 'in' => 'body', 'type' => 'string', 'required' => true, 'description' => t('ok, warning albo error.')],
                ['name' => 'message', 'in' => 'body', 'type' => 'string', 'required' => false, 'description' => t('Opis błędu, gdy status = error.')],
                ['name' => 'collected', 'in' => 'body', 'type' => 'array', 'required' => false, 'description' => t('Zebrane dane: {"kind": "host", "payload": {...}} albo {"kind": "network_device", "dev": {...}}.')],
                ['name' => 'log', 'in' => 'body', 'type' => 'array', 'required' => false, 'description' => t('Linie logu skanu (trafiają do „Log” przy urządzeniu).')],
                ['name' => 'warnings', 'in' => 'body', 'type' => 'array', 'required' => false, 'description' => t('Uwagi do wyniku.')],
                ['name' => 'duration_ms', 'in' => 'body', 'type' => 'integer', 'required' => false, 'description' => t('Czas skanu w milisekundach.')],
            ],
            'body' => ['target_id' => 40, 'status' => 'error', 'message' => t('Brak połączenia z ssh: Connection timed out'), 'log' => [t('Start (sonda sonda-krakow): mikrotik / ssh → 10.1.0.1:22'), t('BŁĄD: Brak połączenia z ssh')], 'collected' => [], 'duration_ms' => 12100],
            'response' => ['ok' => true, 'status' => 'error', 'message' => t('Brak połączenia z ssh: Connection timed out'), 'run_id' => 512, 'discovery' => null],
            'errors' => apidocs_errors([404 => t('not_found – urządzenie nie jest przypisane do tej sondy')]),
        ],
        [
            'id' => 'probe-discovery', 'group' => 'probe', 'method' => 'POST', 'path' => '/probe/discovery', 'scope' => 'probe', 'writes' => true,
            'summary' => t('Skan otoczenia z sondy (krok drugi)'),
            'description' => t('Wyniki pingów wykonanych z urządzenia i portów sprawdzonych przez sondę dla hostów wskazanych w odpowiedzi na /probe/results. Portal przyjmuje porty tylko dla hostów, które sam wskazał.'),
            'params' => [
                ['name' => 'target_id', 'in' => 'body', 'type' => 'integer', 'required' => true, 'description' => t('Urządzenie, którego dotyczy skan otoczenia.')],
                ['name' => 'pings', 'in' => 'body', 'type' => 'object', 'required' => false, 'description' => t('{"adres": {"ok": true, "ttl": 64, "rtt": 0.4}} albo null, gdy urządzenie nie umie pingować.')],
                ['name' => 'ports', 'in' => 'body', 'type' => 'object', 'required' => false, 'description' => t('{"adres": {"22": "baner", "443": ""}} – otwarte porty TCP.')],
                ['name' => 'log', 'in' => 'body', 'type' => 'array', 'required' => false, 'description' => t('Linie logu dopisywane do przebiegu skanu.')],
            ],
            'body' => ['target_id' => 40, 'pings' => ['10.1.0.20' => ['ok' => true, 'ttl' => 64, 'rtt' => 0.4]], 'ports' => ['10.1.0.20' => ['22' => 'SSH-2.0-OpenSSH_9.2p1']], 'log' => []],
            'response' => ['ok' => true, 'message' => t('Otoczenie: 1 hostów, ping odpowiada 1, nowych 1, porty sprawdzone na 1 (otwartych 1).')],
            'errors' => apidocs_errors([404 => t('not_found – urządzenie nie jest przypisane do tej sondy')]),
        ],
    ];
}

/** Schemat JSON typu elementu (do OpenAPI) z pól formularza. */
function apidocs_type_schema(array $def): array
{
    $properties = ['id' => ['type' => 'integer', 'readOnly' => true]];
    $required = [];
    foreach (api_fields($def) as $field => $meta) {
        $kind = $meta['type'] ?? 'text';
        $property = match ($kind) {
            'select' => ['type' => 'integer', 'description' => $meta['label'] . ' – ' . t('id elementu typu') . ' ' . $meta['ref']],
            'select_static' => ['type' => 'string', 'enum' => array_map('strval', array_keys($meta['options'])), 'description' => (string) $meta['label']],
            'number' => ['type' => 'number', 'description' => (string) $meta['label']],
            'date' => ['type' => 'string', 'format' => 'date', 'description' => (string) $meta['label']],
            'email' => ['type' => 'string', 'format' => 'email', 'description' => (string) $meta['label']],
            default => ['type' => 'string', 'description' => (string) $meta['label']],
        };
        $property['nullable'] = empty($meta['required']);
        $properties[$field] = $property;
        if (!empty($meta['required'])) {
            $required[] = $field;
        }
    }
    $properties['updated_at'] = ['type' => 'string', 'format' => 'date-time', 'readOnly' => true];
    $properties['external_ids'] = ['type' => 'object', 'readOnly' => true, 'additionalProperties' => ['type' => 'string'], 'description' => t('Identyfikatory zewnętrzne: źródło → identyfikator')];
    return ['type' => 'object', 'properties' => $properties] + ($required ? ['required' => $required] : []);
}

/** Specyfikacja OpenAPI 3 całego API: operacje stałe + ścieżki każdego typu elementu z jego polami. */
function apidocs_openapi(string $serverUrl): array
{
    $groups = apidocs_groups();
    $error = ['type' => 'object', 'properties' => ['ok' => ['type' => 'boolean', 'example' => false], 'error' => ['type' => 'string'], 'message' => ['type' => 'string']]];
    $paths = [];
    $schemas = ['Error' => $error];
    $responses = function (array $op, ?array $okSchema = null): array {
        $out = ['200' => ['description' => t('Powodzenie'), 'content' => ['application/json' => array_filter(['schema' => $okSchema, 'example' => $op['response'] ?? null])]]];
        foreach ($op['errors'] ?? [] as $code => $text) {
            $out[(string) $code] = ['description' => (string) $text, 'content' => ['application/json' => ['schema' => ['$ref' => '#/components/schemas/Error']]]];
        }
        return $out;
    };
    $parameters = function (array $op, array $skip = []): array {
        $out = [];
        foreach ($op['params'] as $param) {
            if (!in_array($param['in'], ['query', 'path'], true) || str_contains($param['name'], '{') || in_array($param['name'], $skip, true)) {
                continue;
            }
            $schema = match ($param['type']) {
                'integer' => ['type' => 'integer'],
                'date-time' => ['type' => 'string', 'format' => 'date-time'],
                default => ['type' => 'string'],
            };
            $out[] = ['name' => $param['name'], 'in' => $param['in'], 'required' => $param['in'] === 'path' || !empty($param['required']), 'description' => $param['description'], 'schema' => $schema];
        }
        return $out;
    };

    $generic = [];
    foreach (apidocs_operations() as $op) {
        if (!empty($op['generic'])) {
            $generic[$op['id']] = $op;
            continue;
        }
        if (!empty($op['absolute'])) {
            continue;     // agent.php leży poza /api.php/v1 - opisany w dokumentacji na stronie
        }
        $item = ['operationId' => str_replace('-', '_', $op['id']), 'summary' => $op['summary'], 'description' => $op['description'] . ' ' . t('Wymagany zakres tokenu') . ': ' . $op['scope'] . '.',
            'tags' => [$groups[$op['group']][0]], 'parameters' => $parameters($op), 'responses' => $responses($op)];
        if (isset($op['body'])) {
            $item['requestBody'] = ['required' => true, 'content' => ['application/json' => ['schema' => ['type' => 'object'], 'example' => $op['body']]]];
        }
        $paths[$op['path']][strtolower($op['method'])] = $item;
    }

    foreach (api_types() as $type => $def) {
        $name = 'Type_' . $type;
        $schemas[$name] = apidocs_type_schema($def);
        $ref = ['$ref' => '#/components/schemas/' . $name];
        $tag = t('Elementy') . ': ' . $def['title'];
        $write = ['allOf' => [$ref, ['type' => 'object', 'properties' => ['external_id' => ['type' => 'string'], 'match' => ['type' => 'array', 'items' => ['type' => 'string']]]]]];
        $fieldFilters = [];
        foreach (array_slice(array_keys(api_fields($def)), 0, 40) as $field) {
            $fieldFilters[] = ['name' => $field, 'in' => 'query', 'required' => false, 'description' => t('Dokładna wartość pola'), 'schema' => ['type' => 'string']];
        }
        $listSchema = ['type' => 'object', 'properties' => ['ok' => ['type' => 'boolean'], 'type' => ['type' => 'string'], 'total' => ['type' => 'integer'], 'limit' => ['type' => 'integer'], 'offset' => ['type' => 'integer'], 'items' => ['type' => 'array', 'items' => $ref]]];
        $itemSchema = ['type' => 'object', 'properties' => ['ok' => ['type' => 'boolean'], 'item' => $ref]];
        $writeSchema = ['type' => 'object', 'properties' => ['ok' => ['type' => 'boolean'], 'created' => ['type' => 'boolean'], 'item' => $ref]];
        $idParam = [['name' => 'id', 'in' => 'path', 'required' => true, 'description' => 'Identyfikator elementu w SIEMDB', 'schema' => ['type' => 'integer']]];
        $paths['/' . $type] = [
            'get' => ['operationId' => 'list_' . $type, 'summary' => $def['title'] . ': ' . t('lista'), 'description' => $generic['list']['description'] . ' ' . t('Wymagany zakres tokenu: read.'), 'tags' => [$tag],
                'parameters' => array_merge($parameters($generic['list'], ['typ']), $fieldFilters), 'responses' => $responses($generic['list'], $listSchema)],
            'post' => ['operationId' => 'create_' . $type, 'summary' => $def['title'] . ': ' . t('dodaj albo zaktualizuj'), 'description' => $generic['create']['description'] . ' ' . t('Wymagany zakres tokenu: write.'), 'tags' => [$tag],
                'requestBody' => ['required' => true, 'content' => ['application/json' => ['schema' => $write]]],
                'responses' => $responses($generic['create'], $writeSchema) + ['201' => ['description' => t('Utworzono'), 'content' => ['application/json' => ['schema' => $writeSchema]]]]],
        ];
        $paths['/' . $type . '/{id}'] = [
            'get' => ['operationId' => 'get_' . $type, 'summary' => $def['title'] . ': ' . t('jeden element'), 'description' => $generic['get']['description'] . ' ' . t('Wymagany zakres tokenu: read.'), 'tags' => [$tag], 'parameters' => $idParam, 'responses' => $responses($generic['get'], $itemSchema)],
            'patch' => ['operationId' => 'update_' . $type, 'summary' => $def['title'] . ': ' . t('zmień pola'), 'description' => $generic['update']['description'] . ' ' . t('Wymagany zakres tokenu: write.'), 'tags' => [$tag], 'parameters' => $idParam,
                'requestBody' => ['required' => true, 'content' => ['application/json' => ['schema' => $write]]], 'responses' => $responses($generic['update'], $writeSchema)],
        ];
    }

    return [
        'openapi' => '3.0.3',
        'info' => ['title' => app_name() . ' API', 'version' => '1', 'description' => te('Odczyt i zapis ewidencji, pytania o wersje oprogramowania, przyjmowanie skanów. Każde żądanie niesie nagłówek Authorization: Bearer') . ' <token>; ' . te('tokeny tworzy administrator w panelu („Ustawienia → API → Tokeny i dziennik”).')],
        'servers' => [['url' => $serverUrl]],
        'security' => [['bearerAuth' => []]],
        'tags' => array_map(fn ($group) => ['name' => $group[0], 'description' => $group[1]], array_values($groups)),
        'paths' => $paths,
        'components' => ['securitySchemes' => ['bearerAuth' => ['type' => 'http', 'scheme' => 'bearer']], 'schemas' => $schemas],
    ];
}

/** Adres portalu widziany przez przeglądarkę (do przykładów): [adres bazowy, adres API]. */
function apidocs_base_urls(): array
{
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $base = $scheme . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . rtrim(str_replace('\\', '/', dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/index.php'))), '/');
    return [$base, $base . '/api.php/v1'];
}

function apidocs_json(mixed $value): string
{
    return (string) json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}

function render_apidocs_page(): string
{
    [$base, $apiBase] = apidocs_base_urls();
    $groups = apidocs_groups();
    $operations = apidocs_operations();
    $types = api_describe_types();
    $scopes = api_scopes() + ['dowolny' => t('Dowolny ważny token')];
    $methodClass = ['GET' => 'get', 'POST' => 'post', 'PATCH' => 'patch'];
    $where = ['path' => t('adres'), 'query' => t('parametr'), 'body' => t('treść'), 'header' => t('nagłówek')];

    ob_start();
    ?>
    <div class="row">
        <div class="col-xl-9">
            <div class="card">
                <div class="card-body">
                    <p class="mb-2"><?= te('Adres bazowy:') ?> <code id="apidoc-base"><?= e($apiBase) ?></code>. <?= th('Każde żądanie niesie nagłówek <code>Authorization: Bearer <token></code> (albo <code>X-Api-Token</code>); tokenu nie podaje się w adresie. Odpowiedzi są w JSON: <code>"ok": true</code> z danymi albo <code>"ok": false</code> z polami <code>error</code> (stały kod) i <code>message</code> (opis).') ?></p>
                    <div class="form-row align-items-end">
                        <div class="col-md-5 form-group mb-2">
                            <label for="apidoc-token" class="small mb-1"><?= te('Token do „Wypróbuj” (w przykładach zostaje zmienna)') ?></label>
                            <input class="form-control form-control-sm" type="password" id="apidoc-token" autocomplete="off" placeholder="<?= te('smk_… (zostaje tylko w tej karcie przeglądarki)') ?>">
                        </div>
                        <div class="col-md-4 form-group mb-2">
                            <label for="apidoc-type" class="small mb-1"><?= te('Typ elementu w przykładach') ?></label>
                            <select class="form-control form-control-sm" id="apidoc-type">
                                <?php foreach ($types as $type): ?><option value="<?= e($type['type']) ?>" <?= $type['type'] === 'network_devices' ? 'selected' : '' ?>><?= e($type['title'] . ' (' . $type['type'] . ')') ?></option><?php endforeach; ?>
                            </select>
                        </div>
                        <div class="col-md-3 form-group mb-2">
                            <label class="small mb-1 d-block"><?= te('Język przykładów') ?></label>
                            <div class="btn-group btn-group-sm apidoc-langs" role="group" aria-label="<?= te('Język przykładów') ?>">
                                <?php foreach (['curl' => 'curl', 'php' => 'PHP', 'python' => 'Python', 'js' => 'JS', 'powershell' => 'PS'] as $lang => $label): ?>
                                    <button type="button" class="btn btn-default" data-lang="<?= e($lang) ?>"><?= e($label) ?></button>
                                <?php endforeach; ?>
                            </div>
                        </div>
                    </div>
                    <p class="text-muted small mb-0"><?= te('Tokeny tworzy administrator w') ?> <?= te('„') ?><a href="index.php?page=api"><?= te('Ustawienia → API → Tokeny i dziennik') ?></a><?= te('”') ?>. <?= te('Zakresy:') ?> <?php foreach (api_scopes() as $scope => $label): ?><code><?= e($scope) ?></code> – <?= e(mb_strtolower($label)) ?>; <?php endforeach; ?>
                        <?= te('Specyfikacja do Swagger UI / Postmana:') ?> <a href="index.php?page=apidocs&amp;download=openapi"><i class="fas fa-download mr-1"></i><?= te('openapi.json') ?></a>.</p>
                </div>
            </div>

            <?php foreach ($groups as $groupKey => [$groupTitle, $groupText]): ?>
                <h5 class="apidoc-group" id="group-<?= e($groupKey) ?>"><?= e($groupTitle) ?></h5>
                <p class="text-muted"><?= e($groupText) ?></p>
                <?php if ($groupKey === 'entities'): ?>
                    <div class="card"><div class="card-body py-2 table-responsive">
                        <strong id="apidoc-type-title"></strong> <span class="text-muted small">– <?= te('pola dostępne przez API') ?></span>
                        <table class="table table-sm mb-0 mt-2 apidoc-fields"><thead><tr><th><?= te('Pole') ?></th><th><?= te('Etykieta w panelu') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Wymagane') ?></th><th><?= te('Wartości') ?></th></tr></thead><tbody id="apidoc-type-fields"></tbody></table>
                    </div></div>
                <?php endif; ?>
                <?php foreach ($operations as $op): ?>
                    <?php if ($op['group'] !== $groupKey) { continue; } ?>
                    <details class="apidoc-op apidoc-<?= e($methodClass[$op['method']] ?? 'get') ?>" id="op-<?= e($op['id']) ?>" data-op="<?= e($op['id']) ?>">
                        <summary>
                            <span class="apidoc-method"><?= e($op['method']) ?></span>
                            <code class="apidoc-path" data-path="<?= e($op['path']) ?>"><?= e($op['path']) ?></code>
                            <span class="apidoc-summary"><?= e($op['summary']) ?></span>
                            <span class="badge badge-light border font-weight-normal ml-auto" title="<?= e($scopes[$op['scope']] ?? $op['scope']) ?>"><?= te('zakres:') ?> <?= e($op['scope']) ?></span>
                        </summary>
                        <div class="apidoc-body">
                            <p><?= e($op['description']) ?></p>
                            <?php if (!empty($op['writes'])): ?><p class="text-warning-dark small mb-2"><i class="fas fa-exclamation-triangle mr-1"></i><?= te('To żądanie zapisuje dane – „Wypróbuj” wykona je naprawdę.') ?></p><?php endif; ?>
                            <?php if ($op['params']): ?>
                                <h6><?= te('Parametry') ?></h6>
                                <table class="table table-sm apidoc-params">
                                    <thead><tr><th><?= te('Nazwa') ?></th><th><?= te('Gdzie') ?></th><th><?= te('Rodzaj') ?></th><th><?= te('Opis') ?></th></tr></thead>
                                    <tbody>
                                    <?php foreach ($op['params'] as $param): ?>
                                        <tr><td><code><?= e($param['name']) ?></code><?= !empty($param['required']) ? ' <span class="text-danger" title="wymagane">*</span>' : '' ?></td><td><?= e($where[$param['in']] ?? $param['in']) ?></td><td><?= e($param['type']) ?></td><td><?= e($param['description']) ?></td></tr>
                                    <?php endforeach; ?>
                                    </tbody>
                                </table>
                            <?php endif; ?>
                            <h6><?= te('Przykład żądania') ?></h6>
                            <div class="apidoc-sample"><button type="button" class="btn btn-xs btn-default apidoc-copy" title="<?= te('Kopiuj') ?>"><i class="far fa-copy"></i></button><pre class="code-box"><code class="js-apidoc-code"></code></pre></div>
                            <h6><?= te('Przykład odpowiedzi') ?></h6>
                            <pre class="code-box"><code class="js-apidoc-response"><?= isset($op['response']) ? e(apidocs_json($op['response'])) : '' ?></code></pre>
                            <h6><?= te('Błędy') ?></h6>
                            <ul class="apidoc-errors">
                                <?php foreach ($op['errors'] ?? [] as $code => $text): ?><li><span class="badge badge-warning font-weight-normal"><?= (int) $code ?></span> <?= e((string) $text) ?></li><?php endforeach; ?>
                            </ul>
                            <div class="apidoc-try">
                                <h6><?= te('Wypróbuj') ?></h6>
                                <div class="form-row">
                                    <div class="col-md-8 form-group mb-2"><label class="small mb-1"><?= te('Adres') ?></label><input class="form-control form-control-sm js-try-url" spellcheck="false"></div>
                                    <div class="col-md-4 form-group mb-2 d-flex align-items-end"><button type="button" class="btn btn-sm btn-primary js-try-run"><i class="fas fa-play mr-1"></i><?= te('Wykonaj') ?> <?= e($op['method']) ?></button></div>
                                </div>
                                <?php if ($op['method'] !== 'GET'): ?>
                                    <div class="form-group mb-2"><label class="small mb-1"><?= te('Treść żądania') ?></label><textarea class="form-control form-control-sm js-try-body" rows="6" spellcheck="false"></textarea></div>
                                <?php endif; ?>
                                <div class="js-try-result" hidden><div class="small mb-1 js-try-status"></div><pre class="code-box"><code class="js-try-output"></code></pre></div>
                            </div>
                        </div>
                    </details>
                <?php endforeach; ?>
            <?php endforeach; ?>
        </div>
        <div class="col-xl-3">
            <div class="card apidoc-toc">
                <div class="card-header"><h3 class="card-title"><?= te('Operacje') ?></h3></div>
                <div class="card-body p-2">
                    <?php foreach ($groups as $groupKey => [$groupTitle]): ?>
                        <div class="apidoc-toc-group"><a href="#group-<?= e($groupKey) ?>"><?= e($groupTitle) ?></a></div>
                        <?php foreach ($operations as $op): ?>
                            <?php if ($op['group'] === $groupKey): ?>
                                <a class="apidoc-toc-item" href="#op-<?= e($op['id']) ?>"><span class="apidoc-toc-method apidoc-<?= e($methodClass[$op['method']] ?? 'get') ?>"><?= e($op['method']) ?></span> <?= e($op['summary']) ?></a>
                            <?php endif; ?>
                        <?php endforeach; ?>
                    <?php endforeach; ?>
                </div>
            </div>
            <div class="card">
                <div class="card-header"><h3 class="card-title"><?= te('Synchronizacja w skrócie') ?></h3></div>
                <div class="card-body small">
                    <ol class="pl-3 mb-2">
                        <li><?= th('Pierwszy raz: <code>POST /{typ}</code> z <code>external_id</code> i <code>match</code> – dopasowuje Twoje rekordy do tego, co skany już znalazły.') ?></li>
                        <li><?= th('Potem: <code>POST /{typ}</code> z samym <code>external_id</code> – aktualizuje ten sam element.') ?></li>
                        <li><?= th('W drugą stronę: <code>GET /{typ}?updated_since=…</code> – co zmieniło się w SIEMDB od ostatniego pobrania.') ?></li>
                    </ol>
                    <p class="mb-0 text-muted"><?= te('Przy konflikcie obowiązuje ostatni zapis; pola ze skanów nadpisze następny skan. Hasła, klucze i konta nie są dostępne przez API, a elementów nie da się przez nie usuwać. Więcej:') ?> <a href="index.php?page=help&amp;topic=api"><?= te('Pomoc → API') ?></a>.</p>
                </div>
            </div>
        </div>
    </div>
    <script>window.SYSMON_APIDOCS = <?= json_encode(['base' => $apiBase, 'web' => $base, 'ops' => $operations, 'types' => $types], JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;</script>
    <?php
    return (string) ob_get_clean();
}
