# Agent relay

<!-- grupa: Agenty | strony: relay | opis: Agent w Dockerze w innej sieci: tunel SSH do portalu, skany, zlecenia i konsola do urządzeń za nim. Dwa tryby: serwer i klient. -->

Agent relay to kontener Dockera, który stawiasz w sieci niewidocznej z portalu. Zestawia z portalem **stały tunel SSH** i:

- odbiera **logi** (syslog) od urządzeń ze swojej sieci i oddaje je portalowi,
- **sam skanuje** swoją sieć i urządzenia, a wyniki wysyła do portalu po API przez ten tunel,
- jest **przesiadką (hop)**: konsola SSH/Telnet z portalu idzie tunelem do agenta, a od niego do urządzenia.

Gdy komputer agenta ma kilka kart sieciowych (np. 10.0.0.5 i 192.168.10.5), agent przeszukuje **każdą sieć IPv4, w której ma adres** (także publiczną) – najwyżej 8 sieci, każdą do /24. Pomija interfejsy Dockera i wirtualne. Adresy, które agent widzi, są na stronie **Relay** w kolumnie „Adresy IP”. Urządzenia w sieci, w której agent nie ma adresu, też może skanować (cel z „Kto skanuje: agent relay”), o ile ma do nich trasę.

**Co agent zbiera.** W swoich sieciach to samo co skan otoczenia z portalu: ping, adresy MAC z ARP, nazwy DNS, typowe porty TCP z banerami oraz certyfikat TLS i stronę WWW na portach 443, 8443, 80 i 8080 (stąd nazwa hosta z CN, producent i rodzaj, np. FortiGate). Urządzenia, które agent skanuje przez SSH albo API, mają te same dane co przy skanie z portalu. Jeśli urządzenie ma zaznaczone „Użyj tego urządzenia do skanowania otoczenia”, agent sprawdza też hosty z jego tablicy ARP i DHCP: pinguje je z urządzenia, a porty sprawdza sam. Listę tych hostów portal przygotowuje przy jednym skanie urządzenia, a agent sprawdza je przy następnym, więc pojawiają się w „Wykrytych hostach” jeden cykl później.

Agenci nie rozmawiają ze sobą - każdy ma połączenie tylko z portalem.

## Dwa tryby

| Tryb | Kto zestawia tunel | Co otworzyć w zaporze |
|---|---|---|
| **Serwer** | portal łączy się z agentem | port agenta (wybierasz go przy pobieraniu, np. 443 albo 9443) |
| **Klient** | agent łączy się z portalem | port tunelu portalu (`SYSMON_TUNNEL_PORT` w `.env` portalu, domyślnie 2222) |

Port tunelu portalu jest osobny od portu strony WWW. Gdy tunel stoi, oba tryby działają tak samo.
Na wybranym porcie idzie protokół SSH, także gdy to 443 - zapora, która sprawdza treść ruchu, może go zablokować.

## Pobranie i uruchomienie

1. **Ustawienia → Agenty → Agent relay → Pobierz agenta**: nazwa, tryb i adres. W trybie serwer adres agenta możesz wpisać później w tabeli, jako `IP:port`.
   W trybie klient wpisz adres portalu **widziany z sieci agenta**.
2. Opcjonalnie podaj **sieci, do których można przez agenta otwierać konsolę**. Puste pole = wszystkie, które agent widzi.
3. Rozpakuj ZIP na maszynie z Dockerem i uruchom:

```bash
./start.sh     # buduje obraz i uruchamia agenta (pierwszy raz kilka minut)
./stop.sh      # zatrzymuje
```

Na Windows: `start.bat` i `stop.bat`. Logi: `docker logs -f sysmon-relay-NAZWA`.

**Bez kopiowania ZIP-a:** zamiast „Pobierz ZIP” kliknij **Link do instalacji z sieci**. Portal pokaże polecenie (wersja z `curl` i z `wget`) do wklejenia na hoście agenta:

```bash
curl -fsSk 'http://PORTAL:8080/relay_get.php?t=…&f=tgz' | tar xz && sh sysmon-relay-NAZWA/install.sh
```

Polecenie pobiera paczkę do bieżącego katalogu i uruchamia `install.sh`. Skrypt sam przechodzi na `sudo`, sprawdza Dockera i Docker Compose, a gdy ich nie ma, instaluje je (skrypt producenta `get.docker.com`, a gdy się nie uda – pakiety systemu; Alpine: `apk`), uruchamia usługę Dockera i agenta. `install.sh` jest też w ZIP-ie.

- Host musi widzieć portal. Jeśli w polu adresu jest `localhost`, wpisz adres IP albo nazwę portalu – polecenie zmieni się samo.
- Link działa **raz** i jest ważny **godzinę**; potem paczka znika z portalu. Zawiera klucze agenta – nie wklejaj polecenia tam, gdzie zobaczą je inni.
- Wygenerowanie linku (tak jak pobranie ZIP-a) wymienia klucze agenta o tej nazwie.
- Instalacja Dockera potrzebuje internetu na hoście. Działa na Linuksie; w Windows i macOS zainstaluj Docker Desktop i użyj ZIP-a.

Na Linuksie agent działa w sieci hosta i widzi adresy MAC. Docker Desktop (Windows, macOS) nie daje takiej sieci: skany urządzeń
i konsola działają, ale wykrywanie sąsiadów widzi tylko wewnętrzną sieć Dockera.

**Masz agenta sprzed wersji 2.0?** W tabeli jest przy nim „stary agent - pobierz nową paczkę”. Zatrzymaj go (`./stop.sh` w jego starym
katalogu), pobierz paczkę dla tej samej nazwy i uruchom ją w nowym katalogu. Dane dostępowe i wykryte hosty zostają w portalu.

**Nazwa własna.** Identyfikator agenta (np. `relay-9a1c`) nadaje portal i nie da się go zmienić. Żeby było wiadomo, który to agent, wpisz mu nazwę własną – przy pobieraniu (pole „Nazwa własna (opcjonalnie)”) albo później na stronie **Relay** w kolumnie „Agent”. Nazwa pojawia się wszędzie, gdzie wybierasz albo widzisz agenta: „Kto skanuje”, „Wykryte przez”, trasa konsoli, sieć agenta.

**Sieci agenta.** Przycisk „Sieci” przy agencie otwiera listę jego adresacji. Dla każdej możesz ustawić **strefę sieciową** (zapisywaną na sieci w ewidencji – dostaje ją wszystko z tej adresacji), **firmę**, **projekt** i **opis**. Firma, projekt i opis trafiają na hosty wykryte przez agenta w tej sieci (i ich elementy w ewidencji) oraz na urządzenia, które agent skanuje – od razu po zapisie i przy każdym kolejnym wyniku od agenta. Nadawane są raz: to, co potem zmienisz ręcznie, nie wraca. Puste pola niczego nie zmieniają.

**Sieci dodatkowe (routowane).** Agent sam przeszukuje tylko sieci, w których ma adres. Sieć osiągalną przez router (agent nie ma w niej adresu, ale ma do niej trasę) wpisz w widoku „Sieci” agenta w polu **Sieci dodatkowe (routowane)** – jedna w wierszu, np. `10.20.0.0/16` i `192.168.10.0/24`. Dozwolone są sieci IPv4 (także publiczne adresy używane wewnątrz sieci), od /16 do /32, razem do 262 144 adresów (cztery sieci /16); adres bez maski to jeden host. Agent dostaje listę przy najbliższym wykrywaniu, pinguje każdy adres (około 1000 zapytań na sekundę, więc sieć /16 zajmuje około minuty), a potem sprawdza porty hostów, które odpowiedziały. Hosty trafiają do „Wykrytych hostów” jak z sieci własnej, ale **bez adresów MAC** (nie przechodzą przez router). Hostów, które nie odpowiadają na ping, agent nie znajdzie. Sieci dodatkowe pojawiają się też w tabeli niżej, więc od razu możesz im ustawić strefę, firmę i projekt. Ruch idzie z komputera agenta – zapora po drodze musi przepuszczać ping i sprawdzane porty.

## Aktualizacje

Portal pamięta, jakie skrypty ma każdy agent, i **sam wysyła nowe**, gdy się zmienią. Gdy się nie uda (np. tunel nie stoi), ponawia co minutę.
Agent przełącza się po zakończeniu skanów i zleceń; otwarte konsole działają dalej. Jeśli nowa wersja się nie uruchomi albo nie dogada się
z portalem, agent **wraca do poprzedniej**, a tabela pokazuje powód. Portal ponowi próbę po godzinie albo po kliknięciu **Spróbuj ponownie**.

- **auto: włączone / wyłączone** pod wersją przełącza automat; przy wyłączonym wysyłkę uruchamia przycisk **Aktualizuj**.
- „pobierz nową paczkę” oznacza zmianę samego kontenera agenta. Zdarza się rzadko i tylko wtedy trzeba coś zrobić na jego maszynie.

## Trasa do urządzenia (hop)

Przyciski konsoli (**Wykryte hosty** → adres, zakładka **Konsola** urządzenia) mówią, którędy pójdzie połączenie: `SSH 22` wprost
z portalu, `SSH 22 · nazwa` przez agenta. Portal **pamięta ostatnio użytą trasę** i pokazuje ją jako pierwszą, ciemnym przyciskiem.

Pole **Trasa** pod przyciskami ustawia ją na stałe, np. „zawsze przez agenta biuro”. Obowiązuje wtedy w konsoli i w skryptach RCE.
Gdy do adresu prowadzi kilka tras i żadnej jeszcze nie wybrano, skrypt RCE **nie wykona się** i powie dlaczego - ten sam adres w dwóch
sieciach może być innym urządzeniem.

## Ten sam adres w dwóch sieciach

Każdy agent ma **osobną sieć**. `192.168.1.1` za agentem A i `192.168.1.1` za agentem B to dwa różne urządzenia: osobno na liście wykrytych
hostów, w ewidencji, w konsoli i w skryptach. Przy adresie widać wtedy, z której jest sieci.

Portal uzna je za jedno urządzenie tylko wtedy, gdy zgadza się adres MAC albo numer seryjny.

Jeśli agent stoi w tej samej sieci co portal albo inny agent, ustaw to w tabeli w kolumnie **Sieć**: „ta sama co portalu” lub „ta sama co agenta X”.
Bez tego hosty, których adresu MAC nie widać, będą na liście podwójnie. Po zmianie portal scala wpisy o tych samych adresach;
gdy należą do różnych elementów ewidencji, zostają osobno.

Skan głęboki wykonuje portal, więc nie działa dla hostów w sieci agenta. Lista sieci i VLAN-ów jest wspólna: klasa `192.168.1.0/24` używana
w dwóch miejscach jest w niej jednym wpisem.

## Logi urządzeń

Agent odbiera syslog na porcie 514 (UDP i TCP) i przekazuje go tunelem do portalu, a ten do rsysloga. Port wybierasz przy pobieraniu paczki; 0 wyłącza odbiór. Zmiana później: `SYSMON_SYSLOG_PORT` w `.env` agenta, a w Docker Desktop także w `docker-compose.desktop.yml`.

Gotowe polecenia są w zakładce **Bezpieczeństwo** urządzenia. Na Linuksie agent sam podaje portalowi swój adres. W Docker Desktop nie zna adresu komputera, więc wpisz go w `Ustawienia → SIEM`.

- Port 514 bywa zajęty przez rsyslog tego komputera. Agent pisze to w tabeli (kolumna **Logi**) i próbuje co minutę.
- Port musi być otwarty w zaporze komputera z agentem, ale tylko dla sieci urządzeń. Kto może na niego wysyłać, może podrzucić fałszywe logi.
- Bez tunelu logi czekają na dysku agenta: do 500 000 wpisów, potem znikają najstarsze.
- Agent z paczki sprzed wersji 2.1 odbiera logi na Linuksie po samej aktualizacji skryptów. W Docker Desktop trzeba pobrać nową paczkę.

## Gdy tunel się zerwie

Agent skanuje dalej z ostatnią listą urządzeń, a wyniki czekają u niego na dysku (do 200 000; potem znikają najstarsze). Po powrocie tunelu
trafiają do portalu z czasem zebrania, więc na wykresach nie ma dziury. Kolumna **W kolejce** pokazuje, ile wyników czekało przy ostatnim kontakcie.

## Bezpieczeństwo

- Logowanie **tylko kluczami**, bez haseł. Każda paczka ma własne klucze, a obie strony z góry znają klucz drugiej - nikt nie podstawi się w środku.
- Ponowne pobranie paczki wymienia klucze: stara przestaje działać.
- Klucz agenta otwiera w portalu wyłącznie tunel do trzech adresów API: wyniki, zlecenia i dane dostępowe **tego** agenta. Nie daje powłoki ani dostępu do panelu.
- Portal na agencie może tylko: przysłać skrypty, zapytać o stan i otworzyć połączenie do urządzenia w dozwolonych sieciach.
- Hasła urządzeń do skanów agent trzyma zaszyfrowane w pamięci, nie na dysku. Hasło wpisane w konsoli SSH przechodzi przez agenta zaszyfrowane.
  Portal nie sprawdza jednak, czy klucz SSH samego urządzenia się nie zmienił. **Telnet nie szyfruje** - od agenta do urządzenia hasło idzie jawnie.
- **Odetnij** zrywa tunel od razu, razem z otwartymi konsolami. **Usuń** kasuje też klucze i dane dostępowe (wykryte hosty zostają).
- Połączenia konsoli są w **Logach** (kto, kiedy, dokąd, przez którego agenta) i w logu samego agenta.

Kto przejmie portal, dostanie się też do sieci za agentami. Ogranicz to polem z dozwolonymi sieciami i zaporą między agentem a resztą sieci.

## Ustawienia agenta (`.env` w katalogu agenta, potem `./start.sh`)

| Zmienna | Znaczenie |
|---|---|
| `SYSMON_ALLOW_NETS` | sieci dla konsoli, np. `192.168.1.0/24,10.0.0.0/8`; puste = wszystkie |
| `SCAN_INTERVAL_SECONDS` | co ile sekund skanować przed pierwszym kontaktem z portalem (potem obowiązuje wartość z portalu) |
| `SYSMON_SCAN_WORKERS` | ile urządzeń skanować naraz przed pierwszym kontaktem z portalem (10; potem Ustawienia albo Relay → Sieci) |
| `SYSMON_HEALTH_INTERVAL` | co ile sekund szybkie sprawdzanie (ping i port) przed pierwszym kontaktem z portalem (300, 0 = wyłączone; potem Ustawienia albo Relay → Sieci) |
| `SYSMON_PORTAL_HOST`, `SYSMON_PORTAL_PORT` | adres i port tunelu portalu (tryb klient) |
| `SYSMON_SSH_PORT` | port agenta (tryb serwer); w Docker Desktop zmień go też w `docker-compose.desktop.yml` |

`.env` i katalog `config` zawierają klucze - nie udostępniaj ich. W `data` jest kolejka wyników.

## Dane dostępowe

Login i hasło do urządzeń wpisujesz w **Wykryte hosty przez agenty**. Agent dostaje tylko swoje wpisy.

Urządzenie, o którym wiesz, że stoi za agentem, możesz też dodać od razu w `Ustawienia → Agenty → Dodaj urządzenie`: w polu **Kto skanuje** wybierz **Agent relay: nazwa**. Adres musi być IP, a typ jeden z obsługiwanych przez agenta (ESXi, Proxmox, Linux, Windows, Cisco, MikroTik, FortiGate; SSH albo API). Hasło trafia do danych dostępowych agenta, a wynik skanu do tego samego wpisu na liście. Usunięcie wpisu usuwa też dane z agenta.

## Rozwiązywanie problemów

Kolumna **Tunel** podaje powód braku połączenia:

- **agent nie jest połączony** (klient) - sprawdź, czy kontener działa i czy z jego sieci widać port tunelu portalu.
- **nic nie słucha / brak odpowiedzi** (serwer) - sprawdź adres, port, zaporę i czy kontener działa.
- **odpowiada ktoś inny niż ten agent** - pod tym adresem jest inna maszyna albo starsza paczka. Uruchom ostatnio pobraną.
- **agent odrzucił klucz portalu** - portal ma nowe klucze (np. odtworzony bez kopii katalogu `tunnel`). Pobierz paczkę ponownie.
- **kontener tunelu nie działa** - na portalu uruchom `./run.sh` i zajrzyj do `docker logs sysmon_tunnel`.
