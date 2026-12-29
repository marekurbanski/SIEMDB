<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo.svg" alt="SIEMDB" width="250">
  </picture>
</h1>

*Dawniej SysMon. Kontenery, zmienne w `.env` i agenty zachowują nazwy `sysmon`, żeby działające instalacje aktualizowały się bez zmian.*

Portal do ewidencji infrastruktury: serwery, wirtualizatory, maszyny VM, sieci i VLAN-y, projekty, zadania i dokumentacja. Sam skanuje urządzenia (SSH, WinRM, API, SNMP, Telnet), łączy dane ze sobą, rysuje mapy i wykresy oraz pokazuje znane podatności (CVE). PHP + MySQL, całość w Dockerze.

![Dashboard](docs/screenshots/dashboard.webp)

| | |
|---|---|
| ![Monitor](docs/screenshots/monitor.webp) **Monitor** – stan urządzeń, CVE, sieci | ![Wirtualizatory](docs/screenshots/wirtualizatory.webp) **Wirtualizatory** – dostępność, wersje, CVE |
| ![Ścieżki dostępu](docs/screenshots/sciezki.webp) **Ścieżki dostępu** – droga między urządzeniami | ![Mapa](docs/screenshots/mapa.webp) **Mapy infrastruktury** |

![Wykres Gantta](docs/screenshots/gantt.webp)

Nazwy, adresy i osoby na zrzutach są zamazane.

## Co nowego w 2.0.0

- **Nowa nazwa: SIEMDB.** Stary adres repozytorium przekierowuje na nowy, a działające instalacje aktualizują się jak dotąd.
- **Pięć języków:** polski, angielski, niemiecki, hiszpański i francuski, razem z Pomocą. Każdy tekst można poprawić w portalu.
- **Alarmy:** dzwonek przy wartości ustawia warunek (`>`, `<`, `≠`), a gwiazdka zapisuje wartość wzorcową do porównań.
- **Powiadomienia:** e-mail, SMS (SMSAPI) i HTTP POST/GET, z harmonogramem i przypomnieniami.
- **Logowanie:** drugi etap z aplikacji albo SMS-em, reset hasła e-mailem, wymagania dla haseł.
- **Profile uprawnień:** osobne prawa dla każdego rodzaju elementu i wybór widocznych menu.
- **Agenty relay przez tunel SSH:** agent skanuje zdalną sieć i wysyła wyniki tunelem; tą samą drogą działa konsola do urządzeń za nim. Instalacja jednym poleceniem z jednorazowego linku (pobiera paczkę i w razie potrzeby Dockera).
- **Skan SSH z sudo:** konto root, sudo bez hasła albo sudo z hasłem konta skanu; skan SSH instaluje też zaznaczone narzędzia bezpieczeństwa.
- **Te same adresy IP w różnych sieciach** to teraz osobne hosty.
- **Eksport i czyszczenie danych** z panelu, z automatyczną kopią przed czyszczeniem.

Pełna lista: [CHANGELOG.md](CHANGELOG.md).

> **Aktualizujesz z 1.x i masz agenty relay?** Każdego trzeba raz zainstalować od nowa: pobierz paczkę w `Ustawienia → Agenty → Agent relay` i uruchom `./start.sh`. Kolejne wersje skryptów portal wgra sam. Po aktualizacji z konsoli (`./run.sh update`) uruchom jeszcze raz `./run.sh` – to włącza tunel; przycisk w panelu robi to sam.

## Instalacja

**Wymagania:** `git`, dostęp do internetu, a na Linuksie konto z `sudo` (albo root). Dockera nie trzeba instalować wcześniej – jeśli go brakuje, zrobi to skrypt.

```bash
git clone https://github.com/marekurbanski/SIEMDB.git siemdb
cd siemdb
./install.sh
```

1. Skrypt sprawdza Dockera. Gdy go nie ma, instaluje i uruchamia: na Linuksie z pakietów Dockera lub systemu, na macOS jako Docker Desktop (wymaga Homebrew). W Windows zainstaluj Docker Desktop samodzielnie. Na Linuksie w razie potrzeby dodaje też użytkownika do grupy `docker`, co daje mu pełną kontrolę nad hostem.
2. Pyta o **porty strony: HTTP i HTTPS** (Enter = 8080 i 8443, a gdy są zajęte – pierwszy wolny). Zajęty port odrzuca, podpowiada wolny i pyta ponownie. Wybrane porty zapisuje w `.env`; kolejne uruchomienia i aktualizacje ich nie zmieniają.
3. Na Linuksie pyta, czy portal ma działać **w sieci hosta** (Enter = tak, najlepsze do skanowania).
4. Pyta, czy zainstalować **SIEM** (OpenSearch, Logstash, rsyslog) na tym serwerze – Enter = tak, chyba że brakuje pamięci (3 GB) albo dysku (10 GB). Wybiera wolne porty, pyta, ile dni trzymać logi, i po instalacji sam podłącza do niego portal: połączenie, logi portalu, adres dla urządzeń i detekcję. Wszystkie pytania padają na początku, więc wystarczy kilka razy nacisnąć Enter.
5. Tworzy `.env` z losowymi hasłami, pustą bazę i kontenery. Za pierwszym razem trwa to kilka minut.
6. Na końcu pokazuje adres, login i hasło administratora oraz adres i port, na który urządzenia mają wysyłać logi. **Hasło widać tylko raz.**
7. Otwórz adres w przeglądarce. Przy pierwszym logowaniu zeskanuj kod QR aplikacją, np. Microsoft Authenticator (logowanie dwuetapowe).

Bez pytań, np. w skrypcie:

```bash
./install.sh --port 9090 --https-port 9443 --network host --siem --admin-email ktos@firma.pl
```

Bez terminala i bez `--port` instalator bierze 8080, a gdy jest zajęty – pierwszy wolny port za nim. Bez terminala SIEM instaluje się tylko z `--siem`.

### HTTPS i domena

Portal działa też po HTTPS, na porcie wybranym przy instalacji, od razu z własnym certyfikatem (przeglądarka ostrzeże). Certyfikat domeny wgrasz w `Ustawienia → HTTPS i domena`. Adres bez numeru portu: `./install.sh --https-port 443`.

### mod_security (WAF)

Portal ma mod_security z regułami OWASP CRS. Domyślnie tylko wykrywa i zapisuje; tryb zmienia `SIEMDB_WAF` w `.env` (`DetectionOnly`, `On` – blokuje, `Off`), potem `./run.sh start`. Trafienia reguł oraz ostrzeżenia i błędy Apache/PHP są w `Ustawienia → Dzienniki → Logi` (kategorie „WAF (mod_security)” i „Serwer WWW”) i idą do sysloga z Ustawień, a dalej do SIEM.

### Baza na osobnym serwerze

Domyślnie baza stoi w kontenerze obok portalu. Żeby miała własny serwer, najpierw postaw ją na nim:

```bash
git clone https://github.com/marekurbanski/SIEMDB.git siemdb
cd siemdb
./install-sql.sh
```

Skrypt pyta o adres, port, pamięć i adres serwera portalu (tylko z niego da się zalogować), a na końcu pokazuje hasło. Potem na serwerze portalu uruchom `./install.sh` i podaj adres, port i hasło bazy. Bez pytań: `DB_PASSWORD=… ./install.sh --db-host 192.168.1.11 --db-port 3306`.

Kopie (`./run.sh export`, `import`) i aktualizacje działają wtedy tak samo, z serwera portalu. Połączenie z bazą nie jest szyfrowane, więc trzymaj oba serwery w sieci wewnętrznej.

### SIEM: OpenSearch, Logstash i rsyslog

Na jednym serwerze z portalem wystarczy `./install.sh` (pytanie o SIEM) albo później `./install.sh --siem` – instaluje całość i sam konfiguruje portal.

Na osobnych serwerach służą trzy instalatory w katalogu `siem/`. Każdy sam instaluje Dockera i pyta o adresy pozostałych. Kolejność:

1. `siem/install-opensearch.sh` – magazyn logów i detekcja. Pokazuje hasła i odcisk certyfikatu.
2. `siem/install-logstash.sh` – na innym serwerze potrzebuje pliku `ca.crt` skopiowanego z serwera OpenSearch i tego odcisku.
3. `siem/install-rsyslog.sh` – przyjmuje logi z urządzeń, hostów i portalu.

Potem w portalu: `Ustawienia → Ogólne` (adres rsysloga) i `Ustawienia → SIEM` (OpenSearch).

Przykładowy podział: baza (2 procesory, 4 GB), portal (4, 4 GB), OpenSearch (4, 8–16 GB i duży dysk), Logstash z rsyslogiem (2, 4 GB).

Bez `--admin-email` login to `admin@example.com`. Skrypt można uruchamiać ponownie – haseł, danych i kont nie zmienia.

Portal działa po zwykłym HTTP i jest widoczny w sieci lokalnej. Do internetu wystawiaj go tylko za serwerem pośredniczącym (reverse proxy) z HTTPS.

### Sieć hosta czy sieć Dockera

| | `--network host` | `--network bridge` |
|---|---|---|
| Gdzie działa | tylko zwykły Docker na Linuksie | wszędzie, także Docker Desktop (macOS, Windows) |
| Skanowanie | jak z samego hosta: adresy MAC, trasy i VPN-y hosta, brak kolizji z adresami Dockera | przez translację adresów: bez adresów MAC sąsiadów, mniej dokładne rozpoznawanie systemu |
| Zapora hosta | trzeba otworzyć port strony, np. `sudo ufw allow 8080,8443/tcp`; port tunelu (2222) tylko dla agentów relay w trybie klient | port otwiera Docker |

Na nowej instalacji na Linuksie domyślna jest sieć hosta. Działającą instalację przełącza `./install.sh --network host` (i z powrotem `bridge`); dane zostają. Baza ma zawsze osobną sieć, a konsola SSH w sieci hosta słucha tylko lokalnie.

## Uruchamianie na co dzień

Polecenia wydawaj w katalogu, do którego sklonowano repozytorium. Po restarcie komputera kontenery wstają same razem z Dockerem, chyba że wcześniej je zatrzymano.

| Polecenie | Co robi |
|---|---|
| `./run.sh` | uruchamia portal (także po `stop`) |
| `./run.sh stop` | zatrzymuje wszystko; dane zostają |
| `./run.sh status` | stan kontenerów |
| `./run.sh logs` | logi na żywo (wyjście: Ctrl+C) |
| `./run.sh update` | aktualizacja, to samo co przycisk w `Ustawienia → Ogólne → Aktualizacja` |
| `./run.sh export` | kopia zapasowa do `backups/` (zawiera hasła, klucz i konfigurację SIEM – trzymaj ją bezpiecznie; logów z OpenSearch nie obejmuje) |
| `./install.sh --siem` | instaluje SIEM i podłącza do niego portal (albo konfiguruje ponownie) |
| `./run.sh import <plik>` | przywraca kopię; nadpisuje obecną bazę |
| `./install.sh --ports` | pyta ponownie o porty HTTP i HTTPS i zapisuje nowe |
| `./install.sh --port 9090 --https-port 9443` | zmienia porty bez pytań |

Gdy strona się nie otwiera: `./run.sh status`, potem `docker logs sysmon_app`.

## Kontenery

Powstają dwa niezależne zestawy:

| Zestaw | Plik | Kontenery |
|---|---|---|
| baza | `docker-compose.db.yml` | `sysmon_db` (port 3307 tylko na tym hoście; zmiana: `SYSMON_DB_PORT` w `.env`); może stać na innym serwerze (`install-sql.sh`) |
| portal | `docker-compose.yml` | `sysmon_app`, `sysmon_scheduler` (skany), `sysmon_term` (konsola), `sysmon_tunnel` (tunel SSH do agentów relay, port 2222; zmiana: `SYSMON_TUNNEL_PORT` w `.env`), `sysmon_updater` (aktualizacje) |

Instalacja sprzed tego podziału: `./run.sh` sam robi kopię bazy i przenosi ją do osobnego zestawu; dane zostają w tym samym wolumenie.

### Raporty

Menu **Raporty** składa dane z portalu w dokument za wybrany okres: incydenty i ataki (istotne, mitygacje, rozwiązania, podpowiedzi), podatności, system, zadania, zużycie AI według modułów i zadań. Sekcje, filtry i szczegółowość można zmienić i zapisać jako własny raport; wynik na stronie, w PDF i CSV. Ten sam raport robi blok „Raport z menu Raporty” w Automatyzacji oraz API. Szczegóły: Pomoc → Raporty.

### Automatyzacja

Menu **Automatyzacja** to wbudowany edytor przepływów (Drawflow, bez osobnego kontenera i logowania). Przepływ zaczyna się od wyzwalacza (ręcznie, harmonogram, incydent, alarm, wynik skanu, zmiana dostępności, koniec skryptu RCE, API), a dalej strzałki prowadzą przez kroki: warunek, rozgałęzienie, pętla, czekanie, zgoda człowieka, dane z SIEMDB, parsowanie, filtr, zmienne, szablon, raport PDF, plik, AI (tekst, JSON, kod, plik, klasyfikacja) i działania (skrypt RCE ze zmiennymi `[FLOW:nazwa]`, powiadomienie e-mail / SMS, incydent, zadanie, analiza AI). Każdy krok z działaniem może czekać na zgodę w portalu. Uruchomienia wykonuje `app/cli/flow-run.php` (start z harmonogramu co ~10 s), historia z wynikiem każdego kroku jest w menu. Szczegóły: Pomoc → Automatyzacja.

## Co jest poza repozytorium

Dane tej instalacji: `.env` (hasła, porty), `app/storage/` (klucz szyfrujący `scan_secret.key`, załączniki), `tunnel/keys/` (klucze tunelu agentów relay), `backups/`, `update/` oraz wolumen bazy. Kopię `.env` i `scan_secret.key` trzymaj osobno – bez klucza nie da się odczytać zapisanych haseł urządzeń. Wolumeny są zewnętrzne, więc `docker compose down -v` ich nie kasuje.

## Aktualizacje

`Ustawienia → Ogólne → Aktualizacja` pokazuje wersję i listę zmian; przycisk **Aktualizuj** pobiera gałąź `main` (inna: `SYSMON_UPDATE_BRANCH` w `.env`). To samo z konsoli: `./run.sh update`.

1. Portal pokazuje stronę „Trwa aktualizacja”, a skany czekają.
2. Powstaje kopia bazy `backups/przed-aktualizacja-*.sql.gz` (zostaje 5 ostatnich).
3. Wchodzą nowe pliki; kontenery przebudowują się tylko wtedy, gdy zmieniły się ich pliki.
4. `app/cli/migrate.php` dostosowuje strukturę bazy, potem sprawdzane jest, czy portal odpowiada.
5. Błąd na którymkolwiek kroku = powrót do poprzednich plików i bazy z kopii.

Kontener bazy nie jest przy tym ruszany. Aktualizacja odmawia działania, gdy na hoście ręcznie zmieniono pliki programu albo są tam własne commity.

**Prywatne repozytorium:** w GitHubie utwórz token „fine-grained” z dostępem tylko do tego repozytorium i prawem *Contents: Read-only*, wpisz go w `.env` jako `SYSMON_GIT_TOKEN=…` i uruchom `./run.sh`.

**Bezpieczeństwo:** `sysmon_updater` ma dostęp do Dockera, czyli w praktyce do całego hosta. Nie wystawia portu, a od portalu przyjmuje tylko słowa `check` i `update`. Kto może pisać do gałęzi `main`, ten zmienia kod na wszystkich instalacjach – chroń konto GitHub. Bez przycisku: `docker stop sysmon_updater`.

## Wydawanie zmian (dla osoby rozwijającej)

- Wszystko, co trafi na `main`, instalacje zobaczą jako aktualizację. Temat commita jest opisem zmiany w panelu.
- Przy większej zmianie podnieś numer w `VERSION` i dopisz ją w `CHANGELOG.md`.
- Zmiany bazy dopisuj jako nowe kroki na końcu `run_migration_steps()` (`app/lib/migrations.php`): krok sprawdza stan bazy i dokłada to, czego brakuje. Dzięki temu każda instalacja dochodzi do bieżącej wersji jednym przejściem, niezależnie od tego, ile wersji pominęła. Kroki wykonują się raz po każdej zmianie plików, zawsze w jednym procesie.
- Nie usuwaj kolumn ani tabel z danymi i nie zmieniaj kroków już opublikowanych. Jednorazowe przeróbki danych oznaczaj w `sysmon_seed_state`.

## Zakres

System zawiera ekrany dla:

- firm,
- lokalizacji serwerowni,
- szaf rack,
- serwerów fizycznych i ich komponentów,
- switchy/routerów/firewalli,
- wirtualizatorów,
- maszyn wirtualnych,
- aplikacji,
- projektów, zadań, dokumentacji i kart SIM,
- VLANów,
- połączeń sieciowych,
- przypisań elementów do projektów,
- ścieżek dostępu (hopów) projektów,
- użytkowników.

Po wejściu w mapę projektu widoczna jest mapa zależności: aplikacje, VM, hypervisor, serwer fizyczny, szafa, serwerownia, VLANy i ścieżka dostępu.



## Rozszerzenia infrastruktury

Dodane są też:

- sieci powiązane z VLANami, firmami i serwerowniami,
- interfejsy routerów/switchy powiązane z sieciami,
- powiązania sieci z serwerami fizycznymi i VM,
- dostępy użytkowników do projektów, serwerów, VM, aplikacji, wirtualizatorów oraz urządzeń sieciowych,
- widok `Użytkownicy i dostępy`,
- mapy lokalizacji, sieci i infrastruktury,
- porty/usługi wykryte ręcznie lub przez agenta,
- prosty agent Linux pod `agent/sysmon-agent.sh`, wysyłający dane do `public/agent.php`.

Przykład uruchomienia agenta z maszyny Linux:

```bash
SYS_MON_URL="http://localhost:8080/agent.php" SYS_MON_TOKEN="<token z API i tokeny>" sh agent/sysmon-agent.sh
```

Nowe tabele są tworzone przez migrację aplikacji przy wejściu na stronę, więc nie trzeba usuwać wolumenu MySQL po aktualizacji kodu.


## Schematy i dane przykładowe

Nowa instalacja startuje z pustą bazą; przykładowych danych nie ma.

Widok `Mapy → Schematy klasyczne` oraz mapa pojedynczego projektu rysują interaktywne schematy (`app/lib/diagram.php`, `public/assets/diagram.js`, vis-network) z liniami połączeń między lokalizacjami, urządzeniami sieciowymi, hostami, VM i aplikacjami. Tło można przeciągać, kółko myszy powiększa, elementy da się przestawiać (przycisk `Układ` przywraca pierwotne rozmieszczenie), najechanie podświetla połączenia elementu, kliknięcie otwiera szybki podgląd, dwuklik – pełne szczegóły; jest też tryb pełnoekranowy (wyjście: Esc).


## Agent i cron

`agent/sysmon-agent.sh` generuje lokalny plik XML w `/var/tmp/sysmon-agent/sysmon-agent.xml`, skanuje host Linux oraz próbuje wysłać wynik do portalu przez HTTPS z ignorowaniem certyfikatu (`curl -k`). Każde uruchomienie nadpisuje ten sam plik; ścieżkę można zmienić przez `SYS_MON_OUT_FILE`. Jeżeli host nie ma dostępu do portalu, plik XML można skopiować i wkleić albo wgrać w panelu `Agenty`. Agent pobiera także konta lokalne z `/etc/passwd` bez haseł i importuje je jako dostępy VM z miejscem na późniejsze uzupełnienie sekretu oraz znacznikami `root` i `techniczny`. Listy uruchomionych usług i zainstalowanych pakietów z XML są zapisywane przy hoście agenta oraz jako parametry powiązanej VM albo serwera fizycznego. Jeżeli importowany host nie pasuje do istniejącej VM ani serwera fizycznego, importer tworzy VM automatycznie pod technicznym wirtualizatorem `agent-discovered`, a następnie dopina jej interfejsy w `Interfejsy VM`. VLANy/adresy IP są ewidencjonowane na poziomie interfejsu VM, więc jedna VM może mieć wiele interfejsów, adresów i VLANów. Partycje z `df` są zapisywane w `Partycje VM` z rozmiarem, zajętością i procentem użycia. Otwarte porty z `ss/netstat` są pokazywane przy VM w panelu `Otwarte porty, usługi i procesy VM` i mogą być powiązane z aplikacją po porcie. Kolejne importy agenta aktualizują istniejący port dla tej samej VM/IP/protokół/port, zamiast tworzyć duplikaty. Listy tabel mają filtry per kolumna działające podczas wpisywania oraz paginację.

Agent próbuje sam rozpoznać, czy host jest wirtualizatorem: wykrywa m.in. Proxmox, ESXi, KVM/libvirt i Xen. Jeżeli uruchamiasz go ręcznie i nie wykryje jednoznacznie roli, zapyta, czy skanowany host jest wirtualizatorem czy zwykłym Linuxem. Przy ręcznym uruchomieniu zapyta też, czy dodać się do crona, o ile nie ma jeszcze wpisu dla tego skryptu. W cronie albo trybie automatycznym nie zadaje pytań i domyślnie traktuje host jako zwykły Linux, chyba że wymusisz rolę zmienną `SYS_MON_HOST_ROLE=hypervisor`. Typ można wymusić przez `SYS_MON_HYPERVISOR_TYPE=proxmox|esxi|kvm|hyper-v|other`, pytania wyłączyć przez `SYS_MON_NONINTERACTIVE=1`, a harmonogram crona zmienić przez `SYS_MON_CRON_SCHEDULE`.

Import skanu z rolą `hypervisor` tworzy albo aktualizuje serwer fizyczny i wpis wirtualizatora, zamiast tworzyć maszynę VM. Interfejsy, porty, partycje, usługi i pakiety trafiają wtedy do serwera fizycznego/wirtualizatora.

Na ESXi agent uruchamiany przez `sh` używa `vim-cmd` oraz `esxcli`, żeby zebrać podsumowanie CPU/RAM/datastore, listę datastore'ów oraz inventory VM: nazwę, stan zasilania, guest OS, IP, vCPU, RAM, rozmiar/provisioning i ścieżkę VMX. Dodatkowo skanuje `/vmfs/volumes`, szuka plików `.vmx` i z nich odczytuje szczegóły VM, więc inventory działa także wtedy, gdy `vim-cmd` zwraca zbyt mało danych. Import takiego skanu aktualizuje widok wirtualizatora i tworzy albo aktualizuje VM przypisane do tego wirtualizatora.

Przykład:

```bash
SYS_MON_URL="https://localhost:8080/agent.php" SYS_MON_TOKEN="<token z API i tokeny>" sh agent/sysmon-agent.sh
```

Przykład dla crona na Proxmox:

```bash
SYS_MON_URL="https://adres-portalu/agent.php" SYS_MON_TOKEN="<token z API i tokeny>" SYS_MON_HOST_ROLE="hypervisor" SYS_MON_HYPERVISOR_TYPE="proxmox" SYS_MON_NONINTERACTIVE=1 sh agent/sysmon-agent.sh
```

Przykład dla ESXi:

```sh
SYS_MON_URL="https://adres-portalu/agent.php" SYS_MON_TOKEN="<token z API i tokeny>" SYS_MON_HOST_ROLE="hypervisor" SYS_MON_HYPERVISOR_TYPE="esxi" SYS_MON_NONINTERACTIVE=1 sh sysmon-agent.sh
```

## Agent Windows

`agent/sysmon-agent.ps1` (do pobrania także z `agent.php?download=windows` i z karty „Agent Windows” w `Agenty skanujące`) zbiera dane hosta Windows i wysyła raport JSON do `agent.php` z tokenem o zakresie `ingest`. Działa w Windows PowerShell 5.1 i nowszych.

```powershell
# jednorazowo
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://adres-portalu/agent.php" -Token "smk_..."
# instalacja: zadanie "SysMon Agent" w Harmonogramie zadań co 12 h jako SYSTEM (PowerShell jako administrator)
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://adres-portalu/agent.php" -Token "smk_..." -Install
```

- `-Install` kopiuje agenta do `%ProgramData%\SysMon` i zapisuje adres oraz token w `agent.config.json` z dostępem tylko dla SYSTEM i administratorów (token nie trafia do argumentów zadania). `-Uninstall` usuwa zadanie i konfigurację, `-IntervalHours` zmienia odstęp, `-NoUpload` tylko zapisuje raport, `-SkipCertificateCheck` wyłącza sprawdzanie certyfikatu (domyślnie jest sprawdzany).
- **Jedno źródło kodu zbierającego**: część pliku między znacznikami `# >>> SYSMON-COLLECT` i `# <<< SYSMON-COLLECT` portal wycina i wykonuje przy skanie Windows przez SSH (`scan_windows_script()`), więc agent i skan zdalny zbierają dokładnie to samo. Znaczników nie wolno usuwać ani wcinać kodu między nimi; plik musi zostać w czystym ASCII (Windows PowerShell 5.1 czyta pliki bez BOM jako ANSI).
- Raport JSON przechodzi tę samą normalizację co wynik skanu przez SSH (PowerShell zapisuje listę jednoelementową jako pojedynczy obiekt).

## Urządzenia skanowane zdalnie (Agenty skanujące)

W `Agenty skanujące` można ręcznie dodać urządzenie: typ (ESXi, Proxmox, Linux, Windows, Cisco, MikroTik, FortiGate, inne urządzenie sieciowe przez SNMP), IP, port, typ połączenia (SSH / WinRM / Telnet / API / SNMP), login i hasło. Guzik `Aktualizuj` łączy się z urządzeniem i aktualizuje ewidencję:

| Urządzenie | Połączenie | Co jest zbierane |
|---|---|---|
| Linux | SSH | zdalnie uruchamiany `sysmon-agent.sh` (wszystko co agent: OS, CPU/RAM, partycje, interfejsy, VLANy, porty, usługi, pakiety, konta) |
| ESXi | SSH | j.w. + inventory VM (`vim-cmd`/`esxcli`/`.vmx`), datastore'y, portgrupy z VLANami, sieci VM → VLANy VM |
| Proxmox | SSH / API | j.w. + VM i kontenery (`pvesh` / REST API), storage, sieci, tagi VLAN na kartach VM |
| Windows | SSH (OpenSSH + PowerShell) | system, dyski, interfejsy/VLANy, porty z procesami, usługi, programy, konta lokalne, Hyper-V (VM, vSwitch, VLANy) |
| Cisco IOS/IOS-XE | SSH | wersja/model/serial, VLANy, porty access/trunk, SVI, adresy, ARP, CDP |
| MikroTik | SSH / REST API (RouterOS 7) | identity/model/serial, interfejsy, VLANy, bridge VLAN filtering, adresy, ARP, sąsiedzi |
| FortiGate | SSH / REST API (token) | model/serial/FortiOS, interfejsy, VLANy, adresy, ARP |
| FortiManager / FortiAnalyzer (typ FortiGate) | SSH | model/serial/wersja, interfejsy, trasy, CPU/RAM/dysk, HA, licencja, zarządzane urządzenia |

VLANy są ewidencjonowane w tabeli `vlan_members` (wiele urządzeń na VLAN, wiele VLANów na urządzenie, per interfejs i tryb: access/tagged/native/SVI/portgroup). Widać je w edycji VLANu (`Urządzenia w tym VLANie`) i w edycji urządzenia/VM (`VLANy urządzenia`). Przypisania ze skanu znikają, gdy kolejny skan ich nie potwierdzi; ręczne zostają.

Dodatkowe połączenia:

- **WinRM** (Windows, port 5985 HTTP z szyfrowaniem wiadomości NTLM albo 5986 HTTPS) – ten sam skrypt i zakres co Windows przez SSH, bez instalowania czegokolwiek w Windows. Konto administratora, domenowe jako `DOMENA\login`. Własny klient w PHP (`app/lib/winrm.php`): NTLMv2 + powłoka WinRS; bez Kerberosa.
- **Telnet** (Linux, Cisco, MikroTik, FortiGate) – te same polecenia i zakres co SSH, dla urządzeń bez SSH. Nieszyfrowany: tylko w zaufanej sieci. Własny klient w PHP (`app/lib/telnet.php`), bez dodatkowych programów.
- **SNMP v1 / v2c / v3** (Cisco, MikroTik, FortiGate, „Inne urządzenie sieciowe”) – własny klient w PHP (`app/lib/snmp.php`): v3 z MD5 / SHA / SHA-2 i DES / AES-128/192/256. Zbiera system, model, numer seryjny, firmware, interfejsy, adresy, VLAN-y 802.1Q, ARP i LLDP.

Loginy i hasła skanerów służą wyłącznie skanowaniu: nie pojawiają się w „Dostępach” ani w karcie elementu i nie da się ich podejrzeć.

Hasła są szyfrowane (libsodium) kluczem z `app/storage/scan_secret.key` (tworzony automatycznie, poza gitem) albo ze zmiennej `SYSMON_SECRET_KEY`. Utrata klucza = trzeba ponownie wpisać hasła.

## Widok szczegółów, zużycie i wykresy

Każdy element (wirtualizator, VM, serwer, urządzenie sieciowe, sieć, VLAN) otwiera się w widoku z zakładkami: `Przegląd` (bieżące zużycie + wykresy), panele tematyczne i `Dane i edycja` (formularz).

- **Wirtualizator (ESXi)**: CPU/RAM/datastore/pobór mocy, lista VM z zużyciem, `Sieć wirtualna` (uplink → vSwitch → portgrupa/VLAN → VM), datastore'y z listą VM, czujniki sprzętowe. Agent na ESXi oddaje surowe wyjścia `vim-cmd`/`esxcli`, a parsuje je portal (`app/lib/esxi_parse.php`).
- **VM**: zużycie CPU/RAM/dysków raportowane przez wirtualizator (działa bez agenta w gościu; dyski i IP wymagają VMware Tools), karty sieciowe z portgrupą, vSwitchem, VLANem i adresami.
- **Historia**: każdy skan dopisuje próbki do `metric_samples` (retencja 400 dni) - z nich rysowane są wykresy (zakres 24 h / 7 dni / 30 dni / rok).
- **Powiązania**: adres IP wszędzie linkuje do swojej sieci (`Adresy w sieci` pokazuje wszystkie urządzenia w klasie, także hosty znane tylko z ARP); VLAN pokazuje urządzenia, sieci, połączenia i ścieżki dostępu; w zakładce `Projekty` dowolnego elementu można dopisać projekty (tabela `project_links`, relacja wiele do wielu), a karta projektu pokazuje przypisaną infrastrukturę.

Skan cykliczny (żeby wykresy miały historię) robi usługa `scheduler` z `docker-compose.yml` (kontener `sysmon_scheduler`): co 15 minut, równo o :00/:15/:30/:45, skanuje wszystkie włączone urządzenia. Odstęp zmienia `SCAN_INTERVAL_SECONDS`, log: `docker logs sysmon_scheduler`, stan widać na górze strony `Agenty skanujące`. Ręczny przebieg:

```bash
docker exec sysmon_scheduler php /var/www/app/cli/scan-all.php
```

Strefa czasowa dat i wykresów: zmienna `APP_TZ` (domyślnie `Europe/Warsaw`).

## Powiązania, lokalizacje i dokumentacja elementów

- **Zakładki**: `Przegląd` (gdy jest), potem `Dane i edycja`, `Projekty`, panele tematyczne, `Osoby, licencje`, `Dokumentacja`, `Zdjęcia`, `Konta i dostępy`.
- **Własna nazwa**: każdy element może mieć nazwę nadaną przez użytkownika (pole na górze zakładki `Dane`); skany jej nie nadpisują, a nazwa ze skanu jest pokazywana jako dopisek.
- **Projekty, osoby kontaktowe, licencje**: osobne listy w menu `Projekty` i `Organizacja`; każdy element można przypisać do wielu projektów, osób (z rolą, np. właściciel biznesowy, administrator techniczny, support) i licencji (z terminem ważności i kontaktem do wsparcia).
- **Firmy i serwerownie**: adres, e-mail, telefon, osoby kontaktowe; serwerownia ma mapę OpenStreetMap z wyborem położenia kliknięciem albo wyszukaniem z adresu (wyszukiwanie wysyła adres do usługi Nominatim).
- **Szafy**: zakładka `Układ szafy (U)` rysuje szafę z serwerami i urządzeniami na ich pozycjach U (pola `Pozycja U` i `Wysokość U` w danych serwera/urządzenia). Zdjęcia urządzeń (zakładka `Zdjęcia`, pliki w `app/storage/uploads`) pokazują się w szafie jako pasek z ustawianym kadrem; kliknięcie powiększa.
- **Dostęp do zarządzania**: serwery fizyczne, wirtualizatory i urządzenia sieciowe mają URL panelu (iDRAC/iLO/CIMC, WWW), tryb, login i szyfrowane hasło (pokazywane na żądanie, tylko administratorowi).
- **Urządzenia sieciowe**: przegląd z CPU/RAM, interfejsy z trybem VLAN i ruchem rx/tx, routing, VPN/tunele, agregacje, urządzenia widziane w sieci (ARP, DHCP, tablica MAC), usługi zarządzania, zrzut konfiguracji.
- **Ścieżki dostępu** (`Projekty → Ścieżki dostępu`): wyszukiwarka od/do projektu i graficzny edytor ciągu hopów z opisem metody (routing, tunel SSH, PDMenu...). Druga zakładka szuka drogi od urządzenia do urządzenia po adresacji, VLAN-ach i routingu – patrz „Droga między urządzeniami”.
- **Mapa warstwowa** (`Mapy → Mapa warstwowa`): lokalizacje, serwery, VM, urządzenia, sieci, VLANy, kable, projekty i ścieżki jako przełączane warstwy.
- **Połączenia (kable)**: tryb access/trunk, VLAN access, lista numerów VLANów na trunku, VLAN natywny, rodzaj kabla.

## Projekty, zadania, dokumentacja, karty SIM

- **Projekty** (`app/lib/projects.php`) zastąpiły dawne „Systemy”. Migracja przenosi systemy do projektów i zapisuje w `system_project_map`, który system stał się którym projektem; stare tabele zostają, a stare linki przekierowują. W API działa dawny typ `business_systems` jako alias `projects`.
- **Uczestnicy** projektu: osoby z kont na elementach projektu, z osób kontaktowych i z zadań, z funkcją ze słownika `job_functions`.
- **Zadania** (`app/lib/tasks.php`): projekt, status, priorytet, start, stop (puste = bezterminowe), wiele osób z funkcją każdej z nich, wiele urządzeń (`task_links`), wiele zadań nadrzędnych (`task_dependencies`, bez pętli; strzałki na wykresie), kolejność w projekcie (`sort_order`), wykonanie co 10% i opcjonalne godziny co pół godziny (`start_time`, `end_time`). Przeciąganie na wykresie zapisuje zmiany przez `POST index.php?page=gantt` (`task_gantt_post`). Wykres Gantta: `index.php?page=gantt` i zakładka „Zadania” projektu (`public/assets/gantt.js`, bez zewnętrznych bibliotek).
- **Dokumentacja** (`app/lib/documents.php`): edytor treści bez zewnętrznych bibliotek (`public/assets/records.js`), HTML czyszczony po stronie serwera, załączniki w `app/storage/uploads` do 100 MB na plik (limity w `public/.htaccess`), podgląd tylko zdjęć i PDF – reszta do pobrania.
- **Karty SIM** (`app/lib/sim.php`): jedna karta w jednym urządzeniu; projekty przejmowane z urządzenia; PIN, PUK i hasło APN szyfrowane.

## Uprawnienia, tagi, hasła i akcje zasilania

- **Role**: administrator (wszystko), edytor (edycja i usuwanie), podgląd.
- **Profile uprawnień** (`Ustawienia → Profile uprawnień`): prawa osobno dla każdego rodzaju elementu i lista widocznych menu. Każde konto ma jeden profil.
- **Drugi etap logowania**: kod z aplikacji albo SMS. Ratunek, gdy nie może wejść żaden administrator: `docker exec sysmon_app php /var/www/app/cli/reset-2fa.php adres@email`.
- **Uprawnienia globalne** (strona `Użytkownicy i uprawnienia`): `Widzi hasła`, `Akcje zasilania`, `Zarządza skanami`, `Zarządza użytkownikami`.
- **Ograniczony**: użytkownik widzi tylko elementy z nadanych projektów i tagów. Nadanie ma osobne prawa: podgląd, edycja, usuwanie, hasła, zasilanie.
  - **Projekt** obejmuje przypisane elementy (także dodane później), ich wirtualizatory, serwery, sieci, VLANy, urządzenia na ścieżkach oraz zadania i dokumenty projektu.
  - **Tag** obejmuje elementy oznaczone tagiem. Tagi definiuje się w `Ustawienia → Słowniki → Tagi`, a przypina na górze zakładki `Dane`.
- **Klonowanie uprawnień**: na stronie użytkowników wybierasz osobę źródłową i zaznaczasz, na kogo skopiować.
- **Hasła**: w HTML są zawsze gwiazdki; przycisk `Pokaż` pobiera hasło osobnym żądaniem i wymaga prawa do haseł danego elementu. Hasła kont dostępowych i dostępów do zarządzania są szyfrowane w bazie.
- **Dostępy do zarządzania**: każdy serwer, wirtualizator, urządzenie sieciowe i VM może mieć wiele dostępów (np. API, SSH, iDRAC); dostępy wpisane w `Agenty skanujące` należą tylko do skanera i na tej liście się nie pojawiają.
- **Akcje zasilania** (restart, wyłączenie, włączenie VM): przyciski w nagłówku elementu, z potwierdzeniem przez wpisanie nazwy i dziennikiem (`Dziennik akcji`). Wykonuje je tylko użytkownik z uprawnieniem „Akcje zasilania”.
- Widoki przekrojowe (mapy, ścieżki, dostępy zasobów, agenty) są niedostępne dla użytkowników ograniczonych.

### MikroTik przez SSH: jedno logowanie na cały skan

Skan MikroTika to kilka porcji komend, zrzut konfiguracji i pingi otoczenia – dawniej każda porcja była osobnym logowaniem SSH (6 i więcej w kilkanaście sekund). Część routerów po pierwszym logowaniu odrzuca kolejne („Permission denied” mimo poprawnego hasła), więc skan urywał się w połowie.

Teraz pierwsza komenda loguje się i zostawia połączenie otwarte, a następne korzystają z niego bez ponownego logowania (multipleksowanie połączenia OpenSSH: `ControlMaster`, gniazdo w katalogu tymczasowym kontenera, zamykane na końcu skanu). Jeśli urządzenie tego nie obsługuje albo samo zamyka połączenie po komendzie, skaner wraca do osobnych połączeń – log skanu to odnotowuje.

### Nieudane logowanie SSH: pełna odpowiedź urządzenia w logu

Gdy połączenie albo logowanie SSH się nie uda, log skanu (przycisk „Log” przy urządzeniu) zawiera diagnozę:

- **pełną odpowiedź** klienta SSH / urządzenia z nieudanej próby (bez skracania),
- **rozmowę z serwerem SSH** wykonaną drugi raz bez wysyłania hasła: wersja serwera, klucz hosta, oferowane metody logowania, baner – nie dokłada to nieudanej próby logowania,
- **wniosek**: host nieosiągalny / brak wspólnych algorytmów / urządzenie zerwało połączenie / urządzenie nie oferuje logowania hasłem / hasło odrzucone,
- przy odrzuconym haśle **opis zapisanego hasła bez jego treści** (liczba znaków, spacje na końcach, znaki spoza ASCII) oraz – dla MikroTika – typowe powody: konto z wgranym kluczem SSH (`/ip ssh password-authentication=yes-if-no-key` wyłącza wtedy hasło), ograniczenie adresów konta, brak uprawnienia `ssh` w grupie.

Hasła są szyfrowane i przekazywane do `sshpass` przez zmienną środowiskową bez żadnych zmian, więc znaki specjalne (`!`, `$`, `"`, spacja) nie są modyfikowane. Diagnoza powstaje raz na skan i nie dotyczy akcji zasilania.

## Monitorowanie i powiadomienia

- Dzwonek przy wartości na karcie urządzenia ustawia warunki (`>`, `<`, `≠`) i powiadomienia. Gwiazdka zapisuje wartość wzorcową, z którą porównywany jest każdy następny skan. Całość zbiera strona `Alarmy`.
- `Ustawienia → Powiadomienia`: odbiorcy, sposób (e-mail, SMS, HTTP POST/GET), treść z polami i harmonogram w zapisie crona.
- `E-mail i SMS`: serwer SMTP, token [SMSAPI](https://www.smsapi.pl) i adres portalu. Te dane są tylko w bazie, hasło i token zaszyfrowane.
- Sprawdzanie i wysyłkę uruchamia co minutę kontener `sysmon_scheduler` (`app/cli/notify.php`).

## Skan otoczenia i wykryte hosty

Urządzenie dodane w `Agenty skanujące` z zaznaczonym „Użyj tego urządzenia do skanowania otoczenia” (domyślnie włączone) po każdym skanie sprawdza hosty, które samo już widzi (ARP, dzierżawy DHCP, tablica MAC):

- **ping z urządzenia** (MikroTik, Linux, Proxmox, ESXi, FortiGate po SSH) - osiągalność i TTL z jego punktu widzenia,
- **porty z portalu** - 36 typowych portów TCP, najwyżej 40 hostów na przebieg i każdy adres nie częściej niż raz na 12 godzin; port zapisuje się z informacją „widziany z” i notatką o automatycznym wykryciu,
- **przypuszczenie co do systemu** (TTL, porty, banery, nazwa, producent z MAC) oznaczone jako „przypuszczenie” do czasu potwierdzenia.

Przed odczytem ARP urządzenie wysyła ping na adres rozgłoszeniowy swoich sieci prywatnych (/30–/16, najwyżej 8 sieci; wyłączane w Ustawieniach), żeby zobaczyć także ciche hosty. Port 902 (vmware-auth) rozstrzyga na korzyść ESXi, nawet gdy reszta wygląda na Linuksa.

Host należący do zeskanowanego elementu dostaje z niego pewne dane: system, rodzaj, producenta i model (`app/lib/discovery_sync.php`); wpisy z tym samym adresem MAC są traktowane jako jeden host i dziedziczą powiązanie z elementem (z wyjątkiem adresów VRRP/HSRP i MAC widocznego pod więcej niż 8 adresami). Listy sortuje się kliknięciem nagłówka kolumny.

`Sieć → Scalanie hostów` (`app/pages/hostmerge.php`, `app/lib/hostmerge.php`) łączy duble tego samego urządzenia (ten sam MAC, element albo nazwa) w jeden wpis: dane są uzupełniane i nadpisywane informacją ze skanu, a adresy usuniętych wpisów trafiają do `discovered_host_aliases`, więc skany ich nie odtwarzają.

**Skan głęboki** – znacznik „Skanuj głęboko” przy każdym hoście (domyślnie Nie, zmieniany pojedynczo albo hurtem) i przycisk „Skanuj głęboko teraz” (lista, karta hosta, zakładka Porty elementu). Osobne procesy `app/cli/deep-scan.php` budzone przez harmonogram co minutę; ich liczba, odstęp powtarzania i limit czasu na host są w `Ustawienia`. Zawsze działają sondy wbudowane (ok. 200 portów TCP z banerami, strony WWW i certyfikaty, wersja ESXi z interfejsu VMware, SNMP); jeśli w obrazie jest `nmap`, dochodzi `-sV` na 1000 portów i `-O --osscan-guess`. Ręcznie: `docker exec -u www-data sysmon_app php /var/www/app/cli/deep-scan.php --host=10.0.0.5`.

Zwykły skan nie przegląda całych podsieci, nie dotyka adresów publicznych i nie używa UDP. Nazwy hostów pochodzą z DHCP, statycznego DNS, komentarzy ARP i protokołów sąsiedztwa.

Strona `Sieć → Wykryte hosty` pozwala potwierdzić przypuszczenie (kolejne skany go nie nadpiszą), utworzyć z hosta element (urządzenie sieciowe, serwer, VM), powiązać z istniejącym albo zignorować. Porty elementu z punktami widzenia są w jego zakładce `Porty`.

### Wykryte hosty: firma, projekt, tagi

Na liście „Wykryte hosty” każdemu hostowi można przypisać firmę, projekty i tagi – pojedynczo (formularz w szczegółach hosta)
albo hurtem: zaznacz wiersze i użyj „Zmień hurtem” (przypisz / zmień / usuń). Kolumny „Firma”, „Projekty” i „Tagi” są na liście.

- Host nieznany (bez elementu w ewidencji) zapamiętuje przypisanie w `discovered_host_assignments`; gdy utworzysz z niego element,
  powiążesz go z istniejącym albo skan sam go dopasuje – projekty i tagi przechodzą na ten element.
- Host już będący w ewidencji pokazuje przypisania elementu, a zmiana na liście zmienia sam element (obowiązuje prawo jego edycji).
- Firma jest zapisana przy hoście (`discovered_hosts.company_id`). Elementy ewidencji nie mają własnej firmy – wynika ona z projektu;
  jeśli firma nie jest wskazana wprost, lista pokazuje (szarym) firmę wynikającą z przypisanego projektu.
- Usunięcie projektu, tagu albo firmy sprząta też te przypisania (kod: `app/lib/discovery_assign.php`).

### Szybkie potwierdzanie przypuszczeń

Na liście „Wykryte hosty” dwuklik na „przypuszczenie” (albo na rodzaj / system w wierszu) otwiera okno, w którym można przypuszczenie
potwierdzić tak jak jest albo poprawić rodzaj i system; dla hosta już potwierdzonego jest tam „Cofnij potwierdzenie”.
Kilka hostów naraz: zaznacz wiersze → „Zmień hurtem” → „Rodzaj / system – potwierdź / ustaw i potwierdź / cofnij potwierdzenie”.
Potwierdzone dane nie są nadpisywane przez kolejne skany.

### Dopisanie dostępu do wykrytego hosta

W szczegółach wykrytego hosta jest formularz „Dodaj do skanowania (dostęp SSH / API)”: typ urządzenia i połączenie są podpowiadane
z tego, co skan otoczenia już wie (system, producent, otwarte porty), wystarczy podać login i hasło / token. Host trafia na listę
`Agenty skanujące` z własnym adresem i jest skanowany przy najbliższym przebiegu („Dodaj i skanuj teraz” zleca skan w tle od razu).
Opcjonalnie urządzenie dostaje przypisanie hosta (firma, projekt, system, tagi). Gdy adres jest już skanowany, zamiast formularza
widać stan ostatniego skanu i link do zmiany dostępu.

### Przypisanie ustawione na urządzeniu skanowanym

W formularzu „Dodaj urządzenie do skanowania” można wybrać firmę; po jej wybraniu pojawiają się opcjonalne pola projekt, system
(tylko pozycje tej firmy) i tagi. Po każdym udanym skanie przypisanie dostaje wszystko, co skan znalazł: samo urządzenie w ewidencji,
serwer i maszyny VM wirtualizatora oraz hosty wykryte w otoczeniu (te nieignorowane).

- Przypisanie jest **dopisywane raz** na element (znaczniki w `scan_target_assigned`) – to, co później zdejmiesz ręcznie, nie wraca.
- Zmiana przypisania na urządzeniu zeruje znaczniki: najbliższy skan nada nowe przypisanie wszystkim znalezionym elementom.
- Firma trafia tylko na wykryte hosty bez własnej firmy; elementy ewidencji należą do firmy przez projekt / system.

## Szybki podgląd, wyszukiwarka i połączenia wykryte

- **Szybki podgląd**: ikona oka przy linkach do szczegółów otwiera kartę z najważniejszymi danymi elementu (zamykanie: X, Esc, klik obok).
- **Wyszukiwarka** w górnym pasku (skrót `/`): podpowiada podczas pisania w formie „nazwa :: rodzaj” ze ścieżką w menu; Enter bez wyboru otwiera stronę wyników z miejscem w menu, dopasowaniem i linkami do zakładek. Przeszukuje wszystkie listy, własne nazwy, wykryte hosty, ścieżki dostępu i dane ze skanów (vSwitche, portgrupy, datastore'y, trasy, tunele, dzierżawy DHCP, karty VM). Wyniki respektują uprawnienia.
- **Połączenia wykryte (L2)**: gdy urządzenie sieciowe widzi adres MAC hosta (ARP, tablica MAC, LLDP/MNDP/CDP), zapisywane jest połączenie przez konkretny VLAN albo segment bez tagu, z portem i informacją, czy to jedyny host za portem. Znane elementy są dopisywane do VLANów, między znanymi urządzeniami powstają automatyczne wpisy w `Połączenia (kable)` (ręczne mają pierwszeństwo), a mapa warstwowa rysuje te połączenia i - w warstwie `Wykryte hosty` - hosty jeszcze nieopisane.

## Listy: zaznaczanie, zmiany hurtowe, własne kolumny, eksport

Każda lista z filtrami (`.sysmon-data-table`, obsługa w `public/assets/tables.js`) ma pasek narzędzi:

- **Zaznaczanie** – pole wyboru w każdym wierszu, w nagłówku „zaznacz wszystkie po filtrach”, z Shiftem zakres wierszy.
- **Zmień hurtem** (listy elementów, `app/lib/listtools.php`, `index.php?page=bulk`) – dla zaznaczonych wierszy: dodanie / zdjęcie tagów,
  dopisanie / usunięcie projektu, osoby kontaktowej (z rolą), **zmiana projektu** (nowy zastępuje wszystkie
  dotychczasowe albo tylko jeden wskazany; uwagi / rola przechodzą ze starego przypisania) oraz ustawienie wartości dowolnego pola formularza
  (firma, serwerownia, szafa, status, adres, notatki...; bez nazw, adresów IP, numerów seryjnych i haseł). Każdy wiersz jest sprawdzany
  osobno pod kątem prawa edycji – wiersze spoza uprawnień są pomijane, a komunikat podaje ile zmieniono i ile pominięto.
- **Kolumny** – każdy użytkownik sam wybiera widoczne kolumny, ich kolejność (przeciąganie albo strzałki) i liczbę wierszy na stronę;
- **Strony** – nad i pod tabelą są przyciski z numerami stron (przy wielu stronach: pierwsza, ostatnia i okolice bieżącej) oraz zakres pokazanych wierszy; przy jednej stronie górny pasek się chowa;
  ustawienia zapisują się w bazie (`user_view_prefs`) osobno dla każdej listy i wracają po zalogowaniu na innym komputerze.
- **Eksport** – Excel (`.xlsx`), CSV (średnik, UTF-8 z BOM – otwiera się poprawnie w polskim Excelu) i PDF. Eksportowane są zaznaczone
  wiersze (gdy nic nie zaznaczono – wszystkie po filtrach), w kolumnach i kolejności ustawionej przez użytkownika.
  XLSX i CSV składa serwer (`index.php?page=export`, bez dodatkowych bibliotek), PDF powstaje w przeglądarce (pdfmake z CDN).

Kolumna **Zarządzanie** (serwery, wirtualizatory, urządzenia sieciowe, VM): zielony znak ✓ z listą protokołów, gdy element ma zapisany dostęp
SSH / API / Telnet (lista dostępów elementu albo dostęp skanujący z „Agenty skanujące”), minus gdy nie ma; ostrzeżenie, gdy ostatnie
połączenie skanujące się nie udało. Szczegóły w podpowiedzi po najechaniu.

## Droga między urządzeniami i dostęp między sieciami

`Projekty → Ścieżki dostępu` ma trzy zakładki: **Opisane ścieżki** (ręcznie budowane ciągi hopów, jak dotąd), **Droga między urządzeniami** i **Dostęp między sieciami**.

### Droga między urządzeniami (A → B)

Wpisujesz dwa urządzenia (nazwa albo adres IP; także adres spoza ewidencji) i dostajesz wszystkie drogi, jakie wynikają z danych w bazie – nic nie jest sprawdzane na żywo:

- **bezpośrednio** – oba urządzenia mają adresy w tej samej sieci; osobno pokazywany jest wspólny VLAN (także przy różnej adresacji) oraz porty przełączników, na których adresy są widziane;
- **przez urządzenia pośrednie** – routery, zapory, przełączniki L3, a także serwery i maszyny z adresami w kilku sieciach; tunele punkt–punkt (adres /32 z drugą stroną znaną z adresu albo z trasy) łączą dwa routery tak jak sieć.

Każde urządzenie po drodze dostaje werdykt z własnej tablicy routingu (trasy aktywne z tablicy głównej, najdłuższy pasujący prefiks):

| Status drogi | Znaczenie |
|---|---|
| zgodna z routingiem | każde urządzenie ma sieć celu podłączoną albo trasę, której brama jest następnym urządzeniem tej drogi |
| możliwa – do potwierdzenia | sieci się stykają, ale brakuje danych: urządzenie nieskanowane, host z dwiema kartami (nie wiadomo, czy przekazuje ruch) albo droga nie zaczyna się od bramy sieci źródła |
| niezgodna z routingiem | tablica routingu któregoś urządzenia kieruje ruch inaczej albo nie ma trasy (trasa tylko w dodatkowej tablicy jest opisana jako routing warunkowy) |
| zablokowana ręcznie | na urządzeniu po drodze jest wpis „brak dostępu” |

Dla każdej drogi liczona jest też **droga powrotna** tą samą trasą (routing bywa niesymetryczny). Host z dwiema sieciami jest uznawany za przekazujący ruch, gdy trasa poprzedniego urządzenia albo bramy sieci wskazuje go jako bramę, albo gdy ma wpis ręczny. Znalezioną drogę administrator może jednym przyciskiem **zapisać jako ścieżkę dostępu** i dopisać przy hopach protokoły i uwagi.

Gdy drogi nie ma, strona wyjaśnia dlaczego: w jakich sieciach są oba końce i co o celu mówią routery w sieci źródła (np. „trasa przez tunel X – dalej ślad się urywa, bo drugiej strony nie ma w ewidencji”).

### Dostęp między sieciami (wpisy ręczne)

To, czego nie widać w skanach – reguła zapory, NAT, serwer przekazujący ruch – zapisuje się jako wpis na urządzeniu: **z sieci → do sieci**, kierunek (w jedną stronę albo w obie), **dostęp jest / brak dostępu**, protokół, port i uwagi (tabela `network_access_rules`). Wpis „dostęp jest” potwierdza przejście przez urządzenie niezależnie od routingu, „brak dostępu” zamyka drogę. Sieć po każdej stronie może być „dowolna”; wpis pasuje zarówno do sieci, między którymi urządzenie bezpośrednio przekazuje ruch, jak i do sieci źródła i celu całej drogi.

Wpisy dodaje się w zakładce „Dostęp między sieciami”, z linku „oznacz dostęp ręcznie” przy kroku znalezionej drogi albo z zakładki `Routing` w karcie urządzenia sieciowego. Usunięcie urządzenia albo sieci usuwa wpisy, które na nie wskazują.

Skan MikroTika zapisuje teraz także drugą stronę adresów punkt–punkt (pole `network` adresu /32) – po najbliższym skanie tunele są łączone w pary bez zgadywania z tras.

## Wersje: system, firmware, sprzęt, oprogramowanie i osoba odpowiedzialna

Cel: przy komunikacie o podatności odfiltrować urządzenia z daną wersją i od razu wiedzieć, do kogo to zgłosić.

### Co jest zapisywane

| Co | Gdzie | Skąd |
|---|---|---|
| System i wersja systemu | kolumny `System`, `Wersja systemu` (wirtualizator: `Typ` + `Wersja`) | Linux: `/etc/os-release` (pełny numer wydania, np. Debian 12.5, Ubuntu 22.04.3); Windows: nazwa edycji + numer kompilacji; RouterOS / Cisco IOS, IOS XE, NX-OS, ASA / FortiOS: ze skanu urządzenia; ESXi, Proxmox: wersja + build |
| Firmware | kolumna `Firmware` | serwer: BIOS / UEFI z datą (DMI na Linuksie, `smbiosDump` na ESXi, WMI na Windows); MikroTik: RouterBOOT (z informacją, że czeka nowsza wersja do wgrania); Cisco: bootloader; FortiGate: BIOS |
| Wersja sprzętu | kolumna `Wersja sprzętu` | serwer: wersja produktu i płyta główna z rewizją; MikroTik: rewizja płyty i architektura; Cisco: Version ID i rewizja płyty; maszyna VM: wersja sprzętu wirtualnego (`vmx-NN`, typ maszyny QEMU) |
| Oprogramowanie z wersjami | zakładka `Wersje i oprogramowanie` w karcie, kolumna `Oprogramowanie` na listach | Linux: lista pakietów (dpkg / rpm / apk) rozłożona na rozpoznawane programy + wersje podane przez same programy (`apache2 -v`, `php -v`, …, czyli także kompilacje spoza pakietów) + jądro; Windows: „Programy i funkcje”; MikroTik: doinstalowane pakiety; maszyny na ESXi: VMware Tools |
| Zmiany wersji | zakładka `Zmiany wersji` i historia w karcie | porównanie kolejnych skanów; ręczna zmiana w formularzu też jest notowana |

Skan nadpisuje system i wersję; urządzeniom bez skanu wpisuje się je ręcznie (formularz albo „Zmień hurtem → Ustaw wartość pola”). Maszyna znana tylko z wirtualizatora pokazuje szarą nazwę systemu gościa – dokładną wersję zapisuje dopiero skan agentem.

Agent wysyła teraz pełną listę pakietów (limit 6000 zamiast 1000 – wcześniej lista urywała się alfabetycznie, zanim doszła np. do `php` czy `sudo`). Skan, który nie odczytał pakietów, nie kasuje ostatniej znanej listy ani wykrytego oprogramowania.

### Strona „Wersje i oprogramowanie” (`Aplikacje → Wersje i oprogramowanie`)

- **Systemy, firmware i sprzęt** – jeden wiersz na urządzenie (sieciowe, serwery, wirtualizatory, maszyny VM): producent, model, wersja sprzętu, system, wersja, firmware, numer seryjny, osoba odpowiedzialna z kontaktem, systemy biznesowe. Filtr pod każdą kolumną, np. „cisco” w `Producent` i „15.2” w `Wersja systemu`.
- **Oprogramowanie** – jeden wiersz na program na urządzeniu: produkt, wersja, pakiet, czy usługa działa, osoba odpowiedzialna.
- **Zestawienie wersji** – ile urządzeń ma dany system / sprzęt z firmware / program w danej wersji; liczba prowadzi do listy tych urządzeń.
- **Szukaj w pakietach** – wyszukiwanie po nazwie (i fragmencie wersji) we wszystkich pakietach wszystkich hostów, także tych spoza rozpoznawanych programów (np. `libwebp`, `log4j`).
- **Zmiany wersji** – co i kiedy się zmieniło (aktualizacja, nowy program, usunięty program).

Na Linuksie rozpoznawanych jest ok. 85 programów (serwery WWW, bazy, środowiska, kontenery, poczta, DNS/DHCP, VPN, monitoring oraz biblioteki istotne przy podatnościach: OpenSSL, glibc, curl, xz, Log4j, sudo, polkit). Listę rozszerza się w `versions_catalog()` w `app/lib/versions.php`.

### Osoba odpowiedzialna za utrzymanie

Pole `Osoba odpowiedzialna` (osoba z „Osoby kontaktowe”) mają urządzenia sieciowe, serwery, wirtualizatory i maszyny VM. Widać ją w kolumnie list, w nagłówku karty („Odpowiada: …” z e-mailem i telefonem) i przy każdym wierszu strony wersji.

Hurtem ustawia się ją na dwa sposoby:

- na liście danego typu: zaznacz wiersze → `Zmień hurtem` → „Osoba odpowiedzialna – ustaw / wyczyść”,
- na stronie wersji (różne typy urządzeń naraz, np. po odfiltrowaniu wersji): zaznacz wiersze → `Zmień hurtem`.

Wirtualizator bez własnej osoby pokazuje osobę serwera, na którym działa. Karta osoby ma zakładkę „Odpowiada za utrzymanie” z jej urządzeniami; usunięcie osoby zostawia urządzenia bez osoby odpowiedzialnej.

## API i tokeny

`API i tokeny` w menu (tylko administrator). API służy innym systemom do odczytu i zapisu ewidencji oraz agentom i sondom do wysyłania wyników skanów.

### Tokeny

- Każdy klient (zespół, system, agent, sonda) dostaje własny token z zakresami: `read` (odczyt), `write` (dodawanie i zmiana elementów), `ingest` (wysyłanie skanów). Agentowi wystarczy `ingest`. Sondy mają własny zakres `probe` – ich tokeny powstają razem z sondą.
- Token widać **raz**, zaraz po utworzeniu. W bazie leży tylko jego skrót SHA-256, więc zgubionego tokenu nie da się odczytać – odwołuje się go i tworzy nowy.
- Token można odwołać i nadać mu termin ważności. Lista pokazuje ostatnie użycie (czas, adres) i licznik; dziennik pokazuje każde żądanie, także odrzucone (wpisy starsze niż 90 dni są usuwane).
- Token wysyła się w nagłówku `Authorization: Bearer <token>` (albo `X-Api-Token`). Nigdy w adresie URL.
- Token daje dostęp do całej ewidencji – nie podlega ograniczeniom zakresu użytkowników ani filtrowi globalnemu.

### Adresy (`/api.php/v1/...`)

| Żądanie | Zakres | Co robi |
|---|---|---|
| `GET /ping` | dowolny | sprawdza token |
| `GET /types` | read | typy elementów i ich pola |
| `GET /{typ}`, `GET /{typ}/{id}` | read | lista / jeden element; filtry `pole=wartość`, `q`, `updated_since`, `external_id` (+ `source`), `limit`, `offset` |
| `POST /{typ}` | write | tworzy albo – z `external_id` lub `match` – aktualizuje istniejący element |
| `PATCH /{typ}/{id}` | write | zmienia podane pola |
| `GET /devices` | read | urządzenia z systemem, wersją, firmware, sprzętem i osobą odpowiedzialną |
| `GET /software` | read | wykryte oprogramowanie (`product`, `version`, `category`, `entity_type`) |
| `GET /version-changes` | read | zmiany wersji (`since`) |
| `POST /scans/host` | ingest | wynik skanu hosta w formacie agenta (XML albo JSON) |

Typy i pola są te same co w formularzach panelu. Przez API nie są dostępne hasła, klucze, konta na urządzeniach ani raporty agentów; elementów nie da się usuwać (usuwanie ze sprzątaniem powiązań jest w panelu).

### Synchronizacja z innym systemem

- **`external_id`**: identyfikator elementu w obcym systemie. Jest zapisywany razem ze źródłem tokenu, więc dwa zespoły mogą używać tych samych numerów. Kolejny `POST` z tym samym `external_id` aktualizuje ten sam element. Każdy element zwraca swoje identyfikatory w `external_ids`.
- **`match`**: lista pól (np. `["name"]`, `["management_ip"]`), po których szukać elementu, który już jest w ewidencji – np. utworzonego przez skan. Bez tego pierwsza synchronizacja dublowałaby urządzenia znane ze skanów.
- **`updated_since`**: elementy zmienione od podanej chwili. Znacznik odświeża baza przy każdej zmianie wiersza (skan, formularz, API), więc urządzenia skanowane cyklicznie pojawiają się w każdej synchronizacji przyrostowej.
- **Konflikty**: obowiązuje ostatni zapis. Pola uzupełniane przez skany (system, wersja, zużycie) zostaną nadpisane przy następnym skanie urządzenia. Zmiana systemu lub wersji przez API trafia do historii wersji.

### Agent i `agent.php`

`agent.php` przyjmuje dane tylko z ważnym tokenem o zakresie `ingest`. Agent wysyła go ze zmiennej `SYS_MON_TOKEN` – w nagłówku, a starsze wersje agenta w treści raportu, więc wystarczy podmienić wartość zmiennej w cronie. Token uwierzytelnia nadawcę i nie jest zapisywany z raportem; host rozpoznawany jest po stałym identyfikatorze agenta. Wymaganie można czasowo wyłączyć na stronie `API i tokeny` (na czas przepinania agentów). Skany uruchamiane z panelu przez SSH nie korzystają z `agent.php`.

## Podatności (CVE): kolumna Alert / Warning / OK

Listy urządzeń sieciowych, serwerów, wirtualizatorów i maszyn VM mają kolumnę **CVE**: status z bazy NVD dla wersji systemu i oprogramowania urządzenia, z baz poprawek Debiana, Ubuntu, Red Hata (RHEL / CentOS / Rocky Linux) i AlmaLinux dla pakietów hosta oraz ostrzeżenie o systemie bez wsparcia producenta. Kliknięcie znaczka otwiera okno: co to za podatność, jakie jest zagrożenie (ważność, aktywne wykorzystywanie wg CISA KEV, wektor CVSS opisany po polsku) i jak ją usunąć (wersja naprawiona, zalecenie, odsyłacze do biuletynów). Przegląd: `Aplikacje → Wersje i oprogramowanie → Podatności (CVE)`.

- **Pobieranie** (`app/lib/cve.php`, `app/cli/cve-sync.php`): harmonogram raz na godzinę sprawdza, czy coś jest do pobrania; baza produktu odświeża się co 24 h (ustawienie) albo po „Pobierz teraz”. Pobierane są tylko produkty obecne w ewidencji (`cve_feeds`), a do NVD idzie wyłącznie nazwa produktu (`virtualMatchString=cpe:2.3:o:mikrotik:routeros`) – **wersje urządzeń nie są wysyłane**, dopasowanie jest lokalne. Bez klucza API NVD obowiązuje limit 5 zapytań / 30 s (program robi przerwy); klucz można wpisać w panelu. Ręcznie: `docker exec sysmon_scheduler php /var/www/app/cli/cve-sync.php --all`.
- **Statusy**: Alert = potwierdzona podatność o ważności wysokiej / krytycznej albo aktywnie wykorzystywana; Warning = mniejsza ważność albo „do weryfikacji”; OK = sprawdzono, brak trafień; „czeka na bazę” / „nie sprawdzono” = brak danych (nigdy nie udają OK – także gdy NVD nie zna produktu).
- **„Do weryfikacji”** (żeby NVD nie generowało fałszywych alarmów): wpis „wszystkie wersje” bez wersji naprawionej starszy niż 2 lata, data zamiast numeru wersji, warunek „tylko na wybranym sprzęcie / systemie” niepasujący do urządzenia, znana tylko linia wersji. ESXi: kompilacje wydań podstawowych (GA) są rozpoznawane po numerze i oceniane pewnie; pozostałe – po linii wersji.
- **Decyzje**: nie dotyczy / zabezpieczone inaczej / ryzyko zaakceptowane, per urządzenie albo dla wszystkich urządzeń (`cve_reviews`); rozpatrzona podatność nie wpływa na status.
- **Pakiety RHEL i CentOS** (`app/lib/cve_distro.php`): biuletyny Red Hata w formacie OVAL (`security.access.redhat.com/data/oval/v2/RHEL<n>/rhel-<n>.oval.xml.bz2`, klucz bazy `distro:rhel:<n>`, wspólny dla RHEL, CentOS i Rocky Linux tego wydania). Dla wydania po końcu wsparcia pobierany jest plik `rhel-<n>-els` – zawiera też poprawki z płatnego ELS, dzięki czemu widać podatności, których CentOS już nie załata (oznaczane „bez poprawki dla CentOS”, liczone do statusu). Porównanie wersji: algorytm `rpmvercmp` (`cve_rpm_vercmp`, epoka porównywana, gdy podają ją obie strony); pakiety przebudowane przez CentOS (`….el7.centos.2`) są wyrównywane do numeracji RHEL (`cve_rpm_centos_align`); pakiety z modułów porównywane tylko z poprawkami swojego strumienia; biuletyny `kernel-alt` (inne architektury) i pakiety pomocnicze jądra są pomijane. Agent wysyła `nazwa [epoka:]wersja-wydanie pakiet_źródłowy moduł`.
- **Pakiety AlmaLinux i Rocky Linux** (`app/lib/cve_distro.php`): AlmaLinux ma własną bazę OVAL (`security.almalinux.org/oval/org.almalinux.alsa-<n>.xml.bz2`, klucz `distro:alma:<n>`, wydania 8–10) w układzie Red Hata – czyta ją ten sam parser (`cve_redhat_parse`), zapis w `cve_distro_store_rpm`. Rocky Linux jest oceniany bazą Red Hata (`distro:rhel:<n>`, `cve_distro_of()` zwraca `rebuild`): własny OVAL Rocky (`dl.rockylinux.org/pub/oval`) stoi od 2025-03-31, a eksport OSV pomija pakiety (ta sama lista pakietów Rocky 9: OSV 266 CVE, Red Hat 373). Dla przebudowy numer kompilacji modułu (`.module+el8.10.0+NNNN+hash`) jest przed porównaniem obcinany (`cve_rpm_module_base`). CentOS Stream nie jest sprawdzany.
- **Koniec wsparcia systemu** (`app/lib/cve_eol.php`): wbudowany kalendarz (CentOS, CentOS Stream, RHEL, AlmaLinux, Rocky, Debian, Ubuntu, Windows Server, Windows 7–10, ESXi). System po terminie = jedno ostrzeżenie w raporcie (`$report['eol']`, pseudo-identyfikator decyzji `EOL`, tylko dla jednego urządzenia), do 180 dni przed terminem – sama informacja. Tabelę trzeba uzupełniać przy nowych wydaniach.
- **Pakiety Debiana i Ubuntu** (`app/lib/cve_distro.php`): dystrybucje łatają błędy bez zmiany numeru wersji programu, więc pakiety nie są porównywane z NVD, tylko z bazą poprawek dystrybucji – Debian Security Tracker (jeden plik JSON ~100 MB czytany strumieniowo, dopasowanie po pakiecie źródłowym) i Ubuntu OVAL (`com.ubuntu.<wydanie>.pkg.oval.xml.bz2`, po pakiecie binarnym, z oceną CVSS). Pliki są pobierane w całości, lista pakietów hosta nigdzie nie jest wysyłana. Wynik = podatności z wydaną poprawką, której host nie ma (`cve_distro_fixes` → ocena hosta w `cve_host_cache`, liczona ponownie po skanie hosta albo odświeżeniu bazy). Jądro Debiana oceniane jest po najnowszym pakiecie `linux-image-…`; jądro Ubuntu nie jest oceniane. Agent podaje pakiet źródłowy i nazwę kodową wydania (starszy agent = wynik niepełny, okno o tym informuje). Lista CISA KEV pobierana jest osobno (`cve_kev`). Debian nie podaje ocen – opcja „Dociągaj z NVD ocenę i opis” (domyślnie wyłączona) pyta NVD o numery znalezionych CVE.
- **Nie są sprawdzane**: pakiety innych dystrybucji (CentOS Stream, Oracle Linux, SUSE, Alpine), podatności bez wydanej poprawki, system Windows (brak poziomu poprawek w skanie), maszyny znane tylko z wirtualizatora. Mapa „produkt → identyfikator NVD”: `cve_os_product()`, `cve_software_map()`, `cve_windows_map()`.
- API: `GET /v1/vulnerabilities` oraz pole `cve` w `GET /v1/devices`.

## Dokumentacja API i Pomoc w panelu

- **`Ustawienia → API → Dokumentacja API`** – lista wszystkich operacji w stylu Swaggera: opis, parametry, wymagany zakres tokenu, przykład odpowiedzi, błędy oraz przykłady żądań w curl, PHP, Pythonie, JavaScripcie i PowerShellu (przełącznik języka; typ elementu wybiera się z listy i przykłady się do niego dopasowują). „Wypróbuj” wykonuje żądanie z przeglądarki tokenem wpisanym na stronie (token zostaje tylko w tej karcie i jest wysyłany wyłącznie do tego portalu). Specyfikacja **OpenAPI 3** do Swagger UI / Postmana: przycisk na stronie albo `GET /api.php/v1/openapi.json`. Opis operacji jest w jednym miejscu – `apidocs_operations()` w `app/lib/apidocs.php`; nową ścieżkę API trzeba dopisać także tam.
- **`Pomoc`** – dokumentacja użytkownika z podziałem na tematy (pierwsze kroki, ewidencja, listy, skanowanie, agent, sondy, wykryte hosty, wersje, sieć, ścieżki, mapy, dostępność, uprawnienia, zasilanie, API, ustawienia, rozwiązywanie problemów). Tematy to pliki Markdown w `app/help/` (`NN-nazwa.md`: pierwsza linia `# Tytuł`, druga – komentarz `<!-- grupa: … | strony: … | opis: … -->`); dodanie pliku dodaje temat bez zmian w kodzie. Ikona `?` w górnym pasku otwiera temat pasujący do bieżącej strony.
- **Wyszukiwarka** w górnym pasku przeszukuje też Pomoc (z odmianą słów) i opis operacji API.

## Sondy: skan sieci, których portal nie widzi

Sonda to mała maszyna (VM, kontener, Raspberry Pi) podłączona do sieci, do której serwer nie ma dostępu. Uruchamia **ten sam silnik skanów** co portal (`app/cli/probe.php`, bez bazy), a wyniki odsyła przez API. Połączenia są tylko wychodzące: sonda → portal (HTTPS), więc portal nie musi widzieć tamtej sieci.

1. `Ustawienia → Agenty → Agenty skanujące → Sondy → Dodaj sondę` – powstaje sonda i jej token (zakres `probe`, widoczny raz).
2. Na maszynie sondy: skopiuj projekt, wpisz adres portalu i token w `docker-compose.probe.yml`, uruchom `docker compose -f docker-compose.probe.yml up -d --build`. Bez Dockera: `SYSMON_URL=… SYSMON_PROBE_TOKEN=… php app/cli/probe.php` (PHP z curl, `ssh`, `sshpass`).
3. Przy urządzeniach z tamtej sieci wybierz w formularzu „Kto skanuje: Sonda …”.

- Sonda co 30 s pyta portal o zlecenia: „Aktualizuj” / „Zapisz i skanuj” z panelu oraz skan cykliczny (to samo okno co harmonogram portalu, domyślnie 15 minut). Harmonogram portalu pomija urządzenia sond.
- Obsługiwane są wszystkie typy urządzeń (Linux, ESXi, Proxmox, Windows, Cisco, MikroTik, FortiGate) i skan otoczenia: portal wskazuje hosty widziane przez urządzenie, sonda pinguje je z urządzenia i sprawdza porty ze swojej sieci (te same ograniczenia co zwykle: tylko prywatne adresy, porty najwyżej raz na 12 h).
- **Hasła**: domyślnie są w portalu (zaszyfrowane) i jadą do sondy z każdym zleceniem. Opcja „Hasło trzymane tylko na sondzie” usuwa hasło z portalu – sonda bierze je z pliku `SYSMON_PROBE_SECRETS` (`{"nazwa albo adres": {"username": "…", "password": "…"}}`); wpis z pliku ma zawsze pierwszeństwo.
- Stan sondy (połączona / brak połączenia od…) widać na liście. „Nowy token” unieważnia poprzedni; usunięcie sondy odwołuje token i wyłącza jej urządzenia.
- Akcje zasilania (restart, wyłączenie) wykonuje nadal portal – dla urządzeń osiągalnych tylko przez sondę nie zadziałają.

## Filtr globalny: firma / projekt / system / tagi

W górnym pasku, za wyszukiwarką, są cztery pola wielokrotnego wyboru: Firma, Projekt, System, Tagi (domyślnie „wszystkie”).
Wybór stosuje się po zamknięciu listy (albo przyciskiem „Zastosuj”) i od tej chwili automatycznie zawęża wszystkie listy elementów,
pulpit, wykryte hosty, agenty skanujące, wyszukiwarkę, mapy, mapę warstwową i dostępy zasobów. Nad treścią każdej strony widać
pasek „Widok zawężony do: …” – pojedynczą pozycję zdejmuje się kliknięciem, „pokaż wszystko” wyłącza filtr.

- W jednym polu wystarczy pasować do którejkolwiek wybranej pozycji; między polami trzeba pasować do wszystkich.
- Firma / projekt / system: elementy do nich przypisane oraz infrastruktura, na której stoją (wirtualizator i serwer maszyny,
  sieci, VLAN-y, szafa, serwerownia). Tag: dokładnie elementy z tym tagiem.
- Tabele podrzędne (interfejsy, konta, partycje, sieci WiFi, dostępy) idą za elementem nadrzędnym; licencje, ścieżki dostępu,
  dziennik akcji i użytkownicy nie są filtrowani.
- To filtr widoku w bieżącej sesji, nie uprawnienie: karta elementu spoza filtra nadal się otwiera (kod: `app/lib/scopefilter.php`).

## Ustawienia: przechowywanie historii

`Ustawienia` (tylko administrator, `app/lib/settings.php`) – żeby historia nie zapychała bazy:

- wartości domyślne w dniach (0 = bez limitu) dla wykresów zużycia, historii dostępności i dziennika akcji,
- **wyjątki dla projektów i tagów** – np. projekt „Produkcja” 730 dni, tag „test” 14 dni; wyjątek zastępuje wartość domyślną,
  a przy kilku pasujących obowiązuje najdłuższy okres,
- przerzedzanie wykresów zużycia: po zadanej liczbie dni zostaje jedna próbka na godzinę,
- liczba przechowywanych przebiegów skanów (z logiem) na urządzenie,
- podgląd zajętości: liczba wierszy, rozmiar, przyrost na dobę i szacowany rozmiar docelowy; przycisk „Uporządkuj teraz”.

Porządkowanie uruchamia się samo raz na dobę razem z harmonogramem skanów.

## Historia dostępności (pole „Stan”)

Każdy skan zapisuje, czy element w tej chwili odpowiadał (`app/lib/availability.php`, tabela `availability_spans` – okresy, nie pojedyncze próbki):
udany skan = działa, timeout / odmowa połączenia = nie odpowiada, błąd logowania = odpowiada (z opisem), VM według stanu zasilania z wirtualizatora,
interfejsy według stanu łącza, wykryte hosty według pingu. Nieudany skan wirtualizatora nie oznacza awarii VM – w historii zostaje szara przerwa „brak sprawdzenia”.

- Na listach (VM, wirtualizatory, serwery, urządzenia sieciowe, interfejsy) w polu **Stan** jest bieżący stan i pasek z ostatnich 24 h
  (zielony – działał, czerwony – nie odpowiadał, szary – brak sprawdzenia) z procentem dostępności.
- W szczegółach elementu zakładka **Dostępność**: zakres 24 h / 7 dni / 30 dni, oś czasu, lista przerw (od–do, czas trwania, powód) i tabela okresów.
- Paski są też przy dostępach skanujących („Agenty skanujące”) i wykrytych hostach.
- Okres przechowywania ustawia się w „Ustawienia” (domyślnie i wyjątkami dla projektów / tagów).

Lista VLAN-ów pokazuje w kolumnie „Urządzenia”, na których elementach dany VLAN występuje (urządzenia sieciowe, wirtualizatory,
serwery, maszyny VM – z liczbą interfejsów; po najechaniu tryb portów). Szczegóły port po porcie są w zakładce „Urządzenia” VLAN-u.

## Sieci WiFi

`Sieć → Sieci WiFi` oraz zakładka **WiFi** przy urządzeniu sieciowym (`app/lib/wifi.php`): sieci (SSID) z pasmem, zabezpieczeniami,
VLAN-em / mostem, nadajnikami (interfejs radiowy, BSSID, kanał, częstotliwość, moc, stan), punktami dostępowymi kontrolera i podłączonymi klientami
(MAC, IP i nazwa z dzierżaw DHCP, sygnał, prędkość; znane elementy są podlinkowane). Sieci pokazują się też przy swoim VLAN-ie i sieci IP.

- **Skan dopisuje sieci sam**: MikroTik – CAPsMAN (`/caps-man`), nowy sterownik (`/interface wifi`, `wifiwave2`) i klasyczny (`/interface wireless`),
  konfiguracja ze zrzutu `/export` (SSH) albo z REST (API), klienci z tablic rejestracji; FortiGate – `wireless-controller vap` (API lub zrzut konfiguracji);
  Cisco IOS – bloki `dot11 ssid`. Sieci z już zapisanych zrzutów konfiguracji zostały odczytane od razu, bez łączenia się z urządzeniami.
- Sieć rozpoznawana jest po parze urządzenie + SSID. Skan aktualizuje dane techniczne i nie rusza hasła ani notatek; sieć, która zniknęła z konfiguracji,
  jest usuwana, a jeśli ma wpisane hasło, notatkę, tag albo projekt – zostaje jako wyłączona.
- **Haseł sieci skan nie pobiera** (zrzuty konfiguracji są bez wartości wrażliwych). Hasło można wpisać ręcznie – jest szyfrowane, w HTML tylko gwiazdki,
  odkrycie przyciskiem „Pokaż” wymaga uprawnienia do haseł urządzenia.
- Sieć można też dodać ręcznie (przycisk „Dodaj sieć WiFi” w zakładce urządzenia) – np. dla punktów dostępowych, których skan nie obejmuje.

## Usuwanie bez śmietnika

Usunięcie elementu (`app/lib/cleanup.php`) usuwa wszystko, co należało wyłącznie do niego – także dla elementów podrzędnych usuwanych kaskadowo
(serwer → wirtualizatory → VM → aplikacje; urządzenie sieciowe → interfejsy i sieci WiFi): wykresy zużycia, historię dostępności, zdjęcia (z plikami),
dostępy do zarządzania, własne nazwy oraz przypisania do projektów, tagów, osób i VLAN-ów.

Zostają zasoby współdzielone (VLANy, sieci IP, projekty, tagi, osoby, licencje, wykryte hosty – znika tylko powiązanie), hop ścieżki dostępu zostaje
jako opis z nazwą elementu, dziennik akcji zostaje jako ślad audytowy. Dostęp skanujący powiązany z usuwanym elementem jest **wyłączany i odpinany**
(z zachowaniem danych logowania) – inaczej następny skan odtworzyłby usunięty element; komunikat po usunięciu o tym informuje.

W „Ustawienia → Ogólne → Porządek po usuniętych elementach” można sprawdzić i usunąć wpisy osierocone (wskazujące na elementy, których już nie ma);
to samo wykonuje się automatycznie raz na dobę razem z porządkowaniem historii.

**Firma i projekt.** Przed usunięciem pokazuje się ekran z podglądem: co zniknie razem z wpisem, a co zostanie i dlaczego.
Razem z projektem / firmą usuwane są elementy (serwery, wirtualizatory, VM, urządzenia sieciowe, aplikacje, zadania projektu),
które należą **wyłącznie** do usuwanych projektów. Element przypisany także do innego projektu – albo taki, którego element podrzędny
(np. VM na serwerze) należy gdzie indziej – zostaje i traci tylko to przypisanie. Zasoby wspólne (VLANy, sieci, szafy, osoby, licencje) nie są usuwane razem z projektem.
Przy firmie znikają dodatkowo jej projekty, serwerownie z szafami, sprzęt stojący w tych szafach (o ile nie należy do cudzego projektu), sieci i osoby kontaktowe.
Dla projektu jest też wariant „usuń tylko wpis, elementy zostaw".

## Agenty: stały identyfikator, usuwanie i blokada

Każdy agent przedstawia się stałym identyfikatorem (`agent_uid`): UUID systemu na ESXi, `machine-id` + MAC karty na Linuksie (klon maszyny dostaje inny),
UUID komputera na Windows, a w ostateczności wylosowany identyfikator zapisany na hoście (`SYS_MON_AGENT_ID` pozwala go narzucić).
Po nim portal rozpoznaje host – ponowne zgłoszenie albo ponowne dodanie urządzenia **nadpisuje** stary wpis zamiast tworzyć duplikat,
a wspólny token na wielu hostach nie skleja ich już w jeden wiersz.

- Na liście „Agenty (raporty...)” jest kolumna „ID agenta” i przycisk **Usuń**. Usunięty agent trafia na listę zablokowanych: jego dane są odrzucane
  (odpowiedź 403 `agent_blocked`), nawet jeśli skrypt dalej działa w cronie hosta; agent wypisuje wtedy na hoście, co zrobić.
- Raport agenta znika też automatycznie (z blokadą), gdy usuniesz element, do którego należał (VM, serwer, wirtualizator), albo urządzenie z listy skanowania.
- Blokadę zdejmuje przycisk „Odblokuj”, ręczne „Aktualizuj” przy urządzeniu albo ponowne dodanie urządzenia do skanowania. Skan z harmonogramu jej nie zdejmuje.
- Starsze wersje agenta (bez identyfikatora) są rozpoznawane i blokowane po nazwie hosta (przy nazwie domyślnej `localhost` – po nazwie i adresie IP).

## Skany w tle

„Zapisz i skanuj” oraz „Aktualizuj” w „Agenty skanujące” nie wykonują już skanu w trakcie żądania – tylko go zlecają (`scan_targets.scan_requested_at`),
a strona wraca od razu. Zlecenia wykonuje harmonogram (`app/cli/scheduler.php` w kontenerze `sysmon_scheduler`): sprawdza kolejkę co kilka sekund
(`SCAN_QUEUE_TICK_SECONDS`, domyślnie 5) i jak dotąd skanuje wszystkie włączone urządzenia co `SCAN_INTERVAL_SECONDS`. W kolumnie „Status” widać
„w kolejce” / „skanuje…”, a strona sama się odświeża po zakończeniu. Gdy harmonogram nie działa, panel to wykrywa i wykonuje skan od ręki, jak dawniej.
