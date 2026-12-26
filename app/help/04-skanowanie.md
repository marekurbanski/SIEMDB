# Skanowanie urządzeń
<!-- grupa: Skanowanie | strony: agent_hosts, agent_add | opis: Dodawanie urządzeń do skanowania przez SSH, WinRM, Telnet, API albo SNMP, harmonogram, log i hasła. -->

`Agenty skanujące` to miejsce, w którym wskazujesz urządzenia, a system sam łączy się z nimi i uzupełnia ewidencję: sprzęt, system i wersje, interfejsy, VLAN-y, adresy, maszyny wirtualne, sąsiadów w sieci. Skan tylko czyta dane – nie zmienia konfiguracji urządzeń.

## Dodanie urządzenia

Formularz otwiera się z menu `Ustawienia → Agenty → Dodaj urządzenie` albo przyciskiem nad listą; zapis i **Anuluj** wracają do listy. Na dole edycji hosta z Linuksem są też narzędzia bezpieczeństwa ([SIEM](help:siem)). Pod listą urządzeń jest tabela **Raporty z hostów** – to wynik skanów i agentów, nie ustawienia.

**Prosto z karty elementu.** Urządzenie sieciowe, serwer fizyczny, wirtualizator i maszyna VM mają w zakładce **Przegląd** kartę **Skanowanie tego urządzenia**: wybierz rodzaj i połączenie, wpisz login i hasło, a element trafia tu z adresem zarządzania i jest od razu do niego przypięty. Gdy dostęp już istnieje, karta pokazuje jego stan i przycisk **Zmień login i hasło**. Przy serwerach i maszynach jest też odnośnik do agenta, który zamiast hasła sam wysyła wynik do portalu.

Formularz „Dodaj urządzenie do skanowania”:

1. Wybierz **urządzenie** i **połączenie** – port podstawi się sam.
2. Podaj adres, login i hasło (dla API FortiGate – token).
3. Opcjonalnie nazwa, notatki oraz przypisanie: firma, projekt, tagi.
4. **Zapisz i skanuj** zleca pierwszy skan od razu; **Zapisz** tylko dodaje urządzenie.

| Urządzenie | Połączenie | Co jest zbierane |
|---|---|---|
| Linux | SSH albo Telnet | system i wersja, CPU/RAM, partycje, interfejsy, VLAN-y, porty, usługi, pakiety, konta lokalne, BIOS i płyta główna |
| VMware ESXi | SSH | to samo oraz maszyny wirtualne, datastore'y, vSwitche i portgrupy z VLAN-ami, czujniki, BIOS hosta |
| Proxmox VE | API albo SSH | maszyny i kontenery, storage, sieci, tagi VLAN na kartach maszyn |
| Windows | SSH (OpenSSH + PowerShell) albo WinRM (port 5985 / 5986) | system, dyski, interfejsy, porty z procesami, usługi, zainstalowane programy, konta, Hyper-V |
| Cisco IOS / IOS-XE | SSH, Telnet albo SNMP | wersja, model, numer seryjny, bootloader, VLAN-y, porty access/trunk, adresy, ARP, CDP |
| MikroTik RouterOS | SSH, API (RouterOS 7), Telnet albo SNMP | wersja, RouterBOOT, pakiety, interfejsy, VLAN-y, adresy, trasy, tunele, DHCP, ARP, sąsiedzi, WiFi, zrzut konfiguracji |
| FortiGate | API (token), SSH, Telnet albo SNMP | model, FortiOS, interfejsy, VLAN-y, adresy, ARP, sieci WiFi |
| FortiManager, FortiAnalyzer (typ „FortiGate”) | SSH | model, numer seryjny, wersja, interfejsy, trasy, CPU, RAM, dysk, tryb HA, licencja, urządzenia zarządzane, konfiguracja |
| Inne urządzenie sieciowe | SNMP | nazwa, opis, producent, model, numer seryjny, firmware, interfejsy z adresami MAC i prędkością, adresy IP, VLAN-y (802.1Q), ARP, sąsiedzi LLDP |

### WinRM (Windows bez SSH)

Windows można skanować przez **WinRM** – zdalny PowerShell, który w systemach serwerowych jest włączony fabrycznie (otwarty port 5985). W `Agenty skanujące` wybierz typ **Windows** i połączenie **WinRM**; port podpowie się sam.

- **Port 5985** (HTTP) – logowanie NTLM; hasło nie idzie przez sieć, a treść każdej wiadomości jest szyfrowana kluczem sesji. **Port 5986** (HTTPS) – szyfruje TLS.
- **Konto**: administrator. Konto domenowe wpisz jako `DOMENA\login`, lokalne samym loginem.
- Zakres danych jest ten sam co przez SSH – uruchamiany jest ten sam skrypt, tylko do odczytu. W Windows nic nie trzeba instalować.
- Jeśli WinRM jest wyłączony (typowo na Windows 10/11): w PowerShell jako administrator `Enable-PSRemoting -Force`.
- „Odrzucił login lub hasło” przy dobrym haśle i koncie lokalnym innym niż wbudowany Administrator oznacza zwykle zdalny UAC (`LocalAccountTokenFilterPolicy`) – użyj konta domenowego albo wbudowanego Administratora.
- Logowanie Kerberos i certyfikatem nie jest obsługiwane; serwer musi przyjmować Negotiate/NTLM (ustawienie domyślne).

### Telnet

Połączenie **Telnet** działa tak samo jak SSH – te same polecenia i ten sam zakres danych – i jest przeznaczone dla urządzeń, które SSH nie mają. Login i hasło podajesz jak przy SSH (na Cisco to samo hasło jest używane do `enable`).

> Telnet nie szyfruje niczego: login, hasło i odczytane dane idą przez sieć jawnym tekstem. Używaj go tylko w zaufanej sieci zarządzającej i tylko wtedy, gdy urządzenie nie obsługuje SSH.

### SNMP

Połączenie **SNMP** czyta standardowe tablice urządzenia (port 161/UDP), więc działa także ze sprzętem, którego system nie zna z nazwy – wybierz wtedy „Inne urządzenie sieciowe (SNMP)”.

| Wersja | Co podać |
|---|---|
| v1, v2c | *community* – wpisz je w polu hasła; login zostaje pusty |
| v3 bez uwierzytelniania | sama nazwa użytkownika |
| v3 z uwierzytelnianiem | użytkownik, hasło i algorytm: MD5, SHA albo SHA-224/256/384/512 |
| v3 z szyfrowaniem | dodatkowo hasło szyfrowania i algorytm: DES, AES-128, AES-192, AES-256 (dla Cisco osobne odmiany AES-192-C / AES-256-C) |

Przez SNMP nie da się odczytać wszystkiego, co przez SSH: brak zrzutu konfiguracji, tuneli, dzierżaw DHCP i sieci WiFi. Jeśli urządzenie ma SSH albo API, wybierz je – SNMP zostaw dla pozostałych.

> Skan niczego nie zmienia, ale konto musi móc się zalogować i odczytać konfigurację. Na MikroTiku konto wyłącznie do odczytu może nie wystarczyć: ping otoczenia wymaga prawa `test`, a zrzut konfiguracji – szerszych uprawnień. Na Linuksie skan próbuje kolejno: konto root, sudo bez hasła, sudo z hasłem konta skanu (log skanu podaje, co zadziałało). Bez żadnego z nich część danych (procesy portów, firewall) będzie niepełna. To, czego konto nie może odczytać, skan pomija i odnotowuje w logu.

## Ten portal jako urządzenie skanujące

Karta **Ten portal** w `Agentach skanujących`. Po zaznaczeniu „Użyj tego portalu jako urządzenia skanującego” portal sam przegląda podane sieci, w tym samym rytmie co skan urządzeń:

1. wysyła ping do każdego adresu (w swojej sieci lokalnej pyta przez ARP, więc widzi też hosty, które na ping nie odpowiadają),
2. czyta nazwy z DNS,
3. sprawdza typowe porty TCP – najwyżej 40 hostów na przebieg, każdy adres nie częściej niż raz na 12 godzin.

Nie loguje się do hostów i nie potrzebuje haseł. Wynik jest w [Wykrytych hostach](help:otoczenie), filtr „Widziane przez: portal SIEMDB”. Host, który przestał odpowiadać, zostaje na liście z brakiem odpowiedzi.

Podaj sieci IPv4 (także publiczne adresy używane wewnątrz sieci) od /20 do /32, najwyżej 16 sieci i 4096 adresów. Sieci własne portal podpowiada sam, gdy działa w sieci hosta. W sieci Dockera (także na macOS i Windows) nie widać adresów MAC ani hostów, które nie odpowiadają na ping.

## Skan na żądanie i harmonogram

- **Aktualizuj** przy urządzeniu zleca skan; wykonuje się w tle w ciągu kilku sekund, a kolumna „Status” pokazuje „w kolejce”, „skanuje…” i wynik. Strona odświeża się sama.
- **Skan automatyczny** obejmuje wszystkie włączone urządzenia co 15 minut (równo o :00, :15, :30, :45). Jego stan widać w nagłówku listy urządzeń. Z tych skanów powstają wykresy zużycia i historia dostępności.
- **Skanów naraz** (`Ustawienia → Ogólne → Skanowanie urządzeń`, domyślnie 4, najwyżej 500): tyle urządzeń portal skanuje jednocześnie, każde w osobnym procesie. Przy wielu urządzeniach pełny przebieg trwa kilka razy krócej. Portal sam zmniejsza tę liczbę, gdy baza nie przyjmie tylu połączeń (limit `max_connections` minus 40).
- **Minimalny odstęp między skanami** (tam samo, domyślnie 10 minut, 0 = bez ograniczenia): automatyczny przebieg pomija urządzenie zeskanowane wcześniej niż tyle minut temu, żeby nie obciążać go zbyt częstymi logowaniami. Ręczne **Aktualizuj** skanuje zawsze od razu.
- Urządzenie z dopiskiem „sonda: …” skanuje sonda stojąca w jego sieci, nie portal – patrz [Sondy](help:sondy).

## Wynik, log i diagnoza

- Kolumna **Powiązanie** wskazuje element ewidencji utworzony albo zaktualizowany przez skan.
- Przycisk **Log** pokazuje przebieg ostatniego skanu krok po kroku.
- Gdy logowanie SSH się nie uda, log zawiera pełną odpowiedź urządzenia, rozmowę z serwerem SSH (wersja, oferowane metody logowania) i wniosek: host nieosiągalny, brak wspólnych algorytmów, hasło odrzucone albo logowanie hasłem wyłączone. Przy odrzuconym haśle log opisuje zapisane hasło bez jego treści (liczba znaków, spacje na końcach).

## Przypisanie ustawione na urządzeniu

Firma, projekt i tagi wybrane w formularzu trafiają na wszystko, co skan znajdzie: samo urządzenie, serwer i maszyny wirtualizatora, hosty z otoczenia.

- Przypisanie jest nadawane **raz** na element – to, co później zdejmiesz ręcznie, nie wraca.
- Zmiana przypisania na urządzeniu powoduje, że najbliższy skan nada je od nowa wszystkim znalezionym elementom.

## Hasła

- Hasła do urządzeń są szyfrowane w bazie kluczem z pliku `app/storage/scan_secret.key`. **Zrób kopię tego pliku** – po jego utracie hasła trzeba wpisać od nowa.
- Znaki specjalne w haśle (`!`, `$`, spacja) nie są zmieniane.
- Loginy i hasła wpisane tutaj służą wyłącznie skanerowi: nie pokazują się w „Dostępach” ani w karcie elementu i nigdzie nie da się ich podejrzeć. Można je tylko zastąpić nowymi. Dostęp, który ma być widoczny dla ludzi, dodaj osobno w [Dostępach](help:uprawnienia).

## Usunięcie urządzenia z listy

Usunięcie wpisu usuwa historię skanów i raport agenta, ale elementy w ewidencji zostają. Odwrotnie: usunięcie elementu z ewidencji **wyłącza** jego dostęp skanujący (z zachowaniem hasła), żeby następny skan nie odtworzył elementu.
