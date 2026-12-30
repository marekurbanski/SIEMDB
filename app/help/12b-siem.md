# Bezpieczeństwo i incydenty (SIEM)
<!-- grupa: Dane i widoki | strony: incidents, siem, netsec | opis: Narzędzia bezpieczeństwa na hostach Linux, OpenSearch Security Analytics, incydenty i zadania z nich. -->

## Jak to działa

Agent na hoście Linux wysyła do portalu nowe wpisy z logów: co minutę, gdy działa z crona (`sysmon-agent.sh --security-install`), albo przy każdym skanie, gdy logi zbiera skan SSH. Portal przekazuje je do rsysloga, ten do Logstasha, a Logstash zapisuje je w OpenSearch. Moduł Security Analytics porównuje je z regułami, a portal co ok. 20 sekund pobiera to, co znalazł, i robi z tego **incydenty**.

Osiem nieudanych logowań SSH z jednego adresu w 5 minut to próba odgadnięcia hasła, a udane logowanie z tego adresu w ciągu 15 minut od takiej serii – incydent krytyczny. Skan SSH z rootem odświeża też kopię agenta zainstalowaną w cronie, więc po aktualizacji portalu nie trzeba jej instalować ponownie. Host, którego portal nie skanuje przez SSH, wymaga ponownego uruchomienia `--security-install`. Liczą się też próby na serwerze, który przyjmuje tylko klucze, i wpisy zebrane przez rsyslog jako „message repeated”. Adres z internetu, który próbuje po kilka haseł na wielu serwerach, jest liczony łącznie. Host wysyłający logi przez rsyslog (bez agenta) ma to samo wykrywanie, a dodatkowo zgadywanie haseł do poczty (Dovecot, Postfix), FTP i centrali Asterisk.

**Instalacja.** `./install.sh` pyta, czy zainstalować SIEM (Enter = tak; przy mniej niż 3 GB wolnej pamięci RAM albo 10 GB miejsca na dysku domyślnie nie). Instaluje wtedy OpenSearch, Logstash i rsyslog na tym samym serwerze, wybiera wolne porty (gdy 514 jest zajęty, proponuje inny) i sam podłącza portal: połączenie z OpenSearch, wysyłanie logów portalu, adres dla urządzeń, czas trzymania logów i detekcję. Później: `./install.sh --siem`. Na osobnych serwerach służą instalatory z katalogu `siem/`.

**Detektory i dzienne indeksy.** Detektor nie pracuje na aliasie wszystkich dni (`siem-linux`), tylko na `siem-detect-linux`, `siem-detect-tools` i `siem-detect-network`. Portal co minutę ustawia te aliasy na najnowszy dzienny indeks. OpenSearch nie dopasowywał nowych wpisów, gdy alias obejmował kilka dziennych indeksów. Wpisy, które trafią do starszego indeksu po zmianie dnia (bardzo spóźnione), nie są sprawdzane przez detektory.

## Narzędzia na hoście

Zakładka **Bezpieczeństwo** serwera lub maszyny wirtualnej pokazuje, co jest na hoście. Administrator zaznacza tam narzędzia.

- **Zaznaczenie narzędzia, którego nie ma, instaluje na hoście dodatkowe pakiety.** Robi to agent, przy najbliższym połączeniu.
- Narzędzie wykryte na hoście jest tylko odczytywane. Przycisk **Skonfiguruj** pozwala agentowi je ustawić.
- Odznaczenie zatrzymuje zbieranie danych. Pakiet zostaje.
- Wyłączony SELinux przechodzi wyłącznie w tryb logowania (permissive). Host trzeba potem zrestartować samemu.
- **WAF** (Apache albo nginx): mod_security z regułami OWASP CRS, wyłącznie w trybie wykrywania (`DetectionOnly`) – niczego nie blokuje. Agent przed przeładowaniem serwera sprawdza konfigurację (`apache2ctl configtest`, `nginx -t`) i cofa zmianę, gdy test nie przejdzie. Trafienia reguł z dziennika błędów serwera idą do SIEM; atak według CRS (reguła 949110) zakłada incydent „mod_security – atak na serwer WWW”. Blokowanie (`SecRuleEngine On`) włącza administrator. Dla nginx moduł jest w repozytoriach Debiana i Ubuntu; na innych dystrybucjach agent zgłosi brak pakietu.
- **Fail2ban**: wykrywa adresy zgadujące hasła SSH i atakujące serwer WWW (jaile Apache i nginx, gdy serwer jest na hoście), tylko zgłasza (`banaction = dummy`) – żadnego adresu nie blokuje, więc nie odetnie skanera portalu ani administratora. Ban z jaili serwera WWW zakłada incydent; ban przy SSH zostaje logiem, bo dubluje regułę „wiele nieudanych logowań SSH”. Fail2ban zainstalowany wcześniej przez administratora jest tylko odczytywany.
- **Zalecane dla tego hosta**: zakładka podpowiada brakujące narzędzia – WAF, gdy na hoście działa Apache albo nginx, a także Fail2ban i auditd. Te same braki widzi analiza AI i proponuje, co włączyć na którym hoście.
- Falco i osquery są tylko w repozytoriach producentów. Wazuh jest tylko odczytywany.

Na hoście z agentem z crona zbieranie trzeba raz włączyć poleceniem pokazanym w tej zakładce (jako root). Host skanowany przez SSH (z portalu, sondy albo agenta relay) nie potrzebuje niczego: przy każdym skanie agent sprawdza uprawnienia w kolejności **konto root → sudo bez hasła → sudo z hasłem konta skanu**, oddaje stan narzędzi i instaluje zaznaczone w tle (wynik pokaże następny skan). Zapisanie zmian zleca od razu skan SSH. Bez roota i bez działającego sudo narzędzia nie są instalowane, a skan zgłasza ostrzeżenie. Hasło trafia tylko na wejście sudo – nie ma go w poleceniu, w logu skanu ani na dysku hosta; nieudana próba nie jest w tym skanie powtarzana (ochrona przed blokadą konta). Działa na Linuksie (także Proxmox); nie działa na ESXi ani w Windows.

### Logi systemowe hosta

Narzędzia to nie wszystko: reguły detekcji Linuksa (logowania SSH, sudo, zmiany kont) potrzebują logów systemowych hosta. Ta sama zakładka **Bezpieczeństwo** pokazuje, czy przychodzą (ostatni wpis w ciągu doby – „przychodzą”), a jeśli nie, podaje polecenia do uruchomienia na hoście jako root: instalują rsyslog, gdy go nie ma, i wysyłają wszystkie logi po TCP na adres rsysloga portalu, z kolejką na dysku hosta (do 256 MB) na czas, gdy portal jest niedostępny. Ostatnie polecenie wysyła wpis testowy. Host jest rozpoznawany po adresie nadawcy, a gdy ten się nie zgadza (NAT, kilka adresów) – po nazwie hosta. Portal sprawdza to przy każdym pobraniu wykryć.

**Czas zdarzeń z innej strefy.** Polecenia wysyłają logi w formacie RFC 5424, z czasem i strefą. Urządzenia i serwery, które wysyłają stary format (RFC 3164, godzina bez strefy), a działają w innej strefie niż SIEM (np. w UTC), dostają czas odbioru zamiast przesuniętego o pełne godziny; różnica w sekundach jest w polu `clock_skew_s`. Wpisy opóźnione z innego powodu (np. z kolejki nadawcy) zachowują swój czas.

### Serwer WWW: skanowanie i ataki (mod_security)

Serwer Apache z mod_security i regułami OWASP CRS może wysyłać swój dziennik błędów do SIEM. Portal robi z niego dwa rodzaje incydentów:

- **Próba skanowania serwera WWW (wejście na adres IP)**, poziom niski. Ktoś otworzył serwer po samym adresie IP albo po nazwie, której serwer nie obsługuje. Tak zwykle zaczynają automatyczne skanery. Ten incydent jest zgłaszany zawsze, także gdy reguły działają od wyższego poziomu.
- **mod_security – atak na serwer WWW**, poziom średni. Reguły CRS uznały żądanie za atak (suma punktów ponad próg, reguła 949110). Ten incydent podlega wybranemu poziomowi reguł.

Jeden otwarty incydent na serwer i rodzaj zbiera kolejne trafienia (licznik, ostatni adres źródłowy i przykładowe żądanie). Pozostałe trafienia reguł CRS zostają zwykłymi logami w SIEM.

Żeby to działało, Apache potrzebuje domyślnej strony dla adresu IP i nieznanych nazw. Ta strona nic nie pokazuje (403/404) i niczego nie blokuje, ale każde żądanie zapisuje jako możliwe skanowanie. Zapisuje też całe żądanie w audit logu mod_security, który zostaje na serwerze. Plik `/etc/apache2/sites-available/000-catchall.conf` (włączenie: `a2ensite 000-catchall`; nazwa zaczyna się od `000`, żeby strona była pierwsza):

```apache
<VirtualHost *:80>
    ServerName catchall.invalid
    DocumentRoot /var/www/catchall
    ErrorLog ${APACHE_LOG_DIR}/catchall-error.log
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,::1,ADRES_PORTALU" "id:1100,phase:1,pass,nolog,ctl:auditEngine=On,ctl:forceRequestBodyVariable=On"
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,::1,ADRES_PORTALU" "id:1101,phase:2,pass,log,severity:NOTICE,tag:'siemdb-catchall',msg:'SIEMDB catchall: request to IP address or unknown host name (possible scan)',logdata:'%{REQUEST_METHOD} host=%{REQUEST_HEADERS.Host} uri=%{REQUEST_URI} ua=%{REQUEST_HEADERS.User-Agent} body=%{REQUEST_BODY}'"
</VirtualHost>
<Directory /var/www/catchall>
    Options None
    AllowOverride None
    Require all granted
</Directory>
```

Dla portu 443 dodaj drugi taki sam blok `<VirtualHost *:443>` z `SSLEngine on`, certyfikatem (np. `ssl-cert-snakeoil`) i regułami o numerach 1102 i 1103. Pusty katalog `/var/www/catchall` trzeba utworzyć. `ADRES_PORTALU` to adres, z którego skanuje portal SIEMDB: jego własne skany nie są wtedy zgłaszane.

Dziennik błędów Apache wysyła do SIEM rsyslog (plik w `/etc/rsyslog.d/`, adres i port rsysloga SIEM z Ustawień → SIEM):

```
module(load="imfile")
ruleset(name="apache_siemdb") {
    action(type="omfwd" target="ADRES" port="PORT" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format")
}
input(type="imfile" File="/var/log/apache2/*error.log" Tag="apache-error:" Facility="local1" Severity="warning" freshStartTail="on" ruleset="apache_siemdb")
```

### Serwer WWW: access.log

mod_security zgłasza tylko żądania, które reguły CRS uznały za atak. Żeby SIEM widział też pobieranie plików i zgadywanie adresów, serwer wysyła dziennik dostępu jako program `apache-access` (albo `nginx-access`). Plik `/etc/rsyslog.d/92-access-siemdb.conf` (adres i port portalu wpisz swoje):

```
module(load="imfile")
ruleset(name="siemdbAccess") {
    action(type="omfwd" target="192.0.2.10" port="5514" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format")
}
input(type="imfile" File="/var/log/apache2/*access.log" Tag="apache-access:" Facility="local1" Severity="info" freshStartTail="on" ruleset="siemdbAccess")
```

Jeśli inny plik rsyslog ładuje już `imfile`, usuń pierwszy wiersz. Parametry adresu z hasłem, tokenem albo sesją są w SIEM zasłaniane. Portal robi z tych logów pięć rodzajów incydentów, osobny dla każdego adresu atakującego:

- **serwer WWW oddał wrażliwy plik**, poziom wysoki, od razu: odpowiedź 200 na `.env`, `.git`, `.inc`, `.md`, kopie, archiwa kopii, klucze i pliki konfiguracji. Strona, która na każdy nieznany adres odpowiada kodem 200, też to wywoła – najlepiej zablokuj takie pliki w serwerze WWW.
- **próba włamania na serwer WWW**, poziom wysoki, domyślnie od pierwszego żądania: w adresie jest ładunek ataku – SQL injection, XSS, wyjście z katalogu, wykonanie poleceń (także Log4Shell i Shellshock w nagłówku przeglądarki), SSRF, SSTI. Gdy to samo żądanie zgłosił mod_security, oba trafiają do jednego incydentu.
- **ataki na serwer WWW z jednego adresu**, poziom średni: szukanie wrażliwych plików, adresów znanych dziur, paneli i API, których serwer nie ma (WordPress, phpMyAdmin, swagger – tylko przy odpowiedzi 4xx), narzędzia skanujące. Domyślnie od 5 żądań w 10 minut.
- **wiele prób logowania na stronie WWW**, poziom średni: domyślnie od 20 żądań POST na stronę logowania albo odpowiedzi 401 w 10 minut.
- **skanowanie adresów serwera WWW**, poziom średni: domyślnie od 30 odpowiedzi 400, 403, 404 lub 405 w 10 minut albo od razu, gdy jeden adres z internetu pyta w minutę o 60 różnych adresów strony (to łapie też strony, które na wszystko odpowiadają kodem 200). Serii nie liczy się dla adresów prywatnych, bo tak wygląda serwer pośredniczący.

Progi zmieniasz w **Ustawienia → SIEM**, w części o reakcjach. Pole `attack_class` w zdarzeniu mówi, co rozpoznano (np. `sqli`, `traversal`, `scanner_tool`).

Wszystkie ataki (także z mod_security i zgadywanie haseł na urządzeniach) mają osobny incydent na każdy adres źródłowy, więc automatyzacja może zablokować każdego atakującego. Z MikroTika SIEM liczy też nieudane zestawienia L2TP i IPsec.

**Próby dostania się do routera i VPN (MikroTik).** Alarm daje osiem nieudanych prób z jednego adresu w 5 minut albo dwadzieścia w godzinę (powolne zgadywanie). Liczone są: złe hasło do routera (Winbox, SSH, WebFig, API, Telnet, FTP), złe hasło użytkownika L2TP, PPTP, SSTP i OpenVPN, zły klucz wspólny IPsec oraz nieudane uwierzytelnienie IKEv2. Udane logowanie po takiej serii to incydent krytyczny – także udane zestawienie VPN. Osobne incydenty poziomu średniego:

- **sondowanie VPN**: osiem odrzuconych propozycji szyfrowania IPsec z jednego adresu w 5 minut (tak wygląda skaner VPN bez klucza);
- **skanowanie portów**: zapora routera odrzuciła w 5 minut połączenia jednego adresu na co najmniej 15 różnych portów lub adresów. Wymaga oznaczenia reguły odrzucającej: `log=yes log-prefix=siemdb-drop` (polecenie jest w zakładce **Bezpieczeństwo** urządzenia). Pojedyncze linie zapory nie są zapisywane, do SIEM trafia tylko wykryty skan.

Przy złym haśle L2TP router nie podaje adresu w tej samej linii. SIEM dopisuje go z linii o początku połączenia, ale tylko gdy w ostatnich 30 sekundach łączył się dokładnie jeden adres – inaczej incydent powstaje bez adresu i nikogo nie blokuje. Po aktualizacji wklej polecenia z zakładki **Bezpieczeństwo** jeszcze raz, bo doszły tematy `l2tp` i `firewall`.

Czego router nie loguje: nieudanych prób WireGuard. Adres nadawcy pojedynczego pakietu da się podrobić, więc przed automatycznym blokowaniem po skanie portów dopisz własne adresy publiczne do grupy wykluczeń.

## Routery, przełączniki i zapory

Na tych urządzeniach nic się nie instaluje. Portal pilnuje ich na trzy sposoby, a wynik pokazuje w menu `Sieć → Bezpieczeństwo sieci` i w zakładce **Bezpieczeństwo** urządzenia.

- **Zmiany konfiguracji.** Każdy skan porównuje konfigurację z poprzednią. Zmiana tworzy incydent z listą dodanych i usuniętych wierszy. Zmiany w listach adresów, dzierżawach DHCP i statycznym DNS trafiają tylko do historii, chyba że lista adresów wpuszcza przez zaporę. Historia trzyma 100 ostatnich wersji na urządzenie. W zakładce Konfiguracja karty urządzenia tabela wersji ma przycisk „Pokaż” (cała wersja), a po zaznaczeniu dokładnie dwóch wersji przycisk „Porównaj” pokazuje je obok siebie: usunięte, dodane i zmienione bloki są połączone łącznikami, a oba panele przewijają się razem.
- **Niebezpieczne ustawienia.** Na przykład panel zarządzania lub DNS dostępny z internetu, Telnet, SNMP z community `public`, brak zapory. Przycisk **Akceptuję** oznacza, że tak ma zostać. Incydent zamyka się sam, gdy wszystko jest poprawione albo zaakceptowane.
- **Logi.** Urządzenie wysyła je do portalu albo do agenta relay, zależnie od tego, kto je widzi. Incydent tworzą: 8 nieudanych logowań z jednego adresu w 5 minut, udane logowanie po takiej serii, zmiana kont, restart, atak wykryty przez FortiGate i logowanie z nowego adresu. Przez pierwszy tydzień portal uczy się adresów i zgłasza tylko te z internetu.

Żeby włączyć logi, wklej na urządzeniu polecenia z jego zakładki **Bezpieczeństwo**. Portal sam wstawia właściwy adres i port. Urządzenie za agentem relay wysyła logi do agenta, a ten oddaje je portalowi tunelem; gdy tunel nie stoi, logi czekają u agenta. Wszystkie adresy widać w `Ustawienia → SIEM`, w części **Dokąd wysyłać logi**; tam też wpisuje się adres, którego portal nie zna. Znacznik `siemdb-numer` mówi portalowi, które to urządzenie.

Ocena wymaga pełnej konfiguracji: MikroTik i FortiGate przez SSH, Cisco z kontem privilege 15. Skan przez REST API albo SNMP jej nie daje. Logi syslog nie są szyfrowane ani podpisane, więc wysyłaj je tylko siecią wewnętrzną lub przez VPN.

## Ustawienie po raz pierwszy

1. **Ustawienia → Ogólne**: adres rsysloga, protokół TCP.
2. **Ustawienia → SIEM**: adres, login, hasło i certyfikat OpenSearch, potem **Sprawdź połączenie**.
3. **Uruchom detekcję**. Portal sam założy reguły i detektory.
4. W części **Reakcja na incydent** wybierz, od jakiego poziomu ma powstać zadanie, w którym projekcie i jakie powiadomienia wysłać. Można zaznaczyć kilka naraz, np. e-mail i SMS: każdy nowy incydent od wybranego poziomu wychodzi przez wszystkie zaznaczone. Tych samych powiadomień używa blok **E-mail / SMS** w automatyzacjach po wybraniu „powiadomienia o nowych incydentach (ustawienia SIEM)” – zmiana odbiorców w jednym miejscu działa wszędzie.

## Incydenty

To samo wykrycie na tym samym hoście zwiększa licznik otwartego incydentu. Po zamknięciu kolejne wykrycie tworzy nowy. Zadanie ma przypisane urządzenie, ale nie ma osoby.

Lista incydentów (Otwarte i Wszystkie) odświeża się sama co 30 sekund. Najważniejsze otwarte incydenty są też na ekranie **Monitor (ekran)** – z CPU, RAM i dyskiem urządzenia oraz liczbą skanujących je agentów: lokalnych (agent na hoście) i zdalnych (portal, sonda, agent relay). Karta **Obciążenie portalu (24 h)** na tym ekranie pokazuje CPU, RAM, dysk, load i sieć serwera, na którym działa portal (próbka co minutę, historia 30 dni), oraz liczbę połączeń z bazą. Trzeci wykres to działające agenty: lokalne (agenty na hostach, które zgłosiły się w ostatniej godzinie) i zdalne (agenty relay i sondy, które odezwały się w ostatnich 10 minutach). Czwarty wykres to skany w toku (instancje uruchomione równolegle): skany urządzeń portalu, skan głęboki portalu oraz skany i zlecenia RCE w agentach relay (agent zgłasza je od wersji 2.1.8; skanuje do 10 urządzeń naraz, zmienna `SYSMON_SCAN_WORKERS`, najwyżej 100). Agenty na hostach działają krótko z crona, więc dla nich wykres pokazuje tylko, ile zgłosiło się w ostatniej godzinie.

Drobne alarmy (poziom niski) z poleceń, które wykonał sam skan SIEMDB, nie tworzą incydentów; średnie i wyższe tworzą je zawsze. Zamknięty drobny alarm bez adresu atakującego nie wraca przez 24 godziny jako nowy incydent – kolejne wystąpienia dolicza się do zamkniętego. Gdy poziom otwartego incydentu rośnie, powiadomienia i automatyzacje z wyższym progiem uruchamiają się dla niego jeszcze raz.

Na każdej liście incydentów można zaznaczyć wiersze i wybrać **Zmień hurtem**: **Ustaw stan** (przy „zmitygowany” i „ryzyko zaakceptowane” trzeba wpisać notatkę; pusta notatka nie kasuje dotychczasowych), **Ustaw poziom** (kolejne wykrycie o wyższym poziomie podniesie go znowu) albo **Usuń incydenty** (tylko administrator, w dowolnym stanie). Zmieniane są tylko incydenty, które możesz edytować. Jeśli problem usuniętego incydentu nadal występuje, kolejne wykrycie założy nowy – to sposób, żeby portal sprawdził go jeszcze raz.

Incydent widzi ten, kto widzi urządzenie i ma w profilu włączoną pozycję **Incydenty** (domyślnie tylko administrator). Hasła w poleceniach są zasłaniane, ale logi mogą zawierać inne wrażliwe dane.

### Zmiana zainstalowanych pakietów

Portal zgłasza też incydent, gdy agent przyśle listę pakietów inną niż poprzednia (dodane, usunięte, zmienione wersje). Poziom – albo „nie zgłaszaj” – wybiera się w części **Reakcja na incydent**; domyślnie „niski”. Jeden otwarty incydent na host zbiera kolejne zmiany, a pełna historia jest w zakładce „Wersje i oprogramowanie” hosta. Ten incydent nie wymaga OpenSearch.

### Logowania samego portalu

Portal i agenci relay logują się na urządzenia przy każdym skanie, więc w logach SSH stale widać udane logowania typu `Accepted password for <użytkownik> from <adres>`. W części **Logowania samego portalu** wpisz adresy, spod których wychodzi portal i agenci (jeden adres IP albo sieć CIDR w wierszu, po spacji opis). Portal uczy się też ich sam: udane logowanie użytkownikiem skanu w trakcie skanu portalu na to urządzenie (do 5 minut przed końcem skanu) dopisuje adres do listy **Poznane same**. Tak samo pomijane są własne skany sieci: gdy host portalu ma auditd, `nmap` uruchomiony przez portal (skan sieci, skan głęboki, sprawdzanie dostępności) nie tworzy incydentu „HackTool Execution”. Liczy się dokładnie to samo polecenie w tej samej chwili – każde inne uruchomienie takiego programu jest zgłaszane.

Udane logowanie z takiego adresu użytkownikiem, którym portal albo agent skanuje dane urządzenie, nie zakłada incydentu, a analiza AI (ogólna i incydentu) dostaje informację, że to zwykły skan. Nieudane logowania z tych adresów i logowania innymi użytkownikami są zgłaszane dalej. Już otwarte incydenty o takich logowaniach zamknij ręcznie.

**Dlaczego automatyzacja coś zrobiła albo nie:** w incydencie, w zakładce „Przegląd”, na dole jest lista „Przebiegi automatyzacji”. Link otwiera przebieg krok po kroku.
