# Bezpieczeństwo i incydenty (SIEM)
<!-- grupa: Dane i widoki | strony: incidents, siem, netsec | opis: Narzędzia bezpieczeństwa na hostach Linux, OpenSearch Security Analytics, incydenty i zadania z nich. -->

## Jak to działa

Agent na hoście Linux co 5 minut wysyła do portalu nowe wpisy z logów. Portal przekazuje je do rsysloga, ten do Logstasha, a Logstash zapisuje je w OpenSearch. Moduł Security Analytics porównuje je z regułami, a portal co minutę pobiera to, co znalazł, i robi z tego **incydenty**.

**Instalacja.** `./install.sh` pyta, czy zainstalować SIEM (Enter = tak; przy mniej niż 3 GB wolnej pamięci RAM albo 10 GB miejsca na dysku domyślnie nie). Instaluje wtedy OpenSearch, Logstash i rsyslog na tym samym serwerze, wybiera wolne porty (gdy 514 jest zajęty, proponuje inny) i sam podłącza portal: połączenie z OpenSearch, wysyłanie logów portalu, adres dla urządzeń, czas trzymania logów i detekcję. Później: `./install.sh --siem`. Na osobnych serwerach służą instalatory z katalogu `siem/`.

## Narzędzia na hoście

Zakładka **Bezpieczeństwo** serwera lub maszyny wirtualnej pokazuje, co jest na hoście. Administrator zaznacza tam narzędzia.

- **Zaznaczenie narzędzia, którego nie ma, instaluje na hoście dodatkowe pakiety.** Robi to agent, przy najbliższym połączeniu.
- Narzędzie wykryte na hoście jest tylko odczytywane. Przycisk **Skonfiguruj** pozwala agentowi je ustawić.
- Odznaczenie zatrzymuje zbieranie danych. Pakiet zostaje.
- Wyłączony SELinux przechodzi wyłącznie w tryb logowania (permissive). Host trzeba potem zrestartować samemu.
- Falco i osquery są tylko w repozytoriach producentów. Wazuh jest tylko odczytywany.

Na hoście z agentem z crona zbieranie trzeba raz włączyć poleceniem pokazanym w tej zakładce (jako root). Host skanowany przez SSH (z portalu, sondy albo agenta relay) nie potrzebuje niczego: przy każdym skanie agent sprawdza uprawnienia w kolejności **konto root → sudo bez hasła → sudo z hasłem konta skanu**, oddaje stan narzędzi i instaluje zaznaczone w tle (wynik pokaże następny skan). Zapisanie zmian zleca od razu skan SSH. Bez roota i bez działającego sudo narzędzia nie są instalowane, a skan zgłasza ostrzeżenie. Hasło trafia tylko na wejście sudo – nie ma go w poleceniu, w logu skanu ani na dysku hosta; nieudana próba nie jest w tym skanie powtarzana (ochrona przed blokadą konta). Działa na Linuksie (także Proxmox); nie działa na ESXi ani w Windows.

### Logi systemowe hosta

Narzędzia to nie wszystko: reguły detekcji Linuksa (logowania SSH, sudo, zmiany kont) potrzebują logów systemowych hosta. Ta sama zakładka **Bezpieczeństwo** pokazuje, czy przychodzą (ostatni wpis w ciągu doby – „przychodzą”), a jeśli nie, podaje polecenia do uruchomienia na hoście jako root: instalują rsyslog, gdy go nie ma, i wysyłają wszystkie logi po TCP na adres rsysloga portalu, z kolejką na dysku hosta (do 256 MB) na czas, gdy portal jest niedostępny. Ostatnie polecenie wysyła wpis testowy. Host jest rozpoznawany po adresie nadawcy, a gdy ten się nie zgadza (NAT, kilka adresów) – po nazwie hosta. Portal sprawdza to przy każdym pobraniu wykryć.

**Czas zdarzeń z innej strefy.** Polecenia wysyłają logi w formacie RFC 5424, z czasem i strefą. Urządzenia i serwery, które wysyłają stary format (RFC 3164, godzina bez strefy), a działają w innej strefie niż SIEM (np. w UTC), dostają czas odbioru zamiast przesuniętego o pełne godziny; różnica w sekundach jest w polu `clock_skew_s`. Wpisy opóźnione z innego powodu (np. z kolejki nadawcy) zachowują swój czas.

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
4. W części **Reakcja na incydent** wybierz, od jakiego poziomu ma powstać zadanie, w którym projekcie i jakie powiadomienie wysłać.

## Incydenty

To samo wykrycie na tym samym hoście zwiększa licznik otwartego incydentu. Po zamknięciu kolejne wykrycie tworzy nowy. Zadanie ma przypisane urządzenie, ale nie ma osoby.

Lista incydentów (Otwarte i Wszystkie) odświeża się sama co 30 sekund. Najważniejsze otwarte incydenty są też na ekranie **Monitor (ekran)** – z CPU, RAM i dyskiem urządzenia oraz liczbą skanujących je agentów: lokalnych (agent na hoście) i zdalnych (portal, sonda, agent relay). Karta **Obciążenie portalu (24 h)** na tym ekranie pokazuje CPU, RAM, dysk, load i sieć serwera, na którym działa portal (próbka co minutę, historia 30 dni), oraz liczbę połączeń z bazą. Trzeci wykres to działające agenty: lokalne (agenty na hostach, które zgłosiły się w ostatniej godzinie) i zdalne (agenty relay i sondy, które odezwały się w ostatnich 10 minutach). Czwarty wykres to skany w toku (instancje uruchomione równolegle): skany urządzeń portalu, skan głęboki portalu oraz skany i zlecenia RCE w agentach relay (agent zgłasza je od wersji 2.1.8; skanuje do 10 urządzeń naraz, zmienna `SYSMON_SCAN_WORKERS`, najwyżej 100). Agenty na hostach działają krótko z crona, więc dla nich wykres pokazuje tylko, ile zgłosiło się w ostatniej godzinie.

Incydent widzi ten, kto widzi urządzenie i ma w profilu włączoną pozycję **Incydenty** (domyślnie tylko administrator). Hasła w poleceniach są zasłaniane, ale logi mogą zawierać inne wrażliwe dane.

### Zmiana zainstalowanych pakietów

Portal zgłasza też incydent, gdy agent przyśle listę pakietów inną niż poprzednia (dodane, usunięte, zmienione wersje). Poziom – albo „nie zgłaszaj” – wybiera się w części **Reakcja na incydent**; domyślnie „niski”. Jeden otwarty incydent na host zbiera kolejne zmiany, a pełna historia jest w zakładce „Wersje i oprogramowanie” hosta. Ten incydent nie wymaga OpenSearch.
