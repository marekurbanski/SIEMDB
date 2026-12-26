# Podatności (CVE): Alert, Warning, OK
<!-- grupa: Dane i widoki | strony: vulns | opis: Czy wersje systemów, programów i pakietów (Debian, Ubuntu, RHEL, CentOS, AlmaLinux, Rocky Linux) mają znane podatności, czy system ma jeszcze wsparcie producenta, co grozi i jak to usunąć. -->

Kolumna **CVE** na listach urządzeń sieciowych, serwerów, wirtualizatorów i maszyn VM pokazuje, czy dla wersji systemu i oprogramowania danego urządzenia są znane podatności. Kliknięcie znaczka otwiera okno ze szczegółami.

## Co oznaczają statusy

| Status | Znaczenie |
|---|---|
| **Alert** (czerwony) | potwierdzona podatność o ważności wysokiej lub krytycznej albo taka, która jest aktywnie wykorzystywana w atakach |
| **Warning** (żółty) | podatności o mniejszej ważności albo „do weryfikacji” – dopasowanie nie jest pewne; także **system bez wsparcia producenta** (znak klepsydry przy statusie) |
| **OK** (zielony) | sprawdzono: w bazie nie ma podatności dla tej wersji, a host z Debianem, Ubuntu, RHEL, CentOS, AlmaLinux lub Rocky Linux ma zainstalowane wszystkie wydane poprawki bezpieczeństwa |
| czeka na bazę | baza dla tego produktu nie została jeszcze pobrana |
| nie sprawdzono | nie ma czego sprawdzić: nieznana wersja albo produkt, którego baza nie obejmuje |

Liczba przy znaczku to liczba podatności danego poziomu. Podatności rozpatrzone przez człowieka nie są liczone.

> „OK” znaczy tylko tyle, że pobrane bazy nie mają podatności dla sprawdzonych składników. Nowe podatności są opisywane z opóźnieniem, a status nie ocenia konfiguracji urządzenia.

## Skąd są dane

System pobiera z bazy **NVD** (amerykański NIST) podatności tylko tych produktów, które są w ewidencji – np. masz MikroTika, więc pobierana jest baza RouterOS.

- Do NVD wysyłana jest **sama nazwa produktu**. Wersje i dane urządzeń zostają w systemie – dopasowanie wersji odbywa się lokalnie.
- Baza odświeża się sama (domyślnie co 24 godziny). Przycisk „Pobierz teraz” w `Aplikacje → Wersje i oprogramowanie → Podatności (CVE)` zleca pobranie od razu.
- Gdy produkt znika z ewidencji, jego baza jest usuwana.
- Administrator może tam wyłączyć pobieranie, zmienić odstęp i wpisać klucz API NVD (bez klucza pobieranie jest wolniejsze, ale działa).

## Pakiety systemu: Debian, Ubuntu, RHEL, CentOS, AlmaLinux i Rocky Linux

Dystrybucje łatają błędy bez zmiany numeru wersji programu (Apache 2.4.62 z Debiana ma poprawki z nowszych wydań), więc porównanie z NVD dawałoby fałszywe alarmy. Dlatego hosty z tymi dystrybucjami są sprawdzane inaczej: **lista zainstalowanych pakietów jest porównywana z bazą poprawek samej dystrybucji**. Wynik to podatności, na które dystrybucja wydała już poprawkę, a host jej nie zainstalował – czyli dokładnie to, co usuwa aktualizacja systemu.

| Dystrybucja | Źródło | Uwagi |
|---|---|---|
| Debian (wydania obecne w Security Trackerze: stabilne, poprzednie stabilne, testowe) | Debian Security Tracker | dopasowanie po pakiecie źródłowym; jądro oceniane po najnowszym zainstalowanym pakiecie `linux-image-…` |
| Ubuntu (wydania, dla których Canonical publikuje dane OVAL) | Ubuntu Security (OVAL) | ocena CVSS jest w bazie; poprawki z dopiskiem „Ubuntu Pro (ESM)” wymagają subskrypcji Pro; **jądro nie jest oceniane** |
| RHEL i CentOS (bez CentOS Stream), wydania 5–10 | Red Hat Security (OVAL) – biuletyny RHSA | ocena CVSS i numer biuletynu są w bazie; jądro oceniane po najnowszym zainstalowanym pakiecie `kernel`; pakiety z modułów (AppStream) porównywane tylko z poprawkami swojego strumienia |
| Rocky Linux, wydania 8–10 | Red Hat Security (OVAL) – ta sama baza co RHEL | Rocky to przebudowany RHEL o tych samych wersjach pakietów; jego własne bazy są niepełne albo nieaktualizowane (patrz niżej). Poprawka trafia do Rocky zwykle kilka dni po Red Hacie |
| AlmaLinux, wydania 8–10 | AlmaLinux Errata (OVAL) – biuletyny ALSA | własna baza AlmaLinux, z numerem biuletynu i ważnością; liczbową ocenę CVSS uzupełnia opcja dociągania z NVD |

- Bazy są pobierane **w całości** i dopasowywane lokalnie – lista pakietów hosta nigdzie nie jest wysyłana.
- Potrzebna jest lista pakietów ze skanu (agent albo SSH). Wydanie rozpoznawane jest po nazwie kodowej (`trixie`, `jammy`), którą podaje agent.
- **Starszy agent** nie podaje pakietów źródłowych (Debian) ani modułów pakietów (RHEL, AlmaLinux i Rocky Linux 8 i nowsze) – wynik jest wtedy niepełny i okno o tym informuje. Pobierz aktualnego agenta w `Agenty skanujące`. Skan przez SSH zawsze używa aktualnego.
- Okno podaje gotowe polecenie: `sudo apt update && sudo apt upgrade` (RHEL / CentOS: `sudo yum update`, od wydania 8 oraz AlmaLinux i Rocky Linux: `sudo dnf upgrade`) albo aktualizację wybranych pakietów. Po aktualizacji jądra lub bibliotek potrzebny jest restart usług albo hosta. Lista odświeża się po następnym skanie.
- Host z dawno nieaktualizowanym jądrem ma tysiące pozycji (każda poprawka jądra to osobny numer CVE). Okno pokazuje 150 najgroźniejszych, przegląd 600; komplet jest w API.
- Kontener bez własnego jądra nie dostaje podatności jądra, nawet jeśli ma zainstalowane nagłówki (`linux-libc-dev`).

### RHEL i CentOS po końcu wsparcia

CentOS to przebudowany RHEL o tych samych wersjach pakietów, więc obowiązują go biuletyny Red Hata. Dla wydania po końcu wsparcia (np. CentOS 7 i RHEL 7 od 30 czerwca 2024) pobierana jest baza obejmująca także poprawki wydawane już tylko w **płatnym dodatku ELS**. Dzięki temu widać podatności, których zwykła aktualizacja nie usunie:

- podatność z oznaczeniem **„bez poprawki dla CentOS”** – Red Hat ją naprawił, ale tylko w ELS; CentOS tej poprawki nie dostał. Liczy się do statusu, bo host jest podatny. Usuwa ją dopiero migracja systemu albo płatne poprawki.
- podatność z oznaczeniem **„poprawka tylko w ELS”** (RHEL) – do instalacji potrzebna jest subskrypcja ELS.
- okno podaje, ile podatności usunie `sudo yum update`, a ile zostanie.

Pakiety, które CentOS przebudowuje z dopiskiem `.centos` w numerze wydania (np. `httpd`, `dhcp`), są porównywane po wyrównaniu numeracji z RHEL. Gdy numeracja różni się bardziej, podatność trafia do „do weryfikacji”.

### AlmaLinux i Rocky Linux

Oba systemy to przebudowany RHEL, ale sprawdzane są z różnych źródeł:

- **AlmaLinux** ma własną, kompletną bazę biuletynów (ALSA) w tym samym formacie co Red Hat – host jest z nią porównywany wprost, a okno odsyła do `errata.almalinux.org`.
- **Rocky Linux** jest oceniany **bazą Red Hata**. Własny plik OVAL projektu Rocky nie jest aktualizowany od marca 2025, a jego eksport biuletynów pomija część pakietów – w próbie na tej samej liście pakietów znalazł 266 podatności tam, gdzie baza Red Hata 373. Baza Red Hata jest pełna, a wersje pakietów są te same.
- Skutek dla Rocky: przez kilka dni po wydaniu biuletynu Red Hata okno może pokazywać poprawkę, której Rocky jeszcze nie opublikował. Jeśli `sudo dnf upgrade` nie znajduje nowszej wersji, odczekaj i ponów.
- Pakiety z modułów (AppStream) mają w Rocky inny numer kompilacji niż w RHEL (`…module+el8.10.0+1234+abcd`). Numer ten jest przy porównaniu pomijany; liczy się wersja i wydanie pakietu.
- CentOS Stream nie jest sprawdzany – nie ma własnych biuletynów, a jego pakiety wyprzedzają RHEL.

### Ważność podatności w pakietach

Ubuntu i Red Hat podają ocenę CVSS w swoich bazach, AlmaLinux – ważność (krytyczna / wysoka / średnia / niska) bez oceny liczbowej. **Debian ocen nie podaje** – jego podatności mają więc status Warning, a Alert tylko wtedy, gdy są na liście CISA KEV (wykorzystywane w prawdziwych atakach; lista jest pobierana razem z bazami).

Administrator może włączyć opcję **„Dociągaj z NVD ocenę (CVSS) i pełny opis podatności znalezionych w pakietach”** (`Wersje i oprogramowanie → Podatności (CVE)`). Wtedy dla każdej znalezionej podatności system pyta NVD o jej numer i dostaje ocenę, opis i odsyłacze – podatności wysokie i krytyczne stają się Alertami.

> Po włączeniu tej opcji do NVD trafia **numer CVE** każdej znalezionej podatności (bez nazw hostów, pakietów i wersji). Domyślnie opcja jest wyłączona. Bez klucza API NVD pobieranych jest do 60 pozycji na godzinę, z kluczem do 300; najpierw programy i biblioteki, jądro na końcu.

## System bez wsparcia producenta

System, do którego producent nie wydaje już poprawek bezpieczeństwa, jest zagrożeniem niezależnie od listy podatności: nowe błędy po prostu nie są w nim naprawiane. Dlatego:

- **po końcu wsparcia** urządzenie dostaje jedno ostrzeżenie (status co najmniej Warning) i znak klepsydry przy znaczku CVE;
- **do pół roku przed końcem** okno pokazuje informację z datą – bez wpływu na status;
- okno podaje datę końca poprawek, na czym polega zagrożenie, co zrobić (migracja, płatne wsparcie przedłużone i do kiedy jest dostępne);
- ostrzeżenie można rozpatrzyć jak podatność („zabezpieczone inaczej”, „ryzyko zaakceptowane”) – zawsze dla jednego urządzenia;
- przegląd podatności ma kartę **Systemy bez wsparcia producenta** z listą takich urządzeń.

Kalendarz jest wbudowany i obejmuje: CentOS, CentOS Stream, RHEL, AlmaLinux, Rocky Linux, Debian, Ubuntu, Windows Server, Windows 7–10 oraz VMware ESXi. Liczy się system potwierdzony skanem albo wpisany ręcznie – etykieta gościa z wirtualizatora nie wystarcza. Wydania Windows LTSC / IoT mają własne terminy i nie są oceniane.

## Okno szczegółów

Dla każdego sprawdzanego składnika (system, program) okno wymienia podatności od najgroźniejszych. Po rozwinięciu podatności są trzy części:

- **Co to za podatność** – opis z NVD, z bazy Debiana albo z biuletynu Red Hata lub AlmaLinux (po angielsku), rodzaj błędu i odsyłacze do pełnego wpisu (NVD, Debian Security Tracker, Ubuntu Security, baza Red Hata).
- **Jakie jest zagrożenie** – ważność w skali 0–10, informacja o aktywnym wykorzystywaniu (lista CISA KEV) oraz opis po polsku: skąd można zaatakować, czy potrzebne jest logowanie i udział użytkownika, jakie są skutki.
- **Jak ją usunąć** – wersja, do której trzeba zaktualizować (dla pakietów: nazwa pakietu, wersja z poprawką, polecenie `apt`, `yum` albo `dnf` i numer biuletynu Red Hata lub AlmaLinux), zalecenie CISA i odsyłacze do biuletynu producenta, poprawki albo obejścia.

## „Do weryfikacji”

Część dopasowań nie jest pewna i dostaje znacznik „do weryfikacji” z podanym powodem:

- wpis w NVD oznacza „wszystkie wersje” i od lat nie ma wersji naprawionej – zwykle wpis nieuzupełniony,
- NVD podaje datę zamiast numeru wersji,
- podatność dotyczy tylko wybranych modeli albo konfiguracji,
- znana jest tylko linia wersji, bez poziomu poprawek (np. ESXi z poprawkami – NVD opisuje je nazwami biuletynów, nie numerami kompilacji).

Takie pozycje dają status Warning, dopóki ich nie rozpatrzysz.

## Rozpatrzenie podatności

Po sprawdzeniu podatność można oznaczyć jako **Nie dotyczy tego urządzenia**, **Zabezpieczone inaczej** albo **Ryzyko zaakceptowane**, z krótkim uzasadnieniem. Przestaje wtedy wpływać na status, ale zostaje widoczna z decyzją, autorem i datą.

- Zaznaczenie **dla wszystkich urządzeń** zapisuje jedną decyzję dla całej ewidencji – przydatne, gdy wpis w NVD jest nieaktualny.
- Wybranie pustej pozycji cofa decyzję.

## Czego status nie obejmuje

| Co | Dlaczego |
|---|---|
| Pakiety innych dystrybucji (CentOS Stream, Oracle Linux, Fedora, SUSE, Alpine…) | dystrybucje łatają błędy bez zmiany numeru wersji programu, więc porównanie z NVD dawałoby fałszywe alarmy; ich bazy poprawek nie są jeszcze obsługiwane (koniec wsparcia systemu jest sprawdzany) |
| Podatności bez wydanej poprawki | status pokazuje to, co producent dystrybucji już naprawił; podatności, na które poprawki jeszcze nie ma (albo uznano je za nieistotne), nie są liczone |
| Wydania RHEL z przedłużonym cyklem (EUS, E4S, AUS) | porównanie dotyczy głównej linii wydania; host trzymany na starszym wydaniu pobocznym może mieć wynik zawyżony |
| Jądro Ubuntu | Canonical opisuje je testem działającego jądra, którego skan nie zbiera |
| Pakiety spoza dystrybucji (obce repozytoria, EPEL, pliki .deb / .rpm producentów) | baza dystrybucji ich nie zna |
| System Windows | ocena wymaga poziomu zainstalowanych poprawek, którego skan nie zbiera (programy zainstalowane w Windows są sprawdzane) |
| Maszyny znane tylko z wirtualizatora | nie ma wersji systemu – potrzebny skan samej maszyny |
| Produkty spoza listy | sprawdzane są: RouterOS, Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, FortiManager, FortiAnalyzer, Junos, ESXi, Proxmox VE oraz programy takie jak Apache, nginx, PHP, MySQL, MariaDB, PostgreSQL, OpenSSL, OpenSSH, Docker, VMware Tools |

Programy na Linuksie są sprawdzane w NVD wtedy, gdy nie pochodzą z pakietu dystrybucji (kompilacja ze źródeł, obraz producenta); pakiety Debiana, Ubuntu, RHEL, CentOS, AlmaLinux i Rocky Linux ocenia baza poprawek dystrybucji.

## Menu „Podatności”

Menu **Podatności** zbiera w jednym miejscu podatności ze wszystkich urządzeń, które widzisz. Ikona robaka w górnym pasku pokazuje liczbę groźnych (Alert), jeszcze nieobsłużonych pozycji; liczba odświeża się co kilka minut.

- **Nieobsłużone** – pozycje bez decyzji oraz oznaczone jako „W trakcie naprawy”. Wiersz to podatność w konkretnym produkcie i wersji, z listą urządzeń, których dotyczy.
- **Obsłużone** – pozycje z decyzją: status, komentarz, kto i kiedy.
- Filtry: szukanie po CVE, produkcie i urządzeniu, ważność, rodzaj urządzenia, urządzenie oraz „tylko KEV”.

Po zaznaczeniu wierszy możesz hurtem:

- **ustawić status**: W trakcie naprawy, Naprawione ręcznie, Nie dotyczy, Zabezpieczone inaczej, Ryzyko zaakceptowane (poza pierwszym wymagany jest komentarz),
- **utworzyć zadanie naprawcze** z projektem, osobą i terminem, powiązane z urządzeniami,
- **przywrócić** pozycje do nieobsłużonych.

Zmiana obejmuje urządzenia widoczne w zaznaczonych wierszach, do których masz prawo edycji. Gdy skan przestanie wykrywać podatność (po aktualizacji), pozycja znika z obu list. „W trakcie naprawy” nie zmienia statusu urządzenia.

**Naprawione ręcznie** obowiązuje do następnego skanu urządzenia. Jeśli nowszy skan nadal wykrywa podatność, pozycja wraca do nieobsłużonych z dopiskiem „nadal wykrywana po naprawie”. Gdy to fałszywe wykrycie (np. poprawka bez zmiany numeru wersji), wybierz „Nie dotyczy” albo „Zabezpieczone inaczej” – te decyzje obowiązują także po kolejnych skanach.

Stan pobranych baz i ustawienia są w `Aplikacje → Wersje i oprogramowanie → Podatności (CVE)`. Te same dane są w [API](help:api): `GET /vulnerabilities`.

Serwer fizyczny, na którym działa wirtualizator, nie ma osobnej oceny systemu – patrz wirtualizator.

## Płatne poprawki i Proxmox

Podatności, na które poprawka jest tylko w płatnym wsparciu (Ubuntu Pro, ELS), można ukryć: **Wersje i oprogramowanie → Podatności**, przełącznik „Pokazuj podatności z poprawką tylko w płatnym wsparciu”. Host, który ma już pakiety z Ubuntu Pro, pokazuje je zawsze.

Pakiety Debiana na hoście Proxmox VE są sprawdzane przy serwerze fizycznym (wymagany skan z listą pakietów). Jądro Proxmoxa (pve-kernel) nie jest oceniane.

Na wirtualizatorze Proxmox VE oceniany jest sam Proxmox; programy z pakietów Debiana (np. OpenSSH) ocenia serwer fizyczny, jeśli przysłał listę pakietów.
