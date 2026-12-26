# Skan otoczenia i wykryte hosty
<!-- grupa: Skanowanie | strony: discovery, hostmerge, discovered_ports | opis: Hosty, które skanowane urządzenia widzą w sieci – co o nich wiadomo i jak zamienić je w elementy ewidencji. -->

Każde skanowane urządzenie zna swoje otoczenie: tablicę ARP, dzierżawy DHCP, tablicę MAC, sąsiadów LLDP/CDP. Skan otoczenia sprawdza te hosty i zbiera je na liście `Sieć → Wykryte hosty`.

## Jak działa

Urządzenie z zaznaczonym „Użyj tego urządzenia do skanowania otoczenia” (domyślnie włączone) po każdym skanie:

- **wysyła ping na adres rozgłoszeniowy** swoich sieci i ponownie czyta tablicę ARP – tak wychodzą na jaw hosty, z którymi urządzenie dawno nie rozmawiało (Linux, Proxmox, ESXi, MikroTik, Cisco, FortiGate – każde swoim poleceniem; Windows tylko odczyt `arp -a`). Dotyczy sieci IPv4 o wielkości od /30 do /16, najwyżej 8 sieci na urządzenie; można to wyłączyć w [Ustawieniach](help:ustawienia),
- **pinguje ze swojej strony** hosty, które samo widzi (MikroTik, Linux, Proxmox, ESXi, FortiGate po SSH albo Telnecie),
- portal – albo sonda – **sprawdza typowe porty TCP** (36 portów, najwyżej 40 hostów na przebieg, każdy adres nie częściej niż raz na 12 godzin),
- system **zgaduje rodzaj i system** hosta z TTL, otwartych portów, banerów, nazwy i producenta karty sieciowej.

> Zwykły skan jest celowo łagodny: nie przegląda całych podsieci, nie używa UDP i nie loguje się nigdzie. Dokładniejsze rozpoznanie daje skan głęboki – włączany osobno dla wybranych hostów.

Otwarty port **902 (vmware-auth)** oznacza wirtualizator VMware ESXi, nawet gdy reszta przesłanek (SSH, TTL 64) wskazuje na Linuksa. Wyjątek: host z portami Windows – tam 902 to VMware Workstation.

## Rozpoznanie po certyfikacie i adresie MAC

Gdy host ma otwarty port WWW, portal – albo sonda lub agent relay, który sprawdzał porty – czyta to, co urządzenie samo podaje:

- **443 i 8443** – certyfikat TLS (nazwa CN, organizacja O, jednostka OU, wystawca); gdy certyfikat nic nie mówi, także nagłówek `Server` i tytuł strony po HTTPS,
- **80 i 8080** – nagłówek `Server`, nazwa z okna logowania i tytuł strony.

Wynik widać w kolumnie z banerem portu. Organizacja „Fortinet” oznacza urządzenie Fortinet, a nazwa CN zaczynająca się od `FGT` – FortiGate (`FAZ` – FortiAnalyzer, `FMG` – FortiManager, `FAP` – FortiAP). Rozpoznawani są m.in. Fortinet, MikroTik, Cisco, Aruba, Huawei, Digi, Palo Alto, TP-Link, VMware, Proxmox, Juniper, Ubiquiti, Sophos, SonicWall, Synology, QNAP, Dell iDRAC i HPE iLO. Certyfikat to odpowiedź samego urządzenia, więc ustala **producenta, system i rodzaj** mocniej niż TTL, porty czy producent karty.

Host bez nazwy dostaje nazwę z CN certyfikatu (np. numer seryjny FortiGate'a), chyba że to adres IP, nazwa z gwiazdką albo nazwa domyślna (`localhost`, certyfikat samopodpisany Cisco, domeny logowania routerów domowych).

Gdy portu WWW nie ma albo nic nie mówi, zostaje **adres MAC**: portal zna prefiksy kart z publicznego rejestru IEEE dla kilkudziesięciu producentów sprzętu sieciowego, serwerów, wirtualizacji, drukarek, kamer i IoT. Producent karty podpowiada rodzaj (np. Fortinet i Palo Alto – zapora, MikroTik, Juniper i Digi – router), ale to najsłabsza przesłanka.

## Sieci za routerem (sieci dodatkowe)

Urządzenie skanowane przez SSH (Linux, Proxmox) może samo przeszukać sieci, do których ma trasę, choć portal i agent relay jej nie mają. Przykład: portal → agent relay → komputer `10.0.0.4` → router z NAT → sieć `192.168.10.0/24`. Do tej sieci dociera tylko komputer `10.0.0.4`.

1. **Agenty skanujące** → edytuj urządzenie (tu `10.0.0.4`).
2. W polu **Sieci dodatkowe do przeszukania z tego urządzenia** wpisz sieci, jedną w wierszu, np. `192.168.10.0/24`.
3. Zapisz. Przy każdym skanie tego urządzenia (z portalu, z sondy albo przez agenta relay) urządzenie samo pinguje każdy adres, a potem sprawdza typowe porty TCP hostów, które odpowiedziały. Pod polem ustawisz **Procesów naraz** (kilka procesów, każdy na innych adresach, w jednym połączeniu SSH – nikt nie sprawdza tego samego hosta dwa razy) i **Najczęściej co** (przy krótszym odstępie od ostatniego przeszukania skan je pomija, 0 = przy każdym skanie). Puste pola biorą wartości domyślne z Ustawień.

Hosty trafiają do **Wykrytych hostów**, a porty mają źródło „urządzenie NAZWA”. Dozwolone są sieci IPv4 (także publiczne adresy używane wewnątrz sieci), od /16 do /32, razem do 65 536 adresów na urządzenie. Gdy na urządzeniu jest `fping`, sieć /16 zajmuje około minuty, bez niego kilka minut. Ping ma limit 7 minut; czego nie zdąży, zgłosi w uwagach skanu. Porty sprawdza `bash` (`/dev/tcp`) albo `nc`, najwyżej 128 hostów w jednym skanie. Adresów MAC nie będzie (nie przechodzą przez router), a hostów, które nie odpowiadają na ping, urządzenie nie znajdzie. Na otwartych portach urządzenie czyta też baner usługi (np. wersję SSH), certyfikat TLS (`openssl`) i stronę WWW (`curl`, a bez niego `openssl`, `bash` albo `nc`), więc nazwa z certyfikatu, producent i rodzaj urządzenia są rozpoznawane tak jak przy skanie z portalu.

### Połączenie przez urządzenie (hop)

Hosty z takiej sieci możesz też skanować z logowaniem i otwierać do nich konsolę – przez to samo urządzenie:

1. **Agenty skanujące** → **Dodaj urządzenie**: adres hosta za routerem (np. `192.168.10.20`), typ, połączenie SSH, Telnet albo SNMP oraz login i hasło tego hosta.
2. W polu **Połączenie przez urządzenie (hop)** wybierz urządzenie pośredniczące (tu `10.0.0.4`).
3. Zapisz i kliknij **Aktualizuj**.

Skaner loguje się najpierw na `10.0.0.4`, a z niego dalej: SSH idzie tunelem SSH, Telnet przez przekierowanie portu, a SNMP przez krótki skrypt w Pythonie, który działa na `10.0.0.4` tylko na czas skanu (potrzebny `python3`). Skanuje ten sam skaner co urządzenie pośredniczące (portal, sonda albo agent relay), więc pole „Kto skanuje” jest wtedy pomijane. Pośredniczyć może Linux albo Proxmox skanowany przez SSH, który sam nie łączy się przez inne urządzenie.

Przyciski konsoli SSH i Telnet przy takim hoście mają dopisek „przez NAZWA”. Tak samo jest przy hostach znalezionych w sieciach dodatkowych. Do urządzenia pośredniczącego loguje się portal (albo agent relay) danymi zapisanymi przy tym urządzeniu, a login i hasło hosta wpisujesz w terminalu jak zwykle. Konsola przez urządzenie skanowane przez sondę nie działa. Przez agenta relay nie działa też SNMP v3.

## Skan głęboki

Skan głęboki dokładnie bada jeden host z sieci. Każdy host ma znacznik **Skanuj głęboko** – domyślnie „Nie”.

| Co robi | Skąd wiedza |
|---|---|
| sprawdza ok. 200 portów TCP i czyta powitania usług | sonda wbudowana – działa zawsze |
| pobiera stronę główną usług WWW: serwer, tytuł, certyfikat | sonda wbudowana |
| pyta interfejs VMware o dokładną wersję i numer kompilacji ESXi / vCenter | sonda wbudowana (informacja dostępna bez logowania) |
| sprawdza SNMP: wersje v1 / v2c / v3 i opis urządzenia | sonda wbudowana; *community* do sprawdzenia podajesz w Ustawieniach |
| rozpoznaje wersje usług na 1000 najczęstszych portów (`nmap -sV`) i system po odpowiedziach na pakiety (`-O --osscan-guess`) | program nmap – tylko jeśli jest w obrazie aplikacji |

Jak go używać:

- **Kolumna „Skan głęboki”** na liście: pole wyboru włącza albo wyłącza powtarzanie dla hosta, obok widać stan (w kolejce, trwa, data ostatniego skanu).
- **Hurtem**: zaznacz wiersze → „Zmień hurtem” → „Skan głęboki – włącz / wyłącz / wykonaj teraz”.
- **Skanuj głęboko teraz**: przycisk w wierszu, w karcie hosta oraz w karcie elementu ewidencji na zakładce **Porty** – jednorazowy skan, niezależnie od znacznika.
- Wynik (porty z wersjami programów, strony WWW, SNMP, rozpoznany system z uzasadnieniem) jest w karcie hosta i na zakładce Porty elementu. Porty trafiają też na listę portów z punktem widzenia „skan głęboki (portal SIEMDB)”.

Rozpoznany system zastępuje zwykłe przypuszczenie, chyba że sam je potwierdziłeś albo host jest już zeskanowanym elementem ewidencji. Najbardziej liczy się to, co urządzenie mówi o sobie (VMware, SNMP), potem rozpoznane usługi, na końcu odcisk stosu sieciowego – ten bywa mylący (ESXi wygląda jak FreeBSD).

**Wykryte SNMP.** Jeśli host odpowiedział na SNMP v1 / v2c z jednym ze sprawdzanych *community* (domyślnie `public`; listę ustawiasz w Ustawieniach) i nie jest jeszcze skanowany, na liście pojawia się znaczek **SNMP?**, a w karcie hosta pytanie, czy dodać go do `Agenty skanujące`. Po kliknięciu „Tak, dodaj” powstaje urządzenie skanowane przez SNMP (typ dobrany z opisu: Cisco, MikroTik, FortiGate albo inne urządzenie sieciowe) i od razu rusza pierwszy skan. Bez kliknięcia nic się nie dodaje. Dla hostów, które są w ewidencji serwerem albo maszyną wirtualną, portal tego nie proponuje – skaner SNMP opisuje urządzenia sieciowe.

**Rozpoznanie z certyfikatu i SNMP.** Skan głęboki czyta nazwę produktu z certyfikatu TLS (np. `OU = FortiAnalyzer`) i z opisu SNMP, więc urządzenie takie jak FortiAnalyzer dostaje system i rodzaj bez ręcznej poprawki. Sam producent (np. „Fortinet”) bez nazwy produktu ustawia tylko system, nie rodzaj. Maszyna wirtualna, której dane pochodzą tylko z wirtualizatora (bez skanu agentem), ustępuje wynikowi skanu głębokiego; ręczne potwierdzenie nadal wygrywa.

**Nadpisz danymi ze skanu głębokiego.** Gdy host ma element w ewidencji, a chcesz, żeby system i rodzaj pochodziły ze skanu, w karcie hosta jest przycisk „Nadpisz danymi ze skanu głębokiego” (wymaga wyniku skanu). Otwiera okno, w którym widzisz tylko pola różniące się od obecnych (System, Rodzaj, Producent z SNMP, Nazwa hosta z SNMP) – obecna wartość obok wartości ze skanu. Producent (z SNMP albo z pola O= w certyfikacie TLS) uzupełnia się sam, gdy wpisu jeszcze nie ma; karta hosta pokazuje osobno Producenta i Model. Zaznaczone pola dostaną wartość ze skanu, niezaznaczone zostają bez zmian; ewidencja nie cofa już tych danych. Przycisk „Wróć do danych z ewidencji” przywraca dane z ewidencji. Nadpisanie dotyczy tylko wpisu na liście wykrytych hostów - sam element w ewidencji (np. maszyna wirtualna) nie jest zmieniany.

Skan głęboki działa w osobnych procesach, równolegle do zwykłych skanów. Liczbę procesów, odstęp powtarzania i limit czasu na host ustawia się w [Ustawieniach](help:ustawienia). Hosty z „Tak” są skanowane ponownie co ustawioną liczbę dni; ignorowane – wcale.

> Skan głęboki jest wyraźnie widoczny w sieci i w logach skanowanych urządzeń (setki połączeń w krótkim czasie). Włączaj go dla urządzeń, którymi zarządzasz. Działa tylko pod zwykłe adresy IPv4 hostów i niczego nie zmienia ani nie próbuje się logować.

## Lista wykrytych hostów

Lista otwiera się na zakładce **Wszystkie**; pozostałe zakładki zawężają ją do nowych (nieznanych), będących w ewidencji i ignorowanych.

Kolumny pokazują adres, MAC i producenta, nazwę (z DHCP, DNS, opisów ARP), przypuszczany rodzaj i system, wynik pingu, otwarte porty, z jakiego urządzenia host jest widziany oraz przypisanie do firmy, projektu i tagów.

Z hostem można:

| Akcja | Skutek |
|---|---|
| Potwierdź przypuszczenie | rodzaj i system zostają zapamiętane – kolejne skany ich nie nadpiszą |
| Utwórz element | powstaje urządzenie sieciowe, serwer albo maszyna VM z danymi hosta |
| Powiąż z istniejącym | host zostaje podpięty pod element, który już jest w ewidencji |
| Ignoruj | host znika z listy „nowych” i nie jest dalej sprawdzany |
| Skanuj głęboko teraz | jednorazowy dokładny skan hosta – patrz „Skan głęboki” |
| Dodaj do skanowania | po podaniu loginu i hasła host trafia do „Agenty skanujące” (SSH, Telnet, SNMP albo API). Typ i połączenie są podpowiadane, a „Kto skanuje” i hop – na podstawie tego, kto wykrył host: host z sieci dodatkowej Linuksa / Proxmoxa łączy się przez to urządzenie, host widziany przez agenta relay albo sondę – przez ten sam skaner |

- Dwuklik na „przypuszczenie” otwiera okno szybkiego potwierdzenia albo poprawienia rodzaju i systemu.
- Kilka hostów naraz: zaznacz wiersze i użyj „Zmień hurtem”. Operacja **Dostęp do skanowania – dodaj** dopisuje wszystkie zaznaczone hosty z tym samym loginem i hasłem; skaner i hop dobiera dla każdego osobno, tak jak pojedynczy formularz. Hosty, które już są skanowane, zostają bez zmian.

### Po dodaniu do skanowania

- Gdy skan się powiedzie, host od razu wskazuje element, który z niego powstał (maszynę, serwer, urządzenie), i przechodzi do zakładki „W ewidencji”. Porty i przypisania nadane wcześniej przechodzą na ten element.
- Karta „Skanowanie tego hosta” w szczegółach pokazuje stan ostatniego skanu. Przy statusie **„ostatni skan z uwagami”** pod spodem jest treść uwag (np. skan bez uprawnień roota), a przycisk **Log ostatniego skanu** otwiera pełny przebieg w „Agenty skanujące”.
- Kolumna **CVE** na liście i wiersz „Podatności (CVE)” w szczegółach pokazują status elementu, do którego host należy – patrz [Podatności (CVE)](help:podatnosci). Sam skan otoczenia nie zna wersji oprogramowania, więc host bez elementu nie ma statusu.

## Host, który jest już w ewidencji

Gdy wykryty host należy do elementu, który został zeskanowany (SSH, Telnet, API, SNMP albo agent), przypuszczenia nie są potrzebne:

- system, rodzaj, **producent i model** pochodzą z elementu i mają znacznik „pewne” ze źródłem (np. „skan urządzenia”),
- takie dane zastępują także ręczne potwierdzenie – to odpowiedź samego urządzenia, aktualizowana przy każdym skanie,
- host bez nazwy dostaje nazwę elementu.
- wyjątek: maszyna wirtualna znana tylko z wirtualizatora (bez skanu agentem) nie nadpisuje ręcznego potwierdzenia – np. MikroTik CHR, który ESXi podaje jako „Other Linux”.

**Router na maszynie wirtualnej.** Gdy host powiązany z maszyną wirtualną zapiszesz jako router, switch albo firewall, trafia do **urządzeń sieciowych**: portal wiąże go z urządzeniem o tym samym adresie zarządzania albo tworzy nowe (nazwa jak maszyny). Maszyna zostaje w ewidencji, bo nadal działa na wirtualizatorze, a oba elementy dostają w notatkach odsyłacz do siebie. Dla hosta zapisanego tak wcześniej służy przycisk **Przenieś do urządzeń sieciowych**.

**Usuwanie hosta razem z ewidencją.** Gdy host ma powiązany element albo w ewidencji są elementy z jego adresem IP (maszyna VM, urządzenie sieciowe, serwer, wirtualizator), przycisk **Usuń host** otwiera okno z ich listą. Zaznaczone elementy znikają na stałe razem z hostem, każdy z tym, co należy tylko do niego; odznacz te, które mają zostać. Maszyna wirtualna wróci przy następnym skanie wirtualizatora, jeśli nadal na nim jest.

**Usuwanie hurtem – czyste konto po zmianie adresacji.** Zaznacz hosty na liście (choćby wszystkie) i w zmianach hurtowych wybierz **Usuń hosty i wszystko, co z nimi związane**. Najpierw otwiera się podgląd, a nic nie znika przed potwierdzeniem. Usuwane są: wpisy hostów; elementy ewidencji z tymi adresami (urządzenia sieciowe, serwery, wirtualizatory z ich maszynami, maszyny VM – każdy można odznaczyć); dostępy skanujące z loginami i hasłami; dane dostępowe na agentach relay; raporty zainstalowanych agentów (stary agent jest blokowany, żeby nie wrócił ze starą adresacją); hosty wykryte wyłącznie przez usuwane urządzenia; wpisy adresów IP i sieci, w których nic nie zostaje. Agent relay zainstalowany na usuwanym hoście jest tylko proponowany i domyślnie odznaczony, bo bez niego nie da się skanować dalej. Przed dużym usuwaniem zrób kopię bazy.

Producent i model widać pod rodzajem i systemem na liście oraz w karcie hosta. Producent karty sieciowej (z adresu MAC) pozostaje przy adresie MAC.

## Karta hosta

Kliknięcie hosta otwiera jego kartę zamiast listy (powrót przyciskiem „Wykryte hosty”). Pierwsza zakładka **Host** to dane z wykrywania: adres, MAC, system i rodzaj, porty, obserwacje, potwierdzenie, przypisanie, skan głęboki i konsola.

Gdy host jest powiązany z elementem ewidencji, obok są **zakładki tego elementu** – te same co na jego karcie: dane i edycja, projekty, zadania, dokumentacja, dostępność, bezpieczeństwo, konsola, RCE, położenie, osoby i licencje, zdjęcia, monitorowanie. Część danych powtarza się w zakładce „Host” – tam widać, co zobaczył skan, a w zakładkach elementu to, co jest w ewidencji. Zapis w zakładkach elementu przechodzi na kartę elementu.

Host bez elementu ma zakładkę **Ewidencja**: utworzenie elementu z tego hosta albo powiązanie z istniejącym. Element nie wymaga dostępu do urządzenia – po utworzeniu wracasz do karty hosta, już z zakładkami elementu.

**Ten sam adres w różnych segmentach to różne urządzenia.** Portal łączy wpisy po adresie IP tylko w jednym segmencie sieci i gdy adresy MAC się nie kłócą. Adres kontenera łączy z kontenerem tylko wtedy, gdy host widział wyłącznie serwer, na którym kontener działa. W razie wątpliwości zostają dwa osobne wpisy.

## Ten sam adres MAC = ten sam host

Wpisy z jednakowym adresem MAC to jedno urządzenie pod kilkoma adresami IP: router lub serwer w kilku sieciach albo host, który dostał nowy adres z DHCP. Lista oznacza je „ten sam host ×N”, a karta hosta podaje pozostałe adresy.

- Jeśli jeden z takich wpisów jest powiązany z elementem ewidencji, pozostałe są wiązane z nim automatycznie.
- Jeśli żaden nie jest powiązany, a jeden ma ręcznie potwierdzony rodzaj i system, pozostałe go dziedziczą.

Adres MAC nie jest brany pod uwagę, gdy niczego nie dowodzi: adresy wirtualnych bram (VRRP, HSRP, GLBP), adresy grupowe oraz MAC, pod którym widać więcej niż 8 adresów (router odpowiadający za cudze adresy). Dopasowanie po MAC działa w obrębie jednej sieci – zza routera widać MAC routera, nie hosta.

## Scalanie hostów

`Sieć → Scalanie hostów` zbiera wpisy, które są tym samym urządzeniem, i łączy je w jeden.

| Grupa | Kiedy powstaje | Ocena |
|---|---|---|
| ten sam adres MAC | dwa lub więcej wpisów z jednym MAC | pewne |
| ten sam element ewidencji | wpisy powiązane z jednym elementem (router w kilku sieciach, serwer z kilkoma kartami) | pewne |
| ta sama nazwa hosta | jednakowa nazwa przy różnych MAC | do sprawdzenia – np. kilka jednakowo nazwanych punktów dostępowych to różne urządzenia |

Jak scalać:

1. W grupie zaznacz wpisy do scalenia i wskaż **główny** – jego adres IP zostaje adresem hosta. System proponuje wpis powiązany z elementem, odpowiadający na ping i z największą liczbą danych.
2. **Scal zaznaczone** łączy grupę; **Scal wszystkie pewne** robi to dla wszystkich grup ocenionych jako pewne.

Co się dzieje z danymi:

- puste pola wpisu głównego (MAC, nazwa, opis, producent, model, firma) uzupełniają się z pozostałych wpisów; nazwa typu „localhost” ustępuje prawdziwej,
- system i rodzaj pochodzą z wpisu, który wie najwięcej ze skanu: pewne dane ze skanu elementu → skan głęboki → potwierdzenie ręczne → przypuszczenie; przy równej randze wygrywa pełniejszy opis,
- wynik skanu głębokiego zostaje najświeższy, notatki są łączone, znacznik „Skanuj głęboko” zostaje włączony, jeśli miał go którykolwiek wpis,
- porty (przy swoich adresach), obserwacje z urządzeń, przypisania i wykryte połączenia przechodzą na wpis główny,
- pod każdą grupą widać z góry, co zostanie uzupełnione i z którego wpisu.

Adresy usuniętych dubli stają się **adresami dodatkowymi** wpisu głównego: widać je na liście pod adresem IP i w karcie hosta, a kolejne skany nie tworzą dla nich nowych wpisów. Tabela „Już scalone” pozwala adres **odłączyć** – od razu wraca jako osobny wpis na liście wykrytych hostów (z MAC i nazwą z czasu scalenia), a gdy w ewidencji jest element z tym adresem – powiązany z nim. Scalenia jako takiego nie da się cofnąć: połączone dane zostają przy wpisie głównym.

Grupa z wpisami należącymi do **różnych** elementów ewidencji jest oznaczona jako konflikt i nie da się jej scalić, dopóki nie poprawisz powiązań.

### Scalanie ręczne

Gdy system nie złożył grupy sam (inny MAC, inna nazwa), użyj karty **Scal ręcznie** na górze strony:

1. Wyszukaj po adresie IP, nazwie hosta, MAC, opisie albo adresie dodatkowym (co najmniej 2 znaki).
2. Zaznacz wykryte hosty, które są tym samym urządzeniem, i wskaż **główny**.
3. Jeśli trzeba, wybierz **element ewidencji** (urządzenie sieciowe, maszynę wirtualną, serwer fizyczny albo wirtualizator), z którym wpis główny ma zostać powiązany.
4. Kliknij **Scal zaznaczone**.

Wystarczą dwa wykryte hosty albo jeden host i element ewidencji – wtedy host zostaje tylko powiązany. Hosty powiązane wcześniej z innym elementem zostaną od niego odpięte; sam element zostaje w ewidencji. Hosty i elementy zaznaczone jako **dubel** nie zostają odpięte, tylko scalone.

**Dubel w ewidencji.** Gdy to samo urządzenie jest w ewidencji dwa razy (np. dwa urządzenia sieciowe), zaznacz element, który **zostaje**, i drugi jako **dubel**. Dubel zostanie usunięty, a wszystko, co na niego wskazywało – wykryte hosty, projekty, tagi, osoby, dokumenty, dostępy i skany, historia, wykresy, incydenty, elementy podrzędne – przejdzie na element, który zostaje. Puste pola uzupełnią się z dubla. Szczegóły odczytane skanem (interfejsy, partycje, konta, pakiety) zostają z elementu, który je już ma. Kolumna **Wpisy, które przejdą** pokazuje, ile danych się przeniesie. Wystarczy wyszukać oba elementy po nazwie – zaznaczanie hostów nie jest wtedy potrzebne. Gdy wejdziesz tu z listy wykrytych hostów, a zaznaczone hosty były powiązane z różnymi elementami tego samego rodzaju, dubel jest zaznaczony od razu. Scalenie zapisuje się w dzienniku działań; nie da się go cofnąć.

**Duble w ewidencji wykrywane same.** Gdy adres elementu jest już adresem (głównym albo dodatkowym) wykrytego hosta powiązanego z innym elementem tego samego rodzaju – zwykle po scaleniu hostów, z których każdy miał swój element – na górze tej strony pojawia się karta **Duble w ewidencji**, a na liście elementów (np. urządzeń sieciowych) przycisk z ich liczbą. **Sprawdź i scal** otwiera „Scal ręcznie” z oboma elementami i zaznaczonym dublem. Duble widoczne na liście urządzeń sieciowych, serwerów fizycznych albo wirtualizatorów możesz też zaznaczyć tam i wybrać w **Zmianach hurtowych** operację **Scal – to to samo urządzenie**: pierwszy zaznaczony zostaje, pozostałe są oznaczone jako duble (maszyny VM mają własne „Połącz – to ten sam host”). To samo robi przycisk **Scal** nad listą – aktywny po zaznaczeniu co najmniej dwóch wierszy.

Kilka hostów naraz możesz też zaznaczyć na liście **wykrytych hostów** i wybrać w **Zmianach hurtowych** operację **Scal – to jedno urządzenie**. Otworzy się ta sama karta z zaznaczonymi już hostami i podpowiedzianymi elementami ewidencji (powiązanymi z nimi albo pasującymi do ich adresu lub nazwy); wpisem głównym jest od razu host powiązany z ewidencją. Nic nie zmienia się przed kliknięciem **Scal zaznaczone**.

## Przypisanie do firmy i projektu

Host nieznany zapamiętuje przypisanie; gdy utworzysz z niego element albo skan dopasuje go do istniejącego, przypisanie przechodzi na ten element. Host będący już w ewidencji pokazuje przypisania swojego elementu.

## Wykryte przez

Kolumna i pole **Wykryte przez** (wykryte hosty, urządzenia sieciowe, serwery, wirtualizatory, maszyny VM i sieci) mówi, skąd są dane: **Portal** (skan z portalu), **Sonda** z nazwą, **Relay** z nazwą agenta relay albo **Agent** z nazwą hosta, na którym działa agent. Po najechaniu widać, przez jakie urządzenie lub cel skanu. Maszyna VM dostaje też źródło swojego wirtualizatora, a sieć – źródła hostów, które w niej wykryto.

## Porty i punkty widzenia

Zakładka **Porty** w karcie elementu oraz lista `Aplikacje → Wykryte porty i usługi` pokazują porty z informacją „widziany z”: z portalu, z nazwanej sondy albo zgłoszony przez agenta na samym hoście. Ten sam port może być otwarty z jednej sieci i niewidoczny z innej.

## Połączenia wykryte

Gdy urządzenie sieciowe widzi adres MAC hosta, system zapisuje, przez który port i VLAN host jest podłączony. Dzięki temu znane elementy trafiają do właściwych VLAN-ów, powstają automatyczne wpisy w „Połączenia (kable)”, a mapa warstwowa rysuje te połączenia.
