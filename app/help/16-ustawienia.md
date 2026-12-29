# Ustawienia, historia i porządki
<!-- grupa: Administracja | strony: settings, backup | opis: Jak długo trzymać historię, co dzieje się przy usuwaniu i jak utrzymać bazę w ryzach. -->

## Aktualizacja

Karta na górze `Ustawień` pokazuje wersję i dostępne zmiany (sprawdzane same co 12 godzin albo przyciskiem „Sprawdź aktualizacje”). **Aktualizuj** pobiera nową wersję z repozytorium:

- przez chwilę zamiast portalu widać stronę „Trwa aktualizacja”, a skany czekają,
- przed zmianą powstaje kopia bazy, dane, załączniki i hasła zostają,
- gdy coś się nie uda, wraca poprzednia wersja razem z bazą, a powód jest w tej karcie.

Nie ma znaczenia, ile wersji zostało pominiętych. To samo z serwera: `./run.sh update`.

## Przechowywanie historii

`Ustawienia` (tylko administrator):

- **Wartości domyślne** w dniach (0 = bez limitu) dla wykresów zużycia, historii dostępności i dziennika akcji.
- **Wyjątki dla projektów i tagów** – np. projekt „Produkcja” 730 dni, tag „test” 14 dni. Wyjątek zastępuje wartość domyślną; gdy pasuje kilka, obowiązuje najdłuższy okres.
- **Przerzedzanie wykresów** – po zadanej liczbie dni zostaje jedna próbka na godzinę.
- **Liczba przebiegów skanów** (z logiem) przechowywanych na urządzenie.
- **Zajętość** – liczba wierszy, rozmiar, przyrost na dobę; przycisk „Uporządkuj teraz”.

Porządkowanie uruchamia się samo raz na dobę.

## Usuwanie elementów

Usunięcie elementu usuwa wszystko, co należało wyłącznie do niego – także w elementach podrzędnych usuwanych razem z nim (serwer → wirtualizatory → maszyny → aplikacje; urządzenie sieciowe → interfejsy i sieci WiFi):

- wykresy zużycia, historię dostępności, wykryte oprogramowanie i historię wersji,
- zdjęcia, dostępy do zarządzania, własne nazwy,
- przypisania do projektów, tagów, osób i VLAN-ów.

**Zostają** zasoby wspólne (VLAN-y, sieci, projekty, tagi, osoby, licencje), wpisy dziennika akcji oraz – jako opis – kroki ścieżek dostępu. Dostęp skanujący usuwanego elementu jest **wyłączany**, żeby następny skan go nie odtworzył.

### Firma i projekt

Przed usunięciem pokazuje się podgląd: co zniknie razem z wpisem, a co zostanie i dlaczego. Razem z nimi usuwane są elementy należące **wyłącznie** do usuwanych projektów; element przypisany także gdzie indziej zostaje i traci tylko to przypisanie. Dla projektu jest wariant „usuń tylko wpis, elementy zostaw”.

## Skanowanie urządzeń

**Skanów naraz** – ile urządzeń z „Agenty skanujące” portal skanuje jednocześnie (1–500, domyślnie 4; naraz ruszy najwyżej tyle, ile pozwala baza: `max_connections` minus 40, i tylko przy wolnej pamięci serwera: co najmniej 10% i 512 MB). Każde to osobny proces z własnym połączeniem z bazą, około 30 MB pamięci. Sondy i agenty relay skanują w swoim rytmie. W tej samej karcie: **Pełny przebieg co** (portal, domyślnie 15 min), domyślne wartości dla **agentów relay** (urządzeń naraz, pełny skan co – agent pobiera je przy kontakcie z portalem; jednemu agentowi zmienisz je na stronie Relay → Sieci), dla **przeszukania sieci dodatkowych** z Linuksa i Proxmoksa (procesów naraz, najczęściej co – każde urządzenie może mieć własne) oraz dla **agentów na hostach** (raport najczęściej co). **Szybkie sprawdzanie co** (portal i domyślnie agenty relay, 0–60 min, domyślnie 5, 0 = wyłączone) – lekki test, czy urządzenie żyje, osobno od pełnego skanu (zobacz [Dostępność](help:dostepnosc)); przy dużej sieci pełny przebieg ustaw wtedy rzadziej, np. co kilka godzin.

**Minimalny odstęp między skanami** – automatyczny skan pomija urządzenie zeskanowane wcześniej niż tyle minut temu (0–1440, domyślnie 10, 0 = bez ograniczenia). Ręczne „Aktualizuj” skanuje zawsze od razu.

## Skanowanie otoczenia i skan głęboki

Karta ustawia [skan głęboki](help:otoczenie) wykrytych hostów:

| Ustawienie | Znaczenie |
|---|---|
| Procesów naraz | ile hostów jest skanowanych równocześnie (1–16, domyślnie 3) |
| Powtarzaj co (dni) | jak często wracać do hostów z „Skanuj głęboko: Tak” (domyślnie 7; 0 = tylko raz i na żądanie) |
| Limit czasu na host | po tylu sekundach zapisywany jest wynik częściowy (domyślnie 180) |
| SNMP community do sprawdzenia | najwyżej 5 nazw; puste pole = wykrywany jest tylko SNMP v3 |
| Używaj programu nmap | rozpoznawanie wersji usług, jeśli nmap jest w obrazie; bez niego działają sondy wbudowane |
| Próbuj rozpoznać system (`-O`) | wymaga uprawnień do surowych pakietów; gdy ich brak, krok jest pomijany |
| Ping rozgłoszeniowy | czy zwykły skan otoczenia ma wysyłać ping na adres rozgłoszeniowy przed odczytem ARP |

Zmiany działają od najbliższego skanu, bez restartu. Wskaźniki nad formularzem pokazują, ile hostów ma włączony skan, ile czeka i czy nmap jest zainstalowany.

> Na Docker Desktop (macOS, Windows) kontener widzi sieć przez translację adresów: rozpoznawanie wersji usług działa, ale odcisk systemu (`-O`) opisuje wtedy pośrednika, nie host. Na serwerze z Linuksem tego ograniczenia nie ma, gdy portal działa w sieci hosta: `./install.sh --network host` (w nowych instalacjach na Linuksie domyślnie).

## Porządek po usuniętych elementach

W `Ustawienia` można sprawdzić (na próbę) i usunąć wpisy osierocone – wskazujące na elementy, których już nie ma. To samo wykonuje się automatycznie raz na dobę.

## Kopie zapasowe

- `Ustawienia → Eksport i czyszczenie` tworzy plik z całą bazą, kluczem szyfrującym i załącznikami. Pobranie wymaga hasła.
- Plik wczytuje polecenie `./run.sh import plik.tar.gz`. **Import zastępuje obecną bazę.**
- Pola wyboru **Co ma trafić do pliku** pozwalają zrobić kopię części danych: konta i ustawienia (z kluczami API), automatyzacje i RCE, urządzenia, katalog CVE, pozostała ewidencja. Wszystko zaznaczone to pełna kopia. Import kopii części danych podmienia tylko tabele z pliku, resztę bazy i klucz szyfrujący zostawia, a hasła z pliku przeszyfrowuje na klucz docelowego portalu. Oba portale muszą mieć tę samą wersję. Powiązania z danymi, których w pliku nie ma, trafią w pustkę albo w inny wpis – do przenoszenia całości używaj pełnej kopii.
- `./run.sh export` robi pełniejszą kopię: także plik `.env` i klucze tunelu agentów relay.
- Z kopii da się odczytać wszystkie zapisane hasła. Trzymaj ją w bezpiecznym miejscu.
- **Klucz szyfrujący hasła** to plik `app/storage/scan_secret.key`. Bez niego zapisanych haseł nie da się odczytać.

## Czyszczenie całej bazy

Na tej samej stronie, tylko dla administratora:

| Tryb | Co zostaje |
|---|---|
| Tylko urządzenia | dostępy skanujące, RCE, automatyzacje i wykluczenia, projekty, zadania, dokumenty, sieci, VLAN-y, incydenty, konta i ustawienia; znikają urządzenia, to co o nich zebrano, i hasła zapisane przy nich |
| Same dane | użytkownicy, profile, ustawienia, powiadomienia, harmonogramy, tłumaczenia, tokeny API, agenty relay |
| Wszystko | tylko Twoje konto, słowniki i katalog podatności CVE |

1. Wybierz tryb i wpisz swoje hasło.
2. Na drugim ekranie sprawdź, ile danych zniknie, zaznacz potwierdzenie i przepisz podaną frazę. Masz na to 5 minut.

Portal najpierw sam zapisuje pełną kopię na serwerze. Bez udanej kopii nic nie usuwa. Trwające skany i inne prace w tle są przy tym przerywane – nie trzeba na nie czekać.
