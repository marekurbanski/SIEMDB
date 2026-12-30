# Zmiany

## 4.9.2 — linie zapory MikroTika nie zalewają SIEM

- Po 4.9.0 router wysyła temat `firewall`, a reguły NAT i filtra z własnym logowaniem dawały setki wpisów na minutę. Takie linie są teraz odrzucane przed zapisem; liczą się tylko te z przedrostkiem `siemdb-drop` (wykrywanie skanu portów).

## 4.9.1 — usuwanie tylko przyciskiem z potwierdzeniem

- Kosz na listach elementów jest teraz przyciskiem, który wysyła formularz z tokenem. Samo otwarcie adresu usuwania (robot, wtyczka przeglądarki, skrypt przeglądający odnośniki) niczego już nie kasuje – portal wraca na listę z komunikatem.

## 4.9.0 — próby włamania przez VPN i skan portów na MikroTiku

- **Skanowanie portów**: gdy zapora routera odrzuci w 5 minut połączenia jednego adresu na co najmniej 15 różnych portów lub adresów, powstaje incydent poziomu średniego z adresem atakującego. Wymaga oznaczenia reguły odrzucającej (`log=yes log-prefix=siemdb-drop`); pojedyncze linie zapory nie są zapisywane.
- **Sondowanie VPN**: osiem odrzuconych propozycji szyfrowania IPsec z jednego adresu w 5 minut daje incydent poziomu średniego.
- **L2TP**: nieudane logowanie dostaje adres atakującego z linii o początku połączenia (gdy w tej chwili łączył się tylko jeden adres), więc automatyzacja może go zablokować.
- **Powolne zgadywanie hasła**: alarm także przy dwudziestu nieudanych próbach z jednego adresu w godzinę. Udane zestawienie VPN po serii nieudanych prób to incydent krytyczny. Rozpoznawane są też błędy uwierzytelnienia IKEv2.
- Polecenia dla MikroTika w zakładce **Bezpieczeństwo** wysyłają dodatkowo tematy `l2tp` i `firewall` – wklej je na routerze jeszcze raz.

## 4.8.0 — strona wstępu w PDF i nowa mapa ataków

- PDF raportów zaczyna się **stroną wstępu**: tytuł, okres, data wygenerowania, kto wygenerował, adres portalu i podsumowanie z najważniejszymi liczbami. Wykresy, mapa i dane są od drugiej strony.
- **Mapa ataków** ma prawdziwe kontury państw (Natural Earth, domena publiczna, dołączone do portalu): ciemne tło, jaśniejsze granice, kraje z atakami podkolorowane tym mocniej, im więcej incydentów. Ta sama mapa jest w PDF (mieści się pod wykresem przebiegu) i w portalu.
- Mapa w portalu nie pobiera już kafelków OpenStreetMap.

## 4.7.4 — mapa ataków także w PDF

- Raport incydentów w PDF: sekcja **Mapa ataków** ma teraz mapę świata (uproszczony zarys lądów rysowany przez portal, bez pobierania czegokolwiek z internetu) z czerwonym punktem na kraj; wielkość punktu i liczba w środku to liczba incydentów. Tabela krajów zostaje pod mapą.

## 4.7.3 — kolejność raportu incydentów

- Raport incydentów: najpierw podsumowanie i wykres przebiegu w czasie, pod nim **Mapa ataków**, dalej tabele z danymi.

## 4.7.2 — mapa ataków na górze raportu

- Raport incydentów: **Mapa ataków** jest teraz zaraz pod podsumowaniem, nad pozostałymi tabelami, i jest włączona także w gotowym raporcie „Ataki z ostatnich dni”.

## 4.7.1 — mapa ataków widoczna bez odświeżania pamięci przeglądarki

- Raport incydentów: po aktualizacji do 4.7.0 przeglądarka mogła używać starego arkusza stylów i mapa ataków miała zerową wysokość (widać było tylko tabelę krajów). Arkusz ma nowy numer wersji, więc przeglądarka pobiera go od razu.

## 4.7.0 — mapa ataków w raporcie incydentów

- Raport incydentów: nowa sekcja **Mapa ataków** – mapa świata z pulsującym punktem na każdy kraj, z którego przyszły ataki (wielkość według liczby incydentów), i tabela krajów pod spodem; tabela trafia też do PDF, CSV i tekstu dla automatyzacji.
- Kraj adresu pochodzi z publicznego rejestru przydziałów adresów IP (rejestry regionalne). Portal pobiera go sam raz w tygodniu i trzyma u siebie, więc adresy atakujących nie wychodzą na zewnątrz.

## 4.6.1 — eksport wybranych danych

- Ustawienia → Eksport i czyszczenie: pola wyboru, co ma trafić do pliku (konta i ustawienia z kluczami API, automatyzacje i RCE, urządzenia, katalog CVE, pozostała ewidencja). Wszystko zaznaczone to pełna kopia jak dotąd.
- `./run.sh import` rozpoznaje kopię części danych: podmienia tylko jej tabele, zostawia resztę bazy i klucz szyfrujący, a hasła z kopii przeszyfrowuje na klucz portalu. Wymaga tej samej wersji portalu.

## 4.6.0 — ocena zagrożenia bez AI

- Automatyzacja: nowy blok **Ocena zagrożenia (bez AI)**. Liczy punkty z poziomu incydentu, oznaczeń ataku, liczby trafień i historii adresu w SIEM, a czułość (od „ufny” do „paniczny”) ustawia progi. Wyjścia **blokuj**, **nie blokuj** i **niepewne** – do AI trafiają tylko przypadki wątpliwe, więc analiza kosztuje mniej. Adres własny, prywatny albo z wykluczeń nigdy nie dostaje „blokuj”.

## 4.5.2 — powiadomienie, gdy AI przestanie działać

- Ustawienia → Asystent AI: pola z adresami e-mail i numerami SMS. Gdy na koncie API zabraknie środków, API odrzuci klucz albo przekroczony zostanie limit zapytań, te osoby dostają wiadomość (jedna na powód na 6 godzin).

## 4.5.1 — ponowne uruchamianie automatyzacji hurtem

- Historia uruchomień: zaznaczone uruchomienia można puścić jeszcze raz przyciskiem **Uruchom ponownie zaznaczone**, np. po awarii AI. **Zaznacz zakończone błędem** wybiera wszystkie nieudane. Nowe uruchomienie dostaje te same dane wyzwalacza (np. ten sam incydent) i obecny schemat automatyzacji.

## 4.5.0 — AI także z ChatGPT i DeepSeek

- W `Ustawienia → Asystent AI` wybierasz dostawcę AI: Claude (Anthropic), ChatGPT (OpenAI) albo DeepSeek. Każdy ma własny klucz, zapisany zaszyfrowany; portal używa jednego dostawcy naraz.
- Dla ChatGPT i DeepSeek przycisk **Zapisz i sprawdź połączenie** pobiera listę modeli z API dostawcy. Ceny za milion tokenów wpisuje się z cennika dostawcy i z nich portal liczy koszt w raporcie zużycia AI.
- Wybrany dostawca obsługuje Asystenta AI, analizę incydentów, plany naprawcze, kroki AI w Automatyzacji i podpowiedzi w raportach. Zadania zlecone przed zmianą kończy dostawca, u którego je zaczęto.
- Błędy dostawcy mają czytelny opis: odrzucony klucz, brak środków, nieznany model, limit zapytań.

## 4.4.0 — menu Raporty

**Raporty**

- Nowe menu **Raporty**: raport incydentów, podatności, systemu, zadań i zużycia AI. Każdy ma wybór okresu (24 godziny, 2, 3, 7, 30 dni albo własny zakres dat), sekcji, szczegółowości i filtrów, wykres oraz pobieranie PDF i CSV.
- Gotowy raport **Ataki z ostatnich dni**: istotne ataki, mitygacje (co zatrzymało atak i po ilu sekundach), rozwiązania (przyczyny, wnioski, zadania), podpowiedzi, otwarte incydenty, atakujące adresy i atakowane urządzenia. Powtórki tego samego ataku są jedną pozycją z liczbą.
- Podpowiedzi są liczone z danych, bez AI: adresy wracające mimo blokady, ataki bez reakcji automatyzacji, atakowane urządzenia z groźnymi podatnościami, zadania bez osoby i terminu, pełne dyski. Przycisk **Podpowiedzi AI** (płatny) dopisuje ocenę AI.
- Własne ustawienia zapisuje się pod nazwą, prywatnie albo dla innych osób z prawem do tego rodzaju raportu.

**Automatyzacja i API**

- Blok **Raport z menu Raporty**: gotowy albo zapisany raport jako tekst, liczby do warunków i plik do załącznika, np. codzienny raport ataków e-mailem.
- API (zakres automation): `GET /v1/automation/reports` i `/v1/automation/reports/{klucz albo id}` z parametrami `period`, `format`, `detail`, `ai`.

**Zużycie AI**

- Portal zapisuje każde zapytanie do AI: moduł, zadanie, model, osobę, tokeny, koszt i błąd. Wcześniejsze zapytania są odtworzone z historii Asystenta i Automatyzacji, bez nazw zadań tam, gdzie historia ich nie miała.

**Uprawnienia**

- Każdy raport jest osobną pozycją w profilu uprawnień (domyślnie wyłączoną) i wymaga też prawa do danych, z których powstaje.
- Automatyzacje administratorów widzą teraz także zadania i podatności; wcześniej kroki czytające te dane dostawały pustą listę.

## 4.3.0 — szczelniejsze wykrywanie ataków i AI, które zna system

**AI w Automatyzacji**

- Bloki AI rozumieją polecenie napisane zwykłymi słowami w kontekście SIEMDB. Z każdym poleceniem dostają wbudowany opis systemu i zasady oceny ataków, cel i kroki automatyzacji, to, co następne kroki zrobią z odpowiedzią, oraz fakty z portalu o adresach IP z danych (własny, prywatny, wykluczony, znane urządzenie, wcześniejsze incydenty).
- Tekst z logów jest oddzielony od polecenia i oznaczony jako dane: AI ma ignorować polecenia wpisane w logu przez atakującego. Tę samą zasadę dostał Asystent i analiza incydentu.
- Agent AI budujący schemat zna istniejące automatyzacje i zasady reagowania (najpierw szybka blokada bez AI, wykluczenia przed blokadą, ocena AI później).
- Niepoprawny JSON z AI jest raz poprawiany, zanim krok zakończy się błędem.

**Wykrywanie**

- SSH: adres atakującego jest brany zawsze z końca wpisu. Wcześniej nazwa użytkownika w rodzaju „x from 198.51.100.9 port 1” podstawiała adres, który trafiał do incydentu i do blokady. To samo poprawiono w logach MikroTika.
- SSH: liczą się też próby na serwerach przyjmujących tylko klucze, wpisy „message repeated” i próby rozłożone na wiele serwerów.
- Hosty wysyłające logi przez rsyslog mają wykrywanie zgadywania haseł: SSH, poczta (Dovecot, Postfix), FTP, Asterisk.
- Suricata, Fail2ban, Wazuh i ruch sieciowy: każdy atakujący adres ma własny incydent, więc drugi atakujący tego samego hosta też może być zablokowany.
- Wzrost poziomu otwartego incydentu uruchamia automatyzacje i powiadomienia z wyższym progiem.
- Portal pobiera wykrycia co ok. 20 sekund zamiast co minutę. Błąd jednego wykrycia nie zatrzymuje pozostałych, a zalew zdarzeń ze skanera nie zasłania późniejszych ataków.

**Automatyzacje i lista incydentów**

- Automatyzacje uruchamiane zdarzeniem i bez kroków AI (np. szybka blokada) mają pierwszeństwo, osobne miejsca i dłuższą kolejkę.
- Polecenia samego skanu SIEMDB (`id`, `uname`, `chmod` z Lynisa) nie tworzą już drobnych incydentów. Zamknięty drobny alarm bez adresu atakującego nie wraca przez 24 godziny jako nowy.
- Incydent zamknięty przez automatyzację ma zapisaną datę zamknięcia.

**Agent i logi**

- Agent wybiera wpisy z logu, zanim policzy limit wysyłki. Wcześniej limit 600 KB obejmował cały plik, więc przy ruchliwym `eve.json` Suricaty (alerty to drobna część pliku) zaległość rosła z każdą wysyłką – alerty docierały po kilkudziesięciu minutach, a przy 20 MB zaległości część przepadała. Teraz jeden przebieg przegląda do 64 MB pliku.
- Tryb bezpieczeństwa agenta z crona wysyła logi co minutę zamiast co 5 minut. Stan narzędzi, którego zebranie kosztuje najwięcej, jest odświeżany co 5 minut i od razu po każdej zmianie.
- Skan SSH z rootem odświeża kopię agenta zainstalowaną w cronie i jej rytm, więc po aktualizacji portalu nie trzeba jej instalować ponownie. Host, którego portal nie skanuje przez SSH, wymaga ponownego `sysmon-agent.sh --security-install`.
- Próg zgadywania hasła SSH (8 nieudanych logowań z jednego adresu w 5 minut) jest liczony w czasie, a nie w jednej paczce agenta – inaczej minutowe paczki przepuszczałyby wolniejsze zgadywanie. Udane logowanie z takiego adresu w ciągu 15 minut od serii tworzy incydent krytyczny także wtedy, gdy przyszło w kolejnej paczce.
- Własny `nmap` portalu (skan sieci, skan głęboki, sprawdzanie dostępności) nie tworzy już incydentu „HackTool Execution” na hoście portalu z auditd. Rozpoznawane jest dokładnie to samo polecenie w tej samej chwili; każde inne uruchomienie takiego programu jest zgłaszane jak dotąd.

## 4.2.4 — programy w tle nie blokują się nawzajem

- Długi przebieg automatyzacji nie wstrzymuje już pozostałych: wznawiania przebiegów czekających na wynik skryptu RCE albo na koniec pauzy, harmonogramu automatyzacji, wysyłki e-maili i SMS-ów ani sprawdzania monitorowanych wartości. Program uruchomiony w tle przejmował blokadę pliku programu, który go uruchomił, i trzymał ją do swojego końca – przy kilkuminutowym przebiegu z AI reszta czekała tyle samo. To samo poprawione w pozostałych programach w tle (wykrywanie SIEM, skany, kolejka RCE, synchronizacja agentów, CVE).

## 4.2.3 — automatyzacja: blokady wielu adresów naraz

- Skrypt RCE uruchomiony z automatyzacji z innymi zmiennymi (np. z innym adresem IP do zablokowania) ustawia się w kolejce obok poprzedniego zlecenia. Wcześniej drugie zlecenie tego samego skryptu na tym samym urządzeniu było pomijane, dopóki pierwsze czekało albo działało – przy kilku atakach jednocześnie blokowany był tylko pierwszy adres.

## 4.2.2 — szybsze i szersze wykrywanie ataków na serwery WWW

- Żądanie z ładunkiem ataku (SQL injection, XSS, wyjście z katalogu, wykonanie poleceń, Log4Shell, Shellshock, SSRF, SSTI) tworzy incydent o poziomie wysokim już od pierwszego żądania – „próba włamania na serwer WWW”. Gdy to samo żądanie zgłosił mod_security, oba trafiają do jednego incydentu.
- Nowy incydent „skanowanie adresów serwera WWW”: od 30 błędów 400/403/404/405 z jednego adresu w 10 minut albo od razu, gdy adres z internetu pyta w minutę o 60 różnych adresów strony (działa też na stronach, które na wszystko odpowiadają kodem 200).
- Więcej rozpoznawanych wzorców: archiwa kopii, `.htpasswd`, `.gitignore`, `.kube`, `.docker`, adresy znanych dziur, rozpoznanie API, kolejne narzędzia skanujące; odpowiedź 401 liczy się jako próba logowania.
- Mniej fałszywych alarmów: adresy WordPressa, phpMyAdmina i podobnych aplikacji są podejrzane tylko wtedy, gdy serwer ich nie ma (odpowiedź 4xx).
- Zdarzenie ma pole `attack_class` z rodzajem ataku. Nowe progi w **Ustawienia → SIEM**.
- Automatyzacja: lista incydentów jest ułożona od najgroźniejszych, a blok logów SIEM obejmuje też zdarzenia narzędzi i serwerów WWW.

## 4.2.1

- MikroTik: nieudane negocjacje IPsec z powodu błędu wysyłki, przekroczenia czasu albo fazy 2 nie są już liczone jako zgadywanie hasła (fałszywe incydenty na tunelach między routerami).

## 4.2.0 — ataki na serwery WWW i VPN w SIEM

- SIEM czyta dzienniki dostępu Apache i nginx (program `apache-access` / `nginx-access`): od razu zgłasza oddanie wrażliwego pliku, a od progu trafień ataki i zgadywanie haseł z jednego adresu. Progi w **Ustawienia → SIEM**, konfiguracja rsyslog w Pomocy.
- Ataki mają osobny incydent na każdy adres źródłowy, więc automatyzacja może zablokować każdego atakującego (wcześniej jeden incydent na serwer i jeden adres).
- MikroTik: nieudane zestawienia L2TP i IPsec liczą się do wykrywania zgadywania haseł (router musi wysyłać tematy `l2tp`, `ipsec`, `ppp`).
- Automatyzacja: termin z harmonogramu jest pomijany, gdy poprzedni przebieg jeszcze trwa.

## 4.1.4

- Podatności: fałszywe alerty na Proxmox VE – poprawiony odczyt wersji („pve 9.3.1”), a programy z pakietów Debiana są oceniane przy serwerze fizycznym.

## 4.1.3

- Incydent: w zakładce „Przegląd” lista przebiegów automatyzacji, które go dotyczyły, z linkami.

## 4.1.2

- Podatności: pakiety Debiana na hostach Proxmox VE są sprawdzane (wydanie odczytywane z base-files).
- Podatności: przełącznik ukrywający pozycje z poprawką tylko w płatnym wsparciu (Ubuntu Pro, ELS).

## 4.1.1

- Podatności: „Naprawione ręcznie” weryfikuje następny skan; nadal wykrywana pozycja wraca do nieobsłużonych z dopiskiem.

## 4.1.0 — Menu „Podatności”

- Nowe menu **Podatności**: nieobsłużone i obsłużone pozycje ze wszystkich urządzeń, z filtrami i linkami do urządzeń.
- Hurtem: status z komentarzem, zadanie naprawcze z osobą i terminem, przywracanie do nieobsłużonych.
- Nowe statusy „W trakcie naprawy” (pozycja nadal się liczy) i „Naprawione ręcznie”.
- Ikona w górnym pasku z liczbą groźnych, nieobsłużonych podatności.
- Serwer fizyczny z wirtualizatorem informuje, że system jest sprawdzany przy wirtualizatorze.

## 4.0.7

- Zadania: hurtowe kasowanie z listy (**Zmień hurtem → Usuń zadania**).

## 4.0.6

- Incydenty: hurtowa zmiana stanu i poziomu oraz hurtowe kasowanie na każdej liście (kasuje tylko administrator, w dowolnym stanie).

## 4.0.5

- **Łączenie urządzeń uwzględnia segmenty sieci**: ten sam adres IP w różnych segmentach to osobne urządzenia; maszyna wirtualna i urządzenie sieciowe łączą się tylko w jednym segmencie i przy zgodnych adresach MAC.
- **Mniej powtórzeń**: adres kontenera widziany tylko przez jego serwer i adres interfejsu routera nie tworzą już osobnych urządzeń.

## 4.0.4

- **Wspólna tabela urządzeń** (układ 4.0) dostaje nazwę, adres IP i MAC także wtedy, gdy zna je tylko wykryty host; wcześniej te pola zostawały puste.

## 4.0.3

- **Usunięcie maszyny lub serwera** usuwa też jego kontenery; przy scalaniu maszyn kontenery przechodzą na zostawiany wpis. Sprzątanie osieroconych wpisów usuwa kontenery po dawnych usunięciach.
- **SIEM** po usunięciu urządzenia sieciowego nie zgłasza już co minutę błędu zapisu jego stanu.

## 4.0.2

- **Czyszczenie bazy przerywa trwające skany** i inne prace w tle, zamiast odmawiać komunikatem „Właśnie trwa skan albo inna praca w tle” (pojawiał się nawet bez skanu).

## 4.0.1

- **Czyszczenie „Tylko urządzenia”** (Ustawienia → Eksport i czyszczenie): usuwa urządzenia i to, co o nich zebrano, a zostawia dostępy skanujące, automatyzacje i wykluczenia, RCE, projekty, zadania, dokumenty, sieci, incydenty, konta i ustawienia. Po nim baza przechodzi na układ 4.0.

## 4.0.0

- **Nowy układ urządzeń w bazie.** Nazwa, producent, model, system, rodzaj, osoba odpowiedzialna i położenie są zapisane tylko w jednej wspólnej tabeli urządzeń; serwery, wirtualizatory, maszyny VM, urządzenia sieciowe, kontenery i wykryte hosty trzymają wyłącznie własne cechy. Zmiana w jednym miejscu jest widoczna wszędzie.
- **Przejście wymaga wyczyszczenia urządzeń.** Świeża instalacja ma nowy układ od razu. Instalacja z danymi działa jak dotąd i przełącza się sama po wyczyszczeniu danych – potem trzeba zeskanować urządzenia od nowa.
- Kopia zapasowa obejmuje także widoki bazy.

## 3.4.1

- **Router na maszynie wirtualnej bez adresu IP** (np. MikroTik CHR na Proxmoxie) łączy się z urządzeniem sieciowym o tej samej nazwie i dostaje system RouterOS.
- Ogólny opis „Linux” z wirtualizatora nie zastępuje dokładniejszego systemu urządzenia.

## 3.4.0

- **Jedno urządzenie, wiele ról.** Serwer, wirtualizator, maszyna VM, urządzenie sieciowe, kontener i wykryty host opisujące to samo urządzenie mają wspólny rekord. Zmiana nazwy, systemu, producenta, modelu, osoby odpowiedzialnej albo położenia przechodzi na pozostałe wpisy, a pola poprawionego ręcznie skan nie nadpisze.
- **Sekcja „Jedno urządzenie” na przeglądzie:** wszystkie wpisy, „działa na” i „na nim działa” (serwer → wirtualizator → VM → kontener).
- **MikroTik na maszynie wirtualnej** ma system RouterOS zamiast Linux; ręcznie ustawiony rodzaj systemu VM nie wraca już po skanie.
- Przy aktualizacji połączenie powstaje samo i nie nadpisuje istniejących danych.

## 3.3.6

- **Wykluczenia przeniesione do Automatyzacji.** Automatyzacja → Wykluczenia to teraz nazwane grupy adresów IP, sieci i domen (np. „Nie rób reguł IP”). Wykluczenia nie wyłączają już incydentów ani logów SIEM – incydent to incydent. Wpisy z 3.3.5 trafiły do grupy „Wykluczenia z incydentów”.
- **Nowy blok automatyzacji „Wykluczenia”.** Szuka adresów IP i domen w wartości i sprawdza je w wybranej grupie: adres z grupy idzie wyjściem „wykluczone”, pozostałe „dalej”. Wstawiony przed blokadą adresu (np. RCE z regułą firewalla) chroni własne sieci, VPN i portal przed zablokowaniem. Agent AI budujący automatyzacje dodaje go przed krokami blokującymi adresy.
- **Kasowanie incydentów.** W widoku Zmitygowane / zaakceptowane można zaznaczyć incydenty i usunąć je (też hurtem, tylko administrator). Jeśli problem nadal występuje, kolejne wykrycie założy nowy incydent.
- **Poprawka:** przyciski z potwierdzeniem (np. usuń wykluczenie) pytają teraz przed akcją.

## 3.3.5

- **Incydenty → Wykluczenia.** Lista adresów IP, sieci (CIDR) i domen, z których nie powstają incydenty SIEM. Adres może pasować jako źródło zdarzenia, host albo jedno i drugie, a domena obejmuje poddomeny. Logi z tych źródeł nie trafiają też do AI (Asystent, analiza incydentu) ani do automatyzacji (blok „SIEM: logi”). Przy dodawaniu można od razu zamknąć otwarte incydenty z tych źródeł, a licznik przy wpisie pokazuje, ile zdarzeń pominięto.

## 3.3.4

- **Blok „Skrót danych dla AI”** wyciąga z dużych danych (logi SIEM, incydenty, kilka kroków naraz) to, czego AI potrzebuje: adresy IP z liczbą wystąpień (zewnętrzne osobno, sieci wewnętrzne do ustawienia), powtarzające się komunikaty z przykładem, hosty, programy i zakres czasu. Najczęstszy zewnętrzny adres jest od razu w `top_ip`.
- **Krok AI nie przerywa się przy za dużych danych.** Zamiast błędu „Za dużo danych dla AI” sam skraca długie teksty i listy, a do danych dołącza skrót policzony z całości – adresy atakujących nie giną przy skracaniu.
- Agent AI wstawia skrót danych przed krok AI, gdy ten dostaje logi albo wiele kroków.

## 3.3.3

- **Poprawka aktualizacji do 3.3.2:** migracja dodająca pole „ostatni opis dla agenta AI” wywracała się, gdy przechodziła drugi raz w tym samym procesie, a aktualizacja wycofywała się do poprzedniej wersji. Teraz przechodzi za każdym razem.

## 3.3.2

- **Automatyzacje działają same, kiedy o to prosisz.** Agent AI zostawia zgodę przed krokiem wyłączoną, jeśli opis wprost prosi o automat bez pytania. W pętli po liście (np. incydentach z harmonogramu) sam zamienia `{{ trigger.… }}` na bieżący element `{{ loop.item.… }}`. Dostaje też id urządzeń wymienionych w opisie po adresie IP i osób wymienionych z imienia, a gdy brakuje skryptu RCE, mówi o tym w uwagach.
- **Ostatni opis dla agenta AI** zapisuje się przy automatyzacji i wraca w edytorze z datą – można go poprawić i zbudować schemat od nowa.
- **Blok „Zadanie w projekcie”**: daty od–do, osoby odpowiedzialne i zależności między zadaniami z tej samej listy (np. z planu od AI).
- **Blok „Incydent: dodaj / zmień”**: przy zmianie pola Przyczyny, Działania i Wnioski.
- **Powiadomienia rozumieją pola w klamrach** – `{element}` działa jak `[element]`, a pola nieznane danemu zdarzeniu znikają zamiast trafić do SMS-a dosłownie.

## 3.3.1

- **Usuwanie hurtem z „Wykrytych hostów” – czyste konto po zmianie adresacji.** Nowa operacja w zmianach hurtowych: „Usuń hosty i wszystko, co z nimi związane”. Po podglądzie i potwierdzeniu znikają wpisy hostów, elementy ewidencji z ich adresami (urządzenia sieciowe, serwery, wirtualizatory z maszynami, maszyny VM – każdy do odznaczenia), dostępy skanujące z loginami i hasłami, dane dostępowe na agentach relay, raporty zainstalowanych agentów (stary agent jest blokowany), hosty wykryte wyłącznie przez usuwane urządzenia oraz wpisy adresów IP i sieci, w których nic nie zostaje. Agent relay na usuwanym hoście jest tylko proponowany.
- **Karta „Skanowanie tego urządzenia” w zakładce Przegląd** urządzeń sieciowych, serwerów fizycznych, wirtualizatorów i maszyn VM: login i hasło (SSH, Telnet, SNMP, API, WinRM) dodają element do „Agentów skanujących” i od razu go do niego przypinają; gdy dostęp istnieje – jego stan i przycisk „Zmień login i hasło”; przy serwerach i maszynach odnośnik do agenta Linux / Windows.

## 3.3.0

- **Usuwanie hosta razem z ewidencją.** W karcie wykrytego hosta przycisk „Usuń host” pokazuje powiązany element i elementy z tym samym adresem IP (maszyny VM, urządzenia sieciowe, serwery fizyczne, wirtualizatory). Zaznaczone znikają na stałe razem z hostem, każdy z tym, co należy tylko do niego; usunięcie trafia do dziennika zdarzeń.

## 3.2.9

- **Przycisk „Scal” nad listami urządzeń sieciowych, serwerów fizycznych, wirtualizatorów i maszyn VM.** Po zaznaczeniu co najmniej dwóch wierszy od razu otwiera porównanie do scalenia – bez szukania operacji w oknie „Zmień hurtem”.

## 3.2.8

- **Router na maszynie wirtualnej trafia do urządzeń sieciowych.** Host powiązany z maszyną wirtualną, zapisany w karcie hosta jako router, switch albo firewall (np. MikroTik CHR na ESXi), zostaje powiązany z urządzeniem sieciowym o tym samym adresie zarządzania albo z nowym. Maszyna zostaje w ewidencji, oba elementy mają w notatkach odsyłacz do siebie. Dla hostów zapisanych tak wcześniej jest przycisk „Przenieś do urządzeń sieciowych”.

## 3.2.7

- **Ręcznie poprawiony rodzaj i system hosta nie wraca już do danych z wirtualizatora.** Host powiązany z maszyną wirtualną, którą zna tylko wirtualizator (bez skanu agentem), np. MikroTik CHR podawany przez ESXi jako „Other Linux”, zachowuje to, co zapisano w karcie hosta. Wcześniej przy każdym otwarciu listy hostów wracał poprzedni rodzaj.

## 3.2.6

- **Powiadomienia o nowych incydentach przez kilka kanałów naraz.** W SIEM → Ustawienia → Reakcja na incydent można zaznaczyć kilka powiadomień (np. e-mail i SMS) zamiast jednego.
- **Blok „E-mail / SMS” wysyła przez powiadomienia z ustawień SIEM**: nowa opcja „powiadomienia o nowych incydentach (ustawienia SIEM)” – jeden blok do alarmów we wszystkich automatyzacjach, załącznik tylko w e-mailu. Blok bez wybranego powiadomienia kończy się czytelnym błędem.

## 3.2.5

- **Przerwij w edytorze**: trwające uruchomienie można zatrzymać przyciskiem obok listy uruchomień (krok, który właśnie trwa, dokończy się, następne już nie; czekające zgody wygasają).
- Rozwinięty wynik kroku w panelu nie zwija się już po sekundzie, gdy uruchomienie wciąż trwa.
- **Skrypt RCE trafia do urządzenia skanowanego pod innym adresem.** Gdy żaden cel skanu nie ma adresu z ewidencji (np. maszyna z adresem wewnętrznym skanowana po adresie publicznym), skrypt idzie przez cel skanu powiązany z tym elementem przy skanie albo przez hosta agenta. Wcześniej kończył się błędem „brak drogi do urządzenia”.
- **WAF i Fail2ban z zakładki Bezpieczeństwo hosta.** Nowe narzędzia agenta: WAF (mod_security z regułami OWASP CRS dla Apache i nginx, tylko wykrywanie, z testem konfiguracji i cofnięciem zmiany) oraz Fail2ban (tylko zgłasza, nie blokuje). Logi trafiają przez portal do rsysloga SIEM; atak według CRS i ban z jaili serwera WWW zakładają incydenty. Hasła z formularzy w logach mod_security są zasłaniane.
- **Zalecenia ochrony**: zakładka Bezpieczeństwo podpowiada brakujące narzędzia (WAF przy Apache albo nginx, Fail2ban, auditd), a analiza AI dostaje listę hostów z brakami i proponuje, co włączyć na którym hoście.
- **Logowania samego portalu** (SIEM → Ustawienia): udane logowanie z adresu portalu albo agenta użytkownikiem, którym skanuje dane urządzenie, nie zakłada incydentu, a analiza AI wie, że to zwykły skan. Adresy wpisuje się ręcznie albo portal poznaje je sam z logowania w trakcie swojego skanu. Nieudane logowania i logowania innymi użytkownikami są zgłaszane dalej.

## 3.2.4

- **Test z edytora słucha opcji „Wymagaj zgody przed wykonaniem”.** Skrypty RCE i wiadomości w teście czekają na zgodę tylko w blokach z zaznaczoną opcją – tak samo jak w zwykłym uruchomieniu (wcześniej test zawsze wymuszał zgodę, przez co krok bez zaznaczonej opcji i tak czekał). Uwaga: test działa na prawdziwych urządzeniach i wysyła prawdziwe wiadomości.

## 3.2.3

- Krok, który w teście z edytora czeka na zgodę, choć blok nie ma zaznaczonego „Wymagaj zgody przed wykonaniem”, mówi teraz wprost dlaczego: w teście skrypty RCE i wiadomości zawsze czekają na zgodę, a w zwykłym uruchomieniu krok wykona się sam.

## 3.2.2

- **Przebieg automatyzacji widać na schemacie.** Strzałki przebytej drogi są zielone, gdy krok za nimi się wykonał, niebieskie i płynące, gdy krok trwa albo czeka, a czerwone przy błędzie.
- **Status kroku na górze panelu** (wcześniej był na samym dole, pod ustawieniami): początek, czas trwania, wynik albo błąd. Krok czekający na zgodę pokazuje jej treść, termin (bez decyzji krok kończy się błędem) i przyciski Zatwierdź / Odrzuć prosto w edytorze; krok czekający na wynik skryptu RCE – do kiedy czeka. Odświeża się tylko status, więc edytowane pola już nie znikają co 1,5 s.
- **Log uruchomienia pod schematem**: kroki po kolei z godziną, statusem, czasem i krótkim wynikiem; kliknięcie wiersza pokazuje blok. Edytor od razu otwiera ostatnie uruchomienie.

## 3.2.1

- **Przyciski AI zależą od klucza API.** Usunięta opcja „Używaj AI do tworzenia przyczyn w Incydentach i tworzenia planu naprawczego”. Przyciski AI („Analizuj przyczynę (AI)”, „Zaproponuj z AI”, „Odśwież sugestie”, „Zbuduj schemat” w edytorze automatyzacji) są aktywne, gdy w Ustawieniach jest klucz API; bez klucza są widoczne, ale wyszarzone, z dymkiem „Nie ma podpiętego klucza API AI”.
- **Naprawiony błąd „Analiza AI nie powiodła się: Odpowiedź AI nie zawiera analizy.”** Analiza przyczyny incydentu wymusza teraz po stronie API poprawny format JSON (wcześniej długi tekst z cudzysłowem potrafił zepsuć odpowiedź), ma dwa razy większy limit długości (myślenie modelu wliczało się do limitu i ucinało odpowiedź), przy ucięciu podaje czytelny powód, a gdy odpowiedź mimo to nie da się odczytać – jej początek trafia do dziennika zdarzeń.
- Analiza przyczyny incydentu rusza tylko przyciskiem – automatyczna analiza nowych incydentów w tle (dawniej włączana tą opcją) została usunięta, żeby AI nie generowało kosztów bez kliknięcia.

## 3.2.0

- **Agent AI w edytorze automatyzacji.** Rozwijana sekcja „Agent AI” po prawej: opisujesz zwykłymi słowami, co ma się dziać (np. „nowy incydent → raport PDF e-mailem → ping na urządzeniu z incydentu”), a agent buduje cały schemat – dobiera bloki, strzałki i dane między krokami (kto z kim, jakie pola, pętle po urządzeniach). AI dostaje opis wszystkich bloków i listę istniejących skryptów RCE, powiadomień i projektów; jego odpowiedź jest sprawdzana z katalogiem bloków – nieznane bloki, pola, wartości i identyfikatory wypadają, a lista „Do sprawdzenia” mówi, co poprawić. Szkic trafia na schemat i nic się nie zapisuje ani nie uruchamia bez „Zapisz”; skrypty RCE i wiadomości ze szkicu mają zaznaczoną zgodę przed wykonaniem.
- Pomoc: poprawiony zdublowany punkt w opisie edytora.

## 3.1.2

- **Test automatyzacji z prawdziwym zdarzeniem.** „Zapisz i testuj” przy wyzwalaczu incydentu, alarmu, wyniku skanowania, dostępności albo końca skryptu RCE dostaje teraz prawdziwe zdarzenie – wybrane w nowym polu bloku „Dane do testu z edytora” albo najnowsze (dla incydentów: najnowszy nierozwiązany). Wcześniej takie testy startowały bez danych i np. krok z numerem incydentu kończył się błędem „Nie ma takiego incydentu”.
- W teście z edytora skrypty RCE i wiadomości (e-mail, SMS) zawsze czekają na zgodę w „Do zatwierdzenia”, nawet gdy blok nie wymaga zgody – test na prawdziwych danych nie uruchomi niczego na urządzeniach ani nie wyśle wiadomości bez decyzji.

## 3.1.1

- **Przesuwanie schematu automatyzacji z każdego miejsca tła.** Wcześniej przeciąganie tła działało tylko blisko bloków (przy pomniejszeniu na niewielkiej części okna). Nad tłem kursor otwartej dłoni, podczas przesuwania zamkniętej; nad blokiem kursor przenoszenia, nad kropkami celownik.

## 3.1.0

- **Schemat automatyzacji z góry na dół.** Wejście bloku jest u góry, wyjścia na dole (przy kilku wyjściach podpis pod kropką), strzałki biegną w dół, a nowy blok z palety staje pod zaznaczonym. Przycisk „Ułóż schemat z góry na dół” układa bloki od wyzwalacza (gałęzie obok siebie); schematy z 3.0 układają się tak same przy otwarciu.
- **Dane z SIEM i incydentów w blokach.** „Pobierz dane SIEMDB” ma nowe operacje: powiązane urządzenia incydentu (każde z `ref` = `rodzaj:id`, typem dla RCE i urządzeniem głównym), zadania incydentu z postępem, przegląd incydentów (nowe, podjęte – w toku, stare nierozwiązane, zamknięte), postęp zadań per incydent (po terminie, incydenty bez zadań) i logi SIEM (zapytanie z ostatnich minut). Lista podatności podaje urządzenie każdej podatności (`device_ref`, nazwa), zbiera urządzenia z ich CVE i filtruje po urządzeniach.
- **RCE na urządzeniu z danych.** Blok „Skrypt RCE na urządzeniu” przyjmuje urządzenie z wcześniejszego kroku (np. `{{ loop.item.ref }}` w pętli po urządzeniach incydentu albo `{{ item.device_ref }}` z listy podatności) i może sam dobrać skrypt do rodzaju urządzenia (MikroTik, Linux, Windows, Cisco…) – tylko z listy dozwolonych.
- **Zadania z listy i plan naprawczy incydentu.** Blok „Zadanie w projekcie” zakłada jedno zadanie albo po jednym dla każdej pozycji listy (np. zadania zaproponowane przez AI, najwyżej 30, jedna zgoda na całość). Z id incydentu zadania trafiają do planu naprawczego incydentu i dostają jego urządzenia. Naprawione zakładanie zadań z automatyzacji (termin trafiał w nieznane pole i API odrzucało zadanie).
- **Nowe przykłady** (`app/cli/automation-examples.php`): incydent → analiza AI → raport PDF → zadania naprawcze → ping 8.8.8.8 na urządzeniu incydentu → e-mail; to samo z pingiem na każdym urządzeniu powiązanym z incydentem; codzienny przegląd incydentów (nowe, podjęte, stare nierozwiązane); codzienny postęp zadań naprawczych per incydent. Skrypty „Ping 8.8.8.8” dla każdego rodzaju urządzenia zakładane same; przykłady z AI, RCE i zadaniami powstają wyłączone. Nowa opcja `--project=ID`.

## 3.0.1

- Aktualizacja do 3.0 w trybie sieci hosta (`SYSMON_NETWORK=host`) kończyła się wycofaniem: nakładka `docker-compose.host.yml` wciąż opisywała usunięty kontener n8n. Usunięte też ostatnie ustawienia n8n z uruchamiania serwera WWW.

## 3.0.0

- **Automatyzacja bez n8n: własny edytor przepływów w portalu.** Bloki łączy się strzałkami (kierunek od wyjścia do wejścia; zielona „tak”, czerwona „nie”, fioletowa przerywana „powtórz”). Kliknięcie bloku w palecie stawia go za zaznaczonym i od razu łączy; bloki można też przeciągać. Panel ustawień kroku z podpowiedzią danych z wcześniejszych kroków, test jednym przyciskiem z przebiegiem na schemacie (wynik każdego kroku, przebyta droga), dopasowanie schematu do okna. Bez osobnego kontenera, rejestracji i drugiego logowania – działa szybko.
- **Wyzwalacze:** ręcznie, harmonogram (co N minut, codziennie, wybrane dni tygodnia, cron), incydent (nowy / zmieniony, próg ważności, tekst), alarm z urządzenia lub serwera, wynik skanowania, dostępność urządzenia (szybkie sprawdzenie), koniec skryptu RCE, wywołanie API (`POST /api.php/v1/automation/flows/{id}/run`).
- **Przepływ:** warunek (tak / nie), wybór drogi (wiele wyjść), pętla (N razy, dla każdej pozycji, dopóki warunek), pauza, zgoda człowieka, koniec.
- **Dane:** pobieranie z SIEMDB, parsowanie (JSON, CSV, linie, tabela tekstowa np. z MikroTika, klucz: wartość, regex), filtr i sortowanie, zmienne z licznikiem, szablon tekstu, raport podatności PDF, tworzenie pliku (PDF, TXT, CSV, JSON, Markdown). Wyrażenia `{{ trigger.x }}`, `{{ prev.x }}`, `{{ steps.N.x }}`, `{{ vars.x }}` z filtrami.
- **AI:** przetwarzanie danych z poprzednich kroków (tekst, JSON dla następnych kroków, kod, plik), wybór drogi według kategorii, filtr listy. Adresy IP w poleceniu i danych są maskowane. Kod od AI wychodzi tylko jako tekst albo plik.
- **Działania:** skrypt RCE (stały albo wskazany przez AI – tylko z listy dozwolonych; zmienne `[FLOW:nazwa]` sprawdzane regułą: IP, sieć, liczba, słowo, host, MAC, krótki tekst), e-mail / SMS przez Powiadomienia z załącznikami, incydent, zadanie, analiza AI incydentu. Każdy krok z działaniem może czekać na zgodę; przy błędzie zatrzymuje automatyzację albo idzie dalej.
- Historia uruchomień z wynikiem każdego kroku, przerywanie trwającego uruchomienia, kopiowanie automatyzacji.
- **Usunięto n8n:** kontener `sysmon_automation`, proxy w Apache, bloki n8n i ich konta. Aktualizacja usuwa stary kontener i odwołuje tokeny kont n8n; przepływy n8n nie są przenoszone (dane zostają w wolumenie Dockera `automation`). Przykłady zakłada ponownie `php app/cli/automation-examples.php --email=…`.

## 2.9.1

- **Raport podatności w PDF.** Blok SIEMDB „Vulnerability → Get Report (PDF)” daje liczby (alert, ostrzeżenie, aktywnie wykorzystywane, urządzenia), krótki tekst do wiadomości i plik PDF z pełną listą: tabela z ważnością, CVSS, urządzeniem, składnikiem i poprawką, z numerami stron. Filtry: tylko alerty albo ostrzeżenia, tylko aktywnie wykorzystywane (KEV), z przejrzanymi lub bez.
- **Załączniki w e-mailach z Automatyzacji.** Blok „Notification → Send” dołącza pliki z poprzedniego kroku (pole „Attachments”), np. raport PDF. Tylko powiadomienia e-mail, razem do 8 MB.
- **Przykładowe automatyzacje:** `php app/cli/automation-examples.php --email=…` zakłada dwie gotowe automatyzacje: incydent od wysokiej ważności → tablica połączeń na routerze MikroTik (skrypt RCE tylko do odczytu) → e-mail oraz codzienny raport podatności z PDF w załączniku. Brakujący skrypt i powiadomienie zakłada samo. Szczegóły: Pomoc → Automatyzacja.

## 2.9.0

- **Nowe menu: Automatyzacja (n8n).** Przepływy łączą kroki, które przekazują sobie dane: zdarzenie w portalu albo harmonogram uruchamia przepływ, a kolejne bloki pobierają dane, filtrują je, wysyłają wiadomości i zmieniają stan w portalu. Edytor n8n działa w osobnym kontenerze (`sysmon_automation`) i otwiera się w oknie portalu, w kolorach portalu, bez drugiego logowania – portal sam zakłada konta n8n dla osób z dostępem i loguje do nich.
- Podstrony: **Automatyzacje** (lista: włącz / wyłącz, edytuj, historia, usuń), **Historia uruchomień** (wynik, czas, szczegóły każdego bloku), **Do zatwierdzenia**, **Nowa automatyzacja**. Dostęp: administratorzy, inne osoby po zaznaczeniu „Automatyzacja” w profilu uprawnień.
- **Bloki SIEMDB:** „SIEMDB Trigger” startuje przepływ po nowym lub zmienionym incydencie (z progiem ważności), początku i końcu alarmu albo zakończeniu skryptu RCE. Blok „SIEMDB” obsługuje incydenty (lista z filtrem ważności, statusu i czasu, szczegóły, dodanie, zmiana, analiza AI, tekst raportu NIS2 / DORA), aktywne alarmy, elementy ewidencji, wyszukiwanie urządzeń, podatności, uruchomienie skryptu RCE z czekaniem na wynik, wysyłkę przez Powiadomienia (e-mail, SMS, HTTP), nowe zadanie oraz AI: pytanie o dane i filtr, który zostawia tylko pasujące pozycje.
- Bloki działają z uprawnieniami osoby, do której należy przepływ (token API z nowym zakresem „automation”, tworzony automatycznie). Konto wyłączone albo bez dostępu do Automatyzacji – bloki przestają działać; po usunięciu konta przepływy przejmuje konto administratorów.
- **Zgoda przed krokiem (opcjonalna):** bloki, które coś zmieniają lub wysyłają, mają opcję „Require approval”. Krok czeka na decyzję w Automatyzacja → Do zatwierdzenia (ikona z liczbą w górnym pasku); zgoda od razu wykonuje działanie, odmowa albo upływ czasu kończy krok błędem.
- `./run.sh export` / `import` obejmują dane Automatyzacji. Pierwsza aktualizacja pobiera obraz n8n (ok. 2 GB); portal działa także bez tego kontenera.

## 2.8.15

- Przyczyna i wnioski: pola są o jeden wiersz wyższe (7 wierszy).
- Menu boczne: pod ostatnią pozycją (Pomoc) jest wolne miejsce na dwie linie, żeby podpowiedzi przeglądarki nie zasłaniały końca menu.

## 2.8.14

- Plan naprawczy: wykres Gantta jest teraz taki sam jak w Projektach – skala dni / tygodni / miesięcy, nazwa zadania z osobą i liczbą dni, paski na całą szerokość, strzałki zależności, linia „dziś” i przerywana linia terminu sprawozdania końcowego. Przeciąganie paska albo jego końca zmienia szkic (kolejne kroki przesuwają się same); do bazy nic nie trafia przed akceptacją planu.

## 2.8.13

- Plan naprawczy: nazwy zadań na wykresie Gantta mają dwa razy więcej miejsca (400 zamiast 200 pikseli), więc dłuższe tytuły nie są ucinane.

## 2.8.12

- **AI proponuje też plan naprawczy.** Opcja nazywa się teraz „Używaj AI do tworzenia przyczyn w Incydentach i tworzenia planu naprawczego”. Ta sama analiza incydentu (jedno zapytanie do API) przygotowuje kroki planu z opisem, czasem trwania, rolą osoby i zależnościami między zadaniami. Plan pojawia się na zakładce „Plan naprawczy” jako szkic „Propozycja AI”; zadania powstają dopiero po akceptacji. Gdy plan jest już zaakceptowany, AI nie proponuje kolejnego.
- Plan naprawczy: pole opisu zadania jest dwa razy szersze i ma dwa wiersze; gotowa propozycja AI otwiera się od razu.
- Przyczyna i wnioski: pola są dwa razy wyższe.

## 2.8.11

- **Poprawka: detektory OpenSearch nie tworzyły incydentów.** Detektory działały co minutę bez błędów, ale nie dawały żadnych wyników: monitor dokumentów w OpenSearch nie dopasowuje nowych wpisów, gdy alias obejmuje kilka dziennych indeksów (`siem-linux`, `siem-tools`, `siem-network`). Detektory pracują teraz na aliasach `siem-detect-linux`, `siem-detect-tools` i `siem-detect-network`, które portal co minutę ustawia na najnowszy dzienny indeks. Reguły Linuksa (Sigma), narzędzi (ClamAV, AIDE, Suricata, Falco, Wazuh, logowania SSH, USB) i urządzeń sieciowych znów tworzą incydenty. Detektory przestawiają się same przy pierwszym pobraniu wykryć po aktualizacji.
- **AI pisze przyczynę incydentu.** W zakładce „Przyczyna i wnioski” przycisk „Analizuj przyczynę (AI)” wysyła do asystenta AI ciąg zdarzeń: incydent, element, logi z SIEM tego hosta albo adresu źródłowego wokół incydentu i wcześniejsze incydenty tego elementu. AI wypełnia przyczynę źródłową, działania oraz wnioski z dopiskiem „Analiza AI:”. Wpisuje tylko do pustych pól i do pól, które sama wypełniła; tekstu człowieka nie zmienia. Opcja „Używaj AI do tworzenia przyczyn w Incydentach” (Ustawienia → Asystent AI) uruchamia analizę sama dla nowych incydentów z wykryć, 10 minut po pierwszym zdarzeniu, najwyżej 20 na godzinę.

## 2.8.10

- **Skanowanie i ataki na serwery WWW jako incydenty.** Logstash rozpoznaje w dzienniku błędów Apache wpisy mod_security: wejście na sam adres IP albo nieznaną nazwę (domyślna strona z regułą SIEMDB) i żądania, które reguły OWASP CRS uznały za atak (reguła 949110). Takie zdarzenia trafiają do indeksu `siem-tools` z adresem źródłowym, nazwą strony i ścieżką. Portal co minutę robi z nich incydenty: „Próba skanowania serwera WWW” (poziom niski, zgłaszana zawsze) i „mod_security – atak na serwer WWW” (poziom średni). Jeden otwarty incydent na serwer i rodzaj zbiera kolejne trafienia. Pomoc (SIEM) podaje gotową konfigurację domyślnej strony Apache i wysyłki jego logów przez rsyslog. Aktualizacja uruchamia od nowa Logstash SIEM.

## 2.8.9

- **mod_security w portalu.** Obraz portalu ma mod_security z regułami OWASP CRS. Domyślnie tylko wykrywa i zapisuje (zmienna `SIEMDB_WAF` w `.env`: `DetectionOnly`, `On` – blokuje, `Off`). Trafienia reguł (kategoria „WAF (mod_security)”) oraz ostrzeżenia i błędy Apache/PHP (kategoria „Serwer WWW”) trafiają do Dziennika i do sysloga z Ustawień (`sysmon[waf]`, `sysmon[web]`), a dalej do SIEM. Wartości pól formularzy są wycinane; pełny zapis żądań (audit log) jest wyłączony. Treść wyników skanów od agentów, API i skryptów RCE nie jest sprawdzana. Wyłącznik: Ustawienia → Logi i syslog. Po aktualizacji obraz portalu buduje się od nowa.
- **Czas zdarzeń z innej strefy w SIEM.** Stary syslog (RFC 3164) nie podaje strefy, więc zdarzenia z serwerów i urządzeń w innej strefie niż SIEM (np. w UTC) miały czas przesunięty o pełne godziny. Logstash bierze wtedy czas odbioru (różnica w polu `clock_skew_s`); wpisy opóźnione z innego powodu zachowują swój czas. Polecenia wysyłki logów z zakładki Bezpieczeństwo używają formatu RFC 5424 (czas ze strefą). Aktualizacja uruchamia od nowa Logstash i rsyslog SIEM, gdy zmieniły się ich pliki.
- **Poprawka:** ostrzeżenie PHP przy logowaniu bez pola e-mail.

## 2.8.8

- **Hurtowe scalanie na liście ewidencji.** Na listach urządzeń sieciowych, serwerów fizycznych i wirtualizatorów w „Zmianach hurtowych” jest „Scal – to to samo urządzenie (dubel w ewidencji)”: otwiera „Scal ręcznie” z zaznaczonymi elementami (pierwszy zostaje, pozostałe są dublami) i powiązanymi z nimi wykrytymi hostami.
- **Odłączony adres wraca od razu.** „Odłącz” w tabeli „Już scalone” tworzy od razu osobny wpis na liście wykrytych hostów (z MAC i nazwą z czasu scalenia) i wiąże go z elementem ewidencji o tym adresie – nie trzeba czekać na skan.

## 2.8.7

- **Duble w ewidencji wykrywane same.** Element, którego adres jest już adresem wykrytego hosta powiązanego z innym elementem tego samego rodzaju (np. po scaleniu hostów w starszej wersji), pokazuje się na stronie „Scalanie hostów” w karcie „Duble w ewidencji” i jako przycisk na liście elementów. „Sprawdź i scal” otwiera scalanie z zaznaczonym dublem. Wyszukiwanie w „Scal ręcznie” pokazuje też elementy powiązane ze znalezionymi hostami.

## 2.8.6

- **Scalanie dubli w ewidencji.** Na karcie „Scal ręcznie” element ewidencji można zaznaczyć jako „dubel” elementu, który zostaje (ten sam rodzaj: urządzenie sieciowe, maszyna VM, serwer fizyczny, wirtualizator). Dubel jest usuwany, a wszystko, co na niego wskazywało – wykryte hosty, projekty, tagi, osoby, dokumenty, dostępy, skany, historia, wykresy, incydenty, elementy podrzędne – przechodzi na element główny; puste pola uzupełniają się z dubla, a szczegóły ze skanu zostają z elementu, który je ma. Przed scaleniem widać, ile wpisów przejdzie. Po scaleniu urządzenie jest we wszystkich widokach tylko raz. Scalenie trafia do dziennika działań.

## 2.8.5

- **Scalanie zaznaczonych hostów z listy wykrytych hostów.** W „Zmianach hurtowych” jest operacja „Scal – to jedno urządzenie”: otwiera kartę „Scal ręcznie” z zaznaczonymi już hostami i podpowiedzianymi elementami ewidencji (powiązanymi z nimi albo pasującymi do ich adresu lub nazwy). Wpisem głównym jest od razu host powiązany z ewidencją. Nic nie zmienia się przed potwierdzeniem.

## 2.8.4

- **Poprawka: zdarzenia kontenerów zapisywane podwójnie.** Gdy dwa raporty tego samego hosta przychodziły naraz (np. równoległe skany), każde zdarzenie („odtworzony”, „zmiana obrazu”, „nowy”) trafiało do historii dwa razy. Import listy kontenerów jednego hosta jest teraz blokowany na czas zapisu.
- **Logi systemowe hosta w zakładce Bezpieczeństwo.** Serwer i maszyna wirtualna z agentem pokazują, czy ich logi systemowe przychodzą do SIEM (dopasowanie po adresie nadawcy albo nazwie hosta, sprawdzane przy każdym pobraniu wykryć). Gdy nie przychodzą, zakładka podaje gotowe polecenia: instalacja rsysloga, wysyłka wszystkich logów po TCP do rsysloga portalu z kolejką na dysku i wpis testowy.

## 2.8.3

- **Kontener na liście wykrytych hostów** (powiązany ręcznie albo po MAC) ma nazwę „Docker: nazwa kontenera” – nazwa z DNS, jeśli jest, zostaje pod spodem – i pokazuje projekty oraz tagi hosta, na którym działa, z dopiskiem „z hosta”. Działa to też w filtrze zakresu. Formularz przypisania na karcie wykrytego hosta zmienia tylko jego własne przypisania.

## 2.8.2

- **Wykryte hosty: „System / rodzaj” bez powtórzeń.** Gdy system to to samo co rodzaj, nie jest powtarzany („Linux / Unix” zamiast „Linux / Unix · Linux / Unix”), a host rozpoznany jako kontener ma dopisek Docker („Linux / Unix · Docker”) – na liście i na karcie hosta.

## 2.8.1

- **Poprawka agenta: wszystkie kontenery.** Przy Dockerze 29 agent i skan SSH zgłaszały tylko kontenery z healthcheckiem – pozostałe wypadały z raportu przez błąd szablonu `docker inspect`. Teraz zgłaszane są wszystkie. Agenta na hostach trzeba pobrać ponownie (skan SSH korzysta z nowej wersji od razu).
- **Wykryte hosty rozpoznawane jako kontenery** nie tylko po MAC: gdy ten sam adres IP ma teraz kontener na hoście z agentem (kontener odtworzony z nowym MAC) albo adres leży w sieci Dockera jednego hosta, lista wykrytych hostów pokazuje „prawdopodobnie kontener na” z nazwą hosta, a karta hosta podpowiada go w polu przypisania. Kontener z kilkoma sieciami jest rozpoznawany po każdym swoim adresie MAC.
- **Kontener odtworzony pod tą samą nazwą** (nowy identyfikator i MAC po `docker compose up` albo zmianie obrazu) aktualizuje istniejący wpis zamiast tworzyć nowy: aplikacja, logi do SIEM i powiązania zostają, wykryty host z tym samym IP dostaje nowy MAC, a w historii hosta jest zdarzenie „odtworzony”.
- **Usunięty kontener znika z portalu** razem z wpisami wykrytych hostów swoich adresów (zamiast wisieć 30 dni w „Usunięte”); zdarzenie zostaje w historii hosta. Znikają też stare wpisy z wewnętrznych sieci Dockera hosta, których nie używa już żaden kontener (tylko adresy MAC lokalnie administrowane, bez bramy i elementów ewidencji). Pusty raport niczego nie usuwa.

## 2.8.0

- **Nowy moduł Kontenery** (`Wirtualizacja → Kontenery`). Agent `sysmon-agent.sh` i skan SSH hosta zbierają kontenery Dockera (także Podmana zgodnego z poleceniem `docker`): obraz, stan, zdrowie, restarty, projekt compose, sieci z IP i MAC, opublikowane porty, montowania, CPU i RAM. Każdy kontener jest przypięty do hosta, na którym działa.
- Karta hosta ma zakładkę **Kontenery**: kontenery pogrupowane według projektu compose, wybór aplikacji z ewidencji (z podpowiedzią po obrazie albo rozpoznanej usłudze), historia zmian (nowy, zmiana obrazu, zmiana stanu, restarty, usunięty).
- Ocena bezpieczeństwa: port wrażliwej usługi opublikowany na `0.0.0.0`, kontener uprzywilejowany, zamontowane gniazdo Dockera, sieć hosta, zabicie z braku pamięci. Zatrzymanie z błędem i pętla restartów tworzą incydent.
- Porty hosta otwierane przez kontener mają znaczek z nazwą kontenera i obrazem.
- Logi wybranych kontenerów mogą trafiać do SIEM (tryb bezpieczeństwa agenta albo skan SSH z rootem), tylko nowe linie od chwili włączenia.
- **Kontener z własnym adresem w sieci** (macvlan): wykryty host z MAC `02:42:…` ma dopisek „prawdopodobnie kontener”, wiąże się sam, gdy agent hosta zgłosi ten sam MAC, a bez agenta można go przypisać ręcznie jako kontener na wybranej maszynie wirtualnej, serwerze, routerze albo wirtualizatorze (z podpowiedzią hosta z tablicy MAC przełącznika).
- **Producent z listy.** Pole „Producent” w urządzeniach sieciowych, serwerach fizycznych i wirtualizatorach to lista (MikroTik, Fortinet, Cisco, Juniper, Ubiquiti i inne oraz producenci już wpisani) z opcją „inny – wpisz”. Producent rozpoznany przez skan (np. RouterOS, Routerboard → MikroTik) uzupełnia puste pole i jest brany pod uwagę w bezpieczeństwie sieci – nie pojawia się już „Portal nie zna producenta” dla urządzenia rozpoznanego jako MikroTik.
- **Scalanie ręczne** w `Sieć → Scalanie hostów`: wyszukaj wykryte hosty po IP, nazwie albo MAC, zaznacz te, które są jednym urządzeniem, i – jeśli trzeba – wskaż element ewidencji (urządzenie, maszynę wirtualną, serwer, wirtualizator), z którym mają zostać powiązane.
- Nowy temat Pomocy „Kontenery (Docker)” i opis scalania ręcznego – w 5 językach.

## 2.7.0

- **SIEM instalowany i konfigurowany razem z portalem.** `./install.sh` pyta, czy zainstalować SIEM (OpenSearch z Security Analytics, Logstash, rsyslog) na tym samym serwerze – Enter = tak; przy mniej niż 3 GB wolnej pamięci RAM albo 10 GB dysku domyślnie nie. Wszystkie pytania padają na początku, potem instalacja idzie sama.
- Wolne porty dobierane automatycznie: OpenSearch od 9200, syslog 514 albo – gdy zajęty w TCP lub UDP, np. przez Wazuha – od 5514. Logstash słucha tylko lokalnie. Pamięć OpenSearch zależy od wolnej pamięci RAM.
- Po instalacji portal sam się podłącza: połączenie z OpenSearch (hasło zaszyfrowane w bazie, certyfikat CA), wysyłanie logów portalu do rsysloga, adres i port odbioru logów dla urządzeń, czas trzymania logów i uruchomienie detekcji. Ręcznie wpisanych ustawień nie nadpisuje.
- `./install.sh --siem` instaluje SIEM później albo konfiguruje go ponownie, `--no-siem` pomija pytanie. Kolejne `./run.sh` tylko pilnują, żeby kontenery SIEM działały.
- `./run.sh export` dołącza konfigurację SIEM (hasła i certyfikaty OpenSearch); samych logów kopia nie obejmuje.

## 2.6.2

- **Limit logów kontenerów.** Każdy kontener SIEMDB (portal, harmonogram, terminal, tunel, aktualizator i baza) trzyma najwyżej 3 pliki logu po 10 MB, więc logi Dockera nie zapełnią dysku hosta. Kontenery portalu dostają limit przy aktualizacji (`./run.sh update` albo przycisk w Ustawieniach); baza – przy najbliższym `./run.sh start`, bo aktualizacja jej nie restartuje.

## 2.6.1

- **Wybór portów przy instalacji.** Pierwsza instalacja pyta o port HTTP i HTTPS (Enter = 8080 i 8443, a gdy są zajęte – pierwszy wolny). Wybrane porty zapisuje w `.env`; kolejne uruchomienia i aktualizacje ich nie zmieniają.
- Zmiana portów: `./install.sh --ports` (albo `./run.sh start --ports`) pyta ponownie, z obecnymi portami jako domyślnymi; bez pytań: `./install.sh --port 9090 --https-port 9443`. Po zmianie instalator przypomina o przestawieniu agentów i relay na nowy adres.
- Sprawdzanie zajętości portu: kontenery Dockera oraz nasłuch na hoście (ss, netstat, lsof, nc albo curl – co jest dostępne). Zajęty port jest odrzucany z podpowiedzią wolnego; porty własnej bazy, tunelu i terminala też się liczą, porty HTTP i HTTPS muszą być różne. Zapisane porty są sprawdzane przy każdym uruchomieniu – gdy coś je zajęło, instalator zatrzymuje się z podpowiedzią zamiast błędu Dockera.
- Instalacja bez terminala i bez `--port` przy zajętym 8080 wybiera pierwszy wolny port.

## 2.6.0

- **Nowa grupa menu Zgodność (NIS2/DORA).** SIEMDB wspiera spełnienie wymagań NIS2 (dyrektywa 2022/2555, ustawa o KSC) i DORA (rozporządzenie 2022/2554); niczego nie wysyła do urzędów i nie zastępuje oceny prawnej.
- **Usługi**: usługa łączy urządzenia, aplikacje, licencje, projekty i firmy; ma właściciela, krytyczność (krytyczna, ważna, standardowa), RTO i RPO. Karta urządzenia ma zakładkę „Usługi”.
- **Incydenty** jako podmenu: Lista, Dodaj incydent (ręcznie, z datą wykrycia i dotkniętymi elementami), Zmitygowane / zaakceptowane (wymagają notatki), Do zgłoszenia (NIS2 / DORA).
- Klasyfikacja incydentu: pytania z art. 23 ust. 3 NIS2 albo z rozporządzenia 2024/1772 (DORA), podpowiedzi z danych systemu, decyzję zatwierdza człowiek.
- Terminy zgłoszeń liczone od wykrycia (NIS2: 24 h, 72 h, miesiąc; DORA: 4 h od klasyfikacji / 24 h, 72 h, miesiąc, z ulgą weekendową wg rozporządzenia 2025/301), gotowa treść do skopiowania, data wysłania i numer zgłoszenia, przypomnienia przez Powiadomienia, ikona na pasku. Przyczyna, działania i wnioski do sprawozdania końcowego.
- Powiadomienie o incydentach dla firmy (pole w karcie firmy) – wysyłane, gdy incydent dotyczy jej elementów.
- **Rejestr ryzyk**: zagrożenie, aktywa, prawdopodobieństwo × skutek (1–5), właściciel, decyzja z uzasadnieniem, ocena po działaniach, data przeglądu z przypomnieniem. Macierz 5×5 i propozycje ryzyk z danych systemu (CVE, koniec wsparcia, niebezpieczne ustawienia sieci, licencje, usługi bez RTO / RPO lub właściciela, konta bez 2FA) z opcją „Nie dotyczy” i uzasadnieniem.
- **Plan naprawczy** dla incydentu, ryzyka i luki w przeglądzie: szablon kroków dobierany automatycznie, osoby z powiązań (puste pole, gdy nie ma kogo zaproponować), edytowalny wykres Gantta z zależnościami, akceptacja tworzy zadania w projekcie. Opcjonalnie propozycja AI (gdy asystent AI jest skonfigurowany; adresy IP maskowane). Szablony kroków w Ustawienia → Słowniki → Szablony planów naprawczych.
- **Przegląd zgodności**: NIS2 art. 20, art. 21 ust. 2 lit. a–j, art. 23 i filary DORA; przy każdym punkcie dowody z systemu, ocena z uzasadnieniem, dokumenty, historia ocen i plan naprawczy. Wydruk do PDF i eksport CSV.
- **Ustawienia zgodności**: podleganie NIS2 / DORA, nazwa podmiotu, osoba kontaktowa, odbiorca zgłoszeń, kategoria podmiotu, powiadomienie, czas przypomnienia, projekt na zadania.
- Dashboard i Monitor: karta i kafelek „Zgodność NIS2 / DORA”. Nowy rozdział Pomocy „Zgodność NIS2 i DORA”.

## 2.5.15

- **Nowy moduł Licencje** (osobna grupa w menu: Licencje, Do odnowienia) zamiast starej listy w Organizacji. Pola: nazwa, opis, nazwa aplikacji, wersja, numer seryjny, numer licencji, serial / klucz albo login i hasło (szyfrowane, przycisk „Pokaż” dla osób z prawem do haseł), aktywna od / do (RRRR-MM-DD), aktywna, „uruchom powiadomienie X dni przed końcem ważności”, dostawca (firma) i adres panelu dostawcy.
- Licencję przypina się do wielu firm, projektów i konkretnych urządzeń każdego typu; na karcie urządzenia, firmy i projektu jest zakładka „Licencje” (z przypinaniem i odpinaniem).
- **Powiadomienie o końcu ważności** przez wybrane powiadomienia z Ustawienia → Powiadomienia: raz X dni przed końcem i drugi raz w dniu wygaśnięcia. Wybrani użytkownicy z rolą dostają je dodatkowo, oprócz odbiorców powiadomienia.
- Dokumenty licencji: pliki dodane w formularzu zapisują się jako dokument z rodzajem z listy (albo nowym rodzajem) i są w zakładce „Dokumentacja”. Historia przedłużeń zapisuje każdą zmianę okresu ważności.
- Licencje do odnowienia na Dashboardzie i w kafelku na Monitorze.
- Dotychczasowe licencje przenoszą się same: produkt → nazwa aplikacji, klucz → zaszyfrowany serial / klucz, przypisania do projektów → projekty. Starsze pola są w zwijanej sekcji „Dodatkowe”.
- **Typ firmy** (Ustawienia → Słowniki → Typy firm): Dostawca i Klient są stałe, kolejne dopisuje się w słowniku.
- Harmonogramy powiadomień: w kreatorze jest „Cały dzień” (domyślnie zaznaczony; po odznaczeniu włączają się godziny od–do), pod nim podgląd schematu crona, a przycisk „Dodaj” na dole.
- Dokumentacja: nowy rodzaj dokumentu można wpisać od razu w formularzu (dopisze się do słownika); w „Dotyczy każdego urządzenia typu” zamiast Aplikacji jest Licencja.

## 2.5.14

- Karta SIM (MikroTik): producent i model modemu bez cudzysłowów z RouterOS (było `"MikroTik" "R11e-LTE6"`). Agent relay 2.1.12.

## 2.5.13

- **Pełne dane modemu LTE przy karcie SIM (MikroTik)** – skan pyta też `/interface lte info number=0 once`. Komponent SIM ma teraz wszystkie pola z modemu: model i firmware modemu, IMEI, technologia i pasmo, sygnał (RSSI, RSRP, RSRQ, SINR), komórka, czas sesji, stan rejestracji. Technologia z sygnałem są w kolumnie „Parametry”, stan rejestracji w „Stan”, a całość w szczegółach komponentu.
- Nazwa operatora w komponencie (np. „SIM Orange” zamiast „SIM 26003”).
- Agent relay 2.1.11 (nowy skrypt skanu pobiera sam).

## 2.5.12

- **Karta SIM z MikroTika z RouterOS 7** – RouterOS 7 nie ma już polecenia `/interface lte info`, więc skan takiego urządzenia nie widział karty. Skan pyta teraz także `/interface lte monitor` (RouterOS 6 i 7), a karta trafia do Komponentów i do Sieć → Karty SIM.
- Operator podany przez modem jako kod sieci (np. `26003`) zapisuje się nazwą (Orange, Plus, T-Mobile, Play).
- Agent relay 2.1.10 (nowy skrypt skanu pobiera sam).

## 2.5.11

- **Karty SIM ze skanu w Sieć → Karty SIM** – karta wykryta w modemie LTE urządzenia (do tej pory widoczna tylko w Komponentach urządzeń) dopisuje się sama do ewidencji kart: numer ID, IMSI, operator (dla polskich sieci także z numeru IMSI), przypisana do urządzenia. Ręcznie wpisanej karcie skan uzupełnia tylko brakujące numery, nic nie nadpisuje i niczego nie usuwa. Karty z wcześniejszych skanów trafiają do ewidencji przy aktualizacji.
- MikroTik RouterOS 7: numer ID karty odczytywany z pola `uicc`, operator z `current-operator`.

## 2.5.10

- **Historia konfiguracji urządzeń sieciowych w zakładce Konfiguracja** – tabela wersji (wersja, od, do, zmiana) z przyciskiem „Pokaż” i „Porównaj” (aktywny, gdy zaznaczone są dokładnie dwie wersje). Porównanie pokazuje obie wersje obok siebie jak w PhpStorm: bloki usunięte, dodane i zmienione połączone łącznikami, zaznaczony zmieniony fragment wiersza, wspólne przewijanie, zwinięte niezmienione fragmenty. Od tej wersji historia zapisuje też oryginalny zrzut (z zasłoniętymi hasłami); starsze wersje mają tylko postać do porównań.
- **Monitor: „Skany w toku” jako wykres piłowy** – próbki co minutę z ostatnich 6 godzin połączone prostymi liniami (zamiast schodków z 5-minutowych maksimów), więc każdy przebieg skanowania widać jako osobny ząb: narastanie przy starcie i spadek po zakończeniu.

## 2.5.9

- **Konta ze skanu w zakładce „Konta i dostępy”** – skan urządzeń sieciowych dopisuje konta administratorów: MikroTik (`/user`: grupa, dozwolone adresy, ostatnie logowanie, wyłączone), FortiGate (`config system admin`), FortiManager i FortiAnalyzer (`config system admin user`: profil, zaufane adresy, ADOM, logowanie zdalne, 2FA) oraz Cisco IOS / NX-OS (`username … privilege` / `role`). Konta z `/etc/passwd` trafiają teraz także do serwerów fizycznych i wirtualizatorów, nie tylko do maszyn VM.
- Hasła nie da się odczytać z urządzenia, więc przy takim koncie w kolumnie hasła widać „NIEDOSTĘPNE”. Ręcznie wpisane hasło i osoba zostają; konto, którego kolejny skan nie znajduje, jest wyłączane (nie usuwane). Nieudany odczyt listy kont niczego nie zmienia.

## 2.5.8

- **Szybkie sprawdzanie urządzeń (jak w Nagiosie)** – osobno od pełnego skanu, domyślnie co 5 minut: ping wszystkich adresów naraz (nmap, bez zmian w obrazie), połączenie z portem zarządzania bez logowania (setki naraz) i przy SNMP odczyt czasu działania (spadek = ponowne uruchomienie). Port zamknięty też znaczy, że host żyje. 2000 nieodpowiadających adresów to około 9 s, więc 20 tys. urządzeń mieści się w kilku minutach. Wynik trafia do historii dostępności powiązanego elementu, na Monitor (nagłówek) i do powiadomień; przy urządzeniu w „Agentach skanujących” ikona serca z czasem odpowiedzi.
- **Agent relay 2.1.9** robi to samo u siebie (ping jednym gniazdem ICMP, porty nieblokująco) i od razu odsyła wynik do portalu. Odstęp: Ustawienia → Skanowanie urządzeń (portal i domyślnie agenty relay, 0–60 min, 0 = wyłączone) oraz dla jednego agenta Relay → Sieci; zmienna `SYSMON_HEALTH_INTERVAL` tylko do pierwszego kontaktu. Urządzenia za sondą albo przez hop sprawdza nadal tylko pełny skan.
- Przy dużej sieci pełny skan można teraz robić rzadziej (np. co kilka godzin) – stan „działa / nie odpowiada” daje szybkie sprawdzanie.
- Poprawka: historia dostępności liczyła ważność sprawdzenia ze zmiennej `SCAN_INTERVAL_SECONDS` zamiast z ustawienia „Pełny przebieg co”.

## 2.5.7

- **Monitor na pełnym ekranie:** bez tytułu strony u góry, a cała zawartość sama zmniejsza się do wysokości ekranu, więc dolne raporty nie są ucinane (dopasowanie także po każdym odświeżeniu i zmianie rozmiaru okna).

## 2.5.6

- **Monitor: wykres „Skany w toku (instancje)”** – ile skanów działa naraz: skany urządzeń portalu, skan głęboki portalu oraz skany i zlecenia RCE w agentach relay; bieżące liczby także w nagłówku karty. Karta obciążenia portalu ma teraz cztery wykresy (2×2).
- **Agent relay 2.1.8** zgłasza portalowi liczbę skanów i zleceń w toku oraz swój limit równoległych skanów (aktualizuje się sam). Agent starszy niż 2.1.8: liczba szacowana z odebranych wyników (czas skanów z ostatnich 5 minut), z opóźnieniem.
- **Skanowanie w trzech grupach ustawień** (Ustawienia → Skanowanie urządzeń):
  - **portal:** skanów naraz, minimalny odstęp i nowe **„Pełny przebieg co”** (wcześniej tylko zmienna `SCAN_INTERVAL_SECONDS`);
  - **agenty relay:** domyślnie urządzeń naraz i co ile pełny skan, z nadpisaniem dla jednego agenta na stronie Relay → Sieci. Agent 2.1.8 pobiera je przy każdym kontakcie z portalem i zmienia bez restartu; zmienne kontenera liczą się tylko do pierwszego kontaktu;
  - **Linux / Proxmox – sieci dodatkowe:** przeszukanie w kilku procesach naraz, każdy na innych adresach (jedno połączenie SSH, żaden host nie jest sprawdzany dwa razy), i najczęściej co ile minut – domyślnie i dla każdego urządzenia;
  - **agenty na hostach (cron):** raport najczęściej co ile minut – domyślnie i dla jednego hosta (kolumna „Raport co”). Agent z tej wersji pyta portal przed zbieraniem danych (`agent.php?due=`), a na hoście działa najwyżej jeden jego przebieg naraz (Linux: blokada w katalogu agenta, Windows: mutex). `SYS_MON_FORCE=1` wymusza przebieg.

## 2.5.5

- **Skanów naraz: najwyżej 500.** Nowy proces skanu rusza tylko przy wolnej pamięci serwera (co najmniej 10% i 512 MB), dalej też najwyżej tyle, ile przyjmie baza (`max_connections` minus 40).
- **Baza danych: `max_connections` 700** w nowych instalacjach (`docker-compose.db.yml`, zmienna `SYSMON_DB_MAX_CONNECTIONS`), żeby 500 skanów naraz miało zapas. Na istniejącej bazie: `SET PERSIST max_connections = 700;` albo przebudowa kontenera bazy.
- **Monitor: wykres działających agentów** obok obciążenia portalu – lokalne (agenty na hostach, które zgłosiły się w ostatniej godzinie) i zdalne (agenty relay i sondy z ostatnich 10 minut) na jednym wykresie.
- Proces próbek obciążenia budzi się także na starcie pełnego skanu (wcześniej po jego zatrzymaniu czekał do końca skanu).

## 2.5.4

- **Skanów naraz bez górnej granicy** (było najwyżej 100). Naraz rusza najwyżej tyle procesów, ile przyjmie baza danych (`max_connections` minus 40) – Ustawienia pokazują tę liczbę.
- **Monitor: obciążenie portalu** zamiast wykresu „Adresy w sieciach (największe)”: CPU, RAM i dysk (%) oraz sieć (kB/s) serwera portalu z ostatnich 24 godzin, a w nagłówku bieżące wartości z load i liczbą połączeń z bazą. Próbka co minutę, historia 30 dni (nowa tabela `portal_metrics`).

## 2.5.3

- **RCE – szukanie w listach urządzeń**: kropka to zwykła kropka, `*` = dowolny ciąg, `_` = jeden znak; pełny adres IP pasuje tylko w całości (10.0.0.1 nie znajduje już 10.0.0.10), niepełny – do początku adresu. Zmiana wyszukiwania czyści zaznaczenie w liście, a pozycje ukryte filtrem nie dają się zaznaczyć (np. Shift + klik), więc do wyboru nie trafiają przypadkowe urządzenia.

## 2.5.2

- **Wykres Gantta**: oś czasu ma co najmniej 3 szerokości ekranu i nie jest już rozciągana do szerokości okna – da się ją przesuwać w lewo i w prawo (dwa palce na touchpadzie, Shift + kółko, pasek przewijania), a przy brzegu dochodzi kolejny odcinek czasu. Przesunięcie w lewo nie cofa już strony w przeglądarce.
- **RCE jako osobne menu** z podstronami: Skrypty, Historia uruchomień, Dodaj skrypt, Variables, Credentials. Skrypty i historia to zwykłe tabele z wyszukiwaniem, filtrami i eksportem; wynik w historii rozwija się jak wcześniej.
- **Uruchamianie z listy skryptów**: zaznaczone skrypty, wybór urządzeń (wirtualizatory, VM, urządzenia sieciowe, serwery fizyczne, wykryte hosty – wiele naraz, z polem szukania) i ekran sprawdzenia przed kolejką.
- **RCE → Credentials**: zestawy loginu, hasła (szyfrowane) i opcjonalnie portu. Zestaw wybrany przy uruchomieniu zastępuje dane urządzenia; urządzenie bez danych dostępowych dostaje połączenie wprost z portalu. Agent relay 2.1.7 przyjmuje zestaw w zleceniu (starszy agent jest pomijany z powodem).
- **Dostępy zasobów**: jedna tabela ze wszystkimi dostępami i kolumną „Rodzaj” zamiast osobnych sekcji i listy według osoby; pole „Szukaj” przeszukuje wszystkie kolumny naraz, kafelki nad tabelą filtrują rodzaj, zasób i login prowadzą do edycji.

## 2.5.1

- Poprawka: aktualizacja do 2.5.0 mogła się zatrzymać na migracji bazy („Duplicate column name 'detail'”) i wycofać do poprzedniej wersji. Migracja tabeli asystenta AI jest teraz odporna na ponowne uruchomienie.

## 2.5.0

- **Asystent AI** (nowe menu pod Incydentami): po kliknięciu „Odśwież sugestie” zewnętrzne AI (Claude, API Anthropic) przegląda incydenty, alarmy, stan urządzeń, podatności, zmiany, zadania z kalendarza, projekty i powiązania, i pokazuje: podsumowanie z oznaczeniem faktów i przypuszczeń, plan naprawczy z kolejnością kroków, priorytety CVE według ekspozycji i aktywnego wykorzystywania (KEV) z obejściami, ryzyko zaplanowanych prac, zasięg incydentów i możliwe ścieżki ataku, schemat zależności, luki w danych i powtarzalny szum. Każdy wniosek wskazuje źródło (element, incydent, CVE). Asystent tylko doradza – niczego nie zmienia.
- **Rady priorytetowe albo raport szczegółowy**: domyślnie „Odśwież sugestie” daje 3–7 najważniejszych spraw – co zrobić, skutek, jeśli się tego nie zrobi, zagrożenia i ścieżkę zagrożenia. Pełny raport z zakładkami – po zaznaczeniu „Raport szczegółowy”.
- **Decyzje o CVE**: podatności oznaczone jako „nie dotyczy”, „zabezpieczone inaczej” albo „ryzyko zaakceptowane” AI traktuje jako decyzję zespołu i nie zgłasza ich ponownie.
- **Rozmowa z AI** pod analizą: dopytanie o rekomendacje i dopisanie, czego AI nie wie; rozmowa jest widoczna tylko dla jej autora.
- **Ustawienia → Ogólne → Asystent AI**: klucz API (zaszyfrowany w bazie), model, dokładność analizy, ukrywanie adresów IP przed wysłaniem, stała dodatkowa wiedza dla AI, sprawdzenie połączenia. Koszt każdej analizy i odpowiedzi jest pokazany przy wyniku. Menu trzeba włączyć w profilach uprawnień.
- **Minimalny odstęp między skanami** (`Ustawienia → Ogólne → Skanowanie urządzeń`, domyślnie 10 minut): automatyczny skan pomija urządzenie zeskanowane niedawno. Ręczne „Aktualizuj” skanuje zawsze od razu.
- Aktualizacja przebudowuje obraz portalu (oficjalna biblioteka PHP Anthropic instalowana przez Composer) – trwa kilka minut dłużej niż zwykle.

## 2.4.2

- **Równoległe skany urządzeń**: w `Ustawienia → Ogólne → Skanowanie urządzeń` pole „Skanów naraz” (1–100, domyślnie 4). Portal skanuje tyle urządzeń jednocześnie, każde w osobnym procesie – w harmonogramie i po „Aktualizuj”. Liczba jest sama zmniejszana, gdy baza nie przyjmie tylu połączeń.
- **Dostęp do skanowania hurtem**: w „Zmień hurtem” na listach wykrytych hostów, urządzeń sieciowych, serwerów, wirtualizatorów i VM operacja „Dostęp do skanowania – dodaj (SSH / Telnet / SNMP / API)” – jeden login i hasło dla wszystkich zaznaczonych.
- **Skaner i hop podpowiadane z wykrycia**: przy dodawaniu wykrytego hosta do skanowania (pojedynczo i hurtem) „Kto skanuje” i „Połączenie przez urządzenie (hop)” ustawiają się na podstawie tego, kto host wykrył – host z sieci dodatkowej Linuksa / Proxmoxa łączy się przez to urządzenie, host widziany przez agenta relay albo sondę – przez ten sam skaner. Wcześniej taki host dostawał skan z portalu i się nie łączył.
- **Strefa sieciowa sieci hurtem**: na liście sieci operacja „Strefa sieciowa – ustaw”.
- **Strefy sieciowe**: puste pole „Kolejność” przy nowej strefie nie daje już błędu – strefa trafia na koniec listy.
- **Sieci większe niż /24**: lista bloków /24 podaje liczbę zajętych adresów w bloku (urządzenia, serwery, VM i hosty wykryte skanem), a wybór bloku zostaje w zakładce „Adresy w sieci”.
- **Incydenty**: lista (Otwarte i Wszystkie) odświeża się sama co 30 sekund; Alarmy i Incydenty są w menu nad Projektami.
- **Monitor (ekran)**: zamiast wykresu „Stan wg rodzaju” – otwarte incydenty z CPU, RAM i dyskiem urządzenia oraz liczbą skanujących je agentów (lokalnych i zdalnych); nowy kafelek „Skanowanie”; odświeżanie co 30 sekund.

## 2.4.1

- **Publiczne adresy w sieci wewnętrznej**: skany, sieci dodatkowe (urządzenia i agenta relay), skan z portalu i skan głęboki przyjmują każdy zwykły adres IPv4, także publiczny – dla sieci wewnętrznych adresowanych publicznymi pulami. Odrzucane są tylko 0.x, loopback 127.x, link-local 169.254.x oraz multicast i zarezerwowane od 224.x. Agent relay przeszukuje też własne sieci z adresami publicznymi.
- Agent relay: skrypty 2.1.6.

## 2.4.0

- **Połączenie przez urządzenie (hop)**: w edycji urządzenia w „Agentach skanujących” pole „Połączenie przez urządzenie (hop)” – urządzenie w sieci, do której prowadzi tylko inny Linux / Proxmox (np. sieć za routerem z NAT), jest skanowane przez ten Linux: SSH tunelem SSH, Telnet przez przekierowanie portu, SNMP przez krótki skrypt w Pythonie uruchamiany na urządzeniu pośredniczącym na czas skanu. Skanuje ten sam skaner co urządzenie pośredniczące (portal, sonda albo agent relay). Hasło urządzenia pośredniczącego nie trafia na dysk ani do argumentów procesów.
- **Konsola przez urządzenie**: przyciski konsoli SSH / Telnet z dopiskiem „przez NAZWA” dla urządzeń z hopem i dla hostów znalezionych w sieciach dodatkowych – z portalu albo przez agenta relay, który skanuje urządzenie pośredniczące.
- **Sieci dodatkowe: banery, certyfikaty i strony WWW**: urządzenie przeszukujące sieci dodatkowe czyta też baner usługi (np. wersję SSH), certyfikat TLS (`openssl`) i stronę WWW (`curl`, a bez niego `openssl`, `bash` albo `nc`); hosty są rozpoznawane tak jak przy skanie z portalu.
- Agent relay: skrypty 2.1.5.

## 2.3.0

- **Rozpoznanie po certyfikacie TLS i stronie WWW**: skan otoczenia (portal, sonda i agent relay) czyta certyfikat z portów 443 / 8443 i nagłówki z 80 / 8080. Organizacja i nazwa CN wskazują producenta, system i rodzaj (np. CN „FGT…” = FortiGate), a host bez nazwy dostaje nazwę z CN. Rozpoznawani m.in. Fortinet, MikroTik, Cisco, Aruba, Huawei, Digi, Palo Alto, TP-Link, VMware, Proxmox i Juniper.
- **Producent z adresu MAC**: prefiksy z publicznego rejestru IEEE dla kilkudziesięciu producentów sprzętu sieciowego, serwerów, wirtualizacji, drukarek, kamer i IoT.
- **Proces przy porcie**: agent podaje proces, użytkownika, jednostkę systemd, ścieżkę programu i polecenie – także bez roota (przez systemd); stare „uid:104” zamieniane na nazwę konta. Agent Windows podaje ścieżkę programu i usługę.
- **Zmiany pakietów**: suma kontrolna listy pakietów; agent wysyła pełną listę tylko po zmianie albo raz na dobę. Historia dodanych, usuniętych i zmienionych pakietów w zakładce „Wersje i oprogramowanie”, a zmiana zgłasza incydent (poziom do wyboru w SIEM, domyślnie niski).
- **Sieci za routerem przeszukiwane z urządzenia**: w edycji urządzenia w „Agentach skanujących” pole „Sieci dodatkowe do przeszukania z tego urządzenia” (jedna w wierszu, do /16). Przy każdym skanie Linux albo Proxmox (SSH) sam pinguje te sieci i sprawdza porty hostów, które odpowiedziały – także gdy skanuje go sonda albo agent relay, który do tej sieci trasy nie ma. Hosty trafiają do „Wykrytych hostów”.
- **Sieci dodatkowe (routowane) agenta relay**: w widoku „Sieci” agenta lista sieci, w których agent nie ma adresu, ale ma do nich trasę – jedna w wierszu, do /16 (razem do 262 144 adresów). Agent pinguje je szybkim pingiem ICMP (sieć /16 w około minutę) i sprawdza porty hostów, które odpowiedziały; adresów MAC przez router nie widać.
- **Agent relay jak portal**: przy wykrywaniu swoich sieci czyta też certyfikat TLS i stronę WWW (nazwa z CN, producent, rodzaj), a urządzenia, które skanuje, z opcją „Użyj tego urządzenia do skanowania otoczenia” dostają skan otoczenia: hosty z ich tablicy ARP / DHCP są pingowane z urządzenia, a porty sprawdza agent. Plan liczy portal przy jednym skanie, agent wykonuje go przy następnym.
- Poprawka: w edycji urządzenia w „Agentach skanujących” niestandardowy port (np. SSH 2222) był po otwarciu formularza zamieniany na domyślny.
- Agent relay: skrypty 2.1.4.

## 2.2.9

- **Karta wykrytego hosta**: kliknięcie hosta otwiera jego kartę zamiast listy. Pierwsza zakładka „Host” to dane z wykrywania; host powiązany z elementem ewidencji ma obok wszystkie zakładki tego elementu (dane i edycja, projekty, zadania, dokumentacja, dostępność, bezpieczeństwo, konsola, RCE, położenie, osoby i licencje, zdjęcia, monitorowanie). Host bez elementu ma zakładkę „Ewidencja” z utworzeniem albo powiązaniem elementu – po utworzeniu wraca do karty hosta.

## 2.2.8

- Agent relay: **Sieci agenta** (przycisk „Sieci” na stronie „Relay”) – dla każdej adresacji agenta strefa sieciowa, firma, projekt i opis. Strefa trafia na sieć w ewidencji; firma, projekt i opis na hosty wykryte przez agenta w tej sieci (i ich elementy) oraz na urządzenia, które agent skanuje – raz, bez nadpisywania późniejszych zmian ręcznych. Puste pola nic nie zmieniają.
- **Poprawka – agent relay i sonda (skrypty relaya 2.1.2):** skan Linuksa, ESXi, Proxmoxa, Cisco i MikroTika przez agenta relay albo sondę kończył się błędem „Call to undefined function hw_components_from_raw()” (brakował parser komponentów sprzętu w paczce agenta). Agenty z automatyczną aktualizacją dostaną poprawkę same.
- Agent relay: **nazwa własna** (np. „Biuro Warszawa – serwer 2”) – przy pobieraniu agenta albo później na stronie „Relay” w kolumnie „Agent”. Widać ją w „Kto skanuje”, przy celach skanu, w „Wykryte przez”, w trasie konsoli, w sieci agenta i w SIEM (z identyfikatorem w nawiasie).

## 2.2.7

- Agent relay (skrypty 2.1.1): wykrywanie hostów przeszukuje każdą prywatną sieć, w której komputer agenta ma adres (najwyżej 8 sieci, każdą do /24), a nie tylko sieć z bramą domyślną. Interfejsy Dockera i wirtualne są pomijane. Agenty z automatyczną aktualizacją dostaną to same.
- Lista „Urządzenia skanowane zdalnie”: „Powiązanie” i opis w „Status” są skrócone do 20 znaków z „…” – pełny tekst w dymku po najechaniu, kliknięcie „…” rozwija go na miejscu. Filtry i wyszukiwanie dalej widzą cały tekst.

## 2.2.6

- Agent relay: na stronie „Relay” nowa kolumna „Adresy IP” – wszystkie adresy IPv4 komputera agenta, tak jak je zgłasza (z oznaczeniem interfejsu z bramą domyślną). Widać od razu, czy agent ma dostęp do sieci, którą ma skanować.
- Strona „Relay”: tryb „klient (agent → portal)” jest tłumaczony.

## 2.2.5

- **Cel skanu za agentem relay**: w formularzu „Dodaj urządzenie” pole „Kto skanuje” ma agenty relay. Dane logowania trafiają do agenta, wynik do tego samego wpisu, a usunięcie wpisu usuwa je z agenta. Wynik od agenta nie tworzy już drugiego wpisu, gdy cel ma własną nazwę.
- **Strefa sieciowa hurtem**: na listach urządzeń, serwerów, wirtualizatorów, maszyn VM i wykrytych hostów „Zmiany hurtowe” mają „Strefa sieciowa – ustaw ręcznie” (strefa albo „bez strefy”) i „licz z sieci”. Strefa ręczna zastępuje wyliczoną i ma znaczek ręki.
- Strefy: host widziany przez interfejs routera w sieci bez strefy nie dostaje już strefy z innego interfejsu tego routera (wcześniej wszystkie hosty takiej sieci trafiały do strefy innej sieci routera).
- **Wykryte przez**: nowa kolumna na listach wykrytych hostów, urządzeń sieciowych, serwerów, wirtualizatorów, maszyn VM i sieci oraz pole w ich kartach – portal, sonda, agent relay albo agent na hoście (po najechaniu: przez jakie urządzenie lub cel skanu).

## 2.2.4

- Agent relay: formularz domyślnie wybiera tryb klient (agent łączy się z portalem – nie trzeba wpisywać jego adresu). W trybie serwer bez wpisanego adresu portal przyjmuje adres hosta, który pobrał paczkę z linku.

## 2.2.3

- Agent relay na Linuksie: obraz buduje się w sieci hosta, więc instalacja działa też tam, gdzie Docker nie ma sieci `bridge` (błąd „network bridge not found”, np. `"bridge": "none"` w `/etc/docker/daemon.json`).

## 2.2.2

- **Agent relay z linku**: przycisk „Link do instalacji z sieci” daje polecenie (`curl` albo `wget`) do wklejenia na hoście – pobiera paczkę, w razie potrzeby instaluje Dockera i Docker Compose i uruchamia agenta. Link jest jednorazowy i ważny godzinę. Nowy `install.sh` jest też w ZIP-ie; `start.sh` działa także ze starszym `docker-compose`.
- **Sudo przy skanie SSH**: skan Linuksa i Proxmoxa próbuje kolejno konto root, sudo bez hasła i sudo z hasłem konta skanu. Log skanu podaje, co zadziałało. Hasło idzie tylko na wejście sudo, a nieudana próba nie jest powtarzana w tym samym skanie.
- **Narzędzia bezpieczeństwa przez SSH**: host skanowany przez SSH (portal, sonda, agent relay) nie potrzebuje już crona agenta – skan oddaje stan narzędzi i instaluje zaznaczone w tle. Zapisanie narzędzi zleca od razu skan.
- **Konsola** w kartach maszyn wirtualnych, serwerów fizycznych i wirtualizatorów: przycisk SSH/Telnet dla każdego adresu z otwartym portem.
- Agent: pusta blokada trybu `--security` była na Alpine/busybox brana za zajętą.

## 2.2.1

- FortiManager i FortiAnalyzer (typ „FortiGate”, SSH): skan zbierał tylko interfejsy, bo te urządzenia odpowiadają w innym formacie niż FortiGate. Teraz zapisuje model, numer seryjny, wersję, trasy, CPU, RAM, dysk, tryb HA, licencję i listę urządzeń zarządzanych przez FortiManagera (z linkami do znanych FortiGate'ów). Pomija polecenia, których te urządzenia nie mają, więc skan trwa krócej.
- Podatności (CVE) sprawdzane są też dla FortiManagera i FortiAnalyzera.

## 2.2.0

- **HTTPS**: portal działa też na porcie 8443 (albo pierwszym wolnym). `Ustawienia → HTTPS i domena`: własny certyfikat, prośba o certyfikat (CSR), wgranie certyfikatu domeny i przekierowanie z HTTP. Port 443: `./install.sh --https-port 443`.
- **Zapamiętaj mnie na 48h** na stronie logowania. Ciasteczka sesji są niedostępne dla skryptów strony, a po HTTPS wysyłane tylko szyfrowanym połączeniem.
- **Portal jako urządzenie skanujące** (`Agenty skanujące → Ten portal`): przegląda podane sieci bez routera i bez haseł.
- Serwer WWW nie pokazuje już listy plików w katalogach.
- Usunięto tryb próbny akcji zasilania i zmienną `SYSMON_POWER_ENABLED`: kto ma uprawnienie do zasilania, ten po potwierdzeniu naprawdę restartuje, wyłącza i włącza.
- Odrzucone logowanie SSH przy dodawaniu hosta pokazuje „Błędny login lub hasło” zamiast ostrzeżeń PHP. Błędy PHP trafiają do logu, nie na stronę.

## 2.1.1

- Kopia (`./run.sh export`) na Linuksie pomijała klucz szyfrujący i załączniki, gdy uruchamiał ją zwykły użytkownik. **Kopie zrobione wcześniej na Linuksie wykonaj jeszcze raz.** Przywracanie też działa już z takiego konta.
- Harmonogram nie zostawia po sobie zakończonych procesów (po kilku dniach mogło zabraknąć miejsca na nowe).
- Instalator na końcu pokazuje prawdziwy adres portalu.

## 2.1.0

- Baza może stać na osobnym serwerze: `install-sql.sh`, a portal łączy się z nią przez `./install.sh --db-host`. Kopie i aktualizacje działają tak samo.
- Instalatory OpenSearch, Logstasha i rsysloga same instalują Dockera.
- SIEM (w budowie): menu „Incydenty”, połączenie z OpenSearch Security Analytics (Ustawienia → SIEM), automatyczne zadania i powiadomienia z incydentów.
- Zakładka „Bezpieczeństwo” przy serwerach i maszynach Linux: administrator zaznacza narzędzia (auditd, AIDE, Lynis, OpenSCAP, SELinux/AppArmor, Suricata, ClamAV, USBGuard, Falco, osquery), a agent doinstalowuje brakujące.
- Bezpieczeństwo sieci (routery, przełączniki, zapory): historia konfiguracji z listą zmian, wykrywanie niebezpiecznych ustawień (MikroTik, Cisco, FortiGate) i reguły dla logów syslog (próby logowania, nowe adresy, zmiany kont, restarty). Wszystko tworzy incydenty.
- Hasła i klucze są zasłaniane, zanim portal zapisze konfigurację urządzenia.
- Logi urządzeń za agentem relay: agent odbiera syslog (UDP i TCP, domyślnie port 514) i oddaje go portalowi tunelem. Bez tunelu logi czekają u agenta. W Docker Desktop potrzebna jest nowa paczka agenta.
- Przy każdym urządzeniu sieciowym: dokąd ma wysyłać logi i gotowe polecenia z właściwym adresem. W „Ustawienia → SIEM” lista wszystkich miejsc odbioru logów.
- Strefy sieciowe: lista w „Ustawienia → Słowniki” zastępuje pole tekstowe „Strefa bezpieczeństwa”. Portal sam wylicza strefy urządzeń, serwerów i maszyn; mapa warstwowa i schematy klasyczne mogą się na nie dzielić.
- Agenty skanujące: dodawanie i edycja urządzenia na osobnej stronie (dodawanie także w menu), narzędzia bezpieczeństwa w edycji hosta z Linuksem, wyraźny podział na urządzenia skanowane i raporty z hostów.
- Łączenie wpisów: wybór każdej wartości i grupy danych osobno.
- Maszyny wirtualne: łączenie podwójnych wpisów tego samego hosta (podpowiedź po adresie MAC albo „Zmień hurtem”). Skan wirtualizatora przejmuje maszynę dodaną wcześniej przez agenta, zamiast tworzyć drugą.
- Skan wirtualizatora: maszyny z tym samym adresem IP nie są już sklejane w jedną.
- Skan: ESXi albo Proxmox dodany omyłkowo jako Linux jest rozpoznawany i zapisywany jako wirtualizator.
- Katalog `siem/`: instalatory OpenSearch (z Security Analytics), Logstasha i rsysloga, każdy jednym poleceniem, także na osobnych serwerach.
- Agent: nowy tryb `--security` (włączenie: `--security-install`) wysyła co 5 minut stan narzędzi i nowe wpisy logów.
- Stopka z wersją i autorem. Po kliknięciu otwiera się okienko z opisem i formularzem sugestii do autora.
- Telefon: górny pasek zawija się, więc konto, wylogowanie i okienka mieszczą się na ekranie.

## 2.0.0

- **Nowa nazwa: SIEMDB** (dawniej SysMon). Kontenery, zmienne w `.env` i agenty zachowują dotychczasowe nazwy, więc niczego nie trzeba przestawiać.
- Nowy model agentów relay: stały tunel SSH między portalem a agentem, zestawiany w dowolną stronę. Agent sam skanuje i wysyła wyniki po API przez tunel.
- **Stare agenty relay trzeba raz wymienić**: pobrać nową paczkę w „Ustawienia → Agenty → Agent relay” i uruchomić `./start.sh`. Potem skrypty aktualizuje portal, ponawiając co minutę po nieudanej próbie.
- Konsola SSH/Telnet do urządzeń za agentem idzie przez tunel. Portal pamięta trasę do każdego urządzenia; można ją też ustawić na stałe. Skrypty RCE używają tej samej trasy i nie wykonują się, gdy nie wiadomo, o którą sieć chodzi.
- Ten sam adres IP w różnych sieciach to różne hosty. Każdy agent relay ma osobną sieć (można ją ustawić jako wspólną z portalem albo innym agentem); urządzenia o tym samym adresie lub nazwie za różnymi agentami nie łączą się już w jeden wpis.
- Agent skanuje wiele urządzeń naraz. Wyniki z czasu zerwanego tunelu trafiają na wykresy z właściwą godziną.
- Nowy kontener `sysmon_tunnel` i port `SYSMON_TUNNEL_PORT` (2222 albo pierwszy wolny), potrzebny tylko agentom w trybie klient. Klucze tunelu są w `tunnel/keys` i w kopii `./run.sh export`.
- Zapis wyników skanów około 10 razy szybszy. Zmienia się konfiguracja bazy, więc `./run.sh` raz uruchomi ją ponownie.
- Dwa jednoczesne skany tego samego Linuksa nie nadpisują sobie już wyniku.
- Języki: polski, angielski, niemiecki, hiszpański i francuski – cały portal razem z Pomocą. Wybór flagą na górnym pasku albo na stronie logowania, zapisany na koncie. Treść logów i odpowiedzi API dla innych systemów zostają po polsku.
- Każdy przygotowany tekst można zmienić, także po polsku: w „Ustawienia → Tłumaczenia” albo klikając go na stronie (przycisk z ołówkiem). Nowe uprawnienie „Poprawia teksty portalu”.
- Menu: agenty, użytkownicy, słowniki, API i dzienniki są teraz w „Ustawieniach”.
- Profile uprawnień: osobne prawa dla każdego rodzaju elementu i wybór widocznych menu. Dotychczasowe role są profilami wbudowanymi.
- Monitorowanie: dzwonek przy ważnych wartościach (warunki >, <, ≠), gwiazdka zapisująca wartość wzorcową, strona „Alarmy” i licznik na górnym pasku.
- Powiadomienia e-mailem, SMS-em (SMSAPI) i przez HTTP POST/GET, z harmonogramami w zapisie crona, przypomnieniami i wysyłką próbną.
- Konfiguracja poczty i SMS w „Ustawienia → Powiadomienia”; hasła i tokeny są zaszyfrowane w bazie.
- Drugi etap logowania: aplikacja albo kod SMS. Reset hasła linkiem z e-maila, strona „Moje konto” i ustawiane wymagania dla haseł.
- Gdy nie może zalogować się żaden administrator: `php app/cli/reset-2fa.php adres@email`.
- Użytkownicy: edycja i usuwanie kont bezpośrednio z listy.
- „Eksport i czyszczenie”: kopia bazy do pliku oraz czyszczenie danych z podwójnym potwierdzeniem i automatyczną kopią.

## 1.1.0

- Portal zapisuje wersję każdego agenta relay i sam go aktualizuje podpisaną paczką ZIP: agent-klient ją pobiera, agent-serwer ją dostaje. Nieudana aktualizacja cofa się do poprzedniej wersji.
- Konsola SSH/Telnet do urządzeń za agentem relay - tym samym portem, bez dodatkowej konfiguracji.
- Poprawione zapisywanie danych dostępowych na stronie „Wykryte hosty przez agenty” (formularz niczego nie zapisywał).
- Agenty relay sprzed tej wersji trzeba raz zaktualizować ręcznie: pobrać nową paczkę i uruchomić `./start.sh`.

## 1.0.2

- Instalator sam instaluje i uruchamia Dockera, gdy go nie ma.
- Nowy tryb sieci hosta (Linux): portal, skany i konsola działają wprost w sieci hosta, więc skany widzą adresy MAC, trasy i VPN-y. Nowe instalacje na Linuksie używają go domyślnie; istniejącą przełącza `./install.sh --network host`.

## 1.0.1

- Instalator pyta o port strony WWW i sprawdza, czy jest wolny; port można zmienić później (`./install.sh --port 9090`).
- Opis instalacji i codziennego uruchamiania oraz zrzuty ekranu w README.

## 1.0.0

- Instalacja jednym poleceniem (`./install.sh`): osobno baza, osobno portal, losowe hasła, pusta baza.
- Aktualizacja z panelu (`Ustawienia → Aktualizacja`) z kopią bazy i automatycznym powrotem do poprzedniej wersji po błędzie.
