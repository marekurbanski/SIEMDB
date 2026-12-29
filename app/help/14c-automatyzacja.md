# Automatyzacja

<!-- grupa: Skrypty | strony: automation, automation_runs, automation_approvals, automation_exclusions, automation_new | opis: Wbudowany edytor przepływów: wyzwalacze, warunki, pętle, parsowanie danych, AI, skrypty RCE, e-mail / SMS, zgody, historia uruchomień. -->

Menu **Automatyzacja** łączy kroki w przepływy: coś się dzieje (nowy incydent, alarm, wynik skanu, urządzenie przestaje odpowiadać, koniec skryptu RCE, wywołanie API) albo przychodzi pora z harmonogramu, a dalej strzałki prowadzą przez kolejne bloki. Każdy blok widzi wynik poprzedniego i wszystkich wcześniejszych.

Edytor jest częścią portalu (bez osobnej usługi i logowania). Dostęp: administratorzy zawsze, inne osoby po zaznaczeniu **Automatyzacja** w ich profilu uprawnień (Ustawienia → Profile uprawnień).

## Podstrony

- **Automatyzacje** – lista: włącz / wyłącz, **Uruchom** (start jak ręczny), **Kopiuj**, **Historia**, **Usuń**. Administratorzy widzą wszystkie, inne osoby tylko swoje.
- **Historia uruchomień** – wynik, wyzwalacz, czas i liczba kroków; **Szczegóły** pokazują dane wyzwalacza i wynik każdego kroku, a **Pokaż w edytorze** – przebieg na schemacie. Zaznaczone uruchomienia można puścić jeszcze raz przyciskiem **Uruchom ponownie zaznaczone** (np. po awarii AI); **Zaznacz zakończone błędem** wybiera wszystkie nieudane. Nowe uruchomienie dostaje te same dane wyzwalacza i obecny schemat, a jego kroki wykonują się naprawdę.
- **Do zatwierdzenia** – kroki czekające na zgodę i ostatnie decyzje. Gdy coś czeka, w górnym pasku jest ikona z liczbą.
- **Wykluczenia** – nazwane grupy adresów IP, sieci (CIDR) i domen, np. „Nie rób reguł IP” z własnymi sieciami, VPN i adresem portalu. Używa ich blok **Wykluczenia**; incydentów i logów SIEM grupy nie zmieniają. Licznik **Trafienia** pokazuje, ile razy wpis zadziałał, a przy grupie widać, które automatyzacje jej używają. Zmienia je administrator.
- **Nowa automatyzacja** – pusty edytor.

## Edytor

- **Dodawanie bloków**: kliknij blok w palecie po lewej. Nowy blok staje pod zaznaczonym (albo ostatnio dodanym) i od razu dostaje od niego strzałkę. Bloki można też przeciągać na schemat.
- **Strzałki** biegną z góry na dół: ciągnij od kropki wyjścia (dół bloku; przy kilku wyjściach podpis pod kropką) do kropki wejścia innego bloku (góra). Kolory: zielona – „tak” / „zgoda”, czerwona – „nie” / „odmowa”, fioletowa przerywana – „powtórz” w pętli. Kliknięta strzałka albo blok znika klawiszem **Delete** (blok także krzyżykiem).
- **Ustawienia kroku**: kliknij blok – panel po prawej. Przycisk **{{ }}** przy polu wstawia dane z wyzwalacza, wcześniejszych kroków i zmiennych.
- **Zapisz** zapisuje schemat; **Zapisz i testuj** zapisuje i od razu uruchamia przepływ z danymi testowymi bloku **Ręcznie** albo **Wywołanie API**; przy wyzwalaczu incydentu, alarmu, wyniku skanowania, dostępności albo końca skryptu RCE – z prawdziwym zdarzeniem wybranym w polu **Dane do testu z edytora** (domyślnie najnowszym), tak jakby właśnie się wydarzyło. Test działa naprawdę – AI, zadania, incydenty, skrypty RCE na urządzeniach i wiadomości. Na zgodę w **Do zatwierdzenia** (albo przyciskami w panelu kroku) czekają tylko bloki z zaznaczonym **Wymagaj zgody przed wykonaniem**. Wynik widać na schemacie: zielona ramka – udany krok, czerwona – błąd, żółta – czeka, wyblakły – krok, do którego nie doszło; strzałki przebytej drogi są zielone, gdy krok za nimi się wykonał, niebieskie i płynące, gdy krok trwa albo czeka, a czerwone przy błędzie. Kliknięty blok pokazuje na górze panelu swój status: początek, czas, wynik albo błąd, a gdy czeka na zgodę – jej treść, termin (bez decyzji krok kończy się błędem) i przyciski **Zatwierdź** / **Odrzuć**. Pod schematem jest **Log uruchomienia**: kroki po kolei z godziną, statusem, czasem i krótkim wynikiem; kliknięcie wiersza pokazuje ten blok. Edytor od razu pokazuje ostatnie uruchomienie i odświeża je, dopóki trwa; trwające uruchomienie można zatrzymać przyciskiem **Przerwij** (krok, który właśnie trwa, dokończy się, następne już nie).
- **Agent AI** (rozwijana sekcja nad ustawieniami kroku): opisz zwykłymi słowami, co ma się dziać, np. „nowy incydent → raport PDF e-mailem → ping 8.8.8.8 na urządzeniu z incydentu”, i kliknij **Zbuduj schemat**. Agent sam dobiera bloki, strzałki i dane między krokami, wybiera tylko istniejące skrypty RCE, powiadomienia i projekty, a pod przyciskiem wypisuje, co trzeba sprawdzić. Szkic trafia na schemat – nic się nie zapisuje ani nie uruchamia, dopóki nie klikniesz **Zapisz**. Skrypty RCE i wiadomości ze szkicu mają zaznaczoną zgodę przed wykonaniem. Agent korzysta z klucza z **Ustawienia → Asystent AI** (koszt zwykle kilka centów) i wymaga dostępu do Asystenta AI; adresy IP w opisie są maskowane jak w innych krokach AI. Gdy w opisie wprost prosisz o automat bez pytania (np. „żeby nie pytał”), żaden krok nie czeka na zgodę. Urządzenia wymienione w opisie po adresie IP i osoby wymienione z imienia agent dostaje z ich id; w pętli po liście sam zamienia `{{ trigger.… }}` na bieżący element `{{ loop.item.… }}`. Ostatni opis zapisuje się przy automatyzacji i wraca w polu opisu z datą – możesz go poprawić i zbudować schemat od nowa.
- Lista **Uruchomienia** w pasku pokazuje na schemacie każde z ostatnich uruchomień. Przyciski lupy zmieniają powiększenie, ⤢ dopasowuje cały schemat do okna, a przycisk ze schematem drzewa układa bloki od wyzwalacza w dół (gałęzie obok siebie). Schematy z poprzednich wersji (bloki w rzędzie) układają się tak same przy otwarciu – zapisz, żeby zachować nowy układ.

Automatyzacja ma jeden wyzwalacz. Włączyć można tylko automatyzację z wyzwalaczem.

## Bloki

**Wyzwalacze**

- **Ręcznie** – przycisk **Uruchom** albo test w edytorze; pole **Dane testowe (JSON)**.
- **Harmonogram** – co N minut, codziennie o godzinie, w wybrane dni tygodnia albo wyrażenie cron (minuta godzina dzień miesiąc dzień-tygodnia, np. `0 7 * * 1-5`).
- **Incydent bezpieczeństwa** – nowy lub zmieniony incydent, próg ważności, opcjonalnie tylko gdy zawiera tekst (nazwa, host, IP). Gdy poziom otwartego incydentu wzrośnie do progu, automatyzacja dla nowych incydentów rusza także dla niego (raz).
- **Alarm z urządzenia lub serwera** – początek alarmu albo powrót do normy, rodzaj elementu.
- **Wynik skanowania** – koniec skanu urządzenia (udany / z błędem).
- **Dostępność urządzenia** – szybkie sprawdzenie (ping / port): przestało albo znów odpowiada.
- **Koniec skryptu RCE** – wynik skryptu (udany / z błędem), opcjonalnie jednego skryptu.
- **Wywołanie API** – start z zewnątrz (patrz niżej).

**Przepływ**

- **Warunek** – wszystkie albo którykolwiek z warunków (równa się, większe, zawiera, zaczyna się, wzorzec regex, puste…); wyjścia **tak** / **nie**.
- **Wybór drogi** – porównuje wartość z listą przypadków (jeden w linii); każdy przypadek ma swoje wyjście, ostatnie to **inne**.
- **Wykluczenia** – szuka adresów IP (i domen, jeśli grupa je ma) w podanej wartości, np. `{{ steps.8.data.ip }}` albo `{{ loop.item }}`, i sprawdza je w wybranej grupie. Adres z grupy – wyjście **wykluczone**, inaczej **dalej**. Tryb **którykolwiek adres jest w grupie** albo **wszystkie adresy są w grupie**. Dane idą dalej bez zmian, z dopisanymi polami `excluded`, `matched` (adresy z grupy) i `kept` (adresy spoza grupy). Wstaw go przed krokiem, który blokuje adres (np. RCE z regułą firewalla), żeby automatyzacja nigdy nie zablokowała Twoich adresów.
- **Ocena zagrożenia (bez AI)** – decyduje o blokadzie adresu bez wywołania AI, więc nic nie kosztuje. Liczy punkty (0–100): poziom incydentu (niski 5, średni 20, wysoki 40, krytyczny 55), reguła oznaczona techniką ataku (+10), liczba trafień (+5 do +15), inne incydenty z tego adresu w 30 dni (+10 do +30), wcześniejszy incydent wysoki albo krytyczny (+10), ataki na różne urządzenia (+15), incydenty przyjęte jako znane ryzyko (−30). **Czułość** ustawia progi: ufny (blokada od 85, bez blokady do 45), spokojny (70 / 35), zrównoważony (55 / 25), czujny (40 / 15), paniczny (blokuje każdy obcy adres). Wyjścia: **blokuj**, **nie blokuj** i **niepewne** – wynik między progami; tam podłącz krok AI, wtedy AI ocenia tylko przypadki wątpliwe. Adres prywatny, własny, z wykluczeń albo skanera SIEMDB zawsze daje **nie blokuj**. Powody są w `{{ prev.reason_text }}`, wynik w `{{ prev.score }}`.
- **Pętla** – N razy, dla każdej pozycji listy albo dopóki warunek jest spełniony. Wyjście **powtórz** prowadzi do kroków pętli – ostatni z nich połącz strzałką z powrotem z wejściem pętli; po ostatnim powtórzeniu idzie wyjście **gotowe**. W krokach pętli: `{{ loop.item }}`, `{{ loop.index }}` (od 0), `{{ loop.n }}` (od 1). Limit powtórzeń: pole **Najwięcej powtórzeń**, najwyżej 1000.
- **Pauza** – czeka sekundy, minuty albo godziny.
- **Zgoda człowieka** – czeka na decyzję w **Do zatwierdzenia**: wyjście **zgoda** albo **odmowa** (także po upływie czasu).
- **Koniec** – kończy uruchomienie ze stanem udane albo błąd.

**Dane**

- **Pobierz dane SIEMDB** – incydenty i szczegóły incydentu, **powiązane urządzenia** incydentu (każde z polem `ref` w postaci `rodzaj:id`, typem urządzenia dla RCE i znacznikiem `main` dla urządzenia głównego), **zadania incydentu i ich postęp**, **przegląd incydentów** (nowe z ostatnich godzin, podjęte – w toku albo z osobą obsługującą, stare nierozwiązane i niepodjęte, zamknięte w tym czasie; gotowy tekst w `text`), **postęp zadań per incydent** (zakończone z wszystkich, średni postęp, zadania po terminie, incydenty bez zadań), aktywne alarmy, elementy ewidencji, urządzenia, **podatności z urządzeniem** (każda ma `device_ref` i nazwę urządzenia, lista `devices` zbiera urządzenia z ich CVE; filtr po urządzeniach, np. `{{ trigger.entity_type }}:{{ trigger.entity_id }}` albo lista z kroku „powiązane urządzenia”), **logi SIEM** (zapytanie jak w wyszukiwarce SIEM z ostatnich minut, serwery Linux, sieć albo oba; puste zapytanie nie zwraca nic) i wynik uruchomienia RCE.
- **Parsowanie danych** – JSON, CSV, linie, tabela tekstowa (np. wynik `print` z MikroTika), klucz: wartość albo wyrażenie regularne z grupami nazwanymi. Wynik: `items` (lista) i `count`.
- **Skrót danych dla AI** – z dużych danych (logi SIEM, incydenty, kilka kroków naraz) zostawia adresy IP z liczbą wystąpień (zewnętrzne osobno, sieci wewnętrzne do ustawienia), powtarzające się komunikaty z przykładem, hosty, programy i zakres czasu; najczęstszy zewnętrzny adres to `top_ip`. Postaw go przed krokiem AI. Gdy dane dla AI i tak przekroczą limit (ok. 200 tys. znaków), krok AI nie przerywa się już błędem: sam skraca dane i dołącza taki skrót.
- **Filtr i sortowanie listy** – zostawia pozycje spełniające warunki (pole pozycji: `{{ item.nazwa }}`), sortuje i przycina.
- **Ustaw zmienne** – zapisuje wartości jako `{{ vars.nazwa }}`; pole **Zwiększ o 1 zmienną** robi licznik.
- **Tekst z szablonu** – składa tekst z danych (`{{ prev.text }}` dla następnych kroków).
- **Raport z menu Raporty** – gotowy albo zapisany raport (incydenty i ataki, podatności, system, zadania, zużycie AI) za wybrany okres: tekst, liczby i plik. Szczegóły w dziale „Raporty”.
- **Raport podatności (PDF)** – liczby, krótki tekst do wiadomości i plik PDF z pełną listą.
- **Utwórz plik** – PDF, TXT, CSV, JSON albo Markdown z tekstu, np. do załącznika.

**AI** (klucz z Ustawienia → Asystent AI; adresy IP w poleceniu i danych są maskowane jak w Asystencie)

- **AI: przetwórz** – polecenie i dane z poprzednich kroków; wynik jako tekst, dane JSON (pola dla następnych kroków, np. `{{ prev.data.level }}`), kod albo plik.
- **AI: wybierz drogę** – przypisuje dane do jednej z kategorii; każda kategoria ma swoje wyjście, ostatnie to **inne**.
- **AI: filtruj listę** – zostawia pozycje spełniające opisane kryterium (np. „tylko prawdziwe ataki”).

Polecenie pisz zwykłymi słowami, np. „oceń, czy to atak, i podaj adres do blokady”. AI dostaje razem z nim wbudowany opis SIEMDB i zasady oceny ataków, cel i kroki tej automatyzacji, to, co następne kroki zrobią z odpowiedzią (warunki, zmienne skryptu), oraz fakty z portalu o adresach IP z danych: własny, prywatny, w grupie wykluczeń, znane urządzenie, wcześniejsze incydenty. Dołączana jest też wiedza o środowisku z Ustawienia → Asystent AI. AI samo niczego nie wykonuje – działają następne bloki; gdy brakuje bloku potrzebnego do polecenia, AI ma o tym napisać. Tekst z logów jest oznaczony jako dane, a AI ma ignorować polecenia wpisane w nim przez atakującego.

**Działania**

- **Skrypt RCE na urządzeniu** – skrypt na elemencie (opcjonalnie z zestawem Credentials), czekanie na wynik. Element można wybrać na stałe albo wziąć **z danych**: rodzaj „urządzenie z danych (rodzaj:id)” i pole **Urządzenie**, np. `{{ loop.item.ref }}` w pętli po urządzeniach incydentu, `{{ prev.main.ref }}` albo `{{ item.device_ref }}` z listy podatności. Skrypt może być stały, **dobrany do rodzaju urządzenia** (pierwszy z listy **Dozwolone skrypty** dla MikroTik, Linux, Windows…; ta sama automatyzacja działa wtedy na różnych urządzeniach) albo wskazany przez wcześniejszy krok (np. AI) – wtedy też tylko z listy dozwolonych. Zmienne z automatyzacji trafiają do treści skryptu w miejsce `[FLOW:nazwa]`; każda zmienna ma regułę (adres IP, sieć, liczba, słowo, nazwa hosta, adres MAC, krótki tekst bez znaków powłoki) – wartość niezgodna z regułą zatrzymuje skrypt przed uruchomieniem. Skrypt z `[FLOW:…]` uruchomiony ręcznie z menu RCE nie wykona się.
- **E-mail / SMS** – wysyłka przez powiadomienie z Ustawienia → Powiadomienia (odbiorcy i kanał stamtąd), własny temat i treść, załączniki z wcześniejszych kroków (np. `{{ prev.file }}`; tylko e-mail, do 8 MB razem). Wybór **powiadomienia o nowych incydentach (ustawienia SIEM)** wysyła przez wszystkie powiadomienia zaznaczone w SIEM → Ustawienia (np. e-mail z załącznikiem i SMS bez niego) – jeden blok do alarmów o incydentach we wszystkich automatyzacjach.
- **Zadanie w projekcie** – jedno zadanie albo **po jednym dla każdej pozycji listy** (np. lista zadań z AI: `{{ prev.data.tasks }}`; w tytule i opisie pozycja to `{{ item }}`, np. `{{ item.title }}`, termin np. `{{ item.days }}` dni; najwyżej 30 zadań, jedna zgoda na całą listę). Z polem **Incydent (id)** zadania trafiają do planu naprawczego incydentu (karta incydentu, raporty postępu) i dostają jego urządzenia. Pola **Start** i **Koniec** (np. `{{ item.start }}`, `{{ item.end }}`), **Osoby odpowiedzialne** oraz **Zależy od** (tytuły wcześniejszych zadań z tej samej listy, np. `{{ item.depends_on }}` – stają się zadaniami nadrzędnymi).
- **Incydent: dodaj / zmień**, **Analiza AI incydentu**. Przy zmianie incydentu można wpisać **Przyczyny**, **Działania** i **Wnioski** (np. z AI).

Kod napisany przez AI nigdy nie wykonuje się sam: wychodzi jako tekst albo plik. Uruchomić można tylko skrypt RCE zapisany w portalu.

Każdy blok z działaniem ma pole **Przy błędzie**: zatrzymaj automatyzację albo idź dalej (wynik kroku: `error`).

## Dane między krokami

W polach oznaczonych **{{ }}** wpisujesz wyrażenia:

- `{{ trigger.title }}` – dane wyzwalacza, `{{ prev.output }}` – wynik poprzedniego kroku, `{{ steps.3.items }}` – wynik kroku #3 (numer widać na bloku), `{{ vars.n }}` – zmienne, `{{ now }}`, `{{ today }}`.
- Filtry po kresce: `{{ prev.items | count }}`, `{{ prev.items | pluck:host | join:", " }}`, `{{ trigger.source_ip | default:"-" }}`, `{{ prev.output | slice:0:2000 }}`, `{{ trigger.time | date:"Y-m-d H:i" }}`. Dostępne: json, text, upper, lower, trim, count, first, last, keys, lines, join, default, number, round, replace, date, slice, pluck. Argument z dwukropkiem albo kreską pisz w cudzysłowie.
- Pole zawierające samo jedno wyrażenie przekazuje wartość bez zamiany na tekst (np. listę do pętli albo plik do załącznika).

## Zgoda przed krokiem

Bloki, które coś zmieniają albo wysyłają, mają opcję **Wymagaj zgody przed wykonaniem**. Taki krok czeka (do ustawionego limitu minut) na decyzję w **Do zatwierdzenia**. **Zatwierdź** od razu wykonuje działanie i automatyzacja idzie dalej; **Odrzuć** albo upływ czasu kończy krok odmową (z **Przy błędzie: idź dalej** – wynik `error`). Bez tej opcji kroki wykonują się od razu.

## Uprawnienia

Automatyzacja działa z uprawnieniami osoby, do której należy: zwykła osoba nie zrobi w niej niczego, czego nie może w portalu (np. RCE wymaga uprawnienia „zarządzanie ewidencją”). Automatyzacje administratorów i założone poleceniem działają jak administrator.

## Wywołanie z zewnątrz (API)

Automatyzacja z wyzwalaczem **Wywołanie API** startuje przez `POST /api.php/v1/automation/flows/{id}/run` z tokenem API o zakresie **automation** (API i tokeny). Treść JSON trafia do `{{ trigger }}`. `GET /api.php/v1/automation/flows` zwraca listę, `GET /api.php/v1/automation/runs/{id}` – stan uruchomienia. `GET /api.php/v1/automation/reports` i `/reports/{klucz albo id}` zwracają raporty z menu Raporty.

## Przykładowe automatyzacje

Polecenie w kontenerze portalu zakłada gotowe przykłady na koncie administratorów:

- **włamanie → tablica połączeń na routerze → e-mail**: nowy incydent (od wysokiej ważności) uruchamia na routerze MikroTik skrypt RCE „Tablica połączeń (MikroTik)” (tylko odczyt) i wysyła e-mail z opisem incydentu i wynikiem skryptu;
- **codzienny raport podatności (PDF) → e-mail**: codziennie o 7:00 raport z plikiem PDF w załączniku;
- **incydent → analiza AI → raport → zadania → RCE na urządzeniu**: szczegóły incydentu, podatności jego urządzenia i logi SIEM jego adresów trafiają do AI, które ocenia ryzyko i proponuje zadania naprawcze; powstaje raport PDF, zadania w planie naprawczym incydentu, na urządzeniu incydentu wykonuje się „Ping 8.8.8.8” dobrany do rodzaju urządzenia, a na koniec idzie e-mail z raportem;
- **incydent → AI → raport → zadania → RCE na powiązanych urządzeniach**: jak wyżej, ale ping wykonuje się w pętli na każdym urządzeniu wymienionym w incydencie (obsługującym RCE), a e-mail zbiera wyniki;
- **codzienny przegląd incydentów**: o 7:00 incydenty w podziale na nowe, podjęte (w toku), stare nierozwiązane i zamknięte – PDF i e-mail;
- **codzienny postęp zadań naprawczych per incydent**: o 7:30 dla każdego nierozwiązanego incydentu jego zadania, postęp i zadania po terminie oraz lista incydentów bez zadań – PDF i e-mail.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=adres@firma.pl
```

Opcje: `--router=ID` (urządzenie sieciowe dla pierwszego przykładu; domyślnie pierwszy MikroTik, bez niego przykład jest pomijany), `--project=ID` (projekt na zadania naprawcze; domyślnie zakładany „Zadania naprawcze z automatyzacji”), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (założy wszystkie wyłączone). Przykłady z AI, RCE i zadaniami powstają zawsze wyłączone – przejrzyj je i włącz w edytorze (wymagają klucza AI). Brakujące skrypty RCE („Ping 8.8.8.8” dla każdego rodzaju urządzenia, tablica połączeń) i powiadomienie e-mail polecenie zakłada samo. Wiadomości wychodzą po ustawieniu poczty (Ustawienia → E-mail i SMS).

## Limity i działanie w tle

Gdy przychodzi pora z harmonogramu, a poprzedni przebieg tej automatyzacji jeszcze trwa, termin jest pomijany (wpis w dzienniku zdarzeń) – dwa przebiegi nie dublują zadań i wiadomości.

Blok **Pobierz dane SIEMDB** układa incydenty od najgroźniejszych, więc automatyzacja zajmuje się nimi najpierw. Logi SIEM przy wyborze obu źródeł obejmują też zdarzenia narzędzi i serwerów WWW.

Uruchomienia wykonują się w tle (harmonogram sprawdzany co ok. 10 s): najwyżej 5 naraz, 1000 kroków na uruchomienie, 200 bloków w automatyzacji, 50 czekających uruchomień jednej automatyzacji. Automatyzacja nie uruchamia sama siebie, a łańcuch zdarzeń (automatyzacja zakłada incydent, który startuje kolejną) ma najwyżej 3 poziomy. Historia trzyma 200 ostatnich uruchomień każdej automatyzacji. Automatyzacja uruchamiana zdarzeniem i bez kroków AI ma pierwszeństwo: 3 miejsca są zarezerwowane tylko dla takich i może ich czekać 500, więc blokada atakującego nie stoi w kolejce za analizami AI.

## Przejście z n8n (do wersji 2.9)

Od wersji 3.0 n8n nie jest używany: kontener znika przy aktualizacji, a konta i tokeny n8n są usuwane. Przepływy n8n nie są przenoszone – przykłady można założyć ponownie poleceniem wyżej. Dane n8n zostają w wolumenie Dockera `automation`, dopóki nie usuniesz go ręcznie.
