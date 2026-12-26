# Ewidencja: co gdzie jest
<!-- grupa: Na początek | strony: companies, contacts, projects, licenses, data_centers, racks, physical_servers, hypervisors, virtual_machines, applications, tags, project, sim_cards, tasks, gantt, documents, job_functions, document_types | opis: Rodzaje elementów, ich powiązania i miejsce w menu. -->

Każda pozycja menu to lista jednego rodzaju elementów. Elementy wskazują na siebie nawzajem, więc z dowolnego miejsca da się dojść do pozostałych: maszyna → wirtualizator → serwer → szafa → serwerownia.

## Rodzaje elementów

| Menu | Elementy | Do czego służą |
|---|---|---|
| Organizacja | Firmy (z typem: Dostawca, Klient…), Osoby kontaktowe | kto jest właścicielem i do kogo dzwonić |
| Licencje | Licencje, Do odnowienia | licencje, klucze, terminy ważności i powiadomienia przed końcem |
| Lokalizacje | Serwerownie, Szafy rack | gdzie sprzęt stoi fizycznie |
| Serwery fizyczne | Serwery, Interfejsy (IP), Partycje | sprzęt serwera |
| Komponenty urządzeń | Karty, kontrolery RAID, RAM, zasilacze, wentylatory, wkładki SFP, karty SIM, czujniki (temperatura) - dla serwerów i urządzeń sieciowych | wyjmowalne i dokładane elementy, z numerem seryjnym |
| Wirtualizacja | Wirtualizatory, Maszyny VM, Interfejsy VM, Partycje VM | ESXi, Proxmox, Hyper-V i ich maszyny |
| Sieć | Urządzenia sieciowe, Interfejsy, Sieci (adresacja IP), VLANy, Sieci WiFi, Karty SIM, Połączenia (kable), Wykryte hosty | patrz [Sieć](help:siec) |
| Projekty | Projekty, Zadania, Wykres Gantta, Dokumentacja, Ścieżki dostępu | w ramach czego elementy działają, kto w tym uczestniczy i co jest do zrobienia |
| Aplikacje | Aplikacje, Wersje i oprogramowanie, Wykryte porty i usługi | co działa na maszynach |
| Słowniki | Tagi, Funkcje osób, Rodzaje dokumentów | własne etykiety i listy wyboru |

## Dodawanie i edycja

- Przycisk **Dodaj** nad listą otwiera pusty formularz; kliknięcie nazwy otwiera kartę z formularzem w zakładce „Dane i edycja”.
- Większość urządzeń nie wymaga ręcznego wpisywania – tworzy je skan. Ręcznie dodaje się to, czego skan nie zobaczy: firmy, projekty, osoby, szafy, urządzenia bez dostępu.
- Pola uzupełniane przez skan (system, wersja, liczba CPU, zużycie) zostaną nadpisane przy następnym skanie. Własna nazwa, notatki, tagi i przypisania zostają.

## Firma i projekt

- **Firma** – właściciel. Elementy nie mają własnego pola „firma”: należą do firmy przez projekt.
- **Typ firmy** wybiera się w danych firmy. Dostawca i Klient są stałe, kolejne typy dopisuje się w `Ustawienia → Słowniki → Typy firm`.
- **Projekt** – to, w ramach czego elementy działają (np. ERP, Helpdesk, wdrożenie u klienta). Obejmuje przypisane urządzenia, serwery, maszyny i aplikacje razem z infrastrukturą, na której stoją.
- Jeden element może należeć do **wielu projektów**.

> Dawne „Systemy” zostały połączone z projektami. Każdy dawny system jest teraz projektem z tymi samymi powiązaniami, a stare linki prowadzą do niego.

Element dopisuje się do projektu z karty projektu (zakładka „Elementy”), z karty elementu (zakładka „Projekty”), hurtem z listy albo automatycznie – ustawiając projekt na urządzeniu skanowanym ([Skanowanie](help:skanowanie)).

## Uczestnicy projektu i funkcje

Zakładka **Uczestnicy** w karcie projektu zbiera w jednej tabeli ludzi z kont na serwerach, wirtualizatorach, maszynach, urządzeniach i aplikacjach projektu, z kont samego projektu, z osób kontaktowych oraz z przypisań do zadań. Przy każdej osobie widać jej funkcję i miejsca, z których się wzięła.

- **Funkcja** (np. administrator, programista, kierownik projektu) jest polem konta, osoby kontaktowej i użytkownika portalu.
- Listę funkcji prowadzi się w `Ustawienia → Słowniki → Funkcje osób`. Usunięcie funkcji zostawia osoby, tylko bez niej.

## Zadania

`Projekty → Zadania` to lista zadań ze wszystkich projektów; zadania jednego projektu są też w jego karcie.

- Zadanie ma temat, opis, projekt, status (pomysł, zaplanowane, w trakcie, zakończone), priorytet i datę startu.
- Godziny startu i końca są opcjonalne (co pół godziny). Bez nich zadanie trwa całe dni.
- **Wykonanie** wybiera się co 10%. Zadanie ze statusem „zakończone” ma zawsze 100%.
- Pusta data zakończenia oznacza zadanie **bezterminowe**. Zadania po terminie są oznaczone na liście.
- Do zadania można przypisać wiele osób, każdą z jej funkcją w tym zadaniu.
- Zadanie może dotyczyć wielu urządzeń: wybierz typ (router, switch, serwer, maszyna VM, aplikacja…), a potem konkretne urządzenia. Zadanie widać wtedy także w zakładce „Zadania” na karcie urządzenia. Serwer fizyczny i wirtualizator, który na nim stoi, to jedna maszyna, więc pokazują te same zadania.
- Zadanie może mieć kilka **zadań nadrzędnych**, także z innych projektów. Portal nie pozwoli ułożyć ich w pętlę.

### Wykres Gantta

`Projekty → Wykres Gantta` pokazuje zadania wszystkich projektów na osi czasu; wykres jednego projektu jest w jego zakładce „Zadania”.

- Skalę zmieniają przyciski **Godziny / Dni / Tygodnie / Miesiące**. Skala godzin ma podziałkę co pół godziny i pokazuje tydzień naraz; dzień wybiera się strzałkami albo z kalendarza. Czerwona pionowa linia to teraz. Oś czasu jest kilka razy szersza niż ekran: przesuwa się ją w lewo i w prawo dwoma palcami na touchpadzie, Shift + kółkiem myszy albo paskiem przewijania, a przy brzegu dochodzi kolejny odcinek czasu.
- **Przesunięcie zadania**: złap pasek i przeciągnij w lewo lub w prawo. **Wydłużenie albo skrócenie**: złap lewy lub prawy brzeg paska. W skali godzin zmiana idzie co pół godziny, w pozostałych co cały dzień. Zapis jest od razu, a przycisk **Cofnij** pod wykresem przywraca poprzedni termin. `Esc` przerywa przeciąganie.
- **Kolejność**: złap kropki z lewej strony zadania i przeciągnij w górę lub w dół (albo użyj strzałek na klawiaturze). Kolejność jest osobna w każdym projekcie, a nowe zadanie staje na końcu.
- Napis „bez dat” można przeciągnąć w wybrane miejsce – zadanie dostanie wtedy termin.
- Ciemniejsza część paska to procent wykonania.
- Kolor paska oznacza status. Pasek zanikający w prawo to zadanie bezterminowe, a czerwona kreska za paskiem – opóźnienie.
- Strzałka prowadzi od zadania nadrzędnego do zależnego. Przerywana czerwona oznacza, że zadanie zaczyna się, zanim skończy się jego nadrzędne.
- Strzałki widać tylko między zadaniami, które są na wykresie. Zależności między projektami pokazuje wykres wszystkich projektów.
- Pole wyszukiwania zawęża wykres po temacie, osobie i urządzeniu. Kliknięcie paska otwiera zadanie.

Zadania można kasować hurtem: na liście zaznacz wiersze i wybierz **Zmień hurtem → Usuń zadania**. Znikają na stałe razem z załącznikami i historią; potrzebne jest prawo usuwania (pozostałe wiersze są pomijane).

## Dokumentacja

`Projekty → Dokumentacja` przechowuje instrukcje, manuale i rozwiązania problemów.

- **Treść** pisze się w edytorze z nagłówkami, listami, tabelami, linkami i zdjęciami. Zdjęcie można wstawić przyciskiem albo wkleić ze schowka.
- **Załączniki** to dowolne pliki do 100 MB każdy. Zdjęcia mają miniatury i podgląd po kliknięciu, pozostałe pliki się pobiera.
- **Rodzaj dokumentu** wybiera się z listy, którą prowadzi się w `Ustawienia → Słowniki → Rodzaje dokumentów`. Nowy rodzaj można też wpisać od razu w formularzu dokumentu – dopisze się do słownika.
- Dokument można przypisać do projektów, do konkretnych urządzeń albo do **każdego urządzenia danego typu i modelu** – np. manual do modelu przełącznika pokaże się w zakładce „Dokumentacja” każdego takiego przełącznika. Serwer fizyczny i wirtualizator, który na nim stoi, pokazują te same dokumenty.

## Karty SIM

`Sieć → Karty SIM` to ewidencja kart: numer ID (ICCID), numer telefonu, IMSI, operator, APN, stały adres IP, plan, właściciel, daty i komentarz.

- Karta siedzi w **jednym** urządzeniu, a urządzenie ma najwyżej jedną kartę z ewidencji.
- Karta wykryta skanem (modem LTE w urządzeniu, np. MikroTik) dopisuje się sama: z numerem ID, IMSI i operatorem, przypisana do tego urządzenia. Karcie wpisanej ręcznie skan uzupełnia tylko brakujące numery; status, numer telefonu i PIN-y zostają. Jeśli urządzenie ma w ewidencji inną kartę, skan jej nie podmienia.
- Karta w urządzeniu przejmuje jego projekty. Karcie bez urządzenia projekty wpisuje się osobno.
- PIN, PUK i hasło APN są szyfrowane. Pokazuje je przycisk **Pokaż**, do którego trzeba mieć prawo do haseł. Nie ma ich w wyszukiwarce ani w logach.

## Osoby, tagi

- **Osoby kontaktowe** przypisuje się do elementów z rolą (właściciel biznesowy, administrator techniczny, support…). Osobno jest pole **Osoba odpowiedzialna** za utrzymanie urządzenia – patrz [Wersje i oprogramowanie](help:wersje).
- **Licencje** mają własny moduł – patrz [Licencje](help:ewidencja#licencje) niżej. Na karcie urządzenia, firmy i projektu są w zakładce „Licencje”.
- **Tagi** definiuje się w `Ustawienia → Słowniki → Tagi`, a przypina na górze zakładki „Dane” albo hurtem. Służą do filtrowania, uprawnień i wyjątków w przechowywaniu historii.

## Licencje

`Licencje → Licencje` to ewidencja licencji: nazwa, opis, nazwa aplikacji i wersja, numer seryjny, numer licencji, serial / klucz albo login i hasło, okres ważności (aktywna od / do, w formacie RRRR-MM-DD) i to, czy licencja jest aktywna.

- **Serial / klucz i hasło** są szyfrowane. Na karcie licencji pokazuje je przycisk **Pokaż**, do którego trzeba mieć prawo do haseł.
- **Powiązania (wiele w każdym polu):** firmy, projekty i konkretne urządzenia każdego typu. Licencja pojawia się w zakładce „Licencje” każdego z nich, a stamtąd można ją też przypiąć albo odpiąć.
- **Dostawca** to firma (najlepiej typu Dostawca); obok można zapisać adres panelu dostawcy.
- **Dokumenty:** w formularzu licencji można od razu dodać pliki z rodzajem dokumentu z listy (albo wpisać nowy rodzaj). Zapisują się jako dokument w Dokumentacji przypięty do licencji; wszystkie są w zakładce „Dokumentacja”.
- **Powiadomienie:** „Uruchom powiadomienie X dni przed końcem ważności” plus wybrane powiadomienia z `Ustawienia → Powiadomienia`. Wiadomość wychodzi raz X dni przed końcem i drugi raz w dniu wygaśnięcia, w godzinach harmonogramu powiadomienia. Zmiana daty „aktywna do” uruchamia ją od nowa.
- **Użytkownicy i ich role:** wybrani użytkownicy portalu dostają to powiadomienie **dodatkowo**, oprócz odbiorców ustawionych w powiadomieniu (na e-mail albo SMS, zależnie od sposobu wysyłki). Bez wybranego powiadomienia nic nie wychodzi.
- **Historia przedłużeń** zapisuje każdą zmianę okresu ważności: kiedy, kto, było i jest.
- `Licencje → Do odnowienia` pokazuje aktywne licencje po terminie albo w oknie powiadomienia (bez ustawionego powiadomienia: 30 dni). Te same licencje są na Dashboardzie i w kafelku na Monitorze.
- Starsze pola (producent, rodzaj, liczba stanowisk, wsparcie, kontakt do supportu, koszt, notatki) są w zwijanej sekcji **Dodatkowe**.

## Szafy i serwerownie

- Serwerownia ma adres i mapę z położeniem (kliknięcie na mapie albo wyszukanie z adresu).
- Zakładka **Układ szafy (U)** rysuje szafę z urządzeniami na pozycjach U – uzupełnij „Pozycja U” i „Wysokość U” w danych serwera lub urządzenia.
- Zdjęcia sprzętu (zakładka „Zdjęcia”) pokazują się w układzie szafy.

## Usuwanie

Usunięcie elementu usuwa to, co należało tylko do niego (wykresy, historię, zdjęcia, przypisania), a zasoby wspólne zostawia. Przy firmie i projekcie najpierw pokazuje się podgląd: co zniknie, a co zostanie. Szczegóły: [Ustawienia i porządki](help:ustawienia#usuwanie-elementow).

## Jedno urządzenie, kilka wpisów

Od wersji 4.0 nazwa, producent, model, system, rodzaj, osoba odpowiedzialna i położenie urządzenia są zapisane **raz** i widać je tak samo we wszystkich jego wpisach (serwer, wirtualizator, maszyna VM, urządzenie sieciowe, kontener, wykryty host). Na karcie **Przegląd** sekcja **Jedno urządzenie** pokazuje wpisy, **na czym działa** i **co działa na nim**. Pole poprawione ręcznie obowiązuje – skan go nie nadpisze, a skan otoczenia tylko uzupełnia puste pola. Adresy IP każdy wpis ma własne. Maszynę VM po zmianie nazwy skan nadal rozpoznaje po nazwie z wirtualizatora.

**Przejście na układ 4.0.** Świeża instalacja ma go od początku. Instalacja z danymi przechodzi na niego dopiero, gdy nie ma w niej żadnych urządzeń – po wyczyszczeniu danych; potem trzeba je zeskanować od nowa.
