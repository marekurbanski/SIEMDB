# Monitorowanie i powiadomienia
<!-- grupa: Dane i widoki | strony: alerts, notifications, schedules, messaging | opis: Dzwonek przy wartości, wzorzec, e-maile, SMS-y i wywołania HTTP oraz godziny wysyłki. -->

## Dzwonek przy wartości

Na karcie serwera, wirtualizatora, maszyny i urządzenia sieciowego przy ważnych wartościach jest dzwonek. Klik otwiera okienko:

- **Warunki** – większe niż, mniejsze niż, różne od. Można zaznaczyć kilka; alarm włącza dowolny z nich. Teksty (np. wersja, numer seryjny) mają tylko „różne od”.
- **Wzorzec** – puste pole warunku oznacza porównanie z wartością wzorcową.
- **Powiadomienia** – które mają zostać wysłane. Bez żadnego alarm widać tylko w portalu.
- **Alarm dopiero po kolejnych odczytach** – np. 3, żeby chwilowy skok nie budził w nocy.

Zmianę może zrobić osoba z prawem edycji elementu.

## Wzorzec (gwiazdka)

Zakładka **Monitorowanie** na karcie pokazuje wszystkie wartości, które można pilnować: stan, zużycie, czujniki, komponenty, interfejsy, partycje, porty, wersje i podatności. Gwiazdka zapisuje bieżącą wartość jako wzorcową. Każdy następny skan jest z nią porównywany, a różnica włącza alarm.

Przykład: gwiazdka przy „Lista otwartych portów” da znać o każdym nowym i każdym zamkniętym porcie.

Po planowanej zmianie kliknij gwiazdkę jeszcze raz – nowa wartość stanie się wzorcem.

## Alarmy

Strona `Alarmy` zbiera wszystkie monitorowane wartości i historię. Liczba aktywnych alarmów jest też przy dzwonku na górnym pasku. Wartości są sprawdzane co minutę, ale zmieniają się dopiero po nowym skanie.

## Powiadomienia

`Ustawienia → Powiadomienia → Powiadomienia`: do kogo, jak i co wysłać.

| Sposób | Co podać |
|---|---|
| E-mail | odbiorcy, temat, treść |
| SMS | odbiorcy z numerem telefonu, treść |
| HTTP POST | adres, nagłówki, parametry albo własny JSON |
| HTTP GET | adres, nagłówki, parametry |

W temacie, treści i parametrach działają pola, np. `[element]`, `[param]`, `[value]`, `[condition]`, `[state]`, `[link]`. Pełna lista jest pod formularzem.

Przycisk „Wyślij próbnie” wysyła zapisaną wersję z przykładowymi danymi. Nieudana wysyłka jest ponawiana: łącznie trzy próby.

## Harmonogramy

Harmonogram mówi, **kiedy wolno wysyłać**. To wiersze w zapisie crona: `minuta godzina dzień miesiąc dzień-tygodnia`.

| Wiersz | Znaczenie |
|---|---|
| `* 8-15 * * 1-5` | od 8:00 do 15:59 w dni robocze |
| `* * * * 6,0` | cała sobota i niedziela |
| `0 * * * *` | tylko o pełnej godzinie |

Wiersze można złożyć z dni i godzin: domyślnie zaznaczony jest **Cały dzień**, a po jego odznaczeniu włączają się godziny od–do. Pod spodem widać gotowy schemat crona, który przycisk „Dodaj” dopisuje do listy, a obok widać najbliższe 7 dni. Alarm poza tymi godzinami nie ginie: powiadomienie wyjdzie, gdy harmonogram pozwoli, o ile alarm nadal trwa.

## E-mail i SMS

`Ustawienia → Powiadomienia → E-mail i SMS` (tylko administrator):

- **SMTP** – serwer, port, szyfrowanie, login, hasło i adres nadawcy.
- **SMSAPI** – token z panelu smsapi.pl i nazwa nadawcy. „tylko sprawdź” testuje połączenie bez wysyłania i bez opłat.
- **Adres portalu** – z niego powstają linki w wiadomościach.

Hasło i token są w bazie zaszyfrowane i nie wracają do przeglądarki. Ta sama konfiguracja obsługuje [kody logowania i reset hasła](help:konto).
