# Logi systemu

<!-- grupa: Ustawienia | strony: logs, settings | opis: Dziennik zdarzeń: logowania, kliknięcia, zmiany danych, skany, relay, RCE. Filtry, wysyłka do syslog i czas archiwum. -->

Menu **Ustawienia → Dzienniki → Logi** (tylko administrator) pokazuje każde zdarzenie w systemie:

| Kategoria | Co zapisuje |
|---|---|
| Logowanie | udane logowania, wylogowania, nieudane próby |
| Kliknięcia i strony | każde otwarcie strony |
| Zmiany danych | każda akcja formularza (zapis, usunięcie, dodanie); w logu są tylko nazwy pól, nigdy wartości |
| Skany | start i koniec skanu urządzenia, czas trwania, wynik |
| Agenty relay | odrzucone połączenia agentów (zły token, odcięty), przyjęte dane |
| RCE | wynik każdego wykonania skryptu |
| Ustawienia | zmiany ustawień logów |

## Filtry

Kategoria, poziom (info / ostrzeżenie / błąd), kto (użytkownik lub agent), szukanie w treści, zakres dat.
Szczegóły zdarzenia rozwijają się przyciskiem „dane”.

## Gdzie wysyłane

Na górze strony jest opis miejsca wysyłki. Zdarzenia zawsze zapisują się lokalnie w bazie.
Jeśli w **Ustawienia → Ogólne → Logi i syslog** podano serwer syslog (host, port, UDP albo TCP), każde zdarzenie jest też wysyłane tam
w formacie syslog (program `sysmon`, kategoria w nawiasach).

## Czas przechowywania

**Ustawienia → Ogólne → Logi i syslog → Archiwum lokalne – dni.** Starsze wpisy są usuwane przy porządkowaniu
(raz na dobę albo przyciskiem „Uporządkuj teraz”). 0 oznacza bez limitu. Syslog nie jest kasowany - przechowuje go serwer syslog.
