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
| WAF (mod_security) | trafienia reguł OWASP CRS w żądaniach do portalu: numer i opis reguły, adres, adres IP nadawcy |
| Serwer WWW | ostrzeżenia i błędy Apache i PHP portalu |

## Filtry

Kategoria, poziom (info / ostrzeżenie / błąd), kto (użytkownik lub agent), szukanie w treści, zakres dat.
Szczegóły zdarzenia rozwijają się przyciskiem „dane”.

## Gdzie wysyłane

Na górze strony jest opis miejsca wysyłki. Zdarzenia zawsze zapisują się lokalnie w bazie.
Jeśli w **Ustawienia → Ogólne → Logi i syslog** podano serwer syslog (host, port, UDP albo TCP), każde zdarzenie jest też wysyłane tam
w formacie syslog (program `sysmon`, kategoria w nawiasach).

## Serwer WWW portalu i mod_security

Portal ma wbudowany mod_security z regułami OWASP CRS. Domyślnie **tylko wykrywa i zapisuje** (nic nie blokuje).
Trafienia reguł i ostrzeżenia Apache/PHP trafiają do tego dziennika (kategorie „WAF (mod_security)” i „Serwer WWW”)
i do sysloga z Ustawień (program `sysmon`, kategoria `waf` albo `web`), a dalej do SIEM. Wartości pól formularzy
(np. hasła) są wycinane – w logu zostaje numer reguły, opis, adres i IP nadawcy.

- Wyłącznik: **Ustawienia → Ogólne → Logi i syslog → Logi serwera WWW portalu**.
- Tryb: zmienna `SIEMDB_WAF` w pliku `.env` – `DetectionOnly` (domyślnie), `On` (blokuje ataki), `Off` (wyłączony); potem `./run.sh start`.
- Treść wyników skanów od agentów i API oraz skryptów RCE i naprawczych nie jest sprawdzana (z natury zawiera polecenia),
  adres i nagłówki tych żądań – tak.
- Do dziennika trafia najwyżej 300 wpisów na minutę; nadmiar idzie tylko do sysloga.

## Czas przechowywania

**Ustawienia → Ogólne → Logi i syslog → Archiwum lokalne – dni.** Starsze wpisy są usuwane przy porządkowaniu
(raz na dobę albo przyciskiem „Uporządkuj teraz”). 0 oznacza bez limitu. Syslog nie jest kasowany - przechowuje go serwer syslog.
