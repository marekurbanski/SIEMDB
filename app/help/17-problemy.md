# Rozwiązywanie problemów
<!-- grupa: Administracja | strony: | opis: Najczęstsze sytuacje – skan nie działa, agent albo sonda są odrzucane, brakuje danych. -->

## Skan kończy się błędem

Zacznij od przycisku **Log** przy urządzeniu w „Agenty skanujące” – zawiera pełną odpowiedź urządzenia i wniosek.

| Objaw | Co sprawdzić |
|---|---|
| „Brak połączenia… Connection timed out” | serwer nie dosięga adresu: sieć, VPN, zapora. Jeśli urządzenie jest w odciętej sieci – użyj [sondy](help:sondy) |
| „Connection refused” | zły port albo wyłączona usługa SSH / API na urządzeniu |
| „Urządzenie odrzuciło logowanie hasłem” | login i hasło; czy konto może logować się hasłem przez SSH; log opisuje zapisane hasło (długość, spacje na końcach) bez jego treści |
| MikroTik odrzuca logowanie mimo dobrego hasła | konto z wgranym kluczem SSH wyłącza hasło (`/ip ssh password-authentication`); ograniczenie adresów konta; brak prawa `ssh` w grupie |
| „brak wspólnych algorytmów” | bardzo stare albo bardzo nowe urządzenie – wynik rozmowy z serwerem SSH jest w logu |
| skan udany, ale część danych pusta | konto nie ma praw do odczytu tej części (np. zrzut konfiguracji, procesy portów bez roota) – log to odnotowuje |

## Skany nie wykonują się same

- Nagłówek listy „Urządzenia skanowane zdalnie” pokazuje stan skanu automatycznego. Gdy „nie działa” – sprawdź kontener `sysmon_scheduler` (`docker logs sysmon_scheduler`).
- Urządzenie musi być włączone na liście. Urządzenie odpięte po usunięciu elementu albo sondy jest wyłączone – komunikat w kolumnie „Status” mówi dlaczego.
- „skanuje…” od dłuższego czasu przy urządzeniu sondy: sonda nie odesłała wyniku; po 20 minutach zlecenie wraca do kolejki.

## Agent jest odrzucany

| Odpowiedź | Rozwiązanie |
|---|---|
| 401 `unauthorized` | utwórz token z zakresem `ingest` w „Ustawienia → API → Tokeny i dziennik” i wpisz go w `SYS_MON_TOKEN` |
| 403 `forbidden` | token nie ma zakresu `ingest` |
| 403 `agent_blocked` | agent został usunięty w panelu – „Odblokuj” na liście zablokowanych agentów |
| brak odpowiedzi | host nie dosięga portalu; raport zostaje w pliku i można go wgrać ręcznie |
| Windows: błąd certyfikatu (zaufanie SSL/TLS) | portal ma certyfikat samopodpisany – dopisz `-SkipCertificateCheck` albo zainstaluj certyfikat na hoście |
| Windows: „running scripts is disabled” | uruchamiaj przez `powershell -ExecutionPolicy Bypass -File …` |

## Sonda pokazuje „brak połączenia”

- Sprawdź log sondy (`docker logs sysmon_probe`): pierwsza linia błędu mówi, czy portal jest niedostępny, czy odrzucił token.
- Po „Nowy token” w panelu stary przestaje działać – wpisz nowy na maszynie sondy i uruchom ją ponownie.
- Certyfikat samopodpisany portalu: ustaw na sondzie `SYSMON_INSECURE_TLS=1`.

## Brakuje wersji albo oprogramowania

- Kolumny „Firmware” i „Wersja sprzętu” wypełnia dopiero udany skan urządzenia.
- Maszyna z szarą nazwą systemu jest znana tylko z wirtualizatora – dodaj ją do skanowania (SSH) albo uruchom na niej agenta.
- Programu nie ma na liście oprogramowania? Sprawdź „Szukaj w pakietach” – tam są wszystkie pakiety, także nierozpoznane jako program.

## Kolumna CVE

- „czeka na bazę” nie znika: sprawdź stan pobierania w `Wersje i oprogramowanie → Podatności (CVE)` – tabela baz pokazuje błąd, jeśli NVD było niedostępne. Pobieranie wykonuje harmonogram skanów (kontener `sysmon_scheduler`), który musi mieć dostęp do Internetu.
- „nie sprawdzono”: najedź na znaczek – podpowiedź mówi, czego brakuje (wersji, obsługi produktu).
- Podatność wygląda na nieaktualną albo nie dotyczy urządzenia: oznacz ją w oknie szczegółów, w razie potrzeby „dla wszystkich urządzeń” ([Podatności (CVE)](help:podatnosci#rozpatrzenie-podatnosci)).

## API zwraca błąd

- 401 – brak nagłówka `Authorization: Bearer …`, token odwołany albo po terminie.
- 403 – token nie ma zakresu wymaganego przez operację (zakres jest przy każdej operacji w dokumentacji).
- 422 – błędne pola; odpowiedź w `fields` wymienia każde z opisem.
- Każde żądanie, także odrzucone, jest w dzienniku na stronie tokenów.

## Dublujące się elementy

- Dwa wpisy tego samego hosta po skanie i imporcie: powiąż wykryty host z istniejącym elementem ([Wykryte hosty](help:otoczenie)) albo usuń zbędny wpis.
- Synchronizacja przez API tworzy duplikaty urządzeń znanych ze skanów: przy pierwszym zapisie użyj `match` ([API](help:api)).
