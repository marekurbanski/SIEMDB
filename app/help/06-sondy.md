# Sondy: sieci bez dostępu z portalu
<!-- grupa: Skanowanie | strony: | opis: Maszyna w odciętej sieci, która skanuje tamtejsze urządzenia i odsyła wyniki do portalu. -->

Sonda rozwiązuje sytuację: urządzenia są w sieci, do której serwer SysMon nie ma dostępu, ale jest tam maszyna widząca i tę sieć, i portal. Sonda uruchamia **ten sam silnik skanów** co portal i odsyła wyniki przez API. Łączy się wyłącznie wychodząco (HTTPS do portalu) – portal nie musi widzieć tamtej sieci.

## Jak to działa

1. Sonda co 30 sekund pyta portal o zlecenia.
2. Dostaje urządzenia, na które przyszła pora: zlecone przyciskiem „Aktualizuj” albo ze skanu cyklicznego (co 15 minut).
3. Łączy się z urządzeniem (SSH albo API), zbiera dane i odsyła je do portalu.
4. Portal zapisuje je tak samo jak wyniki własnych skanów: ewidencja, wersje, log, historia dostępności.

Obsługiwane są wszystkie typy urządzeń oraz [skan otoczenia](help:otoczenie): portal wskazuje hosty widziane przez urządzenie, a sonda pinguje je z urządzenia i sprawdza porty ze swojej sieci.

## Uruchomienie sondy

1. `Agenty skanujące → Sondy`: wpisz nazwę i wybierz **Dodaj sondę i pokaż token**. Token widać tylko raz.
2. Na maszynie sondy (Linux z Dockerem) skopiuj katalog projektu i w pliku `docker-compose.probe.yml` wpisz adres portalu (`SYSMON_URL`) oraz token (`SYSMON_PROBE_TOKEN`).
3. Uruchom:

```
docker compose -f docker-compose.probe.yml up -d --build
```

4. Na liście sond stan zmieni się na „połączona”.
5. Przy urządzeniach z tamtej sieci wybierz w formularzu **Kto skanuje: Sonda …**.

Bez Dockera wystarczy PHP z rozszerzeniem curl, `ssh` i `sshpass`:

```
SYSMON_URL="https://adres-portalu" SYSMON_PROBE_TOKEN="smk_..." php app/cli/probe.php
```

Dopisek `--once` wykonuje jeden obieg i kończy (np. z crona). Log sondy: `docker logs -f sysmon_probe`.

## Hasła do urządzeń

| Wariant | Jak działa | Kiedy |
|---|---|---|
| Hasło w portalu (domyślnie) | zaszyfrowane w bazie, wysyłane do sondy z każdym zleceniem | wygodne: jedno miejsce zarządzania |
| Hasło trzymane tylko na sondzie | portal go nie zapisuje; sonda bierze je z własnego pliku | gdy hasła nie mogą opuszczać tamtej sieci |

Dla drugiego wariantu zaznacz przy urządzeniu „Hasło trzymane tylko na sondzie”, a na sondzie utwórz plik wskazany zmienną `SYSMON_PROBE_SECRETS`:

```
{
  "LAB-CCR": {"username": "skaner", "password": "..."},
  "10.1.0.5": {"password": "..."}
}
```

Kluczem jest nazwa urządzenia albo jego adres. Wpis z pliku ma pierwszeństwo także wtedy, gdy portal zna hasło.

## Stan i zarządzanie

- Lista sond pokazuje stan („połączona” / „brak połączenia od…”), maszynę, wersję, ostatnie połączenie i liczbę urządzeń.
- **Nowy token** unieważnia poprzedni – użyj po przeniesieniu sondy albo podejrzeniu wycieku, potem wpisz nowy token na maszynie sondy.
- **Usunięcie sondy** odwołuje token i wyłącza jej urządzenia; przypisz im inną sondę albo skan z portalu.

> Token sondy pozwala pobierać dane logowania do urządzeń tej sondy, dlatego sondami zarządza tylko administrator. Sonda nie ma dostępu do urządzeń innych sond ani do reszty ewidencji.

## Ograniczenia

- Akcje zasilania (restart, wyłączenie) wykonuje portal – dla urządzeń osiągalnych tylko przez sondę nie zadziałają.
- Gdy sonda nie odeśle wyniku w 20 minut, urządzenie wraca do kolejki.

## Łańcuch agentów (relay)

Gdy sieci są połączone tylko po kolei (A → B → portal), każdy agent z obrazu `relay/Dockerfile` skanuje swoją sieć,
przyjmuje dane od agentów za nim i wysyła wszystko do następnego hopa wpisanego w `upstream.url` swojego `agent.json`.

- **ID agenta** i adres następnego hopa ustawiasz w pliku konfiguracyjnym agenta, nie w portalu.
- **Token** tworzy się sam: HMAC z wspólnego sekretu i godziny (UTC). Sekret wpisujesz w portalu jako `SYSMON_RELAY_SECRET` i w każdym agencie.
- W portalu agent pojawia się jako sonda „Agent …”, a jego urządzenia są przypisane do tej sondy (kolumna „Kto skanuje”).
  Trasa paczki (np. `siec-zdalna → siec-biuro → portal`) jest w dzienniku każdego skanu.
- Wykresy i przejścia po agencie to kolejny krok - na razie dane są zapisane jak z sondy.

Gotowy agent w Dockerze: menu **Agent relay** (instrukcja i zip do pobrania).
