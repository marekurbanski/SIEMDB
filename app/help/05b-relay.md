# Agent relay

<!-- grupa: Agenty | strony: relay | opis: Agent w Dockerze: skanuje swoją sieć jak portal i przekazuje wyniki, zlecenia i dane dostępowe. Dwa tryby: serwer i klient. -->

Agent relay to kontener Dockera, który **skanuje swoją sieć tak samo jak portal** i wymienia dane z portalem.
Działa na Linuksie (`docker compose`, tryb sieci hosta) oraz na Windows i macOS (Docker Desktop, patrz niżej).

## Dwa tryby

| Tryb | Kto inicjuje połączenie | Kiedy |
|---|---|---|
| **Serwer** (`listen`) | Portal łączy się z agentem na porcie, który podasz przy pobieraniu | Agent stoi w sieci, do której portal ma dostęp, ale nie odwrotnie |
| **Klient** (`uplink`) | Agent łączy się z portalem (adres i port portalu) | Agent stoi za NAT / firewallem, portal go nie widzi |

Agenci nie rozmawiają ze sobą - każdy komunikuje się tylko z portalem.

## Pobieranie (w portalu: Agent relay → Pobierz agenta)

1. Podaj **nazwę agenta** (litery, cyfry, `.`, `_`, `-`).
2. Wybierz **tryb**:
   - *serwer*: podaj **port nasłuchu** agenta (domyślnie 9443). Portal zapyta o adres `https://IP:port` - wpisz go w tabeli agentów.
   - *klient*: adres portalu jest podpowiadany z przeglądarki (`http://adres:port`). Zmień go, jeśli agent ma połączyć się innym adresem.
3. Kliknij **Pobierz ZIP**. Chwilę trwa przygotowanie paczki (kółko na przycisku).

Paczka zawiera `docker-compose.yml`, `.env` (klucz **tego** agenta), `config/agent.json`, `start.sh`, `stop.sh`
oraz kod silnika skanów i agenta. Kod pochodzi z tej samej wersji co portal.

### Klucz każdego agenta

- Każdy agent ma **własny klucz** (losowy, 64 znaki). Portal przechowuje go zaszyfrowany.
- Klucz **nie jest wspólny** - agent z cudzą paczką albo ze skopiowanym `.env` nie połączy się z portalem.
- Ponowne pobranie tego samego agenta **wymienia klucz**: stara paczka przestaje działać.
- Klucz jest w pliku `.env` paczki. Nie udostępniaj tego pliku.

## Uruchomienie

```bash
unzip sysmon-relay-NAZWA.zip -d sysmon-relay
cd sysmon-relay
./start.sh     # buduje obraz i uruchamia agenta (pierwszy raz kilka minut)
./stop.sh      # zatrzymuje agenta
docker compose logs -f   # logi
```

Linux: agent działa w sieci hosta, widzi Twoją sieć LAN.
Windows / macOS (Docker Desktop): tryb sieci hosta nie działa - w `docker-compose.yml` zamień `network_mode: host`
na mapowanie portu (`ports: ["PORT:PORT"]`, PORT z `.env`), a dla trybu klient sprawdź, czy kontener widzi sieć, którą ma skanować.

## Zarządzanie agentami (w portalu)

Tabela **Agenty relay** pokazuje każdego agenta: wersję, tryb, adres, stan, ostatni kontakt, wymianę z portalem i liczbę hostów.

- **Odetnij** - agent zostaje w portalu, ale portal **nie przyjmuje od niego danych** i **nie wysyła mu zleceń ani danych dostępowych**.
  Agent dostaje odmowę. **Włącz** przywraca go.
- **Usuń** - kasuje agenta razem z jego kluczem i danymi dostępowymi (dane hostów w ewidencji zostają).
  Agent przestaje działać, dopóki nie pobierzesz nowej paczki.
- Agent w trybie serwer: wpisz adres `https://IP:port` i **Zapisz**. Portal odpytuje go co minutę.

## Co agent robi

- **Skanuje sieć** tak samo jak portal: ping, ARP, porty TCP z banerami, nazwa DNS, dane z hostów Linux i ESXi (wykryte hosty).
- **Skanuje urządzenia** z danymi dostępowymi, które portal mu przekazał (tylko własne wpisy agenta).
- **Wykonuje zlecenia RCE** dla urządzeń, do których ma dostęp, i odsyła wynik.
- Wyniki trafiają do tych samych tabel co skan portalu: wykryte hosty, porty, urządzenia.

- **Otwiera konsole SSH/Telnet** do urządzeń swojej sieci - patrz niżej.

## Konsola SSH/Telnet przez agenta

Na karcie hosta (**Wykryte hosty**), w zakładce **Konsola** urządzenia i na liście **Wykryte hosty przez agenty** jest osobny
przycisk na każdą drogę: `SSH 22` łączy portal, `SSH 22 · nazwa-agenta` łączy agent.

- **Nie trzeba drugiego portu.** Tryb serwer: portal używa tego samego portu agenta co do danych. Tryb klient: agent sam trzyma
  połączenie z portalem i odbiera nim polecenia, więc nie ma żadnego otwartego portu.
- Przycisk pojawia się, gdy agent widzi otwarty port 22 lub 23 albo masz dla niego zapisany login SSH. Dowolnego adresu nie da się wpisać.
- Potrzebne jest uprawnienie do zarządzania ewidencją. Hasło wpisujesz w terminalu; portal go nie zapisuje.
- Treść konsoli jest zaszyfrowana kluczem agenta. W **Logach** zostaje, kto, kiedy i przez którego agenta się łączył - bez treści.
- Najwyżej 8 konsol naraz na agenta; bezczynna zamyka się po 15 minutach. Odcięcie agenta od razu blokuje jego konsole.
- Wyłączenie na danym agencie: `SYSMON_TERM=0` w jego `.env` i `./start.sh`.

## Dane dostępowe i wykryte hosty

Dane dostępowe do urządzeń wpisujesz w **Wykryte hosty przez agenty** (osobna strona). Hasło jest szyfrowane kluczem agenta.
Portal wysyła agentowi tylko jego wpisy.

## Ustawienia (`.env`)

| Zmienna | Znaczenie |
|---|---|
| `SYSMON_AGENT_ID` | nazwa agenta |
| `SYSMON_RELAY_SECRET` | klucz **tego** agenta (nie zmieniaj) |
| `SYSMON_MODE` | `listen` (serwer) albo `uplink` (klient) |
| `RELAY_PORT` | port nasłuchu (tryb serwer) |
| `SYSMON_UPSTREAM_URL` | adres portalu (tryb klient) |
| `SYSMON_INSECURE_TLS` | `1` przy certyfikacie samopodpisanym portalu |
| `SYSMON_TERM` | `0` wyłącza konsolę SSH/Telnet przez tego agenta |

## Porty i sieć

- Tryb serwer: port z `RELAY_PORT` musi być otwarty z portalu do agenta (HTTPS, certyfikat samopodpisany tworzony przy starcie).
- Tryb klient: agent wychodzi do portalu na jego port HTTP(S). Nie potrzebuje otwartych portów przychodzących.

## Dane i bezpieczeństwo

- Kolejka i klucze agenta są w `data/` i `config/` obok pliku compose. Nie kasuj ich bez potrzeby - bez nich agent zgubi kolejkę.
- Odcięcie i usunięcie działają od razu, bez restartu agenta (agent dostaje odmowę przy kolejnym kontakcie).

## Rozwiązywanie problemów

- **„Nieznany agent albo agent bez własnego klucza”** - pobierz nową paczkę dla tego agenta i uruchom ją ponownie.
- **„Agent jest odcięty”** - włącz go w tabeli agentów.
- **Portal nie łączy się z agentem (tryb serwer)** - sprawdź adres i port w tabeli, zaporę i czy kontener działa (`docker compose logs -f`).

## Wersje i aktualizacja

Agent ma **własny numer wersji**, niezależny od wersji portalu. Obok numeru jest skrót zawartości (np. `1.1.0 c6d119`) - zmienia się przy
każdej zmianie kodu agenta, a zmiana samego portalu go nie rusza. Kolumna **Wersja** pokazuje, co ma agent, a nagłówek tabeli - co ma portal.

Nowa wersja instaluje się sama, zwykle w ciągu 1-2 minut:

- tryb klient: agent pobiera paczkę ZIP z portalu,
- tryb serwer: portal wysyła paczkę ZIP agentowi.

Paczka jest podpisana kluczem agenta. Agent sprawdza ją, rozpakowuje do `data/code` i uruchamia się ponownie, gdy skończą się skany,
zlecenia i otwarte konsole. Klucz, ustawienia i kolejka zostają. Jeśli nowa wersja nie wstanie albo przez 15 minut nie połączy się
z portalem, agent **wraca do poprzedniej**, a w tabeli widać powód i przycisk **Spróbuj ponownie**.

**auto: włączone / wyłączone** pod wersją przełącza automat. Przy wyłączonym nową wersję instaluje przycisk **Aktualizuj**.

Ręcznie trzeba zaktualizować tylko w dwóch przypadkach - pobierz paczkę dla tego samego agenta (wymieni klucz), rozpakuj w tym samym
katalogu i uruchom `./start.sh`:

- wersja **nieznana** - agent sprzed 1.1.0 nie umie się aktualizować,
- napis **pobierz nową paczkę** - zmienił się obraz Dockera agenta.
