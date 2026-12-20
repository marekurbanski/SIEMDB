# Zmiany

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
