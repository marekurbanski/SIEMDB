# Agent na hoście (Linux, ESXi, Proxmox, Windows)
<!-- grupa: Skanowanie | strony: | opis: Skrypt uruchamiany na samym hoście, który wysyła dane do portalu – gdy portal nie może się z hostem połączyć. -->

Agent to skrypt uruchamiany na hoście: `sysmon-agent.sh` dla Linuksa, ESXi i Proxmoksa, `sysmon-agent.ps1` dla Windows. Zbiera te same dane co skan przez SSH, ale działa odwrotnie: **host sam wysyła** raport do portalu. Przydaje się, gdy portal nie ma dostępu SSH do hosta, a host widzi portal.

> Jeśli portal może połączyć się z hostem po SSH, prościej dodać go w [Skanowaniu urządzeń](help:skanowanie) – wtedy agent jest wysyłany i uruchamiany automatycznie, bez instalacji.

## Uruchomienie (Linux, ESXi, Proxmox)

1. Utwórz token z zakresem `ingest` w `Ustawienia → API → Tokeny i dziennik` (widać go tylko raz).
2. Skopiuj skrypt na host – można go pobrać z adresu `…/agent.php?download`.
3. Uruchom:

```
SYS_MON_URL="https://adres-portalu/agent.php" SYS_MON_TOKEN="smk_..." sh sysmon-agent.sh
```

Przy ręcznym uruchomieniu agent zapyta, czy host jest wirtualizatorem i czy dopisać się do crona. W cronie nie zadaje pytań. Uruchomiony z crona agent najpierw pyta portal, czy już jego kolej (Ustawienia → Skanowanie urządzeń → Agenty na hostach, a dla jednego hosta kolumna „Raport co” w Raportach z hostów), i pomija przebieg, gdy jest za wcześnie. Na hoście działa najwyżej jeden przebieg naraz. Wymuszenie: `SYS_MON_FORCE=1`.

## Zmienne

| Zmienna | Znaczenie |
|---|---|
| `SYS_MON_URL` | adres `agent.php` portalu |
| `SYS_MON_TOKEN` | token API z zakresem `ingest` |
| `SYS_MON_HOST_ROLE` | `hypervisor` wymusza rolę wirtualizatora (raport tworzy serwer i wirtualizator zamiast maszyny VM) |
| `SYS_MON_HYPERVISOR_TYPE` | `proxmox`, `esxi`, `kvm`, `hyper-v` |
| `SYS_MON_NONINTERACTIVE=1` | bez pytań (cron) |
| `SYS_MON_CRON_SCHEDULE` | harmonogram wpisu w cronie (domyślnie dwa razy na dobę) |
| `SYS_MON_OUT_FILE` | gdzie zapisać raport XML |
| `SYS_MON_AGENT_ID` | własny stały identyfikator hosta |

Przykład dla crona na Proxmoksie:

```
SYS_MON_URL="https://adres-portalu/agent.php" SYS_MON_TOKEN="smk_..." SYS_MON_HOST_ROLE="hypervisor" SYS_MON_HYPERVISOR_TYPE="proxmox" SYS_MON_NONINTERACTIVE=1 sh sysmon-agent.sh
```

## Co zbiera

System i pełny numer wydania, jądro, CPU, RAM, dyski, interfejsy i VLAN-y, sąsiadów (ARP), otwarte porty z procesami, działające usługi, **pełną listę pakietów**, wersje podawane przez same programy (Apache, PHP, nginx, MySQL/MariaDB, PostgreSQL, Docker…), konta lokalne (bez haseł), BIOS i płytę główną. Na ESXi dodatkowo maszyny wirtualne, datastore'y i sieć wirtualną.

Z listy pakietów powstaje [lista oprogramowania z wersjami](help:wersje). Na Debianie i Ubuntu agent podaje przy każdym pakiecie także pakiet źródłowy oraz nazwę kodową wydania, a na RHEL, CentOS, AlmaLinux i Rocky Linux – epokę wersji, pakiet źródłowy i moduł (AppStream). Z tego liczone są [zaległe poprawki bezpieczeństwa](help:podatnosci). Agent pobrany przed 2 grudnia 2026 tych danych nie wysyła – pobierz go ponownie.

## Porty i procesy

Przy każdym nasłuchującym porcie agent podaje **proces**: nazwę, użytkownika, jednostkę systemd, ścieżkę programu i polecenie. Agent uruchomiony jako root (albo skan SSH z sudo) widzi wszystko. Bez roota system nie pokazuje procesów innych użytkowników – wtedy agent bierze jednostkę systemd gniazda (np. `mongod.service`), jej proces i program z definicji usługi, a właściciela gniazda zamienia z numeru (`uid:104`) na nazwę konta. Widać to w zakładce „Porty i usługi” elementu. Agent Windows podaje proces, ścieżkę programu i usługę Windows.

## Lista pakietów i zmiany

Agent liczy **sumę kontrolną** (SHA-256) listy pakietów. Pełną listę wysyła tylko wtedy, gdy suma się zmieniła albo raz na dobę; w pozostałych raportach – samą sumę z informacją „bez zmian”. Gdy portal nie zna tej sumy (np. po odtworzeniu bazy), odpowiada tak, że następny raport wyśle całą listę. Skan przez SSH zawsze przesyła pełną listę.

Portal porównuje listę z poprzednią. Dodane, usunięte i zmienione wersje pakietów są w zakładce „Wersje i oprogramowanie” (karta „Zainstalowane pakiety – zmiany”), a każda zmiana może zgłosić [incydent](help:siem) – domyślnie z poziomem „niski”. Pierwsza lista to stan zastany i niczego nie zgłasza.

## Agent Windows

Skrypt PowerShell pobierzesz z `Ustawienia → Agenty → Agenty skanujące → Agent Windows` albo z adresu `…/agent.php?download=windows`. Działa w Windows PowerShell 5.1 i nowszych.

Jednorazowe uruchomienie:

```
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://adres-portalu/agent.php" -Token "smk_..."
```

Instalacja z zadaniem w Harmonogramie zadań – w PowerShellu uruchomionym **jako administrator**:

```
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://adres-portalu/agent.php" -Token "smk_..." -Install
```

| Parametr | Znaczenie |
|---|---|
| `-Url`, `-Token` | adres `agent.php` i token z zakresem `ingest` (albo zmienne `SYS_MON_URL`, `SYS_MON_TOKEN`) |
| `-Install` | kopiuje agenta do `%ProgramData%\SysMon`, zapisuje adres i token w pliku dostępnym tylko dla SYSTEM i administratorów, tworzy zadanie „SysMon Agent” uruchamiane jako SYSTEM |
| `-IntervalHours` | co ile godzin zadanie się uruchamia (domyślnie 12) |
| `-Uninstall` | usuwa zadanie i zapisaną konfigurację |
| `-NoUpload` | tylko zapisuje raport do pliku |
| `-OutFile` | gdzie zapisać raport (domyślnie `%ProgramData%\SysMon\sysmon-agent.json`) |
| `-SkipCertificateCheck` | nie sprawdza certyfikatu portalu – tylko dla certyfikatów samopodpisanych |

Agent Windows zbiera: system z numerem kompilacji, CPU, RAM, dyski, interfejsy i VLAN-y, trasy, sąsiadów, nasłuchujące porty z procesami, działające usługi, zainstalowane programy z wersjami, konta lokalne, BIOS i płytę główną, a na hoście Hyper-V także maszyny wirtualne i przełączniki.

> Domyślnie agent Windows **sprawdza certyfikat** portalu (agent dla Linuksa go nie sprawdza). Portal z certyfikatem samopodpisanym wymaga `-SkipCertificateCheck`.

## Host bez dostępu do portalu

Agent zawsze zapisuje raport do pliku: `/var/tmp/sysmon-agent/sysmon-agent.xml` na Linuksie, `%ProgramData%\SysMon\sysmon-agent.json` na Windows. Plik można przenieść i wgrać albo wkleić w `Ustawienia → Agenty → Agenty skanujące → Import pliku agenta`.

## Rozpoznawanie hosta i blokada

- Każdy agent ma **stały identyfikator** (UUID systemu na ESXi, `machine-id` z adresem MAC na Linuksie, UUID komputera na Windows). Po nim portal rozpoznaje host, więc kolejny raport nadpisuje poprzedni zamiast tworzyć duplikat – także wtedy, gdy wiele hostów używa jednego tokenu.
- Lista „Agenty (raporty…)” ma przycisk **Usuń**. Usunięty agent jest **blokowany**: jego kolejne raporty są odrzucane, a skrypt wypisuje na hoście, co zrobić. To samo dzieje się po usunięciu elementu, do którego raport należał.
- Blokadę zdejmuje „Odblokuj” na liście zablokowanych, ręczne „Aktualizuj” przy urządzeniu albo ponowne dodanie urządzenia.

## Odpowiedzi portalu

| Odpowiedź | Znaczenie |
|---|---|
| `ok: true` | raport przyjęty |
| 401 `unauthorized` | brak tokenu albo token nieprawidłowy, odwołany lub po terminie |
| 403 `forbidden` | token nie ma zakresu `ingest` |
| 403 `agent_blocked` | agent został usunięty w panelu |
