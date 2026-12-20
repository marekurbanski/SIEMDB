# Wersje, firmware, oprogramowanie i osoba odpowiedzialna
<!-- grupa: Dane i widoki | strony: software | opis: Jaki system, firmware i programy ma każde urządzenie – i do kogo zgłosić podatność. -->

Cel: gdy pojawia się komunikat o podatności, w kilka chwil odfiltrować urządzenia z daną wersją i wiedzieć, kto za nie odpowiada.

## Co jest zapisywane

| Dane | Skąd pochodzą |
|---|---|
| System i wersja systemu | Linux (pełny numer wydania), Windows (edycja i numer kompilacji), RouterOS, Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, ESXi i Proxmox (wersja z buildem) |
| Firmware | BIOS / UEFI serwera z datą, RouterBOOT na MikroTiku, bootloader Cisco, BIOS FortiGate |
| Wersja sprzętu | płyta główna z rewizją, rewizja i architektura MikroTika, Version ID Cisco, wersja sprzętu wirtualnego maszyny |
| Oprogramowanie | Linux: pakiety rozpoznane jako programy oraz wersje podane przez same programy; Windows: „Programy i funkcje”; MikroTik: doinstalowane pakiety; maszyny na ESXi: VMware Tools |
| Zmiany wersji | porównanie kolejnych skanów oraz ręczne zmiany w formularzu |

Skan nadpisuje system i wersję. Urządzeniom bez skanu wpisuje się je ręcznie – w formularzu albo hurtem („Zmień hurtem → Ustaw wartość pola”).

> Maszyna znana tylko z wirtualizatora pokazuje szarą nazwę systemu gościa bez wersji. Dokładny system, wersję i programy zapisuje dopiero skan samej maszyny – przez SSH albo agentem.

## Strona „Wersje i oprogramowanie”

`Aplikacje → Wersje i oprogramowanie` ma pięć zakładek:

- **Systemy, firmware i sprzęt** – jeden wiersz na urządzenie: producent, model, wersja sprzętu, system, wersja, firmware, numer seryjny, osoba odpowiedzialna z kontaktem.
- **Oprogramowanie** – jeden wiersz na program na urządzeniu: produkt, wersja, pakiet, czy usługa działa.
- **Zestawienie wersji** – ile urządzeń ma dany system, sprzęt z firmware albo program w danej wersji. Liczba prowadzi do listy tych urządzeń.
- **Szukaj w pakietach** – wyszukiwanie po nazwie i fragmencie wersji we wszystkich pakietach wszystkich hostów, także tych spoza rozpoznawanych programów (np. `libwebp`, `log4j`).
- **Zmiany wersji** – co i kiedy zostało zaktualizowane, doszło albo zniknęło.

### Przykład: podatność w Cisco IOS 15.2

1. Otwórz zakładkę „Systemy, firmware i sprzęt”.
2. W filtrze kolumny „Producent” wpisz `cisco`, w „Wersja systemu” – `15.2`.
3. Kolumny „Osoba odpowiedzialna” i „Kontakt” pokazują, do kogo napisać. „Eksport” zapisze listę do Excela.

## Karta urządzenia

Zakładka **Wersje i oprogramowanie** pokazuje system, firmware, wersję sprzętu, wykryte programy (z datą pierwszego wykrycia) i historię zmian wersji tego urządzenia. Na listach maszyn i serwerów kolumna **Oprogramowanie** wymienia najważniejsze programy, np. „Apache HTTP Server 2.4.58 · PHP 8.2.7”.

## Osoba odpowiedzialna

Pole **Osoba odpowiedzialna** wskazuje osobę z listy „Osoby kontaktowe”, do której zgłasza się sprawy urządzenia. Mają je urządzenia sieciowe, serwery, wirtualizatory i maszyny VM.

- Widać ją w kolumnie list, w nagłówku karty („Osoba odpowiedzialna: …” z e-mailem i telefonem) i przy każdym wierszu strony wersji.
- **Hurtem na liście jednego typu**: zaznacz wiersze → „Zmień hurtem” → „Osoba odpowiedzialna – ustaw”.
- **Hurtem dla różnych typów naraz**: na stronie wersji odfiltruj urządzenia, zaznacz wiersze i wybierz „Zmień hurtem”.
- Wirtualizator bez własnej osoby pokazuje osobę serwera, na którym działa.
- Karta osoby ma zakładkę „Odpowiada za utrzymanie” z jej urządzeniami.

## Dobrze wiedzieć

- Na Linuksie rozpoznawanych jest około 85 programów: serwery WWW, bazy, środowiska, kontenery, poczta, DNS/DHCP, VPN, monitoring oraz biblioteki ważne przy podatnościach (OpenSSL, glibc, curl, xz, Log4j, sudo, polkit). Pozostałe pakiety znajdziesz w „Szukaj w pakietach”.
- Wersja programu to wersja bez dopisków dystrybucji; pełną wersję pakietu widać w kolumnie „Pakiet / szczegóły”. Dystrybucje często łatają błędy bez zmiany numeru programu – przy ocenie podatności patrz na wersję pakietu.
- Skan, który nie odczytał listy pakietów, nie kasuje ostatniej znanej.
- Te same dane są dostępne przez [API](help:api): „kto ma OpenSSL 3.0.x” to jedno żądanie.
- Czy dana wersja ma znane podatności, pokazuje kolumna CVE – patrz [Podatności (CVE)](help:podatnosci).
