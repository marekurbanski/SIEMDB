# Użytkownicy, uprawnienia, hasła
<!-- grupa: Administracja | strony: users, access_matrix | opis: Role, zawężanie zakresu do projektów i tagów oraz ochrona haseł. -->

## Role

| Rola | Co może |
|---|---|
| Administrator | wszystko, w tym ustawienia, tokeny API i sondy |
| Edytor | dodawanie, edycja i usuwanie elementów |
| Podgląd | tylko odczyt |

## Uprawnienia dodatkowe

Na stronie `Użytkownicy i uprawnienia` każdemu kontu można włączyć:

- **Widzi hasła** – może odkrywać zapisane hasła przyciskiem „Pokaż”,
- **Akcje zasilania** – restart, wyłączenie, włączenie maszyn,
- **Zarządza skanami** – dodawanie urządzeń do skanowania i uruchamianie skanów,
- **Zarządza użytkownikami**.

## Użytkownik ograniczony

Konto oznaczone jako ograniczone widzi tylko elementy z nadanych mu projektów i tagów. Każde nadanie ma osobne prawa: podgląd, edycja, usuwanie, hasła, zasilanie.

- **Projekt** obejmuje przypisane aplikacje, maszyny i urządzenia (także dodane później), ich wirtualizatory, serwery, sieci, VLAN-y i urządzenia na ścieżkach, a także zadania i dokumenty projektu.
- **Tag** obejmuje elementy oznaczone tagiem.

Widoki przekrojowe (mapy, ścieżki dostępu, dostępy zasobów, agenty skanujące, wykryte hosty) są dla kont ograniczonych niedostępne.

> **Klonowanie uprawnień**: wybierz osobę źródłową i zaznacz, na kogo skopiować jej zakres – szybciej niż ustawianie od zera.

## Hasła i dostępy

- W kodzie strony hasła są zawsze zastąpione gwiazdkami. Przycisk **Pokaż** pobiera hasło osobnym żądaniem i wymaga prawa do haseł danego elementu.
- Hasła kont, dostępów do zarządzania, urządzeń skanowanych i sieci WiFi oraz PIN, PUK i hasło APN kart SIM są szyfrowane w bazie.
- **Dostępy do zarządzania** (zakładka „Dane” serwera, wirtualizatora, urządzenia, maszyny): adres panelu (iDRAC, iLO, WWW), protokół, login i hasło – można mieć kilka na element.
- **Konta i dostępy** (zakładka karty): konta użytkowników istniejące na elemencie. Agent importuje konta lokalne Linuksa i Windows bez haseł.
- `Dostępy zasobów` w menu to przekrojowa tabela: kto ma konto na czym.

## Tokeny API a konta

Token API nie jest kontem użytkownika: nie podlega ograniczeniom zakresu ani filtrowi globalnemu i widzi całą ewidencję (bez haseł). Dlatego tokeny tworzy tylko administrator – patrz [API](help:api).
