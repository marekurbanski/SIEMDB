# Użytkownicy, uprawnienia, hasła
<!-- grupa: Administracja | strony: users, profiles, access_matrix | opis: Profile uprawnień, zawężanie zakresu do projektów i tagów oraz ochrona haseł. -->

## Profile uprawnień

Profil to nazwany zestaw praw. Każde konto ma jeden profil. Profile tworzy administrator w `Ustawienia → Profile uprawnień`.

| Wbudowany profil | Co może |
|---|---|
| Administrator | wszystko, w tym ustawienia, tokeny API i profile; nie da się go zmienić |
| Edytor | dodawanie, edycja i usuwanie elementów |
| Podgląd | tylko odczyt |

W profilu ustawia się trzy rzeczy:

- **Co może zrobić** – osobno dla każdego rodzaju elementu: podgląd, dodawanie, edycja, usuwanie, hasła, zasilanie. Klik w nagłówek kolumny zaznacza całą kolumnę.
- **Które menu widzi** – ukryta pozycja znika z menu i nie da się na nią wejść także z paska adresu.
- **Uprawnienia globalne** – zarządzanie skanami, użytkownikami i tekstami portalu.

Najszybciej zacząć od przycisku „Utwórz podobny” przy istniejącym profilu. Zmiana profilu działa od razu dla wszystkich kont, które go mają.

## Uprawnienia dodatkowe

Na stronie `Użytkownicy` pojedynczemu kontu można dodać ponad profil:

- **Widzi hasła** – może odkrywać zapisane hasła przyciskiem „Pokaż”,
- **Akcje zasilania** – restart, wyłączenie, włączenie maszyn,
- **Zarządza skanami** – dodawanie urządzeń do skanowania i uruchamianie skanów,
- **Zarządza użytkownikami** – bez kont administratorów i bez zmiany własnych uprawnień,
- **Poprawia teksty portalu**.

Przy koncie są przyciski „Edytuj”, „Wyłącz konto” i „Usuń”. Usunięcie jest nieodwracalne; wyłączone konto można włączyć z powrotem. Własnego konta nie da się usunąć.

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
- **Konta i dostępy** (zakładka karty): konta użytkowników istniejące na elemencie. Agent importuje konta lokalne Linuksa i Windows bez haseł. Skan routerów, przełączników i firewalli dopisuje konta administratorów (MikroTik, FortiGate, FortiManager, FortiAnalyzer, Cisco) z rolą, zaufanymi adresami i 2FA. Hasła nie da się odczytać, więc w kolumnie hasła widać „NIEDOSTĘPNE”. Konto, którego kolejny skan już nie znajduje, zostaje wyłączone, a nie usunięte.
- `Dostępy zasobów` w menu to przekrojowa tabela: kto ma konto na czym. Wszystkie dostępy są w jednej tabeli z kolumną **Rodzaj** (switche, routery, wirtualizatory, serwery, VM, aplikacje, projekty). Pole **Szukaj** przeszukuje wszystkie kolumny naraz (np. „marek” znajdzie login, osobę i zasób), pola pod nagłówkami filtrują jedną kolumnę, a kafelki nad tabelą pokazują tylko jeden rodzaj.

## Tokeny API a konta

Token API nie jest kontem użytkownika: nie podlega ograniczeniom zakresu ani filtrowi globalnemu i widzi całą ewidencję (bez haseł). Dlatego tokeny tworzy tylko administrator – patrz [API](help:api).
