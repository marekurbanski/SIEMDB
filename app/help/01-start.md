# Pierwsze kroki
<!-- grupa: Na początek | strony: dashboard, search | opis: Układ ekranu, wyszukiwarka, filtr globalny i karta elementu. -->

SIEMDB to ewidencja infrastruktury: firmy, serwerownie, sprzęt, maszyny wirtualne, sieci, projekty i aplikacje – połączone ze sobą i w dużej części uzupełniane automatycznie przez skany. Ten temat pokazuje, jak się po nim poruszać.

## Układ ekranu

- **Menu po lewej** – listy elementów pogrupowane tematycznie (Projekty, Organizacja, Lokalizacje, Serwery fizyczne, Wirtualizacja, Sieć, Aplikacje, Mapy) oraz Ustawienia z podmenu (agenty, użytkownicy, słowniki, API).
- **Górny pasek** – wyszukiwarka, filtr globalny (Firma, Projekt, Tagi), przyciski `A-` / `A+` zmieniające rozmiar tekstu, flaga z wyborem języka, ikona `?` otwierająca pomoc do bieżącej strony i wylogowanie.
- **Dashboard** – liczby elementów i skróty do list.

## Wyszukiwarka

Pole u góry (skrót klawiszowy `/`) szuka we wszystkim naraz: w nazwach, adresach IP i MAC, numerach seryjnych, VLAN-ach, wykrytych hostach, ścieżkach dostępu, danych ze skanów (vSwitche, datastore'y, trasy, dzierżawy DHCP), zadaniach, dokumentach (razem z treścią i nazwami załączników), kartach SIM, a także w tej Pomocy i w opisie API.

- Podczas pisania pojawiają się podpowiedzi w postaci „nazwa :: rodzaj” ze ścieżką w menu.
- `Enter` bez wyboru podpowiedzi otwiera stronę wyników z miejscem w menu, dopasowanym polem i linkami do zakładek elementu.
- Wyniki uwzględniają Twoje uprawnienia i filtr globalny.

## Filtr globalny

Trzy pola w górnym pasku zawężają **wszystkie** listy, pulpit, mapy, wykryte hosty i wyszukiwarkę do wybranej firmy, projektu albo tagów.

- W jednym polu wystarczy pasować do którejkolwiek z wybranych pozycji; między polami trzeba pasować do wszystkich.
- Firma i projekt obejmują też infrastrukturę, na której stoją ich elementy (wirtualizator i serwer maszyny, sieci, VLAN-y, szafa, serwerownia). Tag obejmuje dokładnie oznaczone elementy.
- Nad treścią strony widać pasek „Widok zawężony do: …”. Kliknięcie pozycji ją zdejmuje, „pokaż wszystko” wyłącza filtr.

> Filtr to tylko widok w bieżącej sesji, nie uprawnienie. Karta elementu spoza filtra nadal się otwiera, a licencje, ścieżki dostępu, dziennik akcji i użytkownicy nie są filtrowani.

## Karta elementu

Kliknięcie nazwy na liście otwiera kartę z zakładkami. Ich zestaw zależy od rodzaju elementu:

| Zakładka | Co zawiera |
|---|---|
| Przegląd | bieżące zużycie, wykresy i najważniejsze fakty (wirtualizatory, maszyny, serwery, urządzenia sieciowe) |
| Dane i edycja | własna nazwa, tagi, dostępy do zarządzania i formularz ze wszystkimi polami |
| Projekty | projekty, do których element należy (może być kilka) |
| Dokumentacja | dokumenty przypisane do elementu, jego projektu albo modelu |
| Dostępność | historia „działał / nie odpowiadał” |
| Wersje i oprogramowanie | system, firmware, wykryte programy i historia zmian wersji |
| Osoby, licencje | osoby kontaktowe; licencje mają osobną zakładkę „Licencje” |
| Zdjęcia | fotografie sprzętu (serwery, urządzenia, szafy, serwerownie) |
| Konta i dostępy | konta użytkowników na elemencie |

- **Własna nazwa** (góra zakładki „Dane”) – nazwa nadana przez Ciebie. Skany jej nie nadpisują, a nazwa ze skanu zostaje jako dopisek.
- **Szybki podgląd** – ikona oka przy każdym linku do elementu pokazuje jego najważniejsze dane bez opuszczania strony (zamknięcie: `Esc`).
- **Nagłówek karty** pokazuje, czy jest zapisany dostęp do zarządzania, kto odpowiada za utrzymanie oraz przyciski akcji zasilania.

## Od czego zacząć

1. Dodaj firmę i – jeśli chcesz dzielić dane – projekty ([Ewidencja](help:ewidencja)).
2. Dodaj pierwsze urządzenia do skanowania: router, wirtualizator, serwer ([Skanowanie urządzeń](help:skanowanie)). Resztę skany dopiszą same.
3. Przejrzyj [Wykryte hosty](help:otoczenie) i zamień ważne z nich na elementy ewidencji.
4. Wskaż osoby odpowiedzialne za urządzenia ([Wersje i oprogramowanie](help:wersje)).
