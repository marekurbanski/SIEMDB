# Listy: filtry, kolumny, zmiany hurtowe, eksport
<!-- grupa: Na początek | strony: | opis: Wspólne narzędzia każdej listy – filtrowanie, własny układ kolumn, zmiana wielu wierszy naraz i eksport. -->

Wszystkie listy w systemie działają tak samo. Nad tabelą jest pasek narzędzi, pod nagłówkami – pola filtrów.

## Filtrowanie i strony

- Pod nagłówkiem każdej kolumny jest pole filtra. Wpisany tekst zawęża listę do wierszy, które go zawierają w tej kolumnie; filtry w kilku kolumnach działają razem.
- Przykład: na liście urządzeń sieciowych wpisz `cisco` w „Producent” i `15.2` w „Wersja systemu”.
- Nad i pod tabelą są przyciski z numerami stron oraz informacja „Wiersze a–b z N”.

## Sortowanie

- Kliknięcie nagłówka kolumny sortuje listę rosnąco, drugie – malejąco, trzecie przywraca kolejność pierwotną. Strzałka w nagłówku pokazuje kierunek.
- Adresy IP, liczby i daty są porównywane jako wartości, nie jak tekst (10.0.0.9 jest przed 10.0.0.10). Puste komórki zawsze trafiają na koniec.
- Sortowanie obejmuje całą listę po filtrach, nie tylko bieżącą stronę.

## Kolumny

Przycisk **Kolumny** pozwala każdemu użytkownikowi ustawić listę po swojemu:

- zaznacz, które kolumny mają być widoczne,
- zmień kolejność przeciąganiem albo strzałkami,
- wybierz liczbę wierszy na stronę.

Ustawienia zapisują się na koncie – osobno dla każdej listy – i wracają po zalogowaniu na innym komputerze. Przycisk „Domyślne” cofa zmiany.

## Zaznaczanie

- Pole wyboru w wierszu zaznacza wiersz; pole w nagłówku zaznacza wszystkie wiersze po filtrach.
- Kliknięcie z klawiszem `Shift` zaznacza zakres.

## Zmień hurtem

Po zaznaczeniu wierszy przycisk **Zmień hurtem** otwiera okno z listą operacji:

| Operacja | Co robi |
|---|---|
| Osoba odpowiedzialna – ustaw / wyczyść | wskazuje, kto odpowiada za utrzymanie zaznaczonych urządzeń |
| Tagi – dodaj / zdejmij | przypina albo odpina wybrane tagi |
| Projekt – zmień / dopisz / usuń | „zmień” zastępuje dotychczasowy projekt (wszystkie albo jeden wskazany) |
| Osoba kontaktowa – dopisz / usuń | z rolą, np. Administrator techniczny |
| Ustaw wartość pola | dowolne pole formularza poza nazwami, adresami IP, numerami seryjnymi i hasłami; można też wyczyścić pole |
| Strefa sieciowa – ustaw | urządzenia, serwery, wirtualizatory i VM: strefa ręczna; sieci: strefa sieci, którą od razu dostają elementy z adresami w tej sieci |
| Dostęp do skanowania – dodaj | urządzenia sieciowe, serwery, wirtualizatory i VM: adres zarządzania trafia do „Agenty skanujące” z jednym loginem i hasłem (SSH, Telnet, SNMP albo API); skaner i hop dobierane automatycznie – patrz [Otoczenie](help:otoczenie) |

Każdy wiersz jest sprawdzany osobno: zmiana obejmuje tylko te, do których masz prawo edycji, a komunikat podaje, ile zmieniono, ile pominięto i ile nie wymagało zmiany.

## Połącz – to ten sam host

Ta sama maszyna wirtualna bywa wpisana dwa razy: raz z agenta, raz z listy maszyn wirtualizatora. Gdy wpisy mają ten sam adres MAC, portal pokazuje to nad listą maszyn i na stronie maszyny – kliknij **Połącz wpisy**. Inne wpisy zaznacz na liście i wybierz **Zmień hurtem → Połącz – to ten sam host**. Zobaczysz porównanie: wskażesz wpis, który zostaje, a potem osobno dla każdej wartości (nazwa, system, notatki…) i grupy danych (projekty, porty, konta…), z którego wpisu ją zachować. Potrzebne jest prawo edycji i usuwania obu wpisów; połączenia nie da się cofnąć.

## Eksport

Przycisk **Eksport** zapisuje listę do Excela (`.xlsx`), CSV (średnik, poprawnie otwierany w polskim Excelu) albo PDF.

- Eksportowane są zaznaczone wiersze, a gdy nic nie zaznaczono – wszystkie po filtrach.
- Układ pliku odpowiada Twojemu układowi kolumn.

## Kolumny specjalne

- **Stan** – czy element odpowiada, z paskiem ostatnich 24 godzin ([Dostępność](help:dostepnosc)).
- **Zarządzanie** – zielony znak, gdy jest zapisany dostęp SSH / API / Telnet; ostrzeżenie, gdy ostatnie połączenie skanujące się nie udało.
- **Oprogramowanie** (maszyny, serwery) – najważniejsze wykryte programy z wersjami.
- **Projekty, Tagi** – przypisania elementu.
