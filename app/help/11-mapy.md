# Mapy i schematy
<!-- grupa: Dane i widoki | strony: topology, maps, project | opis: Graficzne widoki infrastruktury – mapa warstwowa, schematy klasyczne i mapa pojedynczego projektu. -->

## Mapa warstwowa

`Mapy → Mapa warstwowa` rysuje całą ewidencję jako przełączane warstwy: lokalizacje, serwery, maszyny, urządzenia sieciowe, sieci, VLAN-y, kable, projekty, ścieżki oraz – w warstwie „Wykryte hosty” – hosty jeszcze nieopisane. Włączaj tylko warstwy potrzebne w danej chwili.

Pole **Kolumny** dzieli mapę na serwerownie albo na strefy sieciowe, a pole **Strefa sieciowa** zostawia tylko jedną strefę. Urządzenia łączące strefy mają własną kolumnę.

## Schematy klasyczne

`Mapy → Schematy klasyczne` pokazuje schematy lokalizacji, sieci i infrastruktury z liniami połączeń.
Pole **Podział** rysuje ramki według serwerowni albo stref sieciowych.

| Działanie | Skutek |
|---|---|
| przeciąganie tła | przesuwa schemat |
| kółko myszy | powiększa i pomniejsza |
| przeciąganie elementu | zmienia jego położenie (przycisk „Układ” przywraca rozmieszczenie) |
| najechanie | podświetla połączenia elementu |
| kliknięcie | szybki podgląd |
| dwuklik | pełna karta elementu |

Jest też tryb pełnoekranowy (wyjście: `Esc`).

## Mapa projektu

Przycisk „Mapa zależności projektu” w karcie projektu (`Projekty → Projekty`) otwiera schemat jednego projektu: aplikacje, maszyny, wirtualizatory, serwery, szafy, serwerownie, VLAN-y i ścieżki dostępu. To najszybszy sposób, żeby zobaczyć, od czego projekt zależy.

## Dobrze wiedzieć

- Mapy uwzględniają [filtr globalny](help:start#filtr-globalny) – wybranie firmy albo projektu upraszcza schemat.
- Użytkownicy z ograniczonym zakresem nie mają dostępu do map przekrojowych.
