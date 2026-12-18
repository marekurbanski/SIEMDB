# RCE – Variables

<!-- grupa: Skrypty | strony: rce_variables, rce | opis: Zestawy wartości per urządzenie (CSV/XLSX) i podstawianie [VALUEn] w skryptach RCE, np. okresowa zmiana haseł. -->

Menu **RCE → Variables** przechowuje zestawy wartości dla urządzeń. Skrypt RCE może z nich korzystać.

## Wgranie zestawu

1. Wgraj plik **CSV** (średnik albo przecinek, UTF-8 lub Windows-1250) albo **XLSX** (pierwszy arkusz, do 2 MB).
2. Przypisz kolumny: która to IP, Serial, Model, OS version, a które to para `variableN` (nazwa) i `valueN` (wartość), do 10 par.
   Podpowiedź powstaje z nagłówków. Dokładnie jedno IP jest wymagane. Pary podajesz zawsze razem.
3. Zapisz. Zestaw dostaje nazwę, kto i kiedy go wgrał. Wartości są w bazie zaszyfrowane i w podglądzie zamaskowane.

Błędne wiersze (np. nieprawidłowy IP) blokują zapis i pokazują numery wierszy.

## Skrypt z zestawem

W formularzu skryptu:
- **Zestaw Variables** – wybierz zestaw albo „brak”.
- **Musi się zgadzać z urządzeniem** – zaznacz pola (IP, Serial, Model, OS version). Wiersz zestawu pasuje do urządzenia, gdy każde zaznaczone pole się zgadza.
  W wierszu zestawu można użyć `*` jako maski (np. `SN-*`).
- W treści skryptu użyj **[VALUE1]** … **[VALUE10]**. Przy wykonaniu każde `[VALUEn]` zostaje zamienione na wartość z kolumny `valueN` pasującego wiersza. Kolumny `variableN` są tylko opisem (nazwą zmiennej), nie są podstawiane.

Urządzenie, do którego nie pasuje żaden wiersz, albo pasuje ich więcej niż jeden, jest pominięte z powodem w widoku wyboru.
Skrypt z zmiennymi bez zestawu nie zapisze się.

## Bezpieczeństwo

- Podstawienie następuje dopiero przy wykonaniu. W historii zleceń nie ma wartości zmiennych, a wynik urządzenia je maskuje (`***`).
- Zlecenia dla agentów dostają już podstawioną treść po kanale portal–agent (HTTPS, klucz agenta).
- Każde wgranie i usunięcie zestawu jest w menu Logi.
