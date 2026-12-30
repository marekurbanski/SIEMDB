# Raporty

<!-- grupa: Dane i widoki | strony: reports, reports_incidents, reports_vulns, reports_system, reports_tasks, reports_ai | opis: Raporty incydentów i ataków, podatności, systemu, zadań i zużycia AI: wybór okresu, sekcji i filtrów, podpowiedzi, PDF i CSV, zapisane raporty, wysyłka z Automatyzacji i API. -->

Menu **Raporty** zbiera dane z portalu w jeden dokument za wybrany okres.

| Raport | Co pokazuje |
|---|---|
| **Raport incydentów** | przebieg w czasie, istotne incydenty, mitygacje (co zatrzymało atak i po ilu sekundach), rozwiązania (przyczyny, wnioski, zadania), podpowiedzi, otwarte incydenty, atakujące adresy, atakowane urządzenia |
| **Raport podatności** | groźne i wykorzystywane w atakach, co zaktualizować, urządzenia, nowe i obsłużone w okresie, systemy bez wsparcia |
| **Raport systemu** | stan urządzeń, przerwy, alarmy, zajętość dysków i zasobów, błędy skanów, milczące agenty, automatyzacje, obciążenie portalu |
| **Raport zadań** | po terminie, z bliskim terminem, zakończone i dodane w okresie, według osób i projektów, zadania z incydentów i podatności |
| **Raport zużycia AI** | koszt i tokeny według modułów, zadań, modeli i osób, najdroższe i nieudane zapytania, prognoza na 30 dni |

## Ataki z ostatnich 2–3 dni

1. Otwórz `Raporty → Raport incydentów` i wybierz z listy **Ataki z ostatnich dni**.
2. Kliknij **2 dni** albo **3 dni**.
3. Pobierz **PDF** albo **CSV**.

Raport pomija incydenty bez adresu atakującego. Powtórki tego samego ataku są jedną pozycją z liczbą, np. „(×5)”.

Sekcja **Mapa ataków** pokazuje na mapie świata pulsujący punkt dla każdego kraju, z którego przyszły ataki; im więcej incydentów, tym większy punkt, a po wskazaniu widać liczbę adresów i trafień. Pod mapą jest tabela krajów (trafia też do PDF i CSV). Kraj pochodzi z publicznego rejestru przydziałów adresów IP, który portal pobiera sam raz w tygodniu – adresy atakujących nie wychodzą przy tym na zewnątrz. To kraj rejestracji przydziału, więc serwer w chmurze może stać gdzie indziej. Kraje z atakami są podkolorowane, a granice państw jaśniejsze; kontury państw portal ma u siebie. W PDF raport zaczyna się stroną wstępu (tytuł, okres, kto i kiedy wygenerował, podsumowanie), a mapa jest pod wykresem przebiegu.

## Własny raport

**Dostosuj** otwiera opcje: tytuł, okres (także własny zakres dat), szczegółowość, sekcje i filtry. **Zapisz raport** zapamiętuje te opcje pod nazwą, nie treść: raport „ostatnie 3 dni” zawsze pokaże trzy ostatnie dni. Raport może być prywatny albo widoczny dla innych osób z prawem do tego rodzaju raportu. Zapisane i gotowe raporty są w `Raporty → Zapisane raporty`.

Szczegółowość ustala liczbę pozycji w sekcji i długość opisów: krótka 10, zwykła 30, pełna do 500.

## Podpowiedzi

Sekcja **Podpowiedzi** jest liczona z danych, bez AI i bez kosztów: adresy, które wracają mimo blokady, ataki bez reakcji automatyzacji, atakowane urządzenia z groźnymi podatnościami, zadania bez osoby, pełne dyski.

Przycisk **Podpowiedzi AI** wysyła raport do AI, które opisuje, co jest najważniejsze i co zrobić. Zapytanie jest płatne i liczy się w raporcie zużycia AI. Wynik zostaje w raporcie, więc PDF z podpowiedziami nie płaci drugi raz. Adresy IP są maskowane tak samo jak w Asystencie AI.

## Wysyłka z Automatyzacji

Blok **Raport z menu Raporty** (kategoria Dane) robi gotowy albo zapisany raport. Przykład codziennej wiadomości: **Harmonogram** → **Raport z menu Raporty** (Ataki z ostatnich dni, okres `24h`) → **E-mail / SMS** z treścią `{{ prev.text }}` i załącznikiem `{{ prev.file }}`.

- **Okres**: `24h`, `3d`, `today`, `yesterday`, `week`, `month`, `prev_month`; puste pole = okres z raportu.
- **Podpowiedzi AI**: jak w raporcie, tak albo nie. Gdy AI nie odpowie, raport powstaje bez podpowiedzi, a powód jest w `ai_error`.
- Liczby do warunków są w `numbers`, np. `{{ prev.numbers.important }}` w raporcie incydentów.

## API

Z tokenem o zakresie **automation**: `GET /api.php/v1/automation/reports` zwraca listę, a `GET /api.php/v1/automation/reports/attacks?period=3d&format=pdf` gotowy raport (zamiast `attacks` klucz albo numer z listy). Parametry: `period`, `title`, `detail`, `ai`, `format` (`pdf`, `csv`, `md`, `none`). Plik jest w polu `file.data` (base64).

## Uprawnienia i dokładność

- Każdy raport to osobna pozycja menu w profilu uprawnień, domyślnie wyłączona. Potrzebne jest też prawo do danych źródłowych, np. do Incydentów. Raport systemu wymaga dostępu do całej ewidencji.
- Zużycie AI jest zapisywane od wersji 4.4.0. Starsze zapytania odtworzono z historii, więc automatyzacje sprzed tej wersji nie mają nazwy zadania.
- Koszt AI jest liczony z cennika API i może się nieznacznie różnić od rachunku.
