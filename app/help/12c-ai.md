# Asystent AI
<!-- grupa: Dane i widoki | strony: ai | opis: Wnioski, zagrożenia i plan naprawczy od zewnętrznego AI (Claude) na podstawie danych portalu oraz rozmowa o nich. -->

## Co robi

Menu **Asystent AI** (pod Incydentami) wysyła migawkę danych portalu do API Claude firmy Anthropic. Domyślnie **Odśwież sugestie** daje krótkie **rady priorytetowe**: 3–7 najważniejszych spraw, przy każdej – co zrobić, jaki będzie skutek, jeśli się tego nie zrobi, jakie zagrożenia usuwa i ścieżka zagrożenia (od elementu wystawionego albo awarii do tego, co by ucierpiało).

Z zaznaczonym polem **Raport szczegółowy** (obok przycisku) wynik jest pełny – dłużej i drożej – i pokazuje:

- **Podsumowanie** – ogólny stan i najważniejsze ustalenia, każde z oznaczeniem „fakt z danych” albo „przypuszczenie”;
- **Plan naprawczy** – kroki po kolei, z zależnościami („po kroku 2”), nakładem i skutkiem pominięcia;
- **Priorytety CVE** – podatności ułożone według ekspozycji, strefy, powiązań i tego, czy są aktywnie wykorzystywane (lista KEV), a nie tylko według wyniku CVSS; przy każdej obejście, gdy łatka musi poczekać;
- **Zmiany i zadania** – ryzyko zaplanowanych prac, np. „nie aktualizuj tego, zanim nie zniknie incydent”;
- **Zasięg i ścieżki ataku** – co przestanie działać przy danym incydencie i jak napastnik mógłby przejść między elementami;
- **Schemat zależności** – wykres elementów istotnych dla obecnych zagrożeń;
- **Jakość danych i szum** – luki w ewidencji (hosty bez opisu, nieudane skany) i powtarzalne zgłoszenia, które warto wyciszyć.

Asystent **tylko doradza** – niczego nie zmienia w portalu ani na urządzeniach. Odnośniki w wynikach prowadzą do elementów, incydentów, zadań i opisów CVE. Wnioski modelu trzeba sprawdzić przed działaniem.

## Odświeżanie i rozmowa

Przycisk **Odśwież sugestie** (prawy górny róg) zbiera aktualne dane i zleca nową analizę. Trwa ona zwykle 1–3 minuty; strona odświeża się sama. Naraz działa jedna analiza. Starsze analizy wybierasz z listy obok przycisku.

Pod wynikiem jest **Rozmowa o tej analizie**. AI widzi te same dane i swoje wnioski, więc możesz dopytać o szczegóły albo dopisać, czego nie wie (np. „ten router jest za firewallem”). Rozmowa jest widoczna tylko dla osoby, która ją prowadzi. Nie wpisuj tam haseł ani kluczy.

## Co trafia do API

Migawka obejmuje: urządzenia (stan, system, adresy, strefy, zużycie, kto skanuje), podatności z alarmami, incydenty otwarte i zamknięte z 90 dni, alarmy, awarie z 30 dni, niebezpieczne ustawienia urządzeń sieciowych, zmiany z 30 dni, zadania, projekty z krytycznością, pozostałe elementy ewidencji, powiązania i luki w danych. **Nie trafiają**: hasła, klucze, dane logowania skanów ani dane kontaktowe osób.

**Decyzje o CVE**: podatności oznaczone w portalu jako „Nie dotyczy tego urządzenia”, „Zabezpieczone inaczej” albo „Ryzyko zaakceptowane” trafiają do AI jako decyzja zespołu. AI nie zgłasza ich ponownie i nie każe ich łatać – chyba że w danych pojawi się nowy fakt, który decyzji przeczy (wtedy go wskazuje).

Opcja **Ukrywaj adresy IP** zamienia adresy na znaczniki IP-1, IP-2…; portal zamienia je z powrotem przy wyświetlaniu. Nazwy urządzeń zostają.


## Przyczyny incydentów

Na karcie incydentu, w zakładce **Przyczyna i wnioski**, przycisk **Analizuj przyczynę (AI)** wysyła do API ciąg zdarzeń: dane incydentu i jego ostatnie zdarzenie, element ewidencji, logi z SIEM tego samego hosta albo tego samego adresu źródłowego (od pół godziny przed pierwszym do 10 minut po ostatnim zdarzeniu, do 150 wpisów), wcześniejsze incydenty tego elementu z ostatnich 90 dni z ich wnioskami i dodatkową wiedzę z ustawień. AI wpisuje trzy pola: przyczynę źródłową, działania zastosowane i trwające oraz wnioski. Każde zaczyna się od **„Analiza AI:”**, żeby było widać, że to szkic do sprawdzenia przez człowieka.

To samo zapytanie przygotowuje **plan naprawczy**: kroki z opisem, czasem trwania, rolą osoby i zależnościami („Po krokach” – krok zaczyna się dopiero po zakończeniu wskazanych, niezależne kroki idą równolegle). Plan pojawia się na zakładce **Plan naprawczy** jako szkic „Propozycja AI”. Możesz go poprawić (tabela albo przeciąganie pasków na wykresie), a zadania w projekcie powstają dopiero po kliknięciu **Zaakceptuj plan i utwórz zadania**. Gdy plan jest już zaakceptowany, AI nie proponuje kolejnego.

AI wpisuje tylko do pustych pól i do pól, które sama wypełniła wcześniej. Gdy po sprawdzeniu usuniesz dopisek „Analiza AI:” albo wpiszesz własny tekst, pole jest Twoje i AI go już nie zmieni. Kolejna analiza poprawia tylko pola AI.

Analiza rusza tylko przyciskiem – sama, w tle, się nie uruchamia. Przyciski AI (**Analizuj przyczynę (AI)**, **Zaproponuj z AI**, **Odśwież sugestie**, **Zbuduj schemat** w edytorze automatyzacji) działają, gdy w Ustawieniach jest klucz API; bez klucza są wyszarzone, a dymek mówi, że nie ma podpiętego klucza API AI. Każda analiza to osobne zapytanie do API; koszt widać w zakładce. Ukrywanie adresów IP działa tak samo jak w analizie.

## Ustawienia

`Ustawienia → Ogólne → Asystent AI` (tylko administrator):

| Pole | Znaczenie |
|---|---|
| Dostawca AI | Claude (Anthropic), ChatGPT (OpenAI) albo DeepSeek; portal używa jednego naraz, klucze pozostałych zostają zapisane |
| Powiadom e-mailem / SMS-em | adresy i numery osób, które dostaną wiadomość, gdy AI przestanie działać: brak środków na koncie API, odrzucony klucz albo limit zapytań; jedna wiadomość na powód na 6 godzin |
| Klucz API | klucz z konsoli Anthropic (platform.claude.com → API keys), zaczyna się od `sk-ant-`; zapisany zaszyfrowany w bazie, puste pole = bez zmian |
| Model | Claude Opus 5.5 (zalecany), Sonnet 5.5, Haiku 5.5 albo Fable 5.2; obok cena za milion tokenów |
| Dokładność analizy | od niskiej (szybko, tanio) do maksymalnej (wolno, drogo); zalecana wysoka |
| Ukrywaj adresy IP | patrz wyżej |
| Dodatkowa wiedza dla AI | stałe informacje: krytyczne systemy, okna serwisowe, historia awarii, czego nie restartować w godzinach pracy |

Przycisk **Zapisz i sprawdź połączenie** sprawdza klucz w API. Jedna analiza to zwykle kilkadziesiąt tysięcy tokenów wejścia; koszt każdej analizy i odpowiedzi jest pokazany przy wyniku. Opłaty nalicza dostawca na koncie, do którego należy klucz.

**ChatGPT i DeepSeek.** Wpisz klucz dostawcy i kliknij **Zapisz i sprawdź połączenie**: portal pobierze listę modeli, z której wybierasz model. Ceny wejścia i wyjścia za milion tokenów przepisz z cennika dostawcy, bo z nich portal liczy koszt w raporcie zużycia AI. Wybrany dostawca obsługuje wszystko: Asystenta, analizę incydentów, kroki AI w Automatyzacji i podpowiedzi w raportach. Dane trafiają do firmy, której klucza używasz: Anthropic i OpenAI przetwarzają je w USA, DeepSeek w Chinach. Wyniki różnych modeli różnią się jakością, więc po zmianie dostawcy sprawdź działanie automatyzacji z krokami AI.

Menu **Asystent AI** w profilach uprawnień trzeba włączyć ręcznie (domyślnie widzi je tylko administrator).
