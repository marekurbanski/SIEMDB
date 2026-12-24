# Zgodność NIS2 i DORA
<!-- grupa: Dane i widoki | strony: compliance, compliance_review, risks, remediation_templates | opis: Usługi, incydenty z terminami zgłoszeń, rejestr ryzyk, plany naprawcze i przegląd zgodności z dowodami. -->

SIEMDB **wspiera spełnienie** wymagań NIS2 (dyrektywa 2022/2555, w Polsce ustawa o KSC) i DORA (rozporządzenie 2022/2554). Prowadzi ewidencję, podpowiada, pilnuje terminów i zbiera dowody. Nie wysyła niczego do urzędów i nie zastępuje oceny prawnej: decyzje podejmuje i zgłoszenia wysyła człowiek.

## Od czego zacząć

1. **Zgodność → Ustawienia zgodności** (administrator): wybierz, czy podmiot podlega NIS2, DORA, czy żadnemu. Wpisz nazwę podmiotu, osobę kontaktową i odbiorcę zgłoszeń. Wskaż powiadomienie o incydentach i projekt na zadania z planów naprawczych.
2. **Zgodność → Usługi**: opisz usługi, które świadczysz (np. poczta, system płatności), z krytycznością, właścicielem, RTO i RPO. Dopisz do nich urządzenia, aplikacje, licencje, projekty i firmy.
3. **Rejestr ryzyk** i **Przegląd zgodności**, opisane niżej.

## Usługi

Usługa łączy elementy ewidencji w jedną całość. Awaria dowolnego elementu oznacza, że usługa jest dotknięta. Krytyczność usługi („krytyczna”, „ważna”, „standardowa”) decyduje przy klasyfikacji incydentu: DORA uznaje incydent za poważny tylko wtedy, gdy dotknął usług krytycznych lub ważnych. Karta każdego urządzenia ma zakładkę **Usługi**.

## Incydenty

Incydenty z [SIEM](help:siem) powstają same. Menu **Incydenty → Dodaj incydent** służy do dopisania zdarzenia zgłoszonego przez ludzi, dostawcę albo wykrytego poza SIEM. Pole „Wykryto” jest ważne: od tej chwili biegną terminy.

Karta incydentu ma zakładki:

- **Klasyfikacja.** Pytania z art. 23 ust. 3 NIS2 albo z rozporządzenia 2024/1772 (DORA). Obok pytań są podpowiedzi z danych systemu, ale nic nie zaznacza się samo. Wynik zatwierdza człowiek, może też świadomie uznać incydent za poważny albo niepoważny mimo kryteriów.
- **Zgłoszenia.** Dla poważnego incydentu: etapy z terminami (NIS2: wczesne ostrzeżenie 24 h, zgłoszenie 72 h, sprawozdanie końcowe w miesiąc; DORA: zgłoszenie wstępne 4 h od klasyfikacji i najpóźniej 24 h od wykrycia, raport pośredni 72 h, końcowy w miesiąc). Każdy etap ma gotową treść do skopiowania. Po wysłaniu wpisz datę i numer nadany przez urząd.
- **Plan naprawczy**, opisany niżej.
- **Przyczyna i wnioski.** Trafiają do sprawozdania końcowego. Pierwszą wersję może napisać asystent AI (dopisek „Analiza AI:”, opis w Pomocy asystenta AI).

Stany „zmitygowany” i „ryzyko zaakceptowane” wymagają notatki: co zrobiono albo dlaczego ryzyko jest akceptowalne. Przed terminem zgłoszenia przychodzi przypomnienie (powiadomienie z ustawień zgodności, powiadomienie firmy, której elementów dotyczy incydent, i osoba prowadząca). Na pasku u góry pojawia się ikona flagi.

> Weekendy i święta: NIS2 ich nie wyłącza. DORA pozwala części podmiotów przesunąć termin na południe następnego dnia roboczego – ustawia to opcja w ustawieniach zgodności.

## Rejestr ryzyk

Ryzyko ma zagrożenie, zagrożone aktywa, prawdopodobieństwo i skutek w skali 1–5, właściciela, decyzję i datę przeglądu. Wynik to prawdopodobieństwo × skutek: 1–4 niskie, 5–9 średnie, 10–14 wysokie, 15–25 krytyczne.

| Decyzja | Znaczenie |
|---|---|
| ograniczenie | działania naprawcze, po nich ocena rezydualna |
| akceptacja | wymaga uzasadnienia i daty następnego przeglądu |
| przeniesienie | ubezpieczenie albo dostawca |
| unikanie | rezygnacja z działania |

Strona **Macierz i propozycje ryzyk** pokazuje macierz 5×5 (przed i po działaniach) oraz propozycje z danych systemu: podatności CVE, koniec wsparcia, niebezpieczne ustawienia sieci, kończące się licencje, usługi bez RTO / RPO lub właściciela, konta bez 2FA. Propozycję dodajesz do rejestru albo oznaczasz „Nie dotyczy” z uzasadnieniem – oba wybory zostają jako dowód.

## Plan naprawczy

Incydent, ryzyko i punkt przeglądu zgodności mają zakładkę **Plan naprawczy**. System dobiera szablon kroków według rodzaju incydentu albo źródła ryzyka, a osoby z powiązań: prowadzący, właściciel usługi, osoba utrzymująca urządzenie, kontakt u dostawcy. Pole bez osoby zostaje puste do wyboru.

Szkic to tabela i wykres Gantta: przesuwaj paski, zmieniaj daty, dodawaj i usuwaj kroki. Kroki zależne przesuwają się same. Czerwony pasek kończy się po terminie sprawozdania końcowego. **Zaakceptuj plan i utwórz zadania** tworzy zadania w wybranym projekcie, z zależnościami i urządzeniami.

Gdy jest skonfigurowany [asystent AI](help:ai), przycisk **Zaproponuj z AI** prosi AI o własny plan. Do AI idą rodzaj zdarzenia, opis i role (nie nazwiska), a adresy IP są zamaskowane. Wynik pojawia się jako szablon „Propozycja AI” do poprawienia przed akceptacją.

Kroki szablonów zmienia administrator w **Ustawienia → Słowniki → Szablony planów naprawczych**. „Przywróć domyślny” wraca do kroków wbudowanych.

## Przegląd zgodności

**Zgodność → Przegląd zgodności** to lista punktów: NIS2 art. 20, art. 21 ust. 2 lit. a–j i art. 23 albo filary DORA (art. 5–16, 17–23, 24–27, 28–30, 45). Przy każdym punkcie:

- **Dowody z systemu** – fakty na teraz, np. otwarte ryzyka, zaległe przeglądy, incydenty bez klasyfikacji, zgłoszenia po terminie, usługi bez RTO, ostatnia kopia, podatności, konta bez 2FA. Ikona pokazuje najgorszy z nich.
- **Ocena** – spełnia, częściowo, nie spełnia, nie dotyczy. Trzy ostatnie wymagają uzasadnienia.
- **Dokumenty** – polityki i procedury z Dokumentacji.
- **Historia ocen** – kto, kiedy i co ocenił.
- **Plan naprawczy** – dla luki, z szablonem „Luka w przeglądzie zgodności”.

Przycisk **Wydruk / PDF** otwiera wersję do druku (zapisz jako PDF w oknie drukowania przeglądarki), **CSV** pobiera tabelę dla audytora.

## Dashboard i Monitor

Karta „Zgodność NIS2 / DORA – do zrobienia” na Dashboardzie i kafelek na Monitorze pokazują zgłoszenia po terminie, terminy, które zbliżają się, zaległe przeglądy ryzyk i krytyczne ryzyka bez decyzji. Zaległe przeglądy mają też ikonę na pasku u góry.
