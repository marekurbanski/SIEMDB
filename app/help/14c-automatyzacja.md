# Automatyzacja

<!-- grupa: Skrypty | strony: automation, automation_runs, automation_approvals, automation_new | opis: Przepływy n8n w portalu: bloki SIEMDB (incydenty, filtr AI, dane urządzeń, RCE, powiadomienia, zadania, raporty NIS2 / DORA), zdarzenia, zgody, historia. -->

Menu **Automatyzacja** łączy kroki w przepływy: coś się dzieje w portalu (nowy incydent, alarm, koniec skryptu RCE) albo przychodzi pora z harmonogramu, a dalej bloki po kolei pobierają dane, filtrują je, wysyłają wiadomości i zmieniają stan w portalu. Każdy blok dostaje wynik poprzedniego.

Edytor to n8n działający w osobnym kontenerze, otwierany w oknie portalu (bez drugiego logowania). Dostęp: administratorzy zawsze, inne osoby po zaznaczeniu **Automatyzacja** w ich profilu uprawnień (Ustawienia → Profile uprawnień).

## Podstrony

- **Automatyzacje** – lista przepływów: włącz / wyłącz, edytuj, historia, usuń. Administratorzy widzą wszystkie, inne osoby tylko swoje.
- **Historia uruchomień** – ostatnie wykonania z wynikiem i czasem; **Szczegóły** otwierają wykonanie w edytorze (dane na wejściu i wyjściu każdego bloku).
- **Do zatwierdzenia** – kroki czekające na zgodę oraz ostatnie decyzje. Gdy coś czeka, w górnym pasku jest ikona z liczbą.
- **Nowa automatyzacja** i zakładka **Edytor** – edytor n8n.

## Bloki SIEMDB

W edytorze wyszukaj „SIEMDB”:

- **SIEMDB Trigger** – start przepływu po zdarzeniu: nowy lub zmieniony incydent (z progiem ważności), początek lub koniec alarmu, koniec skryptu RCE. Rejestruje się w portalu przy włączeniu przepływu, a zdarzenia dochodzą w ciągu kilku sekund.
- **SIEMDB** – działania:
  - **Incident**: lista (status, minimalna ważność, ostatnie N minut, szukanie), szczegóły, dodanie, zmiana (status, ważność, przyczyna, mitygacja, wnioski), analiza AI, tekst raportu NIS2 / DORA dla etapów.
  - **Alert**: aktywne alarmy.
  - **Inventory Element** i **Device**: elementy ewidencji i wyszukiwanie urządzeń (producent, model, system, firmware).
  - **Vulnerability**: podatności z bazy CVE. **Get Report (PDF)** daje liczby, krótki tekst do wiadomości i plik PDF z pełną listą (pole binarne `data`).
  - **RCE Script**: uruchomienie skryptu na urządzeniu (opcjonalnie z zestawem Credentials) i czekanie na wynik.
  - **Notification**: wysyłka przez powiadomienie z Ustawienia → Powiadomienia (e-mail, SMS, HTTP), z własnym tematem i treścią.
  - **Task**: nowe zadanie w projekcie.
  - **AI**: pytanie do AI o dane z poprzedniego bloku albo filtr AI, który zostawia tylko pasujące pozycje (np. „tylko prawdziwe ataki”). Używa klucza z Ustawienia → Asystent AI; adresy IP są maskowane jak w Asystencie.

Pozostałe bloki n8n (harmonogram, warunki, pętle, HTTP, kod) działają normalnie.

## Załączniki w e-mailu

W bloku **Notification → Send** pole **Attachments (Binary Properties)** podaje nazwy plików z poprzedniego kroku, np. `data` z raportu PDF. Załączniki działają tylko dla powiadomień e-mail (do 8 MB razem; PDF, CSV, tekst, JSON, obrazy PNG / JPEG, XLSX, ZIP).

## Przykładowe automatyzacje

Polecenie w kontenerze portalu zakłada dwa gotowe przykłady na koncie administratorów:

- **włamanie → tablica połączeń na routerze → e-mail**: nowy incydent (od wysokiej ważności) uruchamia na routerze MikroTik skrypt RCE „Tablica połączeń (MikroTik)” (tylko odczyt) i wysyła e-mail z opisem incydentu i wynikiem skryptu;
- **codzienny raport podatności (PDF) → e-mail**: codziennie o 7:00 raport z plikiem PDF w załączniku.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=adres@firma.pl
```

Opcje: `--router=ID` (urządzenie sieciowe; domyślnie pierwszy MikroTik), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (założy wyłączone, do przejrzenia). Brakujący skrypt RCE i powiadomienie e-mail zakłada samo. Wiadomości wychodzą po ustawieniu poczty (Ustawienia → E-mail i SMS).

## Uprawnienia bloków

Bloki SIEMDB działają z uprawnieniami osoby, do której należy przepływ: zwykła osoba nie zrobi w automatyzacji niczego, czego nie może w portalu (np. RCE wymaga uprawnienia „zarządzanie ewidencją”). Przepływy administratorów działają jak administrator. Gdy osoba straci dostęp do Automatyzacji albo jej konto zostanie wyłączone, jej bloki przestają działać, a po usunięciu konta przepływy przejmuje konto administratorów.

Konta n8n i dane logowania „SIEMDB” zakłada portal (token API z zakresem „automation”, widoczny w **API i tokeny**). Nie trzeba ich wpisywać.

## Zgoda przed krokiem

Bloki, które coś zmieniają lub wysyłają, mają opcję **Require approval**. Taki krok czeka (do ustawionego limitu minut) na decyzję w **Do zatwierdzenia**. **Zatwierdź i wykonaj** uruchamia działanie od razu, a przepływ idzie dalej z jego wynikiem; **Odrzuć** albo upływ czasu kończy krok błędem. Bez tej opcji kroki wykonują się od razu.

## Kopia i aktualizacja

`./run.sh export` zapisuje też dane Automatyzacji (przepływy, historię, klucz n8n), a `./run.sh import` je odtwarza. Pierwsza aktualizacja do wersji z Automatyzacją pobiera obraz n8n (ok. 2 GB). Portal działa także bez kontenera n8n – wtedy strona Automatyzacji pokazuje, że usługa nie odpowiada.
