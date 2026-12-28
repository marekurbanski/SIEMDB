# RCE – skrypty

<!-- grupa: Skrypty | strony: rce, rce_runs, rce_add, rce_credentials | opis: Skrypty uruchamiane na urządzeniach: wybór urządzeń i danych logowania, historia uruchomień, zestawy Credentials. -->

Menu **RCE** ma podstrony: **Skrypty**, **Historia uruchomień**, **Dodaj skrypt**, **Variables** i **Credentials**. Do RCE potrzebne jest uprawnienie „zarządzanie ewidencją”.

## Skrypty

Tabela skryptów ma wyszukiwanie, filtry kolumn i eksport jak inne listy. Liczba w kolumnie **Uruchomienia** prowadzi do historii tego skryptu.

Uruchomienie:

1. Zaznacz skrypty polem na początku wiersza.
2. W karcie **Uruchom zaznaczone skrypty** wybierz urządzenia: wirtualizatory, maszyny VM, urządzenia sieciowe, serwery fizyczne i wykryte hosty. Kilka naraz wybierzesz z Ctrl / Cmd albo Shift, a pole nad listą ją zawęża (np. 192.168.10.). Szukanie: kropka to zwykła kropka, `*` to dowolny ciąg, `_` jeden znak. Pełny adres IP pasuje tylko w całości (192.168.10.1 nie znajdzie 192.168.10.15), niepełny – do początku adresu. Zmiana wyszukiwania czyści zaznaczenie w tej liście, żeby nie dołączyć pozycji z poprzedniego wyszukiwania.
3. Opcjonalnie wybierz **Dane logowania** – zestaw z Credentials.
4. Kliknij **Sprawdź i uruchom**. Następny ekran pokazuje, ile urządzeń pasuje do każdego skryptu i dlaczego reszta odpada (rodzaj, wersja, brak drogi, zmienne). Zlecenie trafia do kolejki dopiero po **Dodaj do kolejki**.

Ten sam ekran otwiera przycisk **RCE** na listach urządzeń (dla zaznaczonych wierszy) i zakładka **RCE** na karcie urządzenia.

## Credentials

Zestaw to nazwa, login, hasło i opcjonalnie port. Hasło jest zaszyfrowane w bazie i nigdy nie jest pokazywane; przy edycji puste pole zostawia dotychczasowe.

Zestaw wybrany przy uruchomieniu **zastępuje** login i hasło, które urządzenie ma przypisane (a port, jeśli zestaw go podaje). Droga zostaje ta sama: cel skanu portalu (także przez hop) albo agent relay. Urządzenie bez żadnych danych dostępowych dostaje połączenie wprost z portalu. Agent relay przyjmuje zestaw od wersji 2.1.7 – starszy agent jest pomijany z powodem.

## Historia uruchomień

Tabela wszystkich zleceń: kiedy, skrypt, element, droga (z nazwą zestawu Credentials, jeśli był użyty), status i wynik. **pokaż wynik** rozwija wyjście skryptu. Strona odświeża się sama, dopóki coś czeka w kolejce albo działa.

Ten sam skrypt nie trafia do kolejki drugi raz, dopóki jego poprzednie zlecenie na tym elemencie czeka albo działa. Skrypt uruchomiony z automatyzacji z innymi zmiennymi (np. z innym adresem IP do zablokowania) to osobne zlecenie i ustawia się w kolejce obok.
