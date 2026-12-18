# Ścieżki dostępu i droga między urządzeniami
<!-- grupa: Dane i widoki | strony: paths | opis: Jak dostać się z A do B – opisane ścieżki, drogi wyliczone z adresacji i routingu oraz ręczne wpisy o dostępie między sieciami. -->

`Projekty → Ścieżki dostępu` ma trzy zakładki.

## Opisane ścieżki

Ręcznie budowane ciągi kroków („hopów”) z opisem metody: routing, tunel SSH, serwer pośredni, menu dostępowe. Wyszukiwarka u góry znajduje ścieżki od projektu do projektu, a edytor graficzny pozwala przestawiać kroki. Ścieżki są widoczne w kartach elementów, które w nich występują.

## Droga między urządzeniami

Wpisujesz dwa urządzenia – nazwę albo adres IP, także spoza ewidencji – i dostajesz wszystkie drogi wynikające z danych w bazie. **Nic nie jest sprawdzane na żywo.**

- **Bezpośrednio** – oba urządzenia mają adresy w tej samej sieci. Osobno pokazywany jest wspólny VLAN i porty przełączników, na których adresy są widziane.
- **Przez urządzenia pośrednie** – routery, zapory, przełączniki L3, tunele punkt–punkt oraz serwery i maszyny z adresami w kilku sieciach.

Każde urządzenie po drodze dostaje werdykt ze swojej tablicy routingu:

| Status drogi | Znaczenie |
|---|---|
| bezpośrednio | oba urządzenia w tej samej sieci |
| zgodna z routingiem | każde urządzenie ma sieć celu podłączoną albo trasę prowadzącą dokładnie tędy |
| możliwa – do potwierdzenia | sieci się stykają, ale brakuje danych (urządzenie nieskanowane, host z dwiema kartami, droga nie zaczyna się od bramy) |
| niezgodna z routingiem | tablica routingu kieruje ruch inaczej albo nie ma trasy |
| zablokowana ręcznie | na urządzeniu po drodze jest wpis „brak dostępu” |

- Liczona jest też **droga powrotna** – routing bywa niesymetryczny.
- Gdy drogi nie ma, strona wyjaśnia dlaczego: w jakich sieciach są oba końce i gdzie ślad się urywa.
- Znalezioną drogę można przyciskiem **zapisać jako opisaną ścieżkę** i dopisać protokoły.

## Dostęp między sieciami

To, czego nie widać w skanach – reguła zapory, NAT, serwer przekazujący ruch – zapisuje się jako wpis na urządzeniu: **z sieci → do sieci**, kierunek (w jedną stronę albo w obie), **dostęp jest / brak dostępu**, protokół, port i uwagi.

- „Dostęp jest” potwierdza przejście przez urządzenie, „brak dostępu” zamyka drogę.
- Protokół i port są informacją przy drodze; wyszukiwarka dróg nie filtruje po protokole.
- Wpis dodasz w tej zakładce, z linku „oznacz dostęp ręcznie” przy kroku znalezionej drogi albo z zakładki „Routing” urządzenia sieciowego.

## Ograniczenia

- Tablice routingu pochodzą tylko z przeskanowanych urządzeń sieciowych; serwery i maszyny ich nie dostarczają.
- Liczy się główna tablica routingu; trasa z dodatkowej tablicy jest opisywana jako routing warunkowy.
- Tylko IPv4.
