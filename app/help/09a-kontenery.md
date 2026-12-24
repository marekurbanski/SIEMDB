# Kontenery (Docker)
<!-- grupa: Dane i widoki | strony: containers | opis: Kontenery Docker na hostach – skąd portal je zna, przypięcie do hosta, porty, ocena bezpieczeństwa, historia i logi do SIEM. -->

Kontener nie jest osobnym urządzeniem: działa na hoście (maszynie wirtualnej, serwerze, routerze z obsługą kontenerów) i korzysta z jego jądra, sieci i dysków. Dlatego w SIEMDB każdy kontener jest **przypięty do hosta**, a lista `Wirtualizacja → Kontenery` zbiera je ze wszystkich hostów.

## Skąd portal zna kontenery

| Źródło | Co daje |
|---|---|
| agent `sysmon-agent.sh` na hoście z Dockerem | pełna lista: nazwa, obraz, stan, zdrowie, liczba restartów, projekt compose, sieci z adresami IP i MAC, opublikowane porty, montowania, CPU i RAM |
| skan SSH hosta (konto root albo sudo) | to samo – skan uruchamia na hoście ten sam kod co agent |
| wykryte hosty | kontener z własnym adresem w sieci (macvlan, ipvlan) widać w `Sieć → Wykryte hosty` jak zwykły host |

Działa z Dockerem i z Podmanem zgodnym z poleceniem `docker`. Kontener, którego raport hosta już nie zgłasza, jest usuwany z portalu razem z wpisami wykrytych hostów jego adresów; w historii hosta (zakładka „Kontenery”) zostaje zdarzenie „usunięty”. Kontener odtworzony pod tą samą nazwą (`docker compose up`, nowy obraz) dostaje nowy identyfikator i zwykle nowy MAC – portal rozpoznaje go po nazwie i aktualizuje istniejący wpis, więc aplikacja, logi do SIEM i powiązania zostają, a wykryty host z tym samym IP dostaje nowy MAC. Wpisy wykrytych hostów z wewnętrznych sieci Dockera tego hosta, których nie ma już żaden kontener, są usuwane (tylko z MAC lokalnie administrowanym, bez bramy `.1` i bez elementów ewidencji). Pusty raport niczego nie usuwa.

Na liście wykrytych hostów kontener powiązany ręcznie albo po MAC ma nazwę „Docker: nazwa kontenera” (nazwa z DNS, jeśli jest, zostaje pod spodem) oraz projekty i tagi hosta, na którym działa, z dopiskiem „z hosta”. Te przypisania są tylko widoczne i działają w filtrze zakresu – formularz przypisania na karcie wykrytego hosta zmienia wyłącznie jego własne.

## Zakładka „Kontenery” na hoście

Na karcie hosta zakładka **Kontenery** pokazuje kontenery pogrupowane według projektu compose:

- stan i zdrowie (`healthcheck`), czas startu, liczba restartów i polityka restartu,
- **porty hosta** – tylko te opublikowane na hoście; porty widoczne wyłącznie w sieci Dockera są policzone osobno,
- sieci z adresami IP i MAC, użycie CPU i pamięci z chwili raportu,
- **Aplikacja** – wybierz aplikację z ewidencji, którą ten kontener realizuje; przycisk **powiąż** podpowiada aplikację po nazwie obrazu albo rozpoznanej usłudze,
- **Logi do SIEM** – patrz niżej.

Pod tabelą jest historia zmian: nowy kontener, powrót, zmiana obrazu, zmiana stanu, restarty, usunięcie.

W tabeli otwartych portów hosta port opublikowany przez kontener ma znaczek z nazwą kontenera i obrazem, więc od razu wiadomo, który kontener go otwiera.

## Ocena bezpieczeństwa

Portal sam ocenia każdy kontener:

| Co | Ocena |
|---|---|
| port wrażliwej usługi (baza danych, Redis, Elasticsearch/OpenSearch, Docker API, panel administracyjny) opublikowany na wszystkie adresy hosta (`0.0.0.0`) | ostrzeżenie – jeśli korzystają z niego tylko inne kontenery, opublikuj go na `127.0.0.1` albo wcale |
| kontener uprzywilejowany (`--privileged`) | zagrożenie |
| zamontowane gniazdo Dockera (`/var/run/docker.sock`) | zagrożenie – to w praktyce root na hoście |
| sieć hosta (`network_mode: host`) | informacja – porty kontenera są portami hosta |
| zabity z braku pamięci (OOM) | ostrzeżenie |

Gdy kontener działający wcześniej zatrzyma się z kodem różnym od 0 albo zrestartuje się co najmniej 3 razy między raportami, portal tworzy **incydent** w `Bezpieczeństwo → Incydenty`.

## Kontener z własnym adresem w sieci

Kontener w sieci macvlan ma własny adres IP i MAC, więc skan otoczenia znajduje go jak każdy inny host. Portal rozpoznaje go tak:

- **MAC zaczynający się od `02:42`** nadają starsze wersje Dockera (nowsze losują adres lokalnie administrowany) – na liście wykrytych hostów taki wpis ma dopisek „prawdopodobnie kontener”,
- **MAC lokalnie administrowany** (drugi bit pierwszego bajtu) mają kontenery i maszyny wirtualne, ale też telefony z losowym MAC – to tylko wskazówka,
- gdy agent hosta zgłosi kontener z **tym samym MAC**, wykryty host zostaje do niego przypięty automatycznie,
- gdy MAC się nie zgadza, ale **ten sam adres IP** ma teraz kontener na hoście z agentem (kontener odtworzony – Docker nadaje wtedy nowy MAC), albo adres leży w **sieci Dockera** jednego hosta (podsieć bez routerów i serwerów z ewidencji), lista pokazuje „prawdopodobnie kontener na” z nazwą hosta, a karta wykrytego hosta podpowiada go w polu przypisania,
- gdy przełącznik widzi ten MAC na tym samym porcie co jeden znany host, karta wykrytego hosta podpowiada ten host („Prawdopodobnie działa na”).

Bez agenta przypiszesz go ręcznie: na karcie wykrytego hosta, w sekcji **Kontener**, wybierz host w polu „Przypisz jako kontener na hoście”, wpisz nazwę kontenera i zapisz. Tam też przeniesiesz go na inny host albo odepniesz. Wymaga uprawnienia do zarządzania ewidencją.

## Logi kontenerów do SIEM

Zaznacz **Logi do SIEM** przy wybranych kontenerach i zapisz. Logi zbiera:

- tryb bezpieczeństwa agenta (`sysmon-agent.sh --security-install`) – co 5 minut,
- albo skan SSH z rootem.

Pierwsza wysyłka zaczyna od bieżącej chwili, kolejne biorą tylko nowe linie (najwyżej 3000 linii na przebieg). W SIEM mają narzędzie `docker` i pole `container` z nazwą kontenera. Bez skonfigurowanego SIEM (`Ustawienia → SIEM`) nie mają dokąd iść.

## Czego jeszcze nie ma

- logi kontenerów nie są zbierane przez agenta relay ani sondę – tylko przez agenta na hoście albo skan SSH z portalu,
- obrazy nie są sprawdzane pod kątem podatności (CVE),
- Kubernetes i inne orkiestratory nie są obsługiwane osobno – widać tylko kontenery na poszczególnych hostach.
