# Dostępność, zużycie i wykresy
<!-- grupa: Dane i widoki | strony: availability | opis: Czy element działał i jak był obciążony – pole „Stan”, zakładka „Dostępność” i wykresy zużycia. -->

## Pole „Stan” i historia dostępności

Każdy skan zapisuje, czy element w tej chwili odpowiadał:

| Co się stało | Jak jest zapisane |
|---|---|
| udany skan | działa |
| timeout albo odmowa połączenia | nie odpowiada |
| błąd logowania | odpowiada (z opisem – urządzenie żyje, tylko nie wpuściło) |
| maszyna VM | według stanu zasilania podanego przez wirtualizator |
| interfejs | według stanu łącza |
| wykryty host | według pingu |
| szybkie sprawdzenie (co kilka minut) | ping albo port zarządzania odpowiada – działa; nic nie odpowiada – nie odpowiada |

- Na listach pole **Stan** pokazuje bieżący stan i pasek ostatnich 24 godzin: zielony – działał, czerwony – nie odpowiadał, szary – brak sprawdzenia, z procentem dostępności.
- Karta elementu ma zakładkę **Dostępność**: zakres 24 h / 7 dni / 30 dni, oś czasu, lista przerw (od–do, czas trwania, powód).

> Nieudany skan wirtualizatora nie oznacza awarii jego maszyn – w ich historii zostaje szara przerwa „brak sprawdzenia”.

## Szybkie sprawdzanie

Osobno od pełnego skanu portal co kilka minut (domyślnie 5) sprawdza tylko, czy urządzenia z „Agentów skanujących” żyją: pinguje wszystkie adresy naraz, łączy się z portem zarządzania (SSH, WinRM, API, Telnet – bez logowania), a przy SNMP odczytuje czas działania (spadek = ponowne uruchomienie). Port zamknięty też znaczy, że host żyje. Tysiące urządzeń trwają kilkadziesiąt sekund, więc stan na Monitorze i w powiadomieniach jest świeży, nawet gdy pełny skan jest rzadki. Urządzenia za agentem relay sprawdza sam agent (od wersji 2.1.9), urządzenia za sondą albo przez hop – tylko pełny skan. Wynik widać przy urządzeniu w „Agentach skanujących” (ikona serca) i w nagłówku Monitora; odstęp ustawisz w [Ustawieniach](help:ustawienia) (0 = wyłączone).

## Zużycie i wykresy

- Zakładka **Przegląd** wirtualizatora, maszyny, serwera i urządzenia sieciowego pokazuje bieżące zużycie CPU, RAM i dysków oraz wykresy.
- Zakres wykresów: 24 h, 7 dni, 30 dni, rok.
- Maszyny na wirtualizatorze mają zużycie bez instalowania czegokolwiek w gościu (dyski i adresy IP wymagają narzędzi gościa, np. VMware Tools).
- Wirtualizator ESXi pokazuje też pobór mocy i czujniki sprzętowe.

Próbki powstają przy każdym skanie – stąd znaczenie skanu automatycznego co 15 minut. Jak długo historia jest przechowywana, ustawia się w [Ustawieniach](help:ustawienia).
