# Zmiany

## 1.1.0

- Portal zapisuje wersję każdego agenta relay i sam go aktualizuje podpisaną paczką ZIP: agent-klient ją pobiera, agent-serwer ją dostaje. Nieudana aktualizacja cofa się do poprzedniej wersji.
- Konsola SSH/Telnet do urządzeń za agentem relay - tym samym portem, bez dodatkowej konfiguracji.
- Poprawione zapisywanie danych dostępowych na stronie „Wykryte hosty przez agenty” (formularz niczego nie zapisywał).
- Agenty relay sprzed tej wersji trzeba raz zaktualizować ręcznie: pobrać nową paczkę i uruchomić `./start.sh`.

## 1.0.2

- Instalator sam instaluje i uruchamia Dockera, gdy go nie ma.
- Nowy tryb sieci hosta (Linux): portal, skany i konsola działają wprost w sieci hosta, więc skany widzą adresy MAC, trasy i VPN-y. Nowe instalacje na Linuksie używają go domyślnie; istniejącą przełącza `./install.sh --network host`.

## 1.0.1

- Instalator pyta o port strony WWW i sprawdza, czy jest wolny; port można zmienić później (`./install.sh --port 9090`).
- Opis instalacji i codziennego uruchamiania oraz zrzuty ekranu w README.

## 1.0.0

- Instalacja jednym poleceniem (`./install.sh`): osobno baza, osobno portal, losowe hasła, pusta baza.
- Aktualizacja z panelu (`Ustawienia → Aktualizacja`) z kopią bazy i automatycznym powrotem do poprzedniej wersji po błędzie.
