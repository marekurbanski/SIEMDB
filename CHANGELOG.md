# Zmiany

## 1.0.2

- Instalator sam instaluje i uruchamia Dockera, gdy go nie ma.
- Nowy tryb sieci hosta (Linux): portal, skany i konsola działają wprost w sieci hosta, więc skany widzą adresy MAC, trasy i VPN-y. Nowe instalacje na Linuksie używają go domyślnie; istniejącą przełącza `./install.sh --network host`.

## 1.0.1

- Instalator pyta o port strony WWW i sprawdza, czy jest wolny; port można zmienić później (`./install.sh --port 9090`).
- Opis instalacji i codziennego uruchamiania oraz zrzuty ekranu w README.

## 1.0.0

- Instalacja jednym poleceniem (`./install.sh`): osobno baza, osobno portal, losowe hasła, pusta baza.
- Aktualizacja z panelu (`Ustawienia → Aktualizacja`) z kopią bazy i automatycznym powrotem do poprzedniej wersji po błędzie.
