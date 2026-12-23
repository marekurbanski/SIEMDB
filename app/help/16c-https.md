# HTTPS i domena
<!-- grupa: Administracja | strony: https | opis: Szyfrowane połączenie z portalem: własny certyfikat, certyfikat domeny i przekierowanie z HTTP. -->

Portal działa jednocześnie po HTTP i HTTPS. Porty HTTP i HTTPS wybierasz przy instalacji (Enter = 8080 i 8443 albo pierwszy wolny); zapisane zostają przy kolejnych uruchomieniach i aktualizacjach, a zmienisz je przez `./install.sh --ports`. Na początku używa własnego certyfikatu, przed którym przeglądarka ostrzega. Ustawienia są w `Ustawienia → HTTPS i domena` (tylko administrator).

## Własny certyfikat

1. Wpisz nazwy i adresy, pod którymi otwierasz portal, np. `siem.firma.pl` i `192.168.1.10`.
2. Kliknij **Utwórz własny certyfikat**. Serwer WWW wczyta go w kilka sekund, bez przerwy w działaniu.
3. Żeby przeglądarka nie ostrzegała, pobierz certyfikat i dodaj go do zaufanych na swoim komputerze.

Własny certyfikat odnawia się sam 30 dni przed końcem. Nowy trzeba znowu dodać do zaufanych.

## Certyfikat domeny

- **Masz certyfikat i klucz:** wgraj oba pliki w formacie PEM, a certyfikaty pośrednie razem z certyfikatem albo osobno.
- **Nie masz klucza:** wpisz domenę, kliknij **Utwórz prośbę (CSR)**, pobierz ją i wyślij do urzędu certyfikacji. Otrzymany certyfikat wgraj już bez klucza.

Klucz jest w bazie zaszyfrowany i nie da się go pobrać z portalu. Wgranego certyfikatu portal nie odnawia. Na 30 dni przed końcem pokazuje ostrzeżenie na pulpicie.

## Podpięcie domeny

1. W DNS ustaw rekord A domeny na adres serwera.
2. Żeby adres był bez numeru portu, na serwerze uruchom `./install.sh --https-port 443` i otwórz ten port w zaporze.
3. Wgraj certyfikat domeny.
4. W `E-mail i SMS` zmień adres portalu na nowy – z niego powstają linki w wiadomościach.

## Przekierowanie z HTTP

Da się je włączyć tylko po otwarciu portalu po HTTPS. Agenty i API dalej mogą używać HTTP. Gdy HTTPS przestanie działać, wyłącz przekierowanie na serwerze:

`docker exec -u www-data sysmon_app php /var/www/app/cli/tls.php --redirect=off`

Powrót do własnego certyfikatu: to samo polecenie z `--self-signed`.
