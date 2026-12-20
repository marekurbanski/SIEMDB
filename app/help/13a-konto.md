# Logowanie, hasło i moje konto
<!-- grupa: Administracja | strony: account | opis: Kod z aplikacji albo z SMS, reset hasła i wymagania dla haseł. -->

## Dwa etapy logowania

Po haśle portal prosi o 6-cyfrowy kod. Sposób jest ustawiony na koncie:

- **Aplikacja** (np. Microsoft Authenticator) – przy pierwszym logowaniu skanujesz kod QR, potem przepisujesz kod z aplikacji,
- **SMS** – kod przychodzi na telefon wpisany na koncie, jest ważny 5 minut. Nowy można wysłać po minucie.

SMS działa, gdy administrator skonfigurował [SMSAPI](help:alarmy).

## Zapamiętaj mnie na 48h

Po zaznaczeniu tego pola na stronie logowania ta przeglądarka nie pyta o hasło ani kod przez 48 godzin od zalogowania, także po jej zamknięciu. Okres nie przedłuża się sam. Kończy go wcześniej wylogowanie, zmiana hasła lub sposobu logowania i wyłączenie konta. Nie zaznaczaj go na cudzym komputerze.

## Moje konto

Klik w swoje nazwisko na górnym pasku. Można tam:

- zmienić hasło – inne przeglądarki zostaną wylogowane,
- przejść z aplikacji na SMS albo odwrotnie,
- przenieść aplikację na nowy telefon.

Każda zmiana wymaga obecnego hasła.

## Nie pamiętam hasła

Link na stronie logowania wysyła e-mail z adresem do ustawienia nowego hasła. Działa 60 minut i tylko raz. Drugi etap logowania nadal obowiązuje.

Link jest widoczny, gdy w `E-mail i SMS` ustawiono pocztę i adres portalu.

## Wymagania dla haseł

`Ustawienia → Ogólne → Wymagania dla haseł`: długość, wielka i mała litera, cyfra, znak specjalny. Obowiązują przy nowym koncie, zmianie hasła i resecie. Obecne hasła działają dalej.

## Gdy nie da się zalogować

- Administrator może na stronie `Użytkownicy` zresetować 2FA albo zmienić sposób logowania.
- Gdy nie może wejść żaden administrator, na serwerze: `docker exec sysmon_app php /var/www/app/cli/reset-2fa.php adres@email`. Przy następnym logowaniu pojawi się nowy kod QR.

Kont nie można zakładać samodzielnie – robi to administrator.
