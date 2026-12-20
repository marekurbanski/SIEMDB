# Anmeldung, Passwort und mein Konto
<!-- grupa: Administration | opis: Code aus der App oder per SMS, Zurücksetzen des Passworts und Passwortanforderungen. -->

## Zwei Anmeldeschritte

Nach dem Passwort fragt das Portal einen 6-stelligen Code ab. Die Methode ist im Konto festgelegt:

- **App** (z. B. Microsoft Authenticator) – bei der ersten Anmeldung scannen Sie einen QR-Code, danach geben Sie den Code aus der App ein,
- **SMS** – der Code kommt auf das im Konto hinterlegte Telefon und ist 5 Minuten gültig. Einen neuen können Sie nach einer Minute senden.

SMS funktioniert, sobald ein Administrator [SMSAPI](help:alarmy) konfiguriert hat.

## 48 Std. angemeldet bleiben

Wenn Sie dieses Feld auf der Anmeldeseite ankreuzen, fragt dieser Browser 48 Stunden nach der Anmeldung weder nach Passwort noch Code, auch nachdem er geschlossen wurde. Der Zeitraum verlängert sich nicht von selbst. Abmelden, eine Änderung des Passworts oder der Anmeldemethode und das Deaktivieren des Kontos beenden ihn früher. Kreuzen Sie es nicht auf fremden Computern an.

## Mein Konto

Klicken Sie in der oberen Leiste auf Ihren Namen. Dort können Sie:

- das Passwort ändern – andere Browser werden abgemeldet,
- von der App zu SMS wechseln oder umgekehrt,
- die App auf ein neues Telefon umziehen.

Jede Änderung erfordert das aktuelle Passwort.

## Passwort vergessen

Der Link auf der Anmeldeseite sendet eine E-Mail mit einer Adresse zum Festlegen eines neuen Passworts. Sie ist 60 Minuten gültig und funktioniert nur einmal. Der zweite Anmeldeschritt gilt weiterhin.

Der Link ist sichtbar, wenn unter `E-Mail und SMS` der Mailversand und die Portaladresse eingerichtet sind.

## Passwortanforderungen

`Einstellungen → Allgemein → Passwortanforderungen`: Länge, Groß- und Kleinbuchstabe, Ziffer, Sonderzeichen. Sie gelten für neue Konten, Passwortänderungen und das Zurücksetzen. Bestehende Passwörter funktionieren weiter.

## Wenn die Anmeldung nicht möglich ist

- Ein Administrator kann auf der Seite `Benutzer` 2FA zurücksetzen oder die Anmeldemethode ändern.
- Kommt kein Administrator hinein, führen Sie auf dem Server aus: `docker exec sysmon_app php /var/www/app/cli/reset-2fa.php adresse@email`. Bei der nächsten Anmeldung erscheint ein neuer QR-Code.

Konten kann niemand selbst anlegen – das macht ein Administrator.
