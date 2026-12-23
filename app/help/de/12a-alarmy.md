# Überwachung und Benachrichtigungen
<!-- grupa: Daten und Ansichten | opis: Die Glocke neben einem Wert, die Referenz, E-Mails, SMS und HTTP-Aufrufe sowie Versandzeiten. -->

## Die Glocke neben einem Wert

Auf der Seite eines Servers, Hypervisors, einer Maschine oder eines Netzwerkgeräts haben wichtige Werte eine Glocke. Ein Klick öffnet ein kleines Fenster:

- **Bedingungen** – größer als, kleiner als, ungleich. Sie können mehrere wählen; jede einzelne löst den Alarm aus. Texte (z. B. Version, Seriennummer) haben nur „ungleich“.
- **Referenz** – ein leeres Bedingungsfeld bedeutet Vergleich mit dem Referenzwert.
- **Benachrichtigungen** – welche gesendet werden sollen. Ohne Auswahl ist der Alarm nur im Portal sichtbar.
- **Alarm erst nach mehreren Messungen in Folge** – z. B. 3, damit eine kurze Spitze nachts niemanden weckt.

Ändern kann dies jeder, der das Element bearbeiten darf.

## Die Referenz (Stern)

Der Tab **Überwachung** zeigt alle Werte, die sich überwachen lassen: Status, Auslastung, Sensoren, Komponenten, Schnittstellen, Partitionen, Ports, Versionen und Schwachstellen. Der Stern speichert den aktuellen Wert als Referenz. Jeder weitere Scan wird damit verglichen, eine Abweichung löst einen Alarm aus.

Beispiel: Ein Stern bei „Liste offener Ports“ meldet jeden neu geöffneten und jeden geschlossenen Port.

Klicken Sie nach einer geplanten Änderung erneut auf den Stern – der neue Wert wird zur Referenz.

## Alarme

Die Seite `Alarme` sammelt alle überwachten Werte und den Verlauf. Die Zahl aktiver Alarme steht auch neben der Glocke in der oberen Leiste. Die Werte werden jede Minute geprüft, ändern sich aber erst nach einem neuen Scan.

## Benachrichtigungen

`Einstellungen → Benachrichtigungen → Benachrichtigungen`: an wen, wie und was gesendet wird.

| Versandweg | Was anzugeben ist |
|---|---|
| E-Mail | Empfänger, Betreff, Text |
| SMS | Empfänger mit Telefonnummer, Text |
| HTTP POST | URL, Header, Parameter oder eigenes JSON |
| HTTP GET | URL, Header, Parameter |

In Betreff, Text und Parametern funktionieren Felder wie `[element]`, `[param]`, `[value]`, `[condition]`, `[state]`, `[link]`. Die vollständige Liste steht unter dem Formular.

Die Schaltfläche „Test senden“ sendet die gespeicherte Version mit Beispieldaten. Ein fehlgeschlagener Versand wird wiederholt: insgesamt drei Versuche.

## Zeitpläne

Ein Zeitplan legt fest, **wann gesendet werden darf**. Er besteht aus Cron-Zeilen: `Minute Stunde Tag Monat Wochentag`.

| Zeile | Bedeutung |
|---|---|
| `* 8-15 * * 1-5` | von 8:00 bis 15:59 an Werktagen |
| `* * * * 6,0` | den ganzen Samstag und Sonntag |
| `0 * * * *` | nur zur vollen Stunde |

Zeilen lassen sich aus Tagen und Stunden zusammenstellen: Standardmäßig ist **Ganzer Tag** angehakt, erst nach dem Abhaken werden die Stunden von–bis aktiv. Darunter steht das fertige Cron-Muster, das die Schaltfläche „Hinzufügen“ in die Liste übernimmt; daneben sehen Sie die nächsten 7 Tage. Ein Alarm außerhalb dieser Zeiten geht nicht verloren: Die Benachrichtigung wird gesendet, sobald der Zeitplan es erlaubt und der Alarm noch besteht.

## E-Mail und SMS

`Einstellungen → Benachrichtigungen → E-Mail und SMS` (nur Administrator):

- **SMTP** – Server, Port, Verschlüsselung, Benutzername, Passwort und Absenderadresse.
- **SMSAPI** – ein Token aus dem Panel von smsapi.pl und der Absendername. „nur prüfen“ testet die Verbindung ohne Versand und ohne Kosten.
- **Portaladresse** – daraus werden die Links in Nachrichten gebildet.

Passwort und Token liegen verschlüsselt in der Datenbank und gelangen nicht zurück in den Browser. Dieselbe Konfiguration dient auch für [Anmeldecodes und das Zurücksetzen des Passworts](help:konto).
