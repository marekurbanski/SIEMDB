# Systemprotokolle

<!-- grupa: Einstellungen | opis: Das Ereignisprotokoll: Anmeldungen, Klicks, Datenänderungen, Scans, Relay, RCE. Filter, Weiterleitung an Syslog und Aufbewahrungsdauer. -->

Das Menü **Einstellungen → Protokolle → Ereignisprotokoll** (nur Administrator) zeigt alle Ereignisse im System:

| Kategorie | Was protokolliert wird |
|---|---|
| Anmeldung | erfolgreiche Anmeldungen, Abmeldungen, Fehlversuche |
| Klicks und Seiten | jede geöffnete Seite |
| Datenänderungen | jede Formularaktion (Speichern, Löschen, Hinzufügen); das Protokoll enthält nur Feldnamen, nie Werte |
| Scans | Beginn und Ende eines Gerätescans, Dauer, Ergebnis |
| Relay-Agenten | abgelehnte Agentenverbindungen (falscher Token, getrennt), angenommene Daten |
| RCE | das Ergebnis jeder Skriptausführung |
| Einstellungen | Änderungen an den Protokolleinstellungen |

## Filter

Kategorie, Stufe (Info / Warnung / Fehler), wer (Benutzer oder Agent), Suche im Inhalt, Datumsbereich.
Details eines Ereignisses klappen Sie mit der Schaltfläche „Daten“ auf. Der Inhalt der Ereignisse ist immer auf Polnisch.

## Wohin die Protokolle gehen

Oben auf der Seite steht, wohin die Protokolle gehen. Ereignisse werden immer lokal in der Datenbank gespeichert.
Ist unter **Einstellungen → Allgemein → Protokolle und Syslog** ein Syslog-Server angegeben (Host, Port, UDP oder TCP), wird jedes Ereignis zusätzlich dorthin
im Syslog-Format gesendet (Programm `sysmon`, Kategorie in Klammern).

## Aufbewahrung

**Einstellungen → Allgemein → Protokolle und Syslog → Lokales Archiv – Tage.** Ältere Einträge werden bei der Bereinigung gelöscht
(einmal täglich oder über die Schaltfläche „Jetzt bereinigen“). 0 bedeutet unbegrenzt. Syslog wird nicht gelöscht – die Aufbewahrung übernimmt der Syslog-Server.
