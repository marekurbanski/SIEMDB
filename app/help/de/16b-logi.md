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
| WAF (mod_security) | Treffer der OWASP-CRS-Regeln in Anfragen an das Portal: Regelnummer und -beschreibung, Adresse, IP des Absenders |
| Webserver | Warnungen und Fehler von Apache und PHP des Portals |

## Filter

Kategorie, Stufe (Info / Warnung / Fehler), wer (Benutzer oder Agent), Suche im Inhalt, Datumsbereich.
Details eines Ereignisses klappen Sie mit der Schaltfläche „Daten“ auf. Der Inhalt der Ereignisse ist immer auf Polnisch.

## Wohin die Protokolle gehen

Oben auf der Seite steht, wohin die Protokolle gehen. Ereignisse werden immer lokal in der Datenbank gespeichert.
Ist unter **Einstellungen → Allgemein → Protokolle und Syslog** ein Syslog-Server angegeben (Host, Port, UDP oder TCP), wird jedes Ereignis zusätzlich dorthin
im Syslog-Format gesendet (Programm `sysmon`, Kategorie in Klammern).

## Webserver des Portals und mod_security

Das Portal hat ein eingebautes mod_security mit den OWASP-CRS-Regeln. Standardmäßig **erkennt und protokolliert es nur** (es blockiert nichts).
Regeltreffer und Apache/PHP-Warnungen landen in diesem Protokoll (Kategorien „WAF (mod_security)“ und „Webserver“)
und beim Syslog-Server aus den Einstellungen (Programm `sysmon`, Kategorie `waf` oder `web`) und von dort im SIEM. Werte von Formularfeldern
(z. B. Passwörter) werden entfernt – im Protokoll bleiben Regelnummer, Beschreibung, Adresse und IP des Absenders.

- Ein/Aus: **Einstellungen → Allgemein → Protokolle und Syslog → Protokolle des Portal-Webservers**.
- Modus: die Variable `SIEMDB_WAF` in der Datei `.env` – `DetectionOnly` (Standard), `On` (blockiert Angriffe), `Off` (aus); danach `./run.sh start`.
- Der Inhalt von Scanergebnissen der Agenten und der API sowie von RCE- und Behebungsskripten wird nicht geprüft (er enthält naturgemäß Befehle);
  Adresse und Header dieser Anfragen schon.
- Höchstens 300 Einträge pro Minute gehen in dieses Protokoll; der Rest geht nur an Syslog.

## Aufbewahrung

**Einstellungen → Allgemein → Protokolle und Syslog → Lokales Archiv – Tage.** Ältere Einträge werden bei der Bereinigung gelöscht
(einmal täglich oder über die Schaltfläche „Jetzt bereinigen“). 0 bedeutet unbegrenzt. Syslog wird nicht gelöscht – die Aufbewahrung übernimmt der Syslog-Server.
