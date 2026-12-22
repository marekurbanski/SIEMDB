# Benutzer, Berechtigungen, Passwörter
<!-- grupa: Administration | opis: Rechteprofile, Einschränkung des Bereichs auf Projekte und Tags sowie Schutz der Passwörter. -->

## Rechteprofile

Ein Profil ist ein benannter Satz von Rechten. Jedes Konto hat genau ein Profil. Profile legt ein Administrator unter `Einstellungen → Rechteprofile` an.

| Integriertes Profil | Was es darf |
|---|---|
| Administrator | alles, einschließlich Einstellungen, API-Tokens und Profile; kann nicht geändert werden |
| Bearbeiter | Elemente hinzufügen, bearbeiten und löschen |
| Ansicht | nur lesen |

Ein Profil legt drei Dinge fest:

- **Was es darf** – getrennt für jede Elementart: ansehen, hinzufügen, bearbeiten, löschen, Passwörter, Energie. Ein Klick auf die Spaltenüberschrift wählt die ganze Spalte aus.
- **Welche Menüs sichtbar sind** – ein ausgeblendeter Eintrag verschwindet aus dem Menü und lässt sich auch nicht über die Adresszeile öffnen.
- **Globale Rechte** – Scans, Benutzer und Portaltexte verwalten.

Am schnellsten beginnen Sie mit „Ähnliches erstellen“ bei einem vorhandenen Profil. Eine Änderung am Profil gilt sofort für alle Konten, die es haben.

## Zusätzliche Berechtigungen

Auf der Seite `Benutzer` kann ein einzelnes Konto über das Profil hinaus erhalten:

- **Sieht Passwörter** – darf gespeicherte Passwörter mit der Schaltfläche „Anzeigen“ einblenden,
- **Energieaktionen** – Maschinen neu starten, herunterfahren und einschalten,
- **Verwaltet Scans** – Geräte zum Scannen hinzufügen und Scans starten,
- **Verwaltet Benutzer** – außer Administratorkonten und ohne die eigenen Rechte zu ändern,
- **Korrigiert Portaltexte**.

Bei jedem Konto gibt es „Bearbeiten“, „Konto deaktivieren“ und „Löschen“. Das Löschen ist endgültig; ein deaktiviertes Konto lässt sich wieder aktivieren. Das eigene Konto kann man nicht löschen.

## Eingeschränkter Benutzer

Ein als eingeschränkt gekennzeichnetes Konto sieht nur Elemente aus den freigegebenen Projekten und Tags. Jede Freigabe hat eigene Rechte: Ansicht, Bearbeiten, Löschen, Passwörter, Energieaktionen.

- **Ein Projekt** umfasst die zugewiesenen Anwendungen, VMs und Geräte (auch später hinzugefügte), deren Hypervisoren, Server, Netzwerke, VLANs und Geräte auf Pfaden sowie die Aufgaben und Dokumente des Projekts.
- **Ein Tag** umfasst die mit dem Tag versehenen Elemente.

Übergreifende Ansichten (Karten, Zugriffspfade, Ressourcenzugriff, Scan-Agenten, entdeckte Hosts) stehen eingeschränkten Konten nicht zur Verfügung.

> **Berechtigungen klonen**: Wählen Sie die Quellperson und die Personen aus, auf die ihr Bereich kopiert werden soll – schneller, als alles neu einzustellen.

## Passwörter und Zugänge

- Im Seitencode sind Passwörter immer durch Sternchen ersetzt. Die Schaltfläche **Anzeigen** ruft das Passwort mit einer eigenen Anfrage ab und erfordert das Recht auf die Passwörter des jeweiligen Elements.
- Passwörter von Konten, Verwaltungszugängen, gescannten Geräten und WLAN-Netzwerken sowie PIN, PUK und APN-Passwort von SIM-Karten sind in der Datenbank verschlüsselt.
- **Verwaltungszugang** (Registerkarte „Daten“ eines Servers, Hypervisors, Geräts, einer VM): Adresse der Verwaltungsoberfläche (iDRAC, iLO, Web), Protokoll, Benutzername und Passwort – ein Element kann mehrere haben.
- **Konten und Zugänge** (Registerkarte auf der Seite): auf dem Element vorhandene Benutzerkonten. Der Agent importiert lokale Linux- und Windows-Konten ohne Passwörter. Scans von Routern, Switches und Firewalls tragen Administratorkonten ein (MikroTik, FortiGate, FortiManager, FortiAnalyzer, Cisco), mit Rolle, vertrauenswürdigen Adressen und 2FA. Das Passwort lässt sich nicht auslesen, daher zeigt die Passwortspalte „NICHT VERFÜGBAR“. Ein Konto, das der nächste Scan nicht mehr findet, wird deaktiviert, nicht gelöscht.
- `Ressourcenzugriff` im Menü ist eine übergreifende Tabelle: wer wo ein Konto hat. Alle Zugriffe stehen in einer Tabelle mit der Spalte **Art** (Switches, Router, Hypervisoren, Server, VMs, Anwendungen, Projekte). Das Feld **Suchen** durchsucht alle Spalten auf einmal (z. B. findet „marek“ Login, Person und Ressource), die Felder unter den Überschriften filtern eine Spalte, und die Kacheln über der Tabelle zeigen nur eine Art.

## API-Tokens und Konten

Ein API-Token ist kein Benutzerkonto: Er unterliegt weder Bereichseinschränkungen noch dem globalen Filter und sieht das gesamte Inventar (ohne Passwörter). Deshalb erstellt nur ein Administrator Tokens – siehe [API](help:api).
