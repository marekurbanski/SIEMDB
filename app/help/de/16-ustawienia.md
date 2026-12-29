# Einstellungen, Verlauf und Bereinigung
<!-- grupa: Administration | opis: Wie lange der Verlauf aufbewahrt wird, was beim Löschen von Elementen geschieht und wie Sie die Datenbank im Griff behalten. -->

## Aktualisierung

Die Karte oben in den `Einstellungen` zeigt die Version und die verfügbaren Änderungen (automatische Prüfung alle 12 Stunden oder über die Schaltfläche „Nach Updates suchen“). **Aktualisieren** lädt die neue Version aus dem Repository herunter:

- eine Zeit lang erscheint anstelle des Portals die Seite „Aktualisierung läuft“, und Scans warten,
- vor der Änderung wird eine Datenbanksicherung erstellt; Daten, Anhänge und Passwörter bleiben erhalten,
- wenn etwas fehlschlägt, wird die vorherige Version samt Datenbank wiederhergestellt, und der Grund steht in dieser Karte.

Es spielt keine Rolle, wie viele Versionen übersprungen wurden. Dasselbe vom Server aus: `./run.sh update`.

## Aufbewahrung des Verlaufs

`Einstellungen` (nur Administrator):

- **Standardwerte** in Tagen (0 = unbegrenzt) für Auslastungsdiagramme, Verfügbarkeitsverlauf und Aktionsprotokoll.
- **Ausnahmen für Projekte und Tags** – z. B. Projekt „Produktion“ 730 Tage, Tag „Test“ 14 Tage. Eine Ausnahme ersetzt den Standardwert; passen mehrere, gilt der längste Zeitraum.
- **Ausdünnung der Diagramme** – nach einer festgelegten Anzahl von Tagen bleibt ein Messwert pro Stunde erhalten.
- **Anzahl der Scan-Durchläufe** (mit Protokoll), die pro Gerät aufbewahrt werden.
- **Belegung** – Anzahl der Zeilen, Größe, Zuwachs pro Tag; Schaltfläche „Jetzt bereinigen“.

Die Bereinigung startet einmal täglich automatisch.

## Elemente löschen

Beim Löschen eines Elements wird alles gelöscht, was nur zu ihm gehörte – auch bei untergeordneten Elementen, die mit ihm gelöscht werden (Server → Hypervisoren → VMs → Anwendungen; Netzwerkgerät → Schnittstellen und WLAN-Netzwerke):

- Auslastungsdiagramme, Verfügbarkeitsverlauf, erkannte Software und Versionsverlauf,
- Fotos, Verwaltungszugänge, eigene Namen,
- Zuweisungen zu Projekten, Tags, Personen und VLANs.

Gemeinsam genutzte Ressourcen **bleiben erhalten** (VLANs, Netzwerke, Projekte, Tags, Personen, Lizenzen), ebenso die Einträge im Aktionsprotokoll und – als Beschreibung – die Schritte von Zugriffspfaden. Der Scan-Zugang des gelöschten Elements wird **deaktiviert**, damit der nächste Scan es nicht neu anlegt.

### Firma und Projekt

Vor dem Löschen erscheint eine Vorschau: was zusammen mit dem Eintrag verschwindet, was erhalten bleibt und warum. Elemente, die **ausschließlich** zu den gelöschten Projekten gehören, werden mit ihnen gelöscht; ein Element, das auch anderswo zugewiesen ist, bleibt erhalten und verliert nur diese Zuweisung. Bei einem Projekt gibt es die Variante „nur den Eintrag löschen, Elemente behalten“.

## Gerätescan

**Gleichzeitige Scans** – wie viele Geräte aus „Scan-Agenten“ das Portal gleichzeitig scannt (1–500, Standard 4; gleichzeitig starten höchstens so viele, wie die Datenbank zulässt: `max_connections` minus 40, und nur bei freiem Arbeitsspeicher des Servers: mindestens 10 % und 512 MB). Jedes ist ein eigener Prozess mit eigener Datenbankverbindung, etwa 30 MB Speicher. Sonden und Relay-Agenten scannen in ihrem eigenen Rhythmus. In derselben Karte: **Vollständiger Durchlauf alle** (Portal, Standard 15 Min.), Standardwerte für **Relay-Agenten** (Geräte gleichzeitig, vollständiger Scan alle – der Agent holt sie beim Kontakt mit dem Portal; für einen Agenten auf der Seite Relay → Netze änderbar), für die **Durchsuchung zusätzlicher Netze** von Linux und Proxmox (Prozesse gleichzeitig, höchstens alle – jedes Gerät kann eigene Werte haben) und für **Agenten auf Hosts** (Bericht höchstens alle). **Schnellprüfung alle** (Portal und Standard für Relay-Agenten, 0–60 Min., Standard 5, 0 = deaktiviert) – ein leichter Test, ob ein Gerät lebt, getrennt vom vollständigen Scan (siehe [Verfügbarkeit](help:dostepnosc)); in einem großen Netz den vollständigen Durchlauf dann seltener einstellen, z. B. alle paar Stunden.

**Mindestabstand zwischen Scans** – der automatische Scan überspringt ein Gerät, das vor weniger als so vielen Minuten gescannt wurde (0–1440, Standard 10, 0 = ohne Begrenzung). Ein manuelles „Aktualisieren“ scannt immer sofort.

## Umgebungsscan und Tiefenscan

In dieser Karte stellen Sie den [Tiefenscan](help:otoczenie) entdeckter Hosts ein:

| Einstellung | Bedeutung |
|---|---|
| Prozesse gleichzeitig | wie viele Hosts gleichzeitig gescannt werden (1–16, standardmäßig 3) |
| Wiederholen alle (Tage) | wie oft Hosts mit „Tiefenscan: Ja“ erneut gescannt werden (standardmäßig 7; 0 = nur einmal und auf Anforderung) |
| Zeitlimit pro Host | nach so vielen Sekunden wird ein Teilergebnis gespeichert (standardmäßig 180) |
| Zu prüfende SNMP-Communitys | höchstens 5 Namen; leeres Feld = nur SNMP v3 wird erkannt |
| nmap verwenden | Erkennung von Dienstversionen, wenn nmap im Image enthalten ist; ohne nmap arbeiten die integrierten Sonden |
| System erkennen (`-O`) | erfordert Rechte für Raw-Pakete; fehlen sie, wird der Schritt übersprungen |
| Broadcast-Ping | ob der normale Umgebungsscan vor dem Auslesen von ARP die Broadcast-Adresse anpingen soll |

Änderungen gelten ab dem nächsten Scan, ohne Neustart. Die Anzeigen über dem Formular zeigen, bei wie vielen Hosts der Scan aktiviert ist, wie viele warten und ob nmap installiert ist.

> Unter Docker Desktop (macOS, Windows) sieht der Container das Netzwerk über eine Adressübersetzung: Die Erkennung von Dienstversionen funktioniert, der System-Fingerprint (`-O`) beschreibt dann aber das Zwischensystem, nicht den Host. Auf einem Linux-Server entfällt diese Einschränkung, wenn das Portal im Host-Netzwerk läuft: `./install.sh --network host` (Standard bei Neuinstallationen unter Linux).

## Bereinigung nach gelöschten Elementen

In den `Einstellungen` können Sie verwaiste Einträge, die auf nicht mehr vorhandene Elemente verweisen, prüfen (probeweise) und löschen. Dasselbe geschieht einmal täglich automatisch.

## Sicherungen

- `Einstellungen → Export und Leeren` erstellt eine Datei mit der gesamten Datenbank, dem Verschlüsselungsschlüssel und den Anhängen. Das Herunterladen erfordert Ihr Passwort.
- Eingelesen wird die Datei mit `./run.sh import datei.tar.gz`. **Der Import ersetzt die aktuelle Datenbank.**
- Mit den Kästchen **Was in die Datei kommt** lässt sich eine Kopie eines Teils der Daten erstellen: Konten und Einstellungen (mit API-Schlüsseln), Automatisierungen und RCE, Geräte, CVE-Katalog, übriges Inventar. Alles angekreuzt ergibt eine vollständige Kopie. Der Import einer Teilkopie ersetzt nur die Tabellen aus der Datei, lässt den Rest der Datenbank und den Schlüssel unverändert und verschlüsselt die Passwörter aus der Datei auf den Schlüssel des Zielportals um. Beide Portale müssen dieselbe Version haben. Verknüpfungen mit Daten, die nicht in der Datei sind, führen ins Leere oder zu einem anderen Eintrag – zum Umzug des Ganzen die vollständige Kopie verwenden.
- `./run.sh export` erstellt eine umfassendere Sicherung: auch mit der Datei `.env` und den Tunnelschlüsseln der Relay-Agenten.
- Aus einer Sicherung lassen sich alle gespeicherten Passwörter lesen. Bewahren Sie sie sicher auf.
- **Der Schlüssel zur Passwortverschlüsselung** ist die Datei `app/storage/scan_secret.key`. Ohne sie lassen sich die gespeicherten Passwörter nicht lesen.

## Gesamte Datenbank leeren

Auf derselben Seite, nur für Administratoren:

| Modus | Was bleibt |
|---|---|
| Nur Geräte | Scan-Zugänge, RCE, Automatisierungen und Ausnahmen, Projekte, Aufgaben, Dokumente, Netze, VLANs, Vorfälle, Konten und Einstellungen; Geräte, alles über sie Gesammelte und die bei ihnen gespeicherten Passwörter werden entfernt |
| Nur Daten | Benutzer, Profile, Einstellungen, Benachrichtigungen, Zeitpläne, Übersetzungen, API-Tokens, Relay-Agenten |
| Alles | nur Ihr Konto, die Wörterbücher und der CVE-Katalog |

1. Wählen Sie den Modus und geben Sie Ihr Passwort ein.
2. Prüfen Sie auf der zweiten Seite, wie viele Daten verschwinden, kreuzen Sie die Bestätigung an und geben Sie die angezeigte Zeichenfolge ein. Sie haben dafür 5 Minuten.

Das Portal speichert zuerst selbst eine vollständige Sicherung auf dem Server. Ohne erfolgreiche Sicherung löscht es nichts. Laufende Scans und andere Hintergrundarbeiten werden dabei abgebrochen – man muss nicht darauf warten.
