# Geräte scannen
<!-- grupa: Scannen | opis: Geräte zum Scannen über SSH, WinRM, Telnet, API oder SNMP hinzufügen, Zeitplan, Log und Passwörter. -->

Unter `Scan-Agenten` geben Sie die Geräte an, und das System verbindet sich selbst mit ihnen und füllt das Inventar aus: Hardware, System und Versionen, Schnittstellen, VLANs, Adressen, virtuelle Maschinen, Nachbarn im Netzwerk. Ein Scan liest nur Daten – er ändert nichts an der Konfiguration der Geräte.

## Gerät hinzufügen

Das Formular öffnet sich über das Menü `Einstellungen → Agenten → Gerät hinzufügen` oder über die Schaltfläche über der Liste; Speichern und **Abbrechen** führen zurück zur Liste. Unten auf der Bearbeitungsseite eines Linux-Hosts finden Sie auch die Sicherheitswerkzeuge ([SIEM](help:siem)). Unter der Geräteliste steht die Tabelle **Berichte der Hosts** – Ergebnisse von Scans und Agenten, keine Einstellungen.

**Direkt aus der Elementkarte.** Netzwerkgeräte, physische Server, Hypervisoren und virtuelle Maschinen haben im Reiter **Übersicht** die Karte **Scannen dieses Geräts**: Art und Verbindung wählen, Login und Passwort eingeben – das Element landet hier mit seiner Verwaltungsadresse und ist gleich damit verknüpft. Gibt es den Zugang schon, zeigt die Karte seinen Zustand und die Schaltfläche **Login und Passwort ändern**. Bei Servern und Maschinen gibt es außerdem einen Link zum Agenten, der das Ergebnis ohne Passwort selbst an das Portal sendet.

Das Formular „Gerät zum Scannen hinzufügen“:

1. Wählen Sie das **Gerät** und die **Verbindung** – der Port wird automatisch eingetragen.
2. Geben Sie Adresse, Benutzername und Passwort ein (für die FortiGate-API einen Token).
3. Optional: Name, Notizen und eine Zuweisung zu Firma, Projekt und Tags.
4. **Speichern und scannen** fordert sofort den ersten Scan an, **Speichern** fügt das Gerät nur hinzu.

| Gerät | Verbindung | Was erfasst wird |
|---|---|---|
| Linux | SSH oder Telnet | System und Version, CPU/RAM, Partitionen, Schnittstellen, VLANs, Ports, Dienste, Pakete, lokale Konten, BIOS und Mainboard |
| VMware ESXi | SSH | dasselbe, dazu virtuelle Maschinen, Datastores, vSwitches und Portgruppen mit VLANs, Sensoren, BIOS des Hosts |
| Proxmox VE | API oder SSH | VMs und Container, Speicher, Netzwerke, VLAN-Tags an den Netzwerkkarten der VMs |
| Windows | SSH (OpenSSH + PowerShell) oder WinRM (Port 5985 / 5986) | System, Festplatten, Schnittstellen, Ports mit Prozessen, Dienste, installierte Programme, Konten, Hyper-V |
| Cisco IOS / IOS-XE | SSH, Telnet oder SNMP | Version, Modell, Seriennummer, Bootloader, VLANs, Access-/Trunk-Ports, Adressen, ARP, CDP |
| MikroTik RouterOS | SSH, API (RouterOS 7), Telnet oder SNMP | Version, RouterBOOT, Pakete, Schnittstellen, VLANs, Adressen, Routen, Tunnel, DHCP, ARP, Nachbarn, WLAN, Konfigurations-Dump |
| FortiGate | API (Token), SSH, Telnet oder SNMP | Modell, FortiOS, Schnittstellen, VLANs, Adressen, ARP, WLAN-Netzwerke |
| FortiManager, FortiAnalyzer (Typ „FortiGate“) | SSH | Modell, Seriennummer, Version, Schnittstellen, Routen, CPU, RAM, Festplatte, HA-Modus, Lizenz, verwaltete Geräte, Konfiguration |
| Anderes Netzwerkgerät | SNMP | Name, Beschreibung, Hersteller, Modell, Seriennummer, Firmware, Schnittstellen mit MAC-Adressen und Geschwindigkeit, IP-Adressen, VLANs (802.1Q), ARP, LLDP-Nachbarn |

### WinRM (Windows ohne SSH)

Windows lässt sich über **WinRM** scannen – Remote-PowerShell, die auf Serversystemen standardmäßig aktiviert ist (offener Port 5985). Wählen Sie unter `Scan-Agenten` den Typ **Windows** und die Verbindung **WinRM**; der Port wird automatisch vorgeschlagen.

- **Port 5985** (HTTP) – NTLM-Anmeldung; das Passwort geht nicht über das Netzwerk, und der Inhalt jeder Nachricht ist mit dem Sitzungsschlüssel verschlüsselt. **Port 5986** (HTTPS) – mit TLS verschlüsselt.
- **Konto**: ein Administrator. Ein Domänenkonto geben Sie als `DOMÄNE\login` ein, ein lokales nur mit dem Benutzernamen.
- Der Datenumfang ist derselbe wie über SSH – es läuft dasselbe nur lesende Skript. In Windows muss nichts installiert werden.
- Wenn WinRM deaktiviert ist (typisch für Windows 10/11): Führen Sie in PowerShell als Administrator `Enable-PSRemoting -Force` aus.
- „WinRM hat Benutzernamen oder Passwort abgelehnt“ bei richtigem Passwort und einem anderen lokalen Konto als dem integrierten Administrator bedeutet meist Remote-UAC (`LocalAccountTokenFilterPolicy`) – verwenden Sie ein Domänenkonto oder den integrierten Administrator.
- Kerberos und die Anmeldung mit Zertifikat werden nicht unterstützt; der Server muss Negotiate/NTLM akzeptieren (Standardeinstellung).

### Telnet

Eine **Telnet**-Verbindung funktioniert wie SSH – dieselben Befehle, derselbe Datenumfang – und ist für Geräte gedacht, die kein SSH haben. Benutzername und Passwort geben Sie wie bei SSH ein (bei Cisco wird dasselbe Passwort für `enable` verwendet).

> Telnet verschlüsselt nichts: Benutzername, Passwort und gelesene Daten gehen im Klartext über das Netzwerk. Verwenden Sie es nur in einem vertrauenswürdigen Verwaltungsnetzwerk und nur, wenn das Gerät kein SSH unterstützt.

### SNMP

Eine **SNMP**-Verbindung liest die Standardtabellen des Geräts (Port 161/UDP) und funktioniert deshalb auch mit Hardware, die das System nicht namentlich kennt – wählen Sie dann „Anderes Netzwerkgerät (SNMP)“.

| Version | Was einzugeben ist |
|---|---|
| v1, v2c | *Community* – im Passwortfeld eingeben; der Benutzername bleibt leer |
| v3 ohne Authentifizierung | nur der Benutzername |
| v3 mit Authentifizierung | Benutzer, Passwort und Algorithmus: MD5, SHA oder SHA-224/256/384/512 |
| v3 mit Verschlüsselung | zusätzlich Verschlüsselungspasswort und Algorithmus: DES, AES-128, AES-192, AES-256 (für Cisco die eigenen Varianten AES-192-C / AES-256-C) |

Nicht alles, was über SSH verfügbar ist, lässt sich über SNMP lesen: Es fehlen Konfigurations-Dump, Tunnel, DHCP-Leases und WLAN-Netzwerke. Wenn ein Gerät SSH oder eine API hat, wählen Sie diese – SNMP ist für den Rest.

> Ein Scan ändert nichts, aber das Konto muss sich anmelden und die Konfiguration lesen können. Bei MikroTik reicht ein reines Lesekonto eventuell nicht aus: Das Anpingen der Umgebung erfordert das Recht `test`, der Konfigurations-Dump noch weitergehende Berechtigungen. Unter Linux versucht der Scan nacheinander: root-Konto, sudo ohne Passwort, sudo mit dem Passwort des Scan-Kontos (das Scan-Log nennt, was funktioniert hat). Ohne all das ist ein Teil der Daten (Prozesse zu Ports, Firewall) unvollständig. Was das Konto nicht lesen darf, überspringt der Scan und vermerkt es im Log.

## Dieses Portal als scannendes Gerät

Die Karte **Dieses Portal** auf der Seite der Scan-Agenten. Nach dem Ankreuzen von „Dieses Portal als scannendes Gerät verwenden“ durchsucht das Portal die angegebenen Netze selbst, im gleichen Rhythmus wie der Gerätescan:

1. es pingt jede Adresse an (im eigenen lokalen Netz fragt es per ARP und sieht so auch Hosts, die nicht auf Ping antworten),
2. es liest Namen aus dem DNS,
3. es prüft übliche TCP-Ports – höchstens 40 Hosts pro Durchlauf, jede Adresse höchstens einmal in 12 Stunden.

Es meldet sich nicht an Hosts an und braucht keine Passwörter. Das Ergebnis steht unter [Entdeckte Hosts](help:otoczenie), gefiltert nach „portal SIEMDB“. Ein Host, der nicht mehr antwortet, bleibt mit diesem Vermerk in der Liste.

Geben Sie IPv4-Netze (auch intern genutzte öffentliche Adressen) von /20 bis /32 an, höchstens 16 Netze und 4096 Adressen. Eigene Netze schlägt das Portal vor, wenn es im Host-Netz läuft. Im Docker-Netz (auch unter macOS und Windows) sind MAC-Adressen und Hosts, die nicht auf Ping antworten, nicht sichtbar.

## Scan auf Anforderung und Zeitplan

- **Aktualisieren** bei einem Gerät fordert einen Scan an; er startet innerhalb weniger Sekunden im Hintergrund, und die Spalte „Status“ zeigt „in der Warteschlange“, „wird gescannt…“ und das Ergebnis. Die Seite aktualisiert sich selbst.
- **Der automatische Scan** umfasst alle 15 Minuten alle aktiven Geräte (genau um :00, :15, :30, :45). Sein Status steht im Kopf der Geräteliste. Aus diesen Scans entstehen die Auslastungsdiagramme und der Verfügbarkeitsverlauf.
- **Gleichzeitige Scans** (`Einstellungen → Allgemein → Gerätescan`, Standard 4, höchstens 500): so viele Geräte scannt das Portal gleichzeitig, jedes in einem eigenen Prozess. Bei vielen Geräten dauert ein vollständiger Durchlauf um ein Mehrfaches kürzer. Das Portal senkt die Zahl selbst, wenn die Datenbank nicht so viele Verbindungen annimmt (`max_connections` minus 40).
- **Mindestabstand zwischen Scans** (an derselben Stelle, Standard 10 Minuten, 0 = ohne Begrenzung): ein automatischer Durchlauf überspringt ein Gerät, das vor weniger als so vielen Minuten gescannt wurde, damit es nicht mit zu häufigen Anmeldungen belastet wird. Ein manuelles **Aktualisieren** scannt immer sofort.
- Ein Gerät mit dem Vermerk „Sonde: …“ wird von einer Sonde in seinem Netzwerk gescannt, nicht vom Portal – siehe [Sonden](help:sondy).

## Ergebnis, Log und Diagnose

- Die Spalte **Verknüpfung** führt zum Inventarelement, das der Scan angelegt oder aktualisiert hat.
- Die Schaltfläche **Log** zeigt den letzten Scan Schritt für Schritt.
- Wenn die SSH-Anmeldung fehlschlägt, enthält das Log die vollständige Antwort des Geräts, den Ablauf der Kommunikation mit dem SSH-Server (Version, angebotene Anmeldemethoden) und eine Schlussfolgerung: Host nicht erreichbar, keine gemeinsamen Algorithmen, Passwort abgelehnt oder Passwortanmeldung deaktiviert. Bei abgelehntem Passwort beschreibt das Log das gespeicherte Passwort, ohne den Inhalt zu nennen (Anzahl der Zeichen, Leerzeichen am Ende).

## Zuweisung am Gerät

Die im Formular gewählte Firma, das Projekt und die Tags gehen auf alles über, was der Scan findet: das Gerät selbst, Server und VMs eines Hypervisors, Hosts aus der Umgebung.

- Die Zuweisung erfolgt **einmalig** pro Element – was Sie später manuell entfernen, kommt nicht zurück.
- Wenn Sie die Zuweisung am Gerät ändern, vergibt der nächste Scan sie erneut an alle gefundenen Elemente.

## Passwörter

- Gerätepasswörter sind in der Datenbank mit dem Schlüssel aus der Datei `app/storage/scan_secret.key` verschlüsselt. **Sichern Sie diese Datei** – geht sie verloren, müssen die Passwörter neu eingegeben werden.
- Sonderzeichen im Passwort (`!`, `$`, Leerzeichen) werden nicht verändert.
- Die hier eingegebenen Benutzernamen und Passwörter verwendet nur der Scanner: Sie erscheinen weder unter „Zugänge“ noch auf der Elementseite und lassen sich nirgends anzeigen. Sie können sie nur durch neue ersetzen. Zugänge, die Personen sehen sollen, fügen Sie gesondert unter [Zugänge](help:uprawnienia) hinzu.

## Gerät aus der Liste entfernen

Beim Entfernen eines Eintrags werden der Scanverlauf und der Agentenbericht gelöscht, die Inventarelemente bleiben aber erhalten. Umgekehrt gilt: Beim Löschen eines Elements aus dem Inventar wird sein Scan-Zugang **deaktiviert** (das Passwort bleibt erhalten), damit der nächste Scan das Element nicht neu anlegt.
