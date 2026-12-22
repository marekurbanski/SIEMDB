# Agent auf einem Host (Linux, ESXi, Proxmox, Windows)
<!-- grupa: Scannen | opis: Ein auf dem Host selbst gestartetes Skript, das Daten an das Portal sendet – für den Fall, dass das Portal den Host nicht erreicht. -->

Der Agent ist ein Skript, das auf einem Host läuft: `sysmon-agent.sh` für Linux, ESXi und Proxmox, `sysmon-agent.ps1` für Windows. Er erfasst dieselben Daten wie ein Scan über SSH, arbeitet aber umgekehrt: **Der Host selbst sendet** einen Bericht an das Portal. Das ist nützlich, wenn das Portal keinen SSH-Zugang zum Host hat, der Host aber das Portal sieht.

> Wenn sich das Portal über SSH mit dem Host verbinden kann, ist es einfacher, ihn unter [Geräte scannen](help:skanowanie) hinzuzufügen – der Agent wird dann automatisch übertragen und gestartet, ohne Installation.

## Starten (Linux, ESXi, Proxmox)

1. Erstellen Sie unter `Einstellungen → API → Tokens und Protokoll` einen Token mit dem Scope `ingest` (er wird nur einmal angezeigt).
2. Kopieren Sie das Skript auf den Host – Sie können es unter `…/agent.php?download` herunterladen.
3. Starten Sie:

```
SYS_MON_URL="https://portal-address/agent.php" SYS_MON_TOKEN="smk_..." sh sysmon-agent.sh
```

Beim manuellen Start fragt der Agent, ob der Host ein Hypervisor ist und ob er sich in cron eintragen soll. In cron stellt er keine Fragen. Per Cron gestartet fragt der Agent zuerst das Portal, ob er an der Reihe ist (Einstellungen → Gerätescan → Agenten auf Hosts, für einen Host die Spalte „Bericht alle“ in Berichte von Hosts), und überspringt den Lauf, wenn es zu früh ist. Auf einem Host läuft höchstens ein Durchlauf gleichzeitig. Erzwingen: `SYS_MON_FORCE=1`.

## Variablen

| Variable | Bedeutung |
|---|---|
| `SYS_MON_URL` | Adresse von `agent.php` des Portals |
| `SYS_MON_TOKEN` | API-Token mit dem Scope `ingest` |
| `SYS_MON_HOST_ROLE` | `hypervisor` erzwingt die Rolle Hypervisor (der Bericht legt einen Server und einen Hypervisor statt einer VM an) |
| `SYS_MON_HYPERVISOR_TYPE` | `proxmox`, `esxi`, `kvm`, `hyper-v` |
| `SYS_MON_NONINTERACTIVE=1` | keine Fragen (cron) |
| `SYS_MON_CRON_SCHEDULE` | Zeitplan des cron-Eintrags (standardmäßig zweimal täglich) |
| `SYS_MON_OUT_FILE` | wo der XML-Bericht gespeichert wird |
| `SYS_MON_AGENT_ID` | eigene feste Kennung des Hosts |

Ein Beispiel für cron auf Proxmox:

```
SYS_MON_URL="https://portal-address/agent.php" SYS_MON_TOKEN="smk_..." SYS_MON_HOST_ROLE="hypervisor" SYS_MON_HYPERVISOR_TYPE="proxmox" SYS_MON_NONINTERACTIVE=1 sh sysmon-agent.sh
```

## Was er erfasst

System und vollständige Versionsnummer, Kernel, CPU, RAM, Festplatten, Schnittstellen und VLANs, Nachbarn (ARP), offene Ports mit Prozessen, laufende Dienste, die **vollständige Paketliste**, von den Programmen selbst gemeldete Versionen (Apache, PHP, nginx, MySQL/MariaDB, PostgreSQL, Docker…), lokale Konten (ohne Passwörter), BIOS und Mainboard. Auf ESXi zusätzlich virtuelle Maschinen, Datastores und das virtuelle Netzwerk.

Aus der Paketliste entsteht die [Softwareliste mit Versionen](help:wersje). Unter Debian und Ubuntu meldet der Agent außerdem das Quellpaket jedes Pakets und den Codenamen der Version, unter RHEL, CentOS, AlmaLinux und Rocky Linux die Epoche der Version, das Quellpaket und das Modul (AppStream). Daraus werden die [fehlenden Sicherheitsupdates](help:podatnosci) berechnet. Ein vor dem 2. Dezember 2026 heruntergeladener Agent sendet diese Daten nicht – laden Sie ihn erneut herunter.

## Ports und Prozesse

Zu jedem lauschenden Port meldet der Agent den **Prozess**: Name, Benutzer, systemd-Unit, Programmpfad und Befehl. Ein als root laufender Agent (oder ein SSH-Scan mit sudo) sieht alles. Ohne root zeigt das System keine Prozesse anderer Benutzer – dann nimmt der Agent die systemd-Unit des Sockets (z. B. `mongod.service`), ihren Prozess und das Programm aus der Dienstdefinition und wandelt den Socket-Besitzer von einer Nummer (`uid:104`) in einen Kontonamen um. Das ist im Tab „Ports und Dienste“ des Elements zu sehen. Der Windows-Agent meldet den Prozess, den Programmpfad und den Windows-Dienst.

## Paketliste und Änderungen

Der Agent berechnet eine **Prüfsumme** (SHA-256) der Paketliste. Die vollständige Liste sendet er nur, wenn sich die Prüfsumme geändert hat, oder einmal pro Tag; andere Berichte enthalten nur die Prüfsumme mit dem Vermerk „unverändert“. Kennt das Portal diese Prüfsumme nicht (z. B. nach dem Wiederherstellen der Datenbank), antwortet es so, dass der nächste Bericht die ganze Liste sendet. Ein SSH-Scan sendet immer die vollständige Liste.

Das Portal vergleicht die Liste mit der vorherigen. Hinzugefügte, entfernte und geänderte Paketversionen stehen im Tab „Versionen und Software“ (Karte „Installierte Pakete – Änderungen“), und jede Änderung kann einen [Vorfall](help:siem) melden – standardmäßig mit der Stufe „niedrig“. Die erste Liste ist der Ausgangszustand und meldet nichts.

## Windows-Agent

Das PowerShell-Skript laden Sie unter `Einstellungen → Agenten → Scan-Agenten → Windows-Agent` oder unter `…/agent.php?download=windows` herunter. Es läuft in Windows PowerShell 5.1 und neuer.

Einmaliger Start:

```
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://portal-address/agent.php" -Token "smk_..."
```

Installation mit einer Aufgabe in der Aufgabenplanung – in einer **als Administrator** gestarteten PowerShell:

```
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://portal-address/agent.php" -Token "smk_..." -Install
```

| Parameter | Bedeutung |
|---|---|
| `-Url`, `-Token` | Adresse von `agent.php` und Token mit dem Scope `ingest` (oder die Variablen `SYS_MON_URL`, `SYS_MON_TOKEN`) |
| `-Install` | kopiert den Agenten nach `%ProgramData%\SysMon`, speichert Adresse und Token in einer Datei, auf die nur SYSTEM und Administratoren Zugriff haben, und legt die Aufgabe „SysMon Agent“ an, die als SYSTEM läuft |
| `-IntervalHours` | Abstand der Ausführungen in Stunden (standardmäßig 12) |
| `-Uninstall` | entfernt die Aufgabe und die gespeicherte Konfiguration |
| `-NoUpload` | speichert den Bericht nur in einer Datei |
| `-OutFile` | wo der Bericht gespeichert wird (standardmäßig `%ProgramData%\SysMon\sysmon-agent.json`) |
| `-SkipCertificateCheck` | prüft das Zertifikat des Portals nicht – nur für selbstsignierte Zertifikate |

Der Windows-Agent erfasst: System mit Build-Nummer, CPU, RAM, Festplatten, Schnittstellen und VLANs, Routen, Nachbarn, lauschende Ports mit Prozessen, laufende Dienste, installierte Programme mit Versionen, lokale Konten, BIOS und Mainboard, auf einem Hyper-V-Host auch virtuelle Maschinen und Switches.

> Der Windows-Agent **prüft standardmäßig das Zertifikat** des Portals (der Linux-Agent nicht). Ein Portal mit selbstsigniertem Zertifikat erfordert `-SkipCertificateCheck`.

## Host ohne Zugriff auf das Portal

Der Agent speichert den Bericht immer in einer Datei: `/var/tmp/sysmon-agent/sysmon-agent.xml` unter Linux, `%ProgramData%\SysMon\sysmon-agent.json` unter Windows. Sie können die Datei übertragen und unter `Einstellungen → Agenten → Scan-Agenten → Agentendatei importieren` hochladen oder einfügen.

## Erkennung des Hosts und Sperre

- Jeder Agent hat eine **feste Kennung** (System-UUID auf ESXi, `machine-id` mit MAC-Adresse unter Linux, Computer-UUID unter Windows). Daran erkennt das Portal den Host, sodass der nächste Bericht den vorherigen überschreibt, statt ein Duplikat anzulegen – auch wenn viele Hosts denselben Token verwenden.
- In der Liste „Agenten (Berichte…)“ gibt es die Schaltfläche **Löschen**. Ein gelöschter Agent ist **gesperrt**: Seine weiteren Berichte werden abgelehnt, und das Skript gibt auf dem Host aus, was zu tun ist. Dasselbe geschieht nach dem Löschen des Elements, zu dem der Bericht gehörte.
- Die Sperre wird aufgehoben durch „Entsperren“ in der Liste der gesperrten Agenten, durch manuelles „Aktualisieren“ beim Gerät oder durch erneutes Hinzufügen des Geräts.

## Antworten des Portals

| Antwort | Bedeutung |
|---|---|
| `ok: true` | Bericht angenommen |
| 401 `unauthorized` | kein Token, oder der Token ist ungültig, widerrufen oder abgelaufen |
| 403 `forbidden` | dem Token fehlt der Scope `ingest` |
| 403 `agent_blocked` | der Agent wurde im Portal gelöscht |
