# Relay-Agent

<!-- grupa: Agenten | opis: Ein Agent in Docker in einem anderen Netzwerk: SSH-Tunnel zum Portal, Scans, Aufträge und Konsole zu den Geräten dahinter. Zwei Modi: Server und Client. -->

Ein Relay-Agent ist ein Docker-Container, den Sie in einem Netzwerk aufstellen, das das Portal nicht sieht. Er hält einen **dauerhaften SSH-Tunnel** zum Portal und:

- empfängt **Logs** (Syslog) von Geräten in seinem Netz und gibt sie an das Portal weiter,
- **scannt** sein eigenes Netzwerk und dessen Geräte und sendet die Ergebnisse durch diesen Tunnel über die API an das Portal,
- ist ein **Hop**: Eine SSH-/Telnet-Konsole aus dem Portal geht durch den Tunnel zum Agenten und von dort zum Gerät.

Hat der Rechner des Agenten mehrere Netzwerkkarten (z. B. 10.0.0.5 und 192.168.10.5), durchsucht der Agent **jedes IPv4-Netz, in dem er eine Adresse hat** (auch öffentliche) – höchstens 8 Netze, jedes bis /24. Docker- und virtuelle Schnittstellen werden übersprungen. Die Adressen, die der Agent sieht, stehen auf der Seite **Relay** in der Spalte „IP-Adressen“. Geräte in einem Netz, in dem er keine Adresse hat, kann er ebenfalls scannen (Ziel mit „Gescannt von: Relay-Agent“), sofern er eine Route dorthin hat.

**Was der Agent sammelt.** In seinen eigenen Netzwerken dasselbe wie der Umgebungsscan des Portals: Ping, MAC-Adressen aus ARP, DNS-Namen, gängige TCP-Ports mit Bannern sowie das TLS-Zertifikat und die Webseite auf den Ports 443, 8443, 80 und 8080 (daher der Hostname aus dem CN, der Hersteller und die Art, z. B. FortiGate). Geräte, die der Agent per SSH oder API scannt, haben dieselben Daten wie beim Scan vom Portal. Ist bei einem Gerät „Dieses Gerät für den Umgebungsscan verwenden“ angehakt, prüft der Agent auch die Hosts aus dessen ARP- und DHCP-Tabellen: Er pingt sie vom Gerät aus an und prüft ihre Ports selbst. Diese Liste bereitet das Portal bei einem Scan des Geräts vor, der Agent prüft sie beim nächsten – sie erscheinen unter „Entdeckte Hosts“ also einen Zyklus später.

Die Agenten kommunizieren nicht miteinander – jeder ist nur mit dem Portal verbunden.

## Zwei Modi

| Modus | Wer den Tunnel aufbaut | Was in der Firewall zu öffnen ist |
|---|---|---|
| **Server** | das Portal verbindet sich mit dem Agenten | der Port des Agenten (Sie wählen ihn beim Herunterladen, z. B. 443 oder 9443) |
| **Client** | der Agent verbindet sich mit dem Portal | der Tunnelport des Portals (`SYSMON_TUNNEL_PORT` in der `.env` des Portals, standardmäßig 2222) |

Der Tunnelport des Portals ist unabhängig vom Port der Website. Sobald der Tunnel steht, funktionieren beide Modi gleich.
Über den gewählten Port läuft das SSH-Protokoll, auch wenn es 443 ist – eine Firewall, die den Inhalt des Datenverkehrs prüft, kann ihn blockieren.

## Herunterladen und starten

1. **Einstellungen → Agenten → Relay-Agent → Agenten herunterladen**: Name, Modus und Adresse. Im Modus Server können Sie die Adresse des Agenten auch später in der Tabelle eintragen, als `IP:port`.
   Im Modus Client geben Sie die Adresse des Portals so an, **wie sie aus dem Netzwerk des Agenten sichtbar ist**.
2. Optional geben Sie die **Netzwerke an, für die über den Agenten eine Konsole geöffnet werden darf**. Leeres Feld = alle, die der Agent sieht.
3. Entpacken Sie das ZIP auf einer Maschine mit Docker und starten Sie:

```bash
./start.sh     # baut das Image und startet den Agenten (beim ersten Mal einige Minuten)
./stop.sh      # stoppt ihn
```

Unter Windows: `start.bat` und `stop.bat`. Logs: `docker logs -f sysmon-relay-NAME`.

**Ohne ZIP zu kopieren:** Statt „ZIP herunterladen“ klicke auf **Installationslink**. Das Portal zeigt einen Befehl (Variante mit `curl` und mit `wget`) zum Einfügen auf dem Agenten-Host:

```bash
curl -fsSk 'http://PORTAL:8080/relay_get.php?t=…&f=tgz' | tar xz && sh sysmon-relay-NAME/install.sh
```

Der Befehl lädt das Paket ins aktuelle Verzeichnis und startet `install.sh`. Das Skript wechselt selbst zu `sudo`, prüft Docker und Docker Compose und installiert sie, falls sie fehlen (Herstellerskript `get.docker.com`, sonst die Systempakete; Alpine: `apk`), startet den Docker-Dienst und den Agenten. `install.sh` liegt auch im ZIP.

- Der Host muss das Portal erreichen. Steht im Adressfeld `localhost`, gib die IP-Adresse oder den Namen des Portals ein – der Befehl passt sich an.
- Der Link funktioniert **einmal** und gilt **eine Stunde**; danach verschwindet das Paket aus dem Portal. Es enthält die Schlüssel des Agenten – füge den Befehl nicht dort ein, wo andere ihn sehen.
- Das Erzeugen eines Links tauscht (wie der ZIP-Download) die Schlüssel des Agenten mit diesem Namen aus.
- Die Docker-Installation braucht Internet auf dem Host. Sie funktioniert unter Linux; unter Windows und macOS installiere Docker Desktop und nimm das ZIP.

Unter Linux arbeitet der Agent im Netzwerk des Hosts und sieht MAC-Adressen. Docker Desktop (Windows, macOS) stellt kein solches Netzwerk bereit: Gerätescans
und Konsole funktionieren, aber die Erkennung von Nachbarn sieht nur das interne Netzwerk von Docker.

**Haben Sie einen Agenten aus der Zeit vor Version 2.0?** In der Tabelle steht bei ihm der Hinweis „alter Agent – neues Paket herunterladen“. Stoppen Sie ihn (`./stop.sh` in seinem alten
Verzeichnis), laden Sie ein Paket für denselben Namen herunter und starten Sie es in einem neuen Verzeichnis. Zugangsdaten und entdeckte Hosts bleiben im Portal erhalten.

**Eigener Name.** Die Agenten-ID (z. B. `relay-9a1c`) vergibt das Portal, sie lässt sich nicht ändern. Damit klar ist, welcher Agent welcher ist, geben Sie ihm einen eigenen Namen – beim Herunterladen (Feld „Eigener Name (optional)“) oder später auf der Seite **Relay** in der Spalte „Agent“. Der Name erscheint überall, wo Sie den Agenten auswählen oder sehen: „Gescannt von“, „Erkannt durch“, Konsolenroute, Netz des Agenten.

**Netze des Agenten.** Die Schaltfläche „Netzwerke“ beim Agenten öffnet die Liste seiner Adressbereiche. Für jeden können Sie die **Netzwerkzone** (am Netz im Inventar gespeichert – alles in diesem Bereich erhält sie), **Firma**, **Projekt** und **Beschreibung** festlegen. Firma, Projekt und Beschreibung gehen an die Hosts, die der Agent in diesem Netz erkennt (und deren Inventarelemente), sowie an Geräte, die der Agent scannt – direkt nach dem Speichern und bei jedem weiteren Ergebnis des Agenten. Sie werden einmal zugewiesen: Was Sie später von Hand ändern, kommt nicht zurück. Leere Felder ändern nichts.

**Zusätzliche Netzwerke (geroutet).** Von sich aus durchsucht der Agent nur die Netzwerke, in denen er eine Adresse hat. Ein über einen Router erreichbares Netzwerk (der Agent hat dort keine Adresse, aber eine Route dorthin) trägst du in der Ansicht „Netzwerke“ des Agenten im Feld **Zusätzliche Netzwerke (geroutet)** ein – eines pro Zeile, z. B. `10.20.0.0/16` und `192.168.10.0/24`. Erlaubt sind IPv4-Netze (auch intern genutzte öffentliche Adressen) von /16 bis /32, insgesamt bis zu 262.144 Adressen (vier /16-Netze); eine Adresse ohne Maske ist ein einzelner Host. Der Agent erhält die Liste bei der nächsten Erkennung, pingt jede Adresse an (etwa 1000 Anfragen pro Sekunde, ein /16-Netz dauert also etwa eine Minute) und prüft dann die Ports der Hosts, die geantwortet haben. Die Hosts landen wie die aus dem eigenen Netzwerk unter „Erkannte Hosts“, aber **ohne MAC-Adressen** (sie gelangen nicht durch einen Router). Hosts, die nicht auf Ping antworten, findet der Agent nicht. Zusätzliche Netzwerke erscheinen auch in der Tabelle darunter, sodass du ihnen sofort Zone, Firma und Projekt zuweisen kannst. Der Verkehr geht vom Rechner des Agenten aus – eine Firewall auf dem Weg muss Ping und die geprüften Ports durchlassen.

## Aktualisierungen

Das Portal merkt sich, welche Skripte jeder Agent hat, und **sendet neue von selbst**, wenn sie sich ändern. Gelingt das nicht (z. B. weil der Tunnel nicht steht), versucht es das Portal jede Minute erneut.
Der Agent stellt sich um, sobald Scans und Aufträge beendet sind; offene Konsolen laufen weiter. Wenn die neue Version nicht startet oder keine Verbindung
zum Portal bekommt, **kehrt der Agent zur vorherigen zurück**, und die Tabelle zeigt den Grund. Das Portal versucht es nach einer Stunde erneut oder wenn Sie auf **Erneut versuchen** klicken.

- **auto: ein / aus** unter der Version schaltet die Automatik um; ist sie aus, startet die Schaltfläche **Aktualisieren** das Senden.
- „neues Paket herunterladen“ bedeutet, dass sich der Container des Agenten selbst geändert hat. Das kommt selten vor, und nur dann müssen Sie auf seiner Maschine etwas tun.

## Route zum Gerät (Hop)

Die Schaltflächen der Konsole (**Entdeckte Hosts** → Adresse, Registerkarte **Konsole** des Geräts) geben an, welchen Weg die Verbindung nimmt: `SSH 22` direkt
vom Portal, `SSH 22 · Name` über einen Agenten. Das Portal **merkt sich die zuletzt verwendete Route** und zeigt sie als Erste, als dunkle Schaltfläche.

Das Feld **Route** unter den Schaltflächen legt sie dauerhaft fest, z. B. „immer über den Agenten buero“. Das gilt dann für die Konsole und für RCE-Skripte.
Wenn mehrere Routen zu einer Adresse führen und noch keine gewählt wurde, **startet ein RCE-Skript nicht** und nennt den Grund – dieselbe Adresse in zwei
Netzwerken kann ein anderes Gerät sein.

## Dieselbe Adresse in zwei Netzwerken

Jeder Agent hat ein **separates Netzwerk**. `192.168.1.1` hinter Agent A und `192.168.1.1` hinter Agent B sind zwei verschiedene Geräte: getrennt in der Liste der entdeckten
Hosts, im Inventar, in der Konsole und in Skripten. Bei der Adresse steht dann, aus welchem Netzwerk sie stammt.

Das Portal behandelt sie nur dann als ein Gerät, wenn MAC-Adresse oder Seriennummer übereinstimmen.

Befindet sich ein Agent im selben Netzwerk wie das Portal oder ein anderer Agent, stellen Sie das in der Tabelle in der Spalte **Netzwerk** ein: „wie beim Portal“ oder „wie beim Agenten X“.
Ohne diese Einstellung stehen Hosts, deren MAC-Adresse nicht sichtbar ist, doppelt in der Liste. Nach der Änderung führt das Portal Einträge mit gleichen Adressen zusammen;
gehören sie zu verschiedenen Inventarelementen, bleiben sie getrennt.

Den Tiefenscan führt das Portal aus, deshalb funktioniert er nicht für Hosts im Netzwerk eines Agenten. Die Liste der Netzwerke und VLANs ist gemeinsam: Das Netz `192.168.1.0/24`, das
an zwei Stellen verwendet wird, ist dort ein einziger Eintrag.

## Logs der Geräte

Der Agent empfängt Syslog auf Port 514 (UDP und TCP) und gibt es durch den Tunnel an das Portal weiter, dieses an rsyslog. Den Port wählen Sie beim Herunterladen des Pakets; 0 schaltet den Empfang aus. Spätere Änderung: `SYSMON_SYSLOG_PORT` in der `.env` des Agenten, in Docker Desktop auch in `docker-compose.desktop.yml`.

Fertige Befehle stehen im Reiter **Sicherheit** des Geräts. Unter Linux meldet der Agent dem Portal seine Adresse selbst. In Docker Desktop kennt er die Adresse des Computers nicht; tragen Sie sie unter `Einstellungen → SIEM` ein.

- Port 514 kann vom rsyslog dieses Computers belegt sein. Der Agent meldet das in der Tabelle (Spalte **Logs**) und versucht es jede Minute erneut.
- Der Port muss in der Firewall des Agenten-Computers offen sein, aber nur für das Netz der Geräte. Wer dorthin senden kann, kann falsche Logs einschleusen.
- Ohne Tunnel warten Logs auf der Festplatte des Agenten: bis zu 500 000 Einträge, danach verschwinden die ältesten.
- Ein Agent aus einem Paket vor Version 2.1 empfängt Logs unter Linux bereits nach der Aktualisierung der Skripte. In Docker Desktop müssen Sie ein neues Paket herunterladen.

## Wenn der Tunnel abbricht

Der Agent scannt mit der letzten Geräteliste weiter, und die Ergebnisse warten auf seiner Festplatte (bis zu 200 000; danach entfallen die ältesten). Sobald der Tunnel wieder steht,
gehen sie mit dem Zeitpunkt der Erfassung an das Portal, sodass die Diagramme keine Lücke haben. Die Spalte **In Warteschlange** zeigt, wie viele Ergebnisse beim letzten Kontakt warteten.

## Sicherheit

- Anmeldung **nur mit Schlüsseln**, ohne Passwörter. Jedes Paket hat eigene Schlüssel, und beide Seiten kennen den Schlüssel der anderen im Voraus – niemand kann sich dazwischenschalten.
- Beim erneuten Herunterladen eines Pakets werden die Schlüssel ausgetauscht: Der alte funktioniert nicht mehr.
- Der Schlüssel des Agenten öffnet im Portal nur einen Tunnel zu drei API-Adressen: Ergebnisse, Aufträge und die Zugangsdaten **dieses** Agenten. Er gewährt weder eine Shell noch Zugriff auf die Oberfläche des Portals.
- Auf dem Agenten kann das Portal nur: Skripte senden, den Status abfragen und eine Verbindung zu einem Gerät in den erlaubten Netzwerken öffnen.
- Gerätepasswörter für Scans hält der Agent verschlüsselt im Arbeitsspeicher, nicht auf der Festplatte. Ein in der SSH-Konsole eingegebenes Passwort durchläuft den Agenten verschlüsselt.
  Das Portal prüft jedoch nicht, ob sich der SSH-Schlüssel des Geräts selbst geändert hat. **Telnet ist nicht verschlüsselt** – vom Agenten zum Gerät geht das Passwort im Klartext.
- **Trennen** schließt den Tunnel sofort, samt offenen Konsolen. **Löschen** entfernt auch die Schlüssel und Zugangsdaten (entdeckte Hosts bleiben erhalten).
- Konsolenverbindungen stehen in den **Protokollen** (wer, wann, wohin, über welchen Agenten) und im Log des Agenten selbst.

Wer das Portal übernimmt, gelangt auch in die Netzwerke hinter den Agenten. Begrenzen Sie das mit dem Feld der erlaubten Netzwerke und mit einer Firewall zwischen dem Agenten und dem übrigen Netzwerk.

## Einstellungen des Agenten (`.env` im Verzeichnis des Agenten, danach `./start.sh`)

| Variable | Bedeutung |
|---|---|
| `SYSMON_ALLOW_NETS` | Netzwerke für die Konsole, z. B. `192.168.1.0/24,10.0.0.0/8`; leer = alle |
| `SCAN_INTERVAL_SECONDS` | Scan-Intervall in Sekunden bis zum ersten Kontakt mit dem Portal (danach gilt der Wert aus dem Portal) |
| `SYSMON_SCAN_WORKERS` | wie viele Geräte gleichzeitig gescannt werden, bis zum ersten Kontakt mit dem Portal (10; danach Einstellungen oder Relay → Netze) |
| `SYSMON_HEALTH_INTERVAL` | alle wie viele Sekunden die Schnellprüfung (Ping und Port) vor dem ersten Kontakt mit dem Portal läuft (300, 0 = deaktiviert; danach Einstellungen oder Relay → Netze) |
| `SYSMON_PORTAL_HOST`, `SYSMON_PORTAL_PORT` | Adresse und Tunnelport des Portals (Modus Client) |
| `SYSMON_SSH_PORT` | Port des Agenten (Modus Server); bei Docker Desktop auch in `docker-compose.desktop.yml` ändern |

`.env` und das Verzeichnis `config` enthalten Schlüssel – geben Sie sie nicht weiter. `data` enthält die Warteschlange der Ergebnisse.

## Zugangsdaten

Benutzername und Passwort für die Geräte geben Sie unter **Von Agenten entdeckte Hosts** ein. Ein Agent erhält nur seine eigenen Einträge.

Ein Gerät, von dem Sie wissen, dass es hinter dem Agenten steht, können Sie auch direkt unter `Einstellungen → Agenten → Gerät hinzufügen` anlegen: Wählen Sie unter **Gescannt von** den Eintrag **Relay-Agent: Name**. Die Adresse muss eine IP sein und der Typ einer, den der Agent unterstützt (ESXi, Proxmox, Linux, Windows, Cisco, MikroTik, FortiGate; SSH oder API). Das Passwort landet in den Zugangsdaten des Agenten, das Scanergebnis im selben Eintrag der Liste. Das Löschen des Eintrags entfernt auch die Daten vom Agenten.

## Fehlersuche

Die Spalte **Tunnel** nennt den Grund für eine fehlende Verbindung:

- **der Agent ist nicht verbunden** (Client) – prüfen Sie, ob der Container läuft und ob der Tunnelport des Portals aus seinem Netzwerk erreichbar ist.
- **nichts lauscht / keine Antwort** (Server) – prüfen Sie Adresse, Port, Firewall und ob der Container läuft.
- **es antwortet jemand anderes als dieser Agent** – unter dieser Adresse befindet sich eine andere Maschine oder ein älteres Paket. Starten Sie das zuletzt heruntergeladene.
- **der Agent hat den Schlüssel des Portals abgelehnt** – das Portal hat neue Schlüssel (z. B. nach einer Wiederherstellung ohne Kopie des Verzeichnisses `tunnel`). Laden Sie das Paket erneut herunter.
- **der Tunnel-Container läuft nicht** – führen Sie auf dem Portal `./run.sh` aus und sehen Sie in `docker logs sysmon_tunnel` nach.
