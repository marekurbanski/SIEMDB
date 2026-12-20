# Sonden: Netzwerke, die das Portal nicht erreicht
<!-- grupa: Scannen | opis: Eine Maschine in einem abgeschotteten Netzwerk, die dort Geräte scannt und die Ergebnisse an das Portal sendet. -->

Eine Sonde löst folgendes Problem: Die Geräte stehen in einem Netzwerk, das der SIEMDB-Server nicht erreicht, aber es gibt dort eine Maschine, die sowohl dieses Netzwerk als auch das Portal sieht. Die Sonde führt **dieselbe Scan-Engine** wie das Portal aus und sendet die Ergebnisse über die API zurück. Sie baut nur ausgehende Verbindungen auf (HTTPS zum Portal) – das Portal muss jenes Netzwerk nicht sehen.

## So funktioniert es

1. Alle 30 Sekunden fragt die Sonde das Portal nach Aufträgen.
2. Sie erhält die Geräte, die an der Reihe sind: mit der Schaltfläche „Aktualisieren“ angefordert oder durch den regelmäßigen Scan (alle 15 Minuten).
3. Sie verbindet sich mit dem Gerät (SSH oder API), erfasst die Daten und sendet sie an das Portal.
4. Das Portal speichert sie wie die Ergebnisse eigener Scans: Inventar, Versionen, Log, Verfügbarkeitsverlauf.

Unterstützt werden alle Gerätetypen und auch der [Umgebungsscan](help:otoczenie): Das Portal nennt die Hosts, die das Gerät sieht, und die Sonde pingt sie vom Gerät aus an und prüft die Ports aus ihrem eigenen Netzwerk.

## Sonde starten

1. `Einstellungen → Agenten → Scan-Agenten → Sonden`: Geben Sie einen Namen ein und wählen Sie **Sonde hinzufügen und Token anzeigen**. Der Token wird nur einmal angezeigt.
2. Kopieren Sie auf die Sondenmaschine (Linux mit Docker) das Projektverzeichnis und tragen Sie in der Datei `docker-compose.probe.yml` die Adresse des Portals (`SYSMON_URL`) und den Token (`SYSMON_PROBE_TOKEN`) ein.
3. Starten Sie:

```
docker compose -f docker-compose.probe.yml up -d --build
```

4. In der Liste der Sonden wechselt der Status auf „verbunden“.
5. Wählen Sie bei Geräten aus jenem Netzwerk im Formular **Gescannt von: Sonde …**.

Ohne Docker genügen PHP mit der Erweiterung curl sowie `ssh` und `sshpass`:

```
SYSMON_URL="https://portal-address" SYSMON_PROBE_TOKEN="smk_..." php app/cli/probe.php
```

Mit dem Zusatz `--once` führt sie einen Durchlauf aus und beendet sich (z. B. für cron). Log der Sonde: `docker logs -f sysmon_probe`.

## Gerätepasswörter

| Variante | So funktioniert sie | Wann |
|---|---|---|
| Passwort im Portal (Standard) | in der Datenbank verschlüsselt, wird der Sonde mit jedem Auftrag gesendet | bequem: Verwaltung an einer Stelle |
| Passwort nur auf der Sonde gespeichert | das Portal speichert es nicht; die Sonde nimmt es aus einer eigenen Datei | wenn Passwörter jenes Netzwerk nicht verlassen dürfen |

Aktivieren Sie für die zweite Variante beim Gerät „Passwort nur auf der Sonde gespeichert“ und legen Sie auf der Sonde die Datei an, die in der Variablen `SYSMON_PROBE_SECRETS` angegeben ist:

```
{
  "LAB-CCR": {"username": "scanner", "password": "..."},
  "10.1.0.5": {"password": "..."}
}
```

Der Schlüssel ist der Name des Geräts oder seine Adresse. Der Eintrag in der Datei hat auch dann Vorrang, wenn das Portal das Passwort kennt.

## Status und Verwaltung

- Die Liste der Sonden zeigt den Status („verbunden“ / „keine Verbindung seit…“), die Maschine, die Version, die letzte Verbindung und die Anzahl der Geräte.
- **Neuer Token** macht den bisherigen ungültig – verwenden Sie das nach dem Umzug einer Sonde oder bei Verdacht auf ein Leck und tragen Sie den neuen Token dann auf der Sondenmaschine ein.
- **Beim Löschen einer Sonde** wird der Token widerrufen und ihre Geräte werden deaktiviert; weisen Sie ihnen eine andere Sonde oder das Scannen vom Portal aus zu.

> Mit dem Token einer Sonde lassen sich die Zugangsdaten ihrer Geräte abrufen, deshalb verwaltet nur ein Administrator Sonden. Eine Sonde hat keinen Zugriff auf Geräte anderer Sonden oder auf das übrige Inventar.

## Einschränkungen

- Energieaktionen (Neustart, Herunterfahren) führt das Portal aus – bei Geräten, die nur über eine Sonde erreichbar sind, funktionieren sie nicht.
- Wenn eine Sonde innerhalb von 20 Minuten kein Ergebnis sendet, kommt das Gerät zurück in die Warteschlange.

## Relay-Agent

Wenn Sie auch eine SSH-/Telnet-Konsole zu Geräten in jenem Netzwerk brauchen oder das Portal die Verbindung selbst aufbauen soll, verwenden Sie einen **Relay-Agenten** (Menü **Einstellungen → Agenten → Relay-Agent**).
Unter „Scan-Agenten“ erscheint er als Sonde „Agent …“, und seine Geräte sind ihm zugewiesen.
