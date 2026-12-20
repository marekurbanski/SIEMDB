# Problembehebung
<!-- grupa: Administration | opis: Die häufigsten Situationen – ein Scan funktioniert nicht, ein Agent oder eine Sonde wird abgelehnt, Daten fehlen. -->

## Ein Scan endet mit einem Fehler

Beginnen Sie mit der Schaltfläche **Log des letzten Scans** beim Gerät unter „Scan-Agenten“ – sie zeigt die vollständige Antwort des Geräts und eine Schlussfolgerung.

| Symptom | Was zu prüfen ist |
|---|---|
| „Keine Verbindung… Connection timed out“ | der Server erreicht die Adresse nicht: Netzwerk, VPN, Firewall. Steht das Gerät in einem abgetrennten Netzwerk – verwenden Sie eine [Sonde](help:sondy) |
| „Connection refused“ | falscher Port, oder der SSH- / API-Dienst ist auf dem Gerät ausgeschaltet |
| „Das Gerät hat die Passwortanmeldung abgelehnt“ | Benutzername und Passwort; ob sich das Konto per SSH mit Passwort anmelden darf; das Log beschreibt das gespeicherte Passwort (Länge, Leerzeichen am Ende), ohne seinen Inhalt |
| MikroTik lehnt die Anmeldung trotz richtigem Passwort ab | ein Konto mit hochgeladenem SSH-Schlüssel schaltet das Passwort ab (`/ip ssh password-authentication`); Adressbeschränkung am Konto; fehlendes Recht `ssh` in der Gruppe |
| „keine gemeinsamen Algorithmen“ | ein sehr altes oder sehr neues Gerät – das Ergebnis der Aushandlung mit dem SSH-Server steht im Log |
| der Scan war erfolgreich, aber ein Teil der Daten ist leer | das Konto darf diesen Teil nicht lesen (z. B. Konfigurationsexport, Prozesse zu Ports ohne root) – das Log vermerkt das |

## Scans laufen nicht automatisch

- Der Kopf der Liste „Remote gescannte Geräte“ zeigt den Zustand des automatischen Scans. Steht dort „funktioniert nicht“ – prüfen Sie den Container `sysmon_scheduler` (`docker logs sysmon_scheduler`).
- Das Gerät muss in der Liste aktiviert sein. Ein Gerät, das nach dem Löschen eines Elements oder einer Sonde getrennt wurde, ist deaktiviert – die Meldung in der Spalte „Status“ nennt den Grund.
- „wird gescannt…“ steht lange bei einem Gerät einer Sonde: Die Sonde hat das Ergebnis nicht gesendet; nach 20 Minuten kehrt der Auftrag in die Warteschlange zurück.

## Ein Agent wird abgelehnt

| Antwort | Lösung |
|---|---|
| 401 `unauthorized` | erstellen Sie unter „Einstellungen → API → Tokens und Protokoll“ einen Token mit dem Scope `ingest` und tragen Sie ihn in `SYS_MON_TOKEN` ein |
| 403 `forbidden` | dem Token fehlt der Scope `ingest` |
| 403 `agent_blocked` | der Agent wurde im Portal gelöscht – „Entsperren“ in der Liste der gesperrten Agenten |
| keine Antwort | der Host erreicht das Portal nicht; der Bericht bleibt in einer Datei und kann manuell hochgeladen werden |
| Windows: Zertifikatsfehler (SSL/TLS-Vertrauensstellung) | das Portal hat ein selbstsigniertes Zertifikat – hängen Sie `-SkipCertificateCheck` an oder installieren Sie das Zertifikat auf dem Host |
| Windows: „running scripts is disabled“ | starten Sie es über `powershell -ExecutionPolicy Bypass -File …` |

## Eine Sonde zeigt „keine Verbindung“

- Prüfen Sie das Log der Sonde (`docker logs sysmon_probe`): Die erste Fehlerzeile sagt, ob das Portal nicht erreichbar ist oder den Token abgelehnt hat.
- Nach „Neuer Token“ im Portal ist der alte ungültig – tragen Sie den neuen auf der Maschine der Sonde ein und starten Sie die Sonde neu.
- Selbstsigniertes Zertifikat des Portals: Setzen Sie auf der Sonde `SYSMON_INSECURE_TLS=1`.

## Versionen oder Software fehlen

- Die Spalten „Firmware“ und „Hardwareversion“ füllt nur ein erfolgreicher Scan des Geräts.
- Eine VM mit grauem Systemnamen ist nur vom Hypervisor bekannt – fügen Sie sie zum Scannen hinzu (SSH) oder führen Sie auf ihr den Agenten aus.
- Ein Programm fehlt in der Softwareliste? Sehen Sie unter „In Paketen suchen“ nach – dort stehen alle Pakete, auch nicht als Programm erkannte.

## Die Spalte CVE

- „wartet auf Datenbank“ verschwindet nicht: Prüfen Sie den Stand des Downloads unter `Versionen und Software → Schwachstellen (CVE)` – die Tabelle der Datenbanken zeigt einen Fehler, wenn NVD nicht erreichbar war. Den Download führt der Scan-Scheduler aus (Container `sysmon_scheduler`), der Internetzugang haben muss.
- „nicht geprüft“: Zeigen Sie auf die Markierung – der Tooltip sagt, was fehlt (eine Version, die Unterstützung des Produkts).
- Eine Schwachstelle wirkt veraltet oder betrifft das Gerät nicht: Kennzeichnen Sie sie im Detailfenster, bei Bedarf „für alle Geräte“ ([Schwachstellen (CVE)](help:podatnosci#rozpatrzenie-podatnosci)).

## Die API liefert einen Fehler

- 401 – kein Header `Authorization: Bearer …`, oder der Token ist widerrufen oder abgelaufen.
- 403 – dem Token fehlt der für die Operation erforderliche Scope (in der Dokumentation steht er bei jeder Operation).
- 422 – ungültige Felder; die Antwort führt jedes in `fields` mit einer Beschreibung auf.
- Jede Anfrage, auch eine abgelehnte, steht im Protokoll auf der Token-Seite.

## Doppelte Elemente

- Zwei Einträge desselben Hosts nach einem Scan und einem Import: Verknüpfen Sie den entdeckten Host mit dem vorhandenen Element ([Entdeckte Hosts](help:otoczenie)) oder löschen Sie den überflüssigen Eintrag.
- Die Synchronisierung über die API legt Duplikate von Geräten an, die aus Scans bekannt sind: Verwenden Sie beim ersten Schreiben `match` ([API](help:api)).
