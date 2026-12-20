# Energieaktionen und Protokoll
<!-- grupa: Administration | opis: Neustarten, Herunterfahren und Einschalten aus dem Portal – mit Bestätigung, Protokoll und Testlauf. -->

## Schaltflächen im Seitenkopf

Die Seiten von Servern, Hypervisoren, VMs und Netzwerkgeräten haben im Kopfbereich Aktionsschaltflächen: Neustart, Herunterfahren und bei VMs auch Einschalten. Nur Benutzer mit der Berechtigung „Energieaktionen“ sehen sie.

- Jede Aktion erfordert eine **Bestätigung durch Eingabe des Namens** des Elements.
- Die Aktion wird über den gespeicherten Scan-Zugang oder Verwaltungszugang (SSH / API) des Elements ausgeführt.

## Testlauf

Standardmäßig laufen Aktionen als **Testlauf**: Das Portal zeigt, was es ausführen würde, und schreibt einen Eintrag ins Protokoll, **sendet aber nichts an die Geräte**. Im Seitenkopf weist die Markierung „Testlauf“ darauf hin.

Die echte Ausführung aktiviert der Administrator des Servers mit dem Eintrag `SYSMON_POWER_ENABLED=1` in der Datei `.env` und dem Befehl `./run.sh`.

> Prüfen Sie vor dem Aktivieren der echten Ausführung einige Testläufe im Protokoll – Sie sehen genau, welcher Befehl an das Gerät gehen würde.

## Aktionsprotokoll

`Aktionsprotokoll` im Menü zeigt jede Aktion: wer, wann, worauf, welcher Befehl, in welchem Modus und mit welchem Ergebnis. Die Einträge bleiben auch nach dem Löschen des Elements erhalten – als Nachweis. Die Aufbewahrungsdauer legen Sie in den [Einstellungen](help:ustawienia) fest.

## Einschränkungen

- Aktionen führt das Portal aus. Geräte, die nur über eine [Sonde](help:sondy) erreichbar sind, unterstützen keine Energieaktionen.
