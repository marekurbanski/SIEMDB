# Energieaktionen und Protokoll
<!-- grupa: Administration | opis: Neustarten, Herunterfahren und Einschalten aus dem Portal – mit Bestätigung und Protokoll. -->

## Schaltflächen im Seitenkopf

Die Seiten von Servern, Hypervisoren, VMs und Netzwerkgeräten haben im Kopfbereich Aktionsschaltflächen: Neustart, Herunterfahren und bei VMs auch Einschalten. Nur Benutzer mit der Berechtigung „Energieaktionen“ sehen sie.

- Jede Aktion erfordert eine **Bestätigung durch Eingabe des Namens** des Elements.
- Die Aktion wird über den gespeicherten Scan-Zugang oder Verwaltungszugang (SSH / API) des Elements ausgeführt.

## Ausführung

Die Aktion wird direkt nach der Bestätigung ausgeführt. Der frühere Testlauf wurde entfernt – wer die Berechtigung hat, startet und fährt wirklich herunter. Ältere Testläufe bleiben im Protokoll als „Testlauf“.

## Aktionsprotokoll

`Aktionsprotokoll` im Menü zeigt jede Aktion: wer, wann, worauf, welcher Befehl, in welchem Modus und mit welchem Ergebnis. Die Einträge bleiben auch nach dem Löschen des Elements erhalten – als Nachweis. Die Aufbewahrungsdauer legen Sie in den [Einstellungen](help:ustawienia) fest.

## Einschränkungen

- Aktionen führt das Portal aus. Geräte, die nur über eine [Sonde](help:sondy) erreichbar sind, unterstützen keine Energieaktionen.
