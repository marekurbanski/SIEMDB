# Verfügbarkeit, Auslastung und Diagramme
<!-- grupa: Daten und Ansichten | opis: Ob ein Element erreichbar und wie stark es ausgelastet war – das Feld „Status“, die Registerkarte „Verfügbarkeit“ und die Auslastungsdiagramme. -->

## Das Feld „Status“ und der Verfügbarkeitsverlauf

Jeder Scan speichert, ob das Element in diesem Moment geantwortet hat:

| Was passiert ist | Wie es gespeichert wird |
|---|---|
| erfolgreicher Scan | erreichbar |
| Zeitüberschreitung oder abgelehnte Verbindung | antwortet nicht |
| Anmeldefehler | antwortet (mit Beschreibung – das Gerät läuft, hat uns nur nicht hineingelassen) |
| VM | nach dem vom Hypervisor gemeldeten Betriebszustand |
| Schnittstelle | nach dem Linkstatus |
| entdeckter Host | per Ping |

- In Listen zeigt das Feld **Status** den aktuellen Zustand und einen Balken der letzten 24 Stunden: grün – erreichbar, rot – antwortet nicht, grau – nicht geprüft, dazu die Verfügbarkeit in Prozent.
- Die Seite des Elements hat die Registerkarte **Verfügbarkeit**: Zeitraum 24 h / 7 Tage / 30 Tage, Zeitachse, Liste der Ausfälle (von–bis, Dauer, Grund).

> Ein fehlgeschlagener Scan des Hypervisors bedeutet nicht, dass seine VMs ausgefallen sind – ihr Verlauf erhält eine graue Lücke „nicht geprüft“.

## Auslastung und Diagramme

- Die Registerkarte **Übersicht** eines Hypervisors, einer VM, eines Servers und eines Netzwerkgeräts zeigt die aktuelle CPU-, RAM- und Festplattenauslastung sowie Diagramme.
- Zeitraum der Diagramme: 24 h, 7 Tage, 30 Tage, ein Jahr.
- VMs auf einem Hypervisor liefern Auslastungsdaten ohne Installation im Gast (Festplatten und IP-Adressen erfordern Gasttools, z. B. VMware Tools).
- Ein ESXi-Hypervisor zeigt außerdem Leistungsaufnahme und Hardwaresensoren.

Messwerte entstehen bei jedem Scan – deshalb ist der automatische Scan alle 15 Minuten so wichtig. Wie lange der Verlauf aufbewahrt wird, legen Sie in den [Einstellungen](help:ustawienia) fest.
