# Karten und Diagramme
<!-- grupa: Daten und Ansichten | opis: Grafische Ansichten der Infrastruktur – Ebenenkarte, klassische Diagramme und die Karte eines einzelnen Projekts. -->

## Ebenenkarte

`Karten → Ebenenkarte` zeichnet das gesamte Inventar in ein- und ausblendbaren Ebenen: Standorte, Server, VMs, Netzwerkgeräte, Netzwerke, VLANs, Kabel, Projekte, Pfade und – in der Ebene „Entdeckte Hosts“ – noch nicht beschriebene Hosts. Blenden Sie nur die Ebenen ein, die Sie gerade brauchen.

Das Feld **Spalten** teilt die Karte in Rechenzentren oder Netzwerkzonen, das Feld **Netzwerkzone** lässt nur eine Zone übrig. Geräte, die Zonen verbinden, haben eine eigene Spalte.

## Klassische Diagramme

`Karten → Klassische Diagramme` zeigt Diagramme von Standorten, Netzwerken und Infrastruktur mit Verbindungslinien.
Das Feld **Gruppierung** zeichnet Rahmen nach Rechenzentren oder Netzwerkzonen.

| Aktion | Wirkung |
|---|---|
| Hintergrund ziehen | verschiebt das Diagramm |
| Mausrad | vergrößert und verkleinert |
| Element ziehen | ändert seine Position (die Schaltfläche „Layout“ stellt die Anordnung wieder her) |
| Darauf zeigen | hebt die Verbindungen des Elements hervor |
| Klick | Schnellvorschau |
| Doppelklick | vollständige Seite des Elements |

Es gibt auch einen Vollbildmodus (Beenden: `Esc`).

## Projektkarte

Die Schaltfläche „Abhängigkeitskarte des Projekts“ auf der Projektseite (`Projekte → Projekte`) öffnet das Diagramm eines Projekts: Anwendungen, VMs, Hypervisoren, Server, Racks, Rechenzentren, VLANs und Zugriffspfade. So sehen Sie am schnellsten, wovon ein Projekt abhängt.

## Gut zu wissen

- Karten berücksichtigen den [globalen Filter](help:start#filtr-globalny) – die Auswahl einer Firma oder eines Projekts vereinfacht das Diagramm.
- Benutzer mit eingeschränktem Bereich haben keinen Zugriff auf die übergreifenden Karten.
