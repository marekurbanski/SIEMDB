# Erste Schritte
<!-- grupa: Erste Schritte | opis: Bildschirmaufbau, Suche, globaler Filter und Elementseite. -->

SIEMDB ist ein Inventar der Infrastruktur: Firmen, Rechenzentren, Hardware, virtuelle Maschinen, Netzwerke, Projekte und Anwendungen – miteinander verknüpft und größtenteils automatisch durch Scans ausgefüllt. Dieses Thema zeigt, wie Sie sich zurechtfinden.

## Bildschirmaufbau

- **Menü links** – Listen von Elementen, thematisch gruppiert (Projekte, Organisation, Standorte, Physische Server, Virtualisierung, Netzwerk, Anwendungen, Karten), sowie die Einstellungen mit ihren Untermenüs (Agenten, Benutzer, Wörterbücher, API).
- **Obere Leiste** – Suche, globaler Filter (Firma, Projekt, Tags), die Schaltflächen `A-` / `A+` zum Ändern der Schriftgröße, die Sprachauswahl mit Flagge, das Symbol `?`, das die Hilfe zur aktuellen Seite öffnet, und die Abmeldung.
- **Dashboard** – Anzahl der Elemente und Verknüpfungen zu den Listen.

## Suche

Das Feld oben (Tastenkürzel `/`) durchsucht alles auf einmal: Namen, IP- und MAC-Adressen, Seriennummern, VLANs, entdeckte Hosts, Zugriffspfade, Scandaten (vSwitches, Datastores, Routen, DHCP-Leases), Aufgaben, Dokumente (auch deren Inhalt und die Namen der Anhänge), SIM-Karten sowie diese Hilfe und die API-Beschreibung.

- Während der Eingabe erscheinen Vorschläge in der Form „Name :: Art“ mit dem Menüpfad.
- `Enter` ohne Auswahl eines Vorschlags öffnet eine Ergebnisseite mit der Stelle im Menü, dem passenden Feld und Links zu den Registerkarten des Elements.
- Die Ergebnisse berücksichtigen Ihre Berechtigungen und den globalen Filter.

## Globaler Filter

Drei Felder in der oberen Leiste schränken **alle** Listen, das Dashboard, die Karten, die entdeckten Hosts und die Suche auf die gewählte Firma, das Projekt oder die Tags ein.

- Innerhalb eines Felds genügt es, wenn einer der gewählten Einträge passt; zwischen den Feldern müssen alle passen.
- Firma und Projekt umfassen auch die Infrastruktur, auf der ihre Elemente laufen (Hypervisor und Server der VM, Netzwerke, VLANs, Rack, Rechenzentrum). Ein Tag umfasst genau die damit versehenen Elemente.
- Über dem Seiteninhalt sehen Sie die Leiste „Ansicht eingeschränkt auf: …“. Ein Klick auf einen Eintrag entfernt ihn, „alles anzeigen“ schaltet den Filter aus.

> Der Filter ist nur eine Ansicht in der aktuellen Sitzung, keine Berechtigung. Die Seite eines Elements außerhalb des Filters lässt sich weiterhin öffnen; Lizenzen, Zugriffspfade, Aktionsprotokoll und Benutzer werden nicht gefiltert.

## Elementseite

Ein Klick auf einen Namen in einer Liste öffnet eine Seite mit Registerkarten. Welche es gibt, hängt von der Art des Elements ab:

| Registerkarte | Inhalt |
|---|---|
| Übersicht | aktuelle Auslastung, Diagramme und die wichtigsten Angaben (Hypervisoren, VMs, Server, Netzwerkgeräte) |
| Daten und Bearbeitung | eigener Name, Tags, Verwaltungszugänge und ein Formular mit allen Feldern |
| Projekte | Projekte, zu denen das Element gehört (es können mehrere sein) |
| Dokumentation | Dokumente, die dem Element, seinem Projekt oder seinem Modell zugeordnet sind |
| Verfügbarkeit | Verlauf „erreichbar / antwortet nicht“ |
| Versionen und Software | System, Firmware, erkannte Programme und Verlauf der Versionsänderungen |
| Personen, Lizenzen | Kontakte; Lizenzen haben eine eigene Registerkarte „Lizenzen“ |
| Fotos | Fotos der Hardware (Server, Geräte, Racks, Rechenzentren) |
| Konten und Zugänge | Benutzerkonten auf dem Element |

- **Eigener Name** (oben auf der Registerkarte „Daten“) – ein von Ihnen vergebener Name. Scans überschreiben ihn nicht, der Name aus dem Scan bleibt als Hinweis erhalten.
- **Schnellvorschau** – das Augensymbol neben jedem Link zu einem Element zeigt dessen wichtigste Daten, ohne dass Sie die Seite verlassen (schließen mit `Esc`).
- **Der Kopf der Seite** zeigt, ob ein Verwaltungszugang gespeichert ist, wer für die Wartung verantwortlich ist, sowie die Schaltflächen für Energieaktionen.

## Womit anfangen

1. Legen Sie eine Firma an und – wenn Sie die Daten unterteilen möchten – Projekte ([Inventar](help:ewidencja)).
2. Fügen Sie die ersten zu scannenden Geräte hinzu: Router, Hypervisor, Server ([Geräte scannen](help:skanowanie)). Den Rest ergänzen die Scans von selbst.
3. Sehen Sie die [entdeckten Hosts](help:otoczenie) durch und machen Sie aus den wichtigen Inventarelemente.
4. Legen Sie die für die Geräte verantwortlichen Personen fest ([Versionen und Software](help:wersje)).
