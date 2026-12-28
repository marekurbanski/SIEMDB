# RCE – Skripte

<!-- grupa: Skripte | opis: Auf Geräten ausgeführte Skripte: Auswahl von Geräten und Anmeldedaten, Ausführungsverlauf, Sätze von Zugangsdaten. -->

Das Menü **RCE** hat die Unterseiten **Skripte**, **Ausführungsverlauf**, **Skript hinzufügen**, **Variables** und **Zugangsdaten**. Für RCE ist die Berechtigung „Inventar verwalten“ nötig.

## Skripte

Die Skripttabelle hat Suche, Spaltenfilter und Export wie andere Listen. Die Zahl in der Spalte **Ausführungen** führt zum Verlauf dieses Skripts.

Ausführen:

1. Wählen Sie Skripte mit dem Kästchen am Zeilenanfang aus.
2. Wählen Sie in der Karte **Ausgewählte Skripte ausführen** die Geräte: Hypervisoren, VMs, Netzwerkgeräte, physische Server und gefundene Hosts. Mehrere wählen Sie mit Strg / Cmd oder Umschalt; das Feld über der Liste schränkt sie ein (z. B. 192.168.10.). Suche: ein Punkt ist ein normaler Punkt, `*` ist eine beliebige Zeichenfolge, `_` ein Zeichen. Eine vollständige IP-Adresse passt nur als Ganzes (192.168.10.1 findet nicht 192.168.10.15), eine unvollständige passt auf den Anfang der Adresse. Eine geänderte Suche hebt die Auswahl in dieser Liste auf, damit keine Einträge aus der vorherigen Suche hinzukommen.
3. Optional wählen Sie **Anmeldedaten** – einen Satz aus Zugangsdaten.
4. Klicken Sie auf **Prüfen und ausführen**. Der nächste Bildschirm zeigt, wie viele Geräte zu jedem Skript passen und warum der Rest entfällt (Art, Version, kein Weg, Variablen). Der Auftrag kommt erst nach **In Warteschlange stellen** in die Warteschlange.

Denselben Bildschirm öffnen die Schaltfläche **RCE** in Gerätelisten (für ausgewählte Zeilen) und der Reiter **RCE** auf der Gerätekarte.

## Zugangsdaten

Ein Satz besteht aus Name, Login, Passwort und optional Port. Das Passwort ist in der Datenbank verschlüsselt und wird nie angezeigt; beim Bearbeiten behält ein leeres Feld das bisherige.

Ein beim Ausführen gewählter Satz **ersetzt** Login und Passwort, die dem Gerät zugeordnet sind (und den Port, wenn der Satz einen angibt). Der Weg bleibt gleich: Scanziel des Portals (auch über einen Hop) oder Relay-Agent. Ein Gerät ganz ohne Zugangsdaten wird direkt vom Portal aus verbunden. Relay-Agenten nehmen einen Satz ab Version 2.1.7 an – ein älterer Agent wird mit Begründung übersprungen.

## Ausführungsverlauf

Eine Tabelle aller Aufträge: wann, Skript, Element, Weg (mit dem Namen des Zugangsdatensatzes, falls verwendet), Status und Ergebnis. **Ergebnis anzeigen** klappt die Ausgabe des Skripts auf. Die Seite aktualisiert sich selbst, solange etwas wartet oder läuft.

Dasselbe Skript kommt nicht ein zweites Mal in die Warteschlange, solange sein vorheriger Auftrag auf diesem Element wartet oder läuft. Ein Skript, das eine Automatisierung mit anderen Variablen startet (z. B. mit einer anderen zu sperrenden IP-Adresse), ist ein eigener Auftrag und reiht sich daneben ein.
