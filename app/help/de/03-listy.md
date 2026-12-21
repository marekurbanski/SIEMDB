# Listen: Filter, Spalten, Sammeländerungen, Export
<!-- grupa: Erste Schritte | opis: Gemeinsame Werkzeuge aller Listen – Filtern, eigene Spaltenanordnung, Ändern vieler Zeilen auf einmal und Export. -->

Alle Listen im System funktionieren gleich. Über der Tabelle befindet sich eine Werkzeugleiste, unter den Spaltenköpfen die Filterfelder.

## Filtern und Seiten

- Unter jedem Spaltenkopf gibt es ein Filterfeld. Der eingegebene Text schränkt die Liste auf Zeilen ein, die ihn in dieser Spalte enthalten; Filter in mehreren Spalten wirken zusammen.
- Beispiel: Geben Sie in der Liste der Netzwerkgeräte `cisco` bei „Hersteller“ und `15.2` bei „Systemversion“ ein.
- Über und unter der Tabelle stehen Schaltflächen mit Seitennummern und die Angabe „Zeilen a–b von N“.

## Sortieren

- Ein Klick auf einen Spaltenkopf sortiert die Liste aufsteigend, der zweite absteigend, der dritte stellt die ursprüngliche Reihenfolge wieder her. Ein Pfeil im Spaltenkopf zeigt die Richtung.
- IP-Adressen, Zahlen und Datumsangaben werden als Werte verglichen, nicht als Text (10.0.0.9 steht vor 10.0.0.10). Leere Zellen stehen immer am Ende.
- Sortiert wird die gesamte gefilterte Liste, nicht nur die aktuelle Seite.

## Spalten

Mit der Schaltfläche **Spalten** richtet sich jeder Benutzer die Liste selbst ein:

- auswählen, welche Spalten sichtbar sind,
- die Reihenfolge durch Ziehen oder mit den Pfeilen ändern,
- die Anzahl der Zeilen pro Seite wählen.

Die Einstellungen werden in Ihrem Konto gespeichert – für jede Liste getrennt – und stehen nach der Anmeldung auch an einem anderen Computer zur Verfügung. Die Schaltfläche „Standard“ macht die Änderungen rückgängig.

## Auswählen

- Das Kontrollkästchen in einer Zeile wählt die Zeile aus, das im Spaltenkopf alle gefilterten Zeilen.
- Ein Klick mit gedrückter `Shift`-Taste wählt einen Bereich aus.

## Sammeländerung

Nach der Auswahl von Zeilen öffnet die Schaltfläche **Sammeländerung** ein Fenster mit einer Liste von Operationen:

| Operation | Funktion |
|---|---|
| Verantwortliche Person – festlegen / leeren | gibt an, wer für die Wartung der ausgewählten Geräte verantwortlich ist |
| Tags – hinzufügen / entfernen | vergibt oder entfernt die gewählten Tags |
| Projekt – ändern / hinzufügen / entfernen | „ändern“ ersetzt das bisherige Projekt (alle oder ein bestimmtes) |
| Kontaktperson – hinzufügen / entfernen | mit einer Rolle, z. B. Technischer Administrator |
| Feldwert setzen | jedes Formularfeld außer Namen, IP-Adressen, Seriennummern und Passwörtern; ein Feld lässt sich auch leeren |
| Netzwerkzone – festlegen | Geräte, Server, Hypervisoren und VMs: manuelle Zone; Netze: Zone des Netzes, die Elemente mit Adressen in diesem Netz sofort erhalten |
| Scan-Zugang – hinzufügen | Netzwerkgeräte, Server, Hypervisoren und VMs: die Verwaltungsadresse kommt mit einem Benutzernamen und Passwort in „Scan-Agenten“ (SSH, Telnet, SNMP oder API); Scanner und Hop werden automatisch gewählt – siehe [Umgebung](help:otoczenie) |

Jede Zeile wird einzeln geprüft: Die Änderung gilt nur für Elemente, die Sie bearbeiten dürfen, und die Meldung nennt, wie viele geändert und wie viele übersprungen wurden und bei wie vielen keine Änderung nötig war.

## Zusammenführen – derselbe Host

Dieselbe virtuelle Maschine ist manchmal doppelt eingetragen: einmal vom Agenten, einmal aus der Maschinenliste des Hypervisors. Haben die Einträge dieselbe MAC-Adresse, zeigt das Portal das über der Maschinenliste und auf der Seite der Maschine an – klicken Sie auf **Einträge zusammenführen**. Andere Einträge markieren Sie in der Liste und wählen **Sammeländerung → Zusammenführen – derselbe Host**. Sie sehen einen Vergleich: Sie wählen den Eintrag, der bleibt, und danach für jeden Wert (Name, System, Notizen…) und jede Datengruppe (Projekte, Ports, Konten…), aus welchem Eintrag sie stammen. Nötig ist das Recht, beide Einträge zu bearbeiten und zu löschen; rückgängig machen geht nicht.

## Export

Die Schaltfläche **Export** speichert die Liste als Excel (`.xlsx`), CSV (durch Semikolon getrennt, wird auch in deutschem Excel richtig geöffnet) oder PDF.

- Exportiert werden die ausgewählten Zeilen und, wenn nichts ausgewählt ist, alle gefilterten Zeilen.
- Der Aufbau der Datei entspricht Ihrer Spaltenanordnung.

## Besondere Spalten

- **Status** – ob das Element antwortet, mit einem Balken der letzten 24 Stunden ([Verfügbarkeit](help:dostepnosc)).
- **Verwaltung** – ein grünes Zeichen, wenn ein SSH- / API- / Telnet-Zugang gespeichert ist; eine Warnung, wenn die letzte Scan-Verbindung fehlgeschlagen ist.
- **Software** (VMs, Server) – die wichtigsten erkannten Programme mit Versionen.
- **Projekte, Tags** – die Zuweisungen des Elements.
