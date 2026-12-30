# Berichte

<!-- grupa: Daten und Ansichten | opis: Berichte zu Vorfällen und Angriffen, Schwachstellen, System, Aufgaben und KI-Nutzung: Auswahl von Zeitraum, Abschnitten und Filtern, Hinweise, PDF und CSV, gespeicherte Berichte, Versand aus Automatisierung und API. -->

Das Menü **Berichte** fasst Daten des Portals für einen gewählten Zeitraum in einem Dokument zusammen.

| Bericht | Was er zeigt |
|---|---|
| **Vorfallbericht** | Zeitverlauf, wichtige Vorfälle, Gegenmaßnahmen (was den Angriff gestoppt hat und nach wie vielen Sekunden), Lösungen (Ursachen, Erkenntnisse, Aufgaben), Hinweise, offene Vorfälle, angreifende Adressen, angegriffene Geräte |
| **Schwachstellenbericht** | gefährliche und in Angriffen ausgenutzte, was zu aktualisieren ist, Geräte, neue und bearbeitete im Zeitraum, Systeme ohne Support |
| **Systembericht** | Zustand der Geräte, Ausfälle, Alarme, Belegung von Datenträgern und Ressourcen, Scanfehler, schweigende Agenten, Automatisierungen, Portalauslastung |
| **Aufgabenbericht** | überfällig, bald fällig, im Zeitraum erledigt und hinzugefügt, nach Personen und Projekten, Aufgaben aus Vorfällen und Schwachstellen |
| **Bericht zur KI-Nutzung** | Kosten und Token nach Modulen, Aufgaben, Modellen und Personen, teuerste und fehlgeschlagene Anfragen, Prognose für 30 Tage |

## Angriffe der letzten 2–3 Tage

1. Öffnen Sie `Berichte → Vorfallbericht` und wählen Sie in der Liste **Angriffe der letzten Tage**.
2. Klicken Sie auf **2 Tage** oder **3 Tage**.
3. Laden Sie **PDF** oder **CSV** herunter.

Der Bericht lässt Vorfälle ohne Angreiferadresse weg. Wiederholungen desselben Angriffs sind ein Eintrag mit Anzahl, z. B. „(×5)“.

Der Abschnitt **Angriffskarte** zeigt auf einer Weltkarte einen pulsierenden Punkt für jedes Land, aus dem Angriffe kamen; je mehr Vorfälle, desto größer der Punkt, beim Zeigen erscheinen die Zahl der Adressen und Treffer. Unter der Karte steht eine Ländertabelle (sie geht auch in PDF und CSV). Das Land stammt aus dem öffentlichen Register der IP-Adresszuteilungen, das das Portal einmal pro Woche selbst herunterlädt – Angreiferadressen werden dabei nirgendwohin gesendet. Es ist das Land der Registrierung, ein Cloud-Server kann also woanders stehen. Länder mit Angriffen sind eingefärbt, die Staatsgrenzen heller; die Länderumrisse hat das Portal lokal. Im PDF beginnt der Bericht mit einer Titelseite (Titel, Zeitraum, wer ihn wann erstellt hat, Zusammenfassung), die Karte steht unter dem Verlaufsdiagramm.

## Eigener Bericht

**Anpassen** öffnet die Optionen: Titel, Zeitraum (auch eigener Datumsbereich), Detailgrad, Abschnitte und Filter. **Bericht speichern** merkt sich diese Optionen unter einem Namen, nicht den Inhalt: Der Bericht „letzte 3 Tage“ zeigt immer die letzten drei Tage. Ein Bericht kann privat sein oder sichtbar für andere Personen mit Recht auf diesen Berichtstyp. Gespeicherte und fertige Berichte stehen unter `Berichte → Gespeicherte Berichte`.

Der Detailgrad bestimmt die Zahl der Einträge je Abschnitt und die Länge der Beschreibungen: kurz 10, normal 30, vollständig bis 500.

## Hinweise

Der Abschnitt **Hinweise** wird aus den Daten berechnet, ohne KI und ohne Kosten: Adressen, die trotz Sperre zurückkehren, Angriffe ohne Reaktion der Automatisierung, angegriffene Geräte mit gefährlichen Schwachstellen, Aufgaben ohne Person, volle Datenträger.

Die Schaltfläche **KI-Hinweise** sendet den Bericht an die KI, die beschreibt, was am wichtigsten ist und was zu tun ist. Die Anfrage ist kostenpflichtig und zählt im Bericht zur KI-Nutzung. Das Ergebnis bleibt im Bericht, ein PDF mit Hinweisen kostet also nicht noch einmal. IP-Adressen werden wie im KI-Assistenten maskiert.

## Versand aus der Automatisierung

Der Block **Bericht aus dem Menü Berichte** (Kategorie Daten) erstellt einen fertigen oder gespeicherten Bericht. Beispiel für eine tägliche Nachricht: **Zeitplan** → **Bericht aus dem Menü Berichte** (Angriffe der letzten Tage, Zeitraum `24h`) → **E-Mail / SMS** mit dem Text `{{ prev.text }}` und dem Anhang `{{ prev.file }}`.

- **Zeitraum**: `24h`, `3d`, `today`, `yesterday`, `week`, `month`, `prev_month`; leeres Feld = Zeitraum aus dem Bericht.
- **KI-Hinweise**: wie im Bericht, ja oder nein. Antwortet die KI nicht, entsteht der Bericht ohne Hinweise, der Grund steht in `ai_error`.
- Zahlen für Bedingungen stehen in `numbers`, z. B. `{{ prev.numbers.important }}` im Vorfallbericht.

## API

Mit einem Token mit dem Bereich **automation**: `GET /api.php/v1/automation/reports` liefert die Liste und `GET /api.php/v1/automation/reports/attacks?period=3d&format=pdf` einen fertigen Bericht (statt `attacks` ein Schlüssel oder eine Nummer aus der Liste). Parameter: `period`, `title`, `detail`, `ai`, `format` (`pdf`, `csv`, `md`, `none`). Die Datei steht im Feld `file.data` (base64).

## Berechtigungen und Genauigkeit

- Jeder Bericht ist ein eigener Menüpunkt im Berechtigungsprofil, standardmäßig aus. Nötig ist auch das Recht auf die Quelldaten, z. B. auf Vorfälle. Der Systembericht erfordert Zugriff auf das gesamte Inventar.
- Die KI-Nutzung wird seit Version 4.4.0 aufgezeichnet. Ältere Anfragen wurden aus dem Verlauf rekonstruiert, daher haben Automatisierungen vor dieser Version keinen Aufgabennamen.
- Die KI-Kosten werden aus der API-Preisliste berechnet und können leicht von der Rechnung abweichen.
