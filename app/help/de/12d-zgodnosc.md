# NIS2- und DORA-Compliance
<!-- grupa: Daten und Ansichten | opis: Dienste, Vorfälle mit Meldefristen, Risikoregister, Abhilfepläne und eine Compliance-Prüfung mit Nachweisen. -->

SIEMDB **unterstützt die Erfüllung** der Anforderungen von NIS2 (Richtlinie 2022/2555 und nationales Recht) und DORA (Verordnung 2022/2554). Es führt die Verzeichnisse, macht Vorschläge, überwacht Fristen und sammelt Nachweise. Es sendet nichts an Behörden und ersetzt keine rechtliche Bewertung: Entscheidungen trifft und Meldungen sendet ein Mensch.

## Erste Schritte

1. **Compliance → Compliance-Einstellungen** (Administrator): Wählen Sie, ob die Einrichtung NIS2, DORA oder keinem von beiden unterliegt. Tragen Sie Namen der Einrichtung, Kontaktperson und Meldungsempfänger ein. Wählen Sie die Vorfallbenachrichtigung und das Projekt für Aufgaben aus Abhilfeplänen.
2. **Compliance → Dienste**: Beschreiben Sie Ihre Dienste (z. B. E-Mail, Zahlungssystem) mit Kritikalität, Eigentümer, RTO und RPO. Fügen Sie Geräte, Anwendungen, Lizenzen, Projekte und Firmen hinzu.
3. **Risikoregister** und **Compliance-Prüfung**, siehe unten.

## Dienste

Ein Dienst fasst Elemente des Inventars zu einem Ganzen zusammen. Fällt ein Element aus, ist der Dienst betroffen. Die Kritikalität („kritisch“, „wichtig“, „Standard“) zählt bei der Klassifizierung: DORA stuft einen Vorfall nur dann als schwerwiegend ein, wenn er kritische oder wichtige Dienste betroffen hat. Jede Gerätekarte hat einen Reiter **Dienste**.

## Vorfälle

Vorfälle aus [SIEM](help:siem) entstehen automatisch. **Vorfälle → Vorfall hinzufügen** dient für Ereignisse, die von Personen oder einem Anbieter gemeldet oder außerhalb von SIEM erkannt wurden. Das Feld „Erkannt“ ist wichtig: Ab diesem Zeitpunkt laufen die Fristen.

Die Vorfallkarte hat diese Reiter:

- **Klassifizierung.** Fragen aus Art. 23 Abs. 3 NIS2 oder aus der VO 2024/1772 (DORA). Neben den Fragen stehen Hinweise aus den Systemdaten, aber nichts wird automatisch angekreuzt. Ein Mensch bestätigt das Ergebnis und kann den Vorfall trotz der Kriterien bewusst als erheblich oder nicht erheblich einstufen.
- **Meldungen.** Für einen erheblichen Vorfall: Phasen mit Fristen (NIS2: Frühwarnung 24 h, Meldung 72 h, Abschlussbericht in einem Monat; DORA: Erstmeldung 4 h nach Klassifizierung und spätestens 24 h nach Erkennung, Zwischenbericht 72 h, Abschlussbericht in einem Monat). Jede Phase hat einen kopierfertigen Text. Tragen Sie nach dem Senden Datum und die von der Behörde vergebene Nummer ein.
- **Abhilfeplan**, siehe unten.
- **Ursache und Erkenntnisse.** Sie fließen in den Abschlussbericht ein. Die erste Fassung kann der KI-Assistent schreiben (Vorsatz „KI-Analyse:“, siehe Hilfe zum KI-Assistenten).

Die Status „gemindert“ und „Risiko akzeptiert“ erfordern eine Notiz: was getan wurde oder warum das Risiko akzeptabel ist. Vor einer Meldefrist kommt eine Erinnerung (Benachrichtigung aus den Compliance-Einstellungen, Benachrichtigung der betroffenen Firma und Bearbeiter des Vorfalls). In der oberen Leiste erscheint ein Flaggensymbol.

> Wochenenden und Feiertage: NIS2 nimmt sie nicht aus. DORA erlaubt manchen Unternehmen, eine Frist auf 12 Uhr des nächsten Arbeitstags zu verschieben – das steuert eine Option in den Compliance-Einstellungen.

## Risikoregister

Ein Risiko hat eine Bedrohung, gefährdete Assets, Wahrscheinlichkeit und Auswirkung auf einer Skala von 1–5, einen Eigentümer, eine Entscheidung und ein Überprüfungsdatum. Der Wert ist Wahrscheinlichkeit × Auswirkung: 1–4 niedrig, 5–9 mittel, 10–14 hoch, 15–25 kritisch.

| Entscheidung | Bedeutung |
|---|---|
| Minderung | Abhilfemaßnahmen, danach Restrisikobewertung |
| Akzeptanz | erfordert Begründung und Datum der nächsten Überprüfung |
| Übertragung | Versicherung oder Anbieter |
| Vermeidung | Verzicht auf die Tätigkeit |

Die Seite **Risikomatrix und Vorschläge** zeigt eine 5×5-Matrix (vor und nach Maßnahmen) und Vorschläge aus den Systemdaten: CVE-Schwachstellen, Supportende, riskante Netzwerkeinstellungen, auslaufende Lizenzen, Dienste ohne RTO / RPO oder Eigentümer, Konten ohne 2FA. Einen Vorschlag nehmen Sie ins Register auf oder markieren ihn mit Begründung als „Nicht zutreffend“ – beides bleibt als Nachweis.

## Abhilfeplan

Vorfall, Risiko und Punkt der Compliance-Prüfung haben einen Reiter **Abhilfeplan**. Das System wählt eine Schrittvorlage nach Art des Vorfalls oder Quelle des Risikos und Personen aus den Verknüpfungen: Bearbeiter, Dienstverantwortlicher, Gerätebetreuer, Kontakt beim Anbieter. Ein Feld ohne Person bleibt leer zur Auswahl.

Der Entwurf ist eine Tabelle mit Gantt-Diagramm: Balken verschieben, Daten ändern, Schritte hinzufügen und entfernen. Abhängige Schritte verschieben sich selbst. Ein roter Balken endet nach der Frist für den Abschlussbericht. **Plan annehmen und Aufgaben anlegen** erstellt Aufgaben im gewählten Projekt, mit Abhängigkeiten und Geräten.

Ist der [KI-Assistent](help:ai) eingerichtet, bittet die Schaltfläche **Mit KI vorschlagen** die KI um einen eigenen Plan. Die KI erhält Art des Ereignisses, Beschreibung und Rollen (keine Namen), IP-Adressen werden maskiert. Das Ergebnis erscheint als Vorlage „KI-Vorschlag“ zur Korrektur vor der Annahme.

Ein Administrator ändert die Schritte der Vorlagen unter **Einstellungen → Wörterbücher → Vorlagen für Abhilfepläne**. „Standard wiederherstellen“ kehrt zu den eingebauten Schritten zurück.

## Compliance-Prüfung

**Compliance → Compliance-Prüfung** ist eine Liste von Punkten: NIS2 Art. 20, Art. 21 Abs. 2 Buchst. a–j und Art. 23 oder die DORA-Säulen (Art. 5–16, 17–23, 24–27, 28–30, 45). Bei jedem Punkt:

- **Nachweise aus dem System** – aktuelle Fakten, z. B. offene Risiken, überfällige Überprüfungen, nicht klassifizierte Vorfälle, verspätete Meldungen, Dienste ohne RTO, letzte Sicherung, Schwachstellen, Konten ohne 2FA. Das Symbol zeigt den schlechtesten davon.
- **Bewertung** – erfüllt, teilweise, nicht erfüllt, nicht zutreffend. Die letzten drei erfordern eine Begründung.
- **Dokumente** – Richtlinien und Verfahren aus der Dokumentation.
- **Bewertungsverlauf** – wer wann was bewertet hat.
- **Abhilfeplan** – für eine Lücke, mit der Vorlage „Lücke in der Compliance-Prüfung“.

Die Schaltfläche **Druck / PDF** öffnet eine Druckversion (im Druckdialog des Browsers als PDF speichern), **CSV** lädt eine Tabelle für den Prüfer herunter.

## Dashboard und Monitor

Die Karte „NIS2-/DORA-Compliance – zu erledigen“ auf dem Dashboard und eine Kachel auf dem Monitor zeigen verspätete Meldungen, nahende Fristen, überfällige Risikoüberprüfungen und kritische Risiken ohne Entscheidung. Überfällige Überprüfungen haben auch ein Symbol in der oberen Leiste.
