# KI-Assistent
<!-- grupa: Daten und Ansichten | opis: Schlussfolgerungen, Bedrohungen und ein Behebungsplan von einer externen KI (Claude) auf Basis der Portaldaten sowie ein Gespräch darüber. -->

## Was er tut

Das Menü **KI-Assistent** (unter Vorfälle) sendet eine Momentaufnahme der Portaldaten an die Claude-API von Anthropic. Standardmäßig liefert **Vorschläge aktualisieren** kurze **vorrangige Empfehlungen**: die 3–7 wichtigsten Punkte, jeweils mit dem, was zu tun ist, der Folge, wenn es nicht getan wird, den Bedrohungen, die es beseitigt, und dem Bedrohungspfad (vom exponierten oder ausgefallenen Element bis zu dem, was getroffen würde).

Mit angekreuztem **Detaillierter Bericht** (neben der Schaltfläche) ist das Ergebnis vollständig – langsamer und teurer – und zeigt:

- **Zusammenfassung** – den Gesamtzustand und die wichtigsten Feststellungen, jeweils als „Fakt aus den Daten“ oder „Vermutung“ gekennzeichnet;
- **Behebungsplan** – Schritte der Reihe nach, mit Abhängigkeiten („nach Schritt 2“), Aufwand und Folgen des Auslassens;
- **CVE-Prioritäten** – Schwachstellen geordnet nach Exposition, Zone, Beziehungen und danach, ob sie aktiv ausgenutzt werden (KEV-Liste), nicht nur nach CVSS-Wert; jeweils mit einer Umgehung, falls der Patch warten muss;
- **Änderungen und Aufgaben** – das Risiko geplanter Arbeiten, z. B. „dies nicht aktualisieren, bevor der Vorfall behoben ist“;
- **Auswirkungsbereich und Angriffspfade** – was bei einem Vorfall ausfällt und wie ein Angreifer zwischen Elementen wechseln könnte;
- **Abhängigkeitsdiagramm** – ein Diagramm der Elemente, die für die aktuellen Bedrohungen wichtig sind;
- **Datenqualität und Rauschen** – Lücken in der Inventarisierung (Hosts ohne Beschreibung, fehlgeschlagene Scans) und wiederkehrende Meldungen, die man stummschalten sollte.

Der Assistent **berät nur** – er ändert nichts im Portal oder auf Geräten. Links in den Ergebnissen führen zu Elementen, Vorfällen, Aufgaben und CVE-Beschreibungen. Prüfen Sie die Schlüsse des Modells, bevor Sie handeln.

## Aktualisieren und Gespräch

Die Schaltfläche **Vorschläge aktualisieren** (oben rechts) sammelt aktuelle Daten und fordert eine neue Analyse an. Sie dauert meist 1–3 Minuten; die Seite aktualisiert sich selbst. Es läuft jeweils eine Analyse. Ältere Analysen wählen Sie in der Liste neben der Schaltfläche.

Unter dem Ergebnis steht **Gespräch über diese Analyse**. Die KI sieht dieselben Daten und ihre eigenen Schlüsse, Sie können also nach Details fragen oder ergänzen, was sie nicht weiß (z. B. „dieser Router steht hinter einer Firewall“). Das Gespräch sieht nur die Person, die es führt. Geben Sie dort keine Passwörter oder Schlüssel ein.

## Was an die API geht

Die Momentaufnahme umfasst: Geräte (Zustand, System, Adressen, Zonen, Auslastung, wer scannt), Schwachstellen mit Alarmen, offene und in den letzten 90 Tagen geschlossene Vorfälle, Alarme, Ausfälle der letzten 30 Tage, riskante Einstellungen von Netzwerkgeräten, Änderungen der letzten 30 Tage, Aufgaben, Projekte mit Kritikalität, übrige Inventarelemente, Beziehungen und Datenlücken. **Nicht gesendet** werden: Passwörter, Schlüssel, Scan-Zugangsdaten und Kontaktdaten von Personen.

**CVE-Entscheidungen**: Schwachstellen, die im Portal als „Betrifft dieses Gerät nicht“, „Anderweitig abgesichert“ oder „Risiko akzeptiert“ markiert sind, gehen als Entscheidung des Teams an die KI. Die KI meldet sie nicht erneut und verlangt keinen Patch – außer die Daten zeigen eine neue Tatsache, die der Entscheidung widerspricht (dann nennt sie diese).

Die Option **IP-Adressen verbergen** ersetzt Adressen durch Platzhalter IP-1, IP-2…; das Portal setzt sie bei der Anzeige zurück. Gerätenamen bleiben.


## Ursachen von Vorfällen

Auf der Vorfallkarte, im Tab **Ursache und Erkenntnisse**, sendet die Schaltfläche **Ursache analysieren (KI)** die Ereigniskette an die API: die Daten des Vorfalls und sein letztes Ereignis, das Inventarelement, SIEM-Logs desselben Hosts oder derselben Quelladresse (von einer halben Stunde vor dem ersten bis 10 Minuten nach dem letzten Ereignis, bis zu 150 Einträge), frühere Vorfälle dieses Elements aus den letzten 90 Tagen mit ihren Erkenntnissen und das zusätzliche Wissen aus den Einstellungen. Die KI füllt drei Felder aus: Grundursache, ergriffene und laufende Maßnahmen sowie Erkenntnisse. Jedes beginnt mit **„KI-Analyse:“**, damit klar ist, dass es ein Entwurf ist, den ein Mensch prüfen muss.

Dieselbe Anfrage erstellt einen **Behebungsplan**: Schritte mit Beschreibung, Dauer, Rolle der Person und Abhängigkeiten („Nach Schritten“ – ein Schritt beginnt erst, wenn die genannten abgeschlossen sind; unabhängige Schritte laufen parallel). Der Plan erscheint im Tab **Behebungsplan** als Entwurf „KI-Vorschlag“. Sie können ihn korrigieren (in der Tabelle oder durch Ziehen der Balken im Diagramm); Aufgaben im Projekt entstehen erst mit **Plan annehmen und Aufgaben anlegen**. Ist bereits ein Plan freigegeben, schlägt die KI keinen weiteren vor.

Die KI schreibt nur in leere Felder und in Felder, die sie selbst ausgefüllt hat. Wenn Sie nach der Prüfung den Vorsatz „KI-Analyse:“ entfernen oder eigenen Text schreiben, gehört das Feld Ihnen und die KI ändert es nicht mehr. Eine neue Analyse aktualisiert nur die KI-Felder.

Die Analyse startet nur per Schaltfläche – sie läuft nie selbstständig im Hintergrund. Die KI-Schaltflächen (**Ursache analysieren (KI)**, **Mit KI vorschlagen**, **Vorschläge aktualisieren**, **Diagramm erstellen** im Automatisierungseditor) funktionieren, wenn in den Einstellungen ein API-Schlüssel hinterlegt ist; ohne Schlüssel sind sie ausgegraut und ein Tooltip meldet, dass kein KI-API-Schlüssel verbunden ist. Jede Analyse ist eine eigene API-Anfrage; die Kosten stehen im Reiter. Das Ausblenden von IP-Adressen wirkt wie bei der Analyse.

## Einstellungen

`Einstellungen → Allgemein → KI-Assistent` (nur Administrator):

| Feld | Bedeutung |
|---|---|
| KI-Anbieter | Claude (Anthropic), ChatGPT (OpenAI) oder DeepSeek; das Portal nutzt jeweils einen, die Schlüssel der anderen bleiben gespeichert |
| Per E-Mail / SMS benachrichtigen | Adressen und Nummern der Personen, die eine Nachricht erhalten, wenn die KI ausfällt: kein Guthaben auf dem API-Konto, abgelehnter Schlüssel oder Anfragelimit; eine Nachricht pro Grund alle 6 Stunden |
| API-Schlüssel | ein Schlüssel aus der Anthropic-Konsole (platform.claude.com → API keys), beginnt mit `sk-ant-`; verschlüsselt in der Datenbank gespeichert, leeres Feld = unverändert |
| Modell | Claude Opus 5.5 (empfohlen), Sonnet 5.5, Haiku 5.5 oder Fable 5.2; daneben der Preis pro Million Tokens |
| Analysetiefe | von niedrig (schnell, günstig) bis maximal (langsam, teuer); empfohlen ist hoch |
| IP-Adressen verbergen | siehe oben |
| Zusätzliches Wissen für die KI | dauerhafte Informationen: kritische Systeme, Wartungsfenster, Ausfallhistorie, was während der Arbeitszeit nicht neu gestartet werden darf |

Die Schaltfläche **Speichern und Verbindung prüfen** prüft den Schlüssel bei der API. Eine Analyse umfasst meist einige Zehntausend Eingabe-Tokens; die Kosten jeder Analyse und Antwort stehen beim Ergebnis. Der Anbieter berechnet sie dem Konto, zu dem der Schlüssel gehört.

**ChatGPT und DeepSeek.** Geben Sie den Schlüssel des Anbieters ein und klicken Sie auf **Speichern und Verbindung prüfen**: Das Portal lädt die Modellliste, aus der Sie ein Modell wählen. Übernehmen Sie die Eingabe- und Ausgabepreise pro Million Token aus der Preisliste des Anbieters, denn daraus berechnet das Portal die Kosten im Bericht zur KI-Nutzung. Der gewählte Anbieter bedient alles: den Assistenten, die Vorfallanalyse, KI-Schritte in der Automatisierung und Hinweise in Berichten. Die Daten gehen an das Unternehmen, dessen Schlüssel Sie verwenden: Anthropic und OpenAI verarbeiten sie in den USA, DeepSeek in China. Die Ergebnisse verschiedener Modelle unterscheiden sich in der Qualität; prüfen Sie daher nach einem Anbieterwechsel die Automatisierungen mit KI-Schritten.

Das Menü **KI-Assistent** muss in den Berechtigungsprofilen manuell aktiviert werden (standardmäßig sieht es nur der Administrator).
