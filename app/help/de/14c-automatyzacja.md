# Automatisierung

<!-- grupa: Skripte | opis: Eingebauter Ablauf-Editor: Auslöser, Bedingungen, Schleifen, Datenanalyse, KI, RCE-Skripte, E-Mail / SMS, Freigaben, Ausführungsverlauf. -->

Das Menü **Automatisierung** verbindet Schritte zu Abläufen: Etwas passiert (ein neuer Vorfall, ein Alarm, ein Scanergebnis, ein Gerät antwortet nicht mehr, ein RCE-Skript endet, ein API-Aufruf) oder ein geplanter Zeitpunkt kommt, und Pfeile führen durch die nächsten Blöcke. Jeder Block sieht das Ergebnis des vorherigen und aller früheren.

Der Editor ist Teil des Portals (kein eigener Dienst, keine eigene Anmeldung). Zugriff: Administratoren immer, andere Personen, wenn **Automatisierung** in ihrem Rechteprofil angehakt ist (Einstellungen → Rechteprofile).

## Seiten

- **Automatisierungen** – die Liste: ein- / ausschalten, **Starten** (wie manuell), **Kopieren**, **Verlauf**, **Löschen**. Administratoren sehen alle, andere Personen nur ihre eigenen.
- **Ausführungsverlauf** – Ergebnis, Auslöser, Zeit und Anzahl der Schritte; **Details** zeigen die Auslöserdaten und das Ergebnis jedes Schritts, **Im Editor zeigen** den Weg im Diagramm. Markierte Ausführungen lassen sich mit **Markierte erneut ausführen** noch einmal starten (z. B. nach einem KI-Ausfall); **Mit Fehler beendete markieren** wählt alle fehlgeschlagenen. Die neue Ausführung erhält dieselben Auslöserdaten und den aktuellen Ablauf, ihre Schritte werden wirklich ausgeführt.
- **Zur Freigabe** – Schritte, die auf Freigabe warten, und letzte Entscheidungen. Wartet etwas, zeigt die obere Leiste ein Symbol mit einer Zahl.
- **Ausschlüsse** – benannte Gruppen von IP-Adressen, Netzen (CIDR) und Domains, z. B. „Keine IP-Regeln anlegen“ mit eigenen Netzen, VPN und der Portaladresse. Sie werden vom Block **Ausschlüsse** verwendet; Vorfälle und SIEM-Logs ändern die Gruppen nicht. Der Zähler **Treffer** zeigt, wie oft ein Eintrag gegriffen hat, und bei jeder Gruppe steht, welche Automatisierungen sie nutzen. Änderungen nur durch Administratoren.
- **Neue Automatisierung** – ein leerer Editor.

## Editor

- **Blöcke hinzufügen**: Klicken Sie links in der Palette auf einen Block. Der neue Block wird unter den markierten (oder zuletzt hinzugefügten) Block gesetzt und erhält sofort einen Pfeil von ihm. Blöcke lassen sich auch ins Diagramm ziehen.
- **Pfeile** verlaufen von oben nach unten: Ziehen Sie vom Ausgangspunkt (Unterseite eines Blocks; bei mehreren Ausgängen steht die Beschriftung unter dem Punkt) zum Eingangspunkt eines anderen Blocks (oben). Farben: grün – „ja“ / „Freigabe“, rot – „nein“ / „abgelehnt“, violett gestrichelt – „wiederholen“ in einer Schleife. Ein angeklickter Pfeil oder Block wird mit der **Entf**-Taste entfernt (ein Block auch über sein Kreuz).
- **Schritteinstellungen**: Block anklicken – Bereich rechts. Die Schaltfläche **{{ }}** neben einem Feld fügt Daten aus dem Auslöser, früheren Schritten und Variablen ein.
- **Speichern** speichert das Diagramm; **Speichern und testen** speichert und startet den Ablauf sofort mit den Testdaten des Blocks **Manuell** oder **API-Aufruf**; bei einem Auslöser für Vorfall, Alarm, Scanergebnis, Verfügbarkeit oder Ende eines RCE-Skripts mit einem echten Ereignis, das im Feld **Testdaten für den Editor** gewählt ist (standardmäßig dem neuesten), so als wäre es gerade passiert. Der Test läuft echt – KI, Aufgaben, Vorfälle, RCE-Skripte auf Geräten und Nachrichten. Auf Freigabe unter **Zur Freigabe** (oder per Schaltfläche im Schrittbereich) warten nur Blöcke mit aktiviertem **Vor der Ausführung Freigabe verlangen**. Das Ergebnis erscheint im Diagramm: grüner Rahmen – erfolgreicher Schritt, rot – Fehler, gelb – wartet, blass – nicht erreichter Schritt; die Pfeile des genommenen Wegs sind grün, wenn der Schritt dahinter ausgeführt wurde, blau und fließend, wenn er läuft oder wartet, und rot bei einem Fehler. Ein angeklickter Block zeigt oben im Bereich seinen Status: Beginn, Dauer, Ergebnis oder Fehler und beim Warten auf Freigabe deren Text, die Frist (ohne Entscheidung endet der Schritt mit einem Fehler) und die Schaltflächen **Freigeben** / **Ablehnen**. Unter dem Diagramm steht das **Ausführungsprotokoll**: die Schritte der Reihe nach mit Uhrzeit, Status, Dauer und kurzem Ergebnis; ein Klick auf eine Zeile zeigt den Block. Der Editor zeigt sofort die letzte Ausführung und aktualisiert sie, solange sie läuft; eine laufende Ausführung lässt sich mit **Abbrechen** stoppen (der gerade laufende Schritt wird beendet, die nächsten nicht mehr).
- **KI-Agent** (aufklappbarer Bereich über den Schritt-Einstellungen): Beschreiben Sie mit einfachen Worten, was passieren soll, z. B. „neuer Vorfall → PDF-Bericht per E-Mail → Ping 8.8.8.8 auf dem Gerät des Vorfalls“, und klicken Sie auf **Diagramm erstellen**. Der Agent wählt Blöcke, Pfeile und Daten zwischen den Schritten selbst, nimmt nur vorhandene RCE-Skripte, Benachrichtigungen und Projekte und listet unter der Schaltfläche, was zu prüfen ist. Der Entwurf landet im Diagramm – nichts wird gespeichert oder ausgeführt, bevor Sie auf **Speichern** klicken. RCE-Skripte und Nachrichten im Entwurf haben die Freigabe vor der Ausführung aktiviert. Der Agent nutzt den Schlüssel aus **Einstellungen → KI-Assistent** (Kosten meist wenige Cent) und braucht Zugriff auf den KI-Assistenten; IP-Adressen in der Beschreibung werden wie in anderen KI-Schritten maskiert. Bittet die Beschreibung ausdrücklich um eine Automatik ohne Rückfragen (z. B. „nicht nachfragen“), wartet kein Schritt auf Freigabe. Per IP genannte Geräte und per Vorname genannte Personen bekommt der Agent mit ihren IDs; in einer Schleife über eine Liste ersetzt er `{{ trigger.… }}` selbst durch das aktuelle Element `{{ loop.item.… }}`. Die letzte Beschreibung wird bei der Automatisierung gespeichert und erscheint mit Datum wieder im Beschreibungsfeld – Sie können sie anpassen und das Schema neu erstellen.
- Die Liste **Ausführungen** in der Leiste zeigt jede der letzten Ausführungen im Diagramm. Die Lupen-Schaltflächen ändern den Zoom, ⤢ passt das ganze Diagramm ans Fenster an, und die Baum-Schaltfläche ordnet die Blöcke vom Auslöser abwärts an (Zweige nebeneinander). Diagramme aus früheren Versionen (Blöcke in einer Reihe) werden beim Öffnen automatisch so angeordnet – speichern Sie, um das neue Layout zu behalten.

Eine Automatisierung hat einen Auslöser. Nur eine Automatisierung mit Auslöser kann eingeschaltet werden.

## Blöcke

**Auslöser**

- **Manuell** – Schaltfläche **Starten** oder Test im Editor; Feld **Testdaten (JSON)**.
- **Zeitplan** – alle N Minuten, täglich zu einer Uhrzeit, an ausgewählten Wochentagen oder Cron-Ausdruck (Minute Stunde Tag Monat Wochentag, z. B. `0 7 * * 1-5`).
- **Sicherheitsvorfall** – neuer oder geänderter Vorfall, Schweregrad-Schwelle, optional nur wenn ein Text enthalten ist (Name, Host, IP). Erreicht die Stufe eines offenen Vorfalls die Schwelle, startet die Automatisierung für neue Vorfälle auch für ihn (einmal).
- **Alarm von Gerät oder Server** – Alarm ausgelöst oder wieder normal, Elementtyp.
- **Scanergebnis** – ein Gerätescan ist beendet (erfolgreich / mit Fehler).
- **Geräteverfügbarkeit** – Schnellprüfung (Ping / Port): antwortet nicht mehr oder wieder.
- **Ende eines RCE-Skripts** – Skriptergebnis (erfolgreich / mit Fehler), optional nur ein Skript.
- **API-Aufruf** – Start von außen (siehe unten).

**Ablauf**

- **Bedingung** – alle oder irgendeine der Bedingungen (ist gleich, größer, enthält, beginnt mit, Regex-Muster, leer…); Ausgänge **ja** / **nein**.
- **Wegauswahl** – vergleicht einen Wert mit einer Liste von Fällen (einer pro Zeile); jeder Fall hat einen eigenen Ausgang, der letzte ist **Sonstiges**.
- **Ausschlüsse** – sucht IP-Adressen (und Domains, wenn die Gruppe welche hat) im angegebenen Wert, z. B. `{{ steps.8.data.ip }}` oder `{{ loop.item }}`, und prüft sie gegen die gewählte Gruppe. Eine Adresse aus der Gruppe geht zum Ausgang **ausgeschlossen**, sonst **weiter**. Modus **eine beliebige Adresse in der Gruppe ist** oder **alle Adressen in der Gruppe sind**. Die Daten gehen unverändert weiter, ergänzt um `excluded`, `matched` (Adressen aus der Gruppe) und `kept` (Adressen außerhalb der Gruppe). Setzen Sie ihn vor einen Schritt, der eine Adresse sperrt (z. B. RCE mit Firewallregel), damit die Automatisierung nie Ihre eigenen Adressen sperrt.
- **Bedrohungsbewertung (ohne KI)** – entscheidet über die Sperre einer Adresse ohne KI-Aufruf und kostet daher nichts. Zählt Punkte (0–100): Vorfallstufe (niedrig 5, mittel 20, hoch 40, kritisch 55), Regel mit Angriffstechnik gekennzeichnet (+10), Trefferzahl (+5 bis +15), andere Vorfälle von dieser Adresse in 30 Tagen (+10 bis +30), früherer Vorfall hoch oder kritisch (+10), Angriffe auf verschiedene Geräte (+15), als bekanntes Risiko akzeptierte Vorfälle (−30). Die **Empfindlichkeit** legt die Schwellen fest: vertrauend (Sperre ab 85, keine Sperre bis 45), ruhig (70 / 35), ausgewogen (55 / 25), wachsam (40 / 15), panisch (sperrt jede fremde Adresse). Ausgänge: **sperren**, **nicht sperren** und **unsicher** – Ergebnis zwischen den Schwellen; dort den KI-Schritt anschließen, dann bewertet die KI nur die Zweifelsfälle. Eine private, eigene oder ausgeschlossene Adresse oder eine des SIEMDB-Scanners ergibt immer **nicht sperren**. Die Gründe stehen in `{{ prev.reason_text }}`, das Ergebnis in `{{ prev.score }}`.
- **Schleife** – N-mal, für jeden Listeneintrag oder solange eine Bedingung erfüllt ist. Der Ausgang **wiederholen** führt zu den Schritten der Schleife – verbinden Sie den letzten davon mit einem Pfeil zurück mit dem Eingang der Schleife; nach der letzten Wiederholung geht es über den Ausgang **bereit** weiter. In der Schleife: `{{ loop.item }}`, `{{ loop.index }}` (ab 0), `{{ loop.n }}` (ab 1). Grenze: Feld **Höchstens Wiederholungen**, maximal 1000.
- **Pause** – wartet Sekunden, Minuten oder Stunden.
- **Freigabe durch Menschen** – wartet auf eine Entscheidung unter **Zur Freigabe**: Ausgang **Freigabe** oder **abgelehnt** (auch bei Zeitablauf).
- **Ende** – beendet den Lauf als erfolgreich oder als Fehler.

**Daten**

- **SIEMDB-Daten abrufen** – Vorfälle und Vorfalldetails, die **zugehörigen Geräte** eines Vorfalls (jedes mit einem Feld `ref` in der Form `Art:ID`, der Geräteart für RCE und der Markierung `main` für das Hauptgerät), **Aufgaben des Vorfalls und ihr Fortschritt**, eine **Vorfallübersicht** (neu in den letzten Stunden, übernommen – in Bearbeitung oder mit Bearbeiter, alt ungelöst und nicht übernommen, im Zeitraum geschlossen; fertiger Text in `text`), **Aufgabenfortschritt je Vorfall** (erledigt von allen, durchschnittlicher Fortschritt, überfällige Aufgaben, Vorfälle ohne Aufgaben), aktive Alarme, Inventarelemente, Geräte, **Schwachstellen mit Gerät** (jede hat `device_ref` und den Gerätenamen, die Liste `devices` sammelt die Geräte mit ihren CVEs; Filter nach Geräten, z. B. `{{ trigger.entity_type }}:{{ trigger.entity_id }}` oder die Liste aus dem Schritt „zugehörige Geräte“), **SIEM-Logs** (eine Abfrage wie in der SIEM-Suche über die letzten Minuten, Linux-Server, Netzwerk oder beides; eine leere Abfrage liefert nichts) und das Ergebnis eines RCE-Laufs.
- **Daten zerlegen** – JSON, CSV, Zeilen, Texttabelle (z. B. MikroTik-`print`-Ausgabe), Schlüssel: Wert oder regulärer Ausdruck mit benannten Gruppen. Ergebnis: `items` (Liste) und `count`.
- **Datenauszug für die KI** – behält aus großen Datenmengen (SIEM-Logs, Vorfälle, mehrere Schritte zugleich) IP-Adressen mit Häufigkeit (externe getrennt, interne Netze einstellbar), wiederkehrende Meldungen mit Beispiel, Hosts, Programme und den Zeitraum; die häufigste externe Adresse ist `top_ip`. Setzen Sie ihn vor den KI-Schritt. Überschreiten die Daten für die KI trotzdem das Limit (etwa 200.000 Zeichen), bricht der KI-Schritt nicht mehr mit einem Fehler ab: Er kürzt die Daten selbst und fügt einen solchen Auszug hinzu.
- **Liste filtern und sortieren** – behält Einträge, die die Bedingungen erfüllen (Feld des Eintrags: `{{ item.name }}`), sortiert und kürzt.
- **Variablen setzen** – speichert Werte als `{{ vars.name }}`; das Feld **Variable um 1 erhöhen** ergibt einen Zähler.
- **Text aus Vorlage** – setzt Text aus Daten zusammen (`{{ prev.text }}` für die nächsten Schritte).
- **Bericht aus dem Menü Berichte** – fertiger oder gespeicherter Bericht (Vorfälle und Angriffe, Schwachstellen, System, Aufgaben, KI-Nutzung) für einen gewählten Zeitraum: Text, Zahlen und Datei. Details im Abschnitt „Berichte“.
- **Schwachstellenbericht (PDF)** – Zahlen, ein kurzer Text für die Nachricht und eine PDF-Datei mit der vollständigen Liste.
- **Datei erstellen** – PDF, TXT, CSV, JSON oder Markdown aus Text, z. B. als Anhang.

**KI** (Schlüssel aus Einstellungen → KI-Assistent; IP-Adressen in Anweisung und Daten werden wie im Assistenten maskiert)

- **KI: verarbeiten** – Anweisung und Daten aus vorherigen Schritten; Ergebnis als Text, JSON-Daten (Felder für die nächsten Schritte, z. B. `{{ prev.data.level }}`), Code oder Datei.
- **KI: Weg wählen** – ordnet die Daten einer Kategorie zu; jede Kategorie hat einen eigenen Ausgang, der letzte ist **Sonstiges**.
- **KI: Liste filtern** – behält Einträge, die das beschriebene Kriterium erfüllen (z. B. „nur echte Angriffe“).

Schreiben Sie die Anweisung in normalen Worten, z. B. „beurteile, ob das ein Angriff ist, und nenne die zu sperrende Adresse“. Die KI bekommt dazu eine eingebaute Beschreibung von SIEMDB und Regeln zur Bewertung von Angriffen, Ziel und Schritte dieser Automatisierung, was die nächsten Schritte mit der Antwort tun (Bedingungen, Skriptvariablen), und Fakten aus dem Portal zu den IP-Adressen in den Daten: eigene, private, in einer Ausschlussgruppe, bekanntes Gerät, frühere Vorfälle. Auch das Umgebungswissen aus Einstellungen → KI-Assistent wird mitgeschickt. Die KI führt selbst nichts aus – das tun die nächsten Blöcke; fehlt ein nötiger Block, soll sie es schreiben. Text aus Logs ist als Daten markiert, und die KI soll darin vom Angreifer geschriebene Anweisungen ignorieren.

**Aktionen**

- **RCE-Skript auf einem Gerät** – ein Skript auf einem Element (optional mit einem Credentials-Satz), Warten auf das Ergebnis. Das Element kann fest gewählt oder **aus Daten** übernommen werden: die Art „Gerät aus Daten (Art:ID)“ und das Feld **Gerät**, z. B. `{{ loop.item.ref }}` in einer Schleife über die Geräte des Vorfalls, `{{ prev.main.ref }}` oder `{{ item.device_ref }}` aus der Schwachstellenliste. Das Skript ist fest, **passend zur Geräteart** (das erste aus der Liste **Erlaubte Skripte** für MikroTik, Linux, Windows…; dieselbe Automatisierung funktioniert dann auf verschiedenen Geräten) oder wird von einem vorherigen Schritt (z. B. KI) gewählt – ebenfalls nur aus der erlaubten Liste. Variablen der Automatisierung ersetzen `[FLOW:name]` im Skripttext; jede Variable hat eine Regel (IP-Adresse, Netz, Zahl, Wort, Hostname, MAC-Adresse, kurzer Text ohne Shell-Zeichen) – ein Wert, der nicht passt, stoppt das Skript vor dem Start. Ein Skript mit `[FLOW:…]`, das manuell im RCE-Menü gestartet wird, läuft nicht.
- **E-Mail / SMS** – Versand über eine Benachrichtigung aus Einstellungen → Benachrichtigungen (Empfänger und Kanal von dort), eigener Betreff und Text, Anhänge aus früheren Schritten (z. B. `{{ prev.file }}`; nur E-Mail, zusammen bis 8 MB). Die Auswahl **Benachrichtigungen zu neuen Vorfällen (SIEM-Einstellungen)** sendet über alle in SIEM → Einstellungen angekreuzten Benachrichtigungen (z. B. E-Mail mit Anhang und SMS ohne) – ein Block für Vorfallalarme in allen Automatisierungen.
- **Aufgabe im Projekt** – eine Aufgabe oder **eine je Listeneintrag** (z. B. eine Aufgabenliste der KI: `{{ prev.data.tasks }}`; in Titel und Beschreibung ist der Eintrag `{{ item }}`, z. B. `{{ item.title }}`, die Frist z. B. `{{ item.days }}` Tage; höchstens 30 Aufgaben, eine Freigabe für die ganze Liste). Mit dem Feld **Vorfall (ID)** landen die Aufgaben im Behebungsplan des Vorfalls (Vorfallkarte, Fortschrittsberichte) und erhalten seine Geräte. Felder **Start** und **Ende** (z. B. `{{ item.start }}`, `{{ item.end }}`), **Verantwortliche** und **Hängt ab von** (Titel früherer Aufgaben aus derselben Liste, z. B. `{{ item.depends_on }}` – sie werden übergeordnete Aufgaben).
- **Vorfall: hinzufügen / ändern**, **KI-Analyse des Vorfalls**. Beim Ändern eines Vorfalls lassen sich **Ursachen**, **Maßnahmen** und **Erkenntnisse** eintragen (z. B. von der KI).

Von der KI geschriebener Code läuft nie von selbst: Er kommt als Text oder Datei heraus. Ausführen lässt sich nur ein im Portal gespeichertes RCE-Skript.

Jeder Aktionsblock hat das Feld **Bei Fehler**: Automatisierung anhalten oder weitermachen (Ergebnis des Schritts: `error`).

## Daten zwischen Schritten

In mit **{{ }}** markierten Feldern schreiben Sie Ausdrücke:

- `{{ trigger.title }}` – Auslöserdaten, `{{ prev.output }}` – Ergebnis des vorherigen Schritts, `{{ steps.3.items }}` – Ergebnis von Schritt #3 (die Nummer steht am Block), `{{ vars.n }}` – Variablen, `{{ now }}`, `{{ today }}`.
- Filter nach einem Strich: `{{ prev.items | count }}`, `{{ prev.items | pluck:host | join:", " }}`, `{{ trigger.source_ip | default:"-" }}`, `{{ prev.output | slice:0:2000 }}`, `{{ trigger.time | date:"Y-m-d H:i" }}`. Verfügbar: json, text, upper, lower, trim, count, first, last, keys, lines, join, default, number, round, replace, date, slice, pluck. Ein Argument mit Doppelpunkt oder Strich in Anführungszeichen setzen.
- Ein Feld mit nur einem Ausdruck gibt den Wert unverändert weiter, ohne ihn in Text umzuwandeln (z. B. eine Liste für eine Schleife oder eine Datei für einen Anhang).

## Freigabe vor einem Schritt

Blöcke, die etwas ändern oder senden, haben die Option **Vor der Ausführung Freigabe verlangen**. Ein solcher Schritt wartet (bis zur eingestellten Minutenzahl) auf eine Entscheidung unter **Zur Freigabe**. **Freigeben** führt die Aktion sofort aus und die Automatisierung geht weiter; **Ablehnen** oder Zeitablauf beendet den Schritt mit einer Absage (mit **Bei Fehler: weitermachen** – Ergebnis `error`). Ohne diese Option laufen Schritte sofort.

## Rechte

Eine Automatisierung läuft mit den Rechten der Person, der sie gehört: Eine normale Person kann darin nichts tun, was sie im Portal nicht darf (z. B. braucht RCE das Recht „Inventarverwaltung“). Automatisierungen der Administratoren und per Befehl angelegte laufen als Administrator.

## Aufruf von außen (API)

Eine Automatisierung mit dem Auslöser **API-Aufruf** startet über `POST /api.php/v1/automation/flows/{id}/run` mit einem API-Token mit dem Bereich **automation** (API und Tokens). Der JSON-Inhalt landet in `{{ trigger }}`. `GET /api.php/v1/automation/flows` liefert die Liste, `GET /api.php/v1/automation/runs/{id}` den Zustand eines Laufs. `GET /api.php/v1/automation/reports` und `/reports/{Schlüssel oder ID}` liefern Berichte aus dem Menü Berichte.

## Beispiel-Automatisierungen

Ein Befehl im Portal-Container legt fertige Beispiele im Administratorenkonto an:

- **Einbruch → Verbindungstabelle am Router → E-Mail**: Ein neuer Vorfall (ab hohem Schweregrad) startet auf einem MikroTik-Router das RCE-Skript „Tablica połączeń (MikroTik)“ (nur lesend) und sendet eine E-Mail mit Vorfallbeschreibung und Skriptergebnis;
- **täglicher Schwachstellenbericht (PDF) → E-Mail**: jeden Tag um 7:00 ein Bericht mit der PDF-Datei im Anhang;
- **Vorfall → KI-Analyse → Bericht → Aufgaben → RCE auf dem Gerät**: Vorfalldetails, Schwachstellen seines Geräts und SIEM-Logs seiner Adressen gehen an die KI, die das Risiko bewertet und Behebungsaufgaben vorschlägt; es entstehen ein PDF-Bericht und Aufgaben im Behebungsplan des Vorfalls, auf dem Gerät des Vorfalls läuft ein zur Geräteart passendes „Ping 8.8.8.8“, und zum Schluss geht eine E-Mail mit dem Bericht hinaus;
- **Vorfall → KI → Bericht → Aufgaben → RCE auf zugehörigen Geräten**: wie oben, aber der Ping läuft in einer Schleife auf jedem im Vorfall genannten Gerät (mit RCE-Unterstützung), und die E-Mail sammelt die Ergebnisse;
- **tägliche Vorfallübersicht**: um 7:00 die Vorfälle aufgeteilt in neu, übernommen (in Bearbeitung), alt ungelöst und geschlossen – PDF und E-Mail;
- **täglicher Fortschritt der Behebungsaufgaben je Vorfall**: um 7:30 für jeden ungelösten Vorfall seine Aufgaben, der Fortschritt und überfällige Aufgaben sowie die Liste der Vorfälle ohne Aufgaben – PDF und E-Mail.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=adresse@firma.de
```

Optionen: `--router=ID` (Netzwerkgerät für das erste Beispiel; standardmäßig der erste MikroTik, ohne ihn wird das Beispiel übersprungen), `--project=ID` (Projekt für Behebungsaufgaben; standardmäßig wird „Zadania naprawcze z automatyzacji“ angelegt), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (legt alle ausgeschaltet an). Die Beispiele mit KI, RCE und Aufgaben werden immer ausgeschaltet angelegt – prüfen Sie sie und schalten Sie sie im Editor ein (sie brauchen einen KI-Schlüssel). Fehlende RCE-Skripte („Ping 8.8.8.8“ für jede Geräteart, Verbindungstabelle) und die E-Mail-Benachrichtigung legt der Befehl selbst an. Nachrichten gehen hinaus, sobald E-Mail eingerichtet ist (Einstellungen → E-Mail und SMS).

## Grenzen und Hintergrundbetrieb

Kommt ein geplanter Zeitpunkt und der vorherige Lauf dieser Automatisierung läuft noch, wird der Zeitpunkt übersprungen (Eintrag im Ereignisprotokoll) – zwei Läufe verdoppeln keine Aufgaben und Nachrichten.

Der Block **SIEMDB-Daten abrufen** ordnet Vorfälle nach Gefährlichkeit, eine Automatisierung bearbeitet die gefährlichsten zuerst. SIEM-Logs mit beiden Quellen umfassen auch Ereignisse von Werkzeugen und Webservern.

Läufe werden im Hintergrund ausgeführt (der Zeitplan wird etwa alle 10 s geprüft): höchstens 5 gleichzeitig, 1000 Schritte pro Lauf, 200 Blöcke pro Automatisierung, 50 wartende Läufe einer Automatisierung. Eine Automatisierung startet sich nicht selbst, und eine Ereigniskette (eine Automatisierung legt einen Vorfall an, der eine weitere startet) hat höchstens 3 Ebenen. Der Verlauf behält die letzten 200 Läufe jeder Automatisierung. Eine Automatisierung, die durch ein Ereignis startet und keine KI-Schritte hat, hat Vorrang: 3 Plätze sind nur für solche reserviert, und es dürfen 500 davon warten – so steht das Sperren eines Angreifers nicht hinter KI-Analysen an.

## Umstieg von n8n (bis Version 2.9)

Ab Version 3.0 wird n8n nicht mehr verwendet: Sein Container wird beim Update entfernt, n8n-Konten und -Tokens werden gelöscht. n8n-Workflows werden nicht übernommen – die Beispiele lassen sich mit dem Befehl oben neu anlegen. Die n8n-Daten bleiben im Docker-Volume `automation`, bis Sie es manuell entfernen.
