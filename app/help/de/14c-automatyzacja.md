# Automatisierung

<!-- grupa: Skripte | opis: n8n-Workflows im Portal: SIEMDB-Blöcke (Vorfälle, KI-Filter, Gerätedaten, RCE, Benachrichtigungen, Aufgaben, NIS2-/DORA-Meldungen), Ereignisse, Freigaben, Verlauf. -->

Das Menü **Automatisierung** verbindet Schritte zu Workflows: Im Portal passiert etwas (ein neuer Vorfall, ein Alarm, ein beendetes RCE-Skript) oder ein Zeitplan startet, und die folgenden Blöcke holen Daten, filtern sie, senden Nachrichten und ändern Dinge im Portal. Jeder Block erhält das Ergebnis des vorherigen.

Der Editor ist n8n in einem eigenen Container und öffnet sich im Portalfenster (ohne zweite Anmeldung). Zugriff: Administratoren immer, andere Personen, wenn **Automatisierung** in ihrem Berechtigungsprofil angehakt ist (Einstellungen → Berechtigungsprofile).

## Unterseiten

- **Automatisierungen** – Liste der Workflows: ein-/ausschalten, bearbeiten, Verlauf, löschen. Administratoren sehen alle, andere Personen nur ihre eigenen.
- **Ausführungsverlauf** – letzte Ausführungen mit Ergebnis und Dauer; **Details** öffnet die Ausführung im Editor (Ein- und Ausgabedaten jedes Blocks).
- **Zur Freigabe** – Schritte, die auf Freigabe warten, und letzte Entscheidungen. Wartet etwas, zeigt die obere Leiste ein Symbol mit Anzahl.
- **Neue Automatisierung** und der Reiter **Editor** – der n8n-Editor.

## SIEMDB-Blöcke

Suchen Sie im Editor nach „SIEMDB“:

- **SIEMDB Trigger** – startet den Workflow bei einem Ereignis: neuer oder geänderter Vorfall (mit Mindestschwere), Beginn oder Ende eines Alarms, beendetes RCE-Skript. Er registriert sich im Portal, wenn der Workflow eingeschaltet wird; Ereignisse kommen innerhalb von Sekunden an.
- **SIEMDB** – Aktionen:
  - **Incident**: Liste (Status, Mindestschwere, letzte N Minuten, Suche), Details, anlegen, ändern (Status, Schwere, Ursache, Eindämmung, Erkenntnisse), KI-Analyse, Text der NIS2-/DORA-Meldung für die Phasen.
  - **Alert**: aktive Alarme.
  - **Inventory Element** und **Device**: Inventarelemente und Gerätesuche (Hersteller, Modell, Betriebssystem, Firmware).
  - **Vulnerability**: Schwachstellen aus der CVE-Datenbank.
  - **RCE Script**: Skript auf einem Gerät ausführen (optional mit einem Credentials-Satz) und auf das Ergebnis warten.
  - **Notification**: Versand über eine Benachrichtigung aus Einstellungen → Benachrichtigungen (E-Mail, SMS, HTTP), mit eigenem Betreff und Text.
  - **Task**: neue Aufgabe in einem Projekt.
  - **AI**: KI zu den Daten des vorherigen Blocks fragen oder ein KI-Filter, der nur passende Einträge behält (z. B. „nur echte Angriffe“). Verwendet den Schlüssel aus Einstellungen → KI-Assistent; IP-Adressen werden wie im Assistenten maskiert.

Alle anderen n8n-Blöcke (Zeitplan, Bedingungen, Schleifen, HTTP, Code) funktionieren wie gewohnt.

## E-Mail-Anhänge

Im Block **Notification → Send** nennt das Feld **Attachments (Binary Properties)** Dateien aus dem vorherigen Schritt, z. B. `data` aus dem PDF-Bericht (**Vulnerability → Get Report (PDF)**). Anhänge gibt es nur für E-Mail-Benachrichtigungen (zusammen bis 8 MB; PDF, CSV, Text, JSON, PNG / JPEG, XLSX, ZIP).

## Beispiel-Automatisierungen

Ein Befehl im Portal-Container legt zwei fertige Beispiele im Administratorkonto an:

- **Einbruch → Verbindungstabelle auf dem Router → E-Mail**: ein neuer Vorfall (ab hoher Schwere) startet auf einem MikroTik-Router das RCE-Skript „Tablica połączeń (MikroTik)“ (nur Lesen) und sendet eine E-Mail mit dem Vorfall und der Skriptausgabe;
- **täglicher Schwachstellenbericht (PDF) → E-Mail**: jeden Tag um 7:00 ein Bericht mit PDF-Anhang.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=adresse@firma.de
```

Optionen: `--router=ID` (Netzwerkgerät; Standard: der erste MikroTik), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (deaktiviert anlegen, zur Prüfung). Fehlendes RCE-Skript und E-Mail-Benachrichtigung werden automatisch angelegt. Nachrichten gehen raus, sobald E-Mail eingerichtet ist (Einstellungen → E-Mail und SMS).

## Rechte der Blöcke

SIEMDB-Blöcke handeln mit den Rechten der Person, der der Workflow gehört: Eine normale Person kann in einer Automatisierung nichts tun, was sie im Portal nicht darf (z. B. braucht RCE das Recht „Inventar verwalten“). Workflows der Administratoren handeln als Administrator. Verliert eine Person den Zugriff auf die Automatisierung oder wird ihr Konto deaktiviert, funktionieren ihre Blöcke nicht mehr; nach dem Löschen des Kontos übernimmt das Administratorenkonto die Workflows.

Die n8n-Konten und die Zugangsdaten „SIEMDB“ legt das Portal an (ein API-Token mit dem Bereich „automation“, sichtbar unter **API und Token**). Es muss nichts eingegeben werden.

## Freigabe vor einem Schritt

Blöcke, die etwas ändern oder senden, haben die Option **Require approval**. Ein solcher Schritt wartet (bis zur eingestellten Minutenzahl) auf eine Entscheidung unter **Zur Freigabe**. **Freigeben und ausführen** führt die Aktion sofort aus, und der Workflow läuft mit ihrem Ergebnis weiter; **Ablehnen** oder der Zeitablauf beendet den Schritt mit einem Fehler. Ohne diese Option laufen Schritte sofort.

## Sicherung und Aktualisierung

`./run.sh export` sichert auch die Daten der Automatisierung (Workflows, Verlauf, n8n-Schlüssel), `./run.sh import` stellt sie wieder her. Die erste Aktualisierung auf eine Version mit Automatisierung lädt das n8n-Image (ca. 2 GB). Das Portal funktioniert auch ohne den n8n-Container – die Seite Automatisierung meldet dann, dass der Dienst nicht antwortet.
