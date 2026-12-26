# Inventar: was ist wo
<!-- grupa: Erste Schritte | opis: Arten von Elementen, ihre Verknüpfungen und ihr Platz im Menü. -->

Jeder Menüeintrag ist eine Liste von Elementen einer Art. Die Elemente verweisen aufeinander, sodass Sie von jeder Stelle aus zu den anderen gelangen: VM → Hypervisor → Server → Rack → Rechenzentrum.

## Arten von Elementen

| Menü | Elemente | Wozu sie dienen |
|---|---|---|
| Organisation | Firmen (mit Typ: Lieferant, Kunde…), Kontakte | wer der Eigentümer ist und wen man anruft |
| Lizenzen | Lizenzen, Zu verlängern | Lizenzen, Schlüssel, Gültigkeitsdaten und Benachrichtigungen vor dem Ablauf |
| Standorte | Rechenzentren, Racks | wo die Hardware physisch steht |
| Physische Server | Server, Schnittstellen (IP), Partitionen | Serverhardware |
| Gerätekomponenten | Karten, RAID-Controller, RAM, Netzteile, Lüfter, SFP-Module, SIM-Karten, Sensoren (Temperatur) – für Server und Netzwerkgeräte | austauschbare und nachgerüstete Teile mit Seriennummern |
| Virtualisierung | Hypervisoren, Virtuelle Maschinen, VM-Schnittstellen, VM-Partitionen | ESXi, Proxmox, Hyper-V und ihre VMs |
| Netzwerk | Netzwerkgeräte, Schnittstellen, Netzwerke (IP-Adressierung), VLANs, WLAN-Netzwerke, SIM-Karten, Verbindungen (Kabel), Entdeckte Hosts | siehe [Netzwerk](help:siec) |
| Projekte | Projekte, Aufgaben, Gantt-Diagramm, Dokumentation, Zugriffspfade | wofür die Elemente arbeiten, wer beteiligt ist und was zu tun ist |
| Anwendungen | Anwendungen, Versionen und Software, Erkannte Ports und Dienste | was auf den Maschinen läuft |
| Einstellungen → Wörterbücher | Tags, Personenfunktionen, Dokumenttypen | eigene Kennzeichnungen und Auswahllisten |

## Hinzufügen und Bearbeiten

- Die Schaltfläche **Hinzufügen** über einer Liste öffnet ein leeres Formular; ein Klick auf einen Namen öffnet die Elementseite mit dem Formular auf der Registerkarte „Daten und Bearbeitung“.
- Die meisten Geräte müssen nicht manuell eingetragen werden – ein Scan legt sie an. Manuell fügen Sie hinzu, was ein Scan nicht sieht: Firmen, Projekte, Personen, Racks, Geräte ohne Zugang.
- Von einem Scan ausgefüllte Felder (System, Version, Anzahl CPUs, Auslastung) werden beim nächsten Scan überschrieben. Eigener Name, Notizen, Tags und Zuweisungen bleiben erhalten.

## Firma und Projekt

- **Firma** – der Eigentümer. Elemente haben kein eigenes Feld „Firma“: Sie gehören über ein Projekt zu einer Firma.
- Der **Firmentyp** wird in den Firmendaten gewählt. Lieferant und Kunde sind fest, weitere Typen ergänzen Sie unter `Einstellungen → Wörterbücher → Firmentypen`.
- **Projekt** – wofür die Elemente arbeiten (z. B. ERP, Helpdesk, eine Kundeninstallation). Es umfasst die zugewiesenen Geräte, Server, VMs und Anwendungen samt der Infrastruktur, auf der sie laufen.
- Ein Element kann zu **mehreren Projekten** gehören.

> Die früheren „Systeme“ wurden mit den Projekten zusammengeführt. Jedes frühere System ist jetzt ein Projekt mit denselben Verknüpfungen, und alte Links führen dorthin.

Ein Element fügen Sie einem Projekt auf der Projektseite (Registerkarte „Elemente“), auf der Elementseite (Registerkarte „Projekte“), gesammelt aus einer Liste oder automatisch hinzu – indem Sie das Projekt beim gescannten Gerät festlegen ([Scannen](help:skanowanie)).

## Projektbeteiligte und Funktionen

Die Registerkarte **Beteiligte** auf der Projektseite fasst in einer Tabelle die Personen zusammen, die aus den Konten auf Servern, Hypervisoren, VMs, Geräten und Anwendungen des Projekts, aus den projekteigenen Konten, aus den Kontakten und aus Aufgabenzuweisungen stammen. Bei jeder Person sehen Sie ihre Funktion und woher sie stammt.

- Die **Funktion** (z. B. Administrator, Entwickler, Projektleiter) ist ein Feld des Kontos, des Kontakts und des Portalbenutzers.
- Die Liste der Funktionen pflegen Sie unter `Einstellungen → Wörterbücher → Personenfunktionen`. Beim Löschen einer Funktion bleiben die Personen erhalten, nur ohne diese Funktion.

## Aufgaben

`Projekte → Aufgaben` ist die Liste der Aufgaben aller Projekte; die Aufgaben eines einzelnen Projekts finden Sie auch auf dessen Seite.

- Eine Aufgabe hat Betreff, Beschreibung, Projekt, Status (Idee, geplant, in Bearbeitung, abgeschlossen), Priorität und Startdatum.
- Start- und Endzeit sind optional (halbstündlich). Ohne sie dauert eine Aufgabe ganze Tage.
- Den **Fortschritt** wählen Sie in 10-%-Schritten. Eine Aufgabe mit dem Status „Abgeschlossen“ hat immer 100%.
- Ein leeres Enddatum bedeutet eine Aufgabe **ohne Termin**. Überfällige Aufgaben sind in der Liste markiert.
- Einer Aufgabe können Sie viele Personen zuweisen, jede mit ihrer Funktion in dieser Aufgabe.
- Eine Aufgabe kann viele Geräte betreffen: Wählen Sie einen Typ (Router, Switch, Server, VM, Anwendung…) und dann die konkreten Geräte. Die Aufgabe ist dann auch auf der Registerkarte „Aufgaben“ der Geräteseite sichtbar. Ein physischer Server und der darauf laufende Hypervisor sind eine Maschine und zeigen deshalb dieselben Aufgaben.
- Eine Aufgabe kann mehrere **übergeordnete Aufgaben** haben, auch aus anderen Projekten. Das Portal lässt nicht zu, dass daraus eine Schleife entsteht.

### Gantt-Diagramm

`Projekte → Gantt-Diagramm` zeigt die Aufgaben aller Projekte auf einer Zeitachse; das Diagramm eines einzelnen Projekts finden Sie auf dessen Registerkarte „Aufgaben“.

- Den Maßstab ändern Sie mit den Schaltflächen **Stunden / Tage / Wochen / Monate**. Der Stundenmaßstab ist in halbe Stunden unterteilt und zeigt jeweils eine Woche; den Tag wählen Sie mit den Pfeilen oder im Kalender. Die rote senkrechte Linie ist der aktuelle Zeitpunkt. Die Zeitachse ist mehrfach breiter als der Bildschirm: Verschieben Sie sie mit zwei Fingern auf dem Touchpad, Umschalt + Mausrad oder der Bildlaufleiste nach links und rechts; am Rand kommt weitere Zeit hinzu.
- **Aufgabe verschieben**: Greifen Sie den Balken und ziehen Sie ihn nach links oder rechts. **Verlängern oder verkürzen**: Greifen Sie den linken oder rechten Rand des Balkens. Im Stundenmaßstab erfolgt die Änderung in Halbstundenschritten, sonst in ganzen Tagen. Sie wird sofort gespeichert, und die Schaltfläche **Rückgängig** unter dem Diagramm stellt die vorherigen Termine wieder her. `Esc` bricht das Ziehen ab.
- **Reihenfolge**: Greifen Sie die Punkte links neben der Aufgabe und ziehen Sie sie nach oben oder unten (oder verwenden Sie die Pfeiltasten). Jedes Projekt hat seine eigene Reihenfolge, eine neue Aufgabe kommt ans Ende.
- Den Text „ohne Datum“ können Sie an die gewünschte Stelle ziehen – die Aufgabe erhält dann ihre Termine.
- Der dunklere Teil des Balkens ist der Fortschritt in Prozent.
- Die Farbe des Balkens zeigt den Status. Ein nach rechts auslaufender Balken ist eine Aufgabe ohne Termin, eine rote Linie hinter dem Balken ist eine Verspätung.
- Ein Pfeil führt von der übergeordneten Aufgabe zur abhängigen. Ist er rot gestrichelt, beginnt die Aufgabe vor dem Ende der übergeordneten.
- Pfeile sind nur zwischen Aufgaben sichtbar, die im Diagramm stehen. Abhängigkeiten zwischen Projekten zeigt das Diagramm aller Projekte.
- Das Suchfeld schränkt das Diagramm nach Betreff, Person und Gerät ein. Ein Klick auf einen Balken öffnet die Aufgabe.

Aufgaben lassen sich gesammelt löschen: in der Liste Zeilen markieren und **Sammeländerung → Aufgaben löschen** wählen. Sie werden samt Anhängen und Verlauf endgültig gelöscht; Löschrecht ist erforderlich (andere Zeilen werden übersprungen).

## Dokumentation

`Projekte → Dokumentation` enthält Anleitungen, Handbücher und Problemlösungen.

- Den **Inhalt** schreiben Sie in einem Editor mit Überschriften, Listen, Tabellen, Links und Fotos. Ein Foto fügen Sie mit einer Schaltfläche oder aus der Zwischenablage ein.
- **Anhänge** sind beliebige Dateien mit jeweils bis zu 100 MB. Fotos haben Miniaturansichten und eine Vorschau per Klick, andere Dateien werden heruntergeladen.
- Den **Dokumenttyp** wählen Sie aus einer Liste, die unter `Einstellungen → Wörterbücher → Dokumenttypen` gepflegt wird. Eine neue Art können Sie auch direkt im Dokumentformular eingeben – sie wird ins Wörterbuch übernommen.
- Ein Dokument lässt sich Projekten, konkreten Geräten oder **jedem Gerät eines bestimmten Typs und Modells** zuordnen – z. B. erscheint das Handbuch zu einem Switch-Modell auf der Registerkarte „Dokumentation“ jedes solchen Switches. Ein physischer Server und der darauf laufende Hypervisor zeigen dieselben Dokumente.

## SIM-Karten

`Netzwerk → SIM-Karten` ist ein Verzeichnis der Karten: ID-Nummer (ICCID), Telefonnummer, IMSI, Betreiber, APN, statische IP-Adresse, Tarif, Eigentümer, Daten und Kommentar.

- Eine Karte steckt in **einem** Gerät, und ein Gerät hat höchstens eine Karte aus dem Verzeichnis.
- Eine per Scan gefundene Karte (LTE-Modem im Gerät, z. B. MikroTik) wird automatisch eingetragen: mit ID-Nummer, IMSI und Betreiber, diesem Gerät zugeordnet. Bei einer von Hand eingetragenen Karte ergänzt der Scan nur fehlende Nummern; Status, Telefonnummer und PINs bleiben. Hat das Gerät im Verzeichnis eine andere Karte, ersetzt der Scan sie nicht.
- Eine Karte in einem Gerät übernimmt dessen Projekte. Bei einer Karte ohne Gerät geben Sie die Projekte gesondert an.
- PIN, PUK und APN-Passwort sind verschlüsselt. Die Schaltfläche **Anzeigen** macht sie sichtbar, wofür das Recht zum Sehen von Passwörtern nötig ist. In der Suche und in den Protokollen kommen sie nicht vor.

## Personen, Tags

- **Kontakte** werden Elementen mit einer Rolle zugewiesen (fachlicher Eigentümer, technischer Administrator, Support…). Daneben gibt es für die Wartung von Geräten das Feld **Verantwortliche Person** – siehe [Versionen und Software](help:wersje).
- **Lizenzen** haben ein eigenes Modul – siehe [Lizenzen](help:ewidencja#lizenzen) unten. Auf der Seite eines Geräts, einer Firma und eines Projekts stehen sie auf der Registerkarte „Lizenzen“.
- **Tags** definieren Sie unter `Einstellungen → Wörterbücher → Tags` und vergeben sie oben auf der Registerkarte „Daten“ oder gesammelt. Sie dienen zum Filtern, für Berechtigungen und für Ausnahmen bei der Verlaufsaufbewahrung.

## Lizenzen

`Lizenzen → Lizenzen` ist das Lizenzverzeichnis: Name, Beschreibung, Anwendungsname und Version, Seriennummer, Lizenznummer, Seriennummer / Schlüssel oder Login und Passwort, Gültigkeitszeitraum (aktiv von / bis, im Format JJJJ-MM-TT) und ob die Lizenz aktiv ist.

- **Seriennummer / Schlüssel und Passwort** werden verschlüsselt. Auf der Lizenzseite zeigt sie die Schaltfläche **Anzeigen**; dafür ist das Recht auf Passwörter nötig.
- **Verknüpfungen (jeweils mehrere):** Firmen, Projekte und konkrete Geräte jeder Art. Die Lizenz erscheint auf der Registerkarte „Lizenzen“ jedes dieser Elemente und lässt sich dort auch zuordnen oder lösen.
- **Lieferant** ist eine Firma (am besten vom Typ Lieferant); daneben kann die Adresse des Lieferantenportals gespeichert werden.
- **Dokumente:** Im Lizenzformular können Sie direkt Dateien mit einer Dokumentart aus der Liste hinzufügen (oder eine neue Art eingeben). Sie werden als Dokument in der Dokumentation gespeichert und der Lizenz zugeordnet; alle stehen auf der Registerkarte „Dokumentation“.
- **Benachrichtigung:** „Benachrichtigung X Tage vor Ablauf starten“ plus die gewählten Benachrichtigungen aus `Einstellungen → Benachrichtigungen`. Die Nachricht geht einmal X Tage vor dem Ende und noch einmal am Ablauftag hinaus, innerhalb des Zeitplans der Benachrichtigung. Eine Änderung des Datums „aktiv bis“ startet sie neu.
- **Benutzer und ihre Rollen:** Die gewählten Portalbenutzer erhalten diese Benachrichtigung **zusätzlich** zu den in der Benachrichtigung eingestellten Empfängern (per E-Mail oder SMS, je nach Versandart). Ohne gewählte Benachrichtigung wird nichts gesendet.
- Der **Verlängerungsverlauf** speichert jede Änderung des Gültigkeitszeitraums: wann, wer, vorher und nachher.
- `Lizenzen → Zu verlängern` zeigt aktive Lizenzen, die abgelaufen sind oder im Benachrichtigungsfenster liegen (ohne eingestellte Benachrichtigung: 30 Tage). Dieselben Lizenzen stehen auf dem Dashboard und in einer Kachel auf dem Monitor.
- Die älteren Felder (Hersteller, Art, Anzahl der Plätze, Support, Support-Kontakt, Kosten, Notizen) stehen im aufklappbaren Abschnitt **Zusätzlich**.

## Racks und Rechenzentren

- Ein Rechenzentrum hat eine Adresse und eine Karte mit dem Standort (auf die Karte klicken oder nach der Adresse suchen).
- Die Registerkarte **Rack-Belegung (HE)** zeichnet das Rack mit den Geräten an ihren U-Positionen – füllen Sie dazu in den Daten des Servers oder Geräts „U-Position“ und „Höhe in HE“ aus.
- Fotos der Hardware (Registerkarte „Fotos“) erscheinen in der Rack-Belegung.

## Löschen

Beim Löschen eines Elements wird gelöscht, was nur zu ihm gehörte (Diagramme, Verlauf, Fotos, Zuweisungen); gemeinsam genutzte Ressourcen bleiben erhalten. Bei Firmen und Projekten erscheint zuerst eine Vorschau: was verschwindet und was bleibt. Einzelheiten: [Einstellungen und Bereinigung](help:ustawienia#usuwanie-elementow).

## Ein Gerät, mehrere Einträge

Seit Version 4.0 werden Name, Hersteller, Modell, System, Art, verantwortliche Person und Standort eines Geräts **einmal** gespeichert und sind in allen Einträgen gleich (Server, Hypervisor, virtuelle Maschine, Netzwerkgerät, Container, gefundener Host). Auf der Karte **Übersicht** zeigt der Abschnitt **Ein Gerät** die Einträge, **worauf es läuft** und **was darauf läuft**. Ein von Hand korrigiertes Feld bleibt – Scans überschreiben es nicht, und der Netzscan füllt nur leere Felder. Jeder Eintrag hat eigene IP-Adressen. Eine umbenannte VM wird weiter an ihrem Namen im Hypervisor erkannt.

**Umstellung auf das 4.0-Layout.** Eine neue Installation hat es von Anfang an. Eine Installation mit Daten wird erst umgestellt, wenn sie keine Geräte mehr enthält – nach dem Löschen der Daten; danach müssen die Geräte neu gescannt werden.
