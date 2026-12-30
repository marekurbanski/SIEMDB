# Sicherheit und Vorfälle (SIEM)
<!-- grupa: Daten und Ansichten | opis: Sicherheitswerkzeuge auf Linux-Hosts, OpenSearch Security Analytics, Vorfälle und daraus erstellte Aufgaben. -->

## So funktioniert es

Der Agent auf einem Linux-Host sendet neue Logeinträge an das Portal: jede Minute, wenn er per Cron läuft (`sysmon-agent.sh --security-install`), oder bei jedem Scan, wenn der SSH-Scan die Logs einsammelt. Das Portal gibt sie an rsyslog weiter, rsyslog an Logstash, und Logstash speichert sie in OpenSearch. Das Modul Security Analytics vergleicht sie mit Regeln; das Portal holt etwa alle 20 Sekunden die Funde ab und macht daraus **Vorfälle**.

Acht fehlgeschlagene SSH-Anmeldungen von einer Adresse innerhalb von 5 Minuten gelten als Versuch, das Passwort zu erraten; eine erfolgreiche Anmeldung von dieser Adresse innerhalb von 15 Minuten nach einer solchen Serie ist ein kritischer Vorfall. Ein SSH-Scan mit root aktualisiert auch die in Cron installierte Kopie des Agenten, sodass sie nach einem Portal-Update nicht neu installiert werden muss. Ein Host, den das Portal nicht per SSH scannt, braucht einen erneuten Aufruf von `--security-install`. Mitgezählt werden auch Versuche an einem Server, der nur Schlüssel annimmt, und von rsyslog zusammengefasste Einträge („message repeated“). Eine Internetadresse, die auf vielen Servern je ein paar Passwörter probiert, wird zusammengezählt. Ein Host, der Logs per rsyslog sendet (ohne Agent), hat dieselbe Erkennung und zusätzlich das Erraten von Passwörtern für E-Mail (Dovecot, Postfix), FTP und die Asterisk-Telefonanlage.

**Installation.** `./install.sh` fragt, ob das SIEM installiert werden soll (Enter = ja; bei weniger als 3 GB freiem RAM oder 10 GB Speicherplatz ist die Vorgabe nein). Dann installiert es OpenSearch, Logstash und rsyslog auf demselben Server, wählt freie Ports (ist 514 belegt, schlägt es einen anderen vor) und verbindet das Portal selbst: Verbindung zu OpenSearch, Versand der Portal-Logs, Adresse für Geräte, Aufbewahrungsdauer der Logs und Erkennung. Später: `./install.sh --siem`. Für getrennte Server dienen die Installer im Verzeichnis `siem/`.

**Detektoren und Tagesindizes.** Ein Detektor arbeitet nicht auf dem Alias aller Tage (`siem-linux`), sondern auf `siem-detect-linux`, `siem-detect-tools` und `siem-detect-network`. Das Portal setzt diese Aliase jede Minute auf den neuesten Tagesindex. OpenSearch hat neue Einträge nicht erkannt, wenn ein Alias mehrere Tagesindizes umfasste. Einträge, die nach dem Tageswechsel in einem älteren Index landen (sehr verspätete), prüfen die Detektoren nicht.

## Werkzeuge auf dem Host

Der Reiter **Sicherheit** eines Servers oder einer virtuellen Maschine zeigt, was auf dem Host vorhanden ist. Dort wählt ein Administrator die Werkzeuge aus.

- **Die Auswahl eines fehlenden Werkzeugs installiert zusätzliche Pakete auf dem Host.** Das erledigt der Agent bei der nächsten Verbindung.
- Ein auf dem Host gefundenes Werkzeug wird nur gelesen. Mit **Konfigurieren** darf der Agent es einrichten.
- Abwählen stoppt die Datenerfassung. Das Paket bleibt.
- Ein deaktiviertes SELinux wird nur auf Protokollierung (permissive) gestellt. Den Host muss man danach selbst neu starten.
- **WAF** (Apache oder nginx): mod_security mit OWASP-CRS-Regeln, ausschließlich im Erkennungsmodus (`DetectionOnly`) – blockiert nichts. Vor dem Neuladen prüft der Agent die Serverkonfiguration (`apache2ctl configtest`, `nginx -t`) und nimmt die Änderung zurück, wenn der Test fehlschlägt. Regeltreffer aus dem Fehlerprotokoll des Servers gehen ins SIEM; ein Angriff laut CRS (Regel 949110) erzeugt den Vorfall „mod_security – Angriff auf den Webserver“. Blockieren (`SecRuleEngine On`) schaltet der Administrator ein. Für nginx gibt es das Modul in den Repositories von Debian und Ubuntu; auf anderen Distributionen meldet der Agent das fehlende Paket.
- **Fail2ban**: erkennt Adressen, die SSH-Passwörter erraten oder den Webserver angreifen (Apache- und nginx-Jails, wenn der Server auf dem Host läuft), und meldet sie nur (`banaction = dummy`) – keine Adresse wird gesperrt, daher werden weder der Portal-Scanner noch der Administrator ausgesperrt. Ein Ban aus den Webserver-Jails erzeugt einen Vorfall; ein Ban bei SSH bleibt ein Log, weil er die Regel „viele fehlgeschlagene SSH-Anmeldungen“ doppelt. Ein vom Administrator installiertes Fail2ban wird nur gelesen.
- **Für diesen Host empfohlen**: Der Reiter schlägt fehlende Werkzeuge vor – WAF, wenn Apache oder nginx läuft, außerdem Fail2ban und auditd. Dieselben Lücken sieht die KI-Analyse und schlägt vor, was auf welchem Host einzuschalten ist.
- Falco und osquery gibt es nur in den Repositories der Hersteller. Wazuh wird nur gelesen.

Auf einem Host mit dem Cron-Agenten muss die Erfassung einmal mit dem im Reiter gezeigten Befehl (als root) eingeschaltet werden. Ein per SSH gescannter Host (vom Portal, einer Sonde oder einem Relay-Agenten) braucht nichts: Bei jedem Scan prüft der Agent die Berechtigungen in der Reihenfolge **root-Konto → sudo ohne Passwort → sudo mit dem Passwort des Scan-Kontos**, meldet die Werkzeuge und installiert die ausgewählten im Hintergrund (das Ergebnis zeigt der nächste Scan). Das Speichern von Änderungen fordert sofort einen SSH-Scan an. Ohne root und ohne funktionierendes sudo werden keine Werkzeuge installiert, und der Scan meldet eine Warnung. Das Passwort geht nur an die Eingabe von sudo – es steht nicht im Befehl, nicht im Scan-Log und nicht auf der Festplatte des Hosts; ein fehlgeschlagener Versuch wird in diesem Scan nicht wiederholt (Schutz vor Kontosperre). Funktioniert unter Linux (auch Proxmox), nicht unter ESXi oder Windows.

### Systemlogs des Hosts

Werkzeuge sind nicht alles: Die Linux-Erkennungsregeln (SSH-Anmeldungen, sudo, Kontoänderungen) brauchen die Systemlogs des Hosts. Derselbe Reiter **Sicherheit** zeigt, ob sie ankommen (letzter Eintrag innerhalb eines Tages – „kommen an“), und gibt sonst Befehle an, die auf dem Host als root auszuführen sind: Sie installieren rsyslog, falls es fehlt, und senden alle Logs per TCP an die rsyslog-Adresse des Portals, mit einer Warteschlange auf der Festplatte des Hosts (bis 256 MB) für die Zeit, in der das Portal nicht erreichbar ist. Der letzte Befehl sendet einen Testeintrag. Der Host wird an der Absenderadresse erkannt und, wenn diese nicht passt (NAT, mehrere Adressen), am Hostnamen. Das Portal prüft das bei jedem Abruf der Erkennungen.

**Ereigniszeit aus einer anderen Zeitzone.** Die Befehle senden Logs im Format RFC 5424, mit Uhrzeit und Zeitzone. Geräte und Server, die das alte Format senden (RFC 3164, Uhrzeit ohne Zone) und in einer anderen Zeitzone als das SIEM laufen (z. B. UTC), erhalten den Empfangszeitpunkt statt einer um volle Stunden verschobenen Zeit; die Differenz in Sekunden steht im Feld `clock_skew_s`. Einträge, die aus einem anderen Grund verspätet sind (z. B. aus der Warteschlange des Absenders), behalten ihre eigene Zeit.

### Webserver: Scans und Angriffe (mod_security)

Ein Apache-Server mit mod_security und den OWASP-CRS-Regeln kann sein Fehlerprotokoll an das SIEM senden. Das Portal macht daraus zwei Arten von Vorfällen:

- **Scanversuch auf einen Webserver (Aufruf der IP-Adresse)**, niedrige Stufe. Jemand hat den Server über die bloße IP-Adresse oder über einen Namen aufgerufen, den der Server nicht bedient. So beginnen automatische Scanner meistens. Dieser Vorfall wird immer gemeldet, auch wenn die Regeln erst ab einer höheren Stufe gelten.
- **mod_security – Angriff auf einen Webserver**, mittlere Stufe. Die CRS-Regeln haben die Anfrage als Angriff eingestuft (Punktzahl über dem Schwellenwert, Regel 949110). Dieser Vorfall folgt der gewählten Regelstufe.

Ein offener Vorfall pro Server und Art sammelt weitere Treffer (Zähler, letzte Quelladresse und eine Beispielanfrage). Andere CRS-Treffer bleiben normale Logs im SIEM.

Dafür braucht Apache eine Standardseite für die IP-Adresse und unbekannte Namen. Diese Seite zeigt nichts (403/404) und blockiert nichts, protokolliert aber jede Anfrage als möglichen Scan. Die ganze Anfrage landet außerdem im Audit-Log von mod_security, das auf dem Server bleibt. Datei `/etc/apache2/sites-available/000-catchall.conf` (aktivieren mit `a2ensite 000-catchall`; der Name beginnt mit `000`, damit die Seite die erste ist):

```apache
<VirtualHost *:80>
    ServerName catchall.invalid
    DocumentRoot /var/www/catchall
    ErrorLog ${APACHE_LOG_DIR}/catchall-error.log
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,::1,PORTAL_ADRESSE" "id:1100,phase:1,pass,nolog,ctl:auditEngine=On,ctl:forceRequestBodyVariable=On"
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,::1,PORTAL_ADRESSE" "id:1101,phase:2,pass,log,severity:NOTICE,tag:'siemdb-catchall',msg:'SIEMDB catchall: request to IP address or unknown host name (possible scan)',logdata:'%{REQUEST_METHOD} host=%{REQUEST_HEADERS.Host} uri=%{REQUEST_URI} ua=%{REQUEST_HEADERS.User-Agent} body=%{REQUEST_BODY}'"
</VirtualHost>
<Directory /var/www/catchall>
    Options None
    AllowOverride None
    Require all granted
</Directory>
```

Für Port 443 einen zweiten, gleichen Block `<VirtualHost *:443>` mit `SSLEngine on`, einem Zertifikat (z. B. `ssl-cert-snakeoil`) und den Regeln 1102 und 1103 hinzufügen. Das leere Verzeichnis `/var/www/catchall` anlegen. `PORTAL_ADRESSE` ist die Adresse, von der das SIEMDB-Portal scannt; seine eigenen Scans werden dann nicht gemeldet.

rsyslog sendet das Apache-Fehlerprotokoll an das SIEM (Datei in `/etc/rsyslog.d/`, Adresse und Port des SIEM-rsyslog aus Einstellungen → SIEM):

```
module(load="imfile")
ruleset(name="apache_siemdb") {
    action(type="omfwd" target="ADRESSE" port="PORT" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format")
}
input(type="imfile" File="/var/log/apache2/*error.log" Tag="apache-error:" Facility="local1" Severity="warning" freshStartTail="on" ruleset="apache_siemdb")
```

### Webserver: access.log

mod_security meldet nur Anfragen, die die CRS-Regeln als Angriff bewertet haben. Damit das SIEM auch Datei-Downloads und das Erraten von Adressen sieht, sendet der Server sein Zugriffsprotokoll als Programm `apache-access` (oder `nginx-access`). Datei `/etc/rsyslog.d/92-access-siemdb.conf` (eigene Portaladresse und Port eintragen):

```
module(load="imfile")
ruleset(name="siemdbAccess") {
    action(type="omfwd" target="192.0.2.10" port="5514" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format")
}
input(type="imfile" File="/var/log/apache2/*access.log" Tag="apache-access:" Facility="local1" Severity="info" freshStartTail="on" ruleset="siemdbAccess")
```

Lädt bereits eine andere rsyslog-Datei `imfile`, entfernen Sie die erste Zeile. Adressparameter mit Passwort, Token oder Sitzung werden im SIEM verdeckt. Das Portal macht aus diesen Logs fünf Arten von Vorfällen, je angreifender Adresse einen eigenen:

- **Webserver hat eine sensible Datei ausgeliefert**, Stufe hoch, sofort: Antwort 200 auf `.env`, `.git`, `.inc`, `.md`, Kopien, Sicherungsarchive, Schlüssel und Konfigurationsdateien. Eine Seite, die auf jede unbekannte Adresse mit 200 antwortet, löst das ebenfalls aus – sperren Sie solche Dateien am besten im Webserver.
- **Einbruchsversuch auf den Webserver**, Stufe hoch, standardmäßig ab der ersten Anfrage: Die Adresse enthält eine Angriffsnutzlast – SQL-Injection, XSS, Pfad-Traversal, Befehlsausführung (auch Log4Shell und Shellshock im Browser-Header), SSRF, SSTI. Hat mod_security dieselbe Anfrage gemeldet, landen beide in einem Vorfall.
- **Angriffe auf den Webserver von einer Adresse**, Stufe mittel: Suche nach sensiblen Dateien, Adressen bekannter Lücken, Panels und APIs, die der Server nicht hat (WordPress, phpMyAdmin, swagger – nur bei Antwort 4xx), Scanner. Standardmäßig ab 5 Anfragen in 10 Minuten.
- **viele Anmeldeversuche auf einer Website**, Stufe mittel: standardmäßig ab 20 POST-Anfragen an eine Anmeldeseite oder Antworten 401 in 10 Minuten.
- **Scannen von Adressen des Webservers**, Stufe mittel: standardmäßig ab 30 Antworten 400, 403, 404 oder 405 in 10 Minuten oder sofort, wenn eine Internetadresse in einer Minute 60 verschiedene Seitenadressen abfragt (das erfasst auch Seiten, die auf alles mit 200 antworten). Für private Adressen wird die Serie nicht gezählt, denn so sieht ein Reverse-Proxy aus.

Die Schwellen ändern Sie unter **Einstellungen → SIEM** im Abschnitt zu den Reaktionen. Das Feld `attack_class` des Ereignisses sagt, was erkannt wurde (z. B. `sqli`, `traversal`, `scanner_tool`).

Alle Angriffe (auch aus mod_security und Passwortraten auf Geräten) bekommen je Quelladresse einen eigenen Vorfall, sodass eine Automatisierung jeden Angreifer sperren kann. Von MikroTik zählt das SIEM auch fehlgeschlagene L2TP- und IPsec-Verbindungen.

**Versuche, in den Router und das VPN zu kommen (MikroTik).** Einen Alarm geben acht fehlgeschlagene Versuche von einer Adresse in 5 Minuten oder zwanzig in einer Stunde (langsames Raten). Gezählt werden: falsches Router-Passwort (Winbox, SSH, WebFig, API, Telnet, FTP), falsches Benutzerpasswort für L2TP, PPTP, SSTP und OpenVPN, falscher gemeinsamer IPsec-Schlüssel und fehlgeschlagene IKEv2-Authentifizierung. Eine erfolgreiche Anmeldung nach so einer Serie ist ein kritischer Vorfall – auch ein erfolgreicher VPN-Aufbau. Eigene Vorfälle der Stufe mittel:

- **VPN-Sondierung**: acht abgelehnte IPsec-Verschlüsselungsvorschläge von einer Adresse in 5 Minuten (so sieht ein VPN-Scanner ohne Schlüssel aus);
- **Portscan**: die Firewall des Routers hat in 5 Minuten Verbindungen einer Adresse zu mindestens 15 verschiedenen Ports oder Adressen verworfen. Dafür muss die verwerfende Regel markiert sein: `log=yes log-prefix=siemdb-drop` (der Befehl steht im Reiter **Sicherheit** des Geräts). Einzelne Firewall-Zeilen werden nicht gespeichert, ins SIEM kommt nur der erkannte Scan.

Bei falschem L2TP-Passwort nennt der Router die Adresse nicht in derselben Zeile. Das SIEM nimmt sie aus der Zeile über den Verbindungsbeginn, aber nur, wenn sich in den letzten 30 Sekunden genau eine Adresse verbunden hat – sonst entsteht der Vorfall ohne Adresse und sperrt niemanden. Füge nach der Aktualisierung die Befehle aus dem Reiter **Sicherheit** noch einmal ein, weil die Themen `l2tp` und `firewall` dazugekommen sind.

Was der Router nicht protokolliert: fehlgeschlagene WireGuard-Versuche. Die Absenderadresse eines einzelnen Pakets lässt sich fälschen, trage deshalb vor dem automatischen Sperren nach einem Portscan deine eigenen öffentlichen Adressen in eine Ausschlussgruppe ein.

## Router, Switches und Firewalls

Auf diesen Geräten wird nichts installiert. Das Portal überwacht sie auf drei Arten und zeigt das Ergebnis unter `Netzwerk → Netzwerksicherheit` und im Reiter **Sicherheit** des Geräts.

- **Konfigurationsänderungen.** Jeder Scan vergleicht die Konfiguration mit der vorherigen. Eine Änderung erzeugt einen Vorfall mit der Liste der hinzugefügten und entfernten Zeilen. Änderungen an Adresslisten, DHCP-Leases und statischem DNS landen nur im Verlauf, es sei denn, die Adressliste lässt Verkehr durch die Firewall. Der Verlauf enthält die letzten 100 Versionen pro Gerät. Im Register „Konfiguration“ der Geräteseite hat die Versionstabelle die Schaltfläche „Anzeigen“ (ganze Version); wenn genau zwei Versionen markiert sind, zeigt „Vergleichen“ sie nebeneinander: entfernte, hinzugefügte und geänderte Blöcke sind mit Verbindern verknüpft, und beide Bereiche scrollen gemeinsam.
- **Gefährliche Einstellungen.** Zum Beispiel Verwaltungszugang oder DNS aus dem Internet erreichbar, Telnet, SNMP mit der Community `public`, keine Firewall. Die Schaltfläche **Akzeptieren** bedeutet, dass es so bleiben soll. Der Vorfall schließt sich von selbst, wenn alles behoben oder akzeptiert ist.
- **Logs.** Das Gerät sendet sie an das Portal oder an einen Relay-Agenten, je nachdem, wer es sieht. Vorfälle entstehen durch: 8 fehlgeschlagene Anmeldungen von einer Adresse in 5 Minuten, eine erfolgreiche Anmeldung nach einer solchen Serie, eine Kontenänderung, einen Neustart, einen von FortiGate erkannten Angriff und eine Anmeldung von einer neuen Adresse. In der ersten Woche lernt das Portal die Adressen und meldet nur solche aus dem Internet.

Um Logs zu aktivieren, fügen Sie auf dem Gerät die Befehle aus seinem Reiter **Sicherheit** ein. Das Portal setzt die richtige Adresse und den Port selbst ein. Ein Gerät hinter einem Relay-Agenten sendet Logs an den Agenten, der sie durch den Tunnel an das Portal weitergibt; steht der Tunnel nicht, warten die Logs beim Agenten. Alle Adressen finden Sie unter `Einstellungen → SIEM` im Abschnitt **Wohin Logs gesendet werden**; dort tragen Sie auch eine Adresse ein, die das Portal nicht kennt. Die Kennung `siemdb-Nummer` sagt dem Portal, welches Gerät es ist.

Die Bewertung braucht die vollständige Konfiguration: MikroTik und FortiGate über SSH, Cisco mit einem Konto mit privilege 15. Ein Scan über REST-API oder SNMP liefert sie nicht. Syslog ist weder verschlüsselt noch signiert; senden Sie es daher nur über das interne Netz oder ein VPN.

## Ersteinrichtung

1. **Einstellungen → Allgemein**: Adresse von rsyslog, Protokoll TCP.
2. **Einstellungen → SIEM**: Adresse, Login, Passwort und Zertifikat von OpenSearch, dann **Verbindung testen**.
3. **Erkennung starten**. Das Portal legt Regeln und Detektoren selbst an.
4. Unter **Reaktion auf Vorfälle** festlegen, ab welcher Stufe eine Aufgabe entsteht, in welchem Projekt und welche Benachrichtigungen gesendet werden. Mehrere können gleichzeitig angekreuzt werden, z. B. E-Mail und SMS: Jeder neue Vorfall ab der gewählten Stufe geht über alle angekreuzten hinaus. Dieselben Benachrichtigungen verwendet der Block **E-Mail / SMS** in Automatisierungen, wenn „Benachrichtigungen zu neuen Vorfällen (SIEM-Einstellungen)“ gewählt ist – eine Änderung der Empfänger an einer Stelle gilt überall.

## Vorfälle

Derselbe Fund auf demselben Host erhöht den Zähler des offenen Vorfalls. Nach dem Schließen erzeugt der nächste Fund einen neuen. Der Aufgabe ist das Gerät zugewiesen, aber keine Person.

Die Vorfallsliste (Offen und Alle) aktualisiert sich alle 30 Sekunden selbst. Die wichtigsten offenen Vorfälle stehen auch auf dem **Monitor (Bildschirm)** – mit CPU, RAM und Festplatte des Geräts und der Zahl der Agenten, die es scannen: lokal (Agent auf dem Host) und entfernt (Portal, Sonde, Relay-Agent). Die Karte **Portal-Auslastung (24 h)** auf diesem Bildschirm zeigt CPU, RAM, Festplatte, Load und Netzwerk des Servers, auf dem das Portal läuft (eine Probe pro Minute, 30 Tage Verlauf), sowie die Zahl der Datenbankverbindungen. Das dritte Diagramm zeigt die aktiven Agenten: lokal (Agenten auf Hosts, die sich in der letzten Stunde gemeldet haben) und entfernt (Relay-Agenten und Sonden, die sich in den letzten 10 Minuten gemeldet haben). Das vierte Diagramm zeigt laufende Scans (parallel gestartete Instanzen): Gerätescans des Portals, Tiefenscan des Portals sowie Scans und RCE-Aufträge in Relay-Agenten (gemeldet ab Agent 2.1.8; er scannt bis zu 10 Geräte gleichzeitig, Variable `SYSMON_SCAN_WORKERS`, höchstens 100). Agenten auf Hosts laufen kurz per Cron, daher zeigt das Diagramm für sie nur, wie viele sich in der letzten Stunde gemeldet haben.

Kleine Alarme (Stufe niedrig) aus Befehlen, die der SIEMDB-Scan selbst ausgeführt hat, erzeugen keine Vorfälle; mittlere und höhere erzeugen sie immer. Ein geschlossener kleiner Alarm ohne Angreiferadresse kommt 24 Stunden lang nicht als neuer Vorfall zurück – weitere Treffer werden dem geschlossenen zugezählt. Steigt die Stufe eines offenen Vorfalls, werden Benachrichtigungen und Automatisierungen mit höherer Schwelle für ihn noch einmal ausgelöst.

In jeder Vorfallliste lassen sich Zeilen markieren und über **Sammeländerung** bearbeiten: **Status setzen** (bei „gemindert“ und „Risiko akzeptiert“ ist eine Notiz nötig; eine leere Notiz löscht vorhandene nicht), **Stufe setzen** (eine spätere Erkennung mit höherer Stufe hebt sie wieder an) oder **Vorfälle löschen** (nur Administratoren, in jedem Status). Geändert werden nur Vorfälle, die Sie bearbeiten dürfen. Besteht das Problem eines gelöschten Vorfalls weiter, legt die nächste Erkennung einen neuen an – so prüft das Portal es erneut.

Einen Vorfall sieht, wer das Gerät sehen darf und im Profil **Vorfälle** aktiviert hat (standardmäßig nur der Administrator). Passwörter in Befehlen werden verdeckt, Logs können aber andere sensible Daten enthalten.

### Änderung installierter Pakete

Das Portal meldet auch einen Vorfall, wenn der Agent eine andere Paketliste als zuvor sendet (hinzugefügt, entfernt, geänderte Versionen). Die Stufe – oder „nicht melden“ – wird im Abschnitt **Reaktion auf Vorfälle** gewählt; Standard ist „niedrig“. Ein offener Vorfall pro Host sammelt weitere Änderungen, die vollständige Historie steht im Tab „Versionen und Software“ des Hosts. Dieser Vorfall braucht kein OpenSearch.

### Anmeldungen des Portals selbst

Portal und Relay-Agenten melden sich bei jedem Scan an den Geräten an, deshalb zeigen die SSH-Logs ständig erfolgreiche Anmeldungen wie `Accepted password for <Benutzer> from <Adresse>`. Tragen Sie im Bereich **Anmeldungen des Portals selbst** die Adressen ein, von denen Portal und Agenten kommen (eine IP-Adresse oder ein CIDR-Netz pro Zeile, nach einem Leerzeichen eine Beschreibung). Das Portal erkennt sie auch selbst: Eine erfolgreiche Anmeldung des Scan-Benutzers während eines Portal-Scans dieses Geräts (bis 5 Minuten vor Scan-Ende) fügt die Adresse der Liste **Selbst erkannt** hinzu. Genauso werden eigene Netzwerkscans übergangen: Hat der Portal-Host auditd, erzeugt ein vom Portal gestartetes `nmap` (Netzwerkscan, Tiefenscan, Verfügbarkeitsprüfung) keinen Vorfall „HackTool Execution“. Es zählt nur genau derselbe Befehl im selben Moment – jeder andere Start eines solchen Programms wird gemeldet.

Eine erfolgreiche Anmeldung von einer solchen Adresse mit dem Benutzer, mit dem Portal oder Agent das Gerät scannt, erzeugt keinen Vorfall, und die KI-Analyse (allgemein und Vorfall) erfährt, dass es ein normaler Scan ist. Fehlgeschlagene Anmeldungen von diesen Adressen und Anmeldungen anderer Benutzer werden weiterhin gemeldet. Bereits offene Vorfälle zu solchen Anmeldungen schließen Sie manuell.

**Warum eine Automatisierung etwas getan oder nicht getan hat:** im Vorfall steht im Tab „Übersicht“ unten die Liste „Automatisierungsläufe“. Der Link öffnet den Lauf Schritt für Schritt.
