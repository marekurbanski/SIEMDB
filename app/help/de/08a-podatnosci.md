# Schwachstellen (CVE): Alarm, Warnung, OK
<!-- grupa: Daten und Ansichten | opis: Ob die Versionen von Systemen, Programmen und Paketen (Debian, Ubuntu, RHEL, CentOS, AlmaLinux, Rocky Linux) bekannte Schwachstellen haben, ob das System noch Herstellersupport hat, worin das Risiko besteht und wie Sie es beseitigen. -->

Die Spalte **CVE** in den Listen der Netzwerkgeräte, Server, Hypervisoren und VMs zeigt, ob für die System- und Softwareversionen eines Geräts Schwachstellen bekannt sind. Ein Klick auf die Markierung öffnet ein Fenster mit Details.

## Bedeutung der Status

| Status | Bedeutung |
|---|---|
| **Alarm** (rot) | eine bestätigte Schwachstelle mit hohem oder kritischem Schweregrad oder eine, die aktiv für Angriffe ausgenutzt wird |
| **Warnung** (gelb) | weniger schwere Schwachstellen oder solche mit „zu prüfen“ – die Zuordnung ist nicht sicher; auch ein **System ohne Herstellersupport** (Sanduhr neben dem Status) |
| **OK** (grün) | geprüft: Die Datenbank enthält keine Schwachstellen für diese Version, und auf einem Host mit Debian, Ubuntu, RHEL, CentOS, AlmaLinux oder Rocky Linux sind alle veröffentlichten Sicherheitsfixes installiert |
| wartet auf Datenbank | die Datenbank für dieses Produkt wurde noch nicht heruntergeladen |
| nicht geprüft | es gibt nichts zu prüfen: unbekannte Version oder ein Produkt, das die Datenbank nicht abdeckt |

Die Zahl auf der Markierung ist die Anzahl der Schwachstellen dieser Stufe. Von einer Person bewertete Schwachstellen werden nicht mitgezählt.

> „OK“ bedeutet nur, dass die heruntergeladenen Datenbanken keine Schwachstellen für die geprüften Komponenten enthalten. Neue Schwachstellen werden mit Verzögerung beschrieben, und der Status bewertet nicht die Konfiguration des Geräts.

## Woher die Daten stammen

Das System lädt aus der Datenbank **NVD** (des amerikanischen NIST) nur die Schwachstellen von Produkten herunter, die im Inventar vorhanden sind – haben Sie z. B. ein MikroTik-Gerät, wird die RouterOS-Datenbank geladen.

- An NVD wird nur der **Produktname** gesendet. Versionen und Gerätedaten bleiben im System – der Abgleich der Versionen erfolgt lokal.
- Die Datenbank aktualisiert sich selbst (standardmäßig alle 24 Stunden). Die Schaltfläche „Jetzt herunterladen“ unter `Anwendungen → Versionen und Software → Schwachstellen (CVE)` fordert den Download sofort an.
- Verschwindet ein Produkt aus dem Inventar, wird seine Datenbank gelöscht.
- Ein Administrator kann dort den Download ausschalten, das Intervall ändern und einen NVD-API-Schlüssel eingeben (ohne Schlüssel ist der Download langsamer, funktioniert aber).

## Systempakete: Debian, Ubuntu, RHEL, CentOS, AlmaLinux und Rocky Linux

Distributionen beheben Fehler, ohne die Versionsnummer des Programms zu ändern (Apache 2.4.62 aus Debian enthält Fixes aus neueren Versionen), ein Vergleich mit NVD würde daher Fehlalarme liefern. Deshalb werden Hosts mit diesen Distributionen anders geprüft: **Die Liste der installierten Pakete wird mit der Fix-Datenbank der Distribution selbst verglichen**. Das Ergebnis sind die Schwachstellen, für die die Distribution bereits einen Fix veröffentlicht hat, der auf dem Host noch nicht installiert ist – also genau das, was ein Systemupdate beseitigt.

| Distribution | Quelle | Hinweise |
|---|---|---|
| Debian (im Security Tracker vorhandene Releases: stable, oldstable, testing) | Debian Security Tracker | Abgleich über das Quellpaket; der Kernel wird anhand des neuesten installierten Pakets `linux-image-…` bewertet |
| Ubuntu (Releases, für die Canonical OVAL-Daten veröffentlicht) | Ubuntu Security (OVAL) | die CVSS-Bewertung steht in der Datenbank; mit „Ubuntu Pro (ESM)“ gekennzeichnete Fixes erfordern ein Pro-Abonnement; **der Kernel wird nicht bewertet** |
| RHEL und CentOS (ohne CentOS Stream), Releases 5–10 | Red Hat Security (OVAL) – RHSA-Sicherheitshinweise | CVSS-Bewertung und Nummer des Sicherheitshinweises stehen in der Datenbank; der Kernel wird anhand des neuesten installierten Pakets `kernel` bewertet; Pakete aus Modulen (AppStream) werden nur mit Fixes ihres eigenen Streams verglichen |
| Rocky Linux, Releases 8–10 | Red Hat Security (OVAL) – dieselbe Datenbank wie für RHEL | Rocky ist ein neu gebautes RHEL mit denselben Paketversionen; die eigenen Datenbanken sind unvollständig oder werden nicht aktualisiert (siehe unten). Ein Fix erreicht Rocky meist einige Tage nach Red Hat |
| AlmaLinux, Releases 8–10 | AlmaLinux Errata (OVAL) – ALSA-Sicherheitshinweise | eigene Datenbank von AlmaLinux mit Nummer des Sicherheitshinweises und Schweregrad; die numerische CVSS-Bewertung ergänzt die Option zum Abruf von NVD |

- Die Datenbanken werden **vollständig** heruntergeladen und lokal abgeglichen – die Paketliste des Hosts wird nirgendwohin gesendet.
- Erforderlich ist eine Paketliste aus einem Scan (Agent oder SSH). Das Release wird am Codenamen (`trixie`, `jammy`) erkannt, den der Agent meldet.
- **Ein älterer Agent** meldet keine Quellpakete (Debian) und keine Paketmodule (RHEL, AlmaLinux und Rocky Linux ab 8) – das Ergebnis ist dann unvollständig, und das Fenster weist darauf hin. Laden Sie den aktuellen Agenten unter `Scan-Agenten` herunter. Ein Scan über SSH verwendet immer den aktuellen.
- Das Fenster zeigt einen fertigen Befehl an: `sudo apt update && sudo apt upgrade` (RHEL / CentOS: `sudo yum update`, ab Release 8 sowie für AlmaLinux und Rocky Linux: `sudo dnf upgrade`) oder das Update ausgewählter Pakete. Nach einem Update des Kernels oder von Bibliotheken müssen Dienste oder der Host neu gestartet werden. Die Liste wird nach dem nächsten Scan aktualisiert.
- Ein Host, dessen Kernel lange nicht aktualisiert wurde, hat Tausende von Einträgen (jeder Kernel-Fix ist eine eigene CVE-Nummer). Das Fenster zeigt die 150 schwersten, die Übersicht 600; der vollständige Satz ist über die API verfügbar.
- Ein Container ohne eigenen Kernel erhält keine Kernel-Schwachstellen, auch wenn die Header installiert sind (`linux-libc-dev`).

### RHEL und CentOS nach dem Supportende

CentOS ist ein neu gebautes RHEL mit denselben Paketversionen, daher gelten die Sicherheitshinweise von Red Hat auch dafür. Für ein Release nach dem Supportende (z. B. CentOS 7 und RHEL 7 seit dem 30. Juni 2024) wird eine Datenbank heruntergeladen, die auch Fixes enthält, die nur im **kostenpflichtigen Add-on ELS** veröffentlicht wurden. So sehen Sie Schwachstellen, die ein normales Update nicht beseitigt:

- eine Schwachstelle mit dem Hinweis **„kein Fix für CentOS“** – Red Hat hat sie behoben, aber nur in ELS; CentOS hat diesen Fix nicht erhalten. Sie zählt für den Status, weil der Host verwundbar ist. Nur eine Migration des Systems oder kostenpflichtige Fixes beseitigen sie.
- eine Schwachstelle mit dem Hinweis **„Fix nur in ELS“** (RHEL) – für die Installation ist ein ELS-Abonnement nötig.
- das Fenster gibt an, wie viele Schwachstellen `sudo yum update` beseitigt und wie viele bleiben.

Pakete, die CentOS mit `.centos` in der Release-Nummer neu baut (z. B. `httpd`, `dhcp`), werden nach Angleichung der Nummerierung an RHEL verglichen. Weicht die Nummerierung stärker ab, erhält die Schwachstelle den Hinweis „zu prüfen“.

### AlmaLinux und Rocky Linux

Beide Systeme sind ein neu gebautes RHEL, werden aber anhand verschiedener Quellen geprüft:

- **AlmaLinux** hat eine eigene vollständige Datenbank mit Sicherheitshinweisen (ALSA) im selben Format wie Red Hat – der Host wird direkt damit verglichen, und das Fenster verlinkt auf `errata.almalinux.org`.
- **Rocky Linux** wird anhand der **Red-Hat-Datenbank** bewertet. Die eigene OVAL-Datei des Rocky-Projekts wurde seit März 2025 nicht aktualisiert, und im Export der Sicherheitshinweise fehlen einige Pakete – in einem Test mit derselben Paketliste wurden 266 Schwachstellen gefunden, mit der Red-Hat-Datenbank 373. Die Red-Hat-Datenbank ist vollständig, und die Paketversionen sind dieselben.
- Folge für Rocky: Einige Tage nach Veröffentlichung eines Red-Hat-Sicherheitshinweises kann das Fenster einen Fix anzeigen, den Rocky noch nicht veröffentlicht hat. Findet `sudo dnf upgrade` keine neuere Version, warten Sie und versuchen Sie es erneut.
- Pakete aus Modulen (AppStream) haben bei Rocky eine andere Build-Nummer als bei RHEL (`…module+el8.10.0+1234+abcd`). Diese Nummer wird beim Vergleich ignoriert; maßgeblich sind Version und Release des Pakets.
- CentOS Stream wird nicht geprüft – es hat keine eigenen Sicherheitshinweise, und seine Pakete sind RHEL voraus.

### Schweregrad von Schwachstellen in Paketen

Ubuntu und Red Hat geben in ihren Datenbanken eine CVSS-Bewertung an, AlmaLinux einen Schweregrad (kritisch / hoch / mittel / niedrig) ohne Zahlenwert. **Debian gibt keine Bewertungen an** – seine Schwachstellen haben daher den Status Warnung und nur dann Alarm, wenn sie auf der CISA-KEV-Liste stehen (bei realen Angriffen ausgenutzt; die Liste wird zusammen mit den Datenbanken heruntergeladen).

Ein Administrator kann die Option **„Bewertung (CVSS) und vollständige Beschreibung der in Paketen gefundenen Schwachstellen von NVD abrufen“** aktivieren (`Versionen und Software → Schwachstellen (CVE)`). Dann fragt das System für jede gefundene Schwachstelle bei NVD anhand der Nummer an und erhält Bewertung, Beschreibung und Links – hohe und kritische Schwachstellen werden zu Alarmen.

> Bei aktivierter Option wird die **CVE-Nummer** jeder gefundenen Schwachstelle an NVD gesendet (ohne Hostnamen, Pakete und Versionen). Die Option ist standardmäßig ausgeschaltet. Ohne NVD-API-Schlüssel werden bis zu 60 Einträge pro Stunde abgerufen, mit Schlüssel bis zu 300; Programme und Bibliotheken zuerst, der Kernel zuletzt.

## System ohne Herstellersupport

Ein System, für das der Hersteller keine Sicherheitsfixes mehr veröffentlicht, ist unabhängig von der Liste der Schwachstellen ein Risiko: Neue Fehler werden darin schlicht nicht mehr behoben. Deshalb gilt:

- **nach dem Supportende** erhält das Gerät eine Warnung (mindestens den Status Warnung) und eine Sanduhr neben der CVE-Markierung;
- **bis zu einem halben Jahr vor dem Ende** zeigt das Fenster einen Hinweis mit Datum – ohne Einfluss auf den Status;
- das Fenster nennt das Datum, ab dem es keine Fixes mehr gibt, das Risiko und was zu tun ist (Migration, kostenpflichtiger erweiterter Support und bis wann er verfügbar ist);
- die Warnung kann wie eine Schwachstelle bewertet werden („Anderweitig abgesichert“, „Risiko akzeptiert“) – immer für ein einzelnes Gerät;
- in der Schwachstellenübersicht gibt es die Karte **Systeme ohne Herstellersupport** mit einer Liste dieser Geräte.

Der Kalender ist integriert und umfasst: CentOS, CentOS Stream, RHEL, AlmaLinux, Rocky Linux, Debian, Ubuntu, Windows Server, Windows 7–10 und VMware ESXi. Berücksichtigt wird ein durch einen Scan bestätigtes oder manuell eingetragenes System – die Gastbezeichnung vom Hypervisor genügt nicht. Windows-LTSC- / IoT-Versionen haben eigene Termine und werden nicht bewertet.

## Das Detailfenster

Für jede geprüfte Komponente (System, Programm) listet das Fenster die Schwachstellen auf, beginnend mit der schwersten. Eine aufgeklappte Schwachstelle hat drei Teile:

- **Was ist das für eine Schwachstelle** – Beschreibung aus NVD, der Debian-Datenbank oder einem Sicherheitshinweis von Red Hat oder AlmaLinux, Art des Fehlers und Links zum vollständigen Eintrag (NVD, Debian Security Tracker, Ubuntu Security, Red-Hat-Datenbank).
- **Worin besteht das Risiko** – Schweregrad auf einer Skala von 0 bis 10, Angaben zur aktiven Ausnutzung (CISA-KEV-Liste) und eine verständliche Beschreibung: von wo ein Angriff kommen kann, ob eine Anmeldung und die Mitwirkung eines Benutzers nötig sind und welche Folgen er hat.
- **So beseitigen Sie sie** – die Version, auf die aktualisiert werden soll (bei Paketen: Paketname, Version mit dem Fix, ein Befehl mit `apt`, `yum` oder `dnf` und die Nummer des Sicherheitshinweises von Red Hat oder AlmaLinux), die Empfehlung der CISA und Links zum Sicherheitshinweis, Fix oder Workaround des Herstellers.

## „Zu prüfen“

Manche Zuordnungen sind nicht sicher und werden mit Angabe des Grundes als „zu prüfen“ gekennzeichnet:

- der NVD-Eintrag nennt „alle Versionen“ und hat seit Jahren keine korrigierte Version – meist ein nie vervollständigter Eintrag,
- NVD gibt statt einer Versionsnummer ein Datum an,
- die Schwachstelle betrifft nur bestimmte Modelle oder Konfigurationen,
- bekannt ist nur die Versionslinie, nicht der Patch-Level (z. B. ESXi mit Patches – NVD beschreibt sie mit den Namen der Sicherheitshinweise, nicht mit Build-Nummern).

Solche Einträge ergeben den Status Warnung, bis Sie sie bewerten.

## Schwachstelle bewerten

Nach der Prüfung kann eine Schwachstelle als **Betrifft dieses Gerät nicht**, **Anderweitig abgesichert** oder **Risiko akzeptiert** gekennzeichnet werden, mit einer kurzen Begründung. Sie beeinflusst dann den Status nicht mehr, bleibt aber mit Entscheidung, Autor und Datum sichtbar.

- Mit **für alle Geräte** wird eine einzige Entscheidung für das gesamte Inventar gespeichert – nützlich, wenn der NVD-Eintrag veraltet ist.
- Die Auswahl des leeren Eintrags nimmt die Entscheidung zurück.

## Was der Status nicht abdeckt

| Was | Warum |
|---|---|
| Pakete anderer Distributionen (CentOS Stream, Oracle Linux, Fedora, SUSE, Alpine…) | Distributionen beheben Fehler, ohne die Versionsnummer des Programms zu ändern, ein Vergleich mit NVD würde daher Fehlalarme liefern; ihre Fix-Datenbanken werden noch nicht unterstützt (das Supportende des Systems wird geprüft) |
| Schwachstellen ohne veröffentlichten Fix | der Status zeigt, was der Hersteller der Distribution bereits behoben hat; Schwachstellen, für die es noch keinen Fix gibt (oder die als unwichtig eingestuft wurden), zählen nicht |
| RHEL-Releases mit verlängertem Zyklus (EUS, E4S, AUS) | der Vergleich betrifft die Hauptlinie des Releases; bei einem Host, der auf einem älteren Nebenrelease gehalten wird, kann das Ergebnis zu hoch sein |
| Ubuntu-Kernel | Canonical beschreibt ihn mit einem Test des laufenden Kernels, den der Scan nicht erfasst |
| Pakete von außerhalb der Distribution (fremde Repositorys, EPEL, .deb- / .rpm-Dateien von Herstellern) | die Datenbank der Distribution kennt sie nicht |
| Windows-System | die Bewertung erfordert den Stand der installierten Updates, den der Scan nicht erfasst (unter Windows installierte Programme werden geprüft) |
| Nur vom Hypervisor bekannte VMs | keine Systemversion vorhanden – ein Scan der VM selbst ist nötig |
| Produkte außerhalb der Liste | geprüft werden: RouterOS, Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, FortiManager, FortiAnalyzer, Junos, ESXi, Proxmox VE und Programme wie Apache, nginx, PHP, MySQL, MariaDB, PostgreSQL, OpenSSL, OpenSSH, Docker, VMware Tools |

Programme unter Linux werden in NVD geprüft, wenn sie nicht aus einem Paket der Distribution stammen (aus dem Quellcode kompiliert, Image des Herstellers); Pakete von Debian, Ubuntu, RHEL, CentOS, AlmaLinux und Rocky Linux werden anhand der Fix-Datenbank der Distribution bewertet.

## Das Menü „Schwachstellen“

Das Menü **Schwachstellen** sammelt die Schwachstellen aller Geräte, die Sie sehen. Das Käfer-Symbol in der oberen Leiste zeigt die Zahl der schwerwiegenden (Alert), unbearbeiteten Einträge; sie wird alle paar Minuten aktualisiert.

- **Unbearbeitet** – Einträge ohne Entscheidung sowie als „Wird behoben“ markierte. Eine Zeile ist eine Schwachstelle in einem Produkt und einer Version mit den betroffenen Geräten.
- **Bearbeitet** – Einträge mit Entscheidung: Status, Kommentar, wer und wann.
- Filter: Suche nach CVE, Produkt und Gerät, Schwere, Geräteart, Gerät und „nur KEV“.

Mit markierten Zeilen können Sie gesammelt:

- **einen Status setzen**: Wird behoben, Manuell behoben, Nicht betroffen, Anderweitig abgesichert, Risiko akzeptiert (außer beim ersten ist ein Kommentar nötig),
- **eine Behebungsaufgabe anlegen** mit Projekt, Person und Termin, verknüpft mit den Geräten,
- Einträge **zurück** zu unbearbeitet setzen.

Die Änderung gilt für die Geräte der markierten Zeilen, die Sie bearbeiten dürfen. Erkennt ein Scan eine Schwachstelle nicht mehr (nach einem Update), verschwindet der Eintrag aus beiden Listen. „Wird behoben“ ändert den Gerätestatus nicht.

**Manuell behoben** gilt bis zum nächsten Scan des Geräts. Erkennt ein neuerer Scan die Schwachstelle weiterhin, kommt der Eintrag zu den unbearbeiteten zurück, mit dem Hinweis „nach der Behebung weiterhin erkannt“. Bei einer Fehlerkennung (z. B. Korrektur ohne Versionsänderung) wählen Sie „Nicht betroffen“ oder „Anderweitig abgesichert“ – diese Entscheidungen gelten auch nach späteren Scans.

Heruntergeladene Datenbanken und Einstellungen: `Anwendungen → Versionen und Software → Schwachstellen (CVE)`. Dieselben Daten liefert die [API](help:api): `GET /vulnerabilities`.

Ein physischer Server mit Hypervisor hat keine eigene Systembewertung – siehe Hypervisor.

## Kostenpflichtige Korrekturen und Proxmox

Schwachstellen, die nur im kostenpflichtigen Support behoben sind (Ubuntu Pro, ELS), lassen sich ausblenden: **Versionen und Software → Schwachstellen**, Schalter „Schwachstellen anzeigen, die nur im kostenpflichtigen Support behoben sind“. Ein Host mit Paketen aus Ubuntu Pro zeigt sie immer.

Debian-Pakete auf einem Proxmox-VE-Host werden beim physischen Server geprüft (ein Scan mit Paketliste ist nötig). Der Proxmox-Kernel (pve-kernel) wird nicht bewertet.

Beim Proxmox-VE-Hypervisor wird nur Proxmox selbst bewertet; Programme aus Debian-Paketen (z. B. OpenSSH) werden beim physischen Server bewertet, wenn er eine Paketliste gesendet hat.
