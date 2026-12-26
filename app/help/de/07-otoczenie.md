# Umgebungsscan und entdeckte Hosts
<!-- grupa: Scannen | opis: Hosts, die gescannte Geräte im Netzwerk sehen – was über sie bekannt ist und wie daraus Inventarelemente werden. -->

Jedes gescannte Gerät kennt seine Umgebung: ARP-Tabelle, DHCP-Leases, MAC-Tabelle, LLDP-/CDP-Nachbarn. Der Umgebungsscan prüft diese Hosts und sammelt sie in der Liste `Netzwerk → Entdeckte Hosts`.

## So funktioniert es

Ein Gerät mit aktivierter Option „Dieses Gerät für den Umgebungsscan verwenden“ (standardmäßig aktiviert) führt nach jedem Scan Folgendes aus:

- es **sendet einen Ping an die Broadcast-Adresse** seiner Netzwerke und liest die ARP-Tabelle erneut – so werden Hosts sichtbar, mit denen das Gerät lange nicht kommuniziert hat (Linux, Proxmox, ESXi, MikroTik, Cisco, FortiGate – jedes mit seinem eigenen Befehl; Windows liest nur `arp -a`). Das betrifft IPv4-Netzwerke der Größe /30 bis /16, höchstens 8 Netzwerke pro Gerät; deaktivieren können Sie es in den [Einstellungen](help:ustawienia),
- es **pingt von sich aus** die Hosts an, die es selbst sieht (MikroTik, Linux, Proxmox, ESXi, FortiGate über SSH oder Telnet),
- das Portal – oder eine Sonde – **prüft typische TCP-Ports** (36 Ports, höchstens 40 Hosts pro Durchlauf, jede Adresse höchstens alle 12 Stunden),
- das System **vermutet Art und System** des Hosts anhand von TTL, offenen Ports, Bannern, Name und Hersteller der Netzwerkkarte.

> Der normale Scan ist bewusst schonend: Er durchsucht keine ganzen Subnetze, verwendet kein UDP und meldet sich nirgends an. Eine genauere Erkennung liefert der Tiefenscan – er wird für ausgewählte Hosts gesondert aktiviert.

Ein offener Port **902 (vmware-auth)** bedeutet einen VMware-ESXi-Hypervisor, auch wenn die übrigen Anzeichen (SSH, TTL 64) auf Linux hindeuten. Ausnahme: ein Host mit Windows-Ports – dort ist 902 VMware Workstation.

## Erkennung über Zertifikat und MAC-Adresse

Hat ein Host einen offenen Webport, liest das Portal – oder die Sonde bzw. der Relay-Agent, der die Ports geprüft hat – das, was das Gerät selbst angibt:

- **443 und 8443** – das TLS-Zertifikat (Name CN, Organisation O, Einheit OU, Aussteller); sagt das Zertifikat nichts, auch den Header `Server` und den Seitentitel über HTTPS,
- **80 und 8080** – den Header `Server`, den Namen aus dem Anmeldefenster und den Seitentitel.

Das Ergebnis steht in der Spalte mit dem Port-Banner. Die Organisation „Fortinet“ bedeutet ein Fortinet-Gerät, ein CN mit `FGT` am Anfang ein FortiGate (`FAZ` – FortiAnalyzer, `FMG` – FortiManager, `FAP` – FortiAP). Erkannt werden u. a. Fortinet, MikroTik, Cisco, Aruba, Huawei, Digi, Palo Alto, TP-Link, VMware, Proxmox, Juniper, Ubiquiti, Sophos, SonicWall, Synology, QNAP, Dell iDRAC und HPE iLO. Das Zertifikat ist die Antwort des Geräts selbst und bestimmt **Hersteller, System und Art** stärker als TTL, Ports oder der Kartenhersteller.

Ein Host ohne Namen erhält den Namen aus dem CN des Zertifikats (z. B. die Seriennummer des FortiGate), außer es ist eine IP-Adresse, ein Name mit Stern oder ein Standardname (`localhost`, selbstsigniertes Cisco-Zertifikat, Anmeldedomains von Heimroutern).

Gibt es keinen Webport oder sagt er nichts, bleibt die **MAC-Adresse**: Das Portal kennt Kartenpräfixe aus dem öffentlichen IEEE-Register für einige Dutzend Hersteller von Netzwerktechnik, Servern, Virtualisierung, Druckern, Kameras und IoT. Der Kartenhersteller deutet die Art an (z. B. Fortinet und Palo Alto – Firewall, MikroTik, Juniper und Digi – Router), ist aber das schwächste Indiz.

## Netzwerke hinter einem Router (zusätzliche Netzwerke)

Ein per SSH gescanntes Gerät (Linux, Proxmox) kann selbst Netzwerke durchsuchen, zu denen es eine Route hat, auch wenn Portal und Relay-Agent keine haben. Beispiel: Portal → Relay-Agent → Rechner `10.0.0.4` → NAT-Router → Netzwerk `192.168.10.0/24`. Nur der Rechner `10.0.0.4` erreicht dieses Netzwerk.

1. **Scan-Agenten** → Gerät bearbeiten (hier `10.0.0.4`).
2. Im Feld **Zusätzliche Netzwerke, die von diesem Gerät aus durchsucht werden** die Netzwerke eintragen, eines pro Zeile, z. B. `192.168.10.0/24`.
3. Speichern. Bei jedem Scan dieses Geräts (vom Portal, von einer Sonde oder über einen Relay-Agenten) pingt das Gerät selbst jede Adresse an und prüft dann gängige TCP-Ports der Hosts, die geantwortet haben. Unter dem Feld stellst du **Prozesse gleichzeitig** ein (mehrere Prozesse, jeder auf anderen Adressen, über eine SSH-Verbindung – kein Host wird zweimal geprüft) und **Höchstens alle** (ist seit der letzten Durchsuchung weniger Zeit vergangen, überspringt der Scan sie; 0 = bei jedem Scan). Leere Felder nehmen die Standardwerte aus den Einstellungen.

Die Hosts landen unter **Entdeckte Hosts**, ihre Ports haben die Quelle „Gerät NAME“. Erlaubt sind IPv4-Netze (auch intern genutzte öffentliche Adressen) von /16 bis /32, insgesamt bis zu 65.536 Adressen pro Gerät. Mit `fping` auf dem Gerät dauert ein /16-Netz etwa eine Minute, ohne einige Minuten. Der Ping hat ein Limit von 7 Minuten; was nicht fertig wird, steht in den Hinweisen des Scans. Ports prüft `bash` (`/dev/tcp`) oder `nc`, höchstens 128 Hosts pro Scan. MAC-Adressen gibt es nicht (sie gelangen nicht durch einen Router), und Hosts, die nicht auf Ping antworten, findet das Gerät nicht. Auf offenen Ports liest das Gerät außerdem das Banner des Dienstes (z. B. die SSH-Version), das TLS-Zertifikat (`openssl`) und die Webseite (`curl`, ohne curl `openssl`, `bash` oder `nc`). So werden der Name aus dem Zertifikat, der Hersteller und die Geräteart genauso erkannt wie beim Scan vom Portal.

### Verbindung über ein Gerät (Hop)

Hosts in einem solchen Netzwerk kannst du auch mit Anmeldung scannen und eine Konsole zu ihnen öffnen – über dasselbe Gerät:

1. **Scan-Agenten** → **Gerät hinzufügen**: die Adresse des Hosts hinter dem Router (z. B. `192.168.10.20`), der Typ, eine SSH-, Telnet- oder SNMP-Verbindung sowie Login und Passwort dieses Hosts.
2. Wähle im Feld **Verbindung über Gerät (Hop)** das Zwischengerät (hier `10.0.0.4`).
3. Speichere und klicke auf **Aktualisieren**.

Der Scanner meldet sich zuerst an `10.0.0.4` an und geht von dort weiter: SSH über einen SSH-Tunnel, Telnet über eine Portweiterleitung und SNMP über ein kurzes Python-Skript, das nur während des Scans auf `10.0.0.4` läuft (`python3` erforderlich). Gescannt wird vom selben Scanner wie das Zwischengerät (Portal, Sonde oder Relay-Agent), das Feld „Gescannt von“ wird dann ignoriert. Zwischengerät kann ein per SSH gescannter Linux- oder Proxmox-Host sein, der sich nicht selbst über ein anderes Gerät verbindet.

Die SSH- und Telnet-Konsolenschaltflächen eines solchen Hosts tragen den Zusatz „über NAME“. Dasselbe gilt für Hosts aus zusätzlichen Netzwerken. Am Zwischengerät meldet sich das Portal (oder der Relay-Agent) mit den dort gespeicherten Zugangsdaten an; Login und Passwort des Hosts gibst du wie gewohnt im Terminal ein. Über ein von einer Sonde gescanntes Gerät funktioniert die Konsole nicht. Über einen Relay-Agenten funktioniert außerdem SNMP v3 nicht.

## Tiefenscan

Der Tiefenscan untersucht einen einzelnen Host gründlich über das Netzwerk. Jeder Host hat die Einstellung **Tiefenscan** – standardmäßig „Nein“.

| Funktion | Woher die Angaben stammen |
|---|---|
| prüft rund 200 TCP-Ports und liest die Begrüßungen der Dienste | eingebaute Prüfung – funktioniert immer |
| ruft die Startseite von Webdiensten ab: Server, Titel, Zertifikat | eingebaute Prüfung |
| fragt die VMware-Schnittstelle nach genauer Version und Build-Nummer von ESXi / vCenter | eingebaute Prüfung (Angaben ohne Anmeldung verfügbar) |
| prüft SNMP: Versionen v1 / v2c / v3 und die Gerätebeschreibung | eingebaute Prüfung; die zu prüfenden *Community*-Namen legen Sie in den Einstellungen fest |
| erkennt die Versionen von Diensten auf den 1000 häufigsten Ports (`nmap -sV`) und das System anhand der Antworten auf Pakete (`-O --osscan-guess`) | nmap – nur, wenn es im Anwendungs-Image enthalten ist |

So verwenden Sie ihn:

- **Die Spalte „Tiefenscan“** in der Liste: Das Kontrollkästchen schaltet die Wiederholung für den Host ein oder aus, daneben sehen Sie den Status (in der Warteschlange, läuft, Datum des letzten Scans).
- **Gesammelt**: Zeilen auswählen → „Sammeländerung“ → „Tiefenscan – aktivieren / deaktivieren / jetzt ausführen“.
- **Jetzt Tiefenscan starten**: eine Schaltfläche in der Zeile, auf der Seite des Hosts und auf der Seite des Inventarelements auf der Registerkarte **Ports** – ein einmaliger Scan, unabhängig von der Einstellung.
- Das Ergebnis (Ports mit Programmversionen, Webseiten, SNMP, erkanntes System mit Begründung) steht auf der Seite des Hosts und auf der Registerkarte „Ports“ des Elements. Die Ports kommen außerdem mit dem Beobachtungspunkt „Tiefenscan (SIEMDB-Portal)“ in die Portliste.

Das erkannte System ersetzt die gewöhnliche Vermutung, außer Sie haben sie selbst bestätigt oder der Host ist ein bereits gescanntes Inventarelement. Am meisten zählt, was das Gerät über sich selbst angibt (VMware, SNMP), danach die erkannten Dienste und zuletzt der Fingerprint des Netzwerk-Stacks – dieser kann täuschen (ESXi sieht aus wie FreeBSD).

**Erkanntes SNMP.** Wenn ein Host auf SNMP v1 / v2c mit einem der geprüften *Community*-Namen geantwortet hat (standardmäßig `public`; die Liste legen Sie in den Einstellungen fest) und noch nicht gescannt wird, erscheint in der Liste das Kennzeichen **SNMP?**, und die Seite des Hosts fragt, ob er zu `Scan-Agenten` hinzugefügt werden soll. Nach einem Klick auf „Ja, zum Scannen über SNMP hinzufügen“ entsteht ein über SNMP gescanntes Gerät (der Typ wird anhand der Beschreibung gewählt: Cisco, MikroTik, FortiGate oder ein anderes Netzwerkgerät), und der erste Scan startet sofort. Ohne Klick wird nichts hinzugefügt. Für Hosts, die im Inventar ein Server oder eine virtuelle Maschine sind, schlägt das Portal das nicht vor – der SNMP-Scanner beschreibt Netzwerkgeräte.

**Erkennung anhand von Zertifikat und SNMP.** Der Tiefenscan liest den Produktnamen aus dem TLS-Zertifikat (z. B. `OU = FortiAnalyzer`) und aus der SNMP-Beschreibung, sodass ein Gerät wie FortiAnalyzer sein System und seine Art ohne manuelle Korrektur erhält. Der Hersteller allein (z. B. „Fortinet“) ohne Produktnamen legt nur das System fest, nicht die Art. Bei einer virtuellen Maschine, deren Daten nur vom Hypervisor stammen (ohne Agentenscan), hat das Ergebnis des Tiefenscans Vorrang; eine manuelle Bestätigung geht weiterhin vor.

**Mit Daten aus dem Tiefenscan überschreiben.** Wenn ein Host ein Element im Inventar hat und System und Art aus dem Scan stammen sollen, gibt es auf der Seite des Hosts die Schaltfläche „Mit Daten aus dem Tiefenscan überschreiben“ (erfordert ein Scan-Ergebnis). Sie öffnet ein Fenster, in dem Sie nur die Felder sehen, die von den aktuellen abweichen (System, Art, Hersteller aus SNMP, Hostname aus SNMP) – der aktuelle Wert neben dem Wert aus dem Scan. Der Hersteller (aus SNMP oder aus dem Feld O= im TLS-Zertifikat) wird automatisch eingetragen, wenn der Eintrag noch keinen hat; die Seite des Hosts zeigt Hersteller und Modell getrennt. Ausgewählte Felder erhalten den Wert aus dem Scan, nicht ausgewählte bleiben unverändert; das Inventar setzt diese Daten nicht mehr zurück. Die Schaltfläche „Zurück zu den Inventardaten“ stellt die Daten aus dem Inventar wieder her. Das Überschreiben betrifft nur den Eintrag in der Liste der entdeckten Hosts – das Inventarelement selbst (z. B. eine virtuelle Maschine) wird nicht geändert.

Der Tiefenscan läuft in eigenen Prozessen, parallel zu den normalen Scans. Die Anzahl der Prozesse, das Wiederholungsintervall und das Zeitlimit pro Host legen Sie in den [Einstellungen](help:ustawienia) fest. Hosts mit „Ja“ werden im eingestellten Abstand von Tagen erneut gescannt, ignorierte nie.

> Der Tiefenscan ist im Netzwerk und in den Logs der gescannten Geräte deutlich sichtbar (Hunderte Verbindungen in kurzer Zeit). Aktivieren Sie ihn für Geräte, die Sie verwalten. Er funktioniert nur für normale IPv4-Hostadressen, ändert nichts und versucht nicht, sich anzumelden.

## Liste der entdeckten Hosts

Die Liste öffnet sich auf der Registerkarte **Alle**; die übrigen Registerkarten schränken sie auf neue (unbekannte) Hosts, Hosts im Inventar und ignorierte ein.

Die Spalten zeigen Adresse, MAC und Hersteller, den Namen (aus DHCP, DNS, ARP-Kommentaren), die vermutete Art und das System, das Ping-Ergebnis, offene Ports, welches Gerät den Host sieht, sowie die Zuweisung zu Firma, Projekt und Tags.

Mit einem Host können Sie Folgendes tun:

| Aktion | Wirkung |
|---|---|
| Vermutung bestätigen | Art und System werden gemerkt – weitere Scans überschreiben sie nicht |
| Inventarelement erstellen | es entsteht ein Netzwerkgerät, ein Server oder eine VM mit den Daten des Hosts |
| Mit vorhandenem Element verknüpfen | der Host wird einem Element zugeordnet, das bereits im Inventar ist |
| Ignorieren | der Host verschwindet aus der Liste der „neuen“ und wird nicht mehr geprüft |
| Jetzt Tiefenscan starten | ein einmaliger gründlicher Scan des Hosts – siehe „Tiefenscan“ |
| Zum Scannen hinzufügen | nach Eingabe von Benutzername und Passwort kommt der Host in „Scan-Agenten“ (SSH, Telnet, SNMP oder API). Typ und Verbindung werden vorgeschlagen, „Wer scannt“ und Hop danach, wer den Host erkannt hat: ein Host aus dem zusätzlichen Netz eines Linux- / Proxmox-Geräts verbindet sich über dieses Gerät, ein von einem Relay-Agenten oder einer Sonde gesehener Host – über denselben Scanner |

- Ein Doppelklick auf „Vermutung“ öffnet ein Fenster zum schnellen Bestätigen oder Korrigieren von Art und System.
- Mehrere Hosts auf einmal: Wählen Sie die Zeilen aus und verwenden Sie „Sammeländerung“. Die Operation **Scan-Zugang – hinzufügen** fügt alle ausgewählten Hosts mit demselben Benutzernamen und Passwort hinzu; Scanner und Hop wählt sie für jeden einzeln, wie das Einzelformular. Bereits gescannte Hosts bleiben unverändert.

### Nach dem Hinzufügen zum Scannen

- Wenn der Scan erfolgreich ist, verweist der Host sofort auf das daraus erstellte Element (VM, Server, Gerät) und wechselt auf die Registerkarte „Im Inventar“. Ports und früher vergebene Zuweisungen gehen auf dieses Element über.
- Der Abschnitt „Scannen dieses Hosts“ in den Details zeigt den Status des letzten Scans. Beim Status **„letzter Scan mit Hinweisen“** steht der Text der Hinweise darunter (z. B. Scan ohne root-Rechte), und die Schaltfläche **Log des letzten Scans** öffnet den vollständigen Ablauf unter „Scan-Agenten“.
- Die Spalte **CVE** in der Liste und die Zeile „Schwachstellen (CVE)“ in den Details zeigen den Status des Elements, zu dem der Host gehört – siehe [Schwachstellen (CVE)](help:podatnosci). Der Umgebungsscan allein kennt keine Softwareversionen, deshalb hat ein Host ohne Element keinen Status.

## Ein Host, der bereits im Inventar ist

Gehört ein entdeckter Host zu einem bereits gescannten Element (SSH, Telnet, API, SNMP oder Agent), sind keine Vermutungen nötig:

- System, Art, **Hersteller und Modell** stammen vom Element und tragen das Kennzeichen „sicher“ mit der Quelle (z. B. „Gerätescan“),
- solche Daten ersetzen auch eine manuelle Bestätigung – es ist die Antwort des Geräts selbst, die bei jedem Scan aktualisiert wird,
- ein Host ohne Namen erhält den Namen des Elements.
- Ausnahme: Eine virtuelle Maschine, die nur vom Hypervisor bekannt ist (ohne Agentenscan), überschreibt keine manuelle Bestätigung – z. B. MikroTik CHR, das ESXi als „Other Linux“ meldet.

**Router auf einer virtuellen Maschine.** Wenn Sie einen mit einer virtuellen Maschine verknüpften Host als Router, Switch oder Firewall speichern, wandert er zu den **Netzwerkgeräten**: Das Portal verknüpft ihn mit dem Gerät mit derselben Verwaltungsadresse oder legt ein neues an (benannt wie die Maschine). Die Maschine bleibt im Inventar, da sie weiterhin auf dem Hypervisor läuft, und beide Elemente erhalten in den Notizen einen Verweis aufeinander. Für einen früher so gespeicherten Host gibt es die Schaltfläche **Zu den Netzwerkgeräten verschieben**.

**Host samt Inventar löschen.** Hat der Host ein verknüpftes Element oder gibt es im Inventar Elemente mit seiner IP-Adresse (virtuelle Maschine, Netzwerkgerät, Server, Hypervisor), öffnet die Schaltfläche **Host löschen** ein Fenster mit ihrer Liste. Die markierten Elemente werden zusammen mit dem Host dauerhaft gelöscht, jedes mit allem, was nur zu ihm gehört; entfernen Sie das Häkchen bei denen, die bleiben sollen. Eine virtuelle Maschine kehrt beim nächsten Hypervisor-Scan zurück, wenn sie dort noch existiert.

**Sammellöschung – ein sauberer Neuanfang nach geänderter Adressierung.** Hosts in der Liste markieren (gern alle) und in den Sammeländerungen **Hosts und alles Zugehörige löschen** wählen. Zuerst öffnet sich eine Vorschau; vor der Bestätigung verschwindet nichts. Gelöscht werden: die Host-Einträge; Inventarelemente mit diesen Adressen (Netzwerkgeräte, Server, Hypervisoren samt Maschinen, virtuelle Maschinen – jedes lässt sich abwählen); Scanzugänge mit Login und Passwort; Zugangsdaten auf Relay-Agenten; Berichte installierter Agenten (der alte Agent wird gesperrt, damit er nicht mit der alten Adressierung zurückkommt); Hosts, die nur von den zu löschenden Geräten erkannt wurden; IP-Adresseinträge und Netze, in denen nichts übrig bleibt. Ein Relay-Agent auf einem gelöschten Host wird nur angeboten und ist standardmäßig nicht markiert, weil ohne ihn nicht weiter gescannt werden kann. Vor einer großen Löschung eine Datenbanksicherung anlegen.

Hersteller und Modell stehen unter Art und System in der Liste und auf der Seite des Hosts. Der Hersteller der Netzwerkkarte (aus der MAC-Adresse) bleibt bei der MAC-Adresse.

## Host-Karte

Ein Klick auf einen Host öffnet seine Karte statt der Liste (zurück mit der Schaltfläche „Entdeckte Hosts“). Der erste Tab **Host** enthält die Erkennungsdaten: Adresse, MAC, System und Art, Ports, Beobachtungen, Bestätigung, Zuordnung, Tiefenscan und Konsole.

Ist der Host mit einem Inventarelement verknüpft, folgen **die Tabs dieses Elements** – dieselben wie auf seiner Karte: Daten und Bearbeitung, Projekte, Aufgaben, Dokumentation, Verfügbarkeit, Sicherheit, Konsole, RCE, Standort, Personen und Lizenzen, Fotos, Überwachung. Manche Daten wiederholen sich im Tab „Host“ – dort sehen Sie, was der Scan gesehen hat, in den Tabs des Elements, was im Inventar steht. Speichern in den Tabs des Elements führt zur Karte des Elements.

Ein Host ohne Element hat den Tab **Inventar**: Element aus diesem Host anlegen oder mit einem vorhandenen verknüpfen. Das Element braucht keinen Zugang zum Gerät – nach dem Anlegen kehren Sie zur Host-Karte zurück, nun mit den Tabs des Elements.

**Dieselbe Adresse in verschiedenen Segmenten bedeutet verschiedene Geräte.** Das Portal führt Einträge anhand der IP-Adresse nur innerhalb eines Netzsegments zusammen und nur, wenn sich die MAC-Adressen nicht widersprechen. Eine Container-Adresse wird nur dann mit dem Container verbunden, wenn ausschließlich der Server, auf dem der Container läuft, den Host gesehen hat. Im Zweifel bleiben zwei getrennte Einträge.

## Gleiche MAC-Adresse = derselbe Host

Einträge mit gleicher MAC-Adresse sind ein Gerät mit mehreren IP-Adressen: ein Router oder Server in mehreren Netzwerken oder ein Host, der von DHCP eine neue Adresse erhalten hat. Die Liste kennzeichnet sie mit „derselbe Host ×N“, und die Seite des Hosts nennt die übrigen Adressen.

- Ist einer dieser Einträge mit einem Inventarelement verknüpft, werden die übrigen automatisch damit verknüpft.
- Ist keiner verknüpft und hat einer manuell bestätigte Art und System, übernehmen die übrigen diese.

Eine MAC-Adresse wird nicht berücksichtigt, wenn sie nichts beweist: Adressen virtueller Gateways (VRRP, HSRP, GLBP), Gruppenadressen sowie eine MAC, unter der mehr als 8 Adressen zu sehen sind (ein Router, der für andere Adressen antwortet). Der Abgleich nach MAC funktioniert innerhalb eines Netzwerks – hinter einem Router sieht man die MAC des Routers, nicht die des Hosts.

## Hosts zusammenführen

`Netzwerk → Hosts zusammenführen` sammelt Einträge, die dasselbe Gerät sind, und fasst sie zu einem zusammen.

| Gruppe | Wann sie entsteht | Bewertung |
|---|---|---|
| gleiche MAC-Adresse | zwei oder mehr Einträge mit einer MAC | sicher |
| gleiches Inventarelement | mit einem Element verknüpfte Einträge (Router in mehreren Netzwerken, Server mit mehreren Karten) | sicher |
| gleicher Hostname | derselbe Name bei verschiedenen MACs | zu prüfen – z. B. sind mehrere Access-Points mit demselben Namen verschiedene Geräte |

So führen Sie Einträge zusammen:

1. Wählen Sie in einer Gruppe die Einträge zum Zusammenführen aus und kennzeichnen Sie den **Haupteintrag** – seine IP-Adresse bleibt die Adresse des Hosts. Das System schlägt den Eintrag vor, der mit einem Element verknüpft ist, auf Ping antwortet und die meisten Daten hat.
2. **Ausgewählte zusammenführen** fasst die Gruppe zusammen; **Alle sicheren zusammenführen** tut das für alle als sicher bewerteten Gruppen.

Was mit den Daten geschieht:

- leere Felder des Haupteintrags (MAC, Name, Beschreibung, Hersteller, Modell, Firma) werden aus den übrigen ergänzt; ein Name wie „localhost“ weicht einem echten,
- System und Art stammen vom Eintrag, der durch einen Scan am meisten weiß: sichere Daten aus dem Scan des Elements → Tiefenscan → manuelle Bestätigung → Vermutung; bei gleichem Rang gewinnt die ausführlichere Beschreibung,
- das neueste Ergebnis des Tiefenscans bleibt erhalten, Notizen werden zusammengefügt, und die Einstellung „Tiefenscan“ bleibt aktiviert, wenn einer der Einträge sie hatte,
- Ports (unter ihren eigenen Adressen), Beobachtungen der Geräte, Zuweisungen und erkannte Verbindungen gehen auf den Haupteintrag über,
- unter jeder Gruppe sehen Sie vorab, was ergänzt wird und aus welchem Eintrag.

Die Adressen der entfernten Duplikate werden zu **zusätzlichen Adressen** des Haupteintrags: Sie stehen in der Liste unter der IP-Adresse und auf der Seite des Hosts, und weitere Scans legen dafür keine neuen Einträge an. In der Tabelle „Bereits zusammengeführt“ können Sie eine Adresse **trennen** – sie erscheint sofort wieder als eigener Eintrag in der Liste der entdeckten Hosts (mit MAC und Namen vom Zeitpunkt des Zusammenführens) und, wenn ein Inventarelement diese Adresse hat, mit ihm verknüpft. Das Zusammenführen selbst lässt sich nicht rückgängig machen: Die zusammengefügten Daten bleiben beim Haupteintrag.

Eine Gruppe mit Einträgen, die zu **verschiedenen** Inventarelementen gehören, ist als Konflikt gekennzeichnet und lässt sich erst zusammenführen, wenn Sie die Verknüpfungen korrigiert haben.

### Manuelles Zusammenführen

Wenn das System keine Gruppe selbst gebildet hat (andere MAC, anderer Name), nutze die Karte **Manuell zusammenführen** oben auf der Seite:

1. Suche nach IP-Adresse, Hostname, MAC, Beschreibung oder zusätzlicher Adresse (mindestens 2 Zeichen).
2. Markiere die entdeckten Hosts, die dasselbe Gerät sind, und wähle den **Haupteintrag**.
3. Wähle bei Bedarf das **Inventarelement** (Netzwerkgerät, virtuelle Maschine, physischer Server oder Hypervisor), mit dem der Haupteintrag verknüpft werden soll.
4. Klicke auf **Ausgewählte zusammenführen**.

Es genügen zwei entdeckte Hosts oder ein Host und ein Inventarelement – dann wird der Host nur verknüpft. Hosts, die bisher mit einem anderen Element verknüpft waren, werden davon gelöst; das Element selbst bleibt im Inventar. Als **Dublette** markierte Hosts und Elemente werden nicht gelöst, sondern zusammengeführt.

**Dublette im Inventar.** Ist dasselbe Gerät zweimal im Inventar (z. B. zwei Netzwerkgeräte), wähle das Element, das **bleibt**, und markiere das andere als **Dublette**. Die Dublette wird gelöscht, und alles, was auf sie verwies – entdeckte Hosts, Projekte, Tags, Personen, Dokumente, Zugänge und Scans, Verlauf, Diagramme, Vorfälle, untergeordnete Elemente – geht auf das bleibende Element über. Leere Felder werden aus der Dublette ergänzt. Per Scan gelesene Details (Schnittstellen, Partitionen, Konten, Pakete) bleiben beim Element, das sie schon hat. Die Spalte **Einträge, die übergehen** zeigt, wie viele Daten übertragen werden. Es genügt, beide Elemente nach Namen zu suchen – Hosts müssen dann nicht markiert werden. Kommst du aus der Liste der entdeckten Hosts und waren die markierten Hosts mit verschiedenen Elementen derselben Art verknüpft, ist die Dublette bereits markiert. Die Zusammenführung wird im Aktionsprotokoll vermerkt; sie lässt sich nicht rückgängig machen.

**Dubletten im Inventar werden automatisch erkannt.** Ist die Adresse eines Elements bereits eine (Haupt- oder zusätzliche) Adresse eines entdeckten Hosts, der mit einem anderen Element derselben Art verknüpft ist – meist nach dem Zusammenführen von Hosts, die jeweils ein eigenes Element hatten –, erscheint oben auf dieser Seite die Karte **Dubletten im Inventar**, und die Elementliste (z. B. Netzwerkgeräte) zeigt eine Schaltfläche mit ihrer Anzahl. **Prüfen und zusammenführen** öffnet „Manuell zusammenführen“ mit beiden Elementen und bereits markierter Dublette. Dubletten kannst du auch in der Liste der Netzwerkgeräte, physischen Server oder Hypervisoren markieren und in den **Sammeländerungen** den Vorgang **Zusammenführen – das ist dasselbe Gerät** wählen: Das erste markierte Element bleibt erhalten, die übrigen sind als Dubletten markiert (virtuelle Maschinen haben ein eigenes „Zusammenführen – derselbe Host“). Dasselbe macht die Schaltfläche **Zusammenführen** über der Liste – aktiv, sobald mindestens zwei Zeilen markiert sind.

Du kannst auch mehrere Hosts in der Liste der **entdeckten Hosts** markieren und in den **Sammeländerungen** den Vorgang **Zusammenführen – das ist ein Gerät** wählen. Es öffnet sich dieselbe Karte mit den bereits markierten Hosts und vorgeschlagenen Inventarelementen (mit ihnen verknüpft oder passend zu ihrer Adresse oder ihrem Namen); der mit dem Inventar verknüpfte Host ist als Haupteintrag vorausgewählt. Bis zum Klick auf **Ausgewählte zusammenführen** ändert sich nichts.

## Zuweisung zu Firma und Projekt

Ein unbekannter Host merkt sich seine Zuweisung; wenn Sie daraus ein Element erstellen oder ein Scan ihn einem vorhandenen zuordnet, geht die Zuweisung auf dieses Element über. Ein Host, der bereits im Inventar ist, zeigt die Zuweisungen seines Elements.

## Erkannt durch

Die Spalte und das Feld **Erkannt durch** (erkannte Hosts, Netzwerkgeräte, Server, Hypervisoren, VMs und Netzwerke) zeigen, woher die Daten stammen: **Portal** (Scan vom Portal), **Sonde** mit Namen, **Relay** mit dem Namen des Relay-Agenten oder **Agent** mit dem Namen des Hosts, auf dem der Agent läuft. Beim Darüberfahren sieht man, über welches Gerät oder Scanziel. Eine VM erhält auch die Quelle ihres Hypervisors, ein Netzwerk die Quellen der darin erkannten Hosts.

## Ports und Beobachtungspunkte

Die Registerkarte **Ports** auf der Elementseite und die Liste `Anwendungen → Erkannte Ports und Dienste` zeigen Ports mit der Angabe „Gesehen von“: vom Portal, von einer namentlich genannten Sonde oder vom Agenten auf dem Host selbst gemeldet. Derselbe Port kann aus einem Netzwerk offen und aus einem anderen unsichtbar sein.

## Erkannte Verbindungen

Wenn ein Netzwerkgerät die MAC-Adresse eines Hosts sieht, hält das System fest, über welchen Port und welches VLAN der Host angeschlossen ist. So kommen bekannte Elemente in die richtigen VLANs, unter „Verbindungen (Kabel)“ erscheinen automatische Einträge, und die Ebenenkarte zeichnet diese Verbindungen.
