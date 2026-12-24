# Container (Docker)
<!-- grupa: Daten und Ansichten | opis: Docker-Container auf Hosts – woher das Portal sie kennt, Zuordnung zum Host, Ports, Sicherheitsbewertung, Verlauf und Logs an das SIEM. -->

Ein Container ist kein eigenes Gerät: Er läuft auf einem Host (virtuelle Maschine, Server, Router mit Container-Unterstützung) und nutzt dessen Kernel, Netzwerk und Datenträger. Deshalb ist in SIEMDB jeder Container **einem Host zugeordnet**, und die Liste `Virtualisierung → Container` sammelt sie von allen Hosts.

## Woher das Portal Container kennt

| Quelle | Was sie liefert |
|---|---|
| der Agent `sysmon-agent.sh` auf einem Host mit Docker | die vollständige Liste: Name, Image, Status, Zustand, Anzahl der Neustarts, Compose-Projekt, Netze mit IP- und MAC-Adressen, veröffentlichte Ports, Mounts, CPU und RAM |
| SSH-Scan des Hosts (Konto root oder sudo) | dasselbe – der Scan führt auf dem Host denselben Code aus wie der Agent |
| entdeckte Hosts | ein Container mit eigener Netzwerkadresse (macvlan, ipvlan) erscheint in `Netzwerk → Entdeckte Hosts` wie ein gewöhnlicher Host |

Funktioniert mit Docker und mit Podman, das zum Befehl `docker` kompatibel ist. Ein Container, den der Hostbericht nicht mehr meldet, wird zusammen mit den Einträgen entdeckter Hosts seiner Adressen aus dem Portal entfernt; in der Hosthistorie (Reiter „Container“) bleibt das Ereignis „entfernt“. Ein unter demselben Namen neu erstellter Container (`docker compose up`, neues Image) bekommt eine neue ID und meist eine neue MAC – das Portal erkennt ihn am Namen und aktualisiert den vorhandenen Eintrag, sodass Anwendung, Logs an das SIEM und Verknüpfungen bleiben, und der entdeckte Host mit derselben IP bekommt die neue MAC. Einträge entdeckter Hosts aus den internen Docker-Netzwerken dieses Hosts, die kein Container mehr nutzt, werden entfernt (nur mit lokal verwalteter MAC, ohne das Gateway `.1` und ohne Inventarelemente). Ein leerer Bericht entfernt nichts.

In der Liste der entdeckten Hosts heißt ein manuell oder per MAC verknüpfter Container „Docker: Containername“ (der DNS-Name, falls vorhanden, bleibt darunter) und zeigt die Projekte und Tags des Hosts, auf dem er läuft, mit dem Vermerk „vom Host“. Diese Zuordnungen werden nur angezeigt und wirken im Bereichsfilter – das Zuordnungsformular auf der Seite des entdeckten Hosts ändert nur dessen eigene.

## Der Reiter „Container“ am Host

Auf der Seite des Hosts zeigt der Reiter **Container** die Container nach Compose-Projekt gruppiert:

- Status und Zustand (`healthcheck`), Startzeit, Anzahl der Neustarts und Neustart-Richtlinie,
- **Host-Ports** – nur die auf dem Host veröffentlichten; Ports, die nur im Docker-Netzwerk sichtbar sind, werden separat gezählt,
- Netze mit IP- und MAC-Adressen, CPU- und Speichernutzung zum Zeitpunkt des Berichts,
- **Anwendung** – wähle die Anwendung aus dem Inventar, die dieser Container bereitstellt; die Schaltfläche **verknüpfen** schlägt eine Anwendung anhand des Image-Namens oder des erkannten Dienstes vor,
- **Logs an SIEM** – siehe unten.

Unter der Tabelle steht der Änderungsverlauf: neuer Container, zurück, Image-Wechsel, Statuswechsel, Neustarts, Entfernung.

In der Tabelle der offenen Ports des Hosts hat ein von einem Container veröffentlichter Port ein Abzeichen mit Containername und Image, sodass sofort klar ist, welcher Container ihn öffnet.

## Sicherheitsbewertung

Das Portal bewertet jeden Container selbst:

| Was | Bewertung |
|---|---|
| Port eines sensiblen Dienstes (Datenbank, Redis, Elasticsearch/OpenSearch, Docker API, Admin-Oberfläche) auf allen Adressen des Hosts veröffentlicht (`0.0.0.0`) | Warnung – wenn ihn nur andere Container nutzen, veröffentliche ihn auf `127.0.0.1` oder gar nicht |
| privilegierter Container (`--privileged`) | Gefahr |
| eingebundener Docker-Socket (`/var/run/docker.sock`) | Gefahr – das ist praktisch root auf dem Host |
| Host-Netzwerk (`network_mode: host`) | Information – die Ports des Containers sind Ports des Hosts |
| wegen Speichermangels beendet (OOM) | Warnung |

Wenn ein zuvor laufender Container mit einem Exit-Code ungleich 0 stoppt oder zwischen zwei Berichten mindestens 3-mal neu startet, legt das Portal einen **Vorfall** in `Sicherheit → Vorfälle` an.

## Container mit eigener Netzwerkadresse

Ein Container in einem macvlan-Netz hat eine eigene IP- und MAC-Adresse, daher findet ihn der Umgebungsscan wie jeden anderen Host. Das Portal erkennt ihn so:

- **eine MAC, die mit `02:42` beginnt**, vergeben ältere Docker-Versionen (neuere wählen eine zufällige, lokal verwaltete Adresse) – in der Liste der entdeckten Hosts trägt ein solcher Eintrag den Vermerk „wahrscheinlich ein Container“,
- **eine lokal verwaltete MAC** (zweites Bit des ersten Bytes) haben Container und virtuelle Maschinen, aber auch Telefone mit zufälliger MAC – das ist nur ein Hinweis,
- meldet der Agent des Hosts einen Container mit **derselben MAC**, wird der entdeckte Host ihm automatisch zugeordnet,
- passt die MAC nicht, hat aber ein Container auf einem Host mit Agent jetzt **dieselbe IP-Adresse** (neu erstellter Container – Docker vergibt dann eine neue MAC) oder liegt die Adresse in einem **Docker-Netzwerk** eines Hosts (Subnetz ohne Router und Server aus dem Inventar), zeigt die Liste „wahrscheinlich ein Container auf“ mit dem Hostnamen, und die Seite des entdeckten Hosts schlägt ihn im Zuordnungsfeld vor,
- sieht ein Switch diese MAC am selben Port wie einen einzigen bekannten Host, schlägt die Seite des entdeckten Hosts diesen Host vor („Läuft wahrscheinlich auf“).

Ohne Agent ordnest du ihn manuell zu: auf der Seite des entdeckten Hosts im Abschnitt **Container** im Feld „Als Container auf Host zuordnen“ den Host wählen, den Containernamen eingeben und speichern. Dort kannst du ihn auch auf einen anderen Host verschieben oder lösen. Erfordert das Recht zur Verwaltung des Inventars.

## Container-Logs an das SIEM

Markiere **Logs an SIEM** bei den gewünschten Containern und speichere. Die Logs sammelt:

- der Sicherheitsmodus des Agenten (`sysmon-agent.sh --security-install`) – alle 5 Minuten,
- oder ein SSH-Scan mit root.

Die erste Übertragung beginnt ab dem aktuellen Zeitpunkt, die folgenden nehmen nur neue Zeilen (höchstens 3000 Zeilen pro Durchlauf). Im SIEM haben sie das Werkzeug `docker` und das Feld `container` mit dem Containernamen. Ohne konfiguriertes SIEM (`Einstellungen → SIEM`) haben sie kein Ziel.

## Was es noch nicht gibt

- Container-Logs werden nicht über den Relay-Agenten oder die Sonde gesammelt – nur über den Agenten auf dem Host oder einen SSH-Scan vom Portal,
- Images werden nicht auf Schwachstellen (CVE) geprüft,
- Kubernetes und andere Orchestratoren werden nicht gesondert behandelt – sichtbar sind nur die Container auf den einzelnen Hosts.
