# Versionen, Firmware, Software und verantwortliche Person
<!-- grupa: Daten und Ansichten | opis: Welches System, welche Firmware und welche Programme jedes Gerät hat – und wer bei einer Schwachstelle zu informieren ist. -->

Das Ziel: Wenn eine Schwachstelle gemeldet wird, in wenigen Augenblicken die Geräte mit der betroffenen Version herausfiltern und wissen, wer für sie verantwortlich ist.

## Was erfasst wird

| Daten | Woher sie stammen |
|---|---|
| System und Systemversion | Linux (vollständige Versionsnummer), Windows (Edition und Build-Nummer), RouterOS, Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, ESXi und Proxmox (Version mit Build) |
| Firmware | BIOS / UEFI des Servers mit Datum, RouterBOOT bei MikroTik, Bootloader bei Cisco, BIOS bei FortiGate |
| Hardwareversion | Mainboard mit Revision, Revision und Architektur bei MikroTik, Version ID bei Cisco, Version der virtuellen Hardware einer VM |
| Software | Linux: als Programme erkannte Pakete und von den Programmen selbst gemeldete Versionen; Windows: „Programme und Features“; MikroTik: zusätzliche Pakete; VMs auf ESXi: VMware Tools |
| Versionsänderungen | Vergleich aufeinanderfolgender Scans und manuelle Änderungen im Formular |

Ein Scan überschreibt System und Version. Bei Geräten ohne Scan tragen Sie sie manuell ein – im Formular oder gesammelt („Sammeländerung → Feldwert setzen“).

> Eine VM, die nur vom Hypervisor bekannt ist, zeigt in Grau den Namen des Gastsystems ohne Version. Genaues System, Version und Programme erfasst erst ein Scan der VM selbst – über SSH oder mit einem Agenten.

## Die Seite „Versionen und Software“

`Anwendungen → Versionen und Software` hat folgende Registerkarten:

- **Systeme, Firmware und Hardware** – eine Zeile pro Gerät: Hersteller, Modell, Hardwareversion, System, Version, Firmware, Seriennummer, verantwortliche Person mit Kontaktdaten.
- **Software** – eine Zeile pro Programm auf einem Gerät: Produkt, Version, Paket, ob der Dienst läuft.
- **Versionsübersicht** – wie viele Geräte ein bestimmtes System, eine Hardware mit Firmware oder ein Programm in einer bestimmten Version haben. Die Zahl führt zur Liste dieser Geräte.
- **In Paketen suchen** – Suche nach Name und Teil der Version in allen Paketen aller Hosts, auch außerhalb der erkannten Programme (z. B. `libwebp`, `log4j`).
- **Versionsänderungen** – was wann aktualisiert, hinzugefügt oder entfernt wurde.

### Beispiel: eine Schwachstelle in Cisco IOS 15.2

1. Öffnen Sie die Registerkarte „Systeme, Firmware und Hardware“.
2. Geben Sie im Filter der Spalte „Hersteller“ `cisco` und bei „Systemversion“ `15.2` ein.
3. Die Spalten „Verantwortliche Person“ und „Kontakt“ zeigen, an wen Sie schreiben müssen. „Export“ speichert die Liste als Excel-Datei.

## Geräteseite

Die Registerkarte **Versionen und Software** zeigt System, Firmware, Hardwareversion, erkannte Programme (mit dem Datum der ersten Erkennung) und den Verlauf der Versionsänderungen dieses Geräts. In den Listen der VMs und Server nennt die Spalte **Software** die wichtigsten Programme, z. B. „Apache HTTP Server 2.4.58 · PHP 8.2.7“.

## Verantwortliche Person

Das Feld **Verantwortliche Person** nennt die Person aus der Liste „Kontakte“, an die Angelegenheiten des Geräts gemeldet werden. Es gibt es bei Netzwerkgeräten, Servern, Hypervisoren und VMs.

- Sie steht in einer Spalte der Liste, im Kopf der Elementseite („Verantwortliche Person: …“ mit E-Mail und Telefon) und in jeder Zeile der Versionsseite.
- **Gesammelt in der Liste eines Typs**: Zeilen auswählen → „Sammeländerung“ → „Verantwortliche Person – festlegen“.
- **Gesammelt für verschiedene Typen auf einmal**: Filtern Sie auf der Versionsseite die Geräte, wählen Sie die Zeilen aus und klicken Sie auf „Sammeländerung“.
- Ein Hypervisor ohne eigene Person zeigt die Person des Servers, auf dem er läuft.
- Die Seite der Person hat die Registerkarte „Für die Wartung verantwortlich“ mit ihren Geräten.

## Gut zu wissen

- Unter Linux werden rund 85 Programme erkannt: Webserver, Datenbanken, Laufzeitumgebungen, Container, E-Mail, DNS/DHCP, VPN, Monitoring und für Schwachstellen wichtige Bibliotheken (OpenSSL, glibc, curl, xz, Log4j, sudo, polkit). Die übrigen Pakete finden Sie unter „In Paketen suchen“.
- Die Programmversion ist die Version ohne Zusätze der Distribution; die vollständige Paketversion steht in der Spalte „Paket / Details“. Distributionen beheben Fehler oft, ohne die Programmnummer zu ändern – achten Sie bei der Bewertung einer Schwachstelle auf die Paketversion.
- Ein Scan, der die Paketliste nicht gelesen hat, löscht die zuletzt bekannte nicht.
- Dieselben Daten sind über die [API](help:api) verfügbar: „Wer hat OpenSSL 3.0.x“ ist eine einzige Anfrage.
- Ob eine bestimmte Version bekannte Schwachstellen hat, zeigt die Spalte CVE – siehe [Schwachstellen (CVE)](help:podatnosci).
