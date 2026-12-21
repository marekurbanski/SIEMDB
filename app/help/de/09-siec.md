# Netzwerk: Geräte, Adressierung, VLANs, WLAN
<!-- grupa: Daten und Ansichten | opis: Netzwerkgeräte und alles, was dazugehört – IP-Netzwerke, VLANs, WLAN-Netzwerke und Verbindungen. -->

Die Netzwerkdaten stammen vor allem aus Scans von Routern, Switches und Firewalls. Was ein Scan nicht sieht, tragen Sie manuell ein.

## Netzwerkgeräte

Welche Registerkarten die Geräteseite hat, hängt davon ab, was das Gerät gemeldet hat:

| Registerkarte | Inhalt |
|---|---|
| Übersicht | Modell, System, CPU- und RAM-Auslastung, Diagramme |
| Schnittstellen | Ports mit VLAN-Modus (Access / Trunk), Linkstatus und Datenverkehr |
| Routing | Routingtabelle und manuelle Einträge „Zugriff zwischen Netzwerken“ |
| VPN und Tunnel | WireGuard, IPsec, Punkt-zu-Punkt-Tunnel |
| Geräte im Netzwerk | vom Gerät gesehene Hosts: ARP, DHCP, MAC-Tabelle |
| WiFi | Netzwerke, Sender und verbundene Clients |
| Verwaltungsdienste | aktivierte Dienste (SSH, Web, API…) |
| Konfiguration | letzter Konfigurationsexport (ohne Passwörter) |
| VLANs, Ports, Erkannte Verbindungen | Verknüpfungen mit dem übrigen Inventar |

## Netzwerke (IP-Adressierung)

- Jede IP-Adresse im System ist ein Link zu ihrem Netzwerk.
- Die Seite des Netzwerks hat die Registerkarte **Adressen im Netzwerk** – alle Geräte aus diesem Adressbereich, auch nur aus ARP bekannte Hosts.
- Ein Netzwerk kann mit einem VLAN, einer Firma und einem Rechenzentrum verknüpft werden.
- Bei einem Netz größer als /24 zeigt das Adressraster jeweils einen /24-Block. Die Blockliste zeigt, wie viele Adressen in jedem Block belegt sind (Geräte, Server, VMs und durch Scans entdeckte Hosts). Die Blockauswahl bleibt im selben Reiter.

## Netzwerkzonen

Eine Zone sagt, wozu ein Netz dient: LAN, DMZ, WAN, Gäste. Die Liste ändern Sie unter `Einstellungen → Wörterbücher → Netzwerkzonen`. Ein Netz hat eine Zone; Sie wählen sie in den Daten des Netzes oder markieren auf der Seite der Zone viele Netze auf einmal. In der Netzliste können Sie auch Zeilen auswählen und in „Sammeländerung“ **Netzwerkzone – festlegen** wählen. Das Feld **Reihenfolge** legt die Reihenfolge der Zonen fest; leer = die Zone kommt ans Ende der Liste.

Die Zonen von Geräten, Servern und Maschinen **ermittelt das Portal selbst** und zeigt sie in der Kopfzeile und in einer Listenspalte. Ein Element kann in mehreren Zonen sein. Es gehört zu einer Zone, wenn:

- es eine Adresse in einem Netz dieser Zone hat,
- ein anderes Gerät es an einer Schnittstelle dieser Zone sieht,
- ein Relay-Agent es sieht, dessen Netz in dieser Zone liegt.

Klicken Sie in der Kopfzeile auf die Zonen, um den Grund zu sehen. Ist unbekannt, über welche Schnittstelle ein Host gesehen wird, gibt nur ein Gerät seine Zone weiter, das selbst in einer einzigen Zone ist - sonst würde ein Router jeden Host in alle Zonen eintragen.

**Manuelle Zone.** In den Listen der Geräte, Server, Hypervisoren, VMs und erkannten Hosts Zeilen markieren und unter „Sammeländerungen“ **Netzwerkzone – manuell festlegen** wählen (eine bestimmte Zone oder „ohne Zone“). Eine manuelle Zone ersetzt die berechnete und ist mit einem Hand-Symbol markiert. **Netzwerkzone – aus dem Netzwerk berechnen** kehrt zur automatischen Berechnung zurück. Ein erkannter Host, der im Bestand ist, übernimmt die Zone seines Elements. Hosts, die über eine Schnittstelle in einem Netzwerk ohne Zone sichtbar sind, übernehmen keine Zonen mehr von anderen Schnittstellen desselben Routers.

## VLANs

- Die VLAN-Liste zeigt in der Spalte „Geräte“, wo das jeweilige VLAN vorkommt.
- Die Seite des VLANs: Registerkarten **Geräte** (Port für Port, Modus Access / Tagged / Native) und **Netzwerke und Verbindungen**.
- Die Seite eines Geräts oder einer VM: Registerkarte **VLANs** mit den zugehörigen VLANs.
- Zuweisungen aus einem Scan verschwinden, wenn der nächste Scan sie nicht bestätigt; manuelle bleiben erhalten.

## WLAN-Netzwerke

`Netzwerk → WLAN-Netzwerke` und die Registerkarte „WiFi“ eines Geräts zeigen die Netzwerke (SSIDs) mit Band, Sicherheit, VLAN, Sendern und Clients.

- Ein Scan fügt Netzwerke automatisch hinzu (MikroTik, FortiGate, Cisco).
- **Ein Scan ruft keine WLAN-Passwörter ab.** Ein Passwort kann manuell eingegeben werden – es wird verschlüsselt, und zum Anzeigen ist die Passwortberechtigung erforderlich.
- Ein Netzwerk, das aus der Konfiguration verschwunden ist, wird gelöscht; wurden Passwort, Notiz oder Tag eingetragen, bleibt es als ausgeschaltet erhalten.

## Verbindungen (Kabel)

Liste der Verbindungen zwischen Geräten: Modus Access / Trunk, VLANs, Kabeltyp. Einträge entstehen manuell oder automatisch aus dem, was die Geräte sehen (MAC-Adressen, LLDP, CDP). Ein manueller Eintrag hat Vorrang vor einem automatischen.

## Weiter

- Wie man von Gerät A zu B gelangt: [Zugriffspfade und die Route zwischen Geräten](help:sciezki).
- Hosts, die von Geräten gesehen werden, aber nicht im Inventar sind: [Entdeckte Hosts](help:otoczenie).
