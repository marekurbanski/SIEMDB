# Zugriffspfade und die Route zwischen Geräten
<!-- grupa: Daten und Ansichten | opis: Wie man von A nach B gelangt – beschriebene Pfade, aus Adressierung und Routing berechnete Routen und manuelle Einträge über den Zugriff zwischen Netzwerken. -->

`Projekte → Zugriffspfade` hat drei Registerkarten.

## Beschriebene Pfade

Manuell aufgebaute Folgen von Schritten („Hops“) mit Beschreibung der Methode: Routing, SSH-Tunnel, Sprungserver, Zugriffsmenü. Die Suche oben findet Pfade von Projekt zu Projekt, und im grafischen Editor lassen sich die Schritte umordnen. Pfade sind auf den Seiten der Elemente sichtbar, die darin vorkommen.

## Route zwischen Geräten

Sie geben zwei Geräte ein – Name oder IP-Adresse, auch von außerhalb des Inventars – und erhalten alle Routen, die sich aus den Daten in der Datenbank ergeben. **Es wird nichts live geprüft.**

- **Direkt** – beide Geräte haben Adressen im selben Netzwerk. Ein gemeinsames VLAN und die Switch-Ports, an denen die Adressen gesehen werden, erscheinen separat.
- **Über Zwischengeräte** – Router, Firewalls, L3-Switches, Punkt-zu-Punkt-Tunnel sowie Server und VMs mit Adressen in mehreren Netzwerken.

Jedes Gerät auf dem Weg erhält eine Bewertung anhand seiner Routingtabelle:

| Status der Route | Bedeutung |
|---|---|
| direkt | beide Geräte im selben Netzwerk |
| stimmt mit dem Routing überein | jedes Gerät hat das Zielnetzwerk angeschlossen oder eine Route, die genau diesen Weg nimmt |
| möglich – zu bestätigen | die Netzwerke treffen sich, aber es fehlen Daten (nicht gescanntes Gerät, Host mit zwei Karten, die Route beginnt nicht am Gateway) |
| widerspricht dem Routing | die Routingtabelle leitet den Datenverkehr woandershin oder enthält keine Route |
| manuell blockiert | ein Gerät auf dem Weg hat einen Eintrag „kein Zugriff“ |

- Auch die **Rückroute** wird berechnet – Routing kann asymmetrisch sein.
- Gibt es keine Route, erklärt die Seite den Grund: in welchen Netzwerken beide Enden liegen und wo die Spur endet.
- Eine gefundene Route lässt sich per Schaltfläche **als beschriebener Pfad speichern** und um Protokolle ergänzen.

## Zugriff zwischen Netzwerken

Was Scans nicht zeigen – eine Firewallregel, NAT, ein Server, der Datenverkehr weiterleitet – wird als Eintrag am Gerät gespeichert: **vom Netzwerk → zum Netzwerk**, Richtung (in eine oder in beide Richtungen), **Zugriff vorhanden / kein Zugriff**, Protokoll, Port und Anmerkungen.

- „Zugriff vorhanden“ bestätigt den Durchgang durch das Gerät, „kein Zugriff“ sperrt die Route.
- Protokoll und Port sind Angaben, die bei der Route angezeigt werden; die Routensuche filtert nicht nach Protokoll.
- Einen Eintrag fügen Sie auf dieser Registerkarte, über den Link „Zugriff manuell vermerken“ neben einem Schritt der gefundenen Route oder auf der Registerkarte „Routing“ eines Netzwerkgeräts hinzu.

## Einschränkungen

- Routingtabellen stammen nur von gescannten Netzwerkgeräten; Server und VMs liefern keine.
- Maßgeblich ist die Haupt-Routingtabelle; eine Route aus einer zusätzlichen Tabelle wird als Policy-Routing gekennzeichnet.
- Nur IPv4.
