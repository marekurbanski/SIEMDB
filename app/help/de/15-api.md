# API und Tokens
<!-- grupa: Administration | opis: Zugriff für andere Systeme, Agenten und Sonden – Tokens, Scopes und Synchronisierung in beide Richtungen. -->

Über die API können andere Systeme das Inventar lesen und schreiben, Softwareversionen abfragen und Scanergebnisse senden. Die vollständige Liste der Operationen mit Beispielen in curl, PHP, Python, JavaScript und PowerShell finden Sie in der [API-Dokumentation](index.php?page=apidocs) – dort können Sie auch jede Anfrage ausprobieren.

## Tokens

`Einstellungen → API → Tokens und Protokoll` (nur Administrator):

- Jeder Client – Team, System, Agent – erhält **einen eigenen Token** mit Scopes:

| Scope | Erlaubt |
|---|---|
| `read` | Lesen von Inventar, Versionen und Software |
| `write` | Hinzufügen und Ändern von Elementen |
| `ingest` | Senden von Scanergebnissen (Agent) |
| `probe` | Arbeit einer Sonde – der Token entsteht zusammen mit der Sonde unter „Scan-Agenten“ |

- Ein Token wird **nur einmal** angezeigt, direkt nach dem Erstellen. In der Datenbank bleibt nur sein Hash, ein verlorener Token lässt sich also nicht auslesen – widerrufen Sie ihn und erstellen Sie einen neuen.
- Ein Token kann **widerrufen** und mit einem **Ablaufdatum** versehen werden.
- Die Liste zeigt die letzte Verwendung und einen Zähler, das **Protokoll** jede Anfrage, auch abgelehnte.

> Vergeben Sie nur die nötigen Scopes. Ein Token sieht das gesamte Inventar (ohne Passwörter, Schlüssel und Konten) – Benutzereinschränkungen gelten für ihn nicht.

## Erste Anfrage

```
curl -H "Authorization: Bearer $TOKEN" https://portal-address/api.php/v1/ping
```

Die Antwort enthält den Namen des Tokens und seine Scopes. Der Token wird immer im Header übergeben, nie in der Adresse.

## Synchronisierung mit einem anderen System

- **`external_id`** – Kennung des Elements im anderen System. Der nächste Schreibvorgang mit derselben `external_id` aktualisiert dasselbe Element. Sie wird zusammen mit der Quelle des Tokens gespeichert, sodass zwei Teams dieselben Nummern verwenden können.
- **`match`** – Felder (z. B. Name, Verwaltungsadresse), über die ein bereits im Inventar vorhandenes, z. B. durch einen Scan angelegtes Element gesucht wird. Ohne diese Angabe würde die erste Synchronisierung Geräte duplizieren.
- **`updated_since`** – seit einem bestimmten Zeitpunkt geänderte Elemente; Grundlage der inkrementellen Synchronisierung in die andere Richtung.

Bei einem Konflikt gilt der letzte Schreibvorgang, und von Scans ausgefüllte Felder werden beim nächsten Scan des Geräts überschrieben.

## Was die API nicht kann

- Sie gibt keinen Zugriff auf Passwörter, Schlüssel, Konten auf Geräten oder Agentenberichte.
- Sie löscht keine Elemente – das Löschen samt Bereinigung der Verknüpfungen ist nur im Portal möglich.

## OpenAPI-Spezifikation

Auf der Dokumentationsseite finden Sie die Datei `openapi.json` (auch unter `/api.php/v1/openapi.json`). Sie lässt sich in Swagger UI, Postman oder einen Client-Generator für eine beliebige Sprache laden.

## Agent und Token

Die Adresse `agent.php` nimmt Berichte nur mit einem gültigen Token mit dem Scope `ingest` an (Variable `SYS_MON_TOKEN` des Agenten). Auf der Token-Seite gibt es einen Schalter, der diese Pflicht vorübergehend aufhebt, während alte Agenten umgestellt werden – standardmäßig ist sie aktiviert. Details: [Agent auf dem Host](help:agent).
