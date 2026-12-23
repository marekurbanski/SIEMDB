# HTTPS und Domain
<!-- grupa: Administration | strony: https | opis: Verschlüsselte Verbindung zum Portal: selbstsigniertes Zertifikat, Domain-Zertifikat und Weiterleitung von HTTP. -->

Das Portal funktioniert gleichzeitig über HTTP und HTTPS. Die HTTP- und HTTPS-Ports wählst du bei der Installation (Enter = 8080 und 8443 oder der erste freie); sie bleiben bei späteren Starts und Updates erhalten, ändern lassen sie sich mit `./install.sh --ports`. Anfangs verwendet es ein selbstsigniertes Zertifikat, vor dem der Browser warnt. Die Einstellungen stehen unter `Einstellungen → HTTPS und Domain` (nur Administrator).

## Selbstsigniertes Zertifikat

1. Geben Sie die Namen und Adressen ein, unter denen Sie das Portal öffnen, z. B. `siem.example.com` und `192.168.1.10`.
2. Klicken Sie auf **Selbstsigniertes Zertifikat erstellen**. Der Webserver lädt es in wenigen Sekunden, ohne Unterbrechung.
3. Damit der Browser nicht mehr warnt, laden Sie das Zertifikat herunter und fügen es auf Ihrem Computer zu den vertrauenswürdigen hinzu.

Das selbstsignierte Zertifikat erneuert sich 30 Tage vor Ablauf selbst. Das neue muss wieder zu den vertrauenswürdigen hinzugefügt werden.

## Domain-Zertifikat

- **Sie haben Zertifikat und Schlüssel:** Laden Sie beide Dateien im PEM-Format hoch, die Zwischenzertifikate in derselben Datei oder getrennt.
- **Sie haben keinen Schlüssel:** Geben Sie die Domain ein, klicken Sie auf **Anforderung (CSR) erstellen**, laden Sie sie herunter und senden Sie sie an eine Zertifizierungsstelle. Das erhaltene Zertifikat laden Sie ohne Schlüssel hoch.

Der Schlüssel liegt verschlüsselt in der Datenbank und kann nicht aus dem Portal heruntergeladen werden. Ein hochgeladenes Zertifikat erneuert das Portal nicht. 30 Tage vor Ablauf zeigt es eine Warnung auf dem Dashboard.

## Domain anbinden

1. Setzen Sie im DNS den A-Eintrag der Domain auf die Adresse des Servers.
2. Für eine Adresse ohne Portnummer führen Sie auf dem Server `./install.sh --https-port 443` aus und öffnen diesen Port in der Firewall.
3. Laden Sie das Domain-Zertifikat hoch.
4. Ändern Sie auf der Seite für E-Mail und SMS die Portaladresse – daraus entstehen die Links in Nachrichten.

## Weiterleitung von HTTP

Sie lässt sich nur einschalten, wenn das Portal über HTTPS geöffnet ist. Agenten und API können weiterhin HTTP verwenden. Funktioniert HTTPS nicht mehr, schalten Sie die Weiterleitung auf dem Server aus:

`docker exec -u www-data sysmon_app php /var/www/app/cli/tls.php --redirect=off`

Zurück zum selbstsignierten Zertifikat: derselbe Befehl mit `--self-signed`.
