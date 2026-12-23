# HTTPS and domain
<!-- grupa: Administration | strony: https | opis: Encrypted connection to the portal: self-signed certificate, domain certificate and redirect from HTTP. -->

The portal works over HTTP and HTTPS at the same time. You choose the HTTP and HTTPS ports during installation (Enter = 8080 and 8443 or the first free one); they are kept for later starts and updates, and you change them with `./install.sh --ports`. At first it uses a self-signed certificate that the browser warns about. The settings are in `Settings → HTTPS and domain` (administrator only).

## Self-signed certificate

1. Enter the names and addresses you open the portal with, e.g. `siem.example.com` and `192.168.1.10`.
2. Click **Create a self-signed certificate**. The web server loads it within a few seconds, without downtime.
3. To stop the browser warning, download the certificate and add it to the trusted ones on your computer.

The self-signed certificate renews itself 30 days before it ends. The new one has to be added to the trusted ones again.

## Domain certificate

- **You have a certificate and a key:** upload both files in PEM format, with the intermediate certificates in the same file or separately.
- **You have no key:** enter the domain, click **Create a request (CSR)**, download it and send it to a certificate authority. Upload the certificate you receive without a key.

The key is stored encrypted in the database and cannot be downloaded from the portal. The portal does not renew an uploaded certificate. It shows a warning on the dashboard 30 days before it ends.

## Connecting a domain

1. In DNS, point the domain's A record to the server address.
2. For an address without a port number, run `./install.sh --https-port 443` on the server and open this port in the firewall.
3. Upload the domain certificate.
4. On the e-mail and SMS page change the portal address to the new one – links in messages are built from it.

## Redirect from HTTP

It can be turned on only after opening the portal over HTTPS. Agents and the API can still use HTTP. If HTTPS stops working, turn the redirect off on the server:

`docker exec -u www-data sysmon_app php /var/www/app/cli/tls.php --redirect=off`

To go back to a self-signed certificate, use the same command with `--self-signed`.
