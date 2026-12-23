# HTTPS et domaine
<!-- grupa: Administration | strony: https | opis: Connexion chiffrée au portail : certificat auto-signé, certificat de domaine et redirection depuis HTTP. -->

Le portail fonctionne à la fois en HTTP et en HTTPS. Les ports HTTP et HTTPS se choisissent à l’installation (Entrée = 8080 et 8443 ou le premier libre) ; ils sont conservés aux démarrages et mises à jour suivants, et se changent avec `./install.sh --ports`. Au début, il utilise un certificat auto-signé que le navigateur signale. La configuration est dans le menu, sous `HTTPS et domaine` (administrateur uniquement).

## Certificat auto-signé

1. Saisissez les noms et adresses avec lesquels vous ouvrez le portail, p. ex. `siem.example.com` et `192.168.1.10`.
2. Cliquez sur **Créer un certificat auto-signé**. Le serveur web le charge en quelques secondes, sans interruption.
3. Pour que le navigateur ne le signale plus, téléchargez le certificat et ajoutez-le aux certificats de confiance de votre ordinateur.

Le certificat auto-signé se renouvelle seul 30 jours avant son expiration. Il faut de nouveau ajouter le nouveau aux certificats de confiance.

## Certificat de domaine

- **Vous avez un certificat et une clé :** importez les deux fichiers au format PEM, avec les certificats intermédiaires dans le même fichier ou à part.
- **Vous n'avez pas de clé :** saisissez le domaine, cliquez sur **Créer une demande (CSR)**, téléchargez-la et envoyez-la à une autorité de certification. Importez le certificat reçu sans clé.

La clé est chiffrée dans la base de données et ne peut pas être téléchargée depuis le portail. Le portail ne renouvelle pas un certificat importé. Il affiche un avertissement sur le tableau de bord 30 jours avant l'expiration.

## Associer un domaine

1. Dans le DNS, faites pointer l'enregistrement A du domaine vers l'adresse du serveur.
2. Pour une adresse sans numéro de port, exécutez `./install.sh --https-port 443` sur le serveur et ouvrez ce port dans le pare-feu.
3. Importez le certificat de domaine.
4. Sur la page e-mail et SMS, changez l'adresse du portail : les liens des messages en dépendent.

## Redirection depuis HTTP

Elle ne peut être activée que si le portail est ouvert en HTTPS. Les agents et l'API peuvent continuer à utiliser HTTP. Si HTTPS ne fonctionne plus, désactivez la redirection sur le serveur :

`docker exec -u www-data sysmon_app php /var/www/app/cli/tls.php --redirect=off`

Pour revenir au certificat auto-signé, utilisez la même commande avec `--self-signed`.
