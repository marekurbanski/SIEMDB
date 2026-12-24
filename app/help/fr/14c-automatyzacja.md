# Automatisation

<!-- grupa: Scripts | opis: Workflows n8n dans le portail : blocs SIEMDB (incidents, filtre IA, données des appareils, RCE, notifications, tâches, rapports NIS2 / DORA), événements, approbations, historique. -->

Le menu **Automatisation** enchaîne des étapes en workflows : quelque chose se produit dans le portail (un nouvel incident, une alerte, un script RCE terminé) ou une planification se déclenche, puis les blocs suivants récupèrent des données, les filtrent, envoient des messages et modifient le portail. Chaque bloc reçoit le résultat du précédent.

L'éditeur est n8n, exécuté dans un conteneur séparé et ouvert dans la fenêtre du portail (sans seconde connexion). Accès : les administrateurs toujours, les autres personnes quand **Automatisation** est cochée dans leur profil de droits (Paramètres → Profils de droits).

## Sous-pages

- **Automatisations** – liste des workflows : activer / désactiver, modifier, historique, supprimer. Les administrateurs les voient tous, les autres personnes seulement les leurs.
- **Historique des exécutions** – exécutions récentes avec résultat et durée ; **Détails** ouvre l'exécution dans l'éditeur (données d'entrée et de sortie de chaque bloc).
- **À approuver** – étapes en attente d'approbation et décisions récentes. Quand quelque chose attend, une icône avec le nombre apparaît dans la barre du haut.
- **Nouvelle automatisation** et l'onglet **Éditeur** – l'éditeur n8n.

## Blocs SIEMDB

Recherchez « SIEMDB » dans l'éditeur :

- **SIEMDB Trigger** – démarre le workflow sur un événement : incident nouveau ou modifié (avec gravité minimale), début ou fin d'une alerte, script RCE terminé. Il s'enregistre dans le portail à l'activation du workflow ; les événements arrivent en quelques secondes.
- **SIEMDB** – actions :
  - **Incident** : liste (statut, gravité minimale, N dernières minutes, recherche), détails, création, modification (statut, gravité, cause, atténuation, enseignements), analyse IA, texte du rapport NIS2 / DORA pour les étapes.
  - **Alert** : alertes actives.
  - **Inventory Element** et **Device** : éléments de l'inventaire et recherche d'appareils (fabricant, modèle, système, firmware).
  - **Vulnerability** : vulnérabilités de la base CVE.
  - **RCE Script** : exécuter un script sur un appareil (éventuellement avec un jeu de Credentials) et attendre le résultat.
  - **Notification** : envoi via une notification de Paramètres → Notifications (e-mail, SMS, HTTP), avec un sujet et un texte propres.
  - **Task** : nouvelle tâche dans un projet.
  - **AI** : interroger l'IA sur les données du bloc précédent, ou un filtre IA qui ne garde que les éléments correspondants (p. ex. « seulement les vraies attaques »). Utilise la clé de Paramètres → Assistant IA ; les adresses IP sont masquées comme dans l'Assistant.

Les autres blocs n8n (planification, conditions, boucles, HTTP, code) fonctionnent normalement.

## Pièces jointes dans l'e-mail

Dans le bloc **Notification → Send**, le champ **Attachments (Binary Properties)** indique des fichiers de l'étape précédente, p. ex. `data` du rapport PDF (**Vulnerability → Get Report (PDF)**). Les pièces jointes ne fonctionnent qu'avec les notifications par e-mail (8 Mo au total ; PDF, CSV, texte, JSON, PNG / JPEG, XLSX, ZIP).

## Automatisations d'exemple

Une commande dans le conteneur du portail crée deux exemples prêts sur le compte des administrateurs :

- **intrusion → table des connexions sur le routeur → e-mail** : un nouvel incident (gravité élevée ou plus) lance sur un routeur MikroTik le script RCE « Tablica połączeń (MikroTik) » (lecture seule) et envoie un e-mail avec l'incident et la sortie du script ;
- **rapport quotidien des vulnérabilités (PDF) → e-mail** : chaque jour à 7:00, un rapport avec le PDF en pièce jointe.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=adresse@societe.fr
```

Options : `--router=ID` (appareil réseau ; par défaut le premier MikroTik), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (les crée désactivés, pour vérification). Le script RCE et la notification e-mail manquants sont créés automatiquement. Les messages partent une fois la messagerie configurée (Paramètres → E-mail et SMS).

## Droits des blocs

Les blocs SIEMDB agissent avec les droits de la personne propriétaire du workflow : une personne ordinaire ne peut rien faire dans une automatisation qu'elle ne peut pas faire dans le portail (p. ex. RCE exige le droit « gérer l'inventaire »). Les workflows des administrateurs agissent en administrateur. Si une personne perd l'accès à l'automatisation ou si son compte est désactivé, ses blocs cessent de fonctionner ; à la suppression du compte, le compte des administrateurs reprend ses workflows.

Le portail crée les comptes n8n et les identifiants « SIEMDB » (un jeton d'API avec la portée « automation », visible dans **API et jetons**). Rien à saisir.

## Approbation avant une étape

Les blocs qui modifient ou envoient quelque chose ont l'option **Require approval**. Une telle étape attend (jusqu'au nombre de minutes défini) une décision dans **À approuver**. **Approuver et exécuter** lance l'action aussitôt et le workflow continue avec son résultat ; **Refuser** ou l'expiration du délai termine l'étape en erreur. Sans cette option, les étapes s'exécutent immédiatement.

## Sauvegarde et mise à jour

`./run.sh export` enregistre aussi les données d'automatisation (workflows, historique, clé n8n) et `./run.sh import` les restaure. La première mise à jour vers une version avec automatisation télécharge l'image n8n (environ 2 Go). Le portail fonctionne aussi sans le conteneur n8n – la page Automatisation indique alors que le service ne répond pas.
