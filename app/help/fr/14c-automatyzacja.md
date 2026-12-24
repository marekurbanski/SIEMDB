# Automatisation

<!-- grupa: Scripts | opis: Éditeur de flux intégré : déclencheurs, conditions, boucles, analyse de données, IA, scripts RCE, e-mail / SMS, approbations, historique des exécutions. -->

Le menu **Automatisation** relie des étapes en flux : quelque chose se produit (un nouvel incident, une alerte, un résultat de scan, un appareil cesse de répondre, un script RCE se termine, un appel API) ou une heure planifiée arrive, et des flèches mènent aux blocs suivants. Chaque bloc voit le résultat du précédent et de tous les blocs antérieurs.

L'éditeur fait partie du portail (sans service ni connexion séparés). Accès : les administrateurs toujours, les autres personnes si **Automatisation** est cochée dans leur profil de droits (Paramètres → Profils de droits).

## Pages

- **Automatisations** – la liste : activer / désactiver, **Lancer** (démarrage comme manuel), **Copier**, **Historique**, **Supprimer**. Les administrateurs voient tout, les autres personnes seulement les leurs.
- **Historique des exécutions** – résultat, déclencheur, durée et nombre d'étapes ; **Détails** montre les données du déclencheur et le résultat de chaque étape, **Afficher dans l'éditeur** le parcours sur le schéma.
- **À approuver** – étapes en attente d'approbation et dernières décisions. Quand quelque chose attend, la barre du haut affiche une icône avec un nombre.
- **Nouvelle automatisation** – un éditeur vide.

## Éditeur

- **Ajouter des blocs** : cliquez sur un bloc dans la palette à gauche. Le nouveau bloc se place après le bloc sélectionné (ou le dernier ajouté) et reçoit aussitôt une flèche de celui-ci. Les blocs peuvent aussi être glissés sur le schéma.
- **Flèches** : tirez depuis le point de sortie (côté droit d'un bloc) vers l'entrée d'un autre bloc. Couleurs : vert – « oui » / « approbation », rouge – « non » / « refusé », violet pointillé – « répéter » dans une boucle. Une flèche ou un bloc cliqué se supprime avec la touche **Suppr** (un bloc aussi avec sa croix).
- **Réglages de l'étape** : cliquez sur un bloc – panneau à droite. Le bouton **{{ }}** à côté d'un champ insère des données du déclencheur, des étapes précédentes et des variables.
- **Enregistrer** enregistre le schéma ; **Enregistrer et tester** l'enregistre et lance aussitôt le flux avec les données de test du bloc **Manuel** ou **Appel API** (les autres déclencheurs démarrent avec des données vides). Le résultat apparaît sur le schéma : cadre vert – étape réussie, rouge – erreur, jaune – en attente, estompé – étape non atteinte ; le chemin suivi est montré par des flèches bleues animées. Un bloc cliqué affiche son résultat.
- La liste **Exécutions** de la barre affiche sur le schéma n'importe laquelle des dernières exécutions. Les loupes changent le zoom et ⤢ ajuste tout le schéma à la fenêtre.

Une automatisation a un seul déclencheur. Seule une automatisation avec déclencheur peut être activée.

## Blocs

**Déclencheurs**

- **Manuel** – le bouton **Lancer** ou un test dans l'éditeur ; champ **Données de test (JSON)**.
- **Planning** – toutes les N minutes, tous les jours à une heure, certains jours de la semaine ou expression cron (minute heure jour mois jour-de-semaine, p. ex. `0 7 * * 1-5`).
- **Incident de sécurité** – incident nouveau ou modifié, seuil de gravité, éventuellement seulement s'il contient un texte (nom, hôte, IP).
- **Alerte d'un appareil ou serveur** – alerte levée ou retour à la normale, type d'élément.
- **Résultat du scan** – fin du scan d'un appareil (réussi / en erreur).
- **Disponibilité de l'appareil** – vérification rapide (ping / port) : a cessé ou recommence de répondre.
- **Fin d'un script RCE** – résultat du script (réussi / en erreur), éventuellement d'un seul script.
- **Appel API** – démarrage depuis l'extérieur (voir plus bas).

**Flux**

- **Condition** – toutes les conditions ou n'importe laquelle (est égal à, supérieur, contient, commence par, motif regex, vide…) ; sorties **oui** / **non**.
- **Choix du chemin** – compare une valeur à une liste de cas (un par ligne) ; chaque cas a sa sortie, la dernière est **autre**.
- **Boucle** – N fois, pour chaque élément d'une liste ou tant qu'une condition est remplie. La sortie **répéter** mène aux étapes de la boucle – reliez la dernière par une flèche à l'entrée de la boucle ; après la dernière répétition, la sortie **prêt** est utilisée. Dans la boucle : `{{ loop.item }}`, `{{ loop.index }}` (à partir de 0), `{{ loop.n }}` (à partir de 1). Limite : champ **Répétitions au maximum**, 1000 au plus.
- **Pause** – attend des secondes, minutes ou heures.
- **Approbation humaine** – attend une décision dans **À approuver** : sortie **approbation** ou **refusé** (aussi à l'expiration du délai).
- **Fin** – termine l'exécution comme réussie ou en erreur.

**Données**

- **Récupérer des données SIEMDB** – incidents, détails d'un incident, alertes actives, éléments de l'inventaire, appareils, vulnérabilités, résultat d'une exécution RCE.
- **Analyse des données** – JSON, CSV, lignes, tableau texte (p. ex. sortie `print` de MikroTik), clé : valeur ou expression régulière à groupes nommés. Résultat : `items` (liste) et `count`.
- **Filtrer et trier une liste** – garde les éléments qui remplissent les conditions (champ de l'élément : `{{ item.nom }}`), trie et tronque.
- **Définir des variables** – enregistre des valeurs comme `{{ vars.nom }}` ; le champ **Augmenter une variable de 1** crée un compteur.
- **Texte depuis un modèle** – compose un texte à partir des données (`{{ prev.text }}` pour les étapes suivantes).
- **Rapport de vulnérabilités (PDF)** – chiffres, un court texte pour le message et un fichier PDF avec la liste complète.
- **Créer un fichier** – PDF, TXT, CSV, JSON ou Markdown à partir de texte, p. ex. en pièce jointe.

**IA** (clé de Paramètres → Assistant IA ; les adresses IP de l'instruction et des données sont masquées comme dans l'Assistant)

- **IA : traiter** – instruction et données des étapes précédentes ; résultat en texte, données JSON (champs pour les étapes suivantes, p. ex. `{{ prev.data.level }}`), code ou fichier.
- **IA : choisir le chemin** – classe les données dans une catégorie ; chaque catégorie a sa sortie, la dernière est **autre**.
- **IA : filtrer une liste** – garde les éléments qui remplissent le critère décrit (p. ex. « seulement les vraies attaques »).

**Actions**

- **Script RCE sur un appareil** – un script sur un élément (éventuellement avec un jeu de Credentials), en attendant le résultat. Le script est fixe ou choisi par une étape précédente (p. ex. IA) – alors uniquement dans la liste **Scripts autorisés**. Les variables de l'automatisation remplacent `[FLOW:nom]` dans le texte du script ; chaque variable a une règle (adresse IP, réseau, nombre, mot, nom d'hôte, adresse MAC, texte court sans caractères du shell) – une valeur non conforme arrête le script avant son lancement. Un script avec `[FLOW:…]` lancé manuellement depuis le menu RCE ne s'exécute pas.
- **E-mail / SMS** – envoi via une notification de Paramètres → Notifications (destinataires et canal de là), objet et texte propres, pièces jointes des étapes précédentes (p. ex. `{{ prev.file }}` ; e-mail uniquement, 8 Mo au total).
- **Incident : ajouter / modifier**, **Tâche dans un projet**, **Analyse IA de l'incident**.

Le code écrit par l'IA ne s'exécute jamais tout seul : il sort en texte ou en fichier. Seul un script RCE enregistré dans le portail peut être lancé.

Chaque bloc d'action a le champ **En cas d'erreur** : arrêter l'automatisation ou continuer (résultat de l'étape : `error`).

## Données entre les étapes

Dans les champs marqués **{{ }}**, vous écrivez des expressions :

- `{{ trigger.title }}` – données du déclencheur, `{{ prev.output }}` – résultat de l'étape précédente, `{{ steps.3.items }}` – résultat de l'étape #3 (le numéro figure sur le bloc), `{{ vars.n }}` – variables, `{{ now }}`, `{{ today }}`.
- Filtres après une barre : `{{ prev.items | count }}`, `{{ prev.items | pluck:host | join:", " }}`, `{{ trigger.source_ip | default:"-" }}`, `{{ prev.output | slice:0:2000 }}`, `{{ trigger.time | date:"Y-m-d H:i" }}`. Disponibles : json, text, upper, lower, trim, count, first, last, keys, lines, join, default, number, round, replace, date, slice, pluck. Mettez entre guillemets un argument contenant deux-points ou une barre.
- Un champ ne contenant qu'une seule expression transmet la valeur sans la convertir en texte (p. ex. une liste pour une boucle ou un fichier pour une pièce jointe).

## Approbation avant une étape

Les blocs qui modifient ou envoient quelque chose ont l'option **Exiger une approbation avant l'exécution**. Une telle étape attend (jusqu'au nombre de minutes fixé) une décision dans **À approuver**. **Approuver** exécute l'action aussitôt et l'automatisation continue ; **Refuser** ou l'expiration du délai termine l'étape par un refus (avec **En cas d'erreur : continuer** – résultat `error`). Sans cette option, les étapes s'exécutent immédiatement.

## Droits

Une automatisation s'exécute avec les droits de la personne à qui elle appartient : une personne ordinaire ne peut rien y faire qu'elle ne puisse faire dans le portail (p. ex. le RCE exige le droit « gestion de l'inventaire »). Les automatisations des administrateurs et celles créées par la commande s'exécutent comme administrateur.

## Appel depuis l'extérieur (API)

Une automatisation avec le déclencheur **Appel API** démarre via `POST /api.php/v1/automation/flows/{id}/run` avec un jeton API de portée **automation** (API et jetons). Le corps JSON va dans `{{ trigger }}`. `GET /api.php/v1/automation/flows` renvoie la liste, `GET /api.php/v1/automation/runs/{id}` l'état d'une exécution.

## Automatisations d'exemple

Une commande dans le conteneur du portail crée deux exemples prêts sur le compte des administrateurs :

- **intrusion → table des connexions du routeur → e-mail** : un nouvel incident (gravité élevée ou plus) lance sur un routeur MikroTik le script RCE « Tablica połączeń (MikroTik) » (lecture seule) et envoie un e-mail avec la description de l'incident et le résultat du script ;
- **rapport quotidien des vulnérabilités (PDF) → e-mail** : chaque jour à 7:00 un rapport avec le fichier PDF en pièce jointe.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=adresse@entreprise.fr
```

Options : `--router=ID` (appareil réseau ; par défaut le premier MikroTik), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (les crée désactivées, pour relecture). Le script RCE et la notification e-mail manquants sont créés par la commande. Les messages partent une fois la messagerie configurée (Paramètres → E-mail et SMS).

## Limites et travail en arrière-plan

Les exécutions se font en arrière-plan (le planning est vérifié environ toutes les 10 s) : au plus 5 à la fois, 1000 étapes par exécution, 200 blocs par automatisation, 50 exécutions en attente d'une même automatisation. Une automatisation ne se lance pas elle-même, et une chaîne d'événements (une automatisation crée un incident qui en lance une autre) a au plus 3 niveaux. L'historique garde les 200 dernières exécutions de chaque automatisation.

## Passage depuis n8n (jusqu'à la version 2.9)

Depuis la version 3.0, n8n n'est plus utilisé : son conteneur est supprimé lors de la mise à jour, et les comptes et jetons n8n sont effacés. Les flux n8n ne sont pas repris – les exemples peuvent être recréés avec la commande ci-dessus. Les données n8n restent dans le volume Docker `automation` jusqu'à ce que vous le supprimiez manuellement.
