# Automatisation

<!-- grupa: Scripts | opis: Éditeur de flux intégré : déclencheurs, conditions, boucles, analyse de données, IA, scripts RCE, e-mail / SMS, approbations, historique des exécutions. -->

Le menu **Automatisation** relie des étapes en flux : quelque chose se produit (un nouvel incident, une alerte, un résultat de scan, un appareil cesse de répondre, un script RCE se termine, un appel API) ou une heure planifiée arrive, et des flèches mènent aux blocs suivants. Chaque bloc voit le résultat du précédent et de tous les blocs antérieurs.

L'éditeur fait partie du portail (sans service ni connexion séparés). Accès : les administrateurs toujours, les autres personnes si **Automatisation** est cochée dans leur profil de droits (Paramètres → Profils de droits).

## Pages

- **Automatisations** – la liste : activer / désactiver, **Lancer** (démarrage comme manuel), **Copier**, **Historique**, **Supprimer**. Les administrateurs voient tout, les autres personnes seulement les leurs.
- **Historique des exécutions** – résultat, déclencheur, durée et nombre d'étapes ; **Détails** montre les données du déclencheur et le résultat de chaque étape, **Afficher dans l'éditeur** le parcours sur le schéma. Les exécutions sélectionnées peuvent être relancées avec **Relancer la sélection** (par ex. après une panne de l'IA) ; **Sélectionner celles en erreur** choisit toutes celles qui ont échoué. La nouvelle exécution reçoit les mêmes données de déclencheur et le flux actuel, et ses étapes s'exécutent réellement.
- **À approuver** – étapes en attente d'approbation et dernières décisions. Quand quelque chose attend, la barre du haut affiche une icône avec un nombre.
- **Exclusions** – groupes nommés d'adresses IP, de réseaux (CIDR) et de domaines, par ex. « Ne pas créer de règles IP » avec vos propres réseaux, le VPN et l'adresse du portail. Ils sont utilisés par le bloc **Exclusions** ; les groupes ne modifient ni les incidents ni les journaux SIEM. Le compteur **Correspondances** indique combien de fois une entrée a joué, et chaque groupe liste les automatisations qui l'utilisent. Modifiés par un administrateur.
- **Nouvelle automatisation** – un éditeur vide.

## Éditeur

- **Ajouter des blocs** : cliquez sur un bloc dans la palette à gauche. Le nouveau bloc se place sous le bloc sélectionné (ou le dernier ajouté) et reçoit aussitôt une flèche de celui-ci. Les blocs peuvent aussi être glissés sur le schéma.
- **Les flèches** vont de haut en bas : tirez depuis le point de sortie (bas d'un bloc ; avec plusieurs sorties, le libellé est sous le point) vers le point d'entrée d'un autre bloc (en haut). Couleurs : vert – « oui » / « approbation », rouge – « non » / « refusé », violet pointillé – « répéter » dans une boucle. Une flèche ou un bloc cliqué se supprime avec la touche **Suppr** (un bloc aussi avec sa croix).
- **Réglages de l'étape** : cliquez sur un bloc – panneau à droite. Le bouton **{{ }}** à côté d'un champ insère des données du déclencheur, des étapes précédentes et des variables.
- **Enregistrer** enregistre le schéma ; **Enregistrer et tester** l'enregistre et lance aussitôt le flux avec les données de test du bloc **Manuel** ou **Appel API** ; avec un déclencheur d'incident, d'alerte, de résultat de scan, de disponibilité ou de fin de script RCE, avec un vrai événement choisi dans le champ **Données de test de l'éditeur** (par défaut le plus récent), comme s'il venait de se produire. Le test s'exécute réellement – IA, tâches, incidents, scripts RCE sur les appareils et messages. Seuls les blocs avec **Exiger une approbation avant l'exécution** coché attendent une approbation dans **À approuver** (ou via les boutons du panneau de l'étape). Le résultat apparaît sur le schéma : cadre vert – étape réussie, rouge – erreur, jaune – en attente, estompé – étape non atteinte ; les flèches du chemin suivi sont vertes quand l'étape qui suit s'est exécutée, bleues et animées pendant qu'elle tourne ou attend, et rouges en cas d'erreur. Un bloc cliqué affiche son état en haut du panneau : début, durée, résultat ou erreur et, s'il attend une approbation, son texte, le délai (sans décision l'étape se termine en erreur) et les boutons **Approuver** / **Refuser**. Sous le schéma se trouve le **Journal de l'exécution** : les étapes dans l'ordre avec l'heure, l'état, la durée et un court résultat ; un clic sur une ligne affiche ce bloc. L'éditeur montre tout de suite la dernière exécution et l'actualise tant qu'elle dure ; une exécution en cours peut être arrêtée avec **Annuler** (l'étape en cours se termine, les suivantes ne s'exécutent plus).
- **Agent IA** (section dépliable au-dessus des réglages de l'étape) : décrivez avec des mots simples ce qui doit se passer, par ex. « nouvel incident → rapport PDF par e-mail → ping 8.8.8.8 sur l'appareil de l'incident », puis cliquez sur **Construire le schéma**. L'agent choisit les blocs, les flèches et les données entre les étapes, n'utilise que des scripts RCE, notifications et projets existants et indique sous le bouton ce qu'il faut vérifier. Le brouillon arrive sur le schéma – rien n'est enregistré ni lancé avant un clic sur **Enregistrer**. Les scripts RCE et les messages du brouillon ont l'approbation avant exécution cochée. L'agent utilise la clé de **Paramètres → Assistant IA** (en général quelques centimes) et nécessite l'accès à l'Assistant IA ; les adresses IP de la description sont masquées comme dans les autres étapes IA. Si la description demande expressément un automatisme sans questions (par ex. « qu'il ne demande pas »), aucune étape n'attend d'approbation. Les équipements cités par leur IP et les personnes citées par leur prénom sont transmis à l'agent avec leurs id ; dans une boucle sur une liste, il remplace lui-même `{{ trigger.… }}` par l'élément courant `{{ loop.item.… }}`. La dernière description est enregistrée avec l'automatisation et revient datée dans le champ de description – vous pouvez la corriger et reconstruire le schéma.
- La liste **Exécutions** de la barre affiche sur le schéma chacune des dernières exécutions. Les boutons loupe changent le zoom, ⤢ ajuste tout le schéma à la fenêtre et le bouton arbre dispose les blocs depuis le déclencheur vers le bas (branches côte à côte). Les schémas des versions précédentes (blocs en ligne) sont disposés ainsi automatiquement à l'ouverture – enregistrez pour garder la nouvelle disposition.

Une automatisation a un seul déclencheur. Seule une automatisation avec déclencheur peut être activée.

## Blocs

**Déclencheurs**

- **Manuel** – le bouton **Lancer** ou un test dans l'éditeur ; champ **Données de test (JSON)**.
- **Planning** – toutes les N minutes, tous les jours à une heure, certains jours de la semaine ou expression cron (minute heure jour mois jour-de-semaine, p. ex. `0 7 * * 1-5`).
- **Incident de sécurité** – incident nouveau ou modifié, seuil de gravité, éventuellement seulement s'il contient un texte (nom, hôte, IP). Quand le niveau d’un incident ouvert atteint le seuil, l’automatisation pour les nouveaux incidents démarre aussi pour lui (une fois).
- **Alerte d'un appareil ou serveur** – alerte levée ou retour à la normale, type d'élément.
- **Résultat du scan** – fin du scan d'un appareil (réussi / en erreur).
- **Disponibilité de l'appareil** – vérification rapide (ping / port) : a cessé ou recommence de répondre.
- **Fin d'un script RCE** – résultat du script (réussi / en erreur), éventuellement d'un seul script.
- **Appel API** – démarrage depuis l'extérieur (voir plus bas).

**Flux**

- **Condition** – toutes les conditions ou n'importe laquelle (est égal à, supérieur, contient, commence par, motif regex, vide…) ; sorties **oui** / **non**.
- **Choix du chemin** – compare une valeur à une liste de cas (un par ligne) ; chaque cas a sa sortie, la dernière est **autre**.
- **Exclusions** – recherche les adresses IP (et les domaines, si le groupe en contient) dans la valeur indiquée, par ex. `{{ steps.8.data.ip }}` ou `{{ loop.item }}`, et les vérifie dans le groupe choisi. Une adresse du groupe va vers la sortie **exclu**, sinon vers **suite**. Mode **n'importe quelle adresse est dans le groupe** ou **toutes les adresses sont dans le groupe**. Les données passent sans changement, avec les champs `excluded`, `matched` (adresses du groupe) et `kept` (adresses hors du groupe) ajoutés. Placez-le avant une étape qui bloque une adresse (par ex. RCE avec une règle de pare-feu), pour que l'automatisation ne bloque jamais vos propres adresses.
- **Évaluation de la menace (sans IA)** – décide du blocage d'une adresse sans appeler l'IA, donc sans coût. Additionne des points (0–100) : niveau de l'incident (faible 5, moyen 20, élevé 40, critique 55), règle marquée d'une technique d'attaque (+10), nombre d'occurrences (+5 à +15), autres incidents de cette adresse en 30 jours (+10 à +30), incident antérieur élevé ou critique (+10), attaques sur différents appareils (+15), incidents acceptés comme risque connu (−30). La **sensibilité** fixe les seuils : confiant (blocage à partir de 85, pas de blocage jusqu'à 45), calme (70 / 35), équilibré (55 / 25), vigilant (40 / 15), panique (bloque toute adresse étrangère). Sorties : **bloquer**, **ne pas bloquer** et **incertain** – résultat entre les seuils ; branchez-y l'étape IA, l'IA n'évalue alors que les cas douteux. Une adresse privée, propre, exclue ou du scanner SIEMDB donne toujours **ne pas bloquer**. Les raisons sont dans `{{ prev.reason_text }}`, le résultat dans `{{ prev.score }}`.
- **Boucle** – N fois, pour chaque élément d'une liste ou tant qu'une condition est remplie. La sortie **répéter** mène aux étapes de la boucle – reliez la dernière par une flèche à l'entrée de la boucle ; après la dernière répétition, la sortie **prêt** est utilisée. Dans la boucle : `{{ loop.item }}`, `{{ loop.index }}` (à partir de 0), `{{ loop.n }}` (à partir de 1). Limite : champ **Répétitions au maximum**, 1000 au plus.
- **Pause** – attend des secondes, minutes ou heures.
- **Approbation humaine** – attend une décision dans **À approuver** : sortie **approbation** ou **refusé** (aussi à l'expiration du délai).
- **Fin** – termine l'exécution comme réussie ou en erreur.

**Données**

- **Récupérer des données SIEMDB** – incidents et détails d'un incident, les **appareils liés** à l'incident (chacun avec un champ `ref` de la forme `type:id`, le type d'appareil pour RCE et l'indicateur `main` pour l'appareil principal), **les tâches de l'incident et leur avancement**, une **synthèse des incidents** (nouveaux des dernières heures, pris en charge – en cours ou avec un responsable, anciens non résolus et non pris en charge, clos pendant la période ; texte prêt dans `text`), **l'avancement des tâches par incident** (terminées sur le total, avancement moyen, tâches en retard, incidents sans tâches), alertes actives, éléments de l'inventaire, appareils, **vulnérabilités avec l'appareil** (chacune a `device_ref` et le nom de l'appareil ; la liste `devices` regroupe les appareils avec leurs CVE ; filtre par appareils, p. ex. `{{ trigger.entity_type }}:{{ trigger.entity_id }}` ou la liste de l'étape « appareils liés »), **logs SIEM** (une requête comme dans la recherche SIEM sur les dernières minutes, serveurs Linux, réseau ou les deux ; une requête vide ne renvoie rien) et le résultat d'une exécution RCE.
- **Analyse des données** – JSON, CSV, lignes, tableau texte (p. ex. sortie `print` de MikroTik), clé : valeur ou expression régulière à groupes nommés. Résultat : `items` (liste) et `count`.
- **Synthèse des données pour l'IA** – à partir de données volumineuses (journaux SIEM, incidents, plusieurs étapes à la fois), conserve les adresses IP avec leur nombre d'occurrences (les externes à part, réseaux internes configurables), les messages répétés avec un exemple, les hôtes, les programmes et la plage horaire ; l'adresse externe la plus fréquente est `top_ip`. Placez-la avant l'étape IA. Si les données pour l'IA dépassent encore la limite (environ 200 000 caractères), l'étape IA ne s'arrête plus sur une erreur : elle raccourcit les données et y joint une telle synthèse.
- **Filtrer et trier une liste** – garde les éléments qui remplissent les conditions (champ de l'élément : `{{ item.nom }}`), trie et tronque.
- **Définir des variables** – enregistre des valeurs comme `{{ vars.nom }}` ; le champ **Augmenter une variable de 1** crée un compteur.
- **Texte depuis un modèle** – compose un texte à partir des données (`{{ prev.text }}` pour les étapes suivantes).
- **Rapport du menu Rapports** – rapport prédéfini ou enregistré (incidents et attaques, vulnérabilités, système, tâches, utilisation de l'IA) pour la période choisie : texte, chiffres et fichier. Détails dans la rubrique « Rapports ».
- **Rapport de vulnérabilités (PDF)** – chiffres, un court texte pour le message et un fichier PDF avec la liste complète.
- **Créer un fichier** – PDF, TXT, CSV, JSON ou Markdown à partir de texte, p. ex. en pièce jointe.

**IA** (clé de Paramètres → Assistant IA ; les adresses IP de l'instruction et des données sont masquées comme dans l'Assistant)

- **IA : traiter** – instruction et données des étapes précédentes ; résultat en texte, données JSON (champs pour les étapes suivantes, p. ex. `{{ prev.data.level }}`), code ou fichier.
- **IA : choisir le chemin** – classe les données dans une catégorie ; chaque catégorie a sa sortie, la dernière est **autre**.
- **IA : filtrer une liste** – garde les éléments qui remplissent le critère décrit (p. ex. « seulement les vraies attaques »).

Rédigez l’instruction avec des mots simples, p. ex. « évalue s’il s’agit d’une attaque et donne l’adresse à bloquer ». L’IA reçoit avec elle une description intégrée de SIEMDB et des règles d’évaluation des attaques, le but et les étapes de cette automatisation, ce que les étapes suivantes feront de la réponse (conditions, variables du script) et des faits du portail sur les adresses IP des données : propre, privée, dans un groupe d’exclusion, équipement connu, incidents antérieurs. Les connaissances sur l’environnement de Paramètres → Assistant IA sont aussi jointes. L’IA n’exécute rien elle-même : ce sont les blocs suivants qui agissent ; s’il manque un bloc nécessaire, l’IA doit le signaler. Le texte des journaux est marqué comme donnée et l’IA doit ignorer les instructions qu’un attaquant y aurait écrites.

**Actions**

- **Script RCE sur un appareil** – un script sur un élément (éventuellement avec un jeu de Credentials), en attendant le résultat. L'élément peut être fixe ou pris **dans les données** : le type « appareil issu des données (type:id) » et le champ **Appareil**, p. ex. `{{ loop.item.ref }}` dans une boucle sur les appareils de l'incident, `{{ prev.main.ref }}` ou `{{ item.device_ref }}` depuis la liste des vulnérabilités. Le script est fixe, **choisi selon le type d'appareil** (le premier de la liste **Scripts autorisés** pour MikroTik, Linux, Windows… ; la même automatisation fonctionne alors sur des appareils différents) ou choisi par une étape précédente (p. ex. IA) – lui aussi uniquement dans la liste autorisée. Les variables de l'automatisation remplacent `[FLOW:nom]` dans le texte du script ; chaque variable a une règle (adresse IP, réseau, nombre, mot, nom d'hôte, adresse MAC, texte court sans caractères du shell) – une valeur non conforme arrête le script avant son lancement. Un script avec `[FLOW:…]` lancé manuellement depuis le menu RCE ne s'exécute pas.
- **E-mail / SMS** – envoi via une notification de Paramètres → Notifications (destinataires et canal de là), objet et texte propres, pièces jointes des étapes précédentes (p. ex. `{{ prev.file }}` ; e-mail uniquement, 8 Mo au total). Le choix **notifications de nouveaux incidents (paramètres du SIEM)** envoie par toutes les notifications cochées dans SIEM → Paramètres (p. ex. e-mail avec la pièce jointe et SMS sans) – un seul bloc pour les alertes d'incident dans toutes les automatisations.
- **Tâche dans un projet** – une tâche ou **une par élément de la liste** (p. ex. une liste de tâches de l'IA : `{{ prev.data.tasks }}` ; dans le titre et la description, l'élément est `{{ item }}`, p. ex. `{{ item.title }}`, l'échéance p. ex. `{{ item.days }}` jours ; au plus 30 tâches, une seule approbation pour toute la liste). Avec le champ **Incident (id)**, les tâches vont dans le plan de remédiation de l'incident (fiche de l'incident, rapports d'avancement) et reçoivent ses appareils. Champs **Début** et **Fin** (par ex. `{{ item.start }}`, `{{ item.end }}`), **Responsables** et **Dépend de** (titres des tâches précédentes de la même liste, par ex. `{{ item.depends_on }}` – elles deviennent des tâches parentes).
- **Incident : ajouter / modifier**, **Analyse IA de l'incident**. Lors de la modification d'un incident, on peut remplir **Causes**, **Actions** et **Enseignements** (par ex. depuis l'IA).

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

Une automatisation avec le déclencheur **Appel API** démarre via `POST /api.php/v1/automation/flows/{id}/run` avec un jeton API de portée **automation** (API et jetons). Le corps JSON va dans `{{ trigger }}`. `GET /api.php/v1/automation/flows` renvoie la liste, `GET /api.php/v1/automation/runs/{id}` l'état d'une exécution. `GET /api.php/v1/automation/reports` et `/reports/{clé ou id}` renvoient les rapports du menu Rapports.

## Automatisations d'exemple

Une commande dans le conteneur du portail crée des exemples prêts sur le compte des administrateurs :

- **intrusion → table des connexions du routeur → e-mail** : un nouvel incident (gravité élevée ou plus) lance sur un routeur MikroTik le script RCE « Tablica połączeń (MikroTik) » (lecture seule) et envoie un e-mail avec la description de l'incident et le résultat du script ;
- **rapport quotidien des vulnérabilités (PDF) → e-mail** : chaque jour à 7:00 un rapport avec le fichier PDF en pièce jointe ;
- **incident → analyse IA → rapport → tâches → RCE sur l'appareil** : les détails de l'incident, les vulnérabilités de son appareil et les logs SIEM de ses adresses sont envoyés à l'IA, qui évalue le risque et propose des tâches de remédiation ; un rapport PDF est créé, les tâches vont dans le plan de remédiation de l'incident, un « Ping 8.8.8.8 » adapté au type d'appareil s'exécute sur l'appareil de l'incident, puis un e-mail avec le rapport part ;
- **incident → IA → rapport → tâches → RCE sur les appareils liés** : comme ci-dessus, mais le ping s'exécute en boucle sur chaque appareil cité dans l'incident (compatible RCE) et l'e-mail regroupe les résultats ;
- **synthèse quotidienne des incidents** : à 7:00 les incidents répartis en nouveaux, pris en charge (en cours), anciens non résolus et clos – PDF et e-mail ;
- **avancement quotidien des tâches de remédiation par incident** : à 7:30, pour chaque incident non résolu, ses tâches, l'avancement et les tâches en retard, ainsi que la liste des incidents sans tâches – PDF et e-mail.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=adresse@entreprise.fr
```

Options : `--router=ID` (appareil réseau pour le premier exemple ; par défaut le premier MikroTik, sans lui cet exemple est ignoré), `--project=ID` (projet pour les tâches de remédiation ; par défaut « Zadania naprawcze z automatyzacji » est créé), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (les crée toutes désactivées). Les exemples avec IA, RCE et tâches sont toujours créés désactivés – relisez-les et activez-les dans l'éditeur (ils nécessitent une clé IA). Les scripts RCE manquants (« Ping 8.8.8.8 » pour chaque type d'appareil, table des connexions) et la notification e-mail sont créés par la commande. Les messages partent une fois la messagerie configurée (Paramètres → E-mail et SMS).

## Limites et travail en arrière-plan

Quand une heure planifiée arrive alors que l’exécution précédente de cette automatisation est encore en cours, cette heure est ignorée (entrée dans le journal des événements) : deux exécutions ne doublent pas les tâches ni les messages.

Le bloc **Récupérer des données SIEMDB** classe les incidents du plus dangereux au moins dangereux, une automatisation les traite donc en premier. Les journaux SIEM avec les deux sources couvrent aussi les événements des outils et des serveurs web.

Les exécutions se font en arrière-plan (le planning est vérifié environ toutes les 10 s) : au plus 5 à la fois, 1000 étapes par exécution, 200 blocs par automatisation, 50 exécutions en attente d'une même automatisation. Une automatisation ne se lance pas elle-même, et une chaîne d'événements (une automatisation crée un incident qui en lance une autre) a au plus 3 niveaux. L'historique garde les 200 dernières exécutions de chaque automatisation. Une automatisation déclenchée par un événement et sans étape IA est prioritaire : 3 places leur sont réservées et 500 peuvent attendre, si bien que le blocage d’un attaquant n’attend pas derrière les analyses IA.

## Passage depuis n8n (jusqu'à la version 2.9)

Depuis la version 3.0, n8n n'est plus utilisé : son conteneur est supprimé lors de la mise à jour, et les comptes et jetons n8n sont effacés. Les flux n8n ne sont pas repris – les exemples peuvent être recréés avec la commande ci-dessus. Les données n8n restent dans le volume Docker `automation` jusqu'à ce que vous le supprimiez manuellement.
