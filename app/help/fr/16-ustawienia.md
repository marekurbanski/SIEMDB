# Paramètres, historique et nettoyage
<!-- grupa: Administration | opis: Combien de temps conserver l'historique, ce qui se passe à la suppression d'éléments et comment garder la base sous contrôle. -->

## Mise à jour

La carte en haut des `Paramètres` affiche la version et les modifications disponibles (vérifiées automatiquement toutes les 12 heures ou avec le bouton « Rechercher des mises à jour »). **Mettre à jour** télécharge la nouvelle version depuis le dépôt :

- pendant un moment, la page « Mise à jour en cours » remplace le portail, et les scans attendent,
- une sauvegarde de la base est effectuée avant la modification ; les données, pièces jointes et mots de passe sont conservés,
- en cas d'échec, la version précédente est restaurée avec la base, et la raison est affichée dans cette carte.

Peu importe le nombre de versions sautées. La même opération depuis le serveur : `./run.sh update`.

## Conservation de l'historique

`Paramètres` (administrateur uniquement) :

- **Valeurs par défaut** en jours (0 = sans limite) pour les graphiques d'utilisation, l'historique de disponibilité et le journal des actions.
- **Exceptions pour les projets et les étiquettes** – p. ex. projet « Production » 730 jours, étiquette « test » 14 jours. Une exception remplace la valeur par défaut ; lorsque plusieurs correspondent, la durée la plus longue s'applique.
- **Réduction des graphiques** – passé un certain nombre de jours, un seul échantillon par heure est conservé.
- **Nombre d'exécutions de scans** (avec journal) conservées par équipement.
- **Occupation** – nombre de lignes, taille, croissance par jour ; bouton « Nettoyer maintenant ».

Le nettoyage se lance automatiquement une fois par jour.

## Suppression d'éléments

Supprimer un élément supprime tout ce qui n'appartenait qu'à lui – y compris dans les éléments enfants supprimés avec lui (serveur → hyperviseurs → VM → applications ; équipement réseau → interfaces et réseaux WiFi) :

- graphiques d'utilisation, historique de disponibilité, logiciels détectés et historique des versions,
- photos, accès d'administration, noms personnalisés,
- affectations aux projets, étiquettes, personnes et VLAN.

Les ressources partagées **sont conservées** (VLAN, réseaux, projets, étiquettes, personnes, licences), tout comme les entrées du journal des actions et – sous forme de description – les étapes des chemins d'accès. L'accès de scan de l'élément supprimé est **désactivé**, pour que le scan suivant ne le recrée pas.

### Entreprise et projet

Avant la suppression, un aperçu s'affiche : ce qui disparaîtra avec l'entrée, ce qui sera conservé et pourquoi. Les éléments appartenant **uniquement** aux projets supprimés sont supprimés avec eux ; un élément également affecté ailleurs est conservé et ne perd que cette affectation. Pour un projet, il existe la variante « supprimer uniquement l'entrée, conserver les éléments ».

## Analyse des équipements

**Analyses simultanées** – nombre d'équipements des « Agents de scan » que le portail analyse en même temps (1–500, 4 par défaut ; au plus autant démarrent en même temps que la base de données le permet : `max_connections` moins 40, et seulement si le serveur a de la mémoire libre : au moins 10 % et 512 Mo). Chacun est un processus distinct avec sa propre connexion à la base, environ 30 Mo de mémoire. Les sondes et agents relais analysent à leur propre rythme. Dans la même carte : **Passage complet toutes les** (portail, 15 min par défaut), valeurs par défaut pour les **agents relais** (équipements simultanés, analyse complète toutes les – l'agent les récupère au contact du portail ; pour un agent, modifiez-les sur la page Relais → Réseaux), pour le **balayage des réseaux supplémentaires** depuis Linux et Proxmox (processus simultanés, au plus toutes les – chaque équipement peut avoir les siens) et pour les **agents sur les hôtes** (rapport au plus toutes les). **Vérification rapide toutes les** (portail et valeur par défaut des agents relay, 0–60 min, 5 par défaut, 0 = désactivée) – test léger pour savoir si un équipement est vivant, indépendant du scan complet (voir [Disponibilité](help:dostepnosc)) ; dans un grand réseau, réglez alors le passage complet moins souvent, p. ex. toutes les quelques heures.

**Intervalle minimal entre analyses** – l'analyse automatique ignore un équipement analysé il y a moins de ce nombre de minutes (0–1440, 10 par défaut, 0 = sans limite). « Mettre à jour » manuel analyse toujours immédiatement.

## Scan du voisinage et scan approfondi

La carte règle le [scan approfondi](help:otoczenie) des hôtes découverts :

| Paramètre | Signification |
|---|---|
| Processus simultanés | nombre d'hôtes scannés en même temps (1–16, 3 par défaut) |
| Répéter tous les (jours) | à quelle fréquence revenir aux hôtes marqués « Scan approfondi : Oui » (7 par défaut ; 0 = une seule fois et à la demande) |
| Limite de temps par hôte | passé ce nombre de secondes, un résultat partiel est enregistré (180 par défaut) |
| Communautés SNMP à tester | 5 noms au maximum ; champ vide = seul SNMP v3 est détecté |
| Utiliser nmap | reconnaissance des versions des services si nmap est dans l'image ; sans lui, les tests intégrés fonctionnent |
| Essayer de reconnaître le système (`-O`) | nécessite le droit d'utiliser des paquets bruts ; à défaut, l'étape est ignorée |
| Ping de diffusion | indique si le scan du voisinage ordinaire doit envoyer un ping à l'adresse de diffusion avant de lire l'ARP |

Les modifications s'appliquent dès le prochain scan, sans redémarrage. Les indicateurs au-dessus du formulaire montrent combien d'hôtes ont le scan activé, combien attendent et si nmap est installé.

> Sous Docker Desktop (macOS, Windows), le conteneur voit le réseau à travers une traduction d'adresses : la reconnaissance des versions des services fonctionne, mais l'empreinte du système (`-O`) décrit alors l'intermédiaire, pas l'hôte. Sur un serveur Linux, cette limite n'existe pas lorsque le portail fonctionne dans le réseau de l'hôte : `./install.sh --network host` (valeur par défaut des nouvelles installations sous Linux).

## Nettoyage après suppression d'éléments

Dans les `Paramètres`, vous pouvez vérifier (à blanc) et supprimer les entrées orphelines – celles qui pointent vers des éléments qui n'existent plus. La même opération est effectuée automatiquement une fois par jour.

## Sauvegardes

- `Paramètres → Export et vidage` crée un fichier avec toute la base, la clé de chiffrement et les pièces jointes. Le téléchargement demande votre mot de passe.
- Le fichier se charge avec `./run.sh import fichier.tar.gz`. **L'import remplace la base actuelle.**
- Les cases **Ce qui va dans le fichier** permettent de faire une copie d'une partie des données : comptes et paramètres (avec les clés API), automatisations et RCE, appareils, catalogue CVE, autres données d'inventaire. Tout coché donne une copie complète. L'import d'une copie partielle ne remplace que les tables du fichier, laisse le reste de la base et la clé de chiffrement intacts, et rechiffre les mots de passe du fichier avec la clé du portail cible. Les deux portails doivent avoir la même version. Les liens vers des données absentes du fichier ne mèneront nulle part ou vers une autre entrée – pour tout déplacer, utilisez la copie complète.
- `./run.sh export` fait une copie plus complète : elle contient aussi le fichier `.env` et les clés de tunnel des agents relais.
- Une copie permet de lire tous les mots de passe enregistrés. Conservez-la en lieu sûr.
- **La clé de chiffrement des mots de passe** est le fichier `app/storage/scan_secret.key`. Sans lui, les mots de passe enregistrés sont illisibles.

## Vider toute la base

Sur la même page, pour les administrateurs uniquement :

| Mode | Ce qui reste |
|---|---|
| Appareils seulement | accès de scan, RCE, automatisations et exclusions, projets, tâches, documents, réseaux, VLAN, incidents, comptes et paramètres ; les appareils, tout ce qui a été collecté à leur sujet et les mots de passe qui y sont enregistrés sont supprimés |
| Données seulement | utilisateurs, profils, paramètres, notifications, plannings, traductions, jetons API, agents relais |
| Tout | seulement votre compte, les dictionnaires et le catalogue CVE |

1. Choisissez le mode et saisissez votre mot de passe.
2. Sur le deuxième écran, vérifiez combien de données vont disparaître, cochez la confirmation et saisissez la phrase indiquée. Vous avez 5 minutes.

Le portail enregistre d'abord lui-même une copie complète sur le serveur. Sans copie réussie, il ne supprime rien. Les scans en cours et les autres tâches d’arrière-plan sont interrompus : inutile de les attendre.
