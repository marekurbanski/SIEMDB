# Premiers pas
<!-- grupa: Premiers pas | opis: Disposition de l'écran, recherche, filtre global et fiche d'un élément. -->

SIEMDB est un inventaire d'infrastructure : entreprises, centres de données, matériel, machines virtuelles, réseaux, projets et applications – liés entre eux et en grande partie renseignés automatiquement par les scans. Ce sujet explique comment s'y retrouver.

## Disposition de l'écran

- **Menu à gauche** – listes d'éléments regroupées par thème (Projets, Organisation, Emplacements, Serveurs physiques, Virtualisation, Réseau, Applications, Cartes) et Paramètres avec ses sous-menus (agents, utilisateurs, dictionnaires, API).
- **Barre supérieure** – recherche, filtre global (Entreprise, Projet, Étiquettes), boutons `A-` / `A+` qui changent la taille du texte, drapeau avec la liste des langues, icône `?` qui ouvre l'aide de la page en cours, et déconnexion.
- **Tableau de bord** – nombre d'éléments et raccourcis vers les listes.

## Recherche

Le champ en haut (raccourci clavier `/`) cherche partout à la fois : noms, adresses IP et MAC, numéros de série, VLAN, hôtes découverts, chemins d'accès, données des scans (vSwitchs, datastores, routes, baux DHCP), tâches, documents (y compris leur contenu et les noms des pièces jointes), cartes SIM, ainsi que cette Aide et la description de l'API.

- Pendant la saisie apparaissent des suggestions sous la forme « nom :: type » avec le chemin dans le menu.
- `Enter` sans choisir de suggestion ouvre une page de résultats avec l'emplacement dans le menu, le champ correspondant et des liens vers les onglets de l'élément.
- Les résultats tiennent compte de vos droits et du filtre global.

## Filtre global

Trois champs de la barre supérieure limitent **toutes** les listes, le tableau de bord, les cartes, les hôtes découverts et la recherche à l'entreprise, au projet ou aux étiquettes choisis.

- Au sein d'un même champ, il suffit de correspondre à l'une des entrées choisies ; entre les champs, toutes les conditions doivent être remplies.
- L'entreprise et le projet couvrent aussi l'infrastructure sur laquelle tournent leurs éléments (hyperviseur et serveur de la VM, réseaux, VLAN, baie, centre de données). Une étiquette couvre exactement les éléments étiquetés.
- Au-dessus du contenu de la page s'affiche la barre « Vue limitée à : … ». Un clic sur une entrée la retire, « tout afficher » désactive le filtre.

> Le filtre n'est qu'une vue de la session en cours, pas un droit. La fiche d'un élément hors du filtre s'ouvre toujours, et les licences, les chemins d'accès, le journal des actions et les utilisateurs ne sont pas filtrés.

## Fiche d'un élément

Un clic sur un nom dans une liste ouvre une fiche avec des onglets. Les onglets dépendent du type d'élément :

| Onglet | Contenu |
|---|---|
| Aperçu | utilisation actuelle, graphiques et informations essentielles (hyperviseurs, VM, serveurs, équipements réseau) |
| Données et modification | nom personnalisé, étiquettes, accès d'administration et formulaire avec tous les champs |
| Projets | projets auxquels appartient l'élément (il peut y en avoir plusieurs) |
| Documentation | documents affectés à l'élément, à son projet ou à son modèle |
| Disponibilité | historique « actif / ne répond pas » |
| Versions et logiciels | système, firmware, programmes détectés et historique des changements de version |
| Personnes, licences | contacts ; les licences ont un onglet « Licences » à part |
| Photos | photos du matériel (serveurs, équipements, baies, centres de données) |
| Comptes et accès | comptes utilisateurs sur l'élément |

- **Nom personnalisé** (en haut de l'onglet « Données ») – un nom que vous donnez. Les scans ne l'écrasent pas, et le nom issu du scan reste affiché à titre indicatif.
- **Aperçu rapide** – l'icône en forme d'œil à côté de chaque lien vers un élément montre ses données principales sans quitter la page (fermeture avec `Esc`).
- **L'en-tête de la fiche** indique si un accès d'administration est enregistré, qui est responsable de la maintenance, et contient les boutons des actions d'alimentation.

## Par où commencer

1. Ajoutez une entreprise et – si vous voulez répartir les données – des projets ([Inventaire](help:ewidencja)).
2. Ajoutez les premiers équipements à scanner : un routeur, un hyperviseur, un serveur ([Scan des équipements](help:skanowanie)). Les scans ajouteront le reste d'eux-mêmes.
3. Parcourez les [Hôtes découverts](help:otoczenie) et transformez les plus importants en éléments de l'inventaire.
4. Définissez les responsables des équipements ([Versions et logiciels](help:wersje)).
