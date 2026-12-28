# RCE – scripts

<!-- grupa: Scripts | opis: Scripts exécutés sur les appareils : choix des appareils et des identifiants, historique des exécutions, jeux d'identifiants. -->

Le menu **RCE** comporte les sous-pages **Scripts**, **Historique des exécutions**, **Ajouter un script**, **Variables** et **Identifiants**. RCE nécessite l'autorisation « gérer l'inventaire ».

## Scripts

Le tableau des scripts offre recherche, filtres de colonnes et export comme les autres listes. Le nombre de la colonne **Exécutions** mène à l'historique de ce script.

Exécution :

1. Cochez les scripts avec la case en début de ligne.
2. Dans la carte **Exécuter les scripts sélectionnés**, choisissez les appareils : hyperviseurs, VM, équipements réseau, serveurs physiques et hôtes découverts. Plusieurs à la fois avec Ctrl / Cmd ou Maj ; le champ au-dessus d'une liste la filtre (ex. 192.168.10.). Recherche : le point est un point ordinaire, `*` remplace une suite quelconque et `_` un caractère. Une adresse IP complète ne correspond qu'en entier (192.168.10.1 ne trouve pas 192.168.10.15), une adresse partielle correspond au début de l'adresse. Modifier la recherche efface la sélection dans cette liste, pour ne pas ajouter d'éléments de la recherche précédente.
3. Choisissez éventuellement les **Identifiants de connexion** – un jeu de la page Identifiants.
4. Cliquez sur **Vérifier et exécuter**. L'écran suivant indique combien d'appareils correspondent à chaque script et pourquoi les autres sont écartés (type, version, pas de chemin, variables). La tâche n'est mise en file d'attente qu'après **Ajouter à la file**.

Le même écran s'ouvre avec le bouton **RCE** des listes d'appareils (pour les lignes cochées) et l'onglet **RCE** de la fiche d'un appareil.

## Identifiants

Un jeu comprend un nom, un identifiant, un mot de passe et un port facultatif. Le mot de passe est chiffré dans la base et n'est jamais affiché ; en modification, un champ vide conserve l'actuel.

Le jeu choisi à l'exécution **remplace** l'identifiant et le mot de passe attribués à l'appareil (et le port, si le jeu en indique un). Le chemin reste le même : cible de scan du portail (y compris via un hop) ou agent relais. Un appareil sans aucune donnée d'accès reçoit une connexion directe depuis le portail. Les agents relais acceptent un jeu à partir de la version 2.1.7 – un agent plus ancien est ignoré avec le motif.

## Historique des exécutions

Tableau de toutes les tâches : quand, script, élément, chemin (avec le nom du jeu d'identifiants, s'il a été utilisé), état et résultat. **afficher le résultat** déplie la sortie du script. La page se rafraîchit d'elle-même tant qu'une tâche attend ou s'exécute.

Le même script n'est pas mis une seconde fois en file d'attente tant que sa tâche précédente sur cet élément attend ou s'exécute. Un script lancé par une automatisation avec d'autres variables (par exemple une autre adresse IP à bloquer) est une tâche distincte et se place dans la file à côté.
