# Utilisateurs, droits, mots de passe
<!-- grupa: Administration | opis: Profils de droits, limitation du périmètre à des projets et étiquettes, et protection des mots de passe. -->

## Profils de droits

Un profil est un ensemble de droits portant un nom. Chaque compte a un seul profil. Un administrateur crée les profils dans `Paramètres → Profils de droits`.

| Profil intégré | Ce qu'il permet |
|---|---|
| Administrateur | tout, y compris les paramètres, les jetons API et les profils ; il ne peut pas être modifié |
| Éditeur | ajouter, modifier et supprimer des éléments |
| Lecture | consultation uniquement |

Un profil définit trois choses :

- **Ce qu'il peut faire** – séparément pour chaque type d'élément : lecture, ajout, modification, suppression, mots de passe, alimentation. Un clic sur l'en-tête coche toute la colonne.
- **Quels menus sont visibles** – une entrée masquée disparaît du menu et ne peut pas non plus être ouverte depuis la barre d'adresse.
- **Droits globaux** – gérer les scans, les utilisateurs et les textes du portail.

Le plus rapide est de partir de « Créer un similaire » à côté d'un profil existant. Une modification du profil s'applique aussitôt à tous les comptes qui l'utilisent.

## Droits supplémentaires

Sur la page `Utilisateurs`, un compte peut recevoir en plus de son profil :

- **Voit les mots de passe** – peut révéler les mots de passe enregistrés avec le bouton « Afficher »,
- **Actions d'alimentation** – redémarrer, arrêter et allumer des machines,
- **Gère les scans** – ajouter des équipements aux scans et lancer des scans,
- **Gère les utilisateurs** – sauf les comptes administrateurs et sans modifier ses propres droits,
- **Corrige les textes du portail**.

Chaque compte a les boutons « Modifier », « Désactiver le compte » et « Supprimer ». La suppression est définitive ; un compte désactivé peut être réactivé. Vous ne pouvez pas supprimer votre propre compte.

## Utilisateur limité

Un compte marqué comme limité ne voit que les éléments des projets et étiquettes qui lui sont attribués. Chaque attribution a des droits distincts : lecture, modification, suppression, mots de passe, alimentation.

- **Un projet** couvre les applications, VM et équipements affectés (y compris ceux ajoutés plus tard), leurs hyperviseurs, serveurs, réseaux, VLAN et les équipements sur les chemins, ainsi que les tâches et documents du projet.
- **Une étiquette** couvre les éléments qui la portent.

Les vues transversales (cartes, chemins d'accès, accès aux ressources, agents de scan, hôtes découverts) ne sont pas accessibles aux comptes limités.

> **Clonage des droits** : choisissez la personne source et cochez celles qui doivent recevoir son périmètre – plus rapide que de tout configurer depuis zéro.

## Mots de passe et accès

- Dans le code de la page, les mots de passe sont toujours remplacés par des astérisques. Le bouton **Afficher** récupère le mot de passe par une requête distincte et nécessite le droit sur les mots de passe de cet élément.
- Les mots de passe des comptes, des accès d'administration, des équipements scannés et des réseaux WiFi, ainsi que le PIN, le PUK et le mot de passe APN des cartes SIM, sont chiffrés dans la base.
- **Accès d'administration** (onglet « Données » d'un serveur, hyperviseur, équipement ou VM) : adresse de l'interface (iDRAC, iLO, web), protocole, identifiant et mot de passe – un élément peut en avoir plusieurs.
- **Comptes et accès** (onglet de la fiche) : comptes utilisateurs existant sur l'élément. L'agent importe les comptes locaux Linux et Windows sans mots de passe. L'analyse des routeurs, commutateurs et pare-feu ajoute les comptes administrateurs (MikroTik, FortiGate, FortiManager, FortiAnalyzer, Cisco) avec leur rôle, les adresses de confiance et la 2FA. Le mot de passe ne peut pas être lu : la colonne du mot de passe affiche « INDISPONIBLE ». Un compte que l'analyse suivante ne trouve plus est désactivé, pas supprimé.
- `Accès aux ressources` dans le menu est un tableau transversal : qui a un compte sur quoi. Tous les accès sont dans un tableau avec une colonne **Type** (switches, routeurs, hyperviseurs, serveurs, VM, applications, projets). Le champ **Rechercher** cherche dans toutes les colonnes à la fois (par ex. « marek » trouve l'identifiant, la personne et la ressource), les champs sous les en-têtes filtrent une colonne et les tuiles au-dessus du tableau n'affichent qu'un type.

## Jetons API et comptes

Un jeton API n'est pas un compte utilisateur : il n'est soumis ni aux limitations de périmètre ni au filtre global et voit tout l'inventaire (sans mots de passe). C'est pourquoi seul un administrateur crée des jetons – voir [API](help:api).
