# Journaux du système

<!-- grupa: Paramètres | opis: Le journal des événements : connexions, clics, modifications de données, scans, relais, RCE. Filtres, envoi vers syslog et durée d'archivage. -->

Le menu **Paramètres → Journaux → Journal des événements** (administrateur uniquement) montre chaque événement du système :

| Catégorie | Ce qui est enregistré |
|---|---|
| Connexion | connexions réussies, déconnexions, tentatives échouées |
| Clics et pages | chaque ouverture de page |
| Modifications de données | chaque action de formulaire (enregistrement, suppression, ajout) ; le journal ne contient que les noms des champs, jamais les valeurs |
| Scans | début et fin du scan d'un équipement, durée, résultat |
| Agents relais | connexions d'agents rejetées (mauvais jeton, isolé), données acceptées |
| RCE | résultat de chaque exécution de script |
| Paramètres | modifications des paramètres des journaux |

## Filtres

Catégorie, niveau (info / avertissement / erreur), qui (utilisateur ou agent), recherche dans le contenu, plage de dates.
Les détails d'un événement se déplient avec le bouton « données ». Le contenu des événements est toujours en polonais.

## Destination des journaux

Le haut de la page indique où vont les journaux. Les événements sont toujours enregistrés localement dans la base.
Si un serveur syslog (hôte, port, UDP ou TCP) est indiqué dans **Paramètres → Général → Journaux et syslog**, chaque événement y est aussi envoyé
au format syslog (programme `sysmon`, catégorie entre crochets).

## Conservation

**Paramètres → Général → Journaux et syslog → Archive locale – jours.** Les entrées plus anciennes sont supprimées lors du nettoyage
(une fois par jour ou avec le bouton « Nettoyer maintenant »). 0 signifie sans limite. Le contenu du serveur syslog n'est pas supprimé - c'est lui qui le conserve.
