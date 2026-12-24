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
| WAF (mod_security) | règles OWASP CRS déclenchées par des requêtes vers le portail : numéro et description de la règle, adresse, IP de l'expéditeur |
| Serveur web | avertissements et erreurs d'Apache et de PHP du portail |

## Filtres

Catégorie, niveau (info / avertissement / erreur), qui (utilisateur ou agent), recherche dans le contenu, plage de dates.
Les détails d'un événement se déplient avec le bouton « données ». Le contenu des événements est toujours en polonais.

## Destination des journaux

Le haut de la page indique où vont les journaux. Les événements sont toujours enregistrés localement dans la base.
Si un serveur syslog (hôte, port, UDP ou TCP) est indiqué dans **Paramètres → Général → Journaux et syslog**, chaque événement y est aussi envoyé
au format syslog (programme `sysmon`, catégorie entre crochets).

## Serveur web du portail et mod_security

Le portail intègre mod_security avec les règles OWASP CRS. Par défaut, il **détecte et journalise seulement** (il ne bloque rien).
Les règles déclenchées et les avertissements Apache/PHP vont dans ce journal (catégories « WAF (mod_security) » et « Serveur web »)
et vers le serveur syslog des Paramètres (programme `sysmon`, catégorie `waf` ou `web`), puis vers le SIEM. Les valeurs des champs de formulaire
(p. ex. les mots de passe) sont supprimées : le journal garde le numéro de règle, la description, l'adresse et l'IP de l'expéditeur.

- Activer/désactiver : **Paramètres → Général → Journaux et syslog → Journaux du serveur web du portail**.
- Mode : la variable `SIEMDB_WAF` du fichier `.env` – `DetectionOnly` (par défaut), `On` (bloque les attaques), `Off` (désactivé) ; puis `./run.sh start`.
- Le contenu des résultats de scan des agents et de l'API, ainsi que des scripts RCE et de remédiation, n'est pas inspecté (il contient par nature des commandes) ;
  l'adresse et les en-têtes de ces requêtes le sont.
- Au plus 300 entrées par minute vont dans ce journal ; le reste va uniquement vers syslog.

## Conservation

**Paramètres → Général → Journaux et syslog → Archive locale – jours.** Les entrées plus anciennes sont supprimées lors du nettoyage
(une fois par jour ou avec le bouton « Nettoyer maintenant »). 0 signifie sans limite. Le contenu du serveur syslog n'est pas supprimé - c'est lui qui le conserve.
