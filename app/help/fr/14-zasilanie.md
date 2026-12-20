# Actions d'alimentation et journal
<!-- grupa: Administration | opis: Redémarrer, arrêter et allumer depuis le portail – avec confirmation, journal et mode simulation. -->

## Boutons dans l'en-tête de la fiche

Les fiches des serveurs, hyperviseurs, VM et équipements réseau comportent dans l'en-tête des boutons d'action : redémarrer, arrêter et, pour les VM, aussi allumer. Seul un utilisateur ayant le droit « Actions d'alimentation » les voit.

- Chaque action exige une **confirmation par la saisie du nom** de l'élément.
- L'action passe par l'accès de scan ou l'accès d'administration enregistré (SSH / API) de cet élément.

## Mode simulation

Par défaut, les actions fonctionnent en **mode simulation** : le portail montre ce qu'il exécuterait et ajoute une entrée au journal, mais **n'envoie rien aux équipements**. L'en-tête de la fiche le signale par le badge « simulation ».

L'exécution réelle est activée par l'administrateur du serveur avec l'entrée `SYSMON_POWER_ENABLED=1` dans le fichier `.env` et la commande `./run.sh`.

> Avant d'activer l'exécution réelle, vérifiez quelques simulations dans le journal – vous y verrez exactement quelle commande serait envoyée à l'équipement.

## Journal des actions

`Journal des actions` dans le menu montre chaque action : qui, quand, sur quoi, quelle commande, dans quel mode et avec quel résultat. Les entrées sont conservées même après la suppression de l'élément – comme trace d'audit. La durée de conservation se règle dans les [Paramètres](help:ustawienia).

## Limites

- Les actions sont exécutées par le portail. Les équipements accessibles uniquement par une [sonde](help:sondy) ne prennent pas en charge les actions d'alimentation.
