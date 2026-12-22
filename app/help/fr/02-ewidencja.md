# Inventaire : où se trouve quoi
<!-- grupa: Premiers pas | opis: Types d'éléments, liens entre eux et emplacement dans le menu. -->

Chaque entrée du menu est une liste d'éléments d'un même type. Les éléments renvoient les uns aux autres, si bien que de n'importe où vous pouvez atteindre les autres : VM → hyperviseur → serveur → baie → centre de données.

## Types d'éléments

| Menu | Éléments | À quoi ils servent |
|---|---|---|
| Organisation | Entreprises, Contacts, Licences | qui est le propriétaire et qui appeler |
| Emplacements | Centres de données, Baies | où se trouve physiquement le matériel |
| Serveurs physiques | Serveurs, Interfaces (IP), Partitions | matériel serveur |
| Composants des équipements | Cartes, contrôleurs RAID, RAM, alimentations, ventilateurs, modules SFP, cartes SIM, capteurs (température) - pour les serveurs et les équipements réseau | pièces amovibles et ajoutées, avec leurs numéros de série |
| Virtualisation | Hyperviseurs, Machines virtuelles, Interfaces des VM, Partitions des VM | ESXi, Proxmox, Hyper-V et leurs VM |
| Réseau | Équipements réseau, Interfaces, Réseaux (adressage IP), VLAN, Réseaux WiFi, Cartes SIM, Liaisons (câbles), Hôtes découverts | voir [Réseau](help:siec) |
| Projets | Projets, Tâches, Diagramme de Gantt, Documentation, Chemins d'accès | à quoi servent les éléments, qui participe et ce qu'il y a à faire |
| Applications | Applications, Versions et logiciels, Ports et services détectés | ce qui tourne sur les machines |
| Paramètres → Dictionnaires | Étiquettes, Fonctions des personnes, Types de documents | vos propres libellés et listes de choix |

## Ajout et modification

- Le bouton **Ajouter** au-dessus d'une liste ouvre un formulaire vide ; un clic sur un nom ouvre une fiche avec un formulaire dans l'onglet « Données et modification ».
- La plupart des équipements n'ont pas besoin d'être saisis à la main – un scan les crée. Vous ajoutez manuellement ce qu'un scan ne voit pas : entreprises, projets, personnes, baies, équipements sans accès.
- Les champs renseignés par un scan (système, version, nombre de CPU, utilisation) sont écrasés par le scan suivant. Le nom personnalisé, les notes, les étiquettes et les affectations sont conservés.

## Entreprise et projet

- **Entreprise** – le propriétaire. Les éléments n'ont pas de champ « entreprise » propre : ils appartiennent à une entreprise par l'intermédiaire d'un projet.
- **Projet** – ce à quoi servent les éléments (p. ex. ERP, Helpdesk, déploiement chez un client). Il couvre les équipements, serveurs, VM et applications affectés, ainsi que l'infrastructure sur laquelle ils tournent.
- Un même élément peut appartenir à **plusieurs projets**.

> Les anciens « Systèmes » ont été fusionnés avec les projets. Chaque ancien système est désormais un projet avec les mêmes liens, et les anciens liens y mènent.

Vous ajoutez un élément à un projet depuis la fiche du projet (onglet « Éléments »), depuis la fiche de l'élément (onglet « Projets »), en masse depuis une liste, ou automatiquement – en définissant un projet sur un équipement scanné ([Scan](help:skanowanie)).

## Participants du projet et fonctions

L'onglet **Participants** de la fiche du projet réunit dans un même tableau les personnes issues des comptes sur les serveurs, hyperviseurs, VM, équipements et applications du projet, des comptes du projet lui-même, des contacts et des affectations aux tâches. À côté de chaque personne figurent sa fonction et les endroits d'où elle provient.

- La **fonction** (p. ex. administrateur, développeur, chef de projet) est un champ du compte, du contact et de l'utilisateur du portail.
- La liste des fonctions se gère dans `Paramètres → Dictionnaires → Fonctions des personnes`. Supprimer une fonction conserve les personnes, simplement sans elle.

## Tâches

`Projets → Tâches` est la liste des tâches de tous les projets ; les tâches d'un projet figurent aussi sur sa fiche.

- Une tâche a un sujet, une description, un projet, un statut (idée, planifiée, en cours, terminée), une priorité et une date de début.
- Les heures de début et de fin sont facultatives (par demi-heure). Sans elles, la tâche dure des journées entières.
- L'**Avancement** se choisit par pas de 10 %. Une tâche au statut « Terminée » est toujours à 100 %.
- Une date de fin vide signifie une tâche **sans échéance**. Les tâches en retard sont signalées dans la liste.
- Vous pouvez affecter plusieurs personnes à une tâche, chacune avec sa fonction dans cette tâche.
- Une tâche peut concerner plusieurs équipements : choisissez un type (routeur, switch, serveur, VM, application…), puis des équipements précis. La tâche est alors visible aussi dans l'onglet « Tâches » de la fiche de l'équipement. Un serveur physique et l'hyperviseur qui y tourne forment une seule machine et affichent donc les mêmes tâches.
- Une tâche peut avoir plusieurs **tâches parentes**, y compris dans d'autres projets. Le portail ne permet pas de les mettre en boucle.

### Diagramme de Gantt

`Projets → Diagramme de Gantt` montre les tâches de tous les projets sur un axe de temps ; le diagramme d'un seul projet se trouve dans son onglet « Tâches ».

- L'échelle se change avec les boutons **Heures / Jours / Semaines / Mois**. L'échelle en heures est divisée en demi-heures et montre une semaine à la fois ; vous choisissez le jour avec les flèches ou dans un calendrier. La ligne verticale rouge indique le moment présent. L'axe du temps est plusieurs fois plus large que l'écran : déplacez-le à gauche et à droite avec deux doigts sur le pavé tactile, Maj + molette de la souris ou la barre de défilement ; du temps s'ajoute quand vous atteignez le bord.
- **Déplacer une tâche** : saisissez la barre et faites-la glisser à gauche ou à droite. **L'allonger ou la raccourcir** : saisissez le bord gauche ou droit de la barre. À l'échelle des heures, la modification se fait par demi-heures, aux autres par journées entières. Elle est enregistrée aussitôt, et le bouton **Annuler l'action** sous le diagramme rétablit les dates précédentes. `Esc` interrompt le glissement.
- **Ordre** : saisissez les points à gauche d'une tâche et faites glisser vers le haut ou le bas (ou utilisez les touches fléchées). L'ordre est propre à chaque projet, et une nouvelle tâche se place à la fin.
- Le texte « sans dates » peut être glissé à l'endroit voulu – la tâche reçoit alors ses dates.
- La partie plus foncée de la barre correspond au pourcentage d'avancement.
- La couleur de la barre indique le statut. Une barre qui s'estompe vers la droite est une tâche sans échéance, et une ligne rouge après la barre est un retard.
- Une flèche va de la tâche parente à la tâche dépendante. Une flèche rouge en tirets signifie que la tâche commence avant la fin de sa tâche parente.
- Les flèches ne sont visibles qu'entre les tâches présentes sur le diagramme. Les dépendances entre projets s'affichent sur le diagramme de tous les projets.
- Le champ de recherche limite le diagramme par sujet, personne et équipement. Un clic sur une barre ouvre la tâche.

## Documentation

`Projets → Documentation` conserve les instructions, les manuels et les solutions aux problèmes.

- Vous rédigez le **Contenu** dans un éditeur avec titres, listes, tableaux, liens et photos. Une photo s'insère avec un bouton ou se colle depuis le presse-papiers.
- Les **Pièces jointes** sont des fichiers de tout type, jusqu'à 100 Mo chacun. Les photos ont des miniatures et un aperçu au clic, les autres fichiers se téléchargent.
- Le **Type de document** se choisit dans une liste gérée dans `Paramètres → Dictionnaires → Types de documents`.
- Un document peut être affecté à des projets, à des équipements précis ou à **tous les équipements d'un type et d'un modèle donnés** – p. ex. le manuel d'un modèle de switch apparaît dans l'onglet « Documentation » de chaque switch de ce modèle. Un serveur physique et l'hyperviseur qui y tourne affichent les mêmes documents.

## Cartes SIM

`Réseau → Cartes SIM` est un registre des cartes : numéro de la carte (ICCID), numéro de téléphone, IMSI, opérateur, APN, adresse IP fixe, forfait, propriétaire, dates et commentaire.

- Une carte se trouve dans **un seul** équipement, et un équipement a au plus une carte du registre.
- Une carte détectée par un scan (modem LTE dans l'équipement, p. ex. MikroTik) s'ajoute automatiquement : avec son numéro d'ID, son IMSI et son opérateur, rattachée à cet équipement. Pour une carte saisie à la main, le scan ne complète que les numéros manquants ; le statut, le numéro de téléphone et les PIN restent. Si l'équipement a déjà une autre carte dans le registre, le scan ne la remplace pas.
- Une carte placée dans un équipement reprend ses projets. Pour une carte sans équipement, les projets se saisissent séparément.
- Le PIN, le PUK et le mot de passe APN sont chiffrés. Le bouton **Afficher** les révèle, ce qui exige le droit de voir les mots de passe. Ils n'apparaissent ni dans la recherche ni dans les journaux.

## Personnes, licences, étiquettes

- Les **Contacts** sont affectés aux éléments avec une fonction (propriétaire métier, administrateur technique, support…). Il existe en plus un champ **Responsable** pour la maintenance de l'équipement – voir [Versions et logiciels](help:wersje).
- Les **Licences** ont une date d'expiration et un contact de support ; la liste montre celles qui expirent bientôt.
- Les **Étiquettes** se définissent dans `Paramètres → Dictionnaires → Étiquettes` et s'attribuent en haut de l'onglet « Données » ou en masse. Elles servent au filtrage, aux droits et aux exceptions de conservation de l'historique.

## Baies et centres de données

- Un centre de données a une adresse et une carte avec sa position (cliquez sur la carte ou recherchez une adresse).
- L'onglet **Disposition de la baie (U)** dessine la baie avec les équipements à leurs positions U – renseignez « Position U » et « Hauteur en U » dans les données du serveur ou de l'équipement.
- Les photos du matériel (onglet « Photos ») s'affichent dans la disposition de la baie.

## Suppression

Supprimer un élément supprime ce qui n'appartenait qu'à lui (graphiques, historique, photos, affectations) et conserve les ressources partagées. Pour une entreprise et un projet, un aperçu s'affiche d'abord : ce qui disparaîtra et ce qui restera. Détails : [Paramètres et maintenance](help:ustawienia#usuwanie-elementow).
