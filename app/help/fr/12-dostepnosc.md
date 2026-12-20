# Disponibilité, utilisation et graphiques
<!-- grupa: Données et vues | opis: Savoir si un élément était actif et à quel point il était chargé – le champ « État », l'onglet « Disponibilité » et les graphiques d'utilisation. -->

## Champ « État » et historique de disponibilité

Chaque scan enregistre si l'élément a répondu à ce moment-là :

| Ce qui s'est passé | Comment c'est enregistré |
|---|---|
| scan réussi | actif |
| délai dépassé ou connexion refusée | ne répond pas |
| erreur de connexion (identifiants) | répond (avec une description – l'équipement est en vie, il ne nous a simplement pas laissés entrer) |
| VM | selon l'état d'alimentation fourni par l'hyperviseur |
| interface | selon l'état du lien |
| hôte découvert | selon le ping |

- Dans les listes, le champ **État** montre l'état actuel et une barre des dernières 24 heures : vert – actif, rouge – ne répond pas, gris – non vérifié, avec le pourcentage de disponibilité.
- La fiche de l'élément comporte l'onglet **Disponibilité** : période 24 h / 7 jours / 30 jours, chronologie, liste des interruptions (de–à, durée, raison).

> L'échec du scan d'un hyperviseur ne signifie pas que ses VM sont arrêtées – leur historique reçoit un intervalle gris « non vérifié ».

## Utilisation et graphiques

- L'onglet **Aperçu** d'un hyperviseur, d'une VM, d'un serveur et d'un équipement réseau affiche l'utilisation actuelle du CPU, de la RAM et des disques ainsi que des graphiques.
- Période des graphiques : 24 h, 7 jours, 30 jours, un an.
- Les VM sur un hyperviseur ont des données d'utilisation sans rien installer dans l'invité (les disques et adresses IP nécessitent les outils invités, p. ex. VMware Tools).
- Un hyperviseur ESXi affiche aussi la consommation électrique et les capteurs matériels.

Les échantillons sont créés à chaque scan – d'où l'importance du scan automatique toutes les 15 minutes. La durée de conservation de l'historique se règle dans les [Paramètres](help:ustawienia).
