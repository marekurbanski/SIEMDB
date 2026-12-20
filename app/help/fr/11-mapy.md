# Cartes et schémas
<!-- grupa: Données et vues | opis: Vues graphiques de l'infrastructure – carte en couches, schémas classiques et carte d'un projet. -->

## Carte en couches

`Cartes → Carte en couches` dessine tout l'inventaire sous forme de couches activables : emplacements, serveurs, VM, équipements réseau, réseaux, VLAN, câbles, projets, chemins et – dans la couche « Hôtes découverts » – les hôtes pas encore décrits. N'activez que les couches dont vous avez besoin sur le moment.

Le champ **Colonnes** divise la carte en centres de données ou en zones réseau, et le champ **Zone réseau** ne garde qu'une zone. Les équipements reliant des zones ont leur propre colonne.

## Schémas classiques

`Cartes → Schémas classiques` affiche des schémas des emplacements, des réseaux et de l'infrastructure avec les lignes de liaison.
Le champ **Regroupement** trace les cadres par centre de données ou par zone réseau.

| Action | Effet |
|---|---|
| faire glisser le fond | déplace le schéma |
| molette de la souris | zoome en avant et en arrière |
| faire glisser un élément | change sa position (le bouton « Disposition » rétablit l'agencement) |
| survol | met en évidence les liaisons de l'élément |
| clic | aperçu rapide |
| double-clic | fiche complète de l'élément |

Un mode plein écran est également disponible (sortie : `Esc`).

## Carte du projet

Le bouton « Carte des dépendances du projet » sur la fiche du projet (`Projets → Projets`) ouvre le schéma d'un seul projet : applications, VM, hyperviseurs, serveurs, baies, centres de données, VLAN et chemins d'accès. C'est le moyen le plus rapide de voir de quoi dépend un projet.

## Bon à savoir

- Les cartes respectent le [filtre global](help:start#filtr-globalny) – choisir une entreprise ou un projet simplifie le schéma.
- Les utilisateurs au périmètre limité n'ont pas accès aux cartes transversales.
