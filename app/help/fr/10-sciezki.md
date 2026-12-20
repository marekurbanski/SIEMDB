# Chemins d'accès et route entre équipements
<!-- grupa: Données et vues | opis: Comment aller de A à B – chemins décrits, routes calculées d'après l'adressage et le routage, et entrées manuelles sur l'accès entre réseaux. -->

`Projets → Chemins d'accès` comporte trois onglets.

## Chemins décrits

Suites d'étapes (« sauts ») construites manuellement, avec la description de la méthode : routage, tunnel SSH, serveur de rebond, menu d'accès. La recherche en haut trouve les chemins d'un projet à un autre, et l'éditeur graphique permet de réorganiser les étapes. Les chemins sont visibles sur les fiches des éléments qui y figurent.

## Route entre équipements

Vous indiquez deux équipements – nom ou adresse IP, même hors inventaire – et obtenez toutes les routes qui découlent des données de la base. **Rien n'est vérifié en direct.**

- **Directement** – les deux équipements ont des adresses dans le même réseau. Le VLAN commun et les ports de switch sur lesquels les adresses sont vues sont affichés à part.
- **Via des équipements intermédiaires** – routeurs, pare-feu, switches L3, tunnels point à point, ainsi que serveurs et VM ayant des adresses dans plusieurs réseaux.

Chaque équipement sur le trajet est évalué d'après sa table de routage :

| Statut de la route | Signification |
|---|---|
| directement | les deux équipements sont dans le même réseau |
| conforme au routage | chaque équipement a le réseau cible connecté ou une route passant exactement par là |
| possible – à confirmer | les réseaux se rejoignent, mais des données manquent (équipement non scanné, hôte à deux cartes, route ne partant pas de la passerelle) |
| non conforme au routage | la table de routage envoie le trafic ailleurs ou n'a pas de route |
| bloquée manuellement | un équipement sur le trajet a une entrée « pas d'accès » |

- La **route de retour** est également calculée – le routage peut être asymétrique.
- Lorsqu'il n'y a pas de route, la page explique pourquoi : dans quels réseaux se trouvent les deux extrémités et où la piste s'arrête.
- Une route trouvée peut être **enregistrée comme chemin décrit** à l'aide d'un bouton, puis complétée avec les protocoles.

## Accès entre réseaux

Ce que les scans ne montrent pas – règle de pare-feu, NAT, serveur qui transmet le trafic – se note comme une entrée sur l'équipement : **depuis le réseau → vers le réseau**, sens (dans un sens ou dans les deux sens), **accès autorisé / pas d'accès**, protocole, port et remarques.

- « Accès autorisé » confirme le passage par l'équipement, « pas d'accès » ferme la route.
- Le protocole et le port sont des informations affichées avec la route ; la recherche de route ne filtre pas par protocole.
- Une entrée s'ajoute dans cet onglet, depuis le lien « indiquer l'accès manuellement » à côté d'une étape d'une route trouvée, ou depuis l'onglet « Routage » d'un équipement réseau.

## Limites

- Les tables de routage proviennent uniquement des équipements réseau scannés ; les serveurs et les VM n'en fournissent pas.
- Seule la table de routage principale compte ; une route issue d'une table supplémentaire est décrite comme routage conditionnel (policy routing).
- IPv4 uniquement.
