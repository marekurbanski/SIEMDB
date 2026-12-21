# Réseau : équipements, adressage, VLAN, WiFi
<!-- grupa: Données et vues | opis: Les équipements réseau et tout ce qui s'y rattache – réseaux IP, VLAN, réseaux WiFi et liaisons. -->

Les données réseau proviennent principalement des scans des routeurs, switches et pare-feu. Vous ajoutez manuellement ce qu'un scan ne voit pas.

## Équipements réseau

La fiche de l'équipement comporte des onglets qui dépendent de ce que l'équipement a transmis :

| Onglet | Contenu |
|---|---|
| Aperçu | modèle, système, utilisation CPU et RAM, graphiques |
| Interfaces | ports avec le mode VLAN (access / trunk), état du lien et trafic |
| Routage | table de routage et entrées manuelles « accès entre réseaux » |
| VPN et tunnels | WireGuard, IPsec, tunnels point à point |
| Équipements du réseau | hôtes vus par l'équipement : ARP, DHCP, table MAC |
| WiFi | réseaux, émetteurs et clients connectés |
| Services d'administration | services activés (SSH, web, API…) |
| Configuration | dernière sauvegarde de la configuration (sans mots de passe) |
| VLAN, Ports, Liaisons détectées | liens avec le reste de l'inventaire |

## Réseaux (adressage IP)

- Chaque adresse IP du système est un lien vers son réseau.
- La fiche du réseau comporte l'onglet **Adresses du réseau** – tous les équipements de cette plage, y compris les hôtes connus uniquement par ARP.
- Un réseau peut être associé à un VLAN, une entreprise et un centre de données.
- Pour un réseau plus grand que /24, la grille d'adresses montre un bloc /24 à la fois. La liste des blocs indique combien d'adresses sont occupées dans chaque bloc (équipements, serveurs, VM et hôtes découverts par les scans). Le choix d'un bloc reste dans le même onglet.

## Zones réseau

Une zone indique à quoi sert un réseau : LAN, DMZ, WAN, invités. La liste se modifie dans `Paramètres → Dictionnaires → Zones réseau`. Un réseau a une seule zone ; choisissez-la dans les données du réseau ou cochez plusieurs réseaux à la fois sur la fiche de la zone. Dans la liste des réseaux, vous pouvez aussi sélectionner des lignes et choisir **Zone réseau – définir** dans « Modification groupée ». Le champ **Ordre** fixe l'ordre des zones ; vide = la zone va en fin de liste.

Les zones des équipements, serveurs et machines sont **déterminées par le portail** et affichées dans l'en-tête de la fiche et dans une colonne de la liste. Un élément peut être dans plusieurs zones. Il entre dans une zone lorsque :

- il a une adresse dans un réseau de cette zone,
- un autre équipement le voit sur une interface de cette zone,
- un agent relay dont le réseau est dans cette zone le voit.

Cliquez sur les zones dans l'en-tête pour voir la raison. Si l'interface par laquelle un hôte est vu est inconnue, seul un équipement situé lui-même dans une seule zone transmet sa zone ; sinon, un routeur placerait chaque hôte dans toutes les zones.

**Zone manuelle.** Dans les listes d’équipements, de serveurs, d’hyperviseurs, de VM et d’hôtes détectés, cochez des lignes et choisissez **Zone réseau – définir manuellement** dans « Modifications groupées » (une zone précise ou « sans zone »). La zone manuelle remplace la zone calculée et porte une icône de main. **Zone réseau – calculer à partir du réseau** revient au calcul automatique. Un hôte détecté présent dans l’inventaire prend la zone de son élément. Les hôtes vus via une interface dans un réseau sans zone n’héritent plus des zones des autres interfaces du même routeur.

## VLAN

- La liste des VLAN indique dans la colonne « Équipements » où chaque VLAN est présent.
- Fiche du VLAN : onglets **Équipements** (port par port, mode access / tagged / native) et **Réseaux et liaisons**.
- Fiche d'un équipement ou d'une VM : onglet **VLAN** avec ses VLAN.
- Les affectations issues d'un scan disparaissent lorsque le scan suivant ne les confirme pas ; celles ajoutées manuellement restent.

## Réseaux WiFi

`Réseau → Réseaux WiFi` et l'onglet « WiFi » d'un équipement affichent les réseaux (SSID) avec bande, sécurité, VLAN, émetteurs et clients.

- Le scan ajoute les réseaux automatiquement (MikroTik, FortiGate, Cisco).
- **Le scan ne récupère pas les mots de passe des réseaux.** Un mot de passe peut être saisi manuellement – il est chiffré, et son affichage nécessite le droit sur les mots de passe.
- Un réseau disparu de la configuration est supprimé ; s'il a un mot de passe, une note ou une étiquette, il est conservé comme désactivé.

## Liaisons (câbles)

Liste des liaisons entre équipements : mode access / trunk, VLAN, type de câble. Les entrées sont créées manuellement ou automatiquement d'après ce que voient les équipements (adresses MAC, LLDP, CDP). Une entrée manuelle prime sur une entrée automatique.

## Pour continuer

- Comment aller de l'équipement A à B : [Chemins d'accès et route entre équipements](help:sciezki).
- Hôtes vus par les équipements mais absents de l'inventaire : [Hôtes découverts](help:otoczenie).
