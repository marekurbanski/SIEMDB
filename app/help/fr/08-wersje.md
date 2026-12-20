# Versions, firmware, logiciels et responsable
<!-- grupa: Données et vues | opis: Quel système, quel firmware et quels programmes a chaque équipement – et qui prévenir en cas de vulnérabilité. -->

Le but : lorsqu'une vulnérabilité est annoncée, filtrer en quelques instants les équipements ayant une version donnée et savoir qui en est responsable.

## Ce qui est enregistré

| Données | Provenance |
|---|---|
| Système et version du système | Linux (numéro de version complet), Windows (édition et numéro de build), RouterOS, Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, ESXi et Proxmox (version avec build) |
| Firmware | BIOS / UEFI du serveur avec sa date, RouterBOOT sur MikroTik, bootloader Cisco, BIOS FortiGate |
| Version matérielle | carte mère avec révision, révision et architecture MikroTik, Cisco Version ID, version matérielle virtuelle d'une VM |
| Logiciels | Linux : paquets reconnus comme programmes et versions indiquées par les programmes eux-mêmes ; Windows : « Programmes et fonctionnalités » ; MikroTik : paquets supplémentaires ; VM sur ESXi : VMware Tools |
| Changements de version | comparaison des scans successifs et modifications manuelles dans le formulaire |

Un scan écrase le système et la version. Pour les équipements non scannés, vous les saisissez manuellement – dans le formulaire ou en masse (« Modification groupée → Définir la valeur d'un champ »).

> Une VM connue uniquement par l'hyperviseur affiche en gris le nom du système invité, sans version. Le système exact, la version et les programmes ne sont enregistrés que par un scan de la VM elle-même – par SSH ou avec un agent.

## La page « Versions et logiciels »

`Applications → Versions et logiciels` comporte les onglets suivants :

- **Systèmes, firmware et matériel** – une ligne par équipement : fabricant, modèle, version matérielle, système, version, firmware, numéro de série, responsable avec ses coordonnées.
- **Logiciels** – une ligne par programme sur un équipement : produit, version, paquet, service en cours d'exécution ou non.
- **Récapitulatif des versions** – combien d'équipements ont tel système, tel matériel avec firmware ou tel programme dans une version donnée. Le nombre mène à la liste de ces équipements.
- **Rechercher dans les paquets** – recherche par nom et partie de la version dans tous les paquets de tous les hôtes, y compris en dehors des programmes reconnus (p. ex. `libwebp`, `log4j`).
- **Changements de version** – ce qui a été mis à jour, ajouté ou supprimé, et quand.

### Exemple : une vulnérabilité dans Cisco IOS 15.2

1. Ouvrez l'onglet « Systèmes, firmware et matériel ».
2. Dans le filtre de la colonne « Fabricant », saisissez `cisco`, dans « Version du système » – `15.2`.
3. Les colonnes « Responsable » et « Contact » indiquent à qui écrire. « Export » enregistre la liste dans Excel.

## Fiche de l'équipement

L'onglet **Versions et logiciels** montre le système, le firmware, la version matérielle, les programmes détectés (avec la date de première détection) et l'historique des changements de version de cet équipement. Dans les listes de VM et de serveurs, la colonne **Logiciels** cite les principaux programmes, p. ex. « Apache HTTP Server 2.4.58 · PHP 8.2.7 ».

## Responsable

Le champ **Responsable** désigne la personne de la liste « Contacts » à qui signaler ce qui concerne l'équipement. Les équipements réseau, serveurs, hyperviseurs et VM en disposent.

- Il s'affiche dans une colonne de la liste, dans l'en-tête de la fiche (« Responsable : … » avec e-mail et téléphone) et dans chaque ligne de la page des versions.
- **En masse dans une liste d'un seul type** : sélectionnez des lignes → « Modification groupée » → « Responsable – définir ».
- **En masse pour différents types à la fois** : sur la page des versions, filtrez les équipements, sélectionnez des lignes et choisissez « Modification groupée ».
- Un hyperviseur sans responsable propre affiche celui du serveur sur lequel il tourne.
- La fiche de la personne comporte l'onglet « Responsable de la maintenance » avec ses équipements.

## Bon à savoir

- Sous Linux, environ 85 programmes sont reconnus : serveurs web, bases de données, environnements d'exécution, conteneurs, messagerie, DNS/DHCP, VPN, supervision et bibliothèques importantes du point de vue des vulnérabilités (OpenSSL, glibc, curl, xz, Log4j, sudo, polkit). Vous trouverez les autres paquets dans « Rechercher dans les paquets ».
- La version du programme est indiquée sans les suffixes de la distribution ; la version complète du paquet se trouve dans la colonne « Paquet / détails ». Les distributions corrigent souvent des failles sans changer le numéro du programme – pour évaluer une vulnérabilité, regardez la version du paquet.
- Un scan qui n'a pas lu la liste des paquets n'efface pas la dernière liste connue.
- Les mêmes données sont disponibles par l'[API](help:api) : « qui a OpenSSL 3.0.x » tient en une seule requête.
- La colonne CVE indique si une version donnée a des vulnérabilités connues – voir [Vulnérabilités (CVE)](help:podatnosci).
