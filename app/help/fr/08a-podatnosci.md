# Vulnérabilités (CVE) : Alerte, Avertissement, OK
<!-- grupa: Données et vues | opis: Savoir si les versions des systèmes, programmes et paquets (Debian, Ubuntu, RHEL, CentOS, AlmaLinux, Rocky Linux) présentent des vulnérabilités connues, si le système bénéficie encore du support du fabricant, quel est le risque et comment y remédier. -->

La colonne **CVE** dans les listes des équipements réseau, serveurs, hyperviseurs et VM indique s'il existe des vulnérabilités connues pour les versions du système et des logiciels de l'équipement. Un clic sur le badge ouvre une fenêtre avec les détails.

## Signification des statuts

| Statut | Signification |
|---|---|
| **Alerte** (rouge) | une vulnérabilité confirmée de gravité élevée ou critique, ou activement exploitée dans des attaques |
| **Avertissement** (jaune) | des vulnérabilités moins graves ou « à vérifier » – la correspondance n'est pas certaine ; aussi un **système sans support du fabricant** (un sablier à côté du statut) |
| **OK** (vert) | vérifié : la base ne contient aucune vulnérabilité pour cette version, et un hôte sous Debian, Ubuntu, RHEL, CentOS, AlmaLinux ou Rocky Linux a tous les correctifs de sécurité publiés installés |
| en attente de la base | la base pour ce produit n'a pas encore été téléchargée |
| non vérifié | il n'y a rien à vérifier : version inconnue ou produit non couvert par la base |

Le nombre sur le badge est le nombre de vulnérabilités de ce niveau. Les vulnérabilités examinées par une personne ne sont pas comptées.

> « OK » signifie seulement que les bases téléchargées ne contiennent aucune vulnérabilité pour les composants vérifiés. Les nouvelles vulnérabilités sont décrites avec un certain retard, et le statut n'évalue pas la configuration de l'équipement.

## Origine des données

Le système ne télécharge depuis la base **NVD** (NIST américain) que les vulnérabilités des produits présents dans l'inventaire – p. ex. vous avez un MikroTik, la base RouterOS est donc téléchargée.

- Seul le **nom du produit** est envoyé à NVD. Les versions et les données des équipements restent dans le système – la comparaison des versions se fait localement.
- La base s'actualise automatiquement (toutes les 24 heures par défaut). Le bouton « Télécharger maintenant » dans `Applications → Versions et logiciels → Vulnérabilités (CVE)` demande un téléchargement immédiat.
- Lorsqu'un produit disparaît de l'inventaire, sa base est supprimée.
- Un administrateur peut y désactiver le téléchargement, modifier l'intervalle et saisir une clé API NVD (sans clé, le téléchargement est plus lent, mais fonctionne).

## Paquets système : Debian, Ubuntu, RHEL, CentOS, AlmaLinux et Rocky Linux

Les distributions corrigent les failles sans changer le numéro de version du programme (Apache 2.4.62 de Debian contient des correctifs de versions plus récentes), une comparaison avec NVD donnerait donc de fausses alertes. C'est pourquoi les hôtes sous ces distributions sont vérifiés autrement : **la liste des paquets installés est comparée à la base de correctifs de la distribution elle-même**. Le résultat est l'ensemble des vulnérabilités pour lesquelles la distribution a déjà publié un correctif que l'hôte n'a pas installé – exactement ce qu'une mise à jour du système élimine.

| Distribution | Source | Remarques |
|---|---|---|
| Debian (versions présentes dans le Security Tracker : stable, oldstable, testing) | Debian Security Tracker | comparaison par paquet source ; le noyau est évalué d'après le paquet `linux-image-…` installé le plus récent |
| Ubuntu (versions pour lesquelles Canonical publie des données OVAL) | Ubuntu Security (OVAL) | le score CVSS figure dans la base ; les correctifs marqués « Ubuntu Pro (ESM) » nécessitent un abonnement Pro ; **le noyau n'est pas évalué** |
| RHEL et CentOS (hors CentOS Stream), versions 5–10 | Red Hat Security (OVAL) – bulletins RHSA | le score CVSS et le numéro du bulletin figurent dans la base ; le noyau est évalué d'après le paquet `kernel` installé le plus récent ; les paquets de modules (AppStream) ne sont comparés qu'aux correctifs de leur propre flux |
| Rocky Linux, versions 8–10 | Red Hat Security (OVAL) – la même base que RHEL | Rocky est une reconstruction de RHEL avec les mêmes versions de paquets ; ses propres bases sont incomplètes ou ne sont pas mises à jour (voir plus bas). Un correctif arrive généralement dans Rocky quelques jours après Red Hat |
| AlmaLinux, versions 8–10 | AlmaLinux Errata (OVAL) – bulletins ALSA | base propre à AlmaLinux, avec numéro de bulletin et gravité ; le score CVSS numérique est ajouté par l'option de récupération depuis NVD |

- Les bases sont téléchargées **en entier** et comparées localement – la liste des paquets de l'hôte n'est jamais envoyée nulle part.
- Une liste de paquets issue d'un scan est nécessaire (agent ou SSH). La version est reconnue par son nom de code (`trixie`, `jammy`), transmis par l'agent.
- **Un ancien agent** ne transmet ni les paquets sources (Debian) ni les modules des paquets (RHEL, AlmaLinux et Rocky Linux 8 et plus récents) – le résultat est alors incomplet, et la fenêtre le signale. Téléchargez l'agent actuel dans `Agents de scan`. Un scan par SSH utilise toujours la version actuelle.
- La fenêtre fournit une commande prête à l'emploi : `sudo apt update && sudo apt upgrade` (RHEL / CentOS : `sudo yum update`, à partir de la version 8 ainsi que pour AlmaLinux et Rocky Linux : `sudo dnf upgrade`) ou une mise à jour des paquets choisis. Après la mise à jour du noyau ou de bibliothèques, il faut redémarrer les services ou l'hôte. La liste s'actualise après le scan suivant.
- Un hôte dont le noyau n'a pas été mis à jour depuis longtemps a des milliers d'entrées (chaque correctif du noyau est un numéro CVE distinct). La fenêtre affiche les 150 plus graves, la vue d'ensemble 600 ; la liste complète est dans l'API.
- Un conteneur sans noyau propre ne reçoit aucune vulnérabilité du noyau, même si les en-têtes sont installés (`linux-libc-dev`).

### RHEL et CentOS après la fin du support

CentOS est une reconstruction de RHEL avec les mêmes versions de paquets, les bulletins Red Hat s'y appliquent donc. Pour une version dont le support est terminé (p. ex. CentOS 7 et RHEL 7 depuis le 30 juin 2024), la base téléchargée couvre aussi les correctifs publiés uniquement dans l'**option payante ELS**. Vous voyez ainsi les vulnérabilités qu'une mise à jour ordinaire n'élimine pas :

- une vulnérabilité marquée **« pas de correctif pour CentOS »** – Red Hat l'a corrigée, mais uniquement dans ELS ; CentOS n'a pas reçu ce correctif. Elle compte dans le statut, car l'hôte est vulnérable. Seuls une migration du système ou des correctifs payants l'éliminent.
- une vulnérabilité marquée **« correctif uniquement dans ELS »** (RHEL) – un abonnement ELS est nécessaire pour l'installer.
- la fenêtre indique combien de vulnérabilités `sudo yum update` élimine et combien il en reste.

Les paquets que CentOS reconstruit avec `.centos` dans le numéro de version (p. ex. `httpd`, `dhcp`) sont comparés après alignement de la numérotation sur RHEL. Lorsque la numérotation diffère davantage, la vulnérabilité passe en « à vérifier ».

### AlmaLinux et Rocky Linux

Les deux systèmes sont des reconstructions de RHEL, mais sont vérifiés à partir de sources différentes :

- **AlmaLinux** possède sa propre base complète de bulletins (ALSA), au même format que Red Hat – l'hôte lui est comparé directement, et la fenêtre renvoie vers `errata.almalinux.org`.
- **Rocky Linux** est évalué avec la **base Red Hat**. Le fichier OVAL propre au projet Rocky n'est plus mis à jour depuis mars 2025, et son export de bulletins omet une partie des paquets – lors d'un test sur la même liste de paquets, il a trouvé 266 vulnérabilités là où la base Red Hat en trouvait 373. La base Red Hat est complète, et les versions des paquets sont les mêmes.
- Conséquence pour Rocky : pendant quelques jours après la publication d'un bulletin Red Hat, la fenêtre peut indiquer un correctif que Rocky n'a pas encore publié. Si `sudo dnf upgrade` ne trouve pas de version plus récente, attendez et réessayez.
- Les paquets de modules (AppStream) ont dans Rocky un numéro de build différent de celui de RHEL (`…module+el8.10.0+1234+abcd`). Ce numéro est ignoré dans la comparaison ; seules comptent la version et la révision du paquet.
- CentOS Stream n'est pas vérifié – il n'a pas de bulletins propres, et ses paquets sont en avance sur RHEL.

### Gravité des vulnérabilités dans les paquets

Ubuntu et Red Hat indiquent le score CVSS dans leurs bases, AlmaLinux – la gravité (critique / élevée / moyenne / faible) sans score numérique. **Debian n'indique aucun score** – ses vulnérabilités ont donc le statut Avertissement, et Alerte uniquement lorsqu'elles figurent sur la liste CISA KEV (exploitées dans des attaques réelles ; la liste est téléchargée avec les bases).

Un administrateur peut activer l'option **« Récupérer depuis NVD le score (CVSS) et la description complète des vulnérabilités trouvées dans les paquets »** (`Versions et logiciels → Vulnérabilités (CVE)`). Pour chaque vulnérabilité trouvée, le système interroge alors NVD sur son numéro et obtient le score, la description et les liens – les vulnérabilités élevées et critiques deviennent des Alertes.

> Avec cette option activée, le **numéro CVE** de chaque vulnérabilité trouvée est envoyé à NVD (sans noms d'hôtes, paquets ni versions). L'option est désactivée par défaut. Sans clé API NVD, jusqu'à 60 entrées par heure sont récupérées, avec une clé jusqu'à 300 ; les programmes et bibliothèques d'abord, le noyau en dernier.

## Système sans support du fabricant

Un système pour lequel le fabricant ne publie plus de correctifs de sécurité représente un risque quelle que soit la liste des vulnérabilités : les nouvelles failles n'y sont tout simplement plus corrigées. C'est pourquoi :

- **après la fin du support**, l'équipement reçoit un avertissement (statut au moins Avertissement) et un sablier à côté du badge CVE ;
- **jusqu'à six mois avant la fin**, la fenêtre affiche une information avec la date – sans effet sur le statut ;
- la fenêtre indique la date de fin des correctifs, le risque et les mesures à prendre (migration, support étendu payant et sa date limite) ;
- l'avertissement peut être examiné comme une vulnérabilité (« protégé autrement », « risque accepté ») – toujours pour un seul équipement ;
- la vue d'ensemble des vulnérabilités comporte la carte **Systèmes sans support du fabricant** avec la liste de ces équipements.

Le calendrier est intégré et couvre : CentOS, CentOS Stream, RHEL, AlmaLinux, Rocky Linux, Debian, Ubuntu, Windows Server, Windows 7–10 et VMware ESXi. Seul compte un système confirmé par un scan ou saisi manuellement – le libellé de l'OS invité fourni par l'hyperviseur ne suffit pas. Les éditions Windows LTSC / IoT ont leurs propres dates et ne sont pas évaluées.

## Fenêtre des détails

Pour chaque composant vérifié (système, programme), la fenêtre liste les vulnérabilités en commençant par les plus graves. Une vulnérabilité dépliée comporte trois parties :

- **En quoi consiste cette vulnérabilité** – une description issue de NVD, de la base Debian ou d'un bulletin Red Hat ou AlmaLinux, le type d'erreur et des liens vers l'entrée complète (NVD, Debian Security Tracker, Ubuntu Security, base Red Hat).
- **Quel est le risque** – la gravité sur une échelle de 0 à 10, l'information sur une exploitation active (liste CISA KEV) et une description simple : d'où peut venir l'attaque, si une connexion et la participation d'un utilisateur sont nécessaires, quelles sont les conséquences.
- **Comment la corriger** – la version vers laquelle mettre à jour (pour les paquets : le nom du paquet, la version corrigée, une commande `apt`, `yum` ou `dnf` et le numéro du bulletin Red Hat ou AlmaLinux), la recommandation de la CISA et des liens vers le bulletin du fabricant, le correctif ou le contournement.

## « À vérifier »

Certaines correspondances ne sont pas certaines et reçoivent la mention « à vérifier » avec la raison :

- l'entrée NVD indique « toutes les versions » et n'a pas de version corrigée depuis des années – généralement une entrée jamais complétée,
- NVD donne une date au lieu d'un numéro de version,
- la vulnérabilité ne concerne que certains modèles ou configurations,
- seule la branche de version est connue, sans le niveau de correctifs (p. ex. ESXi avec correctifs – NVD les décrit par les noms des bulletins, pas par les numéros de build).

Ces entrées donnent le statut Avertissement tant que vous ne les avez pas examinées.

## Examiner une vulnérabilité

Après vérification, une vulnérabilité peut être marquée **Ne concerne pas cet équipement**, **Protégé autrement** ou **Risque accepté**, avec une courte justification. Elle n'influe alors plus sur le statut, mais reste visible avec la décision, son auteur et la date.

- Cocher **pour tous les équipements** enregistre une seule décision pour tout l'inventaire – utile lorsque l'entrée NVD est obsolète.
- Choisir l'option vide annule la décision.

## Ce que le statut ne couvre pas

| Quoi | Pourquoi |
|---|---|
| Paquets d'autres distributions (CentOS Stream, Oracle Linux, Fedora, SUSE, Alpine…) | les distributions corrigent les failles sans changer le numéro de version du programme, une comparaison avec NVD donnerait donc de fausses alertes ; leurs bases de correctifs ne sont pas encore prises en charge (la fin de support du système est vérifiée) |
| Vulnérabilités sans correctif publié | le statut montre ce que l'éditeur de la distribution a déjà corrigé ; les vulnérabilités sans correctif à ce jour (ou jugées sans importance) ne sont pas comptées |
| Versions de RHEL à cycle prolongé (EUS, E4S, AUS) | la comparaison porte sur la branche principale de la version ; un hôte maintenu sur une ancienne branche secondaire peut avoir un résultat surévalué |
| Noyau Ubuntu | Canonical le décrit par un test du noyau en cours d'exécution, que le scan ne collecte pas |
| Paquets extérieurs à la distribution (dépôts tiers, EPEL, fichiers .deb / .rpm d'éditeurs) | la base de la distribution ne les connaît pas |
| Système Windows | l'évaluation nécessite le niveau des correctifs installés, que le scan ne collecte pas (les programmes installés sous Windows sont vérifiés) |
| VM connues uniquement par l'hyperviseur | la version du système est absente – un scan de la VM elle-même est nécessaire |
| Produits hors liste | sont vérifiés : RouterOS, Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, FortiManager, FortiAnalyzer, Junos, ESXi, Proxmox VE et des programmes tels qu'Apache, nginx, PHP, MySQL, MariaDB, PostgreSQL, OpenSSL, OpenSSH, Docker, VMware Tools |

Les programmes sous Linux sont vérifiés dans NVD lorsqu'ils ne proviennent pas d'un paquet de la distribution (compilés depuis les sources, image de l'éditeur) ; les paquets de Debian, Ubuntu, RHEL, CentOS, AlmaLinux et Rocky Linux sont évalués avec la base de correctifs de la distribution.

## Le menu « Vulnérabilités »

Le menu **Vulnérabilités** rassemble les vulnérabilités de tous les appareils que vous voyez. L’icône d’insecte de la barre supérieure indique le nombre d’éléments graves (Alert) non traités ; il est actualisé toutes les quelques minutes.

- **Non traitées** – éléments sans décision et éléments marqués « En cours de correction ». Une ligne est une vulnérabilité d’un produit et d’une version, avec les appareils concernés.
- **Traitées** – éléments avec une décision : statut, commentaire, auteur et date.
- Filtres : recherche par CVE, produit et appareil, gravité, type d’appareil, appareil et « KEV seulement ».

Avec des lignes sélectionnées, vous pouvez en lot :

- **définir un statut** : En cours de correction, Corrigé manuellement, Non concerné, Protégé autrement, Risque accepté (un commentaire est exigé sauf pour le premier),
- **créer une tâche corrective** avec projet, personne et échéance, liée aux appareils,
- **remettre** des éléments dans les non traités.

La modification s’applique aux appareils des lignes sélectionnées que vous pouvez modifier. Quand une analyse ne détecte plus une vulnérabilité (après mise à jour), l’élément disparaît des deux listes. « En cours de correction » ne change pas le statut de l’appareil.

**Corrigé manuellement** vaut jusqu’à la prochaine analyse de l’appareil. Si une analyse plus récente détecte toujours la vulnérabilité, l’élément revient dans les non traités avec la mention « toujours détectée après la correction ». S’il s’agit d’une fausse détection (par exemple un correctif sans changement de version), choisissez « Non concerné » ou « Protégé autrement » : ces décisions restent valables après les analyses suivantes.

Les bases téléchargées et les réglages sont dans `Applications → Versions et logiciels → Vulnérabilités (CVE)`. Les mêmes données sont dans l’[API](help:api) : `GET /vulnerabilities`.

Un serveur physique qui héberge un hyperviseur n’a pas d’évaluation système propre : voir l’hyperviseur.

## Correctifs payants et Proxmox

Les vulnérabilités corrigées uniquement dans le support payant (Ubuntu Pro, ELS) peuvent être masquées : **Versions et logiciels → Vulnérabilités**, option « Afficher les vulnérabilités corrigées uniquement dans le support payant ». Un hôte qui a déjà des paquets Ubuntu Pro les affiche toujours.

Les paquets Debian d’un hôte Proxmox VE sont vérifiés sur le serveur physique (une analyse avec la liste des paquets est nécessaire). Le noyau Proxmox (pve-kernel) n’est pas évalué.

Sur un hyperviseur Proxmox VE, seul Proxmox est évalué ; les programmes issus de paquets Debian (p. ex. OpenSSH) sont évalués sur le serveur physique, s’il a envoyé la liste des paquets.
