# Scan du voisinage et hôtes découverts
<!-- grupa: Scan | opis: Hôtes que les équipements scannés voient dans le réseau – ce que l'on en sait et comment en faire des éléments de l'inventaire. -->

Chaque équipement scanné connaît son voisinage : table ARP, baux DHCP, table MAC, voisins LLDP/CDP. Le scan du voisinage vérifie ces hôtes et les réunit dans la liste `Réseau → Hôtes découverts`.

## Fonctionnement

Un équipement dont l'option « Utiliser cet équipement pour le scan du voisinage » est cochée (par défaut) effectue après chaque scan les opérations suivantes :

- il **pingue l'adresse de diffusion** de ses réseaux et relit la table ARP – cela révèle des hôtes avec lesquels l'équipement n'a pas communiqué depuis longtemps (Linux, Proxmox, ESXi, MikroTik, Cisco, FortiGate – chacun avec sa propre commande ; Windows lit seulement `arp -a`). Cela concerne les réseaux IPv4 de /30 à /16, au plus 8 réseaux par équipement ; vous pouvez le désactiver dans les [Paramètres](help:ustawienia),
- il **pingue de son côté** les hôtes qu'il voit lui-même (MikroTik, Linux, Proxmox, ESXi, FortiGate par SSH ou Telnet),
- le portail – ou une sonde – **vérifie les ports TCP courants** (36 ports, au plus 40 hôtes par passage, chaque adresse au plus une fois toutes les 12 heures),
- le système **devine le type et le système** de l'hôte d'après le TTL, les ports ouverts, les bannières, le nom et le fabricant de la carte réseau.

> Le scan ordinaire est volontairement discret : il ne parcourt pas des sous-réseaux entiers, n'utilise pas UDP et ne se connecte nulle part. Le scan approfondi fournit une reconnaissance plus précise – il s'active séparément pour les hôtes choisis.

Un port **902 (vmware-auth)** ouvert désigne un hyperviseur VMware ESXi, même si les autres indices (SSH, TTL 64) pointent vers Linux. Exception : un hôte avec des ports Windows – le 902 y correspond à VMware Workstation.

## Reconnaissance par certificat et adresse MAC

Lorsqu'un hôte a un port web ouvert, le portail – ou la sonde ou l'agent relay qui a vérifié les ports – lit ce que l'équipement indique lui-même :

- **443 et 8443** – le certificat TLS (nom CN, organisation O, unité OU, émetteur) ; si le certificat ne dit rien, aussi l'en-tête `Server` et le titre de la page en HTTPS,
- **80 et 8080** – l'en-tête `Server`, le nom de la fenêtre de connexion et le titre de la page.

Le résultat apparaît dans la colonne de la bannière du port. L'organisation « Fortinet » indique un équipement Fortinet, et un CN commençant par `FGT` un FortiGate (`FAZ` – FortiAnalyzer, `FMG` – FortiManager, `FAP` – FortiAP). Sont reconnus notamment Fortinet, MikroTik, Cisco, Aruba, Huawei, Digi, Palo Alto, TP-Link, VMware, Proxmox, Juniper, Ubiquiti, Sophos, SonicWall, Synology, QNAP, Dell iDRAC et HPE iLO. Le certificat est la réponse de l'équipement lui-même : il détermine le **fabricant, le système et le type** plus fortement que le TTL, les ports ou le fabricant de la carte.

Un hôte sans nom reçoit le nom du CN du certificat (p. ex. le numéro de série du FortiGate), sauf s'il s'agit d'une adresse IP, d'un nom avec astérisque ou d'un nom par défaut (`localhost`, certificat auto-signé Cisco, domaines de connexion des routeurs domestiques).

S'il n'y a pas de port web ou qu'il ne dit rien, reste l'**adresse MAC** : le portail connaît les préfixes de cartes du registre public IEEE pour plusieurs dizaines de fabricants d'équipements réseau, de serveurs, de virtualisation, d'imprimantes, de caméras et d'IoT. Le fabricant de la carte suggère le type (p. ex. Fortinet et Palo Alto – pare-feu, MikroTik, Juniper et Digi – routeur), mais c'est l'indice le plus faible.

## Réseaux derrière un routeur (réseaux supplémentaires)

Un appareil analysé via SSH (Linux, Proxmox) peut parcourir lui-même les réseaux vers lesquels il a une route, même si le portail et l'agent relais n'en ont pas. Exemple : portail → agent relais → ordinateur `10.0.0.4` → routeur NAT → réseau `192.168.10.0/24`. Seul l'ordinateur `10.0.0.4` atteint ce réseau.

1. **Agents de scan** → modifiez l'appareil (ici `10.0.0.4`).
2. Dans le champ **Réseaux supplémentaires à parcourir depuis cet appareil**, saisissez les réseaux, un par ligne, p. ex. `192.168.10.0/24`.
3. Enregistrez. À chaque analyse de cet appareil (depuis le portail, une sonde ou via un agent relais), l'appareil envoie lui-même un ping à chaque adresse, puis vérifie les ports TCP courants des hôtes qui ont répondu. Sous le champ, réglez **Processus simultanés** (plusieurs processus, chacun sur des adresses différentes, via une seule connexion SSH – aucun hôte n'est vérifié deux fois) et **Au plus toutes les** (si moins de temps s'est écoulé depuis le dernier balayage, l'analyse le saute ; 0 = à chaque analyse). Les champs vides prennent les valeurs par défaut des Paramètres.

Les hôtes arrivent dans **Hôtes découverts** et leurs ports ont pour source « appareil NOM ». Les réseaux IPv4 sont admis (y compris des adresses publiques utilisées en interne), de /16 à /32, jusqu'à 65 536 adresses par appareil. Avec `fping` sur l'appareil, un réseau /16 prend environ une minute, sans lui quelques minutes. Le ping est limité à 7 minutes ; ce qui n'est pas terminé est signalé dans les remarques de l'analyse. Les ports sont vérifiés par `bash` (`/dev/tcp`) ou `nc`, au maximum 128 hôtes par analyse. Il n'y aura pas d'adresses MAC (elles ne traversent pas un routeur), et l'appareil ne trouvera pas les hôtes qui ne répondent pas au ping. Sur les ports ouverts, l'appareil lit aussi la bannière du service (p. ex. la version SSH), le certificat TLS (`openssl`) et la page web (`curl`, ou à défaut `openssl`, `bash` ou `nc`) : le nom issu du certificat, le fabricant et le type d'appareil sont donc reconnus comme lors d'une analyse depuis le portail.

### Connexion via un équipement (rebond)

Les hôtes d'un tel réseau peuvent aussi être analysés avec connexion, et une console peut s'y ouvrir – via le même appareil :

1. **Agents de scan** → **Ajouter un équipement** : l'adresse de l'hôte derrière le routeur (p. ex. `192.168.10.20`), le type, une connexion SSH, Telnet ou SNMP, ainsi que l'identifiant et le mot de passe de cet hôte.
2. Dans le champ **Connexion via un équipement (rebond)**, choisissez l'appareil intermédiaire (ici `10.0.0.4`).
3. Enregistrez et cliquez sur **Mettre à jour**.

Le scanner se connecte d'abord à `10.0.0.4`, puis va plus loin depuis celui-ci : SSH passe par un tunnel SSH, Telnet par une redirection de port et SNMP par un court script Python qui ne tourne sur `10.0.0.4` que pendant l'analyse (`python3` requis). L'analyse est faite par le même scanner que l'appareil intermédiaire (portail, sonde ou agent relais) : le champ « Scanné par » est alors ignoré. L'intermédiaire peut être un Linux ou un Proxmox analysé via SSH qui ne passe pas lui-même par un autre appareil.

Les boutons de console SSH et Telnet d'un tel hôte portent la mention « via NOM ». Il en va de même pour les hôtes trouvés dans les réseaux supplémentaires. Sur l'appareil intermédiaire, le portail (ou l'agent relais) se connecte avec les identifiants enregistrés pour cet appareil ; l'identifiant et le mot de passe de l'hôte se saisissent dans le terminal comme d'habitude. La console ne fonctionne pas via un appareil analysé par une sonde. Via un agent relais, SNMP v3 ne fonctionne pas non plus.

## Scan approfondi

Le scan approfondi examine un hôte en détail depuis le réseau. Chaque hôte a un réglage **Scan approfondi** – « Non » par défaut.

| Ce que ça fait | D'où vient l'information |
|---|---|
| vérifie environ 200 ports TCP et lit les bannières des services | sonde intégrée – fonctionne toujours |
| récupère la page principale des services web : serveur, titre, certificat | sonde intégrée |
| demande à l'interface VMware la version exacte et le numéro de build d'ESXi / vCenter | sonde intégrée (information disponible sans authentification) |
| vérifie SNMP : versions v1 / v2c / v3 et description de l'équipement | sonde intégrée ; les noms de *communauté* à vérifier se définissent dans les Paramètres |
| identifie les versions des services sur les 1000 ports les plus courants (`nmap -sV`) et le système d'après ses réponses aux paquets (`-O --osscan-guess`) | nmap – uniquement s'il est présent dans l'image de l'application |

Utilisation :

- **La colonne « Scan approfondi »** de la liste : la case active ou désactive la répétition pour un hôte, et l'état s'affiche à côté (en file d'attente, en cours, date du dernier scan).
- **En masse** : sélectionnez des lignes → « Modification groupée » → « Scan approfondi – activer / désactiver / lancer maintenant ».
- **Lancer un scan approfondi** : un bouton dans la ligne, sur la fiche de l'hôte et sur celle de l'élément de l'inventaire dans l'onglet **Ports** – un scan unique, quel que soit le réglage.
- Le résultat (ports avec versions des programmes, pages web, SNMP, système identifié avec sa justification) se trouve sur la fiche de l'hôte et dans l'onglet Ports de l'élément. Les ports sont aussi ajoutés à la liste des ports avec le point de vue « scan approfondi (portail SIEMDB) ».

Le système identifié remplace la supposition ordinaire, sauf si vous l'avez confirmée vous-même ou si l'hôte est un élément de l'inventaire déjà scanné. Ce que l'équipement dit de lui-même (VMware, SNMP) compte le plus, puis viennent les services identifiés, et enfin l'empreinte de la pile réseau – qui peut être trompeuse (ESXi ressemble à FreeBSD).

**SNMP détecté.** Si un hôte a répondu au SNMP v1 / v2c avec l'un des noms de *communauté* vérifiés (`public` par défaut ; la liste se définit dans les Paramètres) et n'est pas encore scanné, un badge **SNMP ?** apparaît dans la liste, et la fiche de l'hôte propose de l'ajouter à `Agents de scan`. Un clic sur « Oui, ajouter aux scans par SNMP » crée un équipement scanné par SNMP (le type est choisi d'après la description : Cisco, MikroTik, FortiGate ou autre équipement réseau), et le premier scan démarre aussitôt. Rien n'est ajouté sans un clic. Pour les hôtes qui sont un serveur ou une machine virtuelle dans l'inventaire, le portail ne le propose pas – le scanner SNMP décrit des équipements réseau.

**Reconnaissance d'après le certificat et SNMP.** Le scan approfondi lit le nom du produit dans le certificat TLS (p. ex. `OU = FortiAnalyzer`) et dans la description SNMP, si bien qu'un équipement comme FortiAnalyzer reçoit son système et son type sans correction manuelle. Le fabricant seul (p. ex. « Fortinet »), sans nom de produit, ne définit que le système, pas le type. Une machine virtuelle dont les données viennent uniquement de l'hyperviseur (sans scan par agent) cède la priorité au résultat du scan approfondi ; une confirmation manuelle l'emporte toujours.

**Écraser avec les données du scan approfondi.** Lorsqu'un hôte a un élément dans l'inventaire et que vous voulez que le système et le type proviennent du scan, la fiche de l'hôte comporte le bouton « Écraser avec les données du scan approfondi » (un résultat de scan est nécessaire). Il ouvre une fenêtre où ne figurent que les champs qui diffèrent des valeurs actuelles (Système, Type, Fabricant d'après SNMP, Nom d'hôte d'après SNMP) – la valeur actuelle à côté de celle du scan. Le fabricant (d'après SNMP ou le champ O= du certificat TLS) est rempli automatiquement si l'entrée n'en a pas encore ; la fiche de l'hôte affiche séparément Fabricant et Modèle. Les champs cochés prennent la valeur du scan, les autres restent inchangés ; l'inventaire ne rétablit plus ces données. Le bouton « Revenir aux données de l'inventaire » restaure les données de l'inventaire. L'écrasement ne concerne que l'entrée de la liste des hôtes découverts - l'élément de l'inventaire lui-même (p. ex. une machine virtuelle) n'est pas modifié.

Le scan approfondi s'exécute dans des processus distincts, en parallèle des scans ordinaires. Le nombre de processus, l'intervalle de répétition et la limite de temps par hôte se définissent dans les [Paramètres](help:ustawienia). Les hôtes réglés sur « Oui » sont scannés à nouveau au bout du nombre de jours défini ; les hôtes ignorés – jamais.

> Le scan approfondi est nettement visible dans le réseau et dans les journaux des équipements scannés (des centaines de connexions en peu de temps). Activez-le pour les équipements que vous gérez. Il ne fonctionne que pour les adresses IPv4 ordinaires d'hôtes, ne modifie rien et n'essaie pas de s'authentifier.

## Liste des hôtes découverts

La liste s'ouvre sur l'onglet **Tous** ; les autres onglets la limitent aux nouveaux hôtes (inconnus), aux hôtes présents dans l'inventaire et aux hôtes ignorés.

Les colonnes affichent l'adresse, la MAC et le fabricant, le nom (issu de DHCP, DNS, des commentaires ARP), le type et le système supposés, le résultat du ping, les ports ouverts, l'équipement qui voit l'hôte, ainsi que l'affectation à une entreprise, un projet et des étiquettes.

Avec un hôte, vous pouvez :

| Action | Effet |
|---|---|
| Confirmer la supposition | le type et le système sont mémorisés – les scans suivants ne les écrasent pas |
| Créer un élément | un équipement réseau, un serveur ou une VM est créé avec les données de l'hôte |
| Associer à un élément existant | l'hôte est rattaché à un élément déjà présent dans l'inventaire |
| Ignorer | l'hôte disparaît de la liste des « nouveaux » et n'est plus vérifié |
| Lancer un scan approfondi | un scan unique et détaillé de l'hôte – voir « Scan approfondi » |
| Ajouter aux scans | une fois l'identifiant et le mot de passe saisis, l'hôte passe dans « Agents de scan » (SSH, Telnet, SNMP ou API). Le type et la connexion sont proposés, et « Qui analyse » et le rebond selon qui a découvert l'hôte : un hôte d'un réseau supplémentaire d'un Linux / Proxmox se connecte via cet équipement, un hôte vu par un agent relais ou une sonde – via le même scanner |

- Un double-clic sur « supposition » ouvre une fenêtre pour confirmer ou corriger rapidement le type et le système.
- Plusieurs hôtes à la fois : sélectionnez des lignes et utilisez « Modification groupée ». L'opération **Accès d'analyse – ajouter** ajoute tous les hôtes sélectionnés avec le même identifiant et mot de passe ; elle choisit le scanner et le rebond pour chacun séparément, comme le formulaire individuel. Les hôtes déjà analysés restent inchangés.

### Après l'ajout aux scans

- Si le scan réussit, l'hôte renvoie aussitôt à l'élément créé à partir de lui (VM, serveur, équipement) et passe dans l'onglet « Dans l'inventaire ». Les ports et les affectations attribués auparavant sont transférés à cet élément.
- L'encadré « Scan de cet hôte » dans les détails indique l'état du dernier scan. Avec le statut **« dernier scan avec remarques »**, le texte des remarques figure en dessous (p. ex. scan sans droits root), et le bouton **Journal du dernier scan** ouvre le déroulement complet dans « Agents de scan ».
- La colonne **CVE** de la liste et la ligne « Vulnérabilités (CVE) » des détails montrent le statut de l'élément auquel appartient l'hôte – voir [Vulnérabilités (CVE)](help:podatnosci). Le scan du voisinage seul ne connaît pas les versions des logiciels, un hôte sans élément n'a donc pas de statut.

## Un hôte déjà présent dans l'inventaire

Lorsqu'un hôte découvert appartient à un élément qui a été scanné (SSH, Telnet, API, SNMP ou agent), les suppositions sont inutiles :

- le système, le type, **le fabricant et le modèle** proviennent de l'élément et portent la mention « certain » avec la source (p. ex. « scan de l'équipement »),
- ces données remplacent aussi une confirmation manuelle – c'est la réponse de l'équipement lui-même, actualisée à chaque scan,
- un hôte sans nom reçoit le nom de l'élément.
- exception : une machine virtuelle connue uniquement par l'hyperviseur (sans scan par agent) n'écrase pas une confirmation manuelle – p. ex. MikroTik CHR, que ESXi signale comme « Other Linux ».

**Routeur sur une machine virtuelle.** Lorsque vous enregistrez un hôte lié à une machine virtuelle comme routeur, switch ou pare-feu, il passe dans les **équipements réseau** : le portail le lie à l'équipement ayant la même adresse de gestion ou en crée un nouveau (nommé comme la machine). La machine reste dans l'inventaire, puisqu'elle tourne toujours sur l'hyperviseur, et les deux éléments reçoivent dans leurs notes un renvoi l'un vers l'autre. Pour un hôte enregistré ainsi auparavant, utilisez le bouton **Déplacer vers les équipements réseau**.

**Supprimer un hôte avec l'inventaire.** Quand l'hôte a un élément lié ou que l'inventaire contient des éléments avec son adresse IP (machine virtuelle, équipement réseau, serveur, hyperviseur), le bouton **Supprimer l'hôte** ouvre une fenêtre qui les liste. Les éléments cochés sont supprimés définitivement avec l'hôte, chacun avec ce qui n'appartient qu'à lui ; décochez ceux qui doivent rester. Une machine virtuelle revient au prochain scan de l'hyperviseur si elle s'y trouve encore.

**Suppression groupée – repartir de zéro après un changement d'adressage.** Sélectionnez des hôtes dans la liste (tous, si vous voulez) et choisissez **Supprimer les hôtes et tout ce qui leur est lié** dans les modifications groupées. Un aperçu s'ouvre d'abord, et rien ne disparaît avant la confirmation. Sont supprimés : les entrées des hôtes ; les éléments de l'inventaire ayant ces adresses (équipements réseau, serveurs, hyperviseurs avec leurs machines, machines virtuelles – chacun peut être décoché) ; les accès de scan avec identifiants et mots de passe ; les données d'accès sur les agents relais ; les rapports des agents installés (l'ancien agent est bloqué pour qu'il ne revienne pas avec l'ancien adressage) ; les hôtes détectés uniquement par les équipements supprimés ; les entrées d'adresses IP et les réseaux où rien ne reste. Un agent relais installé sur un hôte supprimé est seulement proposé et décoché par défaut, car sans lui le scan ne peut pas continuer. Avant une grosse suppression, faites une sauvegarde de la base.

Le fabricant et le modèle s'affichent sous le type et le système dans la liste et sur la fiche de l'hôte. Le fabricant de la carte réseau (d'après l'adresse MAC) reste à côté de l'adresse MAC.

## Fiche de l'hôte

Un clic sur un hôte ouvre sa fiche à la place de la liste (retour avec le bouton « Hôtes découverts »). Le premier onglet, **Hôte**, contient les données de la détection : adresse, MAC, système et type, ports, observations, confirmation, attribution, scan approfondi et console.

Lorsque l'hôte est lié à un élément d'inventaire, à côté se trouvent **les onglets de cet élément** – les mêmes que sur sa fiche : données et modification, projets, tâches, documentation, disponibilité, sécurité, console, RCE, emplacement, personnes et licences, photos, surveillance. Certaines données se répètent dans l'onglet « Hôte » : on y voit ce que le scan a vu, et dans les onglets de l'élément ce qui figure dans l'inventaire. Un enregistrement dans les onglets de l'élément mène à la fiche de l'élément.

Un hôte sans élément a un onglet **Inventaire** : créer un élément à partir de cet hôte ou le lier à un élément existant. L'élément ne nécessite pas d'accès à l'équipement – après sa création, vous revenez à la fiche de l'hôte, désormais avec les onglets de l'élément.

**La même adresse dans des segments différents désigne des appareils différents.** Le portail ne fusionne des entrées par adresse IP qu’au sein d’un même segment réseau et si les adresses MAC ne se contredisent pas. L’adresse d’un conteneur n’est associée au conteneur que si l’hôte a été vu uniquement par le serveur qui exécute le conteneur. En cas de doute, deux entrées distinctes sont conservées.

## Même adresse MAC = même hôte

Les entrées ayant la même adresse MAC sont un seul équipement sous plusieurs adresses IP : un routeur ou un serveur présent dans plusieurs réseaux, ou un hôte qui a reçu une nouvelle adresse par DHCP. La liste les signale par « même hôte ×N », et la fiche de l'hôte indique les autres adresses.

- Si l'une de ces entrées est associée à un élément de l'inventaire, les autres y sont associées automatiquement.
- Si aucune n'est associée et que l'une a un type et un système confirmés manuellement, les autres en héritent.

Une adresse MAC n'est pas prise en compte lorsqu'elle ne prouve rien : adresses de passerelles virtuelles (VRRP, HSRP, GLBP), adresses de groupe, ainsi qu'une MAC sous laquelle plus de 8 adresses sont vues (routeur répondant pour d'autres adresses). La correspondance par MAC fonctionne au sein d'un même réseau – derrière un routeur, on voit la MAC du routeur, pas celle de l'hôte.

## Fusionner les hôtes

`Réseau → Fusionner les hôtes` réunit les entrées qui correspondent au même équipement et les fusionne en une seule.

| Groupe | Quand il est créé | Évaluation |
|---|---|---|
| même adresse MAC | deux entrées ou plus avec la même MAC | certain |
| même élément d'inventaire | entrées associées à un seul élément (routeur dans plusieurs réseaux, serveur à plusieurs cartes) | certain |
| même nom d'hôte | même nom avec des MAC différentes | à vérifier – p. ex. plusieurs points d'accès portant le même nom sont des équipements différents |

Comment fusionner :

1. Dans un groupe, sélectionnez les entrées à fusionner et désignez l'entrée **principale** – son adresse IP reste l'adresse de l'hôte. Le système propose l'entrée associée à un élément, qui répond au ping et contient le plus de données.
2. **Fusionner la sélection** fusionne le groupe ; **Fusionner tous les groupes certains** le fait pour tous les groupes évalués comme certains.

Ce qu'il advient des données :

- les champs vides de l'entrée principale (MAC, nom, description, fabricant, modèle, entreprise) sont complétés à partir des autres entrées ; un nom comme « localhost » cède la place à un vrai nom,
- le système et le type proviennent de l'entrée la mieux renseignée par un scan : données certaines du scan de l'élément → scan approfondi → confirmation manuelle → supposition ; à rang égal, la description la plus complète l'emporte,
- le résultat de scan approfondi le plus récent est conservé, les notes sont réunies, et le réglage « Scan approfondi » reste activé s'il l'était pour l'une des entrées,
- les ports (sur leurs propres adresses), les observations des équipements, les affectations et les liaisons détectées sont transférés vers l'entrée principale,
- sous chaque groupe, vous voyez à l'avance ce qui sera complété et à partir de quelle entrée.

Les adresses des doublons supprimés deviennent des **adresses supplémentaires** de l'entrée principale : elles s'affichent dans la liste sous l'adresse IP et sur la fiche de l'hôte, et les scans suivants ne créent pas de nouvelles entrées pour elles. Le tableau « Déjà fusionnées » permet de **détacher** une adresse – elle revient immédiatement comme entrée distincte dans la liste des hôtes découverts (avec la MAC et le nom du moment de la fusion) et, si un élément d'inventaire a cette adresse, liée à lui. La fusion elle-même est irréversible : les données réunies restent dans l'entrée principale.

Un groupe dont les entrées appartiennent à des éléments d'inventaire **différents** est signalé comme conflit et ne peut pas être fusionné tant que vous n'avez pas corrigé les liens.

### Fusion manuelle

Lorsque le système n'a pas formé de groupe lui-même (autre MAC, autre nom), utilisez la carte **Fusionner manuellement** en haut de la page :

1. Recherchez par adresse IP, nom d'hôte, MAC, description ou adresse supplémentaire (au moins 2 caractères).
2. Cochez les hôtes découverts qui sont le même équipement et désignez l'entrée **principale**.
3. Si besoin, choisissez l'**élément d'inventaire** (équipement réseau, machine virtuelle, serveur physique ou hyperviseur) auquel l'entrée principale doit être liée.
4. Cliquez sur **Fusionner la sélection**.

Deux hôtes découverts suffisent, ou un hôte et un élément d'inventaire – l'hôte est alors seulement lié. Les hôtes liés auparavant à un autre élément en sont détachés ; l'élément lui-même reste dans l'inventaire. Les hôtes et éléments marqués comme **doublon** ne sont pas détachés, mais fusionnés.

**Doublon dans l'inventaire.** Quand le même appareil figure deux fois dans l'inventaire (par ex. deux équipements réseau), choisissez l'élément qui **reste** et marquez l'autre comme **doublon**. Le doublon est supprimé, et tout ce qui pointait vers lui – hôtes découverts, projets, tags, personnes, documents, accès et scans, historique, graphiques, incidents, éléments enfants – passe à l'élément qui reste. Les champs vides sont complétés à partir du doublon. Les détails lus par les scans (interfaces, partitions, comptes, paquets) restent avec l'élément qui les a déjà. La colonne **Entrées qui seront transférées** indique la quantité de données déplacées. Il suffit de rechercher les deux éléments par leur nom – il n'est alors pas nécessaire de cocher des hôtes. Si vous arrivez depuis la liste des hôtes découverts et que les hôtes cochés étaient liés à des éléments différents du même type, le doublon est déjà coché. La fusion est inscrite dans le journal des actions ; elle ne peut pas être annulée.

**Les doublons de l'inventaire sont détectés automatiquement.** Quand l'adresse d'un élément est déjà une adresse (principale ou supplémentaire) d'un hôte découvert lié à un autre élément du même type – généralement après la fusion d'hôtes qui avaient chacun leur propre élément –, la carte **Doublons dans l'inventaire** apparaît en haut de cette page, et la liste des éléments (par ex. équipements réseau) affiche un bouton avec leur nombre. **Vérifier et fusionner** ouvre « Fusionner manuellement » avec les deux éléments et le doublon déjà coché. Vous pouvez aussi cocher les doublons dans la liste des équipements réseau, serveurs physiques ou hyperviseurs et choisir dans les **Modifications groupées** l'opération **Fusionner – c'est le même appareil** : le premier élément coché est conservé, les autres sont marqués comme doublons (les machines virtuelles ont leur propre « Fusionner – c’est le même hôte »). Le bouton **Fusionner** au-dessus de la liste fait la même chose – il devient actif dès que deux lignes au moins sont cochées.

Vous pouvez aussi cocher plusieurs hôtes dans la liste des **hôtes découverts** et choisir dans les **Modifications groupées** l'opération **Fusionner – c'est un seul appareil**. La même carte s'ouvre avec les hôtes déjà cochés et les éléments d'inventaire proposés (liés à eux ou correspondant à leur adresse ou à leur nom) ; l'hôte lié à l'inventaire est présélectionné comme entrée principale. Rien ne change avant le clic sur **Fusionner la sélection**.

## Affectation à une entreprise et à un projet

Un hôte inconnu mémorise son affectation ; lorsque vous créez un élément à partir de lui ou qu'un scan l'associe à un élément existant, l'affectation passe à cet élément. Un hôte déjà présent dans l'inventaire affiche les affectations de son élément.

## Détecté par

La colonne et le champ **Détecté par** (hôtes détectés, équipements réseau, serveurs, hyperviseurs, VM et réseaux) indiquent d’où viennent les données : **Portail** (scan depuis le portail), **Sonde** avec son nom, **Relais** avec le nom de l’agent relais ou **Agent** avec le nom de l’hôte sur lequel tourne l’agent. Au survol, on voit par quel équipement ou cible de scan. Une VM reçoit aussi la source de son hyperviseur, et un réseau les sources des hôtes détectés dans ce réseau.

## Ports et points de vue

L'onglet **Ports** de la fiche d'un élément et la liste `Applications → Ports et services détectés` affichent les ports avec l'information « vu depuis » : depuis le portail, depuis une sonde nommée, ou signalé par un agent sur l'hôte lui-même. Un même port peut être ouvert depuis un réseau et invisible depuis un autre.

## Liaisons détectées

Lorsqu'un équipement réseau voit l'adresse MAC d'un hôte, le système note par quel port et quel VLAN l'hôte est connecté. Les éléments connus sont ainsi affectés aux bons VLAN, des entrées automatiques apparaissent dans « Liaisons (câbles) », et la carte en couches dessine ces liaisons.
