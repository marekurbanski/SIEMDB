# Scan des équipements
<!-- grupa: Scan | opis: Ajout d'équipements à scanner par SSH, WinRM, Telnet, API ou SNMP, planification, journal et mots de passe. -->

`Agents de scan` est l'endroit où vous indiquez les équipements ; le système s'y connecte de lui-même et complète l'inventaire : matériel, système et versions, interfaces, VLAN, adresses, machines virtuelles, voisins réseau. Un scan ne fait que lire des données – il ne modifie pas la configuration des équipements.

## Ajouter un équipement

Le formulaire s’ouvre depuis le menu `Paramètres → Agents → Ajouter un équipement` ou avec le bouton au-dessus de la liste ; l’enregistrement et **Annuler** ramènent à la liste. En bas de la page de modification d’un hôte Linux se trouvent aussi les outils de sécurité ([SIEM](help:siem)). Sous la liste des équipements, le tableau **Rapports des hôtes** présente les résultats des scans et des agents, pas des paramètres.

**Directement depuis la fiche de l'élément.** Les équipements réseau, serveurs physiques, hyperviseurs et machines virtuelles ont dans l'onglet **Aperçu** la carte **Scan de cet équipement** : choisissez le type et la connexion, saisissez l'identifiant et le mot de passe, et l'élément arrive ici avec son adresse de gestion, déjà lié. Si l'accès existe déjà, la carte affiche son état et le bouton **Modifier l'identifiant et le mot de passe**. Pour les serveurs et les machines, un lien mène aussi à l'agent, qui envoie seul le résultat au portail au lieu d'un mot de passe.

Le formulaire « Ajouter un équipement à scanner » :

1. Choisissez l'**équipement** et la **connexion** – le port se remplit tout seul.
2. Saisissez l'adresse, l'identifiant et le mot de passe (pour l'API FortiGate – un jeton).
3. Facultativement, un nom, des remarques et une affectation : entreprise, projet, étiquettes.
4. **Enregistrer et scanner** demande aussitôt le premier scan ; **Enregistrer** ajoute seulement l'équipement.

| Équipement | Connexion | Ce qui est collecté |
|---|---|---|
| Linux | SSH ou Telnet | système et version, CPU/RAM, partitions, interfaces, VLAN, ports, services, paquets, comptes locaux, BIOS et carte mère |
| VMware ESXi | SSH | les mêmes données, plus machines virtuelles, datastores, vSwitchs et groupes de ports avec VLAN, capteurs, BIOS de l'hôte |
| Proxmox VE | API ou SSH | VM et conteneurs, stockage, réseaux, tags VLAN sur les cartes des VM |
| Windows | SSH (OpenSSH + PowerShell) ou WinRM (port 5985 / 5986) | système, disques, interfaces, ports avec processus, services, programmes installés, comptes, Hyper-V |
| Cisco IOS / IOS-XE | SSH, Telnet ou SNMP | version, modèle, numéro de série, bootloader, VLAN, ports access/trunk, adresses, ARP, CDP |
| MikroTik RouterOS | SSH, API (RouterOS 7), Telnet ou SNMP | version, RouterBOOT, paquets, interfaces, VLAN, adresses, routes, tunnels, DHCP, ARP, voisins, WiFi, export de configuration |
| FortiGate | API (jeton), SSH, Telnet ou SNMP | modèle, FortiOS, interfaces, VLAN, adresses, ARP, réseaux WiFi |
| FortiManager, FortiAnalyzer (type « FortiGate ») | SSH | modèle, numéro de série, version, interfaces, routes, CPU, RAM, disque, mode HA, licence, appareils gérés, configuration |
| Autre équipement réseau | SNMP | nom, description, fabricant, modèle, numéro de série, firmware, interfaces avec adresses MAC et débit, adresses IP, VLAN (802.1Q), ARP, voisins LLDP |

### WinRM (Windows sans SSH)

Windows peut être scanné par **WinRM** – PowerShell à distance, activé par défaut sur les systèmes serveur (port 5985 ouvert). Dans `Agents de scan`, choisissez le type **Windows** et la connexion **WinRM** ; le port est proposé automatiquement.

- **Port 5985** (HTTP) – authentification NTLM ; le mot de passe ne circule pas sur le réseau, et le contenu de chaque message est chiffré avec la clé de session. **Port 5986** (HTTPS) – chiffré par TLS.
- **Compte** : un administrateur. Saisissez un compte de domaine sous la forme `DOMAINE\identifiant`, un compte local avec l'identifiant seul.
- L'étendue des données est la même que par SSH – le même script en lecture seule est exécuté. Rien n'est à installer dans Windows.
- Si WinRM est désactivé (cas typique de Windows 10/11) : dans PowerShell en tant qu'administrateur, exécutez `Enable-PSRemoting -Force`.
- « WinRM a refusé l'identifiant ou le mot de passe » avec un mot de passe correct et un compte local autre que l'Administrateur intégré provient en général de l'UAC distant (`LocalAccountTokenFilterPolicy`) – utilisez un compte de domaine ou l'Administrateur intégré.
- Kerberos et l'authentification par certificat ne sont pas pris en charge ; le serveur doit accepter Negotiate/NTLM (réglage par défaut).

### Telnet

Une connexion **Telnet** fonctionne comme SSH – mêmes commandes et même étendue de données – et s'adresse aux équipements dépourvus de SSH. L'identifiant et le mot de passe se saisissent comme pour SSH (sur Cisco, le même mot de passe sert à `enable`).

> Telnet ne chiffre rien : l'identifiant, le mot de passe et les données lues circulent en clair sur le réseau. Ne l'utilisez que dans un réseau d'administration de confiance et seulement si l'équipement ne prend pas SSH en charge.

### SNMP

Une connexion **SNMP** lit les tables standard d'un équipement (port 161/UDP), elle fonctionne donc aussi avec du matériel que le système ne connaît pas par son nom – choisissez alors « Autre équipement réseau (SNMP) ».

| Version | Ce qu'il faut saisir |
|---|---|
| v1, v2c | *communauté* – à saisir dans le champ du mot de passe ; l'identifiant reste vide |
| v3 sans authentification | uniquement le nom d'utilisateur |
| v3 avec authentification | utilisateur, mot de passe et algorithme : MD5, SHA ou SHA-224/256/384/512 |
| v3 avec chiffrement | en plus, un mot de passe et un algorithme de chiffrement : DES, AES-128, AES-192, AES-256 (pour Cisco, les variantes distinctes AES-192-C / AES-256-C) |

Tout ce qui est disponible par SSH ne peut pas être lu par SNMP : il n'y a ni export de configuration, ni tunnels, ni baux DHCP, ni réseaux WiFi. Si un équipement dispose de SSH ou d'une API, choisissez-les – réservez SNMP aux autres.

> Un scan ne modifie rien, mais le compte doit pouvoir se connecter et lire la configuration. Sur MikroTik, un compte en lecture seule peut ne pas suffire : le ping du voisinage exige le droit `test`, et l'export de configuration – des droits plus étendus. Sous Linux, le scan essaie dans l’ordre : le compte root, sudo sans mot de passe, sudo avec le mot de passe du compte de scan (le journal du scan indique ce qui a fonctionné). Sans aucun des trois, une partie des données (processus des ports, pare-feu) sera incomplète. Ce que le compte ne peut pas lire, le scan l'ignore et le note dans le journal.

## Ce portail comme équipement de scan

La carte **Ce portail** sur la page des agents de scan. Après avoir coché « Utiliser ce portail comme équipement de scan », le portail parcourt lui-même les réseaux indiqués, au même rythme que le scan des équipements :

1. il envoie un ping à chaque adresse (dans son propre réseau local il interroge par ARP et voit donc aussi les hôtes qui ne répondent pas au ping),
2. il lit les noms dans le DNS,
3. il vérifie les ports TCP courants : 40 hôtes au maximum par passage, chaque adresse au plus une fois toutes les 12 heures.

Il ne se connecte pas aux hôtes et n'a besoin d'aucun mot de passe. Le résultat est dans [Hôtes découverts](help:otoczenie), avec le filtre « portal SIEMDB ». Un hôte qui ne répond plus reste dans la liste avec cette indication.

Indiquez des réseaux IPv4 (y compris des adresses publiques utilisées en interne) de /20 à /32, 16 réseaux et 4096 adresses au maximum. Le portail propose ses propres réseaux lorsqu'il fonctionne dans le réseau de l'hôte. Dans le réseau Docker (aussi sous macOS et Windows), les adresses MAC et les hôtes qui ne répondent pas au ping ne sont pas visibles.

## Scan à la demande et planification

- **Mettre à jour** à côté d'un équipement demande un scan ; il s'exécute en arrière-plan en quelques secondes, et la colonne « Statut » affiche « en file d'attente », « scan en cours… » puis le résultat. La page s'actualise d'elle-même.
- **Le scan automatique** couvre tous les équipements actifs toutes les 15 minutes (exactement à :00, :15, :30, :45). Son état est indiqué dans l'en-tête de la liste des équipements. Ces scans alimentent les graphiques d'utilisation et l'historique de disponibilité.
- **Analyses simultanées** (`Paramètres → Général → Analyse des équipements`, 4 par défaut, 500 au maximum) : le portail analyse autant d'équipements en même temps, chacun dans un processus distinct. Avec beaucoup d'équipements, un passage complet dure plusieurs fois moins. Le portail réduit lui-même ce nombre si la base n'accepte pas autant de connexions (`max_connections` moins 40).
- **Intervalle minimal entre analyses** (au même endroit, 10 minutes par défaut, 0 = sans limite) : un passage automatique ignore un équipement analysé il y a moins de ce nombre de minutes, pour ne pas le surcharger de connexions trop fréquentes. **Mettre à jour** manuel analyse toujours immédiatement.
- Un équipement portant la mention « sonde : … » est scanné par une sonde placée dans son réseau, et non par le portail – voir [Sondes](help:sondy).

## Résultat, journal et diagnostic

- La colonne **Association** renvoie à l'élément de l'inventaire créé ou mis à jour par le scan.
- Le bouton **Journal** montre le dernier scan étape par étape.
- Lorsqu'une connexion SSH échoue, le journal contient la réponse complète de l'équipement, l'échange avec le serveur SSH (version, méthodes d'authentification proposées) et une conclusion : hôte injoignable, aucun algorithme commun, mot de passe refusé ou connexion par mot de passe désactivée. Si le mot de passe est refusé, le journal décrit le mot de passe enregistré sans en révéler le contenu (nombre de caractères, espaces à la fin).

## Affectation définie sur un équipement

L'entreprise, le projet et les étiquettes choisis dans le formulaire sont attribués à tout ce que le scan trouve : l'équipement lui-même, le serveur et les VM d'un hyperviseur, les hôtes du voisinage.

- L'affectation est attribuée **une seule fois** par élément – ce que vous retirez ensuite manuellement ne revient pas.
- Modifier l'affectation d'un équipement fait que le scan suivant l'attribue à nouveau à tous les éléments trouvés.

## Mots de passe

- Les mots de passe des équipements sont chiffrés dans la base avec la clé du fichier `app/storage/scan_secret.key`. **Faites une copie de ce fichier** – en cas de perte, il faudra ressaisir les mots de passe.
- Les caractères spéciaux d'un mot de passe (`!`, `$`, espace) ne sont pas modifiés.
- Les identifiants et mots de passe saisis ici ne servent qu'au scanner : ils n'apparaissent ni dans « Accès » ni sur la fiche de l'élément, et ne peuvent être consultés nulle part. Vous pouvez seulement les remplacer par de nouveaux. Les accès que des personnes doivent voir s'ajoutent séparément dans [Accès](help:uprawnienia).

## Retirer un équipement de la liste

Supprimer une entrée supprime l'historique des scans et le rapport de l'agent, mais les éléments de l'inventaire restent. Dans l'autre sens : supprimer un élément de l'inventaire **désactive** son accès de scan (en conservant le mot de passe), afin que le scan suivant ne recrée pas l'élément.
