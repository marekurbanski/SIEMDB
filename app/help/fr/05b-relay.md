# Agent relais

<!-- grupa: Agents | opis: Un agent dans Docker dans un autre réseau : tunnel SSH vers le portail, scans, demandes et console vers les équipements situés derrière. Deux modes : serveur et client. -->

Un agent relais est un conteneur Docker que vous installez dans un réseau que le portail ne voit pas. Il maintient un **tunnel SSH permanent** vers le portail et :

- reçoit les **journaux** (syslog) des équipements de son réseau et les transmet au portail,
- **scanne** son propre réseau et ses équipements, et envoie les résultats au portail par l'API à travers ce tunnel,
- sert de **saut** : une console SSH/Telnet depuis le portail passe par le tunnel jusqu'à l'agent, puis de l'agent à l'équipement.

Quand l'ordinateur de l'agent a plusieurs cartes réseau (p. ex. 10.0.0.5 et 192.168.10.5), l'agent parcourt **chaque réseau IPv4 où il a une adresse** (publics compris) – au plus 8 réseaux, chacun jusqu'à /24. Les interfaces Docker et virtuelles sont ignorées. Les adresses que voit l'agent figurent sur la page **Relay**, dans la colonne « Adresses IP ». Il peut aussi scanner des équipements d'un réseau où il n'a pas d'adresse (une cible avec « Scanné par : Agent relais »), s'il a une route vers eux.

**Ce que l'agent collecte.** Dans ses propres réseaux, la même chose que l'analyse de l'environnement par le portail : ping, adresses MAC issues de l'ARP, noms DNS, ports TCP courants avec bannières, ainsi que le certificat TLS et la page web sur les ports 443, 8443, 80 et 8080 (d'où le nom d'hôte tiré du CN, le fabricant et le type, p. ex. FortiGate). Les appareils que l'agent analyse via SSH ou API ont les mêmes données que lors d'une analyse depuis le portail. Si la case « Utiliser cet équipement pour le scan du voisinage » est cochée pour un appareil, l'agent vérifie aussi les hôtes de ses tables ARP et DHCP : il leur envoie un ping depuis l'appareil et vérifie lui-même leurs ports. Le portail prépare cette liste lors d'une analyse de l'appareil et l'agent la vérifie lors de la suivante : ces hôtes apparaissent donc dans « Hôtes découverts » un cycle plus tard.

Les agents ne communiquent pas entre eux - chacun n'est connecté qu'au portail.

## Deux modes

| Mode | Qui établit le tunnel | Que faut-il ouvrir dans le pare-feu |
|---|---|---|
| **Serveur** | le portail se connecte à l'agent | le port de l'agent (choisi au téléchargement, p. ex. 443 ou 9443) |
| **Client** | l'agent se connecte au portail | le port du tunnel du portail (`SYSMON_TUNNEL_PORT` dans le `.env` du portail, 2222 par défaut) |

Le port du tunnel du portail est distinct du port de la page web. Une fois le tunnel établi, les deux modes fonctionnent de la même façon.
Le port choisi transporte le protocole SSH, même s'il s'agit du 443 - un pare-feu qui inspecte le contenu du trafic peut le bloquer.

## Téléchargement et démarrage

1. **Paramètres → Agents → Agent relais → Télécharger l'agent** : nom, mode et adresse. En mode serveur, vous pouvez saisir l'adresse de l'agent plus tard dans le tableau, sous la forme `IP:port`.
   En mode client, saisissez l'adresse du portail **telle qu'elle est vue depuis le réseau de l'agent**.
2. Facultativement, indiquez les **réseaux pour lesquels la console peut être ouverte via l'agent**. Un champ vide = tous ceux que voit l'agent.
3. Décompressez le ZIP sur une machine avec Docker et exécutez :

```bash
./start.sh     # builds the image and starts the agent (the first time takes a few minutes)
./stop.sh      # stops it
```

Sous Windows : `start.bat` et `stop.bat`. Journaux : `docker logs -f sysmon-relay-NAME`.

**Sans copier le ZIP :** au lieu de « Télécharger le ZIP », cliquez sur **Lien d’installation**. Le portail affiche une commande (version `curl` et version `wget`) à coller sur l’hôte de l’agent :

```bash
curl -fsSk 'http://PORTAL:8080/relay_get.php?t=…&f=tgz' | tar xz && sh sysmon-relay-NAME/install.sh
```

La commande télécharge le paquet dans le répertoire courant et lance `install.sh`. Le script passe seul par `sudo`, vérifie Docker et Docker Compose et les installe s’ils manquent (script de l’éditeur `get.docker.com`, sinon les paquets du système ; Alpine : `apk`), démarre le service Docker et l’agent. `install.sh` se trouve aussi dans le ZIP.

- L’hôte doit atteindre le portail. Si le champ d’adresse affiche `localhost`, saisissez l’adresse IP ou le nom du portail – la commande se met à jour.
- Le lien ne fonctionne **qu’une fois** et reste valable **une heure** ; ensuite le paquet disparaît du portail. Il contient les clés de l’agent – ne collez pas la commande là où d’autres peuvent la voir.
- Générer un lien (comme télécharger le ZIP) remplace les clés de l’agent portant ce nom.
- L’installation de Docker nécessite Internet sur l’hôte. Fonctionne sous Linux ; sous Windows et macOS, installez Docker Desktop et utilisez le ZIP.

Sous Linux, l'agent travaille dans le réseau de l'hôte et voit les adresses MAC. Docker Desktop (Windows, macOS) ne fournit pas un tel réseau : les scans d'équipements
et la console fonctionnent, mais la découverte du voisinage ne voit que le réseau interne de Docker.

**Vous avez un agent antérieur à la version 2.0 ?** Dans le tableau, il porte la mention « ancien agent – téléchargez un nouveau paquet ». Arrêtez-le (`./stop.sh` dans son ancien
répertoire), téléchargez un paquet pour le même nom et démarrez-le dans un nouveau répertoire. Les identifiants d'accès et les hôtes découverts restent dans le portail.

**Nom personnalisé.** L'identifiant de l'agent (p. ex. `relay-9a1c`) est attribué par le portail et ne peut pas être modifié. Pour savoir quel agent est lequel, donnez-lui un nom personnalisé – au téléchargement (champ « Nom personnalisé (facultatif) ») ou plus tard sur la page **Relay**, dans la colonne « Agent ». Le nom apparaît partout où vous choisissez ou voyez l'agent : « Scanné par », « Détecté par », la route de la console, le réseau de l'agent.

**Réseaux de l'agent.** Le bouton « Réseaux » à côté d'un agent ouvre la liste de ses plages d'adresses. Pour chacune, vous pouvez définir la **zone réseau** (enregistrée sur le réseau de l'inventaire – tout ce qui est dans cette plage la reçoit), la **société**, le **projet** et la **description**. La société, le projet et la description sont attribués aux hôtes que l'agent détecte dans ce réseau (et à leurs éléments d'inventaire) ainsi qu'aux équipements que l'agent scanne – juste après l'enregistrement et à chaque résultat suivant de l'agent. Ils sont attribués une seule fois : ce que vous modifiez ensuite à la main ne revient pas. Les champs vides ne changent rien.

**Réseaux supplémentaires (routés).** De lui-même, l'agent ne parcourt que les réseaux dans lesquels il a une adresse. Un réseau accessible via un routeur (l'agent n'y a pas d'adresse mais dispose d'une route) se saisit dans la vue « Réseaux » de l'agent, dans le champ **Réseaux supplémentaires (routés)** – un par ligne, p. ex. `10.20.0.0/16` et `192.168.10.0/24`. Les réseaux IPv4 sont admis (y compris des adresses publiques utilisées en interne), de /16 à /32, jusqu'à 262 144 adresses au total (quatre réseaux /16) ; une adresse sans masque désigne un seul hôte. L'agent reçoit la liste lors de la découverte suivante, envoie un ping à chaque adresse (environ 1000 requêtes par seconde, un réseau /16 prend donc environ une minute), puis vérifie les ports des hôtes qui ont répondu. Les hôtes arrivent dans « Hôtes découverts » comme ceux de son propre réseau, mais **sans adresses MAC** (elles ne traversent pas un routeur). L'agent ne trouvera pas les hôtes qui ne répondent pas au ping. Les réseaux supplémentaires apparaissent aussi dans le tableau ci-dessous : vous pouvez leur attribuer tout de suite zone, société et projet. Le trafic part de l'ordinateur de l'agent – un pare-feu sur le chemin doit laisser passer le ping et les ports vérifiés.

## Mises à jour

Le portail sait de quels scripts dispose chaque agent et **envoie de lui-même les nouveaux** lorsqu'ils changent. En cas d'échec (p. ex. tunnel coupé), il réessaie toutes les minutes.
L'agent bascule une fois les scans et les demandes terminés ; les consoles ouvertes continuent de fonctionner. Si la nouvelle version ne démarre pas ou ne parvient pas à communiquer
avec le portail, l'agent **revient à la précédente**, et le tableau en indique la raison. Le portail réessaie au bout d'une heure ou lorsque vous cliquez sur **Réessayer**.

- **auto : activé / désactivé** sous la version commute le mode automatique ; s'il est désactivé, le bouton **Mettre à jour** lance l'envoi.
- « téléchargez un nouveau paquet » signifie que le conteneur de l'agent lui-même a changé. C'est rare, et c'est le seul cas où vous devez intervenir sur sa machine.

## Route vers un équipement (saut)

Les boutons de console (**Hôtes découverts** → adresse, onglet **Console** d'un équipement) indiquent par où passe la connexion : `SSH 22` directement
depuis le portail, `SSH 22 · nom` via un agent. Le portail **mémorise la dernière route utilisée** et l'affiche en premier, sous la forme d'un bouton foncé.

Le champ **Route** sous les boutons la fixe durablement, p. ex. « toujours via l'agent bureau ». Elle s'applique alors à la console et aux scripts RCE.
Lorsque plusieurs routes mènent à une adresse et qu'aucune n'a encore été choisie, un script RCE **ne s'exécute pas** et en indique la raison - la même adresse dans deux
réseaux peut correspondre à un autre équipement.

## La même adresse dans deux réseaux

Chaque agent a un **réseau distinct**. `192.168.1.1` derrière l'agent A et `192.168.1.1` derrière l'agent B sont deux équipements différents : distincts dans la liste des hôtes
découverts, dans l'inventaire, dans la console et dans les scripts. L'adresse est alors accompagnée du réseau dont elle provient.

Le portail ne les considère comme un seul équipement que si l'adresse MAC ou le numéro de série concordent.

Si un agent se trouve dans le même réseau que le portail ou qu'un autre agent, indiquez-le dans la colonne **Réseau** du tableau : « le même que celui du portail » ou « le même que celui de l'agent X ».
Sans cela, les hôtes dont l'adresse MAC n'est pas visible figureront deux fois dans la liste. Après la modification, le portail fusionne les entrées ayant les mêmes adresses ;
si elles appartiennent à des éléments d'inventaire différents, elles restent séparées.

Le scan approfondi est exécuté par le portail, il ne fonctionne donc pas pour les hôtes du réseau d'un agent. La liste des réseaux et des VLAN est commune : la classe `192.168.1.0/24` utilisée
à deux endroits y constitue une seule entrée.

## Journaux des équipements

L'agent reçoit syslog sur le port 514 (UDP et TCP) et le transmet par le tunnel au portail, qui l'envoie à rsyslog. Le port se choisit au téléchargement du paquet ; 0 désactive la réception. Pour le changer ensuite : `SYSMON_SYSLOG_PORT` dans le `.env` de l'agent et, dans Docker Desktop, aussi dans `docker-compose.desktop.yml`.

Les commandes prêtes sont dans l'onglet **Sécurité** de l'équipement. Sous Linux, l'agent indique lui-même son adresse au portail. Dans Docker Desktop, il ne connaît pas l'adresse de l'ordinateur ; saisissez-la dans `Paramètres → SIEM`.

- Le port 514 peut être occupé par le rsyslog de cet ordinateur. L'agent le signale dans le tableau (colonne **Journaux**) et réessaie chaque minute.
- Le port doit être ouvert dans le pare-feu de l'ordinateur de l'agent, mais uniquement pour le réseau des équipements. Quiconque peut y envoyer des données peut introduire de faux journaux.
- Sans tunnel, les journaux attendent sur le disque de l'agent : jusqu'à 500 000 entrées, puis les plus anciennes disparaissent.
- Un agent issu d'un paquet antérieur à la version 2.1 reçoit les journaux sous Linux après la simple mise à jour des scripts. Dans Docker Desktop, il faut télécharger un nouveau paquet.

## Lorsque le tunnel est coupé

L'agent continue de scanner avec la dernière liste d'équipements, et les résultats attendent sur son disque (jusqu'à 200 000 ; au-delà, les plus anciens disparaissent). Lorsque le tunnel est rétabli,
ils sont transmis au portail avec l'heure à laquelle ils ont été collectés, les graphiques n'ont donc pas de trou. La colonne **En file** indique combien de résultats attendaient lors du dernier contact.

## Sécurité

- Connexion **uniquement par clés**, sans mots de passe. Chaque paquet a ses propres clés, et chaque partie connaît d'avance la clé de l'autre - personne ne peut s'interposer.
- Télécharger à nouveau un paquet remplace les clés : l'ancien cesse de fonctionner.
- La clé de l'agent n'ouvre dans le portail qu'un tunnel vers trois adresses de l'API : les résultats, les demandes et les identifiants d'accès de **cet** agent. Elle ne donne ni shell ni accès au portail lui-même.
- Sur l'agent, le portail peut seulement : envoyer des scripts, demander l'état et ouvrir une connexion vers un équipement des réseaux autorisés.
- L'agent conserve les mots de passe des équipements à scanner chiffrés en mémoire, pas sur le disque. Un mot de passe saisi dans une console SSH traverse l'agent sous forme chiffrée.
  En revanche, le portail ne vérifie pas si la clé SSH de l'équipement lui-même a changé. **Telnet n'est pas chiffré** - de l'agent à l'équipement, le mot de passe circule en clair.
- **Isoler** ferme immédiatement le tunnel, ainsi que les consoles ouvertes. **Supprimer** efface en plus les clés et les identifiants d'accès (les hôtes découverts sont conservés).
- Les connexions de console figurent dans les **Journaux** (qui, quand, où, via quel agent) et dans le journal de l'agent lui-même.

Quiconque prend le contrôle du portail accède aussi aux réseaux situés derrière les agents. Limitez ce risque avec le champ des réseaux autorisés et un pare-feu entre l'agent et le reste du réseau.

## Paramètres de l'agent (`.env` dans le répertoire de l'agent, puis `./start.sh`)

| Variable | Signification |
|---|---|
| `SYSMON_ALLOW_NETS` | réseaux pour la console, p. ex. `192.168.1.0/24,10.0.0.0/8` ; vide = tous |
| `SCAN_INTERVAL_SECONDS` | intervalle entre les scans, en secondes, avant le premier contact avec le portail (ensuite la valeur du portail s'applique) |
| `SYSMON_SCAN_WORKERS` | nombre d'équipements scannés simultanément avant le premier contact avec le portail (10 ; ensuite Paramètres ou Relais → Réseaux) |
| `SYSMON_HEALTH_INTERVAL` | toutes les combien de secondes faire la vérification rapide (ping et port) avant le premier contact avec le portail (300, 0 = désactivée ; ensuite Paramètres ou Relay → Réseaux) |
| `SYSMON_PORTAL_HOST`, `SYSMON_PORTAL_PORT` | adresse et port du tunnel du portail (mode client) |
| `SYSMON_SSH_PORT` | port de l'agent (mode serveur) ; avec Docker Desktop, modifiez-le aussi dans `docker-compose.desktop.yml` |

`.env` et le répertoire `config` contiennent des clés - ne les partagez pas. `data` contient la file des résultats.

## Identifiants d'accès

Vous saisissez l'identifiant et le mot de passe des équipements dans **Hôtes découverts par les agents**. Un agent ne reçoit que ses propres entrées.

Un équipement dont vous savez qu’il se trouve derrière l’agent peut aussi être ajouté directement dans `Paramètres → Agents → Ajouter un équipement` : dans **Scanné par**, choisissez **Agent relais : nom**. L’adresse doit être une IP et le type l’un de ceux pris en charge par l’agent (ESXi, Proxmox, Linux, Windows, Cisco, MikroTik, FortiGate ; SSH ou API). Le mot de passe va dans les identifiants de l’agent, et le résultat du scan dans la même entrée de la liste. Supprimer l’entrée supprime aussi les données de l’agent.

## Résolution des problèmes

La colonne **Tunnel** indique la raison d'une absence de connexion :

- **l'agent n'est pas connecté** (client) - vérifiez que le conteneur fonctionne et que le port du tunnel du portail est visible depuis son réseau.
- **rien n'est à l'écoute / aucune réponse** (serveur) - vérifiez l'adresse, le port, le pare-feu et que le conteneur fonctionne.
- **quelqu'un d'autre que cet agent répond** - une autre machine ou un paquet plus ancien se trouve à cette adresse. Démarrez le dernier paquet téléchargé.
- **l'agent a refusé la clé du portail** - le portail a de nouvelles clés (p. ex. restauré sans copie du répertoire `tunnel`). Téléchargez à nouveau le paquet.
- **le conteneur du tunnel ne fonctionne pas** - sur le portail, exécutez `./run.sh` et consultez `docker logs sysmon_tunnel`.
