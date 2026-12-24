# Conteneurs (Docker)
<!-- grupa: Données et vues | opis: Conteneurs Docker sur les hôtes – comment le portail les connaît, rattachement à l'hôte, ports, évaluation de sécurité, historique et journaux vers le SIEM. -->

Un conteneur n'est pas un équipement distinct : il fonctionne sur un hôte (machine virtuelle, serveur, routeur prenant en charge les conteneurs) et utilise son noyau, son réseau et ses disques. C'est pourquoi dans SIEMDB chaque conteneur est **rattaché à un hôte**, et la liste `Virtualisation → Conteneurs` les rassemble depuis tous les hôtes.

## Comment le portail connaît les conteneurs

| Source | Ce qu'elle apporte |
|---|---|
| l'agent `sysmon-agent.sh` sur un hôte avec Docker | la liste complète : nom, image, état, santé, nombre de redémarrages, projet compose, réseaux avec adresses IP et MAC, ports publiés, montages, CPU et RAM |
| analyse SSH de l'hôte (compte root ou sudo) | la même chose – l'analyse exécute sur l'hôte le même code que l'agent |
| hôtes découverts | un conteneur avec sa propre adresse réseau (macvlan, ipvlan) apparaît dans `Réseau → Hôtes découverts` comme un hôte ordinaire |

Fonctionne avec Docker et avec Podman compatible avec la commande `docker`. Un conteneur que le rapport de l'hôte ne mentionne plus est supprimé du portail avec les entrées d'hôtes découverts de ses adresses ; l'historique de l'hôte (onglet « Conteneurs ») garde l'événement « supprimé ». Un conteneur recréé sous le même nom (`docker compose up`, nouvelle image) reçoit un nouvel ID et généralement une nouvelle MAC – le portail le reconnaît à son nom et met à jour l'entrée existante : l'application, les logs vers le SIEM et les liens restent, et l'hôte découvert avec la même IP reçoit la nouvelle MAC. Les entrées d'hôtes découverts des réseaux Docker internes de cet hôte qu'aucun conteneur n'utilise plus sont supprimées (seulement avec une MAC administrée localement, sans la passerelle `.1` et sans éléments de l'inventaire). Un rapport vide ne supprime rien.

Dans la liste des hôtes découverts, un conteneur rattaché manuellement ou par MAC s'appelle « Docker: nom du conteneur » (le nom DNS, s'il existe, reste en dessous) et affiche les projets et tags de l'hôte sur lequel il tourne, avec la mention « de l'hôte ». Ces attributions sont seulement affichées et agissent dans le filtre de périmètre – le formulaire d'attribution de la fiche de l'hôte découvert ne change que les siennes.

## L'onglet « Conteneurs » d'un hôte

Sur la fiche de l'hôte, l'onglet **Conteneurs** affiche les conteneurs regroupés par projet compose :

- état et santé (`healthcheck`), heure de démarrage, nombre de redémarrages et politique de redémarrage,
- **ports de l'hôte** – uniquement ceux publiés sur l'hôte ; les ports visibles seulement dans le réseau Docker sont comptés à part,
- réseaux avec adresses IP et MAC, utilisation du CPU et de la mémoire au moment du rapport,
- **Application** – choisissez l'application de l'inventaire que fournit ce conteneur ; le bouton **lier** propose une application d'après le nom de l'image ou le service reconnu,
- **Journaux vers le SIEM** – voir plus bas.

Sous le tableau figure l'historique des changements : nouveau conteneur, retour, changement d'image, changement d'état, redémarrages, suppression.

Dans le tableau des ports ouverts de l'hôte, un port publié par un conteneur porte un badge avec le nom du conteneur et l'image : on voit tout de suite quel conteneur l'ouvre.

## Évaluation de sécurité

Le portail évalue lui-même chaque conteneur :

| Quoi | Évaluation |
|---|---|
| port d'un service sensible (base de données, Redis, Elasticsearch/OpenSearch, Docker API, panneau d'administration) publié sur toutes les adresses de l'hôte (`0.0.0.0`) | avertissement – si seuls d'autres conteneurs l'utilisent, publiez-le sur `127.0.0.1` ou pas du tout |
| conteneur privilégié (`--privileged`) | danger |
| socket Docker monté (`/var/run/docker.sock`) | danger – c'est en pratique root sur l'hôte |
| réseau de l'hôte (`network_mode: host`) | information – les ports du conteneur sont ceux de l'hôte |
| tué par manque de mémoire (OOM) | avertissement |

Quand un conteneur qui fonctionnait s'arrête avec un code différent de 0, ou redémarre au moins 3 fois entre deux rapports, le portail crée un **incident** dans `Sécurité → Incidents`.

## Conteneur avec sa propre adresse réseau

Un conteneur dans un réseau macvlan a sa propre adresse IP et MAC : l'analyse de l'environnement le trouve donc comme n'importe quel autre hôte. Le portail le reconnaît ainsi :

- **une MAC commençant par `02:42`** est attribuée par les anciennes versions de Docker (les récentes choisissent une adresse aléatoire administrée localement) – dans la liste des hôtes découverts, une telle entrée porte la mention « probablement un conteneur »,
- **une MAC administrée localement** (deuxième bit du premier octet) est utilisée par les conteneurs et les machines virtuelles, mais aussi par les téléphones à MAC aléatoire – ce n'est qu'un indice,
- quand l'agent de l'hôte signale un conteneur avec **la même MAC**, l'hôte découvert lui est rattaché automatiquement,
- quand la MAC ne correspond pas, mais qu'un conteneur d'un hôte avec agent a maintenant **la même adresse IP** (conteneur recréé – Docker lui attribue alors une nouvelle MAC), ou que l'adresse se trouve dans un **réseau Docker** d'un seul hôte (sous-réseau sans routeurs ni serveurs de l'inventaire), la liste affiche « probablement un conteneur sur » avec le nom de l'hôte et la fiche de l'hôte découvert le propose dans le champ d'attribution,
- quand un commutateur voit cette MAC sur le même port qu'un seul hôte connu, la fiche de l'hôte découvert propose cet hôte (« Fonctionne probablement sur »).

Sans agent, vous l'attribuez manuellement : sur la fiche de l'hôte découvert, dans la section **Conteneur**, choisissez l'hôte dans le champ « Attribuer comme conteneur sur l'hôte », saisissez le nom du conteneur et enregistrez. Vous pouvez aussi l'y déplacer vers un autre hôte ou le détacher. Nécessite le droit de gérer l'inventaire.

## Journaux des conteneurs vers le SIEM

Cochez **Journaux vers le SIEM** pour les conteneurs choisis et enregistrez. Les journaux sont collectés par :

- le mode sécurité de l'agent (`sysmon-agent.sh --security-install`) – toutes les 5 minutes,
- ou une analyse SSH en root.

Le premier envoi commence à l'instant présent, les suivants ne prennent que les nouvelles lignes (au plus 3000 lignes par passage). Dans le SIEM, ils ont l'outil `docker` et le champ `container` avec le nom du conteneur. Sans SIEM configuré (`Paramètres → SIEM`), ils n'ont nulle part où aller.

## Ce qui n'existe pas encore

- les journaux des conteneurs ne sont pas collectés par l'agent relais ni par la sonde – uniquement par l'agent sur l'hôte ou une analyse SSH depuis le portail,
- les images ne sont pas vérifiées pour les vulnérabilités (CVE),
- Kubernetes et les autres orchestrateurs ne sont pas traités à part – on ne voit que les conteneurs de chaque hôte.
