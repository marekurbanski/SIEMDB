# Agent sur un hôte (Linux, ESXi, Proxmox, Windows)
<!-- grupa: Scan | opis: Script exécuté sur l'hôte lui-même qui envoie les données au portail – lorsque le portail ne peut pas se connecter à l'hôte. -->

L'agent est un script exécuté sur un hôte : `sysmon-agent.sh` pour Linux, ESXi et Proxmox, `sysmon-agent.ps1` pour Windows. Il collecte les mêmes données qu'un scan par SSH, mais dans l'autre sens : **l'hôte envoie lui-même** un rapport au portail. Il est utile lorsque le portail n'a pas d'accès SSH à l'hôte, mais que l'hôte voit le portail.

> Si le portail peut se connecter à l'hôte par SSH, il est plus simple de l'ajouter dans [Scan des équipements](help:skanowanie) – l'agent est alors envoyé et exécuté automatiquement, sans installation.

## Lancement (Linux, ESXi, Proxmox)

1. Créez un jeton avec la portée `ingest` dans `Paramètres → API → Jetons et journal` (il n'est affiché qu'une seule fois).
2. Copiez le script sur l'hôte – vous pouvez le télécharger depuis `…/agent.php?download`.
3. Exécutez :

```
SYS_MON_URL="https://portal-address/agent.php" SYS_MON_TOKEN="smk_..." sh sysmon-agent.sh
```

Lancé manuellement, l'agent demande si l'hôte est un hyperviseur et s'il doit s'ajouter à cron. Dans cron, il ne pose aucune question. Lancé par cron, l'agent demande d'abord au portail si c'est son tour (Paramètres → Analyse des équipements → Agents sur les hôtes, et pour un hôte la colonne « Rapport toutes les » dans Rapports des hôtes) et saute l'exécution s'il est trop tôt. Sur un hôte, une seule exécution à la fois au maximum. Pour forcer : `SYS_MON_FORCE=1`.

## Variables

| Variable | Signification |
|---|---|
| `SYS_MON_URL` | adresse de `agent.php` sur le portail |
| `SYS_MON_TOKEN` | jeton API avec la portée `ingest` |
| `SYS_MON_HOST_ROLE` | `hypervisor` impose le rôle d'hyperviseur (le rapport crée un serveur et un hyperviseur au lieu d'une VM) |
| `SYS_MON_HYPERVISOR_TYPE` | `proxmox`, `esxi`, `kvm`, `hyper-v` |
| `SYS_MON_NONINTERACTIVE=1` | aucune question (cron) |
| `SYS_MON_CRON_SCHEDULE` | planification de l'entrée cron (deux fois par jour par défaut) |
| `SYS_MON_OUT_FILE` | où enregistrer le rapport XML |
| `SYS_MON_AGENT_ID` | votre propre identifiant permanent de l'hôte |

Exemple pour cron sur Proxmox :

```
SYS_MON_URL="https://portal-address/agent.php" SYS_MON_TOKEN="smk_..." SYS_MON_HOST_ROLE="hypervisor" SYS_MON_HYPERVISOR_TYPE="proxmox" SYS_MON_NONINTERACTIVE=1 sh sysmon-agent.sh
```

## Ce qu'il collecte

Le système et son numéro de version complet, le noyau, le CPU, la RAM, les disques, les interfaces et VLAN, les voisins (ARP), les ports ouverts avec leurs processus, les services en cours d'exécution, la **liste complète des paquets**, les versions indiquées par les programmes eux-mêmes (Apache, PHP, nginx, MySQL/MariaDB, PostgreSQL, Docker…), les comptes locaux (sans mots de passe), le BIOS et la carte mère. Sur ESXi, en plus, les machines virtuelles, les datastores et le réseau virtuel.

La liste des paquets est transformée en [liste des logiciels avec leurs versions](help:wersje). Sous Debian et Ubuntu, l'agent indique aussi le paquet source de chaque paquet et le nom de code de la version, et sous RHEL, CentOS, AlmaLinux et Rocky Linux – l'epoch de la version, le paquet source et le module (AppStream). Les [correctifs de sécurité manquants](help:podatnosci) sont calculés à partir de ces données. Un agent téléchargé avant le 2 décembre 2026 n'envoie pas ces données – téléchargez-le à nouveau.

## Ports et processus

Pour chaque port en écoute, l'agent indique le **processus** : nom, utilisateur, unité systemd, chemin du programme et commande. Un agent exécuté en root (ou un scan SSH avec sudo) voit tout. Sans root, le système ne montre pas les processus des autres utilisateurs – l'agent prend alors l'unité systemd du socket (p. ex. `mongod.service`), son processus et le programme de la définition du service, et convertit le propriétaire du socket d'un numéro (`uid:104`) en nom de compte. C'est visible dans l'onglet « Ports et services » de l'élément. L'agent Windows indique le processus, le chemin du programme et le service Windows.

## Liste des paquets et changements

L'agent calcule une **somme de contrôle** (SHA-256) de la liste des paquets. Il n'envoie la liste complète que lorsque la somme a changé ou une fois par jour ; les autres rapports ne contiennent que la somme marquée « inchangé ». Si le portail ne connaît pas cette somme (p. ex. après une restauration de la base), il répond de sorte que le rapport suivant envoie toute la liste. Un scan SSH envoie toujours la liste complète.

Le portail compare la liste avec la précédente. Les paquets ajoutés, supprimés et les versions modifiées figurent dans l'onglet « Versions et logiciels » (carte « Paquets installés – changements »), et chaque changement peut signaler un [incident](help:siem) – par défaut avec le niveau « faible ». La première liste est l'état initial et ne signale rien.

## Agent Windows

Vous pouvez télécharger le script PowerShell depuis `Paramètres → Agents → Agents de scan → Agent Windows` ou depuis `…/agent.php?download=windows`. Il fonctionne avec Windows PowerShell 5.1 et versions ultérieures.

Exécution ponctuelle :

```
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://portal-address/agent.php" -Token "smk_..."
```

Installation avec une tâche dans le Planificateur de tâches – dans PowerShell lancé **en tant qu'administrateur** :

```
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://portal-address/agent.php" -Token "smk_..." -Install
```

| Paramètre | Signification |
|---|---|
| `-Url`, `-Token` | adresse de `agent.php` et jeton avec la portée `ingest` (ou les variables `SYS_MON_URL`, `SYS_MON_TOKEN`) |
| `-Install` | copie l'agent dans `%ProgramData%\SysMon`, enregistre l'adresse et le jeton dans un fichier accessible uniquement à SYSTEM et aux administrateurs, crée la tâche « SysMon Agent » exécutée en tant que SYSTEM |
| `-IntervalHours` | intervalle d'exécution de la tâche, en heures (12 par défaut) |
| `-Uninstall` | supprime la tâche et la configuration enregistrée |
| `-NoUpload` | enregistre seulement le rapport dans un fichier |
| `-OutFile` | où enregistrer le rapport (par défaut `%ProgramData%\SysMon\sysmon-agent.json`) |
| `-SkipCertificateCheck` | ne vérifie pas le certificat du portail – uniquement pour les certificats auto-signés |

L'agent Windows collecte : le système avec son numéro de build, le CPU, la RAM, les disques, les interfaces et VLAN, les routes, les voisins, les ports en écoute avec leurs processus, les services en cours d'exécution, les programmes installés avec leurs versions, les comptes locaux, le BIOS et la carte mère, et sur un hôte Hyper-V également les machines virtuelles et les switchs.

> Par défaut, l'agent Windows **vérifie le certificat** du portail (l'agent Linux ne le fait pas). Un portail avec un certificat auto-signé nécessite `-SkipCertificateCheck`.

## Un hôte sans accès au portail

L'agent enregistre toujours le rapport dans un fichier : `/var/tmp/sysmon-agent/sysmon-agent.xml` sous Linux, `%ProgramData%\SysMon\sysmon-agent.json` sous Windows. Vous pouvez transférer ce fichier, puis l'envoyer ou le coller dans `Paramètres → Agents → Agents de scan → Import d'un fichier d'agent`.

## Reconnaissance de l'hôte et blocage

- Chaque agent a un **identifiant permanent** (UUID du système sur ESXi, `machine-id` avec adresse MAC sous Linux, UUID de l'ordinateur sous Windows). Le portail s'en sert pour reconnaître l'hôte : le rapport suivant remplace donc le précédent au lieu de créer un doublon – même si plusieurs hôtes utilisent le même jeton.
- La liste « Agents (rapports…) » comporte un bouton **Supprimer**. Un agent supprimé est **bloqué** : ses rapports suivants sont rejetés, et le script affiche sur l'hôte la marche à suivre. Il en va de même après la suppression de l'élément auquel appartenait le rapport.
- Le blocage est levé par « Débloquer » dans la liste des agents bloqués, par « Mettre à jour » lancé manuellement à côté de l'équipement, ou en ajoutant à nouveau l'équipement.

## Réponses du portail

| Réponse | Signification |
|---|---|
| `ok: true` | rapport accepté |
| 401 `unauthorized` | jeton absent, invalide, révoqué ou expiré |
| 403 `forbidden` | le jeton n'a pas la portée `ingest` |
| 403 `agent_blocked` | l'agent a été supprimé dans le portail |
