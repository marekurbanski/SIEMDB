# Sondes : les réseaux que le portail ne peut pas atteindre
<!-- grupa: Scan | opis: Une machine dans un réseau isolé qui y scanne les équipements et envoie les résultats au portail. -->

Une sonde répond à la situation suivante : des équipements se trouvent dans un réseau que le serveur SIEMDB ne peut pas atteindre, mais une machine y voit à la fois ce réseau et le portail. La sonde utilise **le même moteur de scan** que le portail et renvoie les résultats par l'API. Elle n'établit que des connexions sortantes (HTTPS vers le portail) – le portail n'a pas besoin de voir ce réseau.

## Fonctionnement

1. Toutes les 30 secondes, la sonde demande au portail s'il y a des demandes.
2. Elle reçoit les équipements dont le tour est venu : demandés avec le bouton « Mettre à jour » ou par le scan périodique (toutes les 15 minutes).
3. Elle se connecte à l'équipement (SSH ou API), collecte les données et les envoie au portail.
4. Le portail les enregistre comme les résultats de ses propres scans : inventaire, versions, journal, historique de disponibilité.

Tous les types d'équipements sont pris en charge, ainsi que le [scan du voisinage](help:otoczenie) : le portail désigne les hôtes vus par l'équipement, et la sonde les pingue depuis l'équipement et vérifie les ports depuis son propre réseau.

## Démarrer une sonde

1. `Paramètres → Agents → Agents de scan → Sondes` : saisissez un nom et choisissez **Ajouter la sonde et afficher le jeton**. Le jeton n'est affiché qu'une seule fois.
2. Sur la machine de la sonde (Linux avec Docker), copiez le répertoire du projet et indiquez dans le fichier `docker-compose.probe.yml` l'adresse du portail (`SYSMON_URL`) et le jeton (`SYSMON_PROBE_TOKEN`).
3. Exécutez :

```
docker compose -f docker-compose.probe.yml up -d --build
```

4. Dans la liste des sondes, l'état passe à « connectée ».
5. Pour les équipements de ce réseau, choisissez **Scanné par : Sonde …** dans le formulaire.

Sans Docker, il suffit d'avoir PHP avec l'extension curl, `ssh` et `sshpass` :

```
SYSMON_URL="https://portal-address" SYSMON_PROBE_TOKEN="smk_..." php app/cli/probe.php
```

L'option `--once` effectue un seul passage puis quitte (p. ex. depuis cron). Journal de la sonde : `docker logs -f sysmon_probe`.

## Mots de passe des équipements

| Variante | Fonctionnement | Quand |
|---|---|---|
| Mot de passe dans le portail (par défaut) | chiffré dans la base, envoyé à la sonde avec chaque demande | pratique : un seul endroit à gérer |
| Mot de passe conservé uniquement sur la sonde | le portail ne l'enregistre pas ; la sonde le prend dans son propre fichier | lorsque les mots de passe ne doivent pas sortir de ce réseau |

Pour la seconde variante, cochez « Mot de passe conservé uniquement sur la sonde » pour l'équipement, et sur la sonde, créez le fichier désigné par la variable `SYSMON_PROBE_SECRETS` :

```
{
  "LAB-CCR": {"username": "scanner", "password": "..."},
  "10.1.0.5": {"password": "..."}
}
```

La clé est le nom de l'équipement ou son adresse. L'entrée du fichier est prioritaire même si le portail connaît le mot de passe.

## État et gestion

- La liste des sondes affiche l'état (« connectée » / « pas de connexion depuis… »), la machine, la version, la dernière connexion et le nombre d'équipements.
- **Nouveau jeton** invalide le précédent – utilisez-le après le déplacement d'une sonde ou en cas de soupçon de fuite, puis saisissez le nouveau jeton sur la machine de la sonde.
- **Supprimer une sonde** révoque le jeton et désactive ses équipements ; attribuez-leur une autre sonde ou le scan depuis le portail.

> Le jeton d'une sonde permet de récupérer les identifiants de connexion aux équipements de cette sonde, c'est pourquoi seul un administrateur gère les sondes. Une sonde n'a accès ni aux équipements des autres sondes ni au reste de l'inventaire.

## Limites

- Les actions d'alimentation (redémarrage, arrêt) sont exécutées par le portail – elles ne fonctionneront pas pour les équipements joignables uniquement par une sonde.
- Si une sonde n'envoie pas de résultat dans les 20 minutes, l'équipement retourne dans la file d'attente.

## Agent relais

Si vous avez aussi besoin d'une console SSH/Telnet vers les équipements de ce réseau, ou si le portail doit établir lui-même la connexion, utilisez un **Agent relais** (menu **Paramètres → Agents → Agent relais**).
Dans « Agents de scan », il apparaît comme la sonde « Agent … », et ses équipements lui sont attribués.
