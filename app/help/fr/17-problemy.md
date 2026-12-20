# Résolution des problèmes
<!-- grupa: Administration | opis: Les situations les plus fréquentes – un scan ne fonctionne pas, un agent ou une sonde est rejeté, des données manquent. -->

## Un scan se termine par une erreur

Commencez par le bouton **Journal du dernier scan** à côté de l'équipement dans « Agents de scan » – il contient la réponse complète de l'équipement et une conclusion.

| Symptôme | Que vérifier |
|---|---|
| « Pas de connexion… Connection timed out » | le serveur n'atteint pas l'adresse : réseau, VPN, pare-feu. Si l'équipement est dans un réseau isolé – utilisez une [sonde](help:sondy) |
| « Connection refused » | mauvais port, ou service SSH / API désactivé sur l'équipement |
| « L'équipement a refusé la connexion par mot de passe » | identifiant et mot de passe ; si le compte peut se connecter par mot de passe en SSH ; le journal décrit le mot de passe enregistré (longueur, espaces à la fin) sans son contenu |
| MikroTik refuse la connexion malgré un mot de passe correct | un compte avec une clé SSH importée désactive le mot de passe (`/ip ssh password-authentication`) ; restriction d'adresses sur le compte ; droit `ssh` absent dans le groupe |
| « aucun algorithme commun » | équipement très ancien ou très récent – le résultat de l'échange avec le serveur SSH est dans le journal |
| le scan a réussi, mais certaines données sont vides | le compte n'a pas le droit de lire cette partie (p. ex. sauvegarde de la configuration, processus des ports sans root) – le journal le signale |

## Les scans ne se lancent pas automatiquement

- L'en-tête de la liste « Équipements scannés à distance » montre l'état du scan automatique. S'il « ne fonctionne pas » – vérifiez le conteneur `sysmon_scheduler` (`docker logs sysmon_scheduler`).
- L'équipement doit être activé dans la liste. Un équipement détaché après la suppression d'un élément ou d'une sonde est désactivé – le message dans la colonne « Statut » indique pourquoi.
- « scan en cours… » pendant longtemps pour un équipement d'une sonde : la sonde n'a pas envoyé le résultat ; après 20 minutes, la demande retourne dans la file.

## Un agent est rejeté

| Réponse | Solution |
|---|---|
| 401 `unauthorized` | créez un jeton avec la portée `ingest` dans « Paramètres → API → Jetons et journal » et saisissez-le dans `SYS_MON_TOKEN` |
| 403 `forbidden` | le jeton n'a pas la portée `ingest` |
| 403 `agent_blocked` | l'agent a été supprimé dans le portail – « Débloquer » dans la liste des agents bloqués |
| aucune réponse | l'hôte n'atteint pas le portail ; le rapport reste dans un fichier et peut être importé manuellement |
| Windows : erreur de certificat (confiance SSL/TLS) | le portail a un certificat autosigné – ajoutez `-SkipCertificateCheck` ou installez le certificat sur l'hôte |
| Windows : « l'exécution de scripts est désactivée » | lancez-le avec `powershell -ExecutionPolicy Bypass -File …` |

## Une sonde affiche « pas de connexion »

- Consultez le journal de la sonde (`docker logs sysmon_probe`) : la première ligne d'erreur indique si le portail est indisponible ou s'il a rejeté le jeton.
- Après « Nouveau jeton » dans le portail, l'ancien cesse de fonctionner – saisissez le nouveau sur la machine de la sonde et redémarrez la sonde.
- Certificat autosigné du portail : définissez `SYSMON_INSECURE_TLS=1` sur la sonde.

## Des versions ou des logiciels manquent

- Les colonnes « Firmware » et « Version matérielle » ne sont remplies que par un scan réussi de l'équipement.
- Une VM dont le nom du système est en gris n'est connue que par l'hyperviseur – ajoutez-la aux scans (SSH) ou lancez-y l'agent.
- Un programme n'est pas dans la liste des logiciels ? Consultez « Rechercher dans les paquets » – tous les paquets y figurent, même ceux qui ne sont pas reconnus comme programme.

## Colonne CVE

- « en attente de la base » ne disparaît pas : vérifiez l'état du téléchargement dans `Versions et logiciels → Vulnérabilités (CVE)` – le tableau des bases affiche une erreur si NVD était indisponible. Le téléchargement est effectué par le planificateur de scans (conteneur `sysmon_scheduler`), qui doit avoir accès à Internet.
- « non vérifié » : survolez le badge – l'info-bulle indique ce qui manque (version, prise en charge du produit).
- Une vulnérabilité semble obsolète ou ne concerne pas l'équipement : marquez-la dans la fenêtre des détails, si besoin « pour tous les équipements » ([Vulnérabilités (CVE)](help:podatnosci#rozpatrzenie-podatnosci)).

## L'API renvoie une erreur

- 401 – en-tête `Authorization: Bearer …` absent, ou jeton révoqué ou expiré.
- 403 – le jeton n'a pas la portée exigée par l'opération (la portée est indiquée à côté de chaque opération dans la documentation).
- 422 – champs non valides ; la réponse liste chacun d'eux dans `fields` avec une description.
- Chaque requête, même rejetée, figure dans le journal sur la page des jetons.

## Éléments en double

- Deux entrées du même hôte après un scan et un import : associez l'hôte découvert à l'élément existant ([Hôtes découverts](help:otoczenie)) ou supprimez l'entrée superflue.
- La synchronisation par l'API crée des doublons d'équipements connus par les scans : utilisez `match` lors de la première écriture ([API](help:api)).
