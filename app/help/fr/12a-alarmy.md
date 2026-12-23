# Surveillance et notifications
<!-- grupa: Données et vues | opis: La cloche à côté d'une valeur, la référence, les e-mails, SMS et appels HTTP, et les heures d'envoi. -->

## La cloche à côté d'une valeur

Sur la fiche d'un serveur, d'un hyperviseur, d'une machine ou d'un équipement réseau, les valeurs importantes ont une cloche. Un clic ouvre une petite fenêtre :

- **Conditions** – supérieure à, inférieure à, différente de. Vous pouvez en cocher plusieurs ; une seule suffit à déclencher l'alarme. Les textes (p. ex. version, numéro de série) n'ont que « différente de ».
- **Référence** – un champ de condition vide signifie une comparaison avec la valeur de référence.
- **Notifications** – lesquelles envoyer. Sans aucune, l'alarme n'est visible que dans le portail.
- **Alarme seulement après des relevés consécutifs** – p. ex. 3, pour qu'un pic bref ne réveille personne la nuit.

Toute personne pouvant modifier l'élément peut changer ces réglages.

## La référence (étoile)

L'onglet **Surveillance** de la fiche montre toutes les valeurs qui peuvent être surveillées : état, utilisation, capteurs, composants, interfaces, partitions, ports, versions et vulnérabilités. L'étoile enregistre la valeur actuelle comme référence. Chaque scan suivant lui est comparé et une différence déclenche l'alarme.

Exemple : une étoile à côté de « Liste des ports ouverts » signale chaque port ouvert ou fermé depuis.

Après un changement prévu, cliquez de nouveau sur l'étoile – la nouvelle valeur devient la référence.

## Alarmes

La page `Alarmes` rassemble toutes les valeurs surveillées et l'historique. Le nombre d'alarmes actives figure aussi à côté de la cloche dans la barre du haut. Les valeurs sont vérifiées chaque minute, mais elles ne changent qu'après un nouveau scan.

## Notifications

`Paramètres → Notifications → Notifications` : à qui, comment et quoi envoyer.

| Mode d'envoi | Quoi indiquer |
|---|---|
| E-mail | destinataires, objet, texte |
| SMS | destinataires avec numéro de téléphone, texte |
| HTTP POST | URL, en-têtes, paramètres ou JSON personnalisé |
| HTTP GET | URL, en-têtes, paramètres |

Dans l'objet, le texte et les paramètres, vous pouvez utiliser des champs comme `[element]`, `[param]`, `[value]`, `[condition]`, `[state]`, `[link]`. La liste complète se trouve sous le formulaire.

Le bouton « Envoyer un test » envoie la version enregistrée avec des données d'exemple. Un envoi échoué est répété : trois essais au total.

## Plannings

Un planning indique **quand l'envoi est permis**. Ce sont des lignes au format cron : `minute heure jour mois jour-de-semaine`.

| Ligne | Signification |
|---|---|
| `* 8-15 * * 1-5` | de 8h00 à 15h59 les jours ouvrés |
| `* * * * 6,0` | tout le samedi et le dimanche |
| `0 * * * *` | seulement à l'heure pile |

Les lignes peuvent être composées à partir des jours et heures : **Toute la journée** est coché par défaut, et le décocher active les heures de–à. Le modèle cron obtenu s'affiche en dessous, et le bouton « Ajouter » l'ajoute à la liste ; les 7 prochains jours s'affichent à côté. Une alarme en dehors de ces heures n'est pas perdue : la notification part dès que le planning le permet, si l'alarme est toujours active.

## E-mail et SMS

`Paramètres → Notifications → E-mail et SMS` (administrateur uniquement) :

- **SMTP** – serveur, port, chiffrement, identifiant, mot de passe et adresse de l'expéditeur.
- **SMSAPI** – un jeton du panneau smsapi.pl et le nom de l'expéditeur. « seulement vérifier » teste la connexion sans envoi et sans frais.
- **Adresse du portail** – elle sert à construire les liens des messages.

Le mot de passe et le jeton sont chiffrés dans la base et ne reviennent jamais au navigateur. La même configuration sert aux [codes de connexion et à la réinitialisation du mot de passe](help:konto).
