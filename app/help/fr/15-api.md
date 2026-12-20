# API et jetons
<!-- grupa: Administration | opis: Accès pour d'autres systèmes, agents et sondes – jetons, portées et synchronisation dans les deux sens. -->

L'API permet à d'autres systèmes de lire et d'écrire l'inventaire, d'interroger les versions des logiciels et d'envoyer des résultats de scan. La liste complète des opérations, avec des exemples en curl, PHP, Python, JavaScript et PowerShell, se trouve dans la [Documentation de l'API](index.php?page=apidocs) – vous pouvez aussi y tester chaque requête.

## Jetons

`Paramètres → API → Jetons et journal` (administrateur uniquement) :

- Chaque client – équipe, système, agent – reçoit **son propre jeton** avec des portées :

| Portée | Permet |
|---|---|
| `read` | lire l'inventaire, les versions et les logiciels |
| `write` | ajouter et modifier des éléments |
| `ingest` | envoyer des résultats de scan (agent) |
| `probe` | le travail d'une sonde – le jeton est créé en même temps que la sonde dans « Agents de scan » |

- Un jeton n'est affiché **qu'une seule fois**, juste après sa création. Seule son empreinte reste dans la base, un jeton perdu ne peut donc pas être relu – révoquez-le et créez-en un nouveau.
- Un jeton peut être **révoqué** et recevoir une **date d'expiration**.
- La liste affiche la dernière utilisation et un compteur, et le **journal** – chaque requête, y compris les requêtes rejetées.

> N'accordez que les portées nécessaires. Un jeton voit tout l'inventaire (sans mots de passe, clés ni comptes) – il n'est pas soumis aux limitations des utilisateurs.

## Première requête

```
curl -H "Authorization: Bearer $TOKEN" https://portal-address/api.php/v1/ping
```

La réponse contient le nom du jeton et ses portées. Le jeton se donne toujours dans l'en-tête, jamais dans l'adresse.

## Synchronisation avec un autre système

- **`external_id`** – l'identifiant de l'élément dans l'autre système. L'écriture suivante avec le même `external_id` met à jour le même élément. Il est enregistré avec la source du jeton, deux équipes peuvent donc utiliser les mêmes numéros.
- **`match`** – les champs (p. ex. nom, adresse d'administration) servant à rechercher un élément déjà présent dans l'inventaire, p. ex. créé par un scan. Sans cela, la première synchronisation dupliquerait les équipements.
- **`updated_since`** – les éléments modifiés depuis un moment donné ; la base d'une synchronisation incrémentale dans l'autre sens.

En cas de conflit, la dernière écriture l'emporte, et les champs remplis par les scans sont écrasés au prochain scan de l'équipement.

## Ce que l'API ne fait pas

- Elle ne donne pas accès aux mots de passe, aux clés, aux comptes sur les équipements ni aux rapports des agents.
- Elle ne supprime pas d'éléments – la suppression, avec nettoyage des associations, n'est possible que dans le portail.

## Spécification OpenAPI

La page de documentation propose le fichier `openapi.json` (aussi à l'adresse `/api.php/v1/openapi.json`). Vous pouvez le charger dans Swagger UI, Postman ou un générateur de clients dans n'importe quel langage.

## L'agent et le jeton

L'adresse `agent.php` n'accepte les rapports qu'avec un jeton valide ayant la portée `ingest` (variable `SYS_MON_TOKEN` de l'agent). La page des jetons comporte un interrupteur qui désactive temporairement cette exigence pendant le basculement des anciens agents – elle est activée par défaut. Détails : [Agent sur un hôte](help:agent).
