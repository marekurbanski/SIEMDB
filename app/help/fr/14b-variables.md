# RCE – Variables

<!-- grupa: Scripts | opis: Jeux de valeurs par équipement (CSV/XLSX) et remplacement de [VALUEn] dans les scripts RCE, p. ex. changement périodique des mots de passe. -->

Le menu **RCE → Variables** conserve des jeux de valeurs pour les équipements. Un script RCE peut les utiliser.

## Importer un jeu

1. Importez un fichier **CSV** (point-virgule ou virgule, UTF-8 ou Windows-1250) ou **XLSX** (première feuille, 2 Mo max.).
2. Associez les colonnes : laquelle est IP, Serial, Model, OS version, et lesquelles forment une paire `variableN` (nom) et `valueN` (valeur), 10 paires max.
   La suggestion vient des en-têtes. Exactement une colonne IP est requise. Les paires se donnent toujours ensemble.
3. Enregistrez. Le jeu reçoit un nom et l'information de qui l'a importé et quand. Les valeurs sont chiffrées dans la base et masquées dans l'aperçu.

Les lignes erronées (p. ex. IP non valide) bloquent l'enregistrement et leurs numéros sont affichés.

## Script avec un jeu

Dans le formulaire du script :
- **Jeu de variables** – choisissez un jeu ou « aucun ».
- **Doit correspondre à l'équipement** – cochez les champs (IP, Serial, Model, OS version). Une ligne du jeu correspond à un équipement lorsque tous les champs cochés concordent.
  Dans une ligne du jeu, vous pouvez utiliser `*` comme masque (p. ex. `SN-*`).
- Dans le contenu du script, utilisez **[VALUE1]** … **[VALUE10]**. À l'exécution, chaque `[VALUEn]` est remplacé par la valeur de la colonne `valueN` de la ligne correspondante. Les colonnes `variableN` ne sont qu'une description (le nom de la variable), elles ne sont pas substituées.

Un équipement auquel aucune ligne ne correspond, ou auquel plusieurs lignes correspondent, est ignoré, et la raison est affichée dans la vue de sélection.
Un script avec des variables mais sans jeu ne peut pas être enregistré.

## Sécurité

- La substitution n'a lieu qu'à l'exécution du script. L'historique des demandes ne contient pas les valeurs des variables, et le résultat de l'équipement les masque (`***`).
- Les demandes destinées aux agents reçoivent le contenu déjà substitué par le canal portail–agent (tunnel SSH de l'agent).
- Chaque import et chaque suppression d'un jeu figure dans le journal des événements.
