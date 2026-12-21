# Listes : filtres, colonnes, modifications groupées, export
<!-- grupa: Premiers pas | opis: Outils communs à toutes les listes – filtrage, disposition personnelle des colonnes, modification de plusieurs lignes à la fois et export. -->

Toutes les listes du système fonctionnent de la même façon. Au-dessus du tableau se trouve une barre d'outils, sous les en-têtes – des champs de filtre.

## Filtrage et pages

- Sous l'en-tête de chaque colonne se trouve un champ de filtre. Le texte saisi limite la liste aux lignes qui le contiennent dans cette colonne ; les filtres de plusieurs colonnes se combinent.
- Exemple : dans la liste des équipements réseau, saisissez `cisco` dans « Fabricant » et `15.2` dans « Version du système ».
- Au-dessus et au-dessous du tableau se trouvent les boutons de numéros de page et l'information « Lignes a–b sur N ».

## Tri

- Un clic sur l'en-tête d'une colonne trie la liste par ordre croissant, un deuxième – par ordre décroissant, un troisième rétablit l'ordre initial. Une flèche dans l'en-tête indique le sens.
- Les adresses IP, les nombres et les dates sont comparés en tant que valeurs, pas en tant que texte (10.0.0.9 vient avant 10.0.0.10). Les cellules vides vont toujours à la fin.
- Le tri porte sur toute la liste après filtrage, pas seulement sur la page en cours.

## Colonnes

Le bouton **Colonnes** permet à chaque utilisateur d'organiser la liste à sa façon :

- cocher les colonnes à afficher,
- changer l'ordre par glisser-déposer ou avec les flèches,
- choisir le nombre de lignes par page.

Les réglages sont enregistrés sur votre compte – séparément pour chaque liste – et sont repris lorsque vous vous connectez depuis un autre ordinateur. Le bouton « Par défaut » annule les modifications.

## Sélection

- La case d'une ligne sélectionne cette ligne ; la case de l'en-tête sélectionne toutes les lignes après filtrage.
- Un clic avec la touche `Shift` sélectionne une plage.

## Modification groupée

Une fois des lignes sélectionnées, le bouton **Modification groupée** ouvre une fenêtre avec une liste d'opérations :

| Opération | Ce qu'elle fait |
|---|---|
| Responsable – définir / effacer | indique qui est responsable de la maintenance des équipements sélectionnés |
| Étiquettes – ajouter / retirer | attribue ou retire les étiquettes choisies |
| Projet – changer / ajouter / supprimer l'affectation | « changer » remplace le projet actuel (tous ou celui que vous indiquez) |
| Contact – ajouter / supprimer l'affectation | avec une fonction, p. ex. Administrateur technique |
| Définir la valeur d'un champ | n'importe quel champ du formulaire sauf les noms, adresses IP, numéros de série et mots de passe ; vous pouvez aussi effacer un champ |
| Zone réseau – définir | équipements, serveurs, hyperviseurs et VM : zone manuelle ; réseaux : zone du réseau, que les éléments ayant des adresses dans ce réseau reçoivent immédiatement |
| Accès d'analyse – ajouter | équipements réseau, serveurs, hyperviseurs et VM : l'adresse de gestion rejoint les « Agents de scan » avec un même identifiant et mot de passe (SSH, Telnet, SNMP ou API) ; le scanner et le rebond sont choisis automatiquement – voir [Voisinage](help:otoczenie) |

Chaque ligne est vérifiée séparément : la modification ne concerne que celles que vous avez le droit de modifier, et le message indique combien ont été modifiées, combien ont été ignorées et combien n'avaient pas besoin de l'être.

## Fusionner – c’est le même hôte

Une même machine virtuelle est parfois enregistrée deux fois : par l’agent et par la liste des machines de l’hyperviseur. Si les entrées partagent une adresse MAC, le portail le signale au-dessus de la liste et sur la page de la machine : cliquez sur **Fusionner les entrées**. Pour d’autres entrées, sélectionnez-les dans la liste puis choisissez **Modification groupée → Fusionner – c’est le même hôte**. Vous verrez une comparaison : choisissez l’entrée à conserver puis, pour chaque valeur (nom, système, notes…) et chaque groupe de données (projets, ports, comptes…), l’entrée dont elle provient. Il faut le droit de modifier et de supprimer les deux ; la fusion est irréversible.

## Export

Le bouton **Export** enregistre la liste au format Excel (`.xlsx`), CSV (séparateur point-virgule, s'ouvre correctement dans Excel en version polonaise) ou PDF.

- Les lignes sélectionnées sont exportées, et si rien n'est sélectionné – toutes les lignes après filtrage.
- La disposition du fichier correspond à votre disposition des colonnes.

## Colonnes particulières

- **Statut** – indique si l'élément répond, avec une barre des dernières 24 heures ([Disponibilité](help:dostepnosc)).
- **Administration** – une marque verte lorsqu'un accès SSH / API / Telnet est enregistré ; un avertissement lorsque la dernière connexion de scan a échoué.
- **Logiciels** (VM, serveurs) – les principaux programmes détectés avec leurs versions.
- **Projets, Étiquettes** – les affectations de l'élément.
