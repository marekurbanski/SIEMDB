# Rapports

<!-- grupa: Données et vues | opis: Rapports sur les incidents et attaques, les vulnérabilités, le système, les tâches et l'utilisation de l'IA : choix de la période, des sections et des filtres, conseils, PDF et CSV, rapports enregistrés, envoi depuis l'Automatisation et l'API. -->

Le menu **Rapports** réunit les données du portail dans un seul document pour la période choisie.

| Rapport | Ce qu'il montre |
|---|---|
| **Rapport d'incidents** | évolution dans le temps, incidents importants, atténuations (ce qui a arrêté l'attaque et après combien de secondes), solutions (causes, enseignements, tâches), conseils, incidents ouverts, adresses attaquantes, équipements attaqués |
| **Rapport de vulnérabilités** | graves et exploitées dans des attaques, quoi mettre à jour, équipements, nouvelles et traitées sur la période, systèmes sans support |
| **Rapport du système** | état des équipements, interruptions, alarmes, occupation des disques et ressources, erreurs d'analyse, agents silencieux, automatisations, charge du portail |
| **Rapport des tâches** | en retard, à échéance proche, terminées et ajoutées sur la période, par personne et projet, tâches issues des incidents et vulnérabilités |
| **Rapport d'utilisation de l'IA** | coût et jetons par module, tâche, modèle et personne, requêtes les plus chères et échouées, prévision sur 30 jours |

## Attaques des 2–3 derniers jours

1. Ouvrez `Rapports → Rapport d'incidents` et choisissez **Attaques des derniers jours** dans la liste.
2. Cliquez sur **2 jours** ou **3 jours**.
3. Téléchargez le **PDF** ou le **CSV**.

Le rapport ignore les incidents sans adresse d'attaquant. Les répétitions d'une même attaque forment une seule entrée avec leur nombre, par ex. « (×5) ».

La section **Carte des attaques** affiche sur une carte du monde un point qui pulse pour chaque pays d'où sont venues les attaques ; plus il y a d'incidents, plus le point est grand, et en le survolant on voit le nombre d'adresses et d'occurrences. Sous la carte se trouve un tableau des pays (il va aussi dans le PDF et le CSV). Le pays provient du registre public des allocations d'adresses IP, que le portail télécharge lui-même une fois par semaine – les adresses des attaquants ne sont envoyées nulle part. C'est le pays d'enregistrement de l'allocation, un serveur cloud peut donc se trouver ailleurs. Les pays d'où viennent des attaques sont colorés et les frontières sont plus claires ; le portail conserve les contours des pays localement. Dans le PDF, le rapport commence par une page de garde (titre, période, qui l'a généré et quand, résumé) et la carte se trouve sous le graphique d'évolution.

## Votre propre rapport

**Personnaliser** ouvre les options : titre, période (y compris une plage de dates personnalisée), niveau de détail, sections et filtres. **Enregistrer le rapport** conserve ces options sous un nom, pas le contenu : le rapport « 3 derniers jours » montre toujours les trois derniers jours. Un rapport peut être privé ou visible pour les autres personnes ayant droit à ce type de rapport. Les rapports enregistrés et prédéfinis se trouvent dans `Rapports → Rapports enregistrés`.

Le niveau de détail fixe le nombre d'entrées par section et la longueur des descriptions : court 10, normal 30, complet jusqu'à 500.

## Conseils

La section **Conseils** est calculée à partir des données, sans IA et sans coût : adresses qui reviennent malgré le blocage, attaques sans réaction de l'automatisation, équipements attaqués avec des vulnérabilités graves, tâches sans personne, disques pleins.

Le bouton **Conseils de l'IA** envoie le rapport à l'IA, qui décrit ce qui compte le plus et quoi faire. La requête est payante et comptée dans le rapport d'utilisation de l'IA. Le résultat reste dans le rapport : un PDF avec conseils n'est donc pas facturé deux fois. Les adresses IP sont masquées comme dans l'Assistant IA.

## Envoi depuis l'Automatisation

Le bloc **Rapport du menu Rapports** (catégorie Données) produit un rapport prédéfini ou enregistré. Exemple de message quotidien : **Planning** → **Rapport du menu Rapports** (Attaques des derniers jours, période `24h`) → **E-mail / SMS** avec le texte `{{ prev.text }}` et la pièce jointe `{{ prev.file }}`.

- **Période** : `24h`, `3d`, `today`, `yesterday`, `week`, `month`, `prev_month` ; champ vide = période du rapport.
- **Conseils de l'IA** : comme dans le rapport, oui ou non. Si l'IA ne répond pas, le rapport est produit sans conseils et la raison figure dans `ai_error`.
- Les nombres pour les conditions sont dans `numbers`, par ex. `{{ prev.numbers.important }}` dans le rapport d'incidents.

## API

Avec un jeton de portée **automation** : `GET /api.php/v1/automation/reports` renvoie la liste et `GET /api.php/v1/automation/reports/attacks?period=3d&format=pdf` un rapport terminé (à la place de `attacks`, une clé ou un numéro de la liste). Paramètres : `period`, `title`, `detail`, `ai`, `format` (`pdf`, `csv`, `md`, `none`). Le fichier est dans le champ `file.data` (base64).

## Droits et exactitude

- Chaque rapport est un élément de menu distinct dans le profil de droits, désactivé par défaut. Il faut aussi le droit aux données sources, par ex. aux Incidents. Le rapport du système exige l'accès à tout l'inventaire.
- L'utilisation de l'IA est enregistrée depuis la version 4.4.0. Les requêtes antérieures ont été reconstituées à partir de l'historique ; les automatisations d'avant cette version n'ont donc pas de nom de tâche.
- Le coût de l'IA est calculé d'après les tarifs de l'API et peut légèrement différer de la facture.
