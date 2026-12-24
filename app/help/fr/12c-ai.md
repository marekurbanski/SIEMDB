# Assistant IA
<!-- grupa: Données et vues | opis: Conclusions, menaces et plan de remédiation d'une IA externe (Claude) à partir des données du portail, et une conversation à leur sujet. -->

## Ce qu'il fait

Le menu **Assistant IA** (sous Incidents) envoie un instantané des données du portail à l'API Claude d'Anthropic. Par défaut, **Actualiser les suggestions** donne de courts **conseils prioritaires** : les 3 à 7 sujets les plus importants, chacun avec ce qu'il faut faire, la conséquence si ce n'est pas fait, les menaces écartées et le chemin de la menace (de l'élément exposé ou défaillant jusqu'à ce qui serait touché).

Avec **Rapport détaillé** coché (à côté du bouton), le résultat est complet – plus lent et plus coûteux – et affiche :

- **Résumé** – l'état général et les constats les plus importants, chacun marqué « fait issu des données » ou « supposition » ;
- **Plan de remédiation** – les étapes dans l'ordre, avec dépendances (« après l'étape 2 »), effort et risque si ignorée ;
- **Priorités CVE** – les vulnérabilités classées selon l'exposition, la zone, les relations et leur exploitation active (liste KEV), pas seulement selon le score CVSS ; chacune avec un contournement si le correctif doit attendre ;
- **Changements et tâches** – le risque des travaux planifiés, par ex. « ne mettez pas ceci à jour tant que l'incident n'a pas disparu » ;
- **Portée et chemins d'attaque** – ce qui cesse de fonctionner lors d'un incident donné et comment un attaquant pourrait passer d'un élément à l'autre ;
- **Schéma des dépendances** – un schéma des éléments importants pour les menaces actuelles ;
- **Qualité des données et bruit** – lacunes de l'inventaire (hôtes sans description, analyses en échec) et alertes récurrentes à mettre en sourdine.

L'assistant **ne fait que conseiller** – il ne modifie rien dans le portail ni sur les équipements. Les liens des résultats mènent aux éléments, incidents, tâches et descriptions CVE. Vérifiez les conclusions du modèle avant d'agir.

## Actualisation et conversation

Le bouton **Actualiser les suggestions** (en haut à droite) collecte les données actuelles et demande une nouvelle analyse. Elle prend généralement 1 à 3 minutes ; la page s'actualise d'elle-même. Une seule analyse tourne à la fois. Choisissez les analyses précédentes dans la liste à côté du bouton.

Sous le résultat se trouve **Conversation sur cette analyse**. L'IA voit les mêmes données et ses propres conclusions : vous pouvez demander des détails ou ajouter ce qu'elle ignore (par ex. « ce routeur est derrière un pare-feu »). La conversation n'est visible que par la personne qui la mène. N'y saisissez ni mots de passe ni clés.

## Ce qui part vers l'API

L'instantané comprend : les équipements (état, système, adresses, zones, utilisation, qui les analyse), les vulnérabilités avec alarmes, les incidents ouverts et ceux clos depuis 90 jours, les alarmes, les pannes des 30 derniers jours, les réglages risqués des équipements réseau, les changements des 30 derniers jours, les tâches, les projets avec leur criticité, les autres éléments de l'inventaire, les relations et les lacunes des données. **Ne sont pas envoyés** : mots de passe, clés, identifiants d'analyse ni coordonnées de personnes.

**Décisions sur les CVE** : les vulnérabilités marquées dans le portail comme « Ne concerne pas cet équipement », « Protégé autrement » ou « Risque accepté » sont transmises à l'IA comme décision de l'équipe. L'IA ne les signale plus et ne demande pas de les corriger – sauf si les données montrent un fait nouveau qui contredit la décision (elle l'indique alors).

L'option **Masquer les adresses IP** remplace les adresses par des marqueurs IP-1, IP-2… ; le portail les rétablit à l'affichage. Les noms des équipements restent.


## Causes des incidents

Sur la fiche de l'incident, dans l'onglet **Cause et enseignements**, le bouton **Analyser la cause (IA)** envoie à l'API la chaîne d'événements : les données de l'incident et son dernier événement, l'élément de l'inventaire, les journaux du SIEM du même hôte ou de la même adresse source (d'une demi-heure avant le premier à 10 minutes après le dernier événement, jusqu'à 150 entrées), les incidents antérieurs de cet élément sur les 90 derniers jours avec leurs enseignements, et les connaissances supplémentaires des paramètres. L'IA remplit trois champs : cause racine, actions appliquées et en cours, et enseignements. Chacun commence par **« Analyse IA : »** pour montrer qu'il s'agit d'un brouillon à vérifier par une personne.

La même requête prépare un **plan de remédiation** : des étapes avec description, durée, rôle de la personne et dépendances (« Après les étapes » : une étape ne commence qu'une fois celles indiquées terminées ; les étapes indépendantes se déroulent en parallèle). Le plan apparaît dans l'onglet **Plan de remédiation** comme brouillon « Proposition de l'IA ». Vous pouvez le corriger (dans le tableau ou en faisant glisser les barres du graphique) ; les tâches du projet ne sont créées qu'en cliquant sur **Accepter le plan et créer les tâches**. Si un plan a déjà été accepté, l'IA n'en propose pas d'autre.

L'IA n'écrit que dans les champs vides et dans ceux qu'elle a remplis elle-même. Si, après vérification, vous supprimez le préfixe « Analyse IA : » ou écrivez votre propre texte, le champ est à vous et l'IA ne le modifiera plus. Une nouvelle analyse ne met à jour que les champs de l'IA.

Avec **Utiliser l'IA pour rédiger les causes dans les incidents et le plan de remédiation** coché, l'analyse démarre seule pour les nouveaux incidents issus des détections (pas pour ceux ajoutés à la main), 10 minutes après le premier événement pour que la chaîne d'événements se constitue. Au maximum 20 analyses par heure, et seulement pour les incidents créés après l'activation de l'option. Chaque analyse est une requête distincte à l'API ; son coût est affiché dans l'onglet. Le masquage des adresses IP fonctionne comme pour l'analyse.

## Paramètres

`Paramètres → Général → Assistant IA` (administrateur seulement) :

| Champ | Signification |
|---|---|
| Clé API | une clé de la console Anthropic (platform.claude.com → API keys), commence par `sk-ant-` ; stockée chiffrée dans la base, champ vide = inchangée |
| Modèle | Claude Opus 5.5 (recommandé), Sonnet 5.5, Haiku 5.5 ou Fable 5.2 ; à côté, le prix par million de tokens |
| Profondeur de l'analyse | de faible (rapide, peu coûteuse) à maximale (lente, coûteuse) ; élevée est recommandée |
| Masquer les adresses IP | voir ci-dessus |
| Connaissances supplémentaires pour l'IA | informations permanentes : systèmes critiques, fenêtres de maintenance, historique des pannes, ce qui ne doit pas être redémarré pendant les heures de travail |
| Utiliser l'IA pour rédiger les causes dans les incidents et le plan de remédiation | l'IA remplit elle-même l'onglet « Cause et enseignements » des nouveaux incidents et propose un plan de remédiation (voir ci-dessous) |

Le bouton **Enregistrer et tester la connexion** vérifie la clé auprès de l'API. Une analyse représente en général quelques dizaines de milliers de tokens d'entrée ; le coût de chaque analyse et réponse est affiché avec le résultat. Anthropic le facture au compte auquel appartient la clé.

Le menu **Assistant IA** doit être activé manuellement dans les profils de droits (par défaut, seul l'administrateur le voit).
