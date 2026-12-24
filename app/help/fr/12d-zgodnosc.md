# Conformité NIS2 et DORA
<!-- grupa: Données et vues | opis: Services, incidents avec échéances de notification, registre des risques, plans de remédiation et revue de conformité avec preuves. -->

SIEMDB **aide à satisfaire** aux exigences de NIS2 (directive 2022/2555 et droit national) et de DORA (règlement 2022/2554). Il tient les registres, fait des suggestions, surveille les échéances et rassemble les preuves. Il n'envoie rien aux autorités et ne remplace pas une analyse juridique : une personne prend les décisions et envoie les notifications.

## Par où commencer

1. **Conformité → Paramètres de conformité** (administrateur) : choisissez si l'entité relève de NIS2, de DORA ou d'aucun des deux. Saisissez le nom de l'entité, la personne de contact et le destinataire des notifications. Choisissez la notification des incidents et le projet pour les tâches des plans de remédiation.
2. **Conformité → Services** : décrivez les services que vous fournissez (p. ex. messagerie, système de paiement) avec criticité, propriétaire, RTO et RPO. Ajoutez-y appareils, applications, licences, projets et entreprises.
3. **Registre des risques** et **Revue de conformité**, décrits ci-dessous.

## Services

Un service réunit des éléments de l'inventaire en un tout. La panne d'un élément signifie que le service est touché. La criticité (« critique », « important », « standard ») compte pour la classification : DORA ne considère un incident comme majeur que s'il a touché des services critiques ou importants. La fiche de chaque appareil a un onglet **Services**.

## Incidents

Les incidents du [SIEM](help:siem) sont créés automatiquement. **Incidents → Ajouter un incident** sert pour un événement signalé par des personnes ou un fournisseur, ou détecté hors du SIEM. Le champ « Détecté » est important : les délais courent à partir de ce moment.

La fiche de l'incident a ces onglets :

- **Classification.** Questions de l'art. 23, par. 3, NIS2 ou du règlement 2024/1772 (DORA). À côté des questions figurent des indications tirées des données du système, mais rien n'est coché automatiquement. Une personne valide le résultat et peut, en connaissance de cause, juger l'incident important ou non malgré les critères.
- **Notifications.** Pour un incident important : étapes avec échéances (NIS2 : alerte précoce 24 h, notification 72 h, rapport final sous un mois ; DORA : notification initiale 4 h après la classification et au plus tard 24 h après la détection, rapport intermédiaire 72 h, rapport final sous un mois). Chaque étape a un texte prêt à copier. Après l'envoi, saisissez la date et le numéro attribué par l'autorité.
- **Plan de remédiation**, décrit ci-dessous.
- **Cause et enseignements.** Ils alimentent le rapport final. La première version peut être rédigée par l'assistant IA (préfixe « Analyse IA : », voir l'aide de l'assistant IA).

Les états « atténué » et « risque accepté » exigent une note : ce qui a été fait ou pourquoi le risque est acceptable. Un rappel arrive avant une échéance (notification des paramètres de conformité, notification de l'entreprise concernée et responsable de l'incident). Une icône de drapeau apparaît dans la barre du haut.

> Week-ends et jours fériés : NIS2 ne les exclut pas. DORA permet à certaines entités de reporter l'échéance à midi le jour ouvrable suivant – une option des paramètres de conformité le règle.

## Registre des risques

Un risque comporte une menace, des actifs menacés, une probabilité et un impact sur une échelle de 1 à 5, un propriétaire, une décision et une date de revue. Le score est probabilité × impact : 1–4 faible, 5–9 moyen, 10–14 élevé, 15–25 critique.

| Décision | Signification |
|---|---|
| atténuation | actions correctives, puis évaluation résiduelle |
| acceptation | exige une justification et une date de prochaine revue |
| transfert | assurance ou fournisseur |
| évitement | renoncer à l'activité |

La page **Matrice et propositions de risques** affiche une matrice 5×5 (avant et après traitement) et des propositions issues des données du système : vulnérabilités CVE, fin de support, paramètres réseau risqués, licences arrivant à échéance, services sans RTO / RPO ou sans propriétaire, comptes sans 2FA. Vous ajoutez une proposition au registre ou la marquez « Sans objet » avec une justification – les deux choix sont conservés comme preuve.

## Plan de remédiation

Un incident, un risque et un point de la revue de conformité ont un onglet **Plan de remédiation**. Le système choisit un modèle d'étapes selon le type d'incident ou la source du risque, et les personnes à partir des liens : responsable, propriétaire du service, mainteneur de l'appareil, contact chez le fournisseur. Un champ sans personne reste vide pour votre choix.

Le brouillon est un tableau et un diagramme de Gantt : déplacez les barres, modifiez les dates, ajoutez et supprimez des étapes. Les étapes dépendantes se décalent d'elles-mêmes. Une barre rouge se termine après l'échéance du rapport final. **Accepter le plan et créer les tâches** crée les tâches dans le projet choisi, avec dépendances et appareils.

Si l'[assistant IA](help:ai) est configuré, le bouton **Proposer avec l'IA** demande à l'IA son propre plan. L'IA reçoit le type d'événement, la description et les rôles (pas les noms), et les adresses IP sont masquées. Le résultat apparaît comme modèle « Proposition de l'IA » à corriger avant acceptation.

Un administrateur modifie les étapes des modèles dans **Paramètres → Dictionnaires → Modèles de plans de remédiation**. « Restaurer par défaut » revient aux étapes intégrées.

## Revue de conformité

**Conformité → Revue de conformité** est une liste de points : NIS2 art. 20, art. 21, par. 2, points a à j, et art. 23, ou les piliers de DORA (art. 5–16, 17–23, 24–27, 28–30, 45). Pour chaque point :

- **Preuves du système** – faits actuels, p. ex. risques ouverts, revues en retard, incidents non classifiés, notifications tardives, services sans RTO, dernière sauvegarde, vulnérabilités, comptes sans 2FA. L'icône montre le pire d'entre eux.
- **Évaluation** – conforme, partiellement, non conforme, sans objet. Les trois dernières exigent une justification.
- **Documents** – politiques et procédures de la Documentation.
- **Historique des évaluations** – qui a évalué quoi et quand.
- **Plan de remédiation** – pour un écart, avec le modèle « Écart dans la revue de conformité ».

Le bouton **Imprimer / PDF** ouvre une version imprimable (enregistrez-la en PDF dans la boîte d'impression du navigateur), **CSV** télécharge un tableau pour l'auditeur.

## Dashboard et Monitor

La carte « Conformité NIS2 / DORA – à faire » du Dashboard et une tuile du Monitor affichent les notifications tardives, les échéances proches, les revues de risques en retard et les risques critiques sans décision. Les revues en retard ont aussi une icône dans la barre du haut.
