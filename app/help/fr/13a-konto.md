# Connexion, mot de passe et mon compte
<!-- grupa: Administration | opis: Code de l'application ou par SMS, réinitialisation et exigences des mots de passe. -->

## Deux étapes de connexion

Après le mot de passe, le portail demande un code à 6 chiffres. Le mode est défini dans le compte :

- **Application** (p. ex. Microsoft Authenticator) – à la première connexion, vous scannez un code QR, puis vous saisissez le code de l'application,
- **SMS** – le code arrive sur le téléphone enregistré dans le compte et reste valable 5 minutes. Un nouveau code peut être envoyé après une minute.

Les SMS fonctionnent dès qu'un administrateur a configuré [SMSAPI](help:alarmy).

## Mon compte

Cliquez sur votre nom dans la barre du haut. Vous pouvez y :

- changer le mot de passe – les autres navigateurs sont déconnectés,
- passer de l'application au SMS ou inversement,
- transférer l'application sur un nouveau téléphone.

Chaque changement demande le mot de passe actuel.

## Mot de passe oublié

Le lien de la page de connexion envoie un e-mail avec une adresse pour définir un nouveau mot de passe. Elle fonctionne 60 minutes et une seule fois. La deuxième étape de connexion reste obligatoire.

Le lien est visible quand l'e-mail et l'adresse du portail sont configurés dans `E-mail et SMS`.

## Exigences des mots de passe

`Paramètres → Général → Exigences des mots de passe` : longueur, majuscule et minuscule, chiffre, caractère spécial. Elles s'appliquent aux nouveaux comptes, aux changements et aux réinitialisations. Les mots de passe actuels restent valables.

## Si la connexion est impossible

- Un administrateur peut réinitialiser la 2FA ou changer le mode de connexion sur la page `Utilisateurs`.
- Si aucun administrateur ne peut entrer, exécutez sur le serveur : `docker exec sysmon_app php /var/www/app/cli/reset-2fa.php adresse@email`. La connexion suivante affichera un nouveau code QR.

Personne ne peut créer son propre compte – c'est un administrateur qui le fait.
