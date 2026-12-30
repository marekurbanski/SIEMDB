# Sécurité et incidents (SIEM)
<!-- grupa: Données et vues | opis: Outils de sécurité sur les hôtes Linux, OpenSearch Security Analytics, incidents et tâches qui en découlent. -->

## Fonctionnement

L’agent d’un hôte Linux envoie au portail les nouvelles entrées des journaux : chaque minute lorsqu’il tourne depuis cron (`sysmon-agent.sh --security-install`), ou à chaque scan lorsque les journaux sont collectés par le scan SSH. Le portail les transmet à rsyslog, rsyslog à Logstash, et Logstash les enregistre dans OpenSearch. Le module Security Analytics les compare à des règles ; toutes les 20 secondes environ, le portail récupère ce qu’il a trouvé et en fait des **incidents**.

Huit connexions SSH échouées depuis une même adresse en 5 minutes sont une tentative de deviner le mot de passe, et une connexion réussie depuis cette adresse dans les 15 minutes qui suivent une telle série est un incident critique. Un scan SSH avec root met aussi à jour la copie de l’agent installée dans cron : inutile de la réinstaller après une mise à jour du portail. Un hôte que le portail ne scanne pas en SSH doit relancer `--security-install`. Les tentatives sur un serveur qui n’accepte que les clés et les entrées regroupées par rsyslog (« message repeated ») comptent aussi. Une adresse d’internet qui essaie quelques mots de passe sur de nombreux serveurs est comptée globalement. Un hôte qui envoie ses journaux par rsyslog (sans agent) bénéficie de la même détection, ainsi que de celle des mots de passe devinés pour la messagerie (Dovecot, Postfix), le FTP et le standard Asterisk.

**Installation.** `./install.sh` demande s’il faut installer le SIEM (Entrée = oui ; avec moins de 3 Go de RAM libre ou 10 Go d’espace disque, la réponse par défaut est non). Il installe alors OpenSearch, Logstash et rsyslog sur le même serveur, choisit des ports libres (si le 514 est occupé, il en propose un autre) et connecte lui-même le portail : connexion à OpenSearch, envoi des logs du portail, adresse pour les équipements, durée de conservation des logs et détection. Plus tard : `./install.sh --siem`. Pour des serveurs séparés, utilisez les installateurs du répertoire `siem/`.

**Détecteurs et index quotidiens.** Un détecteur ne travaille pas sur l'alias de tous les jours (`siem-linux`), mais sur `siem-detect-linux`, `siem-detect-tools` et `siem-detect-network`. Chaque minute, le portail fait pointer ces alias vers l'index quotidien le plus récent. OpenSearch ne détectait pas les nouvelles entrées lorsqu'un alias couvrait plusieurs index quotidiens. Les entrées qui arrivent dans un index plus ancien après le changement de jour (très en retard) ne sont pas vérifiées par les détecteurs.

## Outils sur l’hôte

L’onglet **Sécurité** d’un serveur ou d’une machine virtuelle montre ce qui est présent sur l’hôte. Un administrateur y coche les outils.

- **Cocher un outil absent installe des paquets supplémentaires sur l’hôte.** L’agent s’en charge à sa prochaine connexion.
- Un outil détecté sur l’hôte est seulement lu. Le bouton **Configurer** permet à l’agent de le paramétrer.
- Le décocher arrête la collecte. Le paquet reste.
- Un SELinux désactivé passe uniquement en mode journalisation (permissive). Il faut ensuite redémarrer l’hôte soi-même.
- **WAF** (Apache ou nginx) : mod_security avec les règles OWASP CRS, uniquement en mode détection (`DetectionOnly`) – rien n'est bloqué. Avant de recharger le serveur, l'agent teste la configuration (`apache2ctl configtest`, `nginx -t`) et annule la modification si le test échoue. Les déclenchements de règles du journal d'erreurs du serveur vont au SIEM ; une attaque selon CRS (règle 949110) crée l'incident « mod_security – attaque contre le serveur web ». Le blocage (`SecRuleEngine On`) est activé par l'administrateur. Pour nginx, le module se trouve dans les dépôts Debian et Ubuntu ; sur les autres distributions, l'agent signale le paquet manquant.
- **Fail2ban** : détecte les adresses qui devinent des mots de passe SSH ou attaquent le serveur web (jails Apache et nginx lorsque le serveur est sur l'hôte) et se contente de les signaler (`banaction = dummy`) – aucune adresse n'est bloquée, donc ni le scanner du portail ni l'administrateur ne peuvent être bloqués. Un bannissement venant d'un jail du serveur web crée un incident ; un bannissement SSH reste un journal, car il double la règle « nombreuses connexions SSH échouées ». Un Fail2ban installé auparavant par l'administrateur est seulement lu.
- **Recommandé pour cet hôte** : l'onglet suggère les outils manquants – un WAF quand Apache ou nginx tourne sur l'hôte, ainsi que Fail2ban et auditd. L'analyse IA voit les mêmes manques et propose quoi activer sur quel hôte.
- Falco et osquery ne sont que dans les dépôts de leurs éditeurs. Wazuh est seulement lu.

Sur un hôte avec l’agent cron, la collecte s’active une fois avec la commande affichée dans cet onglet (en root). Un hôte scanné par SSH (depuis le portail, une sonde ou un agent relay) n’a besoin de rien : à chaque scan, l’agent vérifie ses droits dans l’ordre **compte root → sudo sans mot de passe → sudo avec le mot de passe du compte de scan**, rapporte l’état des outils et installe ceux qui sont cochés en arrière-plan (le scan suivant affiche le résultat). L’enregistrement des modifications demande aussitôt un scan SSH. Sans root et sans sudo fonctionnel, rien n’est installé et le scan signale un avertissement. Le mot de passe ne va qu’à l’entrée de sudo : il n’est ni dans la commande, ni dans le journal du scan, ni sur le disque de l’hôte ; une tentative échouée n’est pas répétée pendant ce scan (protection contre le blocage du compte). Fonctionne sous Linux (Proxmox aussi), pas sous ESXi ni Windows.

### Logs système de l'hôte

Les outils ne suffisent pas : les règles de détection Linux (connexions SSH, sudo, modifications de comptes) ont besoin des logs système de l'hôte. Le même onglet **Sécurité** indique s'ils arrivent (dernière entrée dans la journée – « reçus ») et, sinon, donne les commandes à exécuter sur l'hôte en tant que root : elles installent rsyslog s'il manque et envoient tous les logs en TCP à l'adresse du rsyslog du portail, avec une file d'attente sur le disque de l'hôte (jusqu'à 256 Mo) quand le portail est injoignable. La dernière commande envoie une entrée de test. L'hôte est reconnu par l'adresse d'envoi et, si elle ne correspond pas (NAT, plusieurs adresses), par son nom. Le portail le vérifie à chaque récupération des détections.

**Heure des événements d'un autre fuseau horaire.** Les commandes envoient les journaux au format RFC 5424, avec l'heure et le fuseau horaire. Les appareils et serveurs qui envoient l'ancien format (RFC 3164, heure sans fuseau) et fonctionnent dans un autre fuseau que le SIEM (p. ex. UTC) reçoivent l'heure de réception au lieu d'une heure décalée d'heures entières ; l'écart en secondes figure dans le champ `clock_skew_s`. Les entrées retardées pour une autre raison (p. ex. depuis la file d'attente de l'expéditeur) gardent leur propre heure.

### Serveur web : scans et attaques (mod_security)

Un serveur Apache avec mod_security et les règles OWASP CRS peut envoyer son journal d’erreurs au SIEM. Le portail en tire deux types d’incidents :

- **Tentative de scan d’un serveur web (accès par adresse IP)**, niveau bas. Quelqu’un a ouvert le serveur par sa seule adresse IP ou par un nom que le serveur ne sert pas. C’est ainsi que commencent généralement les scanners automatiques. Cet incident est toujours signalé, même si les règles commencent à un niveau plus élevé.
- **mod_security – attaque contre un serveur web**, niveau moyen. Les règles CRS ont jugé la requête comme une attaque (score au-dessus du seuil, règle 949110). Cet incident suit le niveau de règles choisi.

Un incident ouvert par serveur et par type regroupe les occurrences suivantes (compteur, dernière adresse source et une requête d’exemple). Les autres occurrences CRS restent des journaux ordinaires dans le SIEM.

Pour cela, Apache a besoin d’un site par défaut pour l’adresse IP et les noms inconnus. Ce site n’affiche rien (403/404) et ne bloque rien, mais journalise chaque requête comme un scan possible. Il enregistre aussi la requête entière dans l’audit log de mod_security, qui reste sur le serveur. Fichier `/etc/apache2/sites-available/000-catchall.conf` (activation : `a2ensite 000-catchall` ; le nom commence par `000` pour que le site soit le premier) :

```apache
<VirtualHost *:80>
    ServerName catchall.invalid
    DocumentRoot /var/www/catchall
    ErrorLog ${APACHE_LOG_DIR}/catchall-error.log
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,::1,ADRESSE_PORTAIL" "id:1100,phase:1,pass,nolog,ctl:auditEngine=On,ctl:forceRequestBodyVariable=On"
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,::1,ADRESSE_PORTAIL" "id:1101,phase:2,pass,log,severity:NOTICE,tag:'siemdb-catchall',msg:'SIEMDB catchall: request to IP address or unknown host name (possible scan)',logdata:'%{REQUEST_METHOD} host=%{REQUEST_HEADERS.Host} uri=%{REQUEST_URI} ua=%{REQUEST_HEADERS.User-Agent} body=%{REQUEST_BODY}'"
</VirtualHost>
<Directory /var/www/catchall>
    Options None
    AllowOverride None
    Require all granted
</Directory>
```

Pour le port 443, ajoutez un second bloc identique `<VirtualHost *:443>` avec `SSLEngine on`, un certificat (par ex. `ssl-cert-snakeoil`) et les règles 1102 et 1103. Créez le répertoire vide `/var/www/catchall`. `ADRESSE_PORTAIL` est l’adresse depuis laquelle scanne le portail SIEMDB ; ses propres scans ne sont alors pas signalés.

rsyslog envoie le journal d’erreurs d’Apache au SIEM (un fichier dans `/etc/rsyslog.d/`, adresse et port du rsyslog du SIEM dans Paramètres → SIEM) :

```
module(load="imfile")
ruleset(name="apache_siemdb") {
    action(type="omfwd" target="ADRESSE" port="PORT" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format")
}
input(type="imfile" File="/var/log/apache2/*error.log" Tag="apache-error:" Facility="local1" Severity="warning" freshStartTail="on" ruleset="apache_siemdb")
```

### Serveur web : access.log

mod_security ne signale que les requêtes que les règles CRS jugent être une attaque. Pour que le SIEM voie aussi les téléchargements de fichiers et la recherche d’adresses, le serveur envoie son journal d’accès sous le programme `apache-access` (ou `nginx-access`). Fichier `/etc/rsyslog.d/92-access-siemdb.conf` (mettez l’adresse et le port de votre portail) :

```
module(load="imfile")
ruleset(name="siemdbAccess") {
    action(type="omfwd" target="192.0.2.10" port="5514" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format")
}
input(type="imfile" File="/var/log/apache2/*access.log" Tag="apache-access:" Facility="local1" Severity="info" freshStartTail="on" ruleset="siemdbAccess")
```

Si un autre fichier rsyslog charge déjà `imfile`, supprimez la première ligne. Les paramètres d’adresse contenant un mot de passe, un jeton ou une session sont masqués dans le SIEM. Le portail tire de ces journaux cinq types d’incidents, un distinct pour chaque adresse attaquante :

- **le serveur web a renvoyé un fichier sensible**, niveau élevé, immédiatement : réponse 200 sur `.env`, `.git`, `.inc`, `.md`, copies, archives de sauvegarde, clés et fichiers de configuration. Un site qui répond 200 à toute adresse inconnue le déclenche aussi – le mieux est de bloquer ces fichiers dans le serveur web.
- **tentative d’intrusion sur le serveur web**, niveau élevé, par défaut dès la première requête : l’adresse contient une charge d’attaque – injection SQL, XSS, traversée de répertoires, exécution de commandes (aussi Log4Shell et Shellshock dans l’en-tête du navigateur), SSRF, SSTI. Si mod_security a signalé la même requête, les deux vont dans un seul incident.
- **attaques du serveur web depuis une adresse**, niveau moyen : recherche de fichiers sensibles, d’adresses de failles connues, de panneaux et d’API que le serveur n’a pas (WordPress, phpMyAdmin, swagger – seulement sur une réponse 4xx), scanners. Par défaut à partir de 5 requêtes en 10 minutes.
- **nombreuses tentatives de connexion sur un site**, niveau moyen : par défaut à partir de 20 requêtes POST vers une page de connexion ou réponses 401 en 10 minutes.
- **balayage des adresses du serveur web**, niveau moyen : par défaut à partir de 30 réponses 400, 403, 404 ou 405 en 10 minutes, ou immédiatement quand une adresse d’internet demande 60 adresses de page différentes en une minute (cela détecte aussi les sites qui répondent 200 à tout). La série n’est pas comptée pour les adresses privées, car c’est ainsi que se présente un proxy inverse.

Les seuils se modifient dans **Paramètres → SIEM**, dans la partie des réactions. Le champ `attack_class` de l’événement indique ce qui a été reconnu (p. ex. `sqli`, `traversal`, `scanner_tool`).

Toutes les attaques (aussi celles de mod_security et la recherche de mots de passe sur les équipements) ont un incident distinct par adresse source, une automatisation peut donc bloquer chaque attaquant. Depuis MikroTik, le SIEM compte aussi les connexions L2TP et IPsec échouées.

**Tentatives d'accès au routeur et au VPN (MikroTik).** Une alarme est donnée par huit tentatives échouées depuis une adresse en 5 minutes ou vingt en une heure (recherche lente). Sont comptés : mauvais mot de passe du routeur (Winbox, SSH, WebFig, API, Telnet, FTP), mauvais mot de passe d'utilisateur L2TP, PPTP, SSTP et OpenVPN, mauvaise clé partagée IPsec et authentification IKEv2 échouée. Une connexion réussie après une telle série est un incident critique – une connexion VPN réussie aussi. Incidents distincts de niveau moyen :

- **sondage VPN** : huit propositions de chiffrement IPsec rejetées depuis une adresse en 5 minutes (c'est l'aspect d'un scanner VPN sans la clé) ;
- **scan de ports** : en 5 minutes, le pare-feu du routeur a rejeté des connexions d'une adresse vers au moins 15 ports ou adresses différents. Il faut marquer la règle qui rejette : `log=yes log-prefix=siemdb-drop` (la commande est dans l'onglet **Sécurité** de l'équipement). Les lignes isolées du pare-feu ne sont pas enregistrées, seul le scan détecté arrive au SIEM.

Avec un mauvais mot de passe L2TP, le routeur ne donne pas l'adresse dans la même ligne. Le SIEM la prend dans la ligne sur le début de la connexion, mais seulement si une seule adresse se connectait dans les 30 dernières secondes – sinon l'incident n'a pas d'adresse et ne bloque personne. Après la mise à jour, collez encore une fois les commandes de l'onglet **Sécurité**, car les sujets `l2tp` et `firewall` ont été ajoutés.

Ce que le routeur ne journalise pas : les tentatives WireGuard échouées. L'adresse de l'expéditeur d'un seul paquet peut être falsifiée ; avant de bloquer automatiquement après un scan de ports, ajoutez donc vos adresses publiques à un groupe d'exclusions.

## Routeurs, commutateurs et pare-feu

Rien n’est installé sur ces équipements. Le portail les surveille de trois façons et affiche le résultat dans `Réseau → Sécurité du réseau` et dans l’onglet **Sécurité** de l’équipement.

- **Modifications de la configuration.** Chaque scan compare la configuration à la précédente. Une modification crée un incident avec la liste des lignes ajoutées et supprimées. Les changements dans les listes d’adresses, les baux DHCP et le DNS statique ne vont que dans l’historique, sauf si la liste laisse passer du trafic à travers le pare-feu. L'historique conserve les 100 dernières versions par appareil. Dans l'onglet Configuration de la fiche de l'appareil, le tableau des versions a un bouton « Afficher » (la version complète) ; quand exactement deux versions sont cochées, « Comparer » les affiche côte à côte : les blocs supprimés, ajoutés et modifiés sont reliés par des connecteurs et les deux panneaux défilent ensemble.
- **Paramètres dangereux.** Par exemple l’administration ou le DNS accessibles depuis Internet, Telnet, SNMP avec la communauté `public`, aucun pare-feu. Le bouton **Accepter** signifie que cela doit rester ainsi. L’incident se ferme de lui-même quand tout est corrigé ou accepté.
- **Journaux.** L’équipement les envoie au portail ou à un agent relay, selon celui qui le voit. Un incident est créé par : 8 échecs de connexion depuis une adresse en 5 minutes, une connexion réussie après une telle série, une modification des comptes, un redémarrage, une attaque détectée par FortiGate et une connexion depuis une nouvelle adresse. Pendant la première semaine, le portail apprend les adresses et ne signale que celles d’Internet.

Pour activer les journaux, collez sur l’équipement les commandes de son onglet **Sécurité**. Le portail y met lui-même la bonne adresse et le bon port. Un équipement derrière un agent relay envoie ses journaux à l’agent, qui les transmet au portail par le tunnel ; si le tunnel est coupé, les journaux attendent chez l’agent. Toutes les adresses sont dans `Paramètres → SIEM`, partie **Où envoyer les journaux**, où l’on saisit aussi une adresse que le portail ne connaît pas. La marque `siemdb-numéro` indique au portail de quel équipement il s’agit.

L’évaluation nécessite la configuration complète : MikroTik et FortiGate par SSH, Cisco avec un compte privilege 15. Un scan par API REST ou SNMP ne la fournit pas. Syslog n’est ni chiffré ni signé : envoyez-le uniquement par le réseau interne ou un VPN.

## Première configuration

1. **Paramètres → Général** : adresse de rsyslog, protocole TCP.
2. **Paramètres → SIEM** : adresse, identifiant, mot de passe et certificat d’OpenSearch, puis **Tester la connexion**.
3. **Lancer la détection**. Le portail crée lui-même les règles et les détecteurs.
4. Dans **Réaction aux incidents**, choisissez à partir de quel niveau créer une tâche, dans quel projet, et quelles notifications envoyer. Plusieurs peuvent être cochées à la fois, p. ex. e-mail et SMS : chaque nouvel incident à partir du niveau choisi part par toutes les notifications cochées. Le bloc **E-mail / SMS** des automatisations utilise les mêmes notifications lorsque « notifications de nouveaux incidents (paramètres du SIEM) » est choisi – modifier les destinataires à un seul endroit vaut partout.

## Incidents

La même détection sur le même hôte augmente le compteur de l’incident ouvert. Une fois celui-ci fermé, la suivante en crée un nouveau. La tâche est liée à l’appareil, mais à aucune personne.

La liste des incidents (Ouverts et Tous) s'actualise seule toutes les 30 secondes. Les incidents ouverts les plus importants figurent aussi sur le **Moniteur (écran)** – avec le CPU, la RAM et le disque de l'équipement et le nombre d'agents qui l'analysent : locaux (agent sur l'hôte) et distants (portail, sonde, agent relais). La carte **Charge du portail (24 h)** de cet écran affiche le CPU, la RAM, le disque, la charge (load) et le réseau du serveur qui héberge le portail (un échantillon par minute, 30 jours d'historique) ainsi que le nombre de connexions à la base de données. Le troisième graphique montre les agents actifs : locaux (agents sur les hôtes qui se sont manifestés au cours de la dernière heure) et distants (agents relais et sondes qui se sont manifestés au cours des 10 dernières minutes). Le quatrième graphique montre les analyses en cours (instances lancées en parallèle) : analyses d'équipements du portail, analyse approfondie du portail, ainsi que les analyses et tâches RCE des agents relais (signalées depuis l'agent 2.1.8 ; il analyse jusqu'à 10 équipements à la fois, variable `SYSMON_SCAN_WORKERS`, 100 au maximum). Les agents sur les hôtes s'exécutent brièvement via cron : pour eux, le graphique indique seulement combien se sont manifestés au cours de la dernière heure.

Les alertes mineures (niveau faible) issues de commandes lancées par le scan SIEMDB lui-même ne créent pas d’incident ; celles de niveau moyen ou supérieur en créent toujours. Une alerte mineure fermée et sans adresse d’attaquant ne revient pas comme nouvel incident pendant 24 heures : les suivantes s’ajoutent à l’incident fermé. Quand le niveau d’un incident ouvert augmente, les notifications et automatisations au seuil plus élevé se déclenchent encore une fois pour lui.

Dans chaque liste d’incidents, vous pouvez cocher des lignes et choisir **Modification groupée** : **Définir l’état** (une note est obligatoire pour « atténué » et « risque accepté » ; une note vide n’efface pas les existantes), **Définir le niveau** (une détection ultérieure de niveau supérieur le relèvera) ou **Supprimer les incidents** (administrateurs uniquement, quel que soit l’état). Seuls les incidents que vous pouvez modifier sont changés. Si le problème d’un incident supprimé persiste, la prochaine détection en crée un nouveau – c’est un moyen de faire revérifier le portail.

Un incident est visible par ceux qui voient l’appareil et dont le profil active **Incidents** (par défaut, seulement l’administrateur). Les mots de passe des commandes sont masqués, mais les journaux peuvent contenir d’autres données sensibles.

### Changement des paquets installés

Le portail signale aussi un incident lorsque l'agent envoie une liste de paquets différente de la précédente (ajouts, suppressions, versions modifiées). Le niveau – ou « ne pas signaler » – se choisit dans la section **Réaction aux incidents** ; par défaut « faible ». Un incident ouvert par hôte regroupe les changements suivants, et l'historique complet se trouve dans l'onglet « Versions et logiciels » de l'hôte. Cet incident n'a pas besoin d'OpenSearch.

### Connexions du portail lui-même

Le portail et les agents relay se connectent aux appareils à chaque scan, si bien que les journaux SSH affichent sans cesse des connexions réussies comme `Accepted password for <utilisateur> from <adresse>`. Dans la section **Connexions du portail lui-même**, saisissez les adresses d'où partent le portail et les agents (une adresse IP ou un réseau CIDR par ligne, suivi éventuellement d'un espace et d'une description). Le portail les apprend aussi tout seul : une connexion réussie de l'utilisateur de scan pendant le scan de cet appareil par le portail (jusqu'à 5 minutes avant la fin du scan) ajoute l'adresse à la liste **Apprises automatiquement**. Les scans réseau du portail sont ignorés de la même façon : lorsque l’hôte du portail a auditd, un `nmap` lancé par le portail (scan réseau, scan approfondi, vérification de disponibilité) ne crée pas d’incident « HackTool Execution ». Seule compte exactement la même commande au même moment ; tout autre lancement d’un tel programme est signalé.

Une connexion réussie depuis une telle adresse avec l'utilisateur dont le portail ou un agent se sert pour scanner cet appareil ne crée pas d'incident, et l'analyse IA (générale et de l'incident) sait qu'il s'agit d'un scan normal. Les échecs de connexion depuis ces adresses et les connexions d'autres utilisateurs restent signalés. Fermez à la main les incidents déjà ouverts sur de telles connexions.

**Pourquoi une automatisation a agi ou non :** dans l’incident, onglet « Aperçu », la liste « Exécutions d’automatisation » se trouve en bas. Le lien ouvre l’exécution étape par étape.
