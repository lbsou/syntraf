SYNTRAF : installation hors ligne
=================================

Ce package contient tout ce qu'il faut, sans accès Internet : Python, les dépendances, SYNTRAF et iperf3v.
Logiciels tiers (versions, licences, sources) : THIRD_PARTY_NOTICES.txt ; textes des licences installés dans
<préfixe>/app/licenses/.
macOS : iperf3 du système, 3.17 ou plus récent (brew install iperf3), en attendant iperf3v pour Mac.

Sonde
-----
Linux / macOS :  sudo ./install.sh --server <adresse du serveur> --token <jeton>
Windows       :  .\install.cmd -Server <adresse du serveur> -Token <jeton>        (en administrateur)

Le jeton est dans Server > Tokens de l'interface du serveur (ou affiché à l'installation du serveur). La sonde se
présente au serveur, qui l'admet et lui envoie ses flux.

Windows : une icône dans la zone de notification montre l'état de la sonde (vert : connectée et mesurant ;
orange : connexion ou reconnexion, ou aucun flux ; rouge : déconnectée depuis plus de 2 min ou refusée par le
serveur ; gris : la sonde ne tourne pas). Information seulement ; elle démarre à l'ouverture de session
(raccourci « SYNTRAF probe tray » du dossier Démarrage). Windows 11 range une nouvelle icône parmi les icônes
cachées (flèche ^) : la glisser dans la barre des tâches pour la garder visible.

Sans droits admin (poste de travail Windows géré) :
    .\install.cmd -User -Server <adresse du serveur> -Token <jeton>             (terminal ordinaire)
La sonde s'installe dans votre profil (%LOCALAPPDATA%\Programs\SYNTRAF\probe pour le code,
%LOCALAPPDATA%\SYNTRAF\probe pour la configuration, les données et les journaux), démarre à l'ouverture de votre
session (raccourci « SYNTRAF probe » du dossier Démarrage, sans fenêtre) et mesure tant que la session est ouverte.
Elle n'ouvre aucun port : elle annonce au serveur qu'elle ne reçoit aucune connexion et mesure elle-même les deux
sens (serveur 0.45.298 ou plus récent ; avec un serveur plus ancien, cocher Behind NAT dans sa fiche). Si la
politique du poste interdit d'exécuter des programmes depuis le profil (AppLocker, antivirus) ou les scripts
PowerShell, l'installation le dit : voir avec le service informatique. Désinstallation : .\uninstall.cmd -User.
Mises à jour : le serveur met à jour le code de la sonde (page Updates), mais pas son lanceur (superviseur), qui
n'est remplacé que par une réinstallation ; quand l'interface affiche REINSTALLATION NEEDED pour cette sonde, relancer
.\install.cmd -User avec le package d'une version plus récente (identité et configuration gardées).

Serveur
-------
Linux / macOS :  sudo ./install.sh
Windows       :  .\install.cmd                                                     (en administrateur)

Le serveur installe aussi VictoriaMetrics (les mesures, en local seulement) et Grafana (port 3000), déjà reliés :
source de données et tableaux de bord SYNTRAF provisionnés. --no-stack / -NoStack si vous avez déjà les vôtres.
L'installation affiche l'adresse de l'interface web, celle de Grafana, le jeton d'enrôlement des sondes et
l'emplacement des mots de passe admin initiaux.

Ports à ouvrir sur le serveur : 6531/tcp (sondes), 5000/tcp (interface web), 3000/tcp (Grafana).

Mise à jour : relancer le script d'installation d'une version plus récente ; la configuration et les données sont
gardées. Les sondes peuvent aussi être mises à jour depuis le serveur (page Updates).

Serveur réinstallé ou remplacé : il a une nouvelle clé et un nouveau jeton, et chaque sonde refuse un serveur dont la
clé a changé (elle mémorise la clé à sa première connexion). Sur chaque sonde, relancer l'installation avec l'adresse
et le nouveau jeton :
    sudo ./install.sh --server <adresse> --token <nouveau jeton>       (Windows : .\install.cmd -Server … -Token …)
La sonde oublie l'ancienne clé et se présente de nouveau ; l'approuver dans Configuration › Clients du serveur.

Désinstallation : ./uninstall.sh (ou .\uninstall.cmd) ; --purge / -Purge efface aussi configuration et données.
Réinstaller garde l'identité (clés, carnets) ; désinstaller sans --purge les met de côté dans <préfixe>/.syntraf-preserved (Windows : <préfixe>\.syntraf-preserved), remis en place par l'installation suivante.

Windows : install.cmd et uninstall.cmd lancent install.ps1 et uninstall.ps1 sans dépendre de la stratégie
d'exécution PowerShell. Un .ps1 extrait d'un zip téléchargé est refusé (« is not digitally signed ») ;
pour le lancer directement : powershell -ExecutionPolicy Bypass -File .\install.ps1 …

Emplacements
------------
                Linux                     macOS                          Windows
code            /opt/syntraf-<rôle>        /usr/local/syntraf-<rôle>       C:\Program Files\SYNTRAF\<rôle>
configuration   /etc/syntraf-<rôle>        /usr/local/etc/syntraf-<rôle>   C:\ProgramData\SYNTRAF\<rôle>
données         /var/lib/syntraf-<rôle>    /usr/local/var/syntraf-<rôle>   C:\ProgramData\SYNTRAF\<rôle>\data
journaux        /var/log/syntraf-<rôle>    /usr/local/var/log/...          C:\ProgramData\SYNTRAF\<rôle>\log
services        systemd / OpenRC           launchd                         tâches planifiées « SYNTRAF … »
                (serveur : syntraf-server, syntraf-victoriametrics, syntraf-grafana)
