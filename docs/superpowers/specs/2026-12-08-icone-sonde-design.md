# Icône de la sonde dans la zone de notification (Windows) — conception

## Intention
Sur un poste où tourne une sonde SYNTRAF, la personne du poste voit d'un coup d'œil si la sonde tourne et mesure, et
pourquoi elle ne le fait pas. Décision de l'utilisateur (2026-12-08) : **information seulement** sur le service qui
tourne ; aucune action sur la sonde (ni pause, ni redémarrage) depuis l'icône.

## Approches considérées
- **Python + ctypes (Shell_NotifyIconW), fichier d'état écrit par la sonde** — retenue : aucune dépendance nouvelle
  (la sonde n'a que psutil, toml, cryptography), même interpréteur que la sonde, marche en service (SYSTEM) comme en
  mode utilisateur, aucun port local ouvert.
- pystray + Pillow : deux dépendances et des roues de plus dans chaque paquet, pour la même chose.
- Petit exécutable .NET : une chaîne de construction de plus, hors du projet.
- Port local (HTTP 127.0.0.1) interrogé par l'icône : une surface d'attaque locale pour de la lecture seule.

## Conception
### Sonde : `status.json`
- `lib/st_probe_status.py` : état de la session (connexion en cours, connectée, déconnectée, refusée), dernier
  problème, dernière livraison de mesures ; `write()` écrit `status.json` dans `SYNTRAF_DATA_DIR` (`<préfixe>\app` sous le superviseur) (écriture atomique, au
  plus toutes les 5 s), appelée à chaque passage du chien de garde de la sonde.
- Contenu, **sans secret** (le fichier hérite des droits de lecture du préfixe, Program Files, pour les utilisateurs) :
  `format`, `uid`, `server`, `version`, `pid`, `started_at`, `updated_at`, `state`, `state_since`, `problem`,
  `flows` {`sent`, `received`}, `backlog`, `delivered_at`.
- Points d'appel dans `lib/st_mesh.py` : début de session (connexion), authentification réussie (connectée),
  fin de session (déconnectée), refus d'authentification (refusée, avec « en attente d'approbation » ou la raison du
  serveur), échecs de connexion (nom introuvable, connexion refusée, serveur injoignable), lot de mesures confirmé.

### Icône : `syntraf-tray.pyw`
- Un fichier autonome lancé par `pythonw.exe` de l'installation à l'ouverture de session ; une seule instance par
  session (mutex `Local\SYNTRAF-tray`). Arguments : chemin de `status.json`, dossier des journaux.
- Toutes les 5 s, relit le fichier et met à jour l'icône :
  - vert : connectée et mesurant ;
  - orange : connexion en cours, reconnexion depuis moins de 2 min, ou connectée sans aucun flux ;
  - rouge : déconnectée depuis plus de 2 min, ou refusée par le serveur ;
  - gris : la sonde ne tourne pas (pas de fichier, ou fichier non rafraîchi depuis 30 s).
- Bulle : « SYNTRAF — <état> ». Menu (clic gauche ou droit) : lignes d'information grisées (sonde, serveur, état et
  depuis quand, problème, flux mesurés, mesures en attente, version), puis « Ouvrir le dossier des journaux » et
  « Quitter l'icône ». Aucune action sur la sonde.
- Notifications Windows aux changements : déconnectée (rouge), reconnectée (retour au vert), mise à jour installée
  (version changée), la sonde ne tourne plus (gris).
- Langue : français si la langue d'affichage de Windows est le français, sinon anglais.
- Icônes dessinées en mémoire (ICO 16×16 32 bits), aucun fichier d'image.

### Installation
- `install.ps1` copie `syntraf-tray.pyw` ; raccourci « SYNTRAF probe tray » dans le dossier Démarrage de
  l'utilisateur (mode utilisateur) ou de tous les utilisateurs (service), lancé tout de suite sans élévation.
- `uninstall.ps1` retire le raccourci et arrête l'icône.
- Arrêt des icônes (installation, désinstallation, toutes les sessions, B280 à B286) : `Stop-TrayIcons` pose
  `<préfixe>\syntraf-tray.stop` au contenu unique, renouvelé chaque demi-seconde ; l'icône le relit chaque seconde
  et n'obéit qu'à un fichier apparu ou changé pendant qu'elle tourne (un fichier resté d'une installation
  interrompue est sans effet ; ni horloge ni PID en jeu). Attente de 8 s, prolongée de 8 s par nouvelle icône,
  30 s au plus, puis Stop-Process. Limite assumée : une icône dont le premier relevé arrive plus de ~8 s après
  son apparition est arrêtée de force (icône fantôme jusqu'au survol de la zone de notification).
- Un raccourci n'est retiré que s'il lance cette installation ou une installation disparue ; une icône par
  fichier d'état (deux installations : deux icônes).

## Hors champ
Linux ; actions sur la sonde ; icône côté serveur.
