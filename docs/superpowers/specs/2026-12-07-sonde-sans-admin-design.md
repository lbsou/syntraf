# Sonde Windows sans droits admin (mode utilisateur) — design court

## Intention
Faire tourner une sonde SYNTRAF sur un poste de travail d'entreprise où l'utilisateur n'est pas administrateur
(cas d'origine : le poste de travail de l'utilisateur au bureau). Le code de la sonde n'exige déjà aucun droit
(vérifié le 2026-12-07 : sondes lancées sous un compte ordinaire, Windows et Linux, mesures dans les deux sens) ;
c'est l'installation qui exige l'admin (Program Files, ProgramData, tâche planifiée SYSTEM, ACL des administrateurs).

## Objectifs
- `install.cmd -Server … -Token …` lancé **sans** admin installe une sonde qui fonctionne, sans question ni option.
- Elle démarre à chaque ouverture de session, sans fenêtre visible, et mesure tant que la session est ouverte.
- Elle mesure les deux sens sans port entrant (le pare-feu Windows d'un poste géré ne s'ouvre pas sans admin).
- Mises à jour depuis le serveur, comme les autres sondes.
- `uninstall.cmd` sans admin la retire proprement (garde l'identité sauf `-Purge`, comme aujourd'hui).

## Non-objectifs
- Mesurer quand personne n'est connecté (impossible sans service).
- Linux / macOS sans root (`install.sh --no-service --prefix` suffit pour l'instant) — choix de l'assistant.
- Serveur sans admin.
- Contourner AppLocker, WDAC ou un antivirus : si la politique du poste bloque Python ou iperf3v, l'installation le
  dit clairement et s'arrête.

## Anti-objectifs
- Fenêtres de console qui apparaissent sur le bureau (iperf3, ping…) : inacceptable sur un poste de travail.
- Changer le comportement d'une installation admin existante.

## Approches considérées
- A. Tâche planifiée à l'ouverture de session de l'utilisateur.
- B. Zip portable lancé à la main (pas de démarrage automatique).
- **C. Raccourci dans le dossier Démarrage de l'utilisateur — choisi par l'utilisateur.** Ne dépend pas du
  Planificateur de tâches (souvent restreint par stratégie de groupe en entreprise) ; aucune inscription système.
  Coût : si le superviseur s'arrête, rien ne le relance avant la prochaine ouverture de session.

## Décisions
1. **Détection** : `install.ps1` sans admin et sans `-NoService` passe en mode utilisateur (au lieu de refuser).
   Le commutateur `-User` force ce mode même depuis un terminal administrateur (c'est lui que le site affiche) ;
   `uninstall.cmd -User` retire une installation utilisateur (sans `-User` et sans admin : idem).
   Une installation admin reste identique. Une sonde déjà installée en admin sur le poste : refuser le mode
   utilisateur (deux sondes sur le même poste) avec un message clair.
2. **Emplacements** : code `%LOCALAPPDATA%\Programs\SYNTRAF\probe`, configuration, données et journaux
   `%LOCALAPPDATA%\SYNTRAF\probe` ; fichiers secrets lisibles du seul utilisateur (et SYSTEM).
3. **Démarrage** : raccourci `SYNTRAF probe.lnk` dans `shell:startup`, qui lance le superviseur avec `pythonw.exe`
   (aucune console). L'installation démarre aussi la sonde tout de suite. Instance unique : le fichier pid existant
   empêche un second lancement (raccourci + lancement manuel).
4. **Aucune fenêtre** : tout processus enfant lancé par la sonde sous Windows l'est avec `CREATE_NO_WINDOW` (dont
   iperf3 dans `lib/st_iperf.py`, qui ne le fait pas aujourd'hui).
5. **Sortant seulement** : l'installateur écrit `CLIENT.NO_INBOUND = true` ; la sonde l'annonce au serveur à la
   connexion ; le serveur la traite comme `BEHIND_NAT` pour générer les flux (c'est elle qui ouvre les deux sens),
   sans réglage manuel. La fiche du client indique « sortant seulement (annoncé par la sonde) ».
   Limite existante gardée : deux sondes sortant seulement ne se mesurent pas entre elles.
   Ancien serveur (qui ignore l'annonce) : il faut cocher BEHIND_NAT à la main ; le README le dit.
6. **Désinstallation** : arrête le superviseur et ses enfants (processus de l'utilisateur), retire le raccourci et le
   code ; identité mise de côté sauf `-Purge`.
7. **README** du paquet : une section « Sans droits admin (poste de travail) ».
8. **Site syntraf-web** (demandé par l'utilisateur) : pour une sonde Windows, un choix de plus,
   « Administrateur (service, mesure en permanence) » ou « Sans droits admin (poste de travail, mesure pendant la
   session) ». Sans admin : étape 2 « Installer, dans un terminal ordinaire », commande
   `.\install.cmd -User -Server … -Token …`, notes (mesure seulement pendant la session ; sortant seulement ; serveur
   assez récent) ; désinstallation `.\uninstall.cmd -User`. Textes en français et en anglais, comme le reste du site.
   Le choix n'apparaît que si la release affichée prend en charge le mode (version minimale dans `app.js`) : le site
   peut être publié avant ou après la release sans afficher une commande qui échouerait.

## Laissé au constructeur
Format exact de l'annonce dans la charge d'authentification (compatible avec les serveurs et sondes 0.45.x),
création du raccourci (WScript.Shell), arrêt des processus à la désinstallation, tests (installateur en
non-admin simulé, génération des flux pour une sonde qui annonce NO_INBOUND, absence de fenêtre).
