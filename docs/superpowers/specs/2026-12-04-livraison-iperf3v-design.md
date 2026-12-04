# Livraison d'iperf3v par la mise à jour à distance — conception

Deuxième projet de la v1.2 « LENS », décidé par l'utilisateur le 2026-12-04 après le hors d'ordre (qui a besoin
d'iperf3v ≥ 3.22.1-v4 sur chaque sonde).

## Intention

Aujourd'hui une sonde ne reçoit un nouvel iperf3v que si on relance son installation (`install.sh` / `install.ps1`) :
la mise à jour à distance ne transporte que le code (`lib/st_release.py`, `lib/st_github_update.py` le dit). Une
mesure qui dépend d'iperf3v (le hors d'ordre) reste donc vide sur toute sonde non réinstallée. But : qu'une mise à
jour de SYNTRAF (page Mises à jour, ou serveur mis à jour depuis GitHub puis diffusé aux sondes) apporte aussi
l'iperf3v qui va avec, sans réinstallation, hors ligne comme en ligne.

## État actuel (constaté)

- Release des sondes : une archive de code (profil client, ~250 Ko), la même pour toutes les plateformes, signée par
  la clé du serveur (`st_identity.sign_release`), téléchargée par morceaux de 256 Ko sur le canal de contrôle
  (`GET_RELEASE_CHUNK`), installée par le superviseur dans `<base>/releases/<id>/`, confirmée ou annulée
  (`st_updater`, `MAX_ATTEMPTS`, `CONFIRM_GRACE_S`).
- iperf3v : copié par l'installateur dans `<préfixe>/bin/` (Linux, macOS : `iperf3v` ; Windows : `iperf3v.exe` et
  ses DLL Cygwin) ; `GLOBAL.IPERF3_BINARY_PATH` (réglage du fichier seulement, `GLOBAL_FILE_ONLY`) le désigne.
  Paquet macOS : iperf3 du système (`build_packages.py`, `"iperf": None`).
- Tailles : Linux statique ~5 Mo (~2 Mo compressé) ; Windows ~9,5 Mo (3,5 Mo compressé).
- Serveur : paquet d'installation avec son propre iperf3v seulement ; mise à jour depuis GitHub : code seul,
  manifeste signé par la clé du projet (`syntraf-release-<v>.json` + `.sig`).
- Les sondes n'annoncent pas leur version d'iperf3.

## Approches (source des binaires côté serveur)

- A. Dans le paquet d'installation du serveur : hors ligne ; mais un serveur mis à jour depuis GitHub garde ses
  anciens binaires.
- B. Joints à chaque release GitHub de SYNTRAF, couverts par le manifeste signé : le serveur se met à jour puis
  transmet ; mais l'installation hors ligne n'aurait rien.
- **C (choisie par l'utilisateur) : les deux.** A pour l'installation, B pour les mises à jour depuis GitHub.

## Objectifs

1. **Paquets iperf3v par plateforme** (« bundles ») : `iperf3v-<version>-<plateforme>.tar.gz`, plateformes
   `linux-x86_64`, `windows-x86_64`, `macos-arm64` ; contenu à plat : le binaire (et les DLL pour Windows). Identité :
   version iperf3v + sha256 de l'archive. Construits par `packaging/build_packages.py` depuis la release du fork
   (`IPERF3V_TAG`), empreintes du fork vérifiées (`SHA256SUMS`). *Mon choix :* Linux aussi vient désormais de la
   release du fork (`iperf3v-<v>-linux-x86_64.tar.gz`, statique musl construit par sa CI) au lieu d'être recompilé
   localement : une seule source, une empreinte amont pour chaque plateforme. Les deux cibles Linux du paquet
   (`linux-x86_64`, `linux-musl-x86_64`) utilisent ce même bundle.
2. **Serveur, source A** : le paquet d'installation du serveur (toutes cibles) porte les bundles des trois
   plateformes ; ils sont rangés avec le code (`<racine du code>/iperf3v/`), hors de l'archive de code des sondes
   (liste blanche de `st_release` inchangée).
3. **Serveur, source B** : `build_packages.server_release` joint les bundles à la release GitHub et les ajoute au
   manifeste signé (`"iperf3v": {"version": …, "bundles": {plateforme: {"file", "sha256", "size"}}}`).
   `st_github_update.apply` les télécharge, vérifie taille et empreinte, et les range dans `iperf3v/` du dossier de
   la release du serveur qu'il installe (ils suivent la release du serveur, retour arrière compris). *Mon choix :*
   le serveur cherche ses bundles d'abord dans `iperf3v/` de la release en service, sinon dans celui du code de
   l'installation (`<préfixe>/app/iperf3v/`, source A) ; une release GitHub dont le manifeste n'a pas ce champ garde
   donc les bundles du paquet.
4. **Annonce aux sondes** (*mon choix*, d'après la relecture : `UPDATE` ne part plus vers une sonde à jour, il ne
   peut pas porter seul l'annonce). La sonde annonce sa plateforme à l'authentification (`PLATFORM` : système et
   architecture, à côté de `CAPABILITIES`). Le serveur lui répond, dans le message d'acceptation **et** dans
   `UPDATE`, le bundle de cette plateforme seulement : `{"version", "sha256", "size", "signature"}` (signature par la
   clé du serveur, comme la release). Plateforme sans bundle (Linux aarch64, plateforme inconnue, sonde ancienne
   sans `PLATFORM`) : rien n'est annoncé. Une sonde ancienne ignore le champ.
5. **Sonde, à l'installation d'une release** (code de la version qui reçoit `UPDATE`) : si son iperf3 est
   **géré** (point 7) et qu'un bundle est annoncé, le binaire est placé dans `releases/<id>/bin/` **après**
   `st_updater.stage()` et **avant** la demande de bascule (`request_restart`), par le code de l'enfant (*mon
   choix* : le superviseur, `st_updater`, ne change pas) : recopié depuis la release en service si même sha256,
   sinon téléchargé par morceaux (nouvelle commande `GET_IPERF3V_CHUNK`, mêmes règles que `GET_RELEASE_CHUNK`,
   y compris dans `st_channel_guard` ; bundle limité à 32 Mo), vérifié (taille, sha256, signature), extrait dans
   un dossier temporaire puis renommé. Aucun fichier partagé entre releases ; le retour arrière ramène l'ancien
   binaire ; rien n'est remplacé pendant qu'il tourne.
6. **Sonde, rattrapage** (première montée depuis une version qui ne connaît pas les bundles, release installée
   sans bundle, échec au point 5) : à chaque authentification, la version en service compare le bundle annoncé
   (sha256) à celui de sa release ; s'il diffère ou manque et que son iperf3 est géré, elle le télécharge dans son
   propre dossier de release (`releases/<id en service>/bin/`, dossier temporaire puis renommage ; l'ancien
   `bin/` n'est jamais écrasé pendant qu'il sert : nouveau nom, puis bascule), le valide, puis relance ses iperf3
   avec lui. C'est aussi ce qui couvre un nouvel iperf3v sans changement de code.
7. **iperf3 géré** : `IPERF3_BINARY_PATH` désigne le binaire de l'installation (`<préfixe>/bin/iperf3v[.exe]`,
   dossier frère de `app/`), comparé après `realpath` des deux côtés. Seul ce cas est remplacé ; un iperf3 du
   système ou un chemin choisi à la main ne l'est jamais. Binaire effectif : celui de la release en service s'il
   existe et est valide, sinon celui de l'installation. *Mon choix :* la substitution se fait au chargement de la
   configuration de la sonde, avant sa validation, et la valeur du fichier n'est jamais réécrite.
8. **Validation** : un binaire livré n'est utilisé qu'après un `--version` réussi qui annonce la version attendue.
   *Mon choix (relecture) :* un échec du bundle **ne bloque jamais** la mise à jour du code : la release bascule
   sans binaire, la sonde garde celui de l'installation et le signale (journal WARNING, compte rendu
   `UPDATE_STATUS` avec un message) ; le rattrapage réessaiera à la connexion suivante. Ainsi un mauvais bundle du
   serveur, ou une sonde atypique, ne peut pas empêcher les mises à jour, et la release n'entre pas dans `failed`.
9. **Visibilité** : chaque sonde annonce la version de son iperf3 effectif à l'authentification ; la page
   Mises à jour l'affiche par sonde (« — » pour une sonde ancienne).
10. **Documentation** et `ROADMAP.md`.

## Non-objectifs

- Le serveur ne met pas à jour son propre iperf3v (il ne mesure pas) : il ne fait que distribuer les bundles.

- Pas de remplacement de `<préfixe>/bin/` (le binaire de l'installation reste celui du dernier `install`).
- Pas de passage d'un iperf3 du système vers iperf3v ; pas de nouvelle plateforme (Linux aarch64…).
- Pas de livraison de Python, VictoriaMetrics ou Grafana.
- Le paquet macOS garde l'iperf3 du système (son activation est un point mineur noté à part) : un bundle macOS n'y
  sert donc qu'aux installations qui pointent déjà sur `<préfixe>/bin/iperf3v`.

## Anti-objectifs

- Une sonde qui perd sa mesure à cause d'un binaire livré (mauvaise plateforme, DLL manquante, binaire corrompu).
- Une dépendance entre releases (un dossier de release qui utilise le binaire d'un autre) : B119 l'a montré.
- Un binaire non signé exécuté par une sonde.
- Une mise à jour lente qui bloque le canal de contrôle : ~3,5 Mo à 64 kbit/s ≈ 7,5 min ; même découpage et même
  comportement d'interruption que la release de code (session fermée si le flux n'est plus aligné).

## Contraintes

- Compatibilité : sondes et serveurs 0.45.4x mélangés ; champs ajoutés seulement ; une sonde ancienne ignore les
  bundles, un serveur ancien n'en annonce pas.
- Le superviseur (`st_updater`, `SUPERVISOR_FILES`) ne change pas, ou seulement selon la règle de relève existante.
- Linux et Windows (DLL à côté de l'exe ; dossier de release en cours d'usage verrouillé sous Windows).
- Pas de push ni de publication SYNTRAF sans accord ; validation dans le lab (recette de la campagne).

## Laissé au constructeur

- Noms exacts des commandes et champs, découpage des modules (un module `st_iperf3_bundle` plutôt que grossir
  `st_mesh` / `st_updater`).
- Relance des iperf3 au rattrapage (mécanisme existant de redémarrage des flux).
- Format d'affichage de la version sur la page Mises à jour.
