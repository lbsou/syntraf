# Sonde Windows sans droits admin — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `install.cmd -User -Server … -Token …` installe sans admin une sonde Windows qui démarre à l'ouverture de
session (raccourci Démarrage, sans fenêtre), se déclare « sortant seulement » au serveur, et le site syntraf-web propose
ce choix.

**Architecture:** la sonde annonce `NO_INBOUND` dans sa charge d'authentification ; le serveur garde les sondes
annoncées dans un ensemble en mémoire (`st_nat.NO_INBOUND`, indépendant de la config sur disque, qu'un réglage de
l'interface recharge) et toute lecture de « sortant seulement » passe par `st_nat.outbound_only(client)`. Côté poste,
`install.ps1` gagne un mode utilisateur (dossiers sous `%LOCALAPPDATA%`, raccourci Démarrage vers un lanceur `.pyw`
qui pose `SYNTRAF_BASE_DIR` puis exécute `app/syntraf.py` sous `pythonw.exe`). Le site lit dans le zip Windows si
l'installateur connaît `-User`.

**Tech Stack:** Python 3.14, PowerShell 5.1+, JavaScript du site (sans framework), pytest.

**Spec:** `docs/superpowers/specs/2026-12-07-sonde-sans-admin-design.md`

## Global Constraints

- Réponses, commentaires et messages d'installation en français ; textes de l'interface web en anglais avec leur
  traduction dans `lib/webui/static/i18n/fr.json` (vérifié par `lab/tests/test_i18n.py`).
- Protocole compatible avec les serveurs et sondes 0.45.x : clé de charge nouvelle et facultative, jamais exigée.
- Une installation admin (`install.cmd` depuis un terminal administrateur, sans `-User`) ne change pas.
- Aucune fenêtre de console visible lancée par la sonde dans une session ouverte.
- Fins de ligne conservées ; `.cmd` en CRLF ASCII ; `.ps1` en UTF-8 avec BOM (fait par `build_packages.py`).
- Tests : `python -m pytest -q -p no:cacheprovider lab/tests --ignore-glob='*_docker.py'` ; un commit par tâche, message
  terminé par `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` ; le crochet incrémente la version.
- Rien sur la production ; pas de push ni de publication sans accord de l'utilisateur.

## Review Focus

1. Profil utilisateur avec espace et accent (`C:\Users\Élodie Tremblay\AppData\Local`) : raccourci, lanceur `.pyw` et
   chemins dans `config.toml` doivent fonctionner (test dans la tâche 4).
2. Deux sondes sortant seulement dans un même mesh group : aucun flux entre elles, sans erreur (tâche 2).
3. Réinstallation : `-User` par-dessus une installation utilisateur garde l'identité ; `-User` refusé si une sonde
   admin est installée sur le poste ; installation admin inchangée (tâches 4 et 5).
4. `pythonw.exe` n'a ni stdout ni stderr : la sonde ne doit pas planter sur une écriture console (tâche 4, lanceur qui
   redirige vers un fichier ; vérifié en réel tâche 5).
5. Redémarrage du serveur pendant qu'une sonde annoncée est déconnectée : ses pairs reçoivent brièvement un flux vers
   elle ; aucun plantage, et sa reconnexion corrige (tâche 2, test de `note_no_inbound`).

---

### Task 1: Aucun processus enfant avec une fenêtre de console

**Files:**
- Modify: `lib/st_iperf.py:246` et `lib/st_iperf.py:330` (les deux `subprocess.Popen` d'iperf3), plus tout autre appel
  trouvé par le test
- Test: `lab/tests/test_no_console_window.py`

**Interfaces:**
- Produces: rien d'appelable ; garantie vérifiée par le test.

- [ ] **Step 1: Write the failing test** — `test_every_child_process_starts_without_a_console_window` : parcourt avec
  `ast` `syntraf.py` et `lib/*.py` ; pour chaque appel `subprocess.Popen/run/call/check_call/check_output`, exige un
  argument `creationflags=` ou un `**kwargs` (cas de `st_target_runners.py:66`). Liste d'exceptions explicite
  (`ALLOWED = {("lib/x.py", "fonction"): "raison"}`) seulement pour les appels qui ne s'exécutent que sous POSIX.
- [ ] **Step 2: Run** `python -m pytest -q -p no:cacheprovider lab/tests/test_no_console_window.py` — Expected: FAIL,
  liste contenant au moins `lib/st_iperf.py` (deux appels).
- [ ] **Step 3: Implement** — `creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)` sur chaque appel signalé (0
  hors Windows).
- [ ] **Step 4: Run** le même test puis `lab/tests/test_iperf*.py` — Expected: PASS.
- [ ] **Step 5: Commit** `fix(windows): iperf3 et les autres processus enfants sans fenêtre de console`.

### Task 2: Sonde « sortant seulement » annoncée au serveur

**Files:**
- Modify: `lib/st_nat.py` (ensemble et fonctions ci-dessous)
- Modify: `lib/st_mesh.py:810-826` (charge du client), `lib/st_mesh.py:1458` et le bloc de `note_capabilities` vers
  la ligne 1670 (serveur), nouvelle fonction `note_no_inbound` à côté de `note_capabilities` (ligne 1209)
- Modify (lectures de BEHIND_NAT → `st_nat.outbound_only`) : `lib/st_conf_validation.py:1603-1604`,
  `lib/st_flow_catalog.py:60,109`, `lib/st_disabled_flows.py:107,304`, `lib/st_reach.py:578`,
  `lib/st_diagnosis.py:261`, `lib/st_mesh_group_ops.py:1147,2202,2703`
- Modify: `lib/st_mesh_group_ops.py:1065-1068` (liste des clients : ajouter `NO_INBOUND`)
- Test: `lab/tests/test_no_inbound.py`

**Interfaces:**
- Produces (dans `lib/st_nat.py`) :
  - `NO_INBOUND: set[str]` — UID des sondes qui ont annoncé ne recevoir aucune connexion (serveur, mémoire).
  - `outbound_only(client: dict) -> bool` — `BEHIND_NAT` déclaré, ou `client["UID"] in NO_INBOUND`.
  - `config_no_inbound(client_section: dict) -> bool` — lit `CLIENT.NO_INBOUND` de la config d'une sonde : `True`
    pour le booléen TOML `true` ou les textes `"1"`, `"true"`, `"yes"` (casse ignorée) ; sinon `False`.
- Produces (dans `lib/st_mesh.py`) : `note_no_inbound(_config, generated, dict_of_clients, commands, uid,
  announced) -> list[str]` — met `NO_INBOUND` à jour ; si l'état change, `server_push_address_change(..., why="OUTBOUND
  ONLY")` et renvoie les pairs servis ; sinon `[]`. `announced` qui n'est pas exactement `True` vaut `False`.
- Charge du client : clé `'NO_INBOUND': True` ajoutée seulement quand `config_no_inbound(_config['CLIENT'])`.
- Liste des clients (`GET /api/v1/config/clients`) : champ `NO_INBOUND: bool` en plus de `BEHIND_NAT` (qui reste la
  valeur déclarée, éditable).

- [ ] **Step 1: Write the failing tests** dans `lab/tests/test_no_inbound.py` (s'inspirer des tests existants de
  `BEHIND_NAT` pour construire une config à deux ou trois sondes et appeler `generate_client_config_mesh`) :
  - `test_a_probe_announcing_no_inbound_gets_no_listener` : A et B non déclarées ; `NO_INBOUND = {"A"}` → aucun
    LISTENER dans la config générée de A ; A a un connecteur vers B ; B aucun connecteur vers A. Mêmes résultats que
    si A était déclarée `BEHIND_NAT = true`.
  - `test_two_announced_probes_measure_nothing_between_them` : `NO_INBOUND = {"A", "B"}` → aucun flux entre A et B,
    pas d'exception.
  - `test_note_no_inbound_pushes_only_on_change` : premier appel `True` → pairs connectés servis ; second `True` →
    `[]` ; `False` → retirée de `NO_INBOUND` et pairs servis ; `"true"` (texte) traité comme `False`.
  - `test_probe_greeting_announces_no_inbound` : `config_no_inbound({"NO_INBOUND": True})`, `"yes"` → True ;
    `{}`, `"false"`, `0` → False ; la charge de `client_send_auth` (capturer `sock_send` par monkeypatch) contient
    `NO_INBOUND: True` seulement si la config le demande.
  - `test_behind_nat_is_read_only_through_outbound_only` : recherche textuelle dans `lib/*.py` de
    `get("BEHIND_NAT")`, `get('BEHIND_NAT')`, `["BEHIND_NAT"]`, `['BEHIND_NAT']` ; autorisé seulement dans
    `st_nat.py` et dans le formulaire et la liste des clients de `st_mesh_group_ops.py` (lignes de `_apply_client_form`
    et de la liste, nommées dans la liste d'exceptions du test).
  - `test_clients_list_shows_announced_no_inbound` : la liste des clients renvoie `NO_INBOUND: True` pour une UID
    présente dans `st_nat.NO_INBOUND`, `BEHIND_NAT` restant `False`.
- [ ] **Step 2: Run** `python -m pytest -q -p no:cacheprovider lab/tests/test_no_inbound.py` — Expected: FAIL
  (`AttributeError: module 'lib.st_nat' has no attribute 'NO_INBOUND'`).
- [ ] **Step 3: Implement** les interfaces ci-dessus ; appeler `note_no_inbound(...)` juste après `note_capabilities`
  dans l'authentification serveur, dans son propre `try/except` journalisé comme celui de `note_capabilities` (jamais
  bloquant). Remplacer chaque lecture listée par `st_nat.outbound_only(c)` (`or nat_detected` gardé là où il existe).
  Docstring de `st_nat` : une ligne sur l'annonce.
- [ ] **Step 4: Run** le fichier, puis `lab/tests/test_reach*.py lab/tests/test_flow*.py lab/tests/test_nat*.py
  lab/tests/test_disabled_flows*.py` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(nat): une sonde peut annoncer qu'elle ne reçoit aucune connexion (sortant seulement)`.

### Task 3: Interface — « sortant seulement (annoncé par la sonde) »

**Files:**
- Modify: `lib/webui/templates/client_config.html:221-222,288,330`, `lib/webui/templates/mesh_group_config.html:327,494`
- Modify: `lib/webui/static/i18n/fr.json`
- Test: `lab/tests/test_i18n.py` (existant)

**Interfaces:**
- Consumes: champ `NO_INBOUND` de la liste des clients (tâche 2).

- [ ] **Step 1: Implement** — fiche client : si `!row.BEHIND_NAT && row.NO_INBOUND`, badge `bg-info` « outbound only
  (announced by the probe) » (titre : « Installed without administrator rights: opens no port, measures both
  directions itself ») ; le test d'accessibilité et son résultat traitent `NO_INBOUND` comme `BEHIND_NAT`. Mesh group :
  `outboundOnly` et la note « outbound only » prennent `c.BEHIND_NAT || c.NO_INBOUND`. Traductions françaises : « sortant
  seulement (annoncé par la sonde) », « Installée sans droits administrateur : n'ouvre aucun port, mesure elle-même les
  deux sens ».
- [ ] **Step 2: Run** `sh /tmp/dtest.sh lab/tests/test_i18n.py` — Expected: PASS ; puis contrôle de syntaxe JS des deux
  gabarits (extraction des `<script>` et `node --check`, comme pour B263).
- [ ] **Step 3: Commit** `feat(webui): sonde sortant seulement annoncée, dans la fiche client et le mesh group`.

### Task 4: Installateur Windows en mode utilisateur

**Files:**
- Create: `packaging/templates/syntraf-user.pyw` (lanceur)
- Modify: `packaging/templates/install.ps1`, `packaging/templates/uninstall.ps1`, `packaging/templates/README.txt` (ou
  le gabarit du README des paquets, à trouver dans `packaging/`), `packaging/build_packages.py` (ajouter le `.pyw` au
  zip de la sonde Windows)
- Test: `lab/tests/test_user_install.py`

**Interfaces:**
- Produces: `install.ps1 -User` et `uninstall.ps1 -User` (`[switch]$User`) ; fichier `$Prefix\syntraf-user.pyw` ;
  raccourci `SYNTRAF probe.lnk` dans `[Environment]::GetFolderPath("Startup")` ; `NO_INBOUND = true` dans `[CLIENT]` ;
  marqueur `$Prefix\USER_MODE` (vide) qui indique une installation utilisateur. Le site (tâche 6) détecte la
  présence de `[switch]$User` dans le `install.ps1` du zip.
- Lanceur : `pythonw.exe "<Prefix>\syntraf-user.pyw" "<dossier data>" -c "<config.toml>" -l "<journaux>"` — pose
  `SYNTRAF_BASE_DIR` = 1er argument, se place dans ce dossier, redirige `sys.stdout` et `sys.stderr` vers
  `<journaux>\console.log` (ajout, UTF-8) s'ils sont `None`, puis exécute `<Prefix>\app\syntraf.py` avec
  `runpy.run_path(..., run_name="__main__")` et `sys.argv` = `[chemin de syntraf.py, *arguments restants]`.

- [ ] **Step 1: Write the failing tests** dans `lab/tests/test_user_install.py` :
  - `test_user_launcher_sets_base_dir_and_runs_the_app` : dossier temporaire dont le nom contient un espace et un accent
    (`Élodie Tremblay`), faux `app/syntraf.py` qui écrit `os.environ["SYNTRAF_BASE_DIR"]`, `os.getcwd()` et `sys.argv[1:]`
    dans un fichier ; lancer `syntraf-user.pyw` avec `sys.executable` en sous-processus → valeurs attendues exactes.
  - `test_user_launcher_survives_without_console` : le faux `syntraf.py` fait `print("x")` et écrit sur `sys.stderr`
    après que le test a lancé le lanceur avec `stdout=DEVNULL, stderr=DEVNULL` et la variable de test
    `SYNTRAF_TEST_NO_CONSOLE=1` qui fait poser `sys.stdout = sys.stderr = None` au lanceur avant sa redirection →
    code 0, `console.log` contient « x ».
  - `test_install_ps1_user_mode` (statique, sur le texte du gabarit) : `[switch]$User` dans `param` ; chemins
    `LOCALAPPDATA` ; en mode utilisateur ni `Register-ScheduledTask` ni `icacls` vers `S-1-5-32-544` ; `NO_INBOUND = true`
    écrit ; `pythonw.exe` et `syntraf-user.pyw` dans le raccourci ; refus du rôle serveur et refus si
    `$env:ProgramData\SYNTRAF\probe\config.toml` ou la tâche « SYNTRAF probe » existe ; le message d'erreur sans admin
    et sans `-User` n'est plus levé (le mode utilisateur prend le relais).
  - `test_uninstall_ps1_user_mode` (statique) : `[switch]$User` ; retire le raccourci ; ne touche pas aux tâches
    planifiées en mode utilisateur ; arrête les processus sous `$Prefix`.
  - `test_windows_probe_zip_ships_the_user_launcher` : la liste des fichiers que `build_packages.py` met dans le zip de
    la sonde Windows contient `syntraf-user.pyw` (s'appuyer sur la fonction de construction testée par
    `test_packaging.py`).
- [ ] **Step 2: Run** `python -m pytest -q -p no:cacheprovider lab/tests/test_user_install.py` — Expected: FAIL.
- [ ] **Step 3: Implement**
  - `install.ps1` : `$userMode = $User -or (-not $admin -and -not $NoService)`. En mode utilisateur : rôle `probe`
    exigé ; refus si sonde admin présente (message : « Une sonde SYNTRAF est déjà installée en administrateur sur ce
    poste ; la désinstaller d'abord. ») ; `Prefix` par défaut `%LOCALAPPDATA%\Programs\SYNTRAF\probe`, `DataDir`
    `%LOCALAPPDATA%\SYNTRAF\probe` ; `NO_INBOUND = true` dans `[CLIENT]` (ajouté aussi à une config existante qui ne
    l'a pas) ; ACL de la config : utilisateur courant (`[Security.Principal.WindowsIdentity]::GetCurrent().User`) et
    SYSTEM ; raccourci via `WScript.Shell` `CreateShortcut` (cible `pythonw.exe`, arguments ci-dessus entre guillemets,
    dossier de travail = dossier data, `WindowStyle = 7`) ; marqueur `USER_MODE` ; arrêt des processus sous `$Prefix`
    avant remplacement (comme l'admin) ; avant de créer le raccourci, lancer `python.exe -c "import ssl"` et
    `iperf3v.exe --version` du préfixe : en cas d'échec, s'arrêter avec « La politique de ce poste empêche d'exécuter
    <programme> depuis votre profil (AppLocker, antivirus) : voir avec votre service informatique. » ; démarrage
    immédiat par `Start-Process` du raccourci. Le reste (Python, wheels,
    iperf3v, préservation de l'identité) suit le chemin admin. Message final : « Sonde installée pour <utilisateur> :
    elle démarre à chaque ouverture de session. »
  - `uninstall.ps1` : `-User` ou présence de `USER_MODE` sous le préfixe utilisateur → chemins utilisateur, arrêt des
    processus sous `$Prefix`, suppression du raccourci, puis le chemin existant (préservation / `-Purge`).
  - README des paquets : section « Sans droits admin (poste de travail) » : commande, limites (session ouverte, sortant
    seulement, serveur assez récent sinon cocher « Behind NAT » à la main), désinstallation.
- [ ] **Step 4: Run** le fichier de test, puis `lab/tests/test_packaging.py` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(windows): installation de la sonde sans droits admin (-User, raccourci Démarrage)`.

### Task 5: Validation réelle sur le poste (non administrateur)

**Files:** aucun fichier du dépôt ; tout dans `$CLAUDE_JOB_DIR/tmp/user-install/`.

- [ ] **Step 1:** construire les paquets dans un arbre de travail séparé (`git worktree add` de la branche dans
  `$CLAUDE_JOB_DIR/tmp/wt-user` puis `python packaging/build_packages.py`) ; extraire le zip de la sonde Windows.
- [ ] **Step 2:** dans le lab, client `POSTE_USER` (dynamique, **non** déclaré BEHIND_NAT) dans le mesh group
  `PERTES_NAS` avec `TRUENAS` ; relais `127.0.0.1:16531` du lab actif.
- [ ] **Step 3:** depuis cette session (non admin, vérifié par `IsInRole`), `.\install.cmd -User -Server 127.0.0.1
  -Token <jeton du lab> -ServerPort 16531 -Uid POSTE_USER`. Expected : raccourci présent dans Démarrage, processus
  `pythonw.exe` sous le préfixe utilisateur, aucun processus avec une fenêtre (`MainWindowHandle` nul pour pythonw et
  iperf3v), aucun port TCP en écoute de ces processus.
- [ ] **Step 4:** API du lab : `NO_INBOUND: true` pour `POSTE_USER` ; `topology/live?mesh_group=PERTES_NAS` : les deux
  sens `POSTE_USER` ↔ `TRUENAS` mesurés en 2 min.
- [ ] **Step 5:** arrêter les processus puis lancer le raccourci (`Start-Process` du `.lnk`) : la sonde revient (même
  chemin qu'à l'ouverture de session). Réinstaller par-dessus avec `-User` : identité gardée (pas de nouvelle demande
  d'approbation).
- [ ] **Step 6:** `.\uninstall.cmd -User -Purge` : raccourci, processus et dossiers retirés ; retirer `POSTE_USER` du
  lab. Consigner le résultat dans `QA/CHECKPOINT.md` (commit `docs(qa): …`).

### Task 6: Site syntraf-web — choix « sans droits admin »

**Files (dépôt `../syntraf-web`):**
- Modify: `tools/update_release.py` (champ `userInstall` dans `release.js`), `assets/app.js` (choix, commande, textes
  FR et EN), `index.html` si le choix y est déclaré
- Test: `tests/test_update_release.py`

**Interfaces:**
- Consumes: `[switch]$User` dans `install.ps1` du zip `syntraf-probe-<v>-windows-x86_64.zip` (tâche 4).
- Produces: `R.userInstall: bool` dans `release.js`.

- [ ] **Step 1: Write the failing tests** : `test_release_flags_user_install_when_the_windows_installer_supports_it`
  (zip factice dont `install.ps1` contient `[switch]$User` → `userInstall: true`) et
  `test_release_without_user_install` (sans le commutateur → `false`).
- [ ] **Step 2: Run** `python -m pytest -q -p no:cacheprovider tests` dans `../syntraf-web` — Expected: FAIL.
- [ ] **Step 3: Implement** — `update_release.py` lit le `install.ps1` du zip Windows de la sonde. `app.js` : si rôle
  sonde, Windows et `R.userInstall`, deux choix radio : « Administrateur (service, mesure en permanence) » / « Sans
  droits admin (poste de travail, mesure pendant la session) » (anglais : « Administrator (service, always measuring) »
  / « Without admin rights (workstation, measures while you are logged on) »). Sans admin : titre de l'étape 2
  « Installer, dans un terminal ordinaire (PowerShell ou invite de commandes) » ; commande `.\install.cmd -User -Server …
  -Token …` ; notes : mesure seulement pendant la session ; sortant seulement, elle mesure elle-même les deux sens ;
  serveur assez récent, sinon cocher « Behind NAT » dans la fiche de la sonde ; désinstallation `.\uninstall.cmd -User`.
  Choix admin par défaut.
- [ ] **Step 4: Run** les tests — Expected: PASS ; puis rendu dans Chrome headless (puppeteer-core) de `index.html` avec
  un `release.js` qui a `userInstall: true` : rôle sonde + Windows + sans admin → la commande contient `-User`, aucune
  erreur JS ; avec `userInstall: false` → pas de choix.
- [ ] **Step 5: Commit** dans `../syntraf-web` : `feat: choix d'une installation Windows sans droits admin` (pas de
  push : publié avec la release qui contient la tâche 4).
