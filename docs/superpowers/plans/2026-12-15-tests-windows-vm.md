# Tests Windows sur la VM du lab — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** piloter la VM Windows du lab depuis le PC, y installer le code de l'arbre (paquet réel ou copie rapide) et
vérifier la sonde Windows par six scénarios `win`, qui deviennent une étape de la publication.

**Architecture:** `lab/lablib/winvm.py` (SSH/scp vers la VM, PowerShell encodé), `lab/lablib/labapi.py` (API du
serveur du lab avec un jeton temporaire), `lab/lablib/winpkg.py` (paquet de sonde Windows en cache), sous-commande
`labctl win`, scénarios `lab/scenarios/win/test_w*.py` marqués `win`.

**Tech Stack:** Python 3.14 (bibliothèque standard), OpenSSH du PC, PowerShell 5.1 dans la VM, pytest.

**Spec:** docs/superpowers/specs/2026-12-15-tests-windows-vm-design.md

## Global Constraints

- VM : `lb@192.168.3.142`, clé `~/.ssh/w11_ltsc_lab_ed25519` ; second compte (w2) : clé `~/.ssh/w11_ltsc_lab_user_ed25519`.
- Sonde de référence : UID `W11_LAB`, serveur `192.168.3.41`, port `16531`, jeton `LAB_TOKEN` lu dans
  `lab/config/lab.env` au moment de l'exécution (jamais écrit dans un fichier du dépôt ni dans un journal).
- Installation admin : `C:\Program Files\SYNTRAF\probe`, données `C:\ProgramData\SYNTRAF\probe`, tâche planifiée
  `SYNTRAF probe` ; sans admin : `%LOCALAPPDATA%\Programs\SYNTRAF\probe`, fichier `USER_MODE`.
- Paquet : `python packaging/build_packages.py --targets windows-x86_64 --roles probe` →
  `dist/syntraf-probe-<version>-windows-x86_64.zip`. Garder au plus deux `dist-*` dans `../syntraf-dist-archive/`.
- Scénarios : sautés (pas en échec) si VM injoignable, canal non publié sur le LAN ou écart d'horloge ≥ 60 s.
- Aucun démarrage ni arrêt de la VM par le code (courtier, accord de l'utilisateur).
- Lab partagé : marquer la session dans `QA/COORDINATION_SYNTRAF_B.md` avant les tâches qui touchent la VM ou le lab.
- Tests unitaires : `python -m pytest -q -p no:cacheprovider lab/tests --ignore-glob='*_docker.py'`.
- Commentaires et messages en français ; un commit par tâche (le crochet incrémente la version).

## Review Focus

1. Échec en plein scénario : la sonde de référence W11_LAB doit être réinstallée et reconnectée quand même (finaliseur).
2. Horloge de la VM laissée décalée après w4 : resynchronisation et vérification en `finally`.
3. Jeton d'API temporaire laissé sur le serveur du lab : révoqué en `finally`, même sur une exception.
4. Paquet en cache périmé : la clé du cache doit changer dès qu'un fichier livré change (empreinte `st_release.source_digest`).
5. VM éteinte ou SSH qui pend : chaque appel SSH a un délai, et `reachable()` faux mène à `skip`, jamais à un blocage.

---

### Task 1: Pilotage de la VM (`winvm`)

**Files:** Create `lab/lablib/winvm.py`, `lab/tests/test_winvm.py` (adresse de la VM : `topology.WIN_VM_IP`).

**Interfaces:**
- Produces : `VM_HOST = topology.WIN_VM_IP`, `VM_USER = "lb"`, `KEY = Path.home()/".ssh"/"w11_ltsc_lab_ed25519"` ;
  `reachable(timeout=1.0) -> bool` ; `encode_ps(script: str) -> str` (UTF-16LE base64, pour `-EncodedCommand`) ;
  `run(script: str, timeout: float = 120, user: str = VM_USER, key: Path = KEY) -> subprocess.CompletedProcess`
  (`ssh -i key -o BatchMode=yes -o ConnectTimeout=5 user@host powershell -NoProfile -EncodedCommand …`, sortie en
  texte) ; `ps(script, **kw) -> str` (lève `WinVMError` si code ≠ 0, message avec stderr) ; `put(local: Path, remote: str)`
  et `get(remote: str, local: Path)` (scp, mêmes options) ; `clock_skew_s() -> float` (heure UTC de la VM moins celle
  du PC, demi-aller-retour retranché) ; `install_state() -> dict` (`{"mode": "admin"|"user"|None, "version": str|None,
  "task": str|None}` lus dans la VM).

- [ ] **Step 1:** tests (subprocess simulé) : `test_encode_ps_roundtrip` (décodage UTF-16LE = script) ;
  `test_run_builds_batch_ssh_command` (argv contient `BatchMode=yes`, `-i`, `lb@192.168.3.142`, `-EncodedCommand`) ;
  `test_ps_raises_with_stderr_on_failure` ; `test_reachable_false_on_refused_port` (port local fermé) ;
  `test_clock_skew_uses_midpoint` (VM renvoie t, appel de 2 s → écart calculé au milieu) ;
  `test_install_state_parses_json` (sortie JSON de la VM → dict).
- [ ] **Step 2:** `python -m pytest -q -p no:cacheprovider lab/tests/test_winvm.py` — Expected : FAIL (module absent).
- [ ] **Step 3:** implémenter `winvm.py`.
- [ ] **Step 4:** même commande — Expected : PASS.
- [ ] **Step 5:** commit `feat(lab): pilotage de la VM Windows par SSH (winvm)`.

### Task 2: API du serveur du lab avec un jeton temporaire (`labapi`)

**Files:** Create `lab/lablib/labapi.py`, `lab/tests/test_labapi.py`.

**Interfaces:**
- Produces : `base_url() -> str` (HTTPS puis HTTP sur `127.0.0.1:18080`, celui qui répond, certificat non vérifié) ;
  `temporary_token(name="lab-win-tests")` gestionnaire de contexte : crée le jeton dans le conteneur
  (`docker.exec_("server", ["python", "-c", …])` avec `AccessStore('/etc/syntraf/config.toml.access.json')
  .create_token(name, "admin")`, valeur lue sur stdout) et le révoque en sortie (`revoke_token`), même sur exception ;
  un jeton du même nom resté d'une exécution interrompue est révoqué puis recréé ;
  `Api(token)` avec `get(path) -> dict`, `post(path, body: dict | None = None) -> dict`, `delete(path) -> dict`.

- [ ] **Step 1:** tests : `test_temporary_token_revoked_on_exception` (exec simulé : create puis revoke appelés,
  exception propagée) ; `test_temporary_token_replaces_a_leftover` (create répond 409 → revoke puis create) ;
  `test_api_sends_bearer_and_json` (urlopen simulé : en-tête `Authorization: Bearer …`, corps JSON).
- [ ] **Step 2:** lancer `lab/tests/test_labapi.py` — Expected : FAIL.
- [ ] **Step 3:** implémenter.
- [ ] **Step 4:** Expected : PASS.
- [ ] **Step 5:** commit `feat(lab): API du serveur du lab avec un jeton temporaire (labapi)`.

### Task 3: Paquets, déploiement et `labctl win`

**Files:** Create `lab/lablib/winpkg.py`, `lab/tests/test_winpkg.py`. Modify `lab/lablib/winvm.py`, `lab/labctl.py`,
`lab/tests/test_labctl_win.py`, `lab/README.md`.

**Interfaces:**
- Consumes : `winvm.run/ps/put`, `labapi`.
- Produces :
  - `winpkg.tree_digest(root) -> str` (`st_release.source_digest(root, "full")`) ; `winpkg.probe_zip(root) -> Path`
    (cache `lab/.wincache/<digest>/syntraf-probe-*-windows-x86_64.zip` ; sinon lance `build_packages.py` puis copie ;
    le `dist/` produit est déplacé selon la règle des deux archives) ; `winpkg.previous_release_zip() -> Path`
    (`gh release download` du zip Windows de la dernière release dans `lab/.wincache/releases/<tag>/`, empreinte
    vérifiée contre `SHA256SUMS`). `lab/.wincache/` ajouté à `.gitignore`.
  - `winvm.uninstall(purge: bool, user_mode=False)` ; `winvm.deploy_package(zip_path, uid="W11_LAB", user_mode=False,
    approve_key_change: Callable[[], None] | None = None)` (copie dans `C:\SYNTRAF-tests\`, extraction, `install.ps1
    -Server 192.168.3.41 -ServerPort 16531 -Token … -Uid …`) ; `winvm.deploy_fast(root)` (copie `lib/`, `syntraf.py`
    dans la release courante lue dans `releases/state.json`, redémarre la tâche) ; `winvm.restore_reference(api)` (paquet
    de l'arbre, approbation d'un éventuel changement de clé, attente de la connexion de W11_LAB, 180 s).
  - `labctl win status` (joignable, écart d'horloge, `install_state`, flux LAB_WIN) ; `labctl win deploy [--fast]
    [--package ZIP]`.

- [ ] **Step 1:** tests : `test_cache_key_changes_when_a_shipped_file_changes` (arbre temporaire minimal) ;
  `test_probe_zip_reuses_cache` (build simulé appelé une fois pour deux appels) ; `test_previous_release_rejects_bad_sha`
  ; `test_deploy_package_never_logs_the_token` (journal capturé sans la valeur du jeton) ;
  `test_labctl_win_status_offline` (VM injoignable → message « VM éteinte », code 0).
- [ ] **Step 2:** Expected : FAIL. **Step 3:** implémenter. **Step 4:** Expected : PASS.
- [ ] **Step 5 (VM allumée, lab `up --lan`) :** `python lab/labctl.py win deploy` puis `win status` — Expected :
  version de l'arbre installée, W11_LAB connectée, 6/6 flux LAB_WIN en moins de 3 min. Puis `win deploy --fast` après
  une modification anodine d'un commentaire dans `lib/` — Expected : redémarrage, reconnexion.
- [ ] **Step 6:** README (section « Tests Windows »), commit `feat(labctl): win deploy/status, paquet Windows en cache`.

### Task 4: Fixtures `win`, scénarios w1 et w6

**Files:** Create `lab/scenarios/win/conftest.py`, `lab/scenarios/win/test_w1_install.py`,
`lab/scenarios/win/test_w6_reinstall.py`. Modify `lab/pytest.ini` (marqueur `win`).

**Interfaces:**
- Produces (conftest) : fixture de session `win_ready` (skip si `not winvm.reachable()`, si
  `docker.published_control_address() != topology.LAN_HOST_IP`, si `abs(clock_skew_s()) >= 60`) ; fixture de session
  `api` (`labapi.temporary_token`) ; fixture `reference_restored` (finaliseur : `restore_reference(api)` même en échec) ;
  aide `wait_win_flows(api, n=6, timeout=180)`.

- [ ] **Step 1:** w1 `test_service_install_measures` : désinstallation `-Purge`, `deploy_package(probe_zip(root))`,
  approbation du changement de clé (`POST /api/v1/clients/pending/W11_LAB/approve`), tâche `SYNTRAF probe` en cours,
  W11_LAB connectée, 6 flux vivants.
- [ ] **Step 2:** w6 `test_reinstall_keeps_identity` (désinstallation sans `-Purge` puis réinstallation : aucune demande
  dans `GET /api/v1/clients/pending`, reconnexion) ; `test_purge_leaves_nothing` (`-Purge` : ni
  `C:\ProgramData\SYNTRAF\probe` ni `C:\Program Files\SYNTRAF\probe`, tâche absente).
- [ ] **Step 3:** `python -m pytest -q -p no:cacheprovider lab/scenarios/win -m win` VM éteinte — Expected : tout
  « skipped » avec la raison. VM allumée — Expected : PASS. Tout échec est d'abord classé (bug du produit → registre et
  campagne ; défaut du scénario → correction).
- [ ] **Step 4:** commit `test(lab): scénarios Windows w1 (installation) et w6 (réinstallation)`.

### Task 5: w2, installation sans droits d'administrateur

**Files:** Create `lab/scenarios/win/test_w2_user_mode.py`. Modify `lab/lablib/winvm.py` (`USER_KEY`,
`ensure_user_account()`), `lab/README.md`.

**Interfaces:** `winvm.ensure_user_account(name="syntraf_user")` : crée une fois un compte local standard (mot de passe
aléatoire non conservé), dépose la clé publique `w11_ltsc_lab_user_ed25519.pub` dans son `authorized_keys`
(générée sur le PC si absente) ; idempotente.

- [ ] **Step 1:** test unitaire `test_ensure_user_account_is_idempotent` (script PowerShell généré contient le test
  d'existence) ; Expected : FAIL puis PASS après implémentation.
- [ ] **Step 2:** scénario `test_user_mode_install_measures` : désinstallation admin, copie du paquet, `install.ps1
  -User` par le second compte, connexion et 6 flux ; `test_user_mode_uninstall_leaves_nothing`.
- [ ] **Step 3:** VM allumée — Expected : PASS ; la sonde de référence est rétablie après.
- [ ] **Step 4:** commit `test(lab): scénario Windows w2 (sans droits d'administrateur)`.

### Task 6: w3, mise à jour et retour arrière

**Files:** Create `lab/scenarios/win/test_w3_update.py`.

- [ ] **Step 1:** `test_update_from_previous_release` : `deploy_package(previous_release_zip())`, connexion, puis
  `POST /api/v1/updates` `{"CLIENTS": ["W11_LAB"]}` ; attendre dans `GET /api/v1/updates` la ligne W11_LAB
  `up_to_date` (600 s) ; `releases/state.json` : `previous` = release du paquet de départ ; 6 flux.
- [ ] **Step 2:** `test_broken_release_rolls_back` : dans la VM, copie de la release courante avec `syntraf.py`
  remplacé par un script qui sort aussitôt, archive + `st_updater.stage(...)` par l'interpréteur de l'installation,
  redémarrage ; attendre (`CONFIRM_GRACE_S` + marge) `state.json` : `current` revenue à la précédente, `failed` =
  release cassée ; connexion rétablie.
- [ ] **Step 3:** VM allumée — Expected : PASS.
- [ ] **Step 4:** commit `test(lab): scénario Windows w3 (mise à jour, retour arrière)`.

### Task 7: w4, diagnostic

**Files:** Create `lab/scenarios/win/test_w4_diagnosis.py`.

- [ ] **Step 1:** `test_selftest_runs` : `POST /api/v1/clients/W11_LAB/host-selftest` (durée courte), attendre un
  nouveau résultat dans `GET …/host-selftest` (`history`), verdict `ok` ou `warn`, jamais `fail`.
- [ ] **Step 2:** `test_healthy_probe_has_no_failed_check` : `GET /api/v1/clients/W11_LAB/diagnosis` → `failed` est
  `None` ou un contrôle `warn`/`info` ; le contrôle `local` existe et n'est pas `skip` (compteurs Windows reçus).
- [ ] **Step 3:** causes provoquées (paramétré) : pause (`POST …/pause` → `failed == "paused"`, puis `…/resume`) ;
  horloge (+600 s dans la VM → `failed == "clock"` ou `"session"` selon la preuve de clé : le test exige que la cause
  nommée soit l'une des deux et que le texte cite l'horloge si `session`) ; écouteur iperf3 tué (→ `listeners` en échec
  ou retour à `ok` après relance automatique). Remise en état en `finally` (resume, `w32tm /resync /force`, écart < 5 s).
- [ ] **Step 4:** VM allumée — Expected : PASS ; un diagnostic qui nomme la mauvaise cause est un bug du produit.
- [ ] **Step 5:** commit `test(lab): scénario Windows w4 (diagnostic)`.

### Task 8: w5, robustesse

**Files:** Create `lab/scenarios/win/test_w5_resilience.py`.

- [ ] **Step 1:** `test_killed_iperf3_comes_back` (`Stop-Process iperf3*` → 6 flux en 180 s) ;
  `test_killed_probe_restarts` (processus Python de la release tué → superviseur relance, reconnexion) ;
  `test_windows_reboot` (`Restart-Computer -Force`, attente SSH 300 s, tâche relancée, 6 flux).
- [ ] **Step 2:** VM allumée — Expected : PASS.
- [ ] **Step 3:** commit `test(lab): scénario Windows w5 (arrêts brutaux, redémarrage)`.

### Task 9: Porte de publication et documentation

**Files:** Modify `lab/README.md`, `QA/CHECKPOINT.md`, mémoire `publish-check-old-install-update.md`.

- [ ] **Step 1:** README : déroulé complet (`up --lan`, `win deploy`, `pytest lab/scenarios/win -m win`, durée mesurée).
- [ ] **Step 2:** mémoire de publication : étape « scénarios Windows, VM allumée par le courtier ; si impossible,
  l'utilisateur décide ».
- [ ] **Step 3:** passe complète `pytest lab/scenarios/win -m win` — Expected : PASS, durée notée (cible < 30 min) ;
  suite unitaire verte.
- [ ] **Step 4:** commit `docs(lab): scénarios Windows dans la publication`.

Après ce plan : campagne de chasse aux bugs Windows selon la compétence bug-hunting-campaign (zones de la conception
§5.4), en mode `--fast` pour itérer et confirmation en mode paquet.
