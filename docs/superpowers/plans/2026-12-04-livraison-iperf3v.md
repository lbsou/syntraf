# Livraison d'iperf3v par la mise à jour à distance — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** une mise à jour de SYNTRAF apporte aux sondes l'iperf3v qui va avec, sans réinstallation, hors ligne comme
en ligne.

**Architecture:** des paquets iperf3v par plateforme (« bundles ») voyagent à côté du code : dans le paquet
d'installation du serveur et dans chaque release GitHub (manifeste signé). Le serveur annonce à chaque sonde, à
l'authentification et dans `UPDATE`, le bundle de sa plateforme, signé par sa clé ; la sonde le range dans le dossier
de sa release (sous-dossier versionné + pointeur, jamais de renommage d'un dossier en usage) et l'utilise à la place
du binaire de l'installation, si celui-ci est le binaire géré.

**Tech Stack:** Python 3.14 (bibliothèque standard côté superviseur/sonde), canal de contrôle TLS existant,
`packaging/build_packages.py`, GitHub releases.

**Spec:** `docs/superpowers/specs/2026-12-04-livraison-iperf3v-design.md`

## Global Constraints

- Plateformes : `linux-x86_64`, `windows-x86_64`, `macos-arm64` (rien pour une autre).
- Bundle : `iperf3v-<version>-<plateforme>.tar.gz`, contenu à plat (binaire `iperf3v` / `iperf3v.exe` + DLL).
  Index `iperf3v/index.json` : `{"version": "3.22.1-v4", "bundles": {plateforme: {"file", "sha256", "size"}}}`.
- Sur la sonde : `releases/<id>/iperf3v/<sha256[:12]>/` + `releases/<id>/iperf3v/current.json`
  (`{"sha256", "version", "dir"}`) ; jamais de renommage ni de suppression d'un dossier dont un iperf3 tourne.
- Géré : `realpath(IPERF3_BINARY_PATH) == realpath(<SYNTRAF_INSTALL_DIR>/../bin/iperf3v[.exe])`. Sinon (système,
  chemin à la main, `DISABLE`, vide) : rien ne change. La valeur du fichier de configuration n'est jamais réécrite.
- Signature : `st_identity.sign_release(clé, f"iperf3v-{version}-{plateforme}", sha256, size)` ; vérification avec
  la clé épinglée du serveur, comme une release.
- Un échec du bundle ne bloque jamais la mise à jour du code (WARNING + message de compte rendu).
- Bundle ≤ 32 Mo ; morceaux de 256 Ko (`RELEASE_CHUNK_BYTES`) ; nouvelle commande `GET_IPERF3V_CHUNK` dans
  `st_channel_guard` comme `GET_RELEASE_CHUNK`.
- `st_updater` (fichier du superviseur) n'est pas modifié.
- Compatibilité 0.45.4x dans les deux sens ; champs ajoutés seulement. Linux et Windows.
- Tests Windows : `python -m pytest -q -p no:cacheprovider lab/tests` (référence : 1700 passed). Pas de push SYNTRAF.

## Review Focus

1. Windows : un iperf3 en cours verrouille son exe et ses DLL — aucun renommage ni suppression du dossier en usage ;
   le nettoyage des anciens sous-dossiers ignore les refus — Task 1 et Task 4.
2. Mélange de versions : sonde ancienne + serveur nouveau (champ ignoré), sonde nouvelle + serveur ancien
   (acceptation sans charge utile, `UPDATE` sans `IPERF3V`) — Task 3 et Task 4.
3. Téléchargement interrompu au milieu d'un morceau (lien lent, coupure) : flux réaligné comme pour la release
   (session fermée), aucun fichier partiel laissé, aucun pointeur vers un dossier incomplet — Task 4.
4. Chemin non géré (iperf3 du système, chemin à la main, `DISABLE`) : jamais substitué, jamais téléchargé — Task 1
   et Task 4.
5. Les iperf3 laissés par le binaire précédent (installation ↔ release) sont retrouvés par `kill_strays` et
   `free_port` — Task 4.

---

### Task 1: module `lib/st_iperf3_bundle.py`

**Files:** Create `lib/st_iperf3_bundle.py` ; Test `lab/tests/test_iperf3_bundle.py`.
Bibliothèque standard seulement (le module sert au serveur et à la sonde).

**Interfaces (Produces):**
- `PLATFORMS = ("linux-x86_64", "windows-x86_64", "macos-arm64")` ; `platform_name(system=None, machine=None) -> str | None`
  (`Linux/x86_64|amd64`, `Windows/AMD64|x86_64`, `Darwin/arm64` ; autre → None).
- `read_index(directory) -> dict | None` (index valide seulement : version, fichiers existants, sha256 et taille
  conformes au fichier).
- `server_index(root_dir, install_dir) -> (directory, index) | (None, None)` : `iperf3v/` de la release en service,
  sinon celui de l'installation.
- `message_name(version, platform) -> str` (`iperf3v-<version>-<plateforme>`).
- `managed_path(install_dir, system=None) -> pathlib.Path` ; `is_managed(configured, install_dir) -> bool`.
- `current(release_dir) -> dict | None` (lit `current.json`, None si le dossier désigné ou le binaire manque).
- `effective_binary(configured, install_dir, release_dir) -> str` : binaire de la release si géré et présent,
  sinon `configured`.
- `binary_version(binary, timeout=10) -> str | None` (`--version`, première ligne, `iperf 3.22.1-v4` → `3.22.1-v4`).
- `install(archive_path, release_dir, sha256, version) -> str` : extraction sûre (mêmes règles que
  `st_release.safe_extract`, fichiers seulement, à plat) dans `iperf3v/<sha12>.tmp-<pid>/`, droits 755,
  `binary_version == version`, renommage en `<sha12>/`, puis écriture atomique de `current.json` ; lève
  `BundleError` sinon et retire le temporaire.
- `copy_from(src_release_dir, dst_release_dir, sha256) -> bool` (même bundle déjà installé : copie du sous-dossier
  et du pointeur).
- `cleanup(release_dir)` : supprime les autres sous-dossiers, en ignorant les refus (fichier en usage).

- [ ] **Step 1: Tests rouges** (fichiers temporaires, faux binaire = script qui imprime `iperf 3.22.1-v4` ; sous
  Windows un `.cmd`/`.exe` factice via `sys.executable -c`, ou monkeypatch de `binary_version`) :
  `test_platform_names`, `test_an_unknown_platform_has_no_bundle`, `test_an_index_with_a_wrong_digest_is_ignored`,
  `test_the_server_prefers_the_running_release_then_the_installation`, `test_managed_is_the_installation_binary_only`
  (système, chemin à la main, `DISABLE`, vide → False ; lien symbolique vers le binaire géré → True sous Linux),
  `test_the_effective_binary_is_the_release_one_when_managed`, `test_install_refuses_a_path_outside_and_links`,
  `test_install_refuses_a_binary_of_another_version` (rien laissé, pointeur inchangé),
  `test_install_switches_the_pointer_only_when_complete`, `test_copy_from_the_running_release`,
  `test_cleanup_keeps_the_current_dir_and_ignores_refusals`.
- [ ] **Step 2: Les voir échouer** : `python -m pytest -q -p no:cacheprovider lab/tests/test_iperf3_bundle.py`.
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4: Passer**, suite complète.
- [ ] **Step 5: Commit** `feat(iperf3v): paquets par plateforme, binaire géré et binaire effectif`.

### Task 2: paquetage — bundles dans le paquet du serveur et la release GitHub

**Files:** Modify `packaging/build_packages.py`, `lib/st_github_update.py` ; Test `lab/tests/test_packaging.py`,
`lab/tests/test_github_update.py`.

**Interfaces:**
- Consumes: format d'index (Global Constraints).
- Produces: `iperf3v_bundles() -> (version, {plateforme: Path})` (depuis les archives de la release du fork,
  empreintes `SHA256SUMS` vérifiées ; Linux aussi : `iperf3v-<v>-linux-x86_64.tar.gz` remplace la compilation
  locale `iperf3v_linux_static`, gardée seulement si elle sert ailleurs) ; paquet serveur : `payload/app/iperf3v/`
  (bundles + `index.json`) ; paquet sonde Linux : `payload/bin/iperf3v` tiré du même bundle ;
  `server_release` : bundles copiés dans `dist/` et champ `"iperf3v": {"version", "bundles": {...}}` dans le
  manifeste signé ; `st_github_update.apply(...)` : après `stage`, pour chaque bundle du manifeste, téléchargement,
  contrôle taille + sha256, écriture dans `<base>/releases/<id>/iperf3v/` avec `index.json` ; un échec → WARNING,
  la mise à jour continue (le serveur retombera sur les bundles de l'installation).

- [ ] **Step 1: Tests rouges** (téléchargements simulés) : `test_bundles_come_from_the_fork_release_with_checked_digests`,
  `test_the_server_package_carries_every_platform_bundle_and_its_index`,
  `test_the_linux_probe_package_takes_its_binary_from_the_bundle`,
  `test_the_signed_manifest_lists_the_bundles`, `test_a_github_update_stores_the_bundles_beside_the_staged_release`,
  `test_a_bad_bundle_does_not_stop_the_server_update`, `test_a_manifest_without_bundles_changes_nothing`.
- [ ] **Step 2: Les voir échouer.**
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4: Passer**, suite complète.
- [ ] **Step 5: Commit** `feat(paquets): bundles iperf3v dans le paquet du serveur et la release GitHub`.

### Task 3: serveur — annonce et téléchargement

**Files:** Modify `lib/st_mesh.py` (`server_auth`, envoi de `UPDATE`, nouveau `server_send_iperf3v_chunk`, routage
de `GET_IPERF3V_CHUNK`), `lib/st_channel_guard.py`, `lib/st_obj_cc_client.py` (`platform`, `iperf3_version`),
`lib/st_mesh_group_ops.py` (payload `UPDATE`) ; Test nouveau `lab/tests/test_iperf3_bundle_channel.py`.

**Interfaces:**
- Consumes: `st_iperf3_bundle.server_index`, `message_name`, `st_identity.sign_release`.
- Produces: `server_iperf3v_offer(_config, platform) -> dict | None`
  `{"PLATFORM", "VERSION", "SHA256", "SIZE", "SIGNATURE"}` ; message d'acceptation `"AUTHENTICATION SUCCESSFUL"`
  avec la charge `{"IPERF3V": offre}` (None si rien) ; `UPDATE` avec `"IPERF3V": offre` ; réponse
  `IPERF3V_CHUNK` `{"DATA", "EOF"}` ou `{"ERROR"}` (plateforme ou sha256 inconnus, taille > 32 Mo).

- [ ] **Step 1: Tests rouges** : `test_a_probe_gets_the_bundle_of_its_platform_only`,
  `test_an_unknown_or_missing_platform_gets_nothing`, `test_the_offer_is_signed_by_the_server_key`,
  `test_the_acceptance_carries_the_offer_and_an_old_client_still_accepts_it` (le client actuel ne lit que la
  commande), `test_update_carries_the_offer`, `test_chunks_rebuild_the_bundle_and_refuse_an_unknown_digest`,
  `test_the_guard_accepts_get_iperf3v_chunk`, `test_platform_and_iperf3_version_are_kept_on_the_client`.
- [ ] **Step 2: Les voir échouer.**
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4: Passer**, suite complète.
- [ ] **Step 5: Commit** `feat(canal): le serveur annonce et sert le bundle iperf3v de chaque sonde`.

### Task 4: sonde — binaire effectif, installation avec la release, rattrapage

**Files:** Modify `lib/st_mesh.py` (`client_send_auth` : `PLATFORM`, `IPERF3_VERSION` ; lecture de l'offre à
l'acceptation ; `client_command_update` : bundle après `stage` et avant `request_restart` ; rattrapage après la
réception de la configuration), `lib/st_conf_validation.py` (substitution du binaire effectif avant la validation du
chemin, côté sonde), `lib/st_children.py` (`kill_strays`/`free_port` : binaire de l'installation **et** binaire
effectif) ; Test `lab/tests/test_iperf3_bundle_probe.py`.

**Interfaces:**
- Consumes: Task 1 et Task 3.
- Produces: `client_iperf3v_fetch(_config, ssl_conn, offer, release_dir) -> str` (téléchargement par
  `GET_IPERF3V_CHUNK` vers un fichier temporaire de `releases/`, vérifications taille + sha256 + signature,
  `st_iperf3_bundle.install`, fichier temporaire toujours supprimé ; interruption au milieu d'un morceau : même
  traitement que la release — session fermée) ; `client_iperf3v_catch_up(_config, ssl_conn) -> bool` (géré, offre
  présente, sha256 ≠ celui de la release en service → fetch dans la release en service, puis
  `st_updater.request_restart(base)` ; True si une relance est demandée).

- [ ] **Step 1: Tests rouges** : `test_the_probe_announces_its_platform_and_iperf3_version`,
  `test_an_unmanaged_binary_is_never_replaced_nor_downloaded` (système, à la main, `DISABLE`),
  `test_the_configuration_uses_the_release_binary_when_managed`,
  `test_an_update_puts_the_bundle_in_the_new_release_before_switching` (copie si même sha256, sinon
  téléchargement), `test_a_failed_bundle_does_not_stop_the_update_and_is_reported`,
  `test_catch_up_downloads_into_the_running_release_and_asks_a_restart`,
  `test_catch_up_does_nothing_when_the_release_already_has_this_bundle`,
  `test_an_interrupted_download_leaves_no_file_and_closes_the_session`,
  `test_a_bad_signature_is_refused`, `test_strays_of_both_binaries_are_found`,
  `test_a_server_without_offer_changes_nothing` (acceptation `None`).
- [ ] **Step 2: Les voir échouer.**
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4: Passer**, suite complète.
- [ ] **Step 5: Commit** `feat(sonde): iperf3v livré avec la release et rattrapé à la connexion`.

### Task 5: page Mises à jour, documentation

**Files:** Modify `lib/st_mesh_group_ops.py` (lignes : `iperf3`), `lib/webui/templates/updates.html` (colonne
« iperf3 » ; carte « Release of this server » : version et plateformes des bundles ; phrase d'en-tête : iperf3v
n'est plus dans la liste des composants non mis à jour), `lib/webui/static/i18n/fr.json`, `docs/html/index.html`,
`ROADMAP.md` ; Test `lab/tests/test_updates_*.py` existant le plus proche ou `test_iperf3_bundle_channel.py`.

- [ ] **Step 1: Tests rouges** : `test_update_rows_show_the_iperf3_version` (« — » pour une sonde ancienne),
  `test_the_release_card_lists_the_iperf3v_bundles`.
- [ ] **Step 2: Les voir échouer.**
- [ ] **Step 3: Implémenter** ; `ROADMAP.md` : case « Remote updates deliver iperf3v too » cochée.
- [ ] **Step 4: Passer**, suite complète (dont i18n).
- [ ] **Step 5: Commit** `feat(mises à jour): version d'iperf3 par sonde ; documentation`.

### Task 6: validation dans le lab

- [ ] **Step 1:** relevé avant (ports iperf3 par sonde) ; sauvegarde de `/etc/syntraf/config.toml` et
  `config.toml.access.json` du serveur.
- [ ] **Step 2:** serveur « installé par paquet » simulé : bundles de la release iperf3v v3.22.1-v4 (Linux x86_64
  au moins) et `index.json` dans `/app/iperf3v/` ; déploiement du code (`docker cp`/copie depuis `/src`), jeton
  temporaire, `POST /api/v1/server/restart`, 5 sondes CONNECTED.
- [ ] **Step 3:** sonde gérée simulée sur c3 : binaire v2 copié en `/bin/iperf3v` (chemin géré pour `/app`),
  `IPERF3_BINARY_PATH = "/bin/iperf3v"` dans sa configuration ; mise à jour des sondes (`POST /api/v1/updates`).
  Attendu : c3 range le bundle dans sa release, ses iperf3 tournent sur `releases/<id>/iperf3v/<sha12>/iperf3v`
  (`readlink /proc/<pid>/exe`), version v4, page Mises à jour « 3.22.1-v4 » ; c1, c2, c4, c5 (non gérés) inchangés.
- [ ] **Step 4:** rattrapage : retirer le dossier `iperf3v/` de la release de c3, relancer sa session ; attendu :
  téléchargement, relance, binaire v4 de nouveau.
- [ ] **Step 5:** retour arrière : une release sans bundle (serveur sans `iperf3v/`) ne casse rien (binaire de
  l'installation, mesure continue).
- [ ] **Step 6:** carte 20/20, requêtes Grafana sans erreur, aucune ERROR, ports identiques ; c3 remis comme avant
  (chemin d'origine) ; jeton révoqué par son nom ; `QA/CHECKPOINT.md` ; commit `qa: validation lab de la livraison
  d'iperf3v`.
