# Paquets hors d'ordre des flux UDP — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** stocker et afficher (Grafana, live map) la part de paquets UDP hors d'ordre, sens par sens, à partir d'un
iperf3v qui la publie à chaque intervalle.

**Architecture:** iperf3v v3.22.1-v4 ajoute `out_of_order` aux intervalles UDP du récepteur ; la sonde le lit dans
`json_interval` et ajoute deux champs au point SYNTRAF ; le serveur les stocke tels quels (VictoriaMetrics) ; Grafana
et la live map les lisent comme les pertes.

**Tech Stack:** C (fork iperf3v, autotools, tests bash en netns), Python 3.14 (sonde, serveur), PromQL/MetricsQL,
JavaScript (Cytoscape) dans `lib/webui/templates/live_map.html`.

**Spec:** `docs/superpowers/specs/2026-12-04-hors-ordre-design.md`

## Global Constraints

- Champs : `RX_PACKET_OUT_OF_ORDER` (entier), `RX_PCT_OUT_OF_ORDER` (float, 0–100) ; métriques
  `SYNTRAF_RX_PACKET_OUT_OF_ORDER`, `SYNTRAF_RX_PCT_OUT_OF_ORDER`.
- Champ `out_of_order` absent, ou `packets == 0` : aucun des deux champs (jamais 0).
- Seuils : 0,5 / 2 / 5 % (`REORDER_STEPS` de Grafana ; live map `GRADES["ooo"] = (0.5, 2, 5)`).
- Fork : version `3.22.1-v4`, tag `v3.22.1-v4`, branche `fork/3.22.1`, dépôt `https://github.com/lbsou/iperf3v`.
  Publication du fork autorisée par l'utilisateur ; **aucun push du dépôt SYNTRAF**.
- Compatibilité : sondes et serveurs 0.45.4x mélangés ; iperf3 ESnet ou système sans le champ : rien ne casse.
- Réponses, commentaires et documentation en français ; chaînes d'interface en anglais + `fr.json`.
- Tests Windows : `python -m pytest -q -p no:cacheprovider lab/tests` (référence avant le plan : 1680 passed).
- Le crochet pre-commit incrémente la version à chaque commit.

## Review Focus

1. Binaire sans le champ (iperf3v v2, ESnet) : aucun champ hors d'ordre dans le point, et une case vide (pas 0 %)
   sur la carte et dans Grafana — Task 2 et Task 4.
2. Intervalle sans aucun paquet (perte totale) : pas de 0 % de hors d'ordre à côté de 100 % de pertes — Task 2.
3. Connecteur `--bidir` : le sens retour (`sum_bidir_reverse`) porte son propre `out_of_order` — Task 1 et Task 2.
4. Sens dont l'UDP est désactivé (flux désactivés) : la valeur hors d'ordre est masquée comme les pertes — Task 4.
5. Compteur supérieur aux paquets (rafale de retardataires d'un intervalle précédent) : pourcentage borné à 100 —
   Task 2.

---

### Task 1: iperf3v v3.22.1-v4 — `out_of_order` dans les intervalles UDP

**Files** (dans un clone du fork, hors du dépôt SYNTRAF : `C:\Users\L\Documents\Projets_PYTHON\iperf3v`,
branche `fork/3.22.1`) :
- Modify: `src/iperf_api.c` — somme d'intervalle (accumulation vers la ligne 4263, JSON vers la ligne 4330) et
  intervalle par flux (JSON vers la ligne 5030), réception UDP seulement (`sender: false`).
- Modify: `configure.ac` (AC_INIT) et `configure` (`PACKAGE_VERSION`, `PACKAGE_STRING`…) : `3.22.1-v4`.
- Modify: `PATCHLOG` (entrée `feature: json: out_of_order in UDP interval reports`), `RELNOTES.md` si le fork y
  décrit ses versions.
- Create: `iperf3v/tests/test_interval_out_of_order.sh`

**Interfaces:**
- Produces: JSON `-J` / `--json-stream`, événement `interval`, objets `streams[]`, `sum` et `sum_bidir_reverse`
  avec `sender: false` et protocole UDP : clé `out_of_order` (entier ≥ 0) = paquets reçus hors d'ordre pendant
  l'intervalle (`irp->interval_outoforder_packets`, somme sur les flux pour `sum`).

- [ ] **Step 1: Cloner et écrire le test réseau** (`test_interval_out_of_order.sh`, sur le modèle de
  `test_bidir_reorder.sh`, `netns.sh`) :
  - `netem_server delay 20ms 10ms` (réordonne) ; `run_client "$IPERF3V" -u -b 1M -l 200 -t 4 -R` : `jq` sur
    `.intervals[].sum.out_of_order` : toutes présentes, entières, somme > 0, et somme == `.end.streams[0].udp.out_of_order`
    (à ±0 près ; si l'omission ou l'arrondi d'intervalles le contredit, comparer à la somme des `streams[].out_of_order`).
  - même essai avec `-P 2` : `sum.out_of_order` == somme des `streams[].out_of_order` de chaque intervalle.
  - même essai avec `--bidir` : `.intervals[].sum_bidir_reverse.out_of_order` présent.
  - sans netem : toutes les valeurs à 0.
  - les intervalles émetteur (`sender: true`) n'ont pas la clé.
- [ ] **Step 2: Le voir échouer** :
  `docker run --rm --privileged -v <clone>:/src:ro debian:bookworm bash /src/iperf3v/tests/ci-linux.sh test_interval_out_of_order`
  Expected: FAIL (clé `out_of_order` absente des intervalles).
- [ ] **Step 3: Implémenter** : ajouter `out_of_order: %d` aux deux `iperf_json_printf` d'intervalle UDP récepteur
  (et l'accumulation `outoforder += irp->interval_outoforder_packets` dans la boucle de somme). La sortie texte ne
  change pas.
- [ ] **Step 4: Relancer le test** — Expected: PASS ; puis `ci-linux.sh` sans argument : tous les tests du fork
  passent.
- [ ] **Step 5: Commits du fork** : `feature: json: out_of_order in UDP interval reports` (code + test + PATCHLOG),
  puis `fork: version 3.22.1-v4` (configure.ac, configure, RELNOTES).
- [ ] **Step 6: Publier** : `git push origin fork/3.22.1` puis `git tag -a v3.22.1-v4 -m "iperf3v 3.22.1-v4"` et
  `git push origin v3.22.1-v4`. Attendre la CI `iperf3v-release.yml` (`"/c/Program Files/GitHub CLI/gh.exe" run
  watch -R lbsou/iperf3v`) ; Expected: release `v3.22.1-v4` avec les archives Linux, Windows, macOS et
  `SHA256SUMS`. Si la CI échoue : ne pas retagger en force sans le dire à l'utilisateur.

### Task 2: sonde et serveur — lire et stocker le hors d'ordre

**Files:**
- Modify: `lib/st_iperf3_readlog.py` (`json_interval`, `_parse_json`)
- Modify: `lib/st_influxdb.py` (`generate_json`, `save_to_server` : paramètre `out_of_order=None`)
- Modify: `lib/st_victoriametrics.py` (`INTEGER_FIELDS`)
- Test: `lab/tests/test_json_stream.py`, nouveau `lab/tests/test_out_of_order.py` (point et serveur)

**Interfaces:**
- Consumes: clé `out_of_order` de Task 1.
- Produces: `json_interval(...)` renvoie aussi `"out_of_order": int | None` ;
  `generate_json(values, _config, edge_type, edge_dict_key, packet_loss, packet_total, out_of_order=None)` ajoute
  `RX_PACKET_OUT_OF_ORDER` et `RX_PCT_OUT_OF_ORDER` seulement si `out_of_order is not None and packet_total > 0` ;
  `RX_PCT_OUT_OF_ORDER = min(100.0, 100.0 * out_of_order / packet_total)`, arrondi à 3 décimales.

- [ ] **Step 1: Tests rouges** :
  - `test_an_interval_gives_the_out_of_order_count` : `sum` récepteur avec `"out_of_order": 3, "packets": 200` →
    `m["out_of_order"] == 3`.
  - `test_the_return_stream_of_a_bidir_client_gives_its_own_out_of_order` (`sum_bidir_reverse`).
  - `test_an_interval_without_the_field_gives_none` (iperf3 ancien).
  - `test_the_point_carries_out_of_order_count_and_percent` : 3 / 200 → `RX_PACKET_OUT_OF_ORDER == 3`,
    `RX_PCT_OUT_OF_ORDER == 1.5`.
  - `test_no_out_of_order_fields_without_the_measure` (None) et `..._when_no_packet_arrived` (packet_total 0).
  - `test_out_of_order_percent_is_capped_at_100` (250 / 200 → 100.0).
  - `test_a_silence_point_has_no_out_of_order_fields` (`st_outage.loss_point`).
  - `test_the_out_of_order_count_is_written_as_an_integer` (`to_line_protocol` : `RX_PACKET_OUT_OF_ORDER=3i`).
- [ ] **Step 2: Les voir échouer** : `python -m pytest -q -p no:cacheprovider lab/tests/test_json_stream.py lab/tests/test_out_of_order.py` — Expected: FAIL (clé absente, paramètre inconnu).
- [ ] **Step 3: Implémenter** (lecture `rx.get("out_of_order")` → `int` ou None ; passage par `_parse_json` jusqu'à
  `save_to_server` ; `INTEGER_FIELDS` += `RX_PACKET_OUT_OF_ORDER`).
- [ ] **Step 4: Les voir passer**, puis la suite Windows complète — Expected: 0 échec.
- [ ] **Step 5: Commit** `feat(mesure): paquets hors d'ordre des flux UDP (iperf3v ≥ 3.22.1-v4)`.

### Task 3: Grafana — matrice et courbe

**Files:**
- Modify: `lib/st_grafana_dashboards.py` (tableau qualité : rangée « Ordre des paquets » ; tableau d'un flux :
  rangée « Évolution » ; `order_help`)
- Test: `lab/tests/test_dashboards.py`

- [ ] **Step 1: Tests rouges** :
  - `test_the_order_row_has_the_udp_out_of_order_matrix` : panneau titré « Hors d'ordre UDP · 1 min », expression
    contenant `SYNTRAF_RX_PCT_OUT_OF_ORDER` et passant par `current(...)` (flux attendus, comme les pertes), unité
    `percent`, seuils = `REORDER_STEPS`.
  - `test_the_echo_reorder_matrix_says_it_comes_from_the_echo` : titre « Réordonnés (écho) · 1 min ».
  - `test_the_flow_dashboard_plots_out_of_order_packets` : série « Paquets hors d'ordre par intervalle »
    (`SYNTRAF_RX_PACKET_OUT_OF_ORDER`).
  - `order_help` ne dit plus qu'iperf3 ne publie rien pendant un test continu ; il cite iperf3v ≥ 3.22.1-v4 et
    « vide : binaire iperf3 plus ancien ».
  - les identifiants de panneaux restent uniques (test existant).
- [ ] **Step 2: Les voir échouer** : `python -m pytest -q -p no:cacheprovider lab/tests/test_dashboards.py`.
- [ ] **Step 3: Implémenter** (nouvel identifiant libre dans chaque tableau).
- [ ] **Step 4: Passer**, suite complète — Expected: 0 échec.
- [ ] **Step 5: Commit** `feat(grafana): hors d'ordre UDP à côté du réordonnancement de l'écho`.

### Task 4: live map

**Files:**
- Modify: `lib/st_live_map.py` (`QUERIES["ooo"]`, `GRADES["ooo"]`, `TIMELINE["ooo"]`, `build` : `ooo_pct` et
  `grade["ooo"]` par sens, pire des deux sur le lien)
- Modify: `lib/webui/templates/live_map.html` (option `ooo` « Out of order » du sélecteur, `LABELS`, `FIELD`,
  unité, ligne « Out of order » du panneau de détail par sens), `lib/webui/static/i18n/fr.json` (« Hors d'ordre »)
- Test: `lab/tests/test_live_map.py`

**Interfaces:**
- Produces: direction `{"ooo_pct": float | None, "grade": {..., "ooo": ...}}`, lien `ooo_pct`, `grade["ooo"]`.

- [ ] **Step 1: Tests rouges** :
  - `test_each_direction_carries_its_out_of_order_share_and_grade` : 0,2 % → vert ; 3 % → orange.
  - `test_the_link_shows_the_worse_out_of_order_direction`.
  - `test_no_out_of_order_value_is_none_not_zero`.
  - `test_a_direction_with_udp_disabled_hides_out_of_order` (comme `loss_pct`).
  - `test_the_timeline_knows_out_of_order` (`TIMELINE["ooo"]`).
  - i18n : le test d'extraction existant passe avec la nouvelle chaîne traduite.
- [ ] **Step 2: Les voir échouer** : `python -m pytest -q -p no:cacheprovider lab/tests/test_live_map.py`.
- [ ] **Step 3: Implémenter** (requête : `avg by (CLIENT, SERVER, MESH_GROUP) (avg_over_time(SYNTRAF_RX_PCT_OUT_OF_ORDER[1m]))`).
- [ ] **Step 4: Passer**, suite complète — Expected: 0 échec.
- [ ] **Step 5: Commit** `feat(live map): hors d'ordre par sens`.

### Task 5: paquetage, lab, documentation

**Files:**
- Modify: `packaging/build_packages.py` (`IPERF3V_TAG = "v3.22.1-v4"`, commentaire macOS), `lab/config/lab.env`
  (`IPERF3_REF=v3.22.1-v4`), `lab/docker/Dockerfile` (valeur par défaut `IPERF3_REF`)
- Modify: `docs/html/index.html` (métriques, live map, Grafana : hors d'ordre ; versions iperf3v ; la livraison par
  la mise à jour arrive dans un projet suivant), `ROADMAP.md` (case « Out-of-order packets » cochée)
- Test: `lab/tests/test_bundle_versions.py` (inchangé s'il n'épingle pas la valeur courante ; sinon le mettre à jour)

- [ ] **Step 1:** modifier les versions ; `python -m pytest -q -p no:cacheprovider lab/tests/test_bundle_versions.py lab/tests/test_versions.py lab/tests/test_packaging.py` — Expected: PASS.
- [ ] **Step 2:** documentation et feuille de route.
- [ ] **Step 3: Commit** `chore: iperf3v 3.22.1-v4 (hors d'ordre par intervalle), documentation`.

### Task 6: validation dans le lab

- [ ] **Step 1:** `python lab/labctl.py` : reconstruire les images avec `IPERF3_REF=v3.22.1-v4` ; sur chaque sonde,
  `iperf3 --version` → `3.22.1-v4`. Relevé des ports iperf3 avant/après (recette de la campagne).
- [ ] **Step 2:** déployer le code (recette : `docker cp` des fichiers changés vers `/app`, `MSYS_NO_PATHCONV=1`,
  jeton temporaire, `POST /api/v1/server/restart`, 5 sondes CONNECTED).
- [ ] **Step 3:** réordonnancement provoqué sur un sens (`lab/lablib/faults.py`, `netem ... delay 20ms 10ms`
  vers une seule adresse) : `SYNTRAF_RX_PCT_OUT_OF_ORDER` > 0 sur ce sens dans VictoriaMetrics, ≈ 0 sur les autres ;
  même valeur dans la matrice Grafana et dans `GET /api/v1/topology/live` (`ooo_pct`) ; capture de la live map
  (puppeteer, métrique « Out of order »).
- [ ] **Step 4:** retirer netem ; aucune ligne ERROR dans les journaux ; ports identiques ; révoquer le jeton.
- [ ] **Step 5:** consigner le résultat dans `QA/CHECKPOINT.md` ; commit `qa: validation lab du hors d'ordre`.
