# Latence aller simple — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** la latence de chaque sens entre deux sondes, avec sa marge d'erreur, mesurée par l'écho TWAMP horodaté
à une horloge SYNTRAF synchronisée sur le serveur par le canal de contrôle.

**Architecture:** le serveur joint à chaque réponse à `AWAITING_COMMAND` ses instants T2/T3 (référence : sa
monotone + une origine fixée au démarrage) et une époque ; la sonde en tire une horloge SYNTRAF (monotone + base,
dérive, glissement borné, borne d'erreur). L'écho la porte dans un repère du bourrage ; l'émetteur calcule aller et
retour et les publie dans `SYNTRAF_LATENCY`. Alertes de référence, MOS par sens, carte et Grafana s'en servent.

**Tech Stack:** Python 3.14, bibliothèque standard côté sonde ; VictoriaMetrics (PromQL), Grafana, Flask.

**Spec:** `docs/superpowers/specs/2026-12-06-latence-aller-simple-design.md`

## Global Constraints

- Jamais l'horloge du système pour l'horloge SYNTRAF : `time.monotonic()` + base.
- Glissement des corrections ≤ 0,5 ms par seconde ; seuls sauts permis : la première synchronisation et un
  changement d'époque du serveur.
- Fenêtre d'estimation 600 s ; tranches de 10 s pour l'enveloppe basse ; dérive dès 300 s de données ; avant,
  incertitude de dérive 20 ppm ; « non synchronisée » 30 s après un changement d'époque et après 600 s sans échange.
- Borne d'une sonde = trajet retenu / 2 + incertitude de dérive × âge + 0,05 ms (+ écart restant à glisser).
- `OWD_RELIABLE` = 1 si `OWD_ERR_MS` ≤ max(1 ms, 10 % du plus petit des deux sens moyens).
- Aucun champ inventé : sans horloge des deux côtés, pas de champ `OWD_*` ; valeurs négatives publiées telles quelles.
- Compatibilité : sondes et serveurs 0.45.x anciens inchangés (RTT, MOS, alertes) ; réponse d'écho jamais plus
  grande que la requête.
- Commentaires et messages en français ; textes de l'interface en anglais, traduits dans `fr.json`.
- Fins de ligne des fichiers conservées ; Windows et Linux.

## Review Focus

1. Changement d'époque du serveur (redémarrage) pendant que des échos sont en vol : aucun sens aberrant publié
   (borne ou « non synchronisée » le couvre) — test dans la tâche 2.
2. Réflecteur synchronisé mais émetteur non (ou l'inverse) : RTT intact, aucun `OWD_*` — test dans la tâche 3.
3. Requête trop courte pour le repère (requête de 41 octets d'un émetteur tiers) : réponse sans repère, jamais plus
   grande — test dans la tâche 3.
4. Sonde qui perd le serveur 20 min : borne qui croît, puis plus de `OWD_*` — test dans la tâche 2.
5. Paire sans NAT (deux mesures du même sens) : le MOS et la carte prennent la plus petite marge — tests dans les
   tâches 4 et 5.

---

### Task 1: Référence du serveur et instants dans les réponses

**Files:**
- Modify: `lib/st_clock.py` (référence du serveur), `lib/st_mesh.py:111` (`sock_send`), `lib/st_mesh.py:1800`
  (`server_awaiting_commands`), `lib/st_mesh.py:2063-2067` (appel)
- Test: `lab/tests/test_clock.py`

**Interfaces:**
- Produces: `st_clock.server_now() -> float` (secondes : heure murale lue une fois à l'import + monotone écoulée) ;
  `st_clock.SERVER_EPOCH: str` (16 caractères hexadécimaux tirés au hasard à l'import) ;
  `sock_send(sckt, payload, command, clock_t2=None)` : si `clock_t2` n'est pas None, l'enveloppe JSON porte
  `"CLOCK": {"T2": clock_t2, "T3": server_now() lu juste avant json.dumps, "EPOCH": SERVER_EPOCH}` ;
  `server_awaiting_commands(..., clock_t2=None)` le passe à chacun de ses `sock_send` (NOP compris ; `send_config`
  de NEWCONFIG n'en porte pas).

- [ ] **Step 1: Tests rouges** — `test_server_now_is_monotonic_from_wall_origin` (deux lectures croissantes ; écart
  à `time.time()` < 1 s à l'import) ; `test_sock_send_adds_clock_when_given` (socket factice qui capture : JSON
  décodé a `CLOCK` avec `T2` donné, `T3 >= T2`, `EPOCH == st_clock.SERVER_EPOCH`) ; `test_sock_send_without_clock_
  is_unchanged` (pas de clé `CLOCK`) ; `test_awaiting_commands_nop_carries_clock` (aucune commande en file → NOP
  avec `CLOCK`).
- [ ] **Step 2:** `python -m pytest -q -p no:cacheprovider lab/tests/test_clock.py` → FAIL (attributs absents).
- [ ] **Step 3:** implémenter ; dans la boucle du serveur, `t2_ref = st_clock.server_now()` lu avec le `t2`
  existant (inchangé pour `server_track_clock`), passé en `clock_t2`.
- [ ] **Step 4:** même commande → PASS ; puis `lab/tests/test_mesh*.py` (protocole) → PASS.
- [ ] **Step 5:** commit `feat(horloge): le serveur joint T2/T3 et son époque à chaque réponse de commande`.

### Task 2: Horloge SYNTRAF de la sonde

**Files:**
- Modify: `lib/st_clock.py` (classe `SyntrafClock`, instance `SYNC`), `lib/st_mesh.py:993-1009`
  (`client_awaiting_command`), `lib/st_mesh.py:1863` (`server_track_clock` : état rapporté)
- Test: `lab/tests/test_clock.py`

**Interfaces:**
- Consumes: enveloppe `CLOCK` de la tâche 1.
- Produces: `class SyntrafClock` avec `add(t1, t2, t3, t4, epoch)` (t1/t4 : `time.monotonic()` de la sonde ; t2/t3 :
  référence du serveur), `now(mono=None) -> float | None`, `bound_ms(mono=None) -> float | None`,
  `synced(mono=None) -> bool` ; `st_clock.SYNC = SyntrafClock()`. `ClientClock.request()` ajoute
  `"SYNC": {"SYNCED": bool, "BOUND_MS": float | None}` ; le serveur le range sur `obj_client.syntraf_clock` et
  `lib/webui/st_status.py` l'expose (`syntraf_clock_synced`, `syntraf_clock_bound_ms`), affiché dans
  `lib/webui/templates/stats.html` à côté de l'écart.
- Algorithme (non déterminé par les tests seuls) : échantillon = (instant, écart = ((t2−t1)+(t3−t4))/2,
  trajet = (t4−t1)−(t3−t2)), trajet < 0 ou > 60 s écarté ; fenêtre 600 s ; enveloppe basse = l'échantillon de plus
  petit trajet de chaque tranche de 10 s ; dérive = pente des moindres carrés de l'enveloppe quand elle couvre
  ≥ 300 s (incertitude 2 ppm *mon choix*), sinon 0 avec incertitude 20 ppm ; échantillon retenu = celui de la
  fenêtre qui minimise trajet/2 + incertitude × âge ; écart visé(m) = écart retenu + dérive × (m − instant
  retenu) ; écart appliqué rattrape l'écart visé d'au plus 0,0005 × (m − dernière mise à jour) ; borne = trajet
  retenu/2 + incertitude × âge + 0,05 ms + |visé − appliqué|. Époque différente : fenêtre vidée, saut, non
  synchronisée 30 s.

- [ ] **Step 1: Tests rouges** (horloge factice : `mono` passé explicitement) —
  `test_offset_from_fastest_exchange` (échanges symétriques de trajets 5/1/3 ms, écart vrai 2,5 s → `now(m)` =
  m + 2,5 ± 0,001, borne ≈ 0,55 ms) ; `test_slew_never_exceeds_half_ms_per_second` (écart vrai passe de 0 à +10 ms
  à t=100 : `now` ne bouge que de ≤ 0,5 ms par seconde, rejoint en ~20 s, borne inclut l'écart restant) ;
  `test_drift_corrected_after_five_minutes` (dérive vraie +10 ppm sur 400 s : erreur de `now` < 0,2 ms à 400 s) ;
  `test_epoch_change_steps_and_unsyncs_30s` ; `test_unsynced_after_600s_without_exchange_and_bound_grows` (borne à
  m+60 > borne à m ; `synced()` faux à m+601) ; `test_not_synced_before_first_exchange` (`now()` None) ;
  `test_request_reports_sync_state` ; `test_status_exposes_syntraf_clock`.
- [ ] **Step 2:** `python -m pytest -q -p no:cacheprovider lab/tests/test_clock.py` → FAIL.
- [ ] **Step 3:** implémenter (verrou interne : appelée par le fil du canal et par les fils d'écho) ;
  `client_awaiting_command` prend t1/t4 à la monotone et appelle `SYNC.add` si la réponse porte `CLOCK` valide
  (nombres, époque chaîne ≤ 64).
- [ ] **Step 4:** même commande → PASS ; `lab/tests/test_status*.py` → PASS.
- [ ] **Step 5:** commit `feat(horloge): horloge SYNTRAF de la sonde, synchronisée sur le serveur`.

### Task 3: Écho horodaté à l'horloge SYNTRAF, aller et retour

**Files:**
- Modify: `lib/st_twamp.py` (constantes, `sender_packet`, `reflect`, `parse_reply`, `measure_once`, `_collect`,
  `Reflector._run`, nouvelle `owd_stats`)
- Test: `lab/tests/test_twamp.py`

**Interfaces:**
- Consumes: `st_clock.SYNC` (`now`, `bound_ms`, `synced`).
- Produces: `CLOCK_MARK = 0xC7`, `_CLOCK_FIELD = struct.Struct("!BI")` (repère, borne en µs plafonnée à
  0xFFFFFFFF) à l'octet `CLOCK_REQUEST_AT = 36` de la requête et `CLOCK_REPLY_AT = 46` de la réponse (après le
  nonce 16-31, le repère MTU 34-35 de la requête et 44-45 de la réponse) ; `sender_packet(seq, t, dscp=None,
  nonce=None, clock_bound_ms=None)` ; `parse_sender(pkt)["clock_bound_ms"]` ; `reflect(..., clock_bound_ms=None)`
  n'écrit le repère que si la réponse fait au moins `CLOCK_REPLY_AT + 5` octets ; `parse_reply(pkt)
  ["clock_bound_ms"]` (None sans repère) ; `owd_stats(samples) -> dict` où `samples` = [(aller_ms, retour_ms,
  erreur_ms)] → `OWD_FWD_MS/_MIN_MS/_MAX_MS`, `OWD_REV_MS/_MIN_MS/_MAX_MS` (arrondis à 3 décimales),
  `OWD_ERR_MS` (la plus grande erreur), `OWD_RELIABLE` (0/1) ; `{}` si `samples` est vide.
- Règles : émetteur synchronisé → T1 = `SYNC.now()` et repère avec sa borne ; sinon `time.time()` sans repère
  (comme aujourd'hui). Réflecteur : requête avec repère et `SYNC.synced()` → T2/T3 = `SYNC.now()` et repère avec sa
  borne ; sinon `time.time()`. Réponse avec repère et émetteur synchronisé à l'envoi → T4 = `SYNC.now()` à la
  réception ; aller = T2 − T1, retour = T4 − T3 (ms), erreur = borne émetteur + borne réflecteur. RTT inchangé.

- [ ] **Step 1: Tests rouges** — `test_clock_field_roundtrip` (requête marquée → `parse_sender` rend la borne) ;
  `test_reflect_adds_clock_only_when_it_fits` (requête de 41 octets → réponse ≤ 41 sans repère) ;
  `test_one_way_from_two_shifted_clocks` (deux `SyntrafClock` factices, réflecteur décalé : aller 7 ms, retour 3 ms
  sur un RTT de 10 → `owd_stats` les rend à 0,01 près) ; `test_no_owd_when_reflector_old_or_unsynced` (RTT
  présent, aucune clé `OWD_`) ; `test_no_owd_when_sender_unsynced` ; `test_reliable_threshold` (err 0,9 et sens
  3/4 ms → 1 ; err 2 et sens 5/6 → 0 ; err 2 et sens 30/40 → 1) ; `test_negative_one_way_published` ;
  `test_existing_fields_unchanged` (RTT, pertes, réordonnancement, DSCP, MTU pleine taille).
- [ ] **Step 2:** `python -m pytest -q -p no:cacheprovider lab/tests/test_twamp.py lab/tests/test_pmtu.py` → FAIL.
- [ ] **Step 3:** implémenter.
- [ ] **Step 4:** même commande → PASS ; `sh /tmp/dtest.sh lab/tests/test_twamp.py` (Linux, IP_RECVTOS) → PASS.
- [ ] **Step 5:** commit `feat(latence): aller et retour de l'écho à l'horloge SYNTRAF`.

### Task 4: Serveur — acceptation, alertes, MOS par sens

**Files:**
- Modify: `lib/st_baseline.py:41-58` (`METRICS`, explication du sens), `lib/st_quality.py:85-115`
  (`ONE_WAY`, `latest_one_way`, `enrich`), `lib/st_channel_guard.py` (si un contrôle de champs refuse)
- Test: `lab/tests/test_baseline.py`, `lab/tests/test_quality.py`, `lab/tests/test_channel_guard*.py`

**Interfaces:**
- Produces: `METRICS["owd_fwd"] = Spec("owd_fwd", "One-way delay (out)", " ms", "SYNTRAF_LATENCY_OWD_FWD_MS",
  "up", 10.0, 0.25, "MESH_GROUP,CLIENT,SERVER", "5m")` et `METRICS["owd_rev"]` (même chose, `"One-way delay
  (in)"`, `..._OWD_REV_MS`) ; `FLOW_LABELS["owd_fwd"] = ("SERVER", "CLIENT")` (le sens aller va de SERVER vers
  CLIENT), `owd_rev` garde CLIENT → SERVER ; `st_quality.latest_one_way(src, dst, now=None) -> float | None`
  (valeur fiable la plus récente de plus petite marge parmi celles de moins de 120 s).

- [ ] **Step 1: Tests rouges** — `test_guard_accepts_owd_fields` ; `test_owd_specs_and_direction_labels`
  (explication « A → B » juste pour fwd et rev) ; `test_mos_uses_reliable_one_way_of_flow_direction` (point
  `SYNTRAF_LATENCY` SERVER=A CLIENT=B, `OWD_FWD_MS`=40, `OWD_REV_MS`=5, fiable ; point `SYNTRAF` CLIENT=A
  SERVER=B → `RX_LATENCY_MS` = 40 ; flux B→A → 5) ; `test_mos_falls_back_to_rtt_half_when_unreliable` ;
  `test_mos_picks_smallest_error_of_two_measurements`.
- [ ] **Step 2:** `python -m pytest -q -p no:cacheprovider lab/tests/test_baseline.py lab/tests/test_quality.py` → FAIL.
- [ ] **Step 3:** implémenter.
- [ ] **Step 4:** même commande, plus `lab/tests/test_channel_guard*.py` → PASS.
- [ ] **Step 5:** commit `feat(latence): alertes et MOS par sens`.

### Task 5: Affichage, documentation

**Files:**
- Modify: `lib/st_live_map.py` (`one_way`, `read_metrics`, `GRADES`, `build`), `lib/webui/templates/live_map.html`,
  `lib/st_grafana_dashboards.py` (`per_flow(..., suffix="")`, matrice et courbes), `lab/grafana/dashboards/*.json`
  (régénérés), `lib/webui/translations/fr.json`, `docs/html/index.html`, `ROADMAP.md`
- Test: `lab/tests/test_live_map.py`, `lab/tests/test_dashboards.py`, `lab/tests/test_i18n.py`

**Interfaces:**
- Consumes: champs de la tâche 3 ; règle « plus petite marge » de la tâche 4.
- Produces: `st_live_map.one_way(vm, at=None) -> {"owd": {(src, dst): ms}, "owd_err": {...}, "owd_reliable":
  {...}}` (séries brutes `OWD_FWD_MS`/`OWD_REV_MS`/`OWD_ERR_MS`/`OWD_RELIABLE` sur 1 min, sens remis en src → dst,
  plus petite marge par sens), fusionné dans `read_metrics` ; `GRADES["owd"] = (50, 100, 150)` ; panneau de
  détail : « One-way delay 23.1 ms ± 0.4 », non fiable : grisé, « ± 9.8 ms (clock uncertain) ».
  Grafana : matrice « Latence aller simple · 1 min » (`per_flow("OWD", "avg_over_time", suffix="_MS")`), courbes
  aller/retour par paire avec la marge, variation (sens − `min_over_time` 1 h).

- [ ] **Step 1: Tests rouges** — `test_one_way_picks_smallest_error_per_direction` ; `test_build_details_owd_with_
  margin` ; `test_owd_matrix_and_curves_in_quality_dashboard` ; `test_per_flow_suffix` ; i18n (clés traduites).
- [ ] **Step 2:** `python -m pytest -q -p no:cacheprovider lab/tests/test_live_map.py lab/tests/test_dashboards.py lab/tests/test_i18n.py` → FAIL.
- [ ] **Step 3:** implémenter ; régénérer les tableaux du lab comme le fait le serveur ; documentation (section
  latence : principe, marge, limite de l'asymétrie sur le chemin du serveur, minutes après un démarrage) ;
  `ROADMAP.md` : case cochée.
- [ ] **Step 4:** même commande → PASS ; suite complète `python -m pytest -q -p no:cacheprovider lab/tests`.
- [ ] **Step 5:** commit `feat(latence): carte, Grafana et documentation de la latence aller simple`.

### Task 6: Validation dans le lab et calibrage

**Files:** aucun en principe ; `lib/st_twamp.py` (constante du seuil) si le calibrage le demande.

- [ ] **Step 1:** recette habituelle (ports avant, déploiement `/src` → `/app`, jeton, redémarrage par l'API,
  `POST /api/v1/updates`, code en service vérifié par `ps`).
- [ ] **Step 2:** sans netem : chaque sens publié, |aller − retour| petit, marges relevées (min, médiane, max) ;
  page d'état : sondes synchronisées.
- [ ] **Step 3:** netem en sortie de c1 vers l'adresse de c2 seulement (+20 ms) : c1 → c2 ≈ +20, c2 → c1 inchangé.
  Retiré.
- [ ] **Step 4:** netem en sortie de la passerelle Starlink (+20 ms) : STARLINK voit ≈ +10 dans chaque sens après la
  fenêtre, marge ≥ 10, non fiable. Retiré. File passagère (+50 ms pendant 2 min) : vue dans le bon sens.
- [ ] **Step 5:** redémarrage du serveur par l'API : aucun sens aberrant, resynchronisation en ~30 s.
- [ ] **Step 6:** fin de recette (ports identiques, carte, Grafana sans erreur, 0 ERROR, jeton révoqué, réglages
  rétablis) ; si les marges du lab montrent un seuil mal placé, ajuster la constante (test rouge d'abord) ;
  `QA/CHECKPOINT.md`.
