# MTU du chemin — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** mesurer la MTU du chemin de chaque sens par l'écho TWAMP (DF, recherche dichotomique), l'afficher, et
alerter sur une baisse et sur la fragmentation des flux mesurés.

**Architecture:** un module pur `lib/st_pmtu.py` (options DF, paquets, recherche, points) ; `lib/st_twamp.py` sonde
(boucle de sondage par cible, à côté de la boucle d'écho) et réfléchit (réponse pleine taille sur demande, jamais plus
grande que la requête) ; le serveur accepte la mesure `SYNTRAF_PMTU`, juge les baisses (alertes de référence) et la
fragmentation (règle absolue) ; Grafana, live map et documentation.

**Tech Stack:** Python 3.14 bibliothèque standard (sockets UDP), MetricsQL, Grafana JSON, JavaScript de la live map.

**Spec:** `docs/superpowers/specs/2026-12-04-mtu-chemin-design.md`

## Global Constraints

- Tailles en **octets de paquet IP** ; charge UDP = taille − 28. Bornes : 576 à 1500. Cadence 600 s, décalage
  aléatoire initial ∈ [0, 600 s) par cible. 3 essais par taille, attente d'une réponse 1 s, 50 ms entre deux envois.
- Constantes DF codées en dur : Linux `IP_MTU_DISCOVER = 10`, `IP_PMTUDISC_PROBE = 3` ; Windows `IP_DONTFRAGMENT =
  14` ; macOS `IP_DONTFRAG = 28`. Erreur d'envoi `EMSGSIZE` / `WSAEMSGSIZE` (10040) = trop gros.
- Requête de sondage : bourrage à partir de l'octet 34 : `(0xA7, flags)` ; flag `0x01` = réponse pleine taille
  demandée. Réponse d'un réflecteur qui sait : octets 44-45 = `(0xA7, 0x01)` ; taille de la réponse = taille de la
  requête (jamais plus ; jamais plus de `MAX_PACKET` = 1500 de charge). Requête non marquée : comportement actuel
  (réponse ≤ 64).
- Mesure `SYNTRAF_PMTU`, étiquettes `MESH_GROUP`, `SERVER` (sonde qui mesure), `CLIENT` (pair), `SRC` (émetteur du
  sens), `DST` (récepteur), `CAPPED` (`"0"`/`"1"`) ; champ `BYTES` (entier). Pas de point pour un sens non mesuré.
- Alerte de baisse : `Spec("mtu", "Path MTU", " B", 'SYNTRAF_PMTU_BYTES{CAPPED!="1"}', "down", 8.0, 0.0,
  "MESH_GROUP,SRC,DST", "30m")` ; dans les alertes, `SRC` → `CLIENT`, `DST` → `SERVER` (affichage, maintenance).
- Alerte de fragmentation : métrique `mtu_fragmentation`, `BYTES` (non `CAPPED`, dernière valeur sur 30 min) <
  `SYNTRAF_GROUP_PACKET_SIZE` du mesh group + 28, si ce seuil ≤ 1500.
- Compatibilité 0.45.4x : réflecteur ancien = sens retour non mesuré ; serveur ancien écarte `SYNTRAF_PMTU`.
- Tests Windows : `python -m pytest -q -p no:cacheprovider lab/tests` (référence 1767 passed) ; image du lab :
  `sh /tmp/dtest.sh <fichiers>`. Pas de push.

## Review Focus

1. Perte de paquets confondue avec « trop gros » (3 essais ; une perte totale de l'écho = pas de point) — Task 1.
2. Amplification : aucune réponse plus grande que sa requête, même marquée, même tronquée, même > 1500 — Task 2.
3. Le sondage ne fausse pas l'écho (socket, numéros et fil à part ; échos de sondage hors des statistiques) —
   Task 2.
4. Sens retour plafonné par l'aller publié `CAPPED="1"` et absent des alertes — Task 1 et Task 3.
5. Alerte de baisse sur le bon sens (SRC → DST affiché, fenêtre de maintenance du bon flux) et qui ne se ferme pas
   sur un sondage manqué — Task 3.

---

### Task 1: `lib/st_pmtu.py` (module pur)

**Files:** Create `lib/st_pmtu.py` ; Test `lab/tests/test_pmtu.py`.

**Interfaces (Produces):**
- `MIN_IP, MAX_IP, HEADERS = 576, 1500, 28` ; `PROBE_INTERVAL_S = 600` ; `TRIES = 3` ; `REPLY_TIMEOUT_S = 1.0`.
- `df_options(system=None) -> list[(level, opt, value)] | None` (None : plateforme sans DF).
- `df_socket(dscp, system=None) -> socket.socket | None` (TOS + DF ; None si l'option est refusée).
- `is_too_big(exc) -> bool` (`EMSGSIZE`, `WSAEMSGSIZE`).
- `probe_packet(seq, ip_size, dscp, full_reply) -> bytes` (paquet TWAMP de charge `ip_size − 28`, repère à 34).
- `wants_full_reply(pkt) -> bool` ; `full_reply_mark(reply) -> bool`.
- `search(try_size, low=MIN_IP, high=MAX_IP, tries=TRIES) -> int | None` : `try_size(n) -> "ok" | "big" | "lost"` ;
  « big » immédiat, « lost » répété `tries` fois = trop gros ; None si même `low` échoue ; recherche dichotomique.
- `points(target, out_bytes, in_bytes, in_capped, utime) -> list[dict]` (0, 1 ou 2 points `SYNTRAF_PMTU`).

- [ ] **Step 1: Tests rouges** : `test_df_options_per_platform` (Linux (0, 10, 3), Windows (0, 14, 1), Darwin
  (0, 28, 1), inconnu None), `test_emsgsize_is_too_big_on_every_system`, `test_probe_packet_has_the_requested_ip_size_and_mark`,
  `test_an_old_style_packet_does_not_ask_a_full_reply`, `test_search_finds_the_largest_size_that_passes` (seuil 1400
  → 1400 ; 1500 → 1500 ; seuil 576 → 576 ; rien → None), `test_a_loss_is_retried_before_concluding_too_big`
  (pertes aléatoires 30 % sous le seuil, 200 tirages avec graine fixe → toujours le seuil ou au plus 8 octets en
  dessous), `test_points_are_one_per_measured_direction` (out seul ; out + in ; in plafonné → `CAPPED="1"` ;
  `SRC`/`DST` orientés ; `SERVER` = sonde qui mesure), `test_no_point_without_measure`.
- [ ] **Step 2: Les voir échouer** : `python -m pytest -q -p no:cacheprovider lab/tests/test_pmtu.py`.
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4: Passer** ; suite complète.
- [ ] **Step 5: Commit** `feat(pmtu): sondage de la MTU du chemin, module pur`.

### Task 2: écho — réflecteur pleine taille et boucle de sondage

**Files:** Modify `lib/st_twamp.py` (`reflect`, `Reflector` : DF sur sa socket, réponse pleine taille ;
`targets` : `bidir` ; `Manager` : une boucle de sondage par cible, même événement d'arrêt ; `probe_size`,
`measure_pmtu`) ; Test `lab/tests/test_twamp.py` (+ cas en boucle locale).

**Interfaces:**
- Consumes: Task 1.
- Produces: `reflect(pkt, received, sent, seq, ttl=255, received_tos=None)` : si `wants_full_reply(pkt)`, réponse
  = `len(pkt)` octets avec repère ; sinon inchangée. `probe_size(target, port, ip_size, full, sock_factory=...)
  -> "ok" | "big" | "lost"` ; `measure_pmtu(target, port) -> (out, in, in_capped)` : aller par requêtes non
  marquées ; si `target["bidir"]`, petite requête marquée (capacité), puis balayage marqué borné par `out`.

- [ ] **Step 1: Tests rouges** : `test_a_marked_request_gets_a_reply_of_its_own_size_never_more`,
  `test_an_unmarked_request_still_gets_a_small_reply`, `test_a_marked_request_above_max_packet_is_ignored`,
  `test_targets_know_the_nat_pairs` (`bidir`), `test_measure_pmtu_on_loopback` (réflecteur réel sur 127.0.0.1,
  `allowed=None` : out = 1500, in = 1500 `CAPPED` pour une cible bidir, in absent sinon),
  `test_an_old_reflector_gives_the_forward_direction_only` (réflecteur sans repère simulé),
  `test_pmtu_probes_are_not_counted_in_the_echo_statistics` (numéros et socket à part : `measure_once` inchangé),
  `test_the_manager_starts_and_stops_a_pmtu_loop_per_target`.
- [ ] **Step 2: Les voir échouer** (Windows et image du lab).
- [ ] **Step 3: Implémenter** (Linux : `EMSGSIZE` à l'envoi = « big » ; boucle : premier sondage après un délai
  aléatoire, puis toutes les 600 s ; points par `enqueue(queue, p)` comme l'écho).
- [ ] **Step 4: Passer** (Windows + image du lab) ; suite complète.
- [ ] **Step 5: Commit** `feat(écho): MTU du chemin sondée par l'écho, réponse pleine taille sur demande`.

### Task 3: serveur — mesure acceptée, alertes de baisse et de fragmentation

**Files:** Modify `lib/st_channel_guard.py` (`CLIENT_MEASUREMENTS` += `SYNTRAF_PMTU`), `lib/st_baseline.py`
(`METRICS["mtu"]`, requêtes des métriques éparses, `SRC`/`DST` → `CLIENT`/`SERVER`, `fragmentation(vm, ...)`
dans `evaluate`), `lib/webui/static/i18n/fr.json` (libellés et phrases d'alerte) ; Test `lab/tests/test_baseline.py`.

**Interfaces:**
- Produces: `SPARSE = {"tcp": ..., "mtu": ...}` (requêtes : historique `max by (keys) (max_over_time(m[600s]))` au
  pas de 300 s, valeur actuelle `max by (keys) (last_over_time(m[30m]))` ; le TCP garde les siennes) ;
  `fragmentation_query() -> str` ; verdicts de fragmentation `Verdict(anomalous, score, explanation, current,
  None, threshold)` dans le même carnet, `KIND="absolute"`, explication « Path MTU {n} B below the packets of mesh
  group {g} ({p} B): the measured flows are fragmented ».

- [ ] **Step 1: Tests rouges** (faux VictoriaMetrics des tests existants) : `test_the_guard_keeps_pmtu_points_of_the_probe_itself`,
  `test_a_drop_of_the_path_mtu_opens_an_alert_on_the_right_flow` (historique 1500, actuel 1420 → alerte, `CLIENT`=SRC,
  `SERVER`=DST), `test_a_capped_value_never_alerts`, `test_a_missed_probe_does_not_close_the_alert` (valeur
  actuelle sur 30 min), `test_fragmentation_opens_while_the_mtu_is_below_the_packets`, `test_no_fragmentation_alert_above_1500`,
  `test_a_maintenance_window_pauses_the_mtu_alerts_of_its_flow`, `test_the_alert_texts_are_translated` (i18n).
- [ ] **Step 2: Les voir échouer.**
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4: Passer** ; suite complète.
- [ ] **Step 5: Commit** `feat(alertes): baisse de la MTU du chemin et fragmentation des flux mesurés`.

### Task 4: Grafana, live map, documentation

**Files:** Modify `lib/st_grafana_dashboards.py` (tableau qualité : rangée « MTU du chemin » : matrice
`SRC`/`DST`, `max by (SRC, DST) (last_over_time(SYNTRAF_PMTU_BYTES{...}[30m]))`, seuils rouge < `PACKET_SIZE`+28 (aide)
/ orange < 1500 / vert = 1500, mention « ≥ » pour `CAPPED` dans l'aide ; courbe par sens), `lib/st_live_map.py`
(`QUERIES["pmtu"]` par `SRC`, `DST`, `MESH_GROUP` ; `pmtu_bytes` et `pmtu_capped` par sens, pas de mode de couleur),
`lib/webui/templates/live_map.html` (ligne « Path MTU » du détail, « ≥ » si plafonné), `fr.json`,
`lab/grafana/dashboards/*.json` (régénérés), `docs/html/index.html`, `ROADMAP.md` ; Tests `test_dashboards.py`,
`test_live_map.py`.

- [ ] **Step 1: Tests rouges** : `test_the_quality_dashboard_has_the_path_mtu_matrix_by_direction`,
  `test_each_direction_of_the_map_carries_its_path_mtu`, `test_a_capped_reverse_mtu_is_marked`.
- [ ] **Step 2: Les voir échouer.**
- [ ] **Step 3: Implémenter** ; `python lab/grafana/build_dashboards.py`.
- [ ] **Step 4: Passer** ; suite complète.
- [ ] **Step 5: Commit** `feat(affichage): MTU du chemin dans Grafana et la live map ; documentation`.

### Task 5: validation dans le lab

- [ ] **Step 1:** relevés (ports, sauvegarde de la configuration du serveur) ; déploiement du code (copie vers
  `/app`, jeton temporaire, redémarrage du serveur, mise à jour des 5 sondes, release vérifiée dans `ps`).
- [ ] **Step 2:** au premier sondage (≤ 10 min, ou relance des sondes) : `SYNTRAF_PMTU_BYTES` = 1500 dans les deux
  sens des paires sans NAT ; paires NAT : aller 1500, retour 1500 `CAPPED="1"`.
- [ ] **Step 3:** MTU 1400 sur l'interface WAN d'une passerelle (`starlink-gw` ou `mobile-gw`, `ip link set … mtu
  1400`) : au sondage suivant, 1400 sur les sens qui la traversent, 1500 ailleurs ; Grafana et carte d'accord.
- [ ] **Step 4:** fragmentation : `PACKET_SIZE` d'un mesh group porté à 1400 (API, `?dry_run=1` d'abord) avec la
  passerelle à 1400 → alerte « fragmented » ouverte sur ces sens ; retour aux valeurs d'origine → alerte fermée.
- [ ] **Step 5:** MTU d'origine rétablie ; aucune ERROR ; ports identiques ; carte 20/20 ; requêtes Grafana sans
  erreur ; jeton révoqué par son nom ; `QA/CHECKPOINT.md` ; commit `qa: validation lab de la MTU du chemin`.
