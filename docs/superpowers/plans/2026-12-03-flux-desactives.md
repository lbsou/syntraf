# Flux désactivés depuis la carte en direct — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Désactiver (et réactiver) echo, iperf3-udp et iperf3-tcp par sens sur un lien de la carte en direct, avec
une raison, sans que les flux coupés comptent comme des pannes.

**Architecture:** Règles `DISABLED_FLOWS` rangées dans chaque `[[MESH_GROUP]]` de `config.toml`. Un module pur
`lib/st_disabled_flows.py` porte le modèle (validation, différence disable/enable, décision par paire). La génération
de la configuration des sondes l'applique (objets absents, ou clés `IPERF3`/`ECHO` = false pour les sondes qui
annoncent `FLOW_SWITCHES`). Les tests TCP, les flux attendus publiés vers Grafana et la carte en direct lisent le
même module.

**Tech Stack:** Python 3.14, Flask, Bootstrap 5.3.8, Cytoscape.js, VictoriaMetrics/Grafana (requêtes MetricsQL).

**Spec:** `docs/superpowers/specs/2026-12-02-flux-desactives-design.md`

## Global Constraints

- Mesures : codes `echo`, `iperf3-udp`, `iperf3-tcp` (exactement ces chaînes, dans cet ordre d'affichage).
- Raisons : `FULL_SEGMENTATION`, `PARTIAL_SEGMENTATION`, `TOPOLOGY_EXCLUSION`, `MAINTENANCE`, `OTHER` ; libellés
  anglais « Full segmentation », « Partial segmentation », « Topology exclusion », « Maintenance », « Other » ;
  français « Cloisonnement complet », « Cloisonnement partiel », « Exclusion topologie », « Maintenance », « Autre ».
- `COMMENT` obligatoire (non vide après strip) si `REASON = OTHER` ; 300 caractères au plus.
- Entrée stockée : `{SRC, DST, TESTS, REASON, COMMENT, BY, AT}` ; `AT` en UTC ISO `YYYY-MM-DDTHH:MM:SSZ` ; une entrée
  par (SRC, DST) ; entrée vide supprimée ; clé absente du groupe quand la liste est vide.
- Paire avec NAT (une seule sonde derrière un NAT, `BEHIND_NAT` déclaré) : couper `iperf3-udp` sur le sens
  NAT→public coupe aussi public→NAT ; `echo` public→NAT est refusé (422).
- Capacité de sonde : `FLOW_SWITCHES` ; `IPERF3`/`ECHO` émis dans un connecteur seulement quand ils valent `False`.
- Chaînes de l'interface en anglais dans le code, traduites dans `lib/webui/static/i18n/fr.json` ; commentaires en
  français.
- Tests Windows : `python -m pytest -q -p no:cacheprovider lab/tests` ; tests qui exigent les dépendances du lab :
  `sh /tmp/dtest.sh lab/tests/<fichier>`.
- Commits : le crochet incrémente la version à chaque commit (normal) ; un commit par tâche.

## Review Focus

1. Sonde sans `FLOW_SWITCHES` et règle « UDP coupé, echo gardé » : le sens doit rester entièrement mesuré et attendu
   (aucun listener retiré tant que le connecteur de l'autre côté tourne encore).
2. Allocation des ports d'écoute quand un listener n'est plus créé : `live_flows`/`reserved_ports` ne doivent pas
   réserver de port pour un sens coupé, et un port libéré ne doit pas casser les autres flux.
3. Réactivation avec « autres groupes communs » : ne retirer que les mesures cochées, dans chaque groupe.
4. Grafana : les requêtes UDP existantes ne doivent pas voir les flux `UDP="0"`, et la matrice RTT ne doit plus
   afficher « no data » pour une paire sans echo (série ancienne sans étiquette = comportement inchangé).
5. Configuration écrite à la main avec une entrée `DISABLED_FLOWS` invalide : chargée sans planter, entrée écartée
   avec un avertissement.

---

### Task 1: Modèle des règles (`lib/st_disabled_flows.py`)

**Files:**
- Create: `lib/st_disabled_flows.py`
- Modify: `lib/st_topology.py` (ajout de `selected_pairs`)
- Test: `lab/tests/test_disabled_flows.py`

**Interfaces:**
- Produces:
  - `TESTS = ("echo", "iperf3-udp", "iperf3-tcp")`, `REASONS = (...)` (Global Constraints), `CAPABILITY = "FLOW_SWITCHES"`
  - `class RuleError(Exception)` avec `.message: str`, `.fields: dict`
  - `cut(group: dict, src: str, dst: str) -> frozenset[str]` — mesures coupées du sens dans ce groupe
  - `rule(group, src, dst) -> dict | None` — l'entrée stockée
  - `clean(group: dict, log) -> None` — retire (avec avertissement) les entrées invalides d'un groupe chargé
  - `apply_change(cfg: dict, values: dict, actor: str, now: datetime) -> list[str]` — modifie `cfg` en place,
    renvoie les groupes touchés ; lève `RuleError`
  - `st_topology.selected_pairs(config: dict) -> set[tuple[str, str, str]]` — `(groupe, a, b)` avec `a < b`, pour
    les groupes non désactivés, membres non en pause, `selects()` vrai (comme la génération)

- [ ] **Step 1: Écrire les tests qui échouent**

```python
def test_disable_adds_tests_and_enable_removes_only_the_listed_ones():
    cfg = config_two_groups()            # groupes VOIX et DATA, sondes A, B, C membres des deux, sans NAT
    apply_change(cfg, {"A": "A", "B": "B", "MESH_GROUPS": ["VOIX", "DATA"], "ACTION": "disable",
                       "DIRECTIONS": {"A>B": ["echo", "iperf3-udp"]}, "REASON": "FULL_SEGMENTATION"}, "admin", NOW)
    apply_change(cfg, {"A": "A", "B": "B", "MESH_GROUPS": ["DATA"], "ACTION": "disable",
                       "DIRECTIONS": {"A>B": ["iperf3-tcp"]}, "REASON": "MAINTENANCE"}, "bob", NOW)
    apply_change(cfg, {"A": "A", "B": "B", "MESH_GROUPS": ["VOIX", "DATA"], "ACTION": "enable",
                       "DIRECTIONS": {"A>B": ["echo"]}}, "admin", NOW)
    assert cut(group(cfg, "VOIX"), "A", "B") == {"iperf3-udp"}
    assert cut(group(cfg, "DATA"), "A", "B") == {"iperf3-udp", "iperf3-tcp"}
    assert rule(group(cfg, "DATA"), "A", "B")["REASON"] == "MAINTENANCE"   # la dernière désactivation remplace
    assert cut(group(cfg, "VOIX"), "B", "A") == frozenset()

def test_an_entry_left_empty_is_removed_and_the_key_too():
    # disable puis enable de toutes les mesures → "DISABLED_FLOWS" not in group

def test_other_needs_a_comment():
    # REASON=OTHER, COMMENT="  " → RuleError, fields == {"COMMENT": ...}

def test_unknown_test_reason_group_or_non_member_is_refused():
    # TESTS ["ping"] → fields["DIRECTIONS"] ; REASON "X" → fields["REASON"] ; groupe inconnu ou B non membre
    # → fields["MESH_GROUPS"] ; A == B → fields["B"]

def test_nat_pair_cutting_udp_from_the_nat_side_cuts_both_ways():
    # A BEHIND_NAT : disable {"A>B": ["iperf3-udp"]} → cut(A,B) et cut(B,A) contiennent iperf3-udp
    # enable {"A>B": ["iperf3-udp"]} → les deux sens UDP réactivés
    # enable {"B>A": ["iperf3-udp"]} seul, A>B encore coupé → RuleError fields["DIRECTIONS"] (B→A dépend de A→B)

def test_echo_towards_the_nat_side_is_refused():
    # A BEHIND_NAT : disable {"B>A": ["echo"]} → RuleError fields["DIRECTIONS"]

def test_clean_drops_invalid_entries_from_a_hand_written_config():
    # DISABLED_FLOWS = [{"SRC": "A", "DST": "B", "TESTS": ["echo"], "REASON": "FULL_SEGMENTATION"},
    #                   {"SRC": "A", "TESTS": ["echo"]}, "texte", {"SRC": "A", "DST": "B", "TESTS": [], ...}]
    # → seule la première reste ; un avertissement par entrée écartée

def test_selected_pairs_match_the_generation():
    # MESH avec C en pause et EXCLUDED_CLIENT_UID A↔D : {("G","A","B"), ("G","B","D")} ; HUB_SPOKE : paires du hub
```

- [ ] **Step 2: Lancer, vérifier l'échec**

Run: `python -m pytest -q -p no:cacheprovider lab/tests/test_disabled_flows.py`
Expected: FAIL (ModuleNotFoundError: lib.st_disabled_flows)

- [ ] **Step 3: Implémenter `lib/st_disabled_flows.py` et `st_topology.selected_pairs`**

Bibliothèque standard seulement (le module est aussi importé par la génération). `apply_change` valide tout avant
de modifier (aucune écriture partielle), `BY = actor`, `AT = now` formaté. `selected_pairs` reprend les filtres de
la boucle de `generate_client_config_mesh` (groupe `DISABLED`, `PAUSED`, `MESH_GROUP_UID_LIST`, `selects`).

- [ ] **Step 4: Lancer, vérifier le succès**

Run: `python -m pytest -q -p no:cacheprovider lab/tests/test_disabled_flows.py lab/tests/test_topology.py`
Expected: PASS

- [ ] **Step 5: Commit** — `feat(flux): modèle des flux désactivés`

---

### Task 2: Application à la génération

**Files:**
- Modify: `lib/st_disabled_flows.py` (ajout de `CAPABLE`, `plan_pair`)
- Modify: `lib/st_obj_mesh.py` (kwargs `IPERF3=True`, `ECHO=True` du CONNECTOR ; `asdict`/`__str__` n'émettent ces
  clés que si elles valent `False`)
- Modify: `lib/st_conf_validation.py` (`validate_group` appelle `st_disabled_flows.clean` ; boucle de génération
  ~1537-1630 et calcul `live_flows` ~1525-1532 consultent `plan_pair`)
- Test: `lab/tests/test_disabled_flows_generation.py` (dépendances du lab : `sh /tmp/dtest.sh`)

**Interfaces:**
- Consumes: `cut()` (Task 1)
- Produces:
  - `CAPABLE: set[str]` — UID des sondes ayant annoncé `FLOW_SWITCHES` (module, rempli par Task 4)
  - `plan_pair(group, a: dict, b: dict, capable: set) -> dict` avec
    `{"listeners": {(src, dst): bool}, "connectors": {(src, dst): None | {"IPERF3": bool, "ECHO": bool, "BIDIR": bool}}}`
    pour les deux sens ; `a`/`b` sont les déclarations SERVER_CLIENT (`BEHIND_NAT`). Table de décision : section
    « Application à la génération » de la spec, et ancienne forme pour un SRC hors `capable` quand la règle exigerait
    `IPERF3=False` ou `ECHO=False`. Connecteur porté par le SRC (hors NAT) ou par la sonde NAT (paire NAT).

- [ ] **Step 1: Écrire les tests qui échouent** (génération réelle via `validate_group` + `generate_client_config_mesh`,
  gabarit `config()` de `test_topology_generation.py`)

```python
def test_udp_and_echo_cut_remove_the_connector_and_the_listener():
    # règle A>B {echo, iperf3-udp} : aucun CONNECTOR de A vers B, aucun LISTENER de B pour A ; B>A intact
def test_udp_cut_echo_kept_on_a_capable_probe_keeps_an_echo_only_connector():
    # CAPABLE={"A"} : connecteur A→B avec IPERF3 False, sans clé ECHO ; pas de listener sur B pour A
def test_udp_cut_on_an_old_probe_keeps_the_old_form():
    # CAPABLE=set() : connecteur A→B identique à celui sans règle, listener présent
def test_echo_cut_on_a_capable_probe_marks_the_connector():
    # ECHO False, listener présent ; sans capacité : forme d'origine
def test_untouched_connectors_are_byte_identical():
    # asdict() d'un connecteur sans règle == asdict() d'avant la fonction (aucune clé IPERF3/ECHO)
def test_nat_pair_return_direction_cut_drops_bidir_on_any_probe():
    # A BEHIND_NAT, règle B>A {iperf3-udp} : connecteur A→B BIDIR False, CAPABLE vide
def test_nat_pair_udp_cut_both_ways_with_echo_kept():
    # A BEHIND_NAT, A>B et B>A {iperf3-udp}, CAPABLE={"A"} : connecteur A→B IPERF3 False, BIDIR False ; pas de listener sur B
def test_no_port_is_reserved_for_a_cut_direction():
    # le port d'écoute de B pour A n'est pas pris ; les autres flux gardent leurs ports d'une génération à l'autre
def test_validate_group_cleans_invalid_entries():
```

- [ ] **Step 2: Lancer, vérifier l'échec** — Run: `sh /tmp/dtest.sh lab/tests/test_disabled_flows_generation.py` —
  Expected: FAIL (`plan_pair` absent)
- [ ] **Step 3: Implémenter** `plan_pair`, `CAPABLE`, les kwargs de `st_obj_mesh`, et l'appel dans la génération
  (listeners/connecteurs/ports selon `plan_pair` ; `BIDIR` pris de `plan_pair`).
- [ ] **Step 4: Lancer** — Run: `sh /tmp/dtest.sh lab/tests/test_disabled_flows_generation.py lab/tests/test_topology_generation.py lab/tests/test_config_generation.py lab/tests/test_props_generation.py` — Expected: PASS
- [ ] **Step 5: Commit** — `feat(flux): la génération applique les flux désactivés`

---

### Task 3: Côté sonde (iperf3 et echo par connecteur, capacité annoncée)

**Files:**
- Modify: `lib/st_process_and_thread.py` (`register_iperf3_client` : `None` si `connector_value.get("IPERF3") is False`)
- Modify: `lib/st_twamp.py` (`targets` : ignorer un connecteur `ECHO is False`)
- Modify: `lib/st_mesh.py:599` (`'CAPABILITIES': ['LIVE_CONFIG', 'FLOW_SWITCHES']`)
- Test: `lab/tests/test_twamp.py`, `lab/tests/test_disabled_flows_probe.py`

**Interfaces:**
- Consumes: clés `IPERF3`/`ECHO` des connecteurs (Task 2)

- [ ] **Step 1: Tests qui échouent**

```python
def test_twamp_skips_a_connector_without_echo():
    cfg = {"CLIENT": {"CLIENT_UID": "A"}, "CONNECTORS": {
        "k1": {"UID_CLIENT": "A", "UID_SERVER": "B", "DESTINATION_ADDRESS": "10.0.0.2", "DSCP": 0, "MESH_GROUP": "G", "INTERVAL": 1, "ECHO": False},
        "k2": {"UID_CLIENT": "A", "UID_SERVER": "C", "DESTINATION_ADDRESS": "10.0.0.3", "DSCP": 0, "MESH_GROUP": "G", "INTERVAL": 1, "IPERF3": False}}}
    assert [t["peer"] for t in st_twamp.targets(cfg)] == ["C"]

def test_no_iperf3_is_registered_for_an_echo_only_connector():
    # register_iperf3_client(config, "k2", value, threads) is None et threads reste vide
def test_the_probe_announces_flow_switches():
    # la charge utile d'authentification construite par st_mesh contient "FLOW_SWITCHES"
    # (extraire la liste en constante CLIENT_CAPABILITIES si nécessaire pour la tester)
```

- [ ] **Step 2: Échec attendu** — Run: `python -m pytest -q -p no:cacheprovider lab/tests/test_twamp.py lab/tests/test_disabled_flows_probe.py` — FAIL
- [ ] **Step 3: Implémenter** (trois changements ci-dessus).
- [ ] **Step 4: Succès** — même commande, plus `lab/tests/test_config_diff*.py` s'il existe — PASS
- [ ] **Step 5: Commit** — `feat(sonde): connecteur sans iperf3 ou sans echo, capacité FLOW_SWITCHES`

---

### Task 4: Le serveur suit la capacité des sondes

**Files:**
- Modify: `lib/st_mesh.py` (`server_auth` : avant `send_config`, appeler `note_capabilities` ;
  `server_push_address_change` reçoit un paramètre `why="NEW ADDRESSES"` pour son message de journal)
- Test: `lab/tests/test_disabled_flows_generation.py` (dépendances du lab)

**Interfaces:**
- Consumes: `CAPABLE`, `CAPABILITY` (Tasks 1-2), `server_push_address_change(_config, generated, dict_of_clients, commands, uid)`
- Produces: `st_mesh.note_capabilities(_config, generated, dict_of_clients, commands, uid, capabilities: set) -> list[str]`
  — met à jour `CAPABLE` ; si l'appartenance de `uid` change : régénère et pousse aux pairs dont la config change
  (via `server_push_address_change(..., why="FLOW SWITCHES")`), renvoie leurs UID ; sinon `[]` sans régénérer.

- [ ] **Step 1: Tests qui échouent**

```python
def test_a_probe_announcing_flow_switches_gets_the_echo_only_connector_and_its_peer_loses_the_listener():
    # règle A>B {iperf3-udp} ; génération initiale (CAPABLE vide) : listener sur B présent
    # note_capabilities(..., "A", {"LIVE_CONFIG", "FLOW_SWITCHES"}) → ["B"] ; listener de B pour A disparu ;
    # commande NEWCONFIG en file pour B (client factice CONNECTED avec LIVE_CONFIG)
def test_no_regeneration_when_nothing_changes():
    # second appel identique → []
def test_a_probe_downgraded_loses_its_capability():
    # {"LIVE_CONFIG"} → A retiré de CAPABLE, ancienne forme régénérée
```

- [ ] **Step 2: Échec** — `sh /tmp/dtest.sh lab/tests/test_disabled_flows_generation.py` — FAIL
- [ ] **Step 3: Implémenter** `note_capabilities` et son appel dans `server_auth` (avant « Send the config to the
  client » ; `obj_client.capabilities` affecté au même endroit qu'aujourd'hui, ou plus tôt, sans changer sa valeur).
- [ ] **Step 4: Succès** — même commande + `lab/tests/test_mesh*.py` touchés par `server_auth` — PASS
- [ ] **Step 5: Commit** — `feat(serveur): régénération quand une sonde annonce FLOW_SWITCHES`

---

### Task 5: Flux attendus et tableaux Grafana

**Files:**
- Modify: `lib/st_flow_catalog.py` (`expected_flows` : étiquette `ECHO="0"` ; nouvelle `echo_only_flows` ;
  `publish_expected` publie les deux)
- Modify: `lib/st_grafana_dashboards.py` (`expected(roles="", kind="udp")`, `only_expected`, `current` relaient
  `kind` ; `kind="udp"` ajoute `UDP!="0"`, `kind="echo"` ajoute `ECHO!="0"` au sélecteur ; matrice « RTT · 1 min »
  en `kind="echo"`)
- Modify: `lab/grafana/dashboards/*.json` (régénérés par le script habituel)
- Test: `lab/tests/test_flow_catalog.py`, `lab/tests/test_dashboards.py`

**Interfaces:**
- Consumes: connecteurs générés avec `ECHO`/`IPERF3` (Task 2)
- Produces:
  - `expected_flows(config, generated)` : inchangée sauf clé `"ECHO": "0"` sur les flux d'une paire (groupe, {a, b})
    sans aucun connecteur echo actif (connecteur présent et `ECHO` non `False`)
  - `echo_only_flows(config, generated, flows) -> list[dict]` : un flux `{..., "UDP": "0"}` par sens d'une paire qui
    garde l'echo mais dont ce sens n'est pas dans `flows`

- [ ] **Step 1: Tests qui échouent**

```python
def test_a_pair_without_any_echo_is_tagged():
    # connecteurs A→B et B→A avec ECHO False → les deux flux portent ECHO="0" ; paire normale : pas de clé ECHO
def test_an_echo_only_pair_is_published_as_echo_only_flows():
    # connecteur A→B IPERF3 False (sans listener) → echo_only_flows == [A→B UDP="0", B→A UDP="0"]
def test_udp_views_ignore_echo_only_flows():
    assert 'UDP!="0"' in st_grafana_dashboards.expected()
    assert 'ECHO!="0"' in st_grafana_dashboards.expected(kind="echo") and 'UDP!="0"' not in st_grafana_dashboards.expected(kind="echo")
def test_the_rtt_matrix_expects_only_pairs_with_echo():
    # la cible du panneau « RTT · 1 min » du tableau syntraf-quality contient ECHO!="0"
```

- [ ] **Step 2: Échec** — `python -m pytest -q -p no:cacheprovider lab/tests/test_flow_catalog.py lab/tests/test_dashboards.py` — FAIL
- [ ] **Step 3: Implémenter**, puis régénérer `lab/grafana/dashboards/*.json` (même procédure qu'en 0.45.128).
- [ ] **Step 4: Succès** — même commande — PASS ; vérifier dans le Grafana du lab que les requêtes passent (pas de 422).
- [ ] **Step 5: Commit** — `feat(grafana): flux attendus sans echo ou sans UDP`

---

### Task 6: Tests TCP

**Files:**
- Modify: `lib/st_tcp_tests.py` (`Scheduler.tick(now, tests, pairs_fn, allowed=None)` ; `allowed(test, initiator,
  responder, direction) -> bool` filtre chaque travail)
- Modify: `lib/st_mesh_group_ops.py` (`tcp_tests_tick` : paires tirées de `st_topology.selected_pairs(live)` au lieu
  des flux attendus ; `allowed` = `iperf3-tcp` non coupé sur le sens des données)
- Test: `lab/tests/test_tcp_tests.py`

**Interfaces:**
- Consumes: `cut()`, `selected_pairs()` (Task 1)

- [ ] **Step 1: Tests qui échouent**

```python
def test_the_scheduler_skips_a_direction_that_is_not_allowed():
    s = Scheduler(start_delay_s=0)
    jobs = s.tick(1000.0, [dict(TESTS[0], DIRECTION="both")], lambda t: [("A", "B", "10.0.0.2")],
                  allowed=lambda t, i, r, d: d == "download")
    assert [j["direction"] for j in jobs + list(s.queue)] == ["download"]

def test_a_pair_with_all_udp_cut_is_still_tested_in_tcp():
    # ops.tcp_tests_tick avec règle A>B et B>A {iperf3-udp} : un travail A-B est produit
def test_a_pair_with_tcp_cut_from_a_to_b_skips_the_upload_from_a():
    # règle A>B {iperf3-tcp}, initiateur A : seul « download » est produit
```

- [ ] **Step 2: Échec** — `python -m pytest -q -p no:cacheprovider lab/tests/test_tcp_tests.py` — FAIL
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4: Succès** — même commande — PASS
- [ ] **Step 5: Commit** — `feat(tcp): les tests TCP respectent les flux désactivés`

---

### Task 7: Opération et API

**Files:**
- Modify: `lib/st_mesh_group_ops.py` (`set_disabled_flows(state, values, actor, dry_run=False)`)
- Modify: `lib/webui/st_api_v1.py` (`POST /config/disabled_flows` ; entrée dans la description OpenAPI de la liste
  ~843-881)
- Modify: `lib/webui/static/i18n/fr.json` (résumés d'audit et messages d'erreur)
- Test: `lab/tests/test_disabled_flows_ops.py` (dépendances du lab)

**Interfaces:**
- Consumes: `apply_change`, `RuleError` (Task 1) ; `_commit(state, cfg, actor, action, summary, dry_run)`
- Produces: `set_disabled_flows` renvoie `dict(_commit(...), mesh_groups=[...])` ; actions d'audit
  `DISABLE_FLOWS` / `ENABLE_FLOWS` ; résumé en phrase entière traduisible, p. ex.
  `"Flows disabled between A and B in VOIX, DATA: Full segmentation"` — suivre la façon dont les résumés existants
  sont traduits (voir `set_disabled`).

- [ ] **Step 1: Tests qui échouent**

```python
def test_disable_then_enable_through_the_api_writes_the_config_and_the_audit():
    # client Flask de test (comme les autres tests d'API) : POST → 200 ; config.toml relu contient l'entrée ;
    # le journal d'audit a une entrée DISABLE_FLOWS avec l'acteur ; enable → clé DISABLED_FLOWS absente
def test_dry_run_writes_nothing():
def test_errors_come_back_per_field():
    # REASON=OTHER sans commentaire → 422 {"error": {"fields": {"COMMENT": ...}}}
def test_the_live_generation_follows():
    # après POST disable {echo, iperf3-udp} A>B : state["_dict_by_node_generated_config"] sans connecteur A→B
```

- [ ] **Step 2: Échec** — `sh /tmp/dtest.sh lab/tests/test_disabled_flows_ops.py` — FAIL
- [ ] **Step 3: Implémenter** (rôle requis : le même que les routes `POST /config/mesh_groups`).
- [ ] **Step 4: Succès** — même commande + `lab/tests/test_i18n*.py` — PASS
- [ ] **Step 5: Commit** — `feat(api): désactiver et réactiver des flux`

---

### Task 8: Données de la carte en direct

**Files:**
- Modify: `lib/st_disabled_flows.py` (`map_state`)
- Modify: `lib/st_live_map.py` (`build(..., disabled=None, pairs=None)`)
- Modify: `lib/st_mesh_group_ops.py` (`live_topology` passe `disabled` et `pairs`, ajoute `common_groups`)
- Test: `lab/tests/test_live_map.py`, `lab/tests/test_disabled_flows.py`

**Interfaces:**
- Consumes: `rule()`, `selected_pairs()`, `expected_flows()`, connecteurs générés
- Produces:
  - `map_state(config, generated, flows) -> {(g, src, dst): {"tests", "reason", "comment", "by", "at", "pending": [tests]}}`
    — `pending` : mesures coupées par la règle mais encore actives (UDP : sens encore dans `flows` ; echo : connecteur
    src→dst présent sans `ECHO False`) ; `iperf3-tcp` jamais en attente
  - `build` : chaque sens porte `disabled` (`None` ou l'entrée de `map_state`) ; un sens présent dans `disabled`
    mais absent des flux est ajouté (sans métriques, `grade` « disabled ») ; une paire de `pairs` (ensemble
    `selected_pairs`) qui n'a plus aucun flux mais a une règle garde son lien ; chaque lien porte `common_groups`
    (groupes où la paire est retenue).

- [ ] **Step 1: Tests qui échouent**

```python
def test_a_fully_disabled_pair_keeps_its_link_with_the_reason():
    # aucun flux A-B, règles A>B et B>A {echo, iperf3-udp, iperf3-tcp} → un lien A-B, deux sens, disabled["reason"]
def test_a_partly_disabled_direction_keeps_its_quality():
    # A>B {iperf3-tcp} : le sens garde loss_pct/grade et porte disabled["tests"] == ["iperf3-tcp"]
def test_a_rule_waiting_for_the_probe_update_is_pending():
    # règle A>B {iperf3-udp}, flux A→B encore attendu → pending == ["iperf3-udp"]
def test_links_list_the_common_groups():
    # A et B dans VOIX et DATA → common_groups == ["DATA", "VOIX"]
```

- [ ] **Step 2: Échec** — `python -m pytest -q -p no:cacheprovider lab/tests/test_live_map.py lab/tests/test_disabled_flows.py` — FAIL
- [ ] **Step 3: Implémenter.**
- [ ] **Step 4: Succès** — même commande — PASS
- [ ] **Step 5: Commit** — `feat(carte): flux désactivés dans les données de la carte`

---

### Task 9: Interface de la carte, traductions, documentation

**Files:**
- Modify: `lib/webui/templates/live_map.html` (menu `cxttap`, fenêtre `#modal_disable_flows`, styles des sens
  coupés, panneau du lien)
- Modify: `lib/webui/static/i18n/fr.json`
- Modify: `docs/html/index.html` (carte en direct ; clé `DISABLED_FLOWS` de la configuration)
- Test: `lab/tests/test_live_map_page.py` (contenu du gabarit) + vérification visuelle dans le lab

**Interfaces:**
- Consumes: `POST /api/v1/config/disabled_flows` (Task 7), `disabled`/`common_groups`/`pending` du JSON de la carte
  (Task 8)

Comportement (spec, section « Carte en direct ») :
- `cy.on("cxttap", "edge", …)` ouvre un petit menu (Désactiver des mesures… / Réactiver… si une règle existe) à la
  position du clic ; `contextmenu` empêché sur le conteneur de la carte ; Échap ou clic ailleurs ferme le menu.
- Fenêtre : sens (A→B, B→A, les deux), cases echo / iperf3-udp / iperf3-tcp, raison (liste des 5), commentaire
  (requis pour Other), case « Also apply to the other common groups ({liste}) » masquée s'il n'y en a pas.
  Paire NAT : `iperf3-udp` sur le sens NAT→public coche et verrouille le sens inverse, ligne d'explication ; echo
  vers la sonde NAT grisé. Réactivation : cases pré-cochées depuis le groupe cliqué, boutons « Re-enable selection »
  et « Re-enable all ».
- Erreurs 422 affichées sous les champs (`fields`) ; succès : rechargement des données de la carte ; si `pending`,
  avertissement « Waiting for the update of probe {0} ».
- Rendu : sens dont toutes les mesures UDP+echo sont coupées → gris `#888`, pointillé ; sens partiellement coupé →
  couleur gardée, icône sur la flèche ; le panneau du lien liste mesures coupées, raison traduite, commentaire,
  auteur, date, et « pending ».

- [ ] **Step 1: Test qui échoue** — le gabarit rendu (client Flask de test) contient `id="modal_disable_flows"`, les
  5 raisons, les 3 cases de mesure, et `cxttap` ; toutes les nouvelles chaînes ont leur entrée dans `fr.json`
  (test d'i18n existant).
- [ ] **Step 2: Échec** — `sh /tmp/dtest.sh lab/tests/test_live_map_page.py` — FAIL
- [ ] **Step 3: Implémenter** gabarit, traductions, documentation.
- [ ] **Step 4: Succès** — même commande + tests d'i18n — PASS
- [ ] **Step 5: Vérification dans le lab** (lab partagé : une session à la fois) : copier les fichiers modifiés
  vers `/app` du conteneur serveur, redémarrer par l'API (jeton Bearer temporaire, révoqué ensuite) ; avec
  puppeteer-core (`C:\Users\L\AppData\Local\Temp\visual\`) : clic droit sur un lien, désactiver A→B
  echo+iperf3-udp, vérifier le gris pointillé et la raison au survol ; réactiver ; en anglais et en français ;
  console sans erreur. Vérifier dans Grafana du lab que le flux coupé ne montre plus « no data ».
- [ ] **Step 6: Commit** — `feat(carte): désactiver et réactiver des mesures par clic droit`

---

### Task 10: Suite complète et état du projet

- [ ] Run: `python -m pytest -q -p no:cacheprovider lab/tests` — Expected: tout passe (hors tests ignorés
  habituels) ; tests Docker de la carte et de la génération dans le lab.
- [ ] Mettre à jour `QA/CHECKPOINT.md` (fonction livrée, non publiée) ; commit `qa: flux désactivés` avec
  `SYNTRAF_NO_BUMP=1`.
- [ ] Pas de push ni de publication sans l'accord de l'utilisateur.
