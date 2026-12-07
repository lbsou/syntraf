# Cibles externes (Targets) — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal :** des instances de tests vers des cibles hors du maillage (PING, TCP_CONNECT, DNS, HTTP, STUN, MNAT, IPERF3),
rattachées à des mesh groups ou des sondes, exécutées par les sondes (créneaux synchronisés au besoin), avec
grille de résultats, alertes à seuils, API et tableau de bord Grafana.

**Architecture :** un registre de types (`lib/st_targets.py`, bibliothèque standard, partagé serveur/sonde) porte
paramètres, validation, métriques et seuils. Le serveur calcule la liste effective de chaque sonde et la lui envoie
par une action `TARGETS` ; la sonde planifie sur l'horloge SYNTRAF (`st_clock.SYNC`) et renvoie des points
`SYNTRAF_TARGET`. Le serveur range les derniers résultats, juge les seuils dans un carnet d'alertes, sert l'API et
la page `targets.html`.

**Tech Stack :** Python 3.14 (stdlib côté sonde), Flask (API v1, gabarits Jinja + `st_crud.js`), VictoriaMetrics,
Grafana (tableaux générés), pytest.

**Spec :** `docs/superpowers/specs/2026-12-07-cibles-externes-design.md`

**Écart assumé avec la spec :** la liste des instances part dans une action dédiée `TARGETS` au lieu de la charge
`NEWCONFIG`. Raison : `NEWCONFIG` n'est envoyé qu'aux sondes qui ont des flux générés
(`dict_by_node_generated_config`) et sa régénération touche les flux iperf3 ; une action à part atteint aussi une
sonde rattachée seulement à la main, ne régénère rien et se renvoie à chaque reconnexion. Le reste de la spec
(capacités, sondes anciennes ignorées, poussée sans redémarrage) est inchangé.

## Global Constraints

- Sonde : bibliothèque standard uniquement dans `st_targets.py`, `st_target_runners.py`, `st_target_mnat.py`,
  `st_target_scheduler.py` (sonde légère) ; Linux et Windows (service SYSTEM).
- Interface en anglais, chaque texte visible traduit dans `lib/webui/static/i18n/fr.json` (`lab/tests/test_i18n.py`).
- Code et commentaires en français, comme le reste du dépôt.
- Mesure : `SYNTRAF_TARGET{TARGET, TYPE, SERVER}` ; `SERVER` = la sonde qui mesure (règle de `st_channel_guard`).
- Aucun binaire Microsoft livré ; aucun identifiant d'outil Microsoft réutilisé.
- Capacité sonde `TARGETS`, capacité serveur `TARGETS` ; une sonde sans capacité ne reçoit rien.
- Au plus 50 instances effectives par sonde (`MAX_PER_PROBE = 50`).
- Alertes : ouverture après 3 résultats hors seuil de suite, fermeture après 3 bons.
- Tests : `python -m pytest -q -p no:cacheprovider lab/tests` (Windows) ; image du lab : `sh /tmp/dtest.sh lab/tests/<fichier>`.
- Chaque commit : un test rouge d'abord, la suite verte, commit atomique (le crochet incrémente la version).
- Lab partagé : `*_docker.py` seulement si aucune autre session n'utilise le lab.

## Review Focus

1. **Rattrapage après une veille ou un saut d'horloge** : une sonde qui se réveille après 2 h ne doit pas lancer
   d'un coup les 120 créneaux manqués ; elle reprend au prochain créneau → test `test_no_catch_up_burst` (Task 5).
2. **Configuration éditée à la main dans le TOML** (TYPE inconnu, EVERY « abc », PARAMS manquants) : l'instance
   fautive est ignorée (journal une fois) sans faire tomber la poussée ni la grille → test
   `test_payload_skips_invalid_instances` (Task 1) et `test_grid_with_invalid_instance` (Task 6).
3. **Sonde rattachée seulement à la main, sans aucun mesh group ni flux** : elle reçoit quand même ses cibles →
   test `test_tick_pushes_to_probe_without_flows` (Task 6).
4. **Instance supprimée ou renommée** alors que des résultats et des alertes existent : alertes refermées, plus de
   ligne fantôme dans la grille, points tardifs de la sonde refusés → test `test_deleted_instance_cleans_up` (Task 7).
5. **Hôte qui ne se résout pas / DNS du site en panne** : chaque type renvoie `FAILED = 1` avec le message, sans
   exception ni exécutant bloqué au-delà du délai → test `test_unresolvable_host_every_type` (Task 3).

---

## Structure des fichiers

| Fichier | Rôle |
|---|---|
| `lib/st_targets.py` (créé) | Registre des types, validation, normalisation, sondes effectives, raisons d'exclusion, charge par sonde, créneaux, point de mesure, jugement des seuils |
| `lib/st_target_runners.py` (créé) | Exécutants PING, TCP_CONNECT, DNS, HTTP, STUN (sonde) |
| `lib/st_target_mnat.py` (créé) | Détection, exécution et lecture des résultats de MNAT (sonde Windows) |
| `lib/st_target_iperf3.py` (créé) | Exécutant IPERF3 vers un serveur externe (réutilise `st_tcp_tests.client_args/parse_result`) |
| `lib/st_target_scheduler.py` (créé) | Planificateur de la sonde (`MANAGER.sync`) |
| `lib/st_targets_server.py` (créé) | Magasin des derniers résultats, réception, poussée `TARGETS`, « run now », grille, alertes |
| `lib/st_mesh.py` (modifié) | Capacités et `TARGET_TYPES` à l'AUTH, actions `TARGETS`/`TARGET_RUN` des deux côtés, réception |
| `lib/st_channel_guard.py` (modifié) | `SYNTRAF_TARGET` dans `CLIENT_MEASUREMENTS` |
| `lib/st_process_and_thread.py` (modifié) | Démarrage du planificateur sur la sonde |
| `lib/st_baseline.py` (modifié) | `TARGET_BOOK`, persistance, `summary()` |
| `lib/st_paths.py` (modifié) | Demande de chemin vers une adresse externe |
| `syntraf.py` (modifié) | `targets_tick` dans la surveillance du serveur |
| `lib/st_mesh_group_ops.py` (modifié) | CRUD, aperçu, run now, statut ; `TARGET` dans `LIVE_SECTIONS` |
| `lib/webui/st_api_v1.py` (modifié) | Routes et OpenAPI |
| `lib/webui/st_home_bp.py`, `templates/base.html`, `templates/targets.html` (créé), `templates/alerts.html`, `templates/mesh_group_config.html`, `templates/client_config.html`, `static/i18n/fr.json`, `i18n_extract.py` | Interface |
| `lib/st_grafana_dashboards.py` (modifié) | Tableau `syntraf-targets` |
| `etc/config_example.toml`, `ROADMAP.md`, `docs/` | Exemple, feuille de route, documentation |

---

### Task 1 : registre des types, validation, charge par sonde (`lib/st_targets.py`)

**Files :** Create `lib/st_targets.py` · Test `lab/tests/test_targets.py`

**Interfaces :**
- Produces :
  - `Param = namedtuple("Param", "name kind default low high choices required help")` ; `kind` ∈ `"host" "url" "str" "int" "bool" "choice"`.
  - `TargetType = namedtuple("TargetType", "name label description params platforms requires min_every_s exclusive metrics main_metric thresholds host_param")` ;
    `platforms` = `None` (toutes) ou `("windows",)` ; `requires` = `None`, `"MNAT"` ou `"IPERF3"` ; `thresholds` =
    `{metric: (op, value | None)}` avec `op` ∈ `">" "<"` (`None` = métrique jugeable mais sans seuil par défaut) ; `host_param` = nom du paramètre qui porte l'hôte (`None` pour MNAT, `"URL"` pour HTTP).
  - `TYPES: dict[str, TargetType]` — sept entrées, valeurs exactes de la table de la spec (paramètres, défauts, minimums 30/30/30/60/30/900/300 s, métriques, seuils). MNAT et IPERF3 : `exclusive=True`. IPERF3 : métriques `UP_`/`DOWN_` × (BITRATE_MBPS, RETRANSMITS, RTT_MS, LOSS_PCT, JITTER_MS, OUT_OF_ORDER) ; seuils `UP_LOSS_PCT`/`DOWN_LOSS_PCT` `(">", 1)`, `UP_BITRATE_MBPS`/`DOWN_BITRATE_MBPS` `("<", None)`.
  - `TEMPLATES: dict[str, dict]` — `"teams_stun"` (STUN, HOST worldaz.tr.teams.microsoft.com, SOURCE_PORT 50010, DSCP 46, EVERY "1m", SYNCHRONIZED true), `"teams_mnat"` (MNAT, EVERY "30m"), `"teams_web"` (HTTP, URL https://teams.microsoft.com, EVERY "5m"), `"public_dns"` (DNS, NAME microsoft.com, SERVER 1.1.1.1, EVERY "1m"), `"web_site"` (HTTP, EVERY "5m"), `"iperf3_server"` (IPERF3, PROTOCOL TCP, DIRECTION both, DURATION_S 10, EVERY "1h").
  - `pass_seconds(item: dict) -> float` : durée maximale d'une passe (IPERF3 : `DURATION_S × (2 si both sinon 1) + 5`).
  - `iperf3_offsets(target: dict, config: dict) -> tuple[dict[str, float], bool]` : `{sonde: i × EVERY_S / n}` dans l'ordre des noms des sondes effectives, et `True` si `n × pass_seconds × 1.5 <= EVERY_S`.
  - `MAX_PER_PROBE = 50`
  - `parse_every(text) -> int | None` : `s m h d`, sans unité = minutes, `None` si illisible ou ≤ 0.
  - `field_errors(values: dict, mesh_groups: set, clients: set, with_uid: bool = True) -> dict[str, str]` ; clés : `UID TYPE EVERY ASSIGN PARAMS.<NOM> THRESHOLDS.<METRIQUE>`.
  - `normalize(values: dict) -> dict` : instance telle qu'écrite dans le TOML (UID, TYPE, DESCRIPTION, ENABLED, EVERY, SYNCHRONIZED, MESH_GROUP_UID_LIST, CLIENT_UID_LIST, PARAMS typés, THRESHOLDS seulement s'ils diffèrent des défauts).
  - `effective_probes(target: dict, config: dict) -> list[str]` : union triée des membres des groupes (`SERVER_CLIENT[].MESH_GROUP_UID_LIST`) et de `CLIENT_UID_LIST`, limitée aux sondes déclarées.
  - `skip_reason(type_name: str, probe_types: list[str] | None, platform: str | None) -> str | None` : `"Probe too old"` si `probe_types is None` ; `"Windows only"` si le type exige Windows et que `platform` ne commence pas par `"windows"` ; `"MNAT not installed"` si `requires` n'est pas dans `probe_types` ; `"Not supported by this probe"` si le type n'y est pas ; sinon `None`.
  - `payload_for(probe: str, config: dict, probe_types: list[str] | None, platform: str | None) -> list[dict]` : instances activées, valides, effectives et non exclues, triées par UID, coupées à `MAX_PER_PROBE` ; chaque élément `{"UID", "TYPE", "EVERY_S", "SYNCHRONIZED", "PARAMS", "FP"}`, plus `"OFFSET_S"` pour IPERF3 (de `iperf3_offsets`).
  - `fingerprint(item: dict) -> str` : sha1 du JSON trié de l'élément sans `FP`.
  - `offset_for(probe: str, uid: str, every_s: int, synchronized: bool) -> float`
  - `next_slot(now: float, every_s: int, offset_s: float) -> float`
  - `point(probe: str, item: dict, fields: dict, detail: dict, start: float, slot: float, aligned: bool, bound_ms: float | None, duration_ms: float) -> dict`
  - `judge(type_name: str, thresholds: dict | None, fields: dict) -> dict[str, tuple[bool, str]]` : métrique → (hors seuil, explication) ; `FAILED` toujours jugé ; une métrique absente des champs n'est pas jugée ; un seuil configuré vide (`""`) désactive la métrique.

- [ ] **Step 1 : écrire les tests qui échouent**

```python
def test_registry_matches_spec():
    assert set(st.TYPES) == {"PING", "TCP_CONNECT", "DNS", "HTTP", "STUN", "MNAT", "IPERF3"}
    assert st.TYPES["IPERF3"].exclusive and st.TYPES["IPERF3"].min_every_s == 300
    assert st.TYPES["IPERF3"].thresholds["UP_BITRATE_MBPS"] == ("<", None)
    assert st.TYPES["MNAT"].platforms == ("windows",) and st.TYPES["MNAT"].requires == "MNAT"
    assert st.TYPES["MNAT"].min_every_s == 900 and st.TYPES["HTTP"].min_every_s == 60
    assert st.TYPES["STUN"].thresholds == {"RTT_MS": (">", 100), "LOSS_PCT": (">", 1), "JITTER_MS": (">", 30),
                                           "REORDER_PCT": (">", 0.05)}
    assert st.TYPES["HTTP"].thresholds["CERT_DAYS_LEFT"] == ("<", 14)
    assert st.TYPES["MNAT"].host_param is None and st.TYPES["HTTP"].host_param == "URL"

def test_every():
    assert st.parse_every("30s") == 30 and st.parse_every("1m") == 60 and st.parse_every("5") == 300
    assert st.parse_every("abc") is None and st.parse_every("0s") is None

def test_validation():
    ok = {"UID": "TEAMS_STUN", "TYPE": "STUN", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"],
          "PARAMS": {"HOST": "worldaz.tr.teams.microsoft.com"}}
    assert st.field_errors(ok, {"G"}, {"C1"}) == {}
    bad = dict(ok, TYPE="MNAT", EVERY="1m", MESH_GROUP_UID_LIST=[], CLIENT_UID_LIST=["NOPE"])
    e = st.field_errors(bad, {"G"}, {"C1"})
    assert {"EVERY", "ASSIGN"} <= set(e)                       # 1 min < 15 min ; sonde inconnue
    assert "PARAMS.HOST" in st.field_errors(dict(ok, PARAMS={}), {"G"}, set())
    assert "PARAMS.SERVER" in st.field_errors(                 # RECORD MX sans SERVER : refusé
        {"UID": "D", "TYPE": "DNS", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"],
         "PARAMS": {"NAME": "x.org", "RECORD": "MX"}}, {"G"}, set())
    assert "UID" in st.field_errors(dict(ok, UID="bad name!"), {"G"}, set())
    ip = {"UID": "DC_IPERF", "TYPE": "IPERF3", "EVERY": "1h", "MESH_GROUP_UID_LIST": ["G"],
          "PARAMS": {"HOST": "iperf.example.net"}}
    assert st.field_errors(ip, {"G"}, set()) == {}
    assert "SYNCHRONIZED" in st.field_errors(dict(ip, SYNCHRONIZED=True), {"G"}, set())
    assert "PARAMS.DURATION_S" in st.field_errors(dict(ip, PARAMS={"HOST": "h", "DURATION_S": 120}), {"G"}, set())

def test_iperf3_offsets_spread():
    cfg = {"SERVER_CLIENT": [{"UID": u, "MESH_GROUP_UID_LIST": ["G"]} for u in ("C", "A", "B")]}
    t = {"TYPE": "IPERF3", "EVERY": "15m", "MESH_GROUP_UID_LIST": ["G"],
         "PARAMS": {"HOST": "h", "DIRECTION": "both", "DURATION_S": 10}}
    offsets, fits = st.iperf3_offsets(t, cfg)
    assert offsets == {"A": 0.0, "B": 300.0, "C": 600.0} and fits is True
    many = {"SERVER_CLIENT": [{"UID": f"P{i:02}", "MESH_GROUP_UID_LIST": ["G"]} for i in range(40)]}
    assert st.iperf3_offsets(t, many)[1] is False              # 40 × 25 s × 1,5 > 900 s

def test_effective_probes_union():
    cfg = {"SERVER_CLIENT": [{"UID": "A", "MESH_GROUP_UID_LIST": ["G"]}, {"UID": "B", "MESH_GROUP_UID_LIST": ["G"]},
                             {"UID": "C", "MESH_GROUP_UID_LIST": []}]}
    t = {"MESH_GROUP_UID_LIST": ["G"], "CLIENT_UID_LIST": ["C", "A", "GONE"]}
    assert st.effective_probes(t, cfg) == ["A", "B", "C"]

def test_skip_reasons():
    assert st.skip_reason("MNAT", None, "windows-x86_64") == "Probe too old"
    assert st.skip_reason("MNAT", ["PING"], "linux-x86_64") == "Windows only"
    assert st.skip_reason("MNAT", ["PING"], "windows-x86_64") == "MNAT not installed"
    assert st.skip_reason("STUN", ["STUN"], "linux-x86_64") is None

def test_payload_skips_invalid_instances():           # Review Focus 2
    cfg = {"SERVER_CLIENT": [{"UID": "A", "MESH_GROUP_UID_LIST": ["G"]}], "MESH_GROUP": [{"UID": "G"}],
           "TARGET": [{"UID": "OK", "TYPE": "PING", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"],
                       "PARAMS": {"HOST": "1.1.1.1"}},
                      {"UID": "BAD1", "TYPE": "WHAT", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"]},
                      {"UID": "BAD2", "TYPE": "PING", "EVERY": "abc", "MESH_GROUP_UID_LIST": ["G"],
                       "PARAMS": {"HOST": "1.1.1.1"}},
                      {"UID": "OFF", "TYPE": "PING", "EVERY": "1m", "ENABLED": False,
                       "MESH_GROUP_UID_LIST": ["G"], "PARAMS": {"HOST": "1.1.1.1"}}]}
    items = st.payload_for("A", cfg, ["PING"], "linux-x86_64")
    assert [i["UID"] for i in items] == ["OK"] and items[0]["EVERY_S"] == 60
    assert items[0]["PARAMS"]["COUNT"] == 10 and items[0]["FP"] == st.fingerprint(items[0])

def test_payload_capped():
    cfg = {"SERVER_CLIENT": [{"UID": "A", "MESH_GROUP_UID_LIST": ["G"]}], "MESH_GROUP": [{"UID": "G"}],
           "TARGET": [{"UID": f"T{i:03}", "TYPE": "PING", "EVERY": "1m", "MESH_GROUP_UID_LIST": ["G"],
                       "PARAMS": {"HOST": "1.1.1.1"}} for i in range(60)]}
    assert len(st.payload_for("A", cfg, ["PING"], "linux-x86_64")) == 50

def test_slots():
    assert st.offset_for("A", "T", 60, True) == 0
    o = st.offset_for("A", "T", 60, False)
    assert 0 <= o < 60 and o == st.offset_for("A", "T", 60, False) != st.offset_for("B", "T", 60, False)
    assert st.next_slot(1000.0, 60, 0) == 1020.0 and st.next_slot(1020.0, 60, 0) == 1080.0
    assert st.next_slot(1000.0, 60, 30.5) == 1010.5

def test_point_and_judge():
    p = st.point("A", {"UID": "T", "TYPE": "STUN"}, {"RTT_MS": 120.0, "LOSS_PCT": 0.0}, {"public_ip": "x"},
                 start=1000.0, slot=1000.0, aligned=True, bound_ms=0.4, duration_ms=210.0)
    assert p["measurement"] == "SYNTRAF_TARGET" and p["tags"] == {"TARGET": "T", "TYPE": "STUN", "SERVER": "A"}
    assert p["fields"]["FAILED"] == 0 and p["fields"]["ALIGNED"] == 1 and p["fields"]["SLOT"] == 1000.0
    assert json.loads(p["fields"]["DETAIL"]) == {"public_ip": "x"}
    j = st.judge("STUN", None, p["fields"])
    assert j["RTT_MS"][0] is True and j["LOSS_PCT"][0] is False and j["FAILED"][0] is False
    assert "JITTER_MS" not in j                                     # absente : pas jugée
    assert "RTT_MS" not in st.judge("STUN", {"RTT_MS": ""}, p["fields"])   # seuil vidé : désactivé
```

- [ ] **Step 2 : lancer, vérifier l'échec** — `python -m pytest -q -p no:cacheprovider lab/tests/test_targets.py` → `ModuleNotFoundError: lib.st_targets`.
- [ ] **Step 3 : implémenter `lib/st_targets.py`** selon les interfaces ci-dessus. `UID` : `^[A-Za-z0-9_-]{2,50}$` (comme ailleurs). Décalage non synchronisé :
  `int(hashlib.sha256(f"{probe}|{uid}".encode()).hexdigest()[:12], 16) % (every_s * 1000) / 1000`. Créneau :
  `floor((now - offset) / every) * every + offset + every`. `DETAIL` = `json.dumps(detail, separators=(",", ":"))`.
  Une instance invalide dans `payload_for` est journalisée une seule fois par (UID, erreur).
- [ ] **Step 4 : relancer** → PASS. Puis la suite complète (référence : tout vert).
- [ ] **Step 5 : commit** `feat(targets): registre des types, validation et charge par sonde`.

---

### Task 2 : exécutants TCP_CONNECT, HTTP, DNS (`lib/st_target_runners.py`)

**Files :** Create `lib/st_target_runners.py` · Test `lab/tests/test_target_runners.py`

**Interfaces :**
- Consumes : `st_targets.TYPES` (défauts des paramètres).
- Produces : chaque exécutant `run_<type>(params: dict, deadline_s: float) -> tuple[dict, dict]` (champs numériques, détails) ; ne lève jamais ; échec = `({"FAILED": 1, ...}, {"error": "<message>"})`.
  `run_tcp_connect`, `run_http`, `run_dns` ; `dns_query(name: str, rtype: str, qid: int) -> bytes` ;
  `dns_parse(data: bytes, qid: int) -> tuple[int, list[str]]` (RCODE, réponses en texte) ;
  `RUNNERS: dict[str, callable]` (complété aux Tasks 3 et 4).

- [ ] **Step 1 : tests qui échouent**, contre des services locaux lancés dans le test (fil + socket) :
  - `test_tcp_connect_ok_and_refused` : écoute locale → `FAILED == 0`, `CONNECT_MS >= 0`, `FAILED_PCT == 0` ; port fermé → `FAILED == 1`, `FAILED_PCT == 100`, `"refused" in detail["error"].lower()`.
  - `test_http_timings` : `http.server` local qui répond 200 « hello » → `STATUS == 200`, `TTFB_MS <= TOTAL_MS`, `FAILED == 0` ; avec `EXPECT_TEXT="absent"` → `FAILED == 1` ; serveur qui répond 500 → `FAILED == 1`, `STATUS == 500`.
  - `test_https_self_signed` : serveur HTTPS local à certificat auto-signé (généré dans le test, comme les autres tests TLS du dépôt) → avec `VERIFY_TLS=False` : `FAILED == 0`, `TLS_MS > 0`, pas de `CERT_DAYS_LEFT` (certificat non vérifié, date non lue) ; avec `VERIFY_TLS=True` : `FAILED == 1`, `"certificate" in detail["error"].lower()`.
  - `test_cert_days_left` : `cert_days_left("Jan 31 00:00:00 2027 GMT", now=<2027-01-01 00:00 UTC>) == 30`.
  - `test_dns_against_local_server` : répondeur UDP local qui renvoie un A `192.0.2.7` → `RESOLVE_MS >= 0`, `ANSWERS == 1`, `detail["answers"] == ["192.0.2.7"]` ; `EXPECT="192.0.2.8"` → `MATCH == 0`, `FAILED == 1` ; répondeur muet → `FAILED == 1` avant `TIMEOUT_MS` + 0,5 s.
  - `test_dns_codec_roundtrip` : `dns_parse` d'une réponse construite à la main (A, AAAA, CNAME, MX) ; identifiant différent → réponses ignorées.
- [ ] **Step 2 : lancer, vérifier l'échec** (`ImportError`).
- [ ] **Step 3 : implémenter** (et `cert_days_left(not_after: str, now: float) -> int`, format `ssl.cert_time_to_seconds`). HTTP : `socket.getaddrinfo` (DNS_MS), `socket.create_connection` (CONNECT_MS), `ssl.SSLContext.wrap_socket` (TLS_MS ; avec vérification, `CERT_DAYS_LEFT` depuis `getpeercert()["notAfter"]` ; sans vérification, pas de `CERT_DAYS_LEFT`), `http.client.HTTPConnection` sur le socket déjà ouvert (TTFB_MS = premier octet de la réponse, TOTAL_MS = corps lu, au plus 1 Mo). DNS sans `SERVER` : `getaddrinfo` chronométré (A/AAAA). Toujours respecter `deadline_s` (temps monotone).
- [ ] **Step 4 : relancer** → PASS ; suite complète verte.
- [ ] **Step 5 : commit** `feat(targets): exécutants TCP connect, HTTP(S) et DNS`.

---

### Task 3 : exécutants STUN et PING

**Files :** Modify `lib/st_target_runners.py` · Test `lab/tests/test_target_runners.py`

**Interfaces :**
- Produces : `run_stun`, `run_ping` (même contrat qu'en Task 2) ; `stun_request(tid: bytes) -> bytes` (Binding Request RFC 5389, 20 octets, cookie `0x2112A442`) ; `stun_parse(data: bytes, tid: bytes) -> dict | None` (`{"type": int, "mapped": "ip:port" | None}`) ; `train_stats(sent: list[tuple[int, float]], received: list[tuple[int, float]]) -> dict` (RTT_MS moyen, RTT_MIN_MS, RTT_MAX_MS, JITTER_MS = moyenne des |ΔRTT| successifs dans l'ordre d'envoi, LOSS_PCT, REORDER_PCT = réponses arrivées après une réponse de numéro supérieur) ; `parse_ping(text: str, system: str) -> list[float | None]`.

- [ ] **Step 1 : tests qui échouent**
  - `test_stun_codec` : `stun_request` fait 20 octets, type `0x0001`, cookie ; `stun_parse` d'une réponse `0x0101` avec XOR-MAPPED-ADDRESS de `203.0.113.5:40000` → `mapped == "203.0.113.5:40000"` ; mauvais TID → `None`.
  - `test_stun_against_local_responder` : répondeur UDP local qui répond aux Binding, en ignorant la 3ᵉ requête → `COUNT=10` : `LOSS_PCT == 10.0`, `FAILED == 0`, `detail["public_ip"]` présent ; répondeur muet → `FAILED == 1`, `LOSS_PCT == 100.0`.
  - `test_train_stats` : RTT 10, 12, 11 ms → `JITTER_MS == 1.5` ; réponses 1, 3, 2 → `REORDER_PCT` > 0.
  - `test_parse_ping` : sorties réelles Linux (iputils) et Windows (français et anglais) enregistrées dans `lab/tests/data/ping_*.txt` → listes de RTT avec `None` pour les pertes.
  - `test_unresolvable_host_every_type` (Review Focus 5) : `HOST="nonexistent.invalid"` pour PING, TCP_CONNECT, STUN, HTTP (`URL="http://nonexistent.invalid/"`), DNS (`NAME="nonexistent.invalid"`) → `FAILED == 1`, `detail["error"]` non vide, retour en moins de `TIMEOUT_MS`/1000 + 2 s.
- [ ] **Step 2 : lancer, vérifier l'échec.**
- [ ] **Step 3 : implémenter.** STUN : nom résolu à chaque passe ; socket liée à `SOURCE_PORT` si non nul (port occupé → `FAILED`, message clair) ; DSCP par `IP_TOS` (`DSCP << 2`) ; requêtes espacées de `SPACING_MS`, réponses appariées par TID ; `detail` = `{"public_ip", "relay_ip"}`. PING : commande du système (`ping -c N -i SPACING -W s -s SIZE [-Q TOS]` sous Linux ; `ping -n N -w ms -l SIZE` sous Windows, espacement fixe d'1 s et DSCP ignoré, signalés dans `detail["note"]`) ; `SPACING_MS` minimal 200 ; RTT et pertes par `parse_ping`, puis `train_stats`. `RUNNERS` complété.
- [ ] **Step 4 : relancer** → PASS ; suite complète verte ; aussi dans l'image du lab (`sh /tmp/dtest.sh lab/tests/test_target_runners.py`, ping Linux réel).
- [ ] **Step 5 : commit** `feat(targets): exécutants STUN (relais Teams) et ping`.

---

### Task 4 : MNAT (`lib/st_target_mnat.py`)

**Files :** Create `lib/st_target_mnat.py`, `lab/tests/data/mnat_performance_results.tsv` · Test `lab/tests/test_target_mnat.py`

**Interfaces :**
- Produces : `find_tool(configured: str | None = None) -> str | None` (`GLOBAL.MNAT_PATH` puis chemins d'installation connus, Windows seulement) ; `parse_results(text: str) -> list[dict]` (une ligne par passe, colonnes repérées par mots-clés insensibles à la casse : loss, latency, jitter, reorder, sent, received, relay) ; `run_mnat(params: dict, deadline_s: float, tool: str | None = None) -> tuple[dict, dict]` (champs LOSS_PCT, RTT_MS, JITTER_MS, REORDER_PCT, PACKETS_SENT, PACKETS_RECEIVED ; `detail["relay"]`) ; `register(configured: str | None) -> bool` : ajoute `RUNNERS["MNAT"]` seulement si `find_tool(configured)` trouve l'outil (appelé par la sonde avant sa salutation, Task 5, avec `GLOBAL.MNAT_PATH` de sa configuration locale ; un outil installé après la connexion est vu à la reconnexion suivante).

- [ ] **Step 1 : reconnaissance sur un vrai poste Windows (avec l'utilisateur, avant tout code).** Installer MNAT, lancer en SYSTEM (`psexec -s` ou tâche planifiée) `NetworkAssessmentTool.exe /qualitycheck`, noter : chemin d'installation, durée d'une passe, réglage de la durée (fichier `.config` de l'outil ?), emplacement du fichier de résultats en SYSTEM, en-têtes exacts. Copier un fichier de résultats réel (sans IP privée) dans `lab/tests/data/mnat_performance_results.tsv`. Si la durée n'est pas réglable proprement : retirer `DURATION_S` du registre (Task 1) dans ce même commit.
- [ ] **Step 2 : tests qui échouent** — `test_parse_real_results` (fichier réel → valeurs attendues lues à la main dans le fichier) ; `test_parse_tolerates_header_variants` (mêmes données, en-têtes en d'autres casses/libellés) ; `test_run_mnat_with_fake_tool` (faux outil : script `.cmd`/`.py` qui écrit le fichier dans le dossier attendu → champs remplis ; outil qui dépasse `deadline_s` → tué, `FAILED == 1`) ; `test_not_registered_without_tool`.
- [ ] **Step 3 : lancer, vérifier l'échec ; Step 4 : implémenter** (lecture du fichier de résultats ajouté depuis le lancement seulement : position de fin mémorisée avant la passe) ; **Step 5 : relancer** → PASS.
- [ ] **Step 6 : commit** `feat(targets): MNAT sur les sondes Windows (outil Microsoft installé à part)`.

---

### Task 4b : IPERF3 vers un serveur externe (`lib/st_target_iperf3.py`)

**Files :** Create `lib/st_target_iperf3.py`, `lab/tests/data/iperf3_udp_client.json` (sortie réelle capturée dans le lab) · Test `lab/tests/test_target_iperf3.py`

**Interfaces :**
- Consumes : `st_tcp_tests.client_args(binary, test, address, port, direction, auth)` avec `auth=()`, `st_tcp_tests.parse_result(text)`, `st_tcp_tests.result_error(text)`.
- Produces : `args_for(binary: str, params: dict, direction: str) -> list[str]` (UDP : `-u -b BANDWIDTH`) ; `parse_udp(text: str) -> dict` (`BITRATE_MBPS`, `LOSS_PCT`, `JITTER_MS`, `OUT_OF_ORDER` depuis `end.sum`) ; `is_busy(error: str) -> bool` ; `run_iperf3(params: dict, deadline_s: float, binary: str | None = None, sleep=time.sleep) -> tuple[dict, dict]` (champs `UP_*`/`DOWN_*`, `detail["error"]`, `detail["attempts"]`) ; `register(binary: str | None) -> bool` (ajoute `RUNNERS["IPERF3"]` si le binaire répond à `--version`).

- [ ] **Step 1 : tests qui échouent**
  - `test_args_udp_and_reverse` : UDP download → contient `-u`, `-b 10M`, `-R`, `-J`, pas de `--username` ; TCP sans BANDWIDTH → pas de `-b`.
  - `test_parse_udp_real_output` : fichier réel → `LOSS_PCT`, `JITTER_MS` égaux aux valeurs du fichier.
  - `test_busy_retries_then_fails` : faux binaire qui répond « the server is busy running a test » → 3 tentatives (1 + 2), `sleep` appelé avec des valeurs entre 5 et 20, puis `FAILED == 1`, `"busy" in detail["error"]`.
  - `test_both_runs_two_passes` : faux binaire qui renvoie un JSON TCP valide → champs `UP_BITRATE_MBPS` et `DOWN_BITRATE_MBPS` présents.
  - `test_deadline_kills` : faux binaire qui ne rend pas la main → tué avant `deadline_s`, `FAILED == 1`.
- [ ] **Step 2 : échec ; Step 3 : implémenter ; Step 4 : relancer** → PASS ; aussi dans l'image du lab (vrai iperf3 contre `iperf3 -s` local) ; suite complète verte.
- [ ] **Step 5 : commit** `feat(targets): test iperf3 TCP/UDP vers un serveur externe`.

---

### Task 5 : planificateur de la sonde et câblage côté sonde

**Files :** Create `lib/st_target_scheduler.py` · Modify `lib/st_mesh.py` (`CLIENT_CAPABILITIES` l. 756, salutation l. 760-775, boucle de commandes l. 1236-1262), `lib/st_process_and_thread.py` (après TWAMP, l. 83-90) · Test `lab/tests/test_target_scheduler.py`

**Interfaces :**
- Consumes : `st_targets.offset_for/next_slot/point`, `st_target_runners.RUNNERS`, `st_clock.SYNC.read() -> (now, bound_ms, epoch) | None`.
- Produces :
  - `class Scheduler(runners, clock, mono=time.monotonic, wall=time.time, workers=4)` ;
    `set_targets(items: list[dict]) -> None` (garde le rythme des éléments dont `FP` n'a pas changé) ;
    `due(mono_now: float) -> list[dict]` (passes à lancer maintenant ; pur, testable) ;
    `run_now(uid: str) -> bool` ; `start(probe: str, queue: dict, enqueue) -> None`.
  - `MANAGER = Manager()` ; `Manager.sync(config, queue, enqueue)` : lit `config["TARGETS"]` et `config["CLIENT"]["CLIENT_UID"]`, démarre le fil au premier appel.
  - Sonde : `CLIENT_CAPABILITIES` + `"TARGETS"` ; avant la salutation `st_target_mnat.register(_config["GLOBAL"].get("MNAT_PATH"))` et `st_target_iperf3.register(_config["GLOBAL"].get("IPERF3_BINARY_PATH"))`, puis salutation + `"TARGET_TYPES": sorted(RUNNERS)` ; commande `TARGETS` → `_config["TARGETS"] = PAYLOAD["TARGETS"]` puis `MANAGER.sync(...)` ; commande `TARGET_RUN` → `MANAGER.run_now(PAYLOAD["UID"])`.

- [ ] **Step 1 : tests qui échouent** (horloge simulée : objet `clock` dont `read()` renvoie `(t, 0.5, 1)` ou `None` ; exécutants factices qui notent leurs appels) :
  - `test_synchronized_slots_align` : deux planificateurs (sondes A et B), même élément synchronisé `EVERY_S=60` → `due()` les déclenche au même créneau (multiple de 60).
  - `test_unsynchronized_offsets_stable` : décalage = `offset_for`, identique après `set_targets` avec la même `FP`.
  - `test_skip_when_still_running` : exécutant bloqué → le créneau suivant est sauté, compteur `SKIPPED` incrémenté.
  - `test_mnat_exclusive` : un élément MNAT et un élément IPERF3 dus en même temps → un seul lancé, l'autre au créneau suivant.
  - `test_iperf3_imposed_offset` : élément IPERF3 avec `OFFSET_S=300` → créneau = multiple de `EVERY_S` + 300 (pas le décalage haché).
  - `test_unsynced_clock_runs_unaligned` : `read()` → `None` → la passe a lieu sur `wall()`, point `ALIGNED == 0`.
  - `test_no_catch_up_burst` (Review Focus 1) : la monotone saute de 2 h → une seule passe, puis reprise au créneau suivant.
  - `test_runner_exception_becomes_failed` : exécutant qui lève → point `FAILED == 1`, planificateur vivant.
  - `test_set_targets_changed_fp_resets` : `FP` changée → nouvel élément, l'ancien n'est plus planifié.
- [ ] **Step 2 : lancer, vérifier l'échec.**
- [ ] **Step 3 : implémenter** : tas `(échéance_mono, uid)` ; conversion heure SYNTRAF → monotone : `deadline_mono = mono_now + (slot - syntraf_now)` ; après chaque passe, créneau suivant calculé depuis l'heure courante (jamais en rattrapant) ; délai dur par passe = `TIMEOUT_MS`/1000 × COUNT + 5 s (MNAT : 10 min ; IPERF3 : `pass_seconds` + 45 s pour les nouvelles tentatives) ; un verrou unique pour les types `exclusive` ; `concurrent.futures.ThreadPoolExecutor(workers)` ; envoi par `enqueue(queue, point)`.
- [ ] **Step 4 : câblage sonde dans `st_mesh.py` et `st_process_and_thread.py`** (bloc `try/except` journalisé, comme TWAMP : jamais bloquant).
- [ ] **Step 5 : relancer** → PASS ; suite complète verte (`test_probe_channel_lot7.py`, `test_fuzz_control_channel.py` compris).
- [ ] **Step 6 : commit** `feat(targets): planificateur de la sonde sur l'horloge SYNTRAF`.

---

### Task 6 : serveur — distribution, réception, grille (`lib/st_targets_server.py`)

**Files :** Create `lib/st_targets_server.py` · Modify `lib/st_mesh.py` (capacités serveur l. 1720-1725 ; `obj_client.target_types` à l'AUTH près de l. 1603 ; envoi des actions près de l. 1833 ; `server_save_metric` l. 1478-1490), `lib/st_channel_guard.py:23`, `syntraf.py` (à côté de `paths_tick`, l. 350) · Test `lab/tests/test_targets_server.py`

**Interfaces :**
- Consumes : `st_targets.payload_for/skip_reason/effective_probes/fingerprint/judge` ; `st_cc_commands.replace_action/enqueue`.
- Produces :
  - `class TargetStore(path)` : `record(probe, target, type_name, fields, detail, at) -> None` ; `latest() -> dict[tuple[str, str], dict]` ; `drop(keys_alive: set) -> None` ; `store() -> TargetStore` (`<données>/targets.json`, écriture atomique).
  - `receive(payload: list, config: dict, reporter: str, target_store=None, book=None, maintenance=None, now=None) -> list` : retire les points `SYNTRAF_TARGET` ; garde ceux d'instances attribuées à `reporter` (sinon journal + rejet) ; enlève `DETAIL` avant la base ; enregistre ; renvoie le reste plus les points nettoyés (les paramètres `book` et `maintenance` servent à la Task 7, qui ajoute l'appel au jugement).
  - `tick(config, dict_of_clients, commands, now=None) -> list[str]` : pour chaque sonde connectée avec la capacité `TARGETS`, envoie `{"ACTION": "TARGETS", "TARGETS": items}` par `replace_action` si la liste des `FP` ou la session (`status_since`) a changé ; renvoie les UID servis.
  - `run_now(config, uid, dict_of_clients, commands) -> list[str]` : `{"ACTION": "TARGET_RUN", "UID": uid}` aux sondes effectives connectées et compatibles.
  - `grid(config, dict_of_clients, target_store=None) -> dict` : `{"targets": [...], "probes": [...], "cells": {"<target>|<probe>": {"state": "ok"|"warn"|"failed"|"skipped"|"pending"|"unassigned", "value", "unit", "at", "reason", "detail"}}}` ; instance invalide → ligne avec `"error"` et cases vides.
  - `st_mesh` côté serveur : `CAPABILITIES` du serveur + `"TARGETS"` ; `obj_client.target_types = PAYLOAD.get("TARGET_TYPES")` (liste de textes, sinon `None`) ; actions `TARGETS` et `TARGET_RUN` envoyées par `sock_send(sckt, {...sans ACTION}, "<ACTION>")`.
  - `syntraf.py` : `targets_tick(config, dict_of_clients, commands)` dans un `try/except` journalisé.

- [ ] **Step 1 : tests qui échouent**
  - `test_receive_keeps_only_assigned` : point d'une instance attribuée → enregistré, `DETAIL` retiré du point renvoyé ; point d'une instance non attribuée à `reporter` → retiré ; autres mesures intactes.
  - `test_tick_pushes_on_change_and_reconnect` : premier tick → action ; deuxième sans changement → rien ; `status_since` changé → action ; instance modifiée → action.
  - `test_tick_pushes_to_probe_without_flows` (Review Focus 3) : sonde dans `CLIENT_UID_LIST` seulement, sans groupe → reçoit l'action.
  - `test_tick_ignores_old_probe` : sonde sans capacité `TARGETS` → aucune action ; `grid` la montre `skipped` « Probe too old ».
  - `test_grid_states` : ok / warn (seuil franchi) / failed / skipped Windows only / unassigned / pending (attribuée, sans résultat).
  - `test_grid_with_invalid_instance` (Review Focus 2) : instance `TYPE="WHAT"` → ligne avec `error`, le reste de la grille intact.
  - `test_channel_guard_accepts_target` : `"SYNTRAF_TARGET" in st_channel_guard.CLIENT_MEASUREMENTS`.
- [ ] **Step 2 : lancer, vérifier l'échec. Step 3 : implémenter. Step 4 : câblage `st_mesh.py`, `st_channel_guard.py`, `syntraf.py`.**
- [ ] **Step 5 : relancer** → PASS ; suite complète verte (`test_channel_guard.py`, `test_fuzz_control_channel.py`).
- [ ] **Step 6 : commit** `feat(targets): distribution aux sondes, réception et grille côté serveur`.

---

### Task 7 : alertes des cibles et chemin vers la cible

**Files :** Modify `lib/st_baseline.py` (après `HEALTH_BOOK`, l. 500 ; `persist_alerts` l. 506 ; `summary` l. 653), `lib/st_targets_server.py`, `lib/st_paths.py` (`request` l. 269, `tick` l. 332), `lib/webui/templates/alerts.html` (l. 40-66) · Test `lab/tests/test_targets_server.py`, `lab/tests/test_paths.py`

**Interfaces :**
- Produces :
  - `st_baseline.TARGET_BOOK = AlertBook(open_after=3, close_after=3)`, persisté sous `"targets"`, inclus dans `summary()`.
  - `st_targets_server.judge_result(book, config, probe, target, fields, now, maintenance=None) -> list[str]` : par métrique de `st_targets.judge`, `book.update((target, probe, metric), Verdict(bad, 1.0 if bad else 0.0, explanation), now, info)` ; `info = {"KIND": "target", "TARGET", "TYPE", "SERVER": probe, "METRIC": metric}` ; sonde en maintenance (`maintenance.covers_node(probe)`) → pas de jugement. À l'événement `"open"` d'une instance à hôte : `st_paths.store().request(probe, target, "alert", now, alert=info, address=<hôte>)`.
  - `tick` (Task 6) appelle `book.forget(keys_alive)` avec les clés (instance, sonde effective, métrique jugeable) et `target_store.drop(...)`.
  - `st_paths.PathStore.request(..., address: str | None = None)` : adresse externe gardée dans `rec["target_address"]` ; `st_paths.tick` l'utilise (validée par `HOST_RE`) au lieu de chercher une sonde ; pour une URL, l'hôte est extrait par `urllib.parse.urlsplit`.
  - `alerts.html` : `KIND === "target"` → libellé `${row.SERVER} → ${row.TARGET} (${row.TYPE})`, lien « Investigate » vers `/targets.html?target=…&client=…` et, s'il y a une trace, vers Paths.

- [ ] **Step 1 : tests qui échouent**
  - `test_target_alert_hysteresis` : 2 résultats hors seuil → pas d'alerte ; 3ᵉ → ouverte avec `KIND == "target"` ; 3 bons → fermée.
  - `test_maintenance_suppresses` : sonde en maintenance → aucune mise à jour du carnet.
  - `test_alert_open_requests_path_to_host` : ouverture sur une instance STUN → une demande de chemin `target_address == "worldaz.tr.teams.microsoft.com"` ; MNAT → aucune.
  - `test_deleted_instance_cleans_up` (Review Focus 4) : alerte ouverte, instance retirée de la config → après `tick`, alerte fermée, `grid` sans la ligne, point tardif rejeté par `receive`.
  - `test_paths_external_address` (dans `test_paths.py`) : `request(..., address="1.1.1.1")` → `tick` envoie `PATH_TRACE` avec `ADDRESS == "1.1.1.1"` même si la destination n'est pas une sonde.
  - `test_summary_includes_targets` : une alerte de cible apparaît dans `st_baseline.summary()["open"]`.
- [ ] **Step 2 : échec ; Step 3 : implémenter ; Step 4 : relancer** → PASS ; suite complète verte (`test_baseline.py`, `test_alert_history.py`, `test_paths.py`).
- [ ] **Step 5 : commit** `feat(targets): alertes à seuils et chemin vers la cible`.

---

### Task 8 : configuration et API

**Files :** Modify `lib/st_mesh_group_ops.py` (après les tests TCP, l. 2350 ; `LIVE_SECTIONS` l. 1014), `lib/webui/st_api_v1.py` (après l. 378 ; OpenAPI l. 956), `lib/webui/i18n_extract.py` (`PYTHON` : + `st_targets.py`, `st_targets_server.py`), `etc/config_example.toml` · Test `lab/tests/test_webui_api.py` (ou `lab/tests/test_targets_api.py` si le fichier existant s'y prête mal)

**Interfaces :**
- Produces (`st_mesh_group_ops`) : `list_targets(state) -> list` ; `create_target(state, values, actor, dry_run=False)` ; `update_target(state, uid, values, actor, dry_run=False)` ; `delete_target(state, uid, actor, dry_run=False)` ; `run_target_now(state, uid, actor) -> dict` ; `targets_status(state) -> dict` (= `grid`) ; `target_types() -> dict` (registre + modèles sérialisés) ; `target_preview(state, values) -> dict` (`{"runs_on": [...], "skipped": {probe: reason}, "load_warning": str | None}`) ; actions d'audit `CREATE_TARGET UPDATE_TARGET DELETE_TARGET RUN_TARGET`. Erreurs : `OpError(409, "Target '<uid>' already exists", {"UID": "This name is already used"})`, `OpError(404, "Target '<uid>' not found")`, erreurs de champ de `st_targets.field_errors`.
  Avertissement de charge : instance synchronisée dont l'hôte est visé par ≥ 20 sondes → `"<n> probes will query <host> in the same second"`.
  IPERF3 : `iperf3_offsets(...)[1] is False` → erreur de champ `EVERY` : `"Too short for <n> probes: at least <s> s"` (création, modification, et aperçu) ; `preview` ajoute `"traffic": "<x> MB per pass, <y> GB per day"` (durée × débit × sens × sondes ; TCP sans BANDWIDTH : « unlimited ») et avertit si une autre instance IPERF3 vise le même HOST:PORT.
- Routes : `GET|POST /api/v1/config/targets`, `PUT|DELETE /api/v1/config/targets/<uid>` (`?dry_run=1`), `POST /api/v1/config/targets/<uid>/run`, `POST /api/v1/config/targets/preview`, `GET /api/v1/targets/types`, `GET /api/v1/targets/status`, `GET /api/v1/targets/<uid>/history?client=&from=&to=` (lecture VictoriaMetrics de la métrique principale et de `FAILED`, pas de 60 s, 31 jours au plus). Toutes dans l'OpenAPI.

- [ ] **Step 1 : tests qui échouent** — création valide (201, présente dans le TOML écrit, événement d'audit) ; doublon (409) ; champ invalide (400 avec la clé `PARAMS.HOST`) ; `dry_run` n'écrit rien ; suppression ; `preview` (sonde Linux dans un groupe + instance MNAT → `skipped == {"A": "Windows only"}`) ; avertissement de charge à 20 sondes ; IPERF3 à 40 sondes en 15 min → 400 `EVERY` ; `preview` IPERF3 UDP 10M, 10 s, both, 3 sondes → `traffic` « 75 MB per pass » ; `types` renvoie les sept types et les six modèles ; `TARGET` dans `LIVE_SECTIONS` ; chaque route présente dans `/api/v1/openapi.json`.
- [ ] **Step 2 : échec ; Step 3 : implémenter (sur le modèle exact de `create_tcp_test`… l. 2290-2330) ; Step 4 : relancer** → PASS ; suite complète verte (`test_fuzz_api.py`, `test_i18n.py` : messages d'erreur traduits dans `fr.json`).
- [ ] **Step 5 : commit** `feat(targets): configuration et API des cibles`.

---

### Task 9 : interface Targets

**Files :** Create `lib/webui/templates/targets.html` · Modify `lib/webui/st_home_bp.py` (route `/targets.html`, comme `/tcp_tests.html` l. 132), `lib/webui/templates/base.html` (menu Configuration, après « TCP tests » : `("/targets.html", "fa-bullseye", "Targets")`), `templates/mesh_group_config.html`, `templates/client_config.html`, `lib/webui/static/i18n/fr.json` · Test `lab/tests/test_i18n.py` (existant), test visuel du lab

**Interfaces :** Consumes les routes de la Task 8 uniquement.

Contenu exigé (textes exacts en anglais, traduits dans `fr.json`) :
- Onglets **Results** (par défaut) et **Configure** ; paramètres d'URL `target` et `client` ouvrent le panneau de la case.
- Results : filtres `mesh group`, `type`, `problems only` ; grille de la spec (états ok ● / over threshold ▲ / failed ✖ / not assigned — / skipped avec la raison en infobulle ; ⏱ pour synchronisé) ; rafraîchie toutes les 30 s ; clic sur une case → panneau : historique (route history), dernier résultat complet, erreur, IP publique, relais, boutons **Run now** et **Trace path** ; clic sur une instance synchronisée → tableau de comparaison de ses sondes au même créneau (champ `SLOT`).
- Configure : tableau (Name, Type, Target, Every, Synchronized, Assigned to, Enabled, actions Edit / Duplicate / Run now / Delete) via `st_crud.js` ; **New target** → choix du type (cartes, badge « Windows only ») ou d'un modèle → formulaire généré depuis `/api/v1/targets/types` : Name, Description, paramètres, **Schedule** (Every, case **Synchronized** : « All probes run this test at the same instant, to compare them. »), **Assign to** (mesh groups, probes), **Alert thresholds** (repliable, prérempli) ; aperçu en direct par `preview` (« Runs on N probes · skipped on M (reason) », avertissement de charge) ; puis le diff habituel.
- Pages mesh group et client : ligne en lecture seule « Targets: … » avec lien vers `/targets.html`.

- [ ] **Step 1 :** `python -m lib.webui.i18n_extract` → les nouveaux textes apparaissent sans traduction (`test_i18n.py` rouge une fois la page écrite).
- [ ] **Step 2 : écrire la page, la route, le menu, les lignes des pages mesh group / client.**
- [ ] **Step 3 : traductions dans `fr.json`** → `test_i18n.py` vert ; suite complète verte.
- [ ] **Step 4 : test visuel du lab** (puppeteer-core + Chrome headless, jeton Bearer temporaire, pas de networkidle — voir la mémoire « Test visuel du lab ») : créer une instance depuis le modèle « Teams relay — STUN », voir la grille se remplir, ouvrir le panneau d'une case, basculer en français. Captures gardées hors du dépôt.
- [ ] **Step 5 : commit** `feat(targets): page Targets (résultats et configuration)`.

---

### Task 10 : tableau Grafana, documentation, bout en bout dans le lab

**Files :** Modify `lib/st_grafana_dashboards.py` (`targets_dashboard()` sur le modèle de `tcp_dashboard()` l. 696 ; ajout à `all_dashboards()` l. 774 : `("syntraf-targets.json", targets_dashboard())`), `etc/config_example.toml`, `ROADMAP.md` (v1.5 : « Targets outside the mesh » et « Teams path from a probe » cochés, avec la mention MNAT), documentation utilisateur sous `docs/` · Create `lab/tests/test_targets_docker.py` · Test `lab/tests/test_grafana_deploy.py` (existant)

- [ ] **Step 1 : tests qui échouent** — `test_targets_dashboard` : uid `syntraf-targets`, variables `target`, `type`, `server`, un panneau par métrique de chaque type, présent dans `all_dashboards()`.
- [ ] **Step 2 : implémenter le tableau ; relancer** → PASS.
- [ ] **Step 3 : `lab/tests/test_targets_docker.py`** (lab démarré, aucune autre session dessus) : instances PING, TCP_CONNECT, HTTP, DNS, STUN, et IPERF3 (UDP, both, vers un `iperf3 -s` lancé dans le conteneur du serveur, hors maillage ; sondes réparties, aucun « busy ») vers des services du lab (le serveur SYNTRAF pour HTTP/TCP, un petit répondeur STUN et DNS lancé dans un conteneur sonde), synchronisées sur `LAB_MESH` ; attendre 2 créneaux ; vérifier les séries `SYNTRAF_TARGET_*` dans VictoriaMetrics (même `SLOT` pour toutes les sondes), la grille (`/api/v1/targets/status`), puis une panne simulée (`lab/lablib/faults.py`, perte 100 % vers la cible) → alerte `KIND == "target"` ouverte en moins de 4 créneaux, refermée après le retour.
- [ ] **Step 4 : lancer** `python -m pytest -q -p no:cacheprovider lab/tests/test_targets_docker.py` → PASS ; suite complète verte.
- [ ] **Step 5 : documentation, exemple TOML, ROADMAP ; commit** `feat(targets): tableau Grafana, documentation et essai de bout en bout`.

---

## Après le plan

Relecture de toute la branche (opus), puis campagne de chasse aux bogues sur la zone (déroulé habituel du projet).
MNAT reste à valider sur un vrai poste Windows en service SYSTEM avant toute publication. Pas de push ni de
publication sans l'accord de l'utilisateur.
