# VM Windows du TrueNAS dans le lab — plan de mise en œuvre

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Raccorder la VM Windows `W11_LTSC_LAB` (192.168.3.142) au lab dans un mesh group `LAB_WIN`, avec une nouvelle sonde conteneur propre `c6`, sans rien changer à `LAB_MESH`.

**Architecture:** Les conteneurs joignent la VM, pas l'inverse : toutes les sondes de `LAB_WIN` côté lab sont `BEHIND_NAT` et ouvrent elles-mêmes les deux sens (`--bidir`). Le canal de contrôle du serveur est publié sur `127.0.0.1:16531` par défaut et sur `192.168.3.41:16531` avec `labctl up --lan`. `lablib/topology.py` décrit `LAB_WIN` à part ; tout ce qui juge la santé du lab reste limité à `LAB_MESH`.

**Tech Stack:** Python 3.14 (bibliothèque standard dans `lab/`), Docker Compose, pytest, PowerShell par SSH dans la VM, API TrueNAS par le courtier.

**Spec:** `docs/superpowers/specs/2026-12-15-vm-windows-lab-design.md`

## Global Constraints

- `LAB_MESH` inchangé : `topology.CLIENTS`, `topology.expected_flows()` (18 flux) et `labctl up` (qui attend ces 18 flux) gardent leur sens.
- Le lab ne dépend jamais de la VM : VM éteinte, `labctl up` aboutit et les scénarios passent.
- Sans `--lan`, rien n'écoute ailleurs que sur 127.0.0.1.
- Valeurs : `LAB_WIN` ; `LAB_C6` en `172.30.0.37` (service `c6`, `BEHIND_NAT = true`, `IP_ADDRESS = "0.0.0.0"`) ; VM `W11_LAB`, `IP_ADDRESS = "192.168.3.142"` ; PC `192.168.3.41` ; port publié `16531` → `6531` ; profil `LAB_PROFILE`.
- Sonde de la VM : `syntraf-probe-0.45.428-windows-x86_64.zip` (release v0.45.428), service Windows (pas `-User`).
- VM allumée seulement pendant les essais ; Claude la démarre et l'arrête par l'API TrueNAS (courtier, approbation de l'utilisateur).
- Tests unitaires : `python -m pytest -q -p no:cacheprovider lab/tests -m "not docker"` depuis la racine du dépôt.
- Lab partagé : le prendre puis le rendre dans `QA/COORDINATION_SYNTRAF_B.md` (une ligne « OCCUPÉ » / « LIBRE »).
- Commentaires et messages en français. Commits atomiques ; le crochet incrémente la version ; pas de push.

## Review Focus

1. VM éteinte : STARLINK et LTE_5G réessaient sans fin vers 192.168.3.142 ; attendu : ni processus zombie, ni `Traceback` dans les journaux, `labctl up` sain (tâche 5, étape VM éteinte).
2. `labctl up --lan` sur un PC qui n'a pas 192.168.3.41 : attendu un avertissement et un démarrage en 127.0.0.1, jamais un échec de Docker (tâche 3, test `test_control_bind_falls_back_to_loopback`).
3. Alertes ouvertes sur `LAB_WIN` pendant `bench_alerts.py` : attendu qu'elles ne comptent ni comme fausses alertes ni comme détections (tâche 4).
4. `labctl status` avec la VM éteinte : attendu « hors ligne (normal entre deux essais) », pas une panne (tâche 3, test `test_win_summary_vm_offline`).
5. Un `labctl up` sans `--lan` après un `up --lan` recrée le serveur en 127.0.0.1 : la VM perd le canal de contrôle (et les réglages faits dans l'interface sont perdus). Attendu : documenté dans le README (tâche 2).

---

### Task 1: Topologie — sonde c6 et groupe LAB_WIN

**Files:**
- Modify: `lab/lablib/topology.py`
- Test: `lab/tests/test_topology.py`

**Interfaces:**
- Produces :
  - `SERVICES["c6"] == "172.30.0.37"` ;
  - `CONTAINER_CLIENTS: tuple[str, ...] = CLIENTS + ("c6",)` ; `SYNTRAF_NODES = ("server",) + CONTAINER_CLIENTS` ;
  - `CLIENT_UID["c6"] == "LAB_C6"` (`CLIENT_UID` construit sur `CONTAINER_CLIENTS`) ;
  - `WIN_GROUP = "LAB_WIN"`, `WIN_VM_UID = "W11_LAB"`, `WIN_VM_IP = "192.168.3.142"`, `WIN_PEERS = ("c6", "c4", "c5")` ;
  - `LAN_HOST_IP = "192.168.3.41"`, `CONTROL_HOST_PORT = 16531` ;
  - `win_flows() -> list[str]` : pour chaque pair de `WIN_PEERS`, `flow_uid(pair, VM)` puis `flow_uid(VM, pair)`.
- `CLIENTS`, `BEHIND_NAT`, `expected_flows()`, `FIXED`, `DYNAMIC` : inchangés.

- [ ] **Step 1: Write the failing tests** dans `lab/tests/test_topology.py`

```python
def test_c6_is_a_lab_node_but_not_a_lab_mesh_member():
    assert topology.SERVICES["c6"] == "172.30.0.37" and topology.network_of("c6") == "syntraf_lab"
    assert "c6" in topology.SYNTRAF_NODES and "c6" not in topology.CLIENTS
    assert topology.CLIENT_UID["c6"] == "LAB_C6"
    assert len(topology.expected_flows()) == 18 and not any("LAB_C6" in f for f in topology.expected_flows())


def test_win_flows_pair_the_vm_with_each_peer_both_ways():
    flows = topology.win_flows()
    assert len(flows) == 6 and len(set(flows)) == 6
    assert "LAB_C6__TO__W11_LAB__ON__DSCP0" in flows and "W11_LAB__TO__STARLINK__ON__DSCP0" in flows
    assert "LTE_5G__TO__W11_LAB__ON__DSCP0" in flows
    assert not set(flows) & set(topology.expected_flows())
    assert topology.WIN_VM_IP == "192.168.3.142" and topology.LAN_HOST_IP == "192.168.3.41"
```

- [ ] **Step 2: Run** `python -m pytest -q -p no:cacheprovider lab/tests/test_topology.py` — Expected: FAIL (`KeyError: 'c6'`).
- [ ] **Step 3: Implement** the Interfaces above in `lab/lablib/topology.py`.
- [ ] **Step 4: Run** `python -m pytest -q -p no:cacheprovider lab/tests -m "not docker"` — Expected: PASS (toute la suite unitaire ; `SYNTRAF_NODES` élargi ne doit rien casser).
- [ ] **Step 5: Commit** `feat(lab): sonde c6 et groupe LAB_WIN dans la topologie`.

### Task 2: Configuration du lab — server.toml, compose, lab.env, README

**Files:**
- Modify: `lab/config/server.toml`, `lab/docker-compose.yml`, `lab/config/lab.env`, `lab/README.md`
- Test: `lab/tests/test_lab_config.py` (nouveau)

**Interfaces:**
- Consumes : constantes de la tâche 1 (le test compare `server.toml` à `topology`).
- Produces : variables de compose `CONTROL_BIND` (défaut `127.0.0.1` dans `lab.env`) et `CONTROL_HOST_PORT` (`16531`).

- [ ] **Step 1: Write the failing test** `lab/tests/test_lab_config.py` (lit `server.toml` avec `tomllib`, et `docker-compose.yml` en texte)

```python
def test_lab_win_group_members():
    clients = {c["UID"]: c for c in CONFIG["SERVER_CLIENT"]}
    assert {g["UID"] for g in CONFIG["MESH_GROUP"]} == {"LAB_MESH", "LAB_WIN"}
    assert clients["W11_LAB"]["IP_ADDRESS"] == topology.WIN_VM_IP and not clients["W11_LAB"].get("BEHIND_NAT")
    assert clients["W11_LAB"]["MESH_GROUP_UID_LIST"] == ["LAB_WIN"]
    assert clients["LAB_C6"] == {"UID": "LAB_C6", "IP_ADDRESS": "0.0.0.0", "BEHIND_NAT": True,
                                 "MESH_GROUP_UID_LIST": ["LAB_WIN"]}
    for uid in ("STARLINK", "LTE_5G"):
        assert clients[uid]["MESH_GROUP_UID_LIST"] == ["LAB_MESH", "LAB_WIN"]
    for uid in ("LAB_C1", "LAB_C2", "LAB_C3"):
        assert clients[uid]["MESH_GROUP_UID_LIST"] == ["LAB_MESH"]


def test_control_channel_published_on_loopback_by_default():
    assert '"${CONTROL_BIND:-127.0.0.1}:${CONTROL_HOST_PORT:-16531}:6531"' in COMPOSE
    assert "CONTROL_BIND=127.0.0.1" in ENV and "CONTROL_HOST_PORT=16531" in ENV
    assert "container_name: syntraf-lab-c6" in COMPOSE and "ipv4_address: 172.30.0.37" in COMPOSE
```

- [ ] **Step 2: Run** `python -m pytest -q -p no:cacheprovider lab/tests/test_lab_config.py` — Expected: FAIL.
- [ ] **Step 3: Implement** :
  - `server.toml` : `[[MESH_GROUP]] LAB_WIN` (`LAB_PROFILE`), clients `LAB_C6` et `W11_LAB` comme dans le test (commentaire d'une ligne chacun : c6 sonde propre de référence, W11_LAB VM du TrueNAS allumée pendant les essais), `LAB_WIN` ajouté à STARLINK et LTE_5G.
  - `docker-compose.yml` : publication ci-dessus sur `server` ; service `c6` calqué sur `c1` (`CLIENT_UID: LAB_C6`, `./reports/logs/c6`, volume `c6-crypto`, `172.30.0.37`) ; volume `c6-crypto`.
  - `lab.env` : `CONTROL_BIND=127.0.0.1` et `CONTROL_HOST_PORT=16531`, avec un commentaire qui renvoie à `labctl up --lan`.
  - `README.md` : tableau des services (canal de contrôle 16531), topologie (c6), section « VM Windows du TrueNAS (LAB_WIN) » : rôle, `up --lan`, accès `ssh -i ~/.ssh/w11_ltsc_lab_ed25519 lb@192.168.3.142`, VM allumée pendant les essais seulement, flux muets sinon, réenrôlement après `down --volumes`, perte du canal LAN après un `up` sans `--lan` ; budget RAM (+ c6, environ 135 Mio).
- [ ] **Step 4: Run** le test, puis `docker compose -p syntraf-lab -f lab/docker-compose.yml --env-file lab/config/lab.env config --quiet` — Expected: PASS, et compose valide (aucune sortie, code 0).
- [ ] **Step 5: Commit** `feat(lab): groupe LAB_WIN, sonde c6 et canal de contrôle publié (16531)`.

### Task 3: labctl — `up --lan` et état de LAB_WIN

**Files:**
- Modify: `lab/labctl.py`
- Test: `lab/tests/test_labctl_win.py` (nouveau)

**Interfaces:**
- Consumes : `topology.LAN_HOST_IP`, `topology.win_flows()`, `topology.WIN_VM_UID`.
- Produces :
  - `host_has_address(ip: str) -> bool` : vrai si un socket UDP peut se lier à `(ip, 0)` ;
  - `control_bind(lan: bool, has_address=host_has_address) -> tuple[str, str | None]` : `(adresse, avertissement)` ;
  - `win_summary(ages: dict[str, float | None]) -> str` : `ages` = âge en secondes du dernier point de chaque flux de `win_flows()`.
- `cmd_up` : avec `--lan`, met `os.environ["CONTROL_BIND"]` à l'adresse retenue avant `docker.compose` et affiche l'avertissement éventuel ; n'attend toujours que `expected_flows()`.
- `collect_status` : ajoute `"win_flow_age_s"` ; `cmd_status` imprime une section « LAB_WIN » après les flux de `LAB_MESH`, suivie de `win_summary(...)`.

- [ ] **Step 1: Write the failing tests**

```python
def test_control_bind_uses_lan_address_when_present():
    assert labctl.control_bind(True, has_address=lambda ip: True) == ("192.168.3.41", None)


def test_control_bind_falls_back_to_loopback():
    addr, warning = labctl.control_bind(True, has_address=lambda ip: False)
    assert addr == "127.0.0.1" and "192.168.3.41" in warning


def test_control_bind_without_lan_is_loopback():
    assert labctl.control_bind(False, has_address=lambda ip: True) == ("127.0.0.1", None)


def test_win_summary_vm_offline():
    assert "hors ligne (normal entre deux essais)" in labctl.win_summary({f: None for f in topology.win_flows()})


def test_win_summary_vm_measured():
    text = labctl.win_summary({f: 3.0 for f in topology.win_flows()})
    assert "W11_LAB" in text and "6/6" in text and "hors ligne" not in text
```

- [ ] **Step 2: Run** `python -m pytest -q -p no:cacheprovider lab/tests/test_labctl_win.py` — Expected: FAIL (`AttributeError`). Importer `labctl` comme le fait `lab/tests/test_labctl_interrupt.py`.
- [ ] **Step 3: Implement** les fonctions et l'option `--lan` (`sub.add_parser("up")`). `win_summary` : « W11_LAB : n/6 flux vivants » (vivant = âge ≤ `topology.FRESH_S`), ou « W11_LAB hors ligne (normal entre deux essais) » si aucun flux n'a de point.
- [ ] **Step 4: Run** `python -m pytest -q -p no:cacheprovider lab/tests -m "not docker"` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(labctl): up --lan (canal de contrôle sur le LAN) et état de LAB_WIN`.

### Task 4: Banc d'alertes limité à LAB_MESH

**Files:**
- Modify: `lab/bench_alerts.py`
- Test: `lab/tests/test_bench_alerts_groups.py` (nouveau)

**Interfaces:**
- Produces : `lab_mesh_only(alerts: list[dict]) -> list[dict]` (garde `MESH_GROUP == "LAB_MESH"`) ; chaque lecture de `api(url, token, "/api/v1/alerts")["open"]` dans `run()` passe par elle.

- [ ] **Step 1: Write the failing test**

```python
def test_lab_win_alerts_are_ignored():
    alerts = [{"MESH_GROUP": "LAB_MESH", "CLIENT": "LAB_C2"}, {"MESH_GROUP": "LAB_WIN", "CLIENT": "LAB_C6"}]
    assert bench_alerts.lab_mesh_only(alerts) == [alerts[0]]
```

- [ ] **Step 2: Run** — Expected: FAIL. **Step 3: Implement.** **Step 4: Run** la suite unitaire — Expected: PASS.
- [ ] **Step 5: Commit** `fix(lab): le banc d'alertes ignore LAB_WIN (VM éteinte entre deux essais)`.

### Task 5: Mise en service et validation avec la VM

Pas de code (sauf correction d'un défaut trouvé : test rouge d'abord, entrée dans `QA/BUG_REGISTER.jsonl`).

- [ ] **Step 1:** `python QA/scripts/quota_governor.py status` (mode NORMAL ou OPTIMISE), puis prendre le lab : ligne « OCCUPÉ » datée dans `QA/COORDINATION_SYNTRAF_B.md`.
- [ ] **Step 2:** `python lab/labctl.py up --lan` — Expected : « Lab sain. » ; `docker port syntraf-lab-server 6531` montre `192.168.3.41:16531`.
- [ ] **Step 3:** démarrer la VM 20 (`POST /vm/id/20/start`, courtier `truenas-api`), attendre SSH ; depuis la VM : `Test-NetConnection 192.168.3.41 -Port 16531` — Expected : `TcpTestSucceeded : True` (sinon : demander à l'utilisateur une règle de pare-feu entrante TCP 16531 limitée à 192.168.3.0/24).
- [ ] **Step 4:** dans la VM par SSH : télécharger le zip et `SHA256SUMS` de la release v0.45.428 (`gh release download v0.45.428` sur le PC puis copie sur `\\192.168.3.2\Vm\SYNTRAF\W11_LTSC_LAB`, ou `Invoke-WebRequest` dans la VM), vérifier l'empreinte, extraire, lancer `install.ps1 -Server 192.168.3.41 -ServerPort 16531 -Token <LAB_TOKEN de lab/config/lab.env> -Uid W11_LAB` — Expected : service installé et démarré ; dans `labctl logs server`, `AUTHENTICATION SUCCESSFUL … W11_LAB` (approuver l'enrôlement dans l'interface si le serveur le met en attente).
- [ ] **Step 5:** `python lab/labctl.py status` après 3 minutes — Expected : « W11_LAB : 6/6 flux vivants », et les 18 flux de `LAB_MESH` toujours vivants. Dans VictoriaMetrics, l'aller-retour STARLINK ↔ W11_LAB dépasse d'environ 30 ms celui de LAB_C6 ↔ W11_LAB. Si un sens retour reste muet : `NAT_KEEPALIVE = true` sur la sonde concernée dans `server.toml`, et recommencer.
- [ ] **Step 6: VM éteinte** — arrêter la VM (`shutdown /s /t 0` par SSH), puis `python lab/labctl.py down` et `up` (sans `--lan`) — Expected : « Lab sain. », `status` affiche « hors ligne (normal entre deux essais) » ; `python lab/labctl.py test -k "s0 or s8"` vert (pas de `Traceback`, pas de zombie malgré les connecteurs vers la VM éteinte).
- [ ] **Step 7:** suite unitaire verte ; rendre le lab (« LIBRE ») ; mettre à jour `QA/CHECKPOINT.md` (section courte : ce qui a été mis en place, VM et accès) ; commit `docs(qa): VM Windows du TrueNAS raccordée au lab (LAB_WIN)`.
