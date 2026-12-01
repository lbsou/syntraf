# Membres d'un mesh group depuis sa fenêtre — plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** ajouter et retirer des sondes d'un mesh group depuis sa fenêtre de création / modification, avec une liste
filtrable par nom adaptée à un grand parc.

**Architecture:** le serveur accepte un champ facultatif `MEMBER_UIDS` dans `create` / `update`
(`lib/st_mesh_group_ops.py`) et le traduit en ajouts / retraits dans `SERVER_CLIENT[].MESH_GROUP_UID_LIST` avant
`_commit` (aperçu, garde-fous, audit inchangés). La fenêtre (`mesh_group_config.html`) gagne un tableau
`bootstrap-table` à cases et recherche, qui alimente le résumé de topologie et n'envoie `MEMBER_UIDS` que s'il a
changé.

**Tech Stack:** Python 3 / Flask, pytest (`lab/tests`, image du lab), JavaScript sans build + bootstrap-table.

**Spec:** `docs/superpowers/specs/2026-11-30-membres-mesh-group-design.md`

## Global Constraints

- Champ d'entrée : `MEMBER_UIDS` (liste d'UID ou texte séparé par des virgules, via `_as_list`). `MEMBERS` reste le
  **nombre** renvoyé par `GET` ; ne pas le réutiliser.
- `MEMBER_UIDS` absent = appartenance inchangée ; présent = appartenance exacte.
- Les hubs du groupe restent toujours membres.
- UID non déclaré dans `SERVER_CLIENT` → `OpError(400, …, {"MEMBER_UIDS": "Declared clients only"})`, rien d'écrit.
- Actions d'audit inchangées : `CREATE_MESH_GROUP`, `UPDATE_MESH_GROUP`.
- Tout texte affiché en anglais dans le code, traduit dans `lib/webui/static/i18n/fr.json` (`test_i18n.py` le vérifie).
- Commentaires en français. Tests : `sh /tmp/dtest.sh lab/tests/<fichier>` (dépendances du lab). Le crochet
  pre-commit incrémente la version : ne pas la toucher à la main.

## Review Focus

1. Hub absent de `MEMBER_UIDS` (ou liste vide) : il reste membre, seuls les autres partent — test Tâche 1.
2. `MEMBER_UIDS: []` vide le groupe de ses non-hubs ; ce n'est pas « inchangé » — test Tâche 1.
3. Ajout de membres qui dépasse `MAX_BANDWIDTH` : refus 409 des garde-fous existants, disque intact — test Tâche 1.
4. Sonde en attente d'approbation (absente de `SERVER_CLIENT`) ou faute de frappe : refus par champ — test Tâche 1.
5. Recherche puis case d'en-tête : seules les lignes filtrées changent, les cases cochées hors filtre et sur d'autres
   pages sont conservées — vérification manuelle Tâche 2.

---

### Task 1: `MEMBER_UIDS` côté serveur

**Files:**
- Modify: `lib/st_mesh_group_ops.py` (`FIELD_MESSAGES` l. 46, `create` l. 154, `update` l. 170, nouvelle fonction
  près de `_apply_topology` l. 1855)
- Modify: `lib/webui/st_api_v1.py` (schéma `MeshGroupInput` l. 931)
- Modify: `lib/webui/static/i18n/fr.json`
- Test: `lab/tests/test_mesh_group_ops.py`, `lab/tests/test_auth.py`

**Interfaces:**
- Produces: `_apply_members(cfg: dict, group_uid: str, values: dict) -> None` ; contrat HTTP : `POST /api/v1/mesh-groups`
  et `PUT /api/v1/mesh-groups/{uid}` acceptent `MEMBER_UIDS` (Tâche 2 l'envoie).

- [ ] **Step 1: Écrire les tests (rouges) dans `lab/tests/test_mesh_group_ops.py`**

Ajouter un utilitaire `members(cfg, uid)` = UID des `SERVER_CLIENT` dont `MESH_GROUP_UID_LIST` contient `uid`, trié.
Pour les tests à trois sondes, partir de `disk_config()` et ajouter
`{"UID": "NODE_C", "IP_ADDRESS": "10.0.0.3", "MESH_GROUP_UID_LIST": ["SPARE"]}`.

```python
def test_member_uids_adds_and_removes_members_in_one_change(tmp_path):
    # NODE_C ajouté, NODE_B retiré ; NODE_C garde SPARE
    ops.update(state, "GROUP1", values(MEMBER_UIDS=["NODE_A", "NODE_C"]), actor="x")
    assert members(disk(state), "GROUP1") == ["NODE_A", "NODE_C"]
    assert "SPARE" in next(c for c in disk(state)["SERVER_CLIENT"] if c["UID"] == "NODE_C")["MESH_GROUP_UID_LIST"]
    [entry] = store.audit_entries(state["config_file_path"])
    assert entry["action"] == "UPDATE_MESH_GROUP"

def test_without_member_uids_membership_is_unchanged(state):
    ops.update(state, "GROUP1", values(), actor="x")
    assert members(disk(state), "GROUP1") == ["NODE_A", "NODE_B"]

def test_empty_member_uids_removes_every_member_but_the_hub(state):
    ops.update(state, "GROUP1", values(MEMBER_UIDS=[], TOPOLOGY="HUB_SPOKE", HUBS=["NODE_A"]), actor="x")
    assert members(disk(state), "GROUP1") == ["NODE_A"]

def test_hub_missing_from_member_uids_stays_member(state):
    ops.update(state, "GROUP1", values(MEMBER_UIDS=["NODE_B"], TOPOLOGY="HUB_SPOKE", HUBS=["NODE_A"]), actor="x")
    assert members(disk(state), "GROUP1") == ["NODE_A", "NODE_B"]

def test_unknown_member_is_refused_and_nothing_is_written(state):
    before = Path(state["config_file_path"]).read_text()
    with pytest.raises(ops.OpError) as err:
        ops.update(state, "GROUP1", values(MEMBER_UIDS=["NODE_A", "NOPE"]), actor="x")
    assert err.value.status == 400 and err.value.fields == {"MEMBER_UIDS": "Declared clients only"}
    assert Path(state["config_file_path"]).read_text() == before

def test_member_uids_dry_run_writes_nothing_and_lists_affected_clients(tmp_path):
    # trois sondes ; dry_run=True avec MEMBER_UIDS=["NODE_A","NODE_B","NODE_C"]
    # fichier inchangé ; "NODE_C" in result["affected_clients"]

def test_create_with_member_uids(tmp_path):
    ops.create(state, values(UID="GROUP2", MEMBER_UIDS=["NODE_A", "NODE_C"]), actor="x")
    assert members(disk(state), "GROUP2") == ["NODE_A", "NODE_C"]

def test_adding_members_beyond_max_bandwidth_is_refused(tmp_path):
    # disk_config(MAX_BANDWIDTH="150K") + NODE_C (même MAX_BANDWIDTH) ;
    # MEMBER_UIDS=["NODE_A","NODE_B","NODE_C"] avec values() (120K) → 2 × 120K > 150K
    # OpError.status == 409, fichier inchangé
```

Dans `lab/tests/test_auth.py`, à la suite du test l. 101 (même fixture `app_env`, même en-tête) : un `PUT
/api/v1/mesh-groups/GROUP1?dry_run=1` avec `"MEMBER_UIDS": ["NOPE"]` répond 400 et
`r.get_json()["error"]["fields"] == {"MEMBER_UIDS": "Declared clients only"}`.

- [ ] **Step 2: Vérifier qu'ils échouent**

Run: `sh /tmp/dtest.sh lab/tests/test_mesh_group_ops.py lab/tests/test_auth.py`
Expected: les nouveaux tests FAIL (appartenance inchangée, pas d'erreur `MEMBER_UIDS`), les anciens passent.

- [ ] **Step 3: Implémenter**

- `FIELD_MESSAGES["MEMBER_UIDS"] = "Declared clients only"`.
- `_apply_members(cfg, group_uid, values)` : ne fait rien si `"MEMBER_UIDS"` n'est pas dans `values` ; sinon
  `_as_list`, refuse tout UID absent de `SERVER_CLIENT` (via `_raise({"MEMBER_UIDS": …})`, statut 400), puis pour
  chaque client : ajoute `group_uid` à `MESH_GROUP_UID_LIST` s'il est listé et absent, le retire s'il n'est pas
  listé ; l'ordre des autres groupes du client est conservé.
- Dans `create` et `update`, appeler `_apply_members(cfg, uid, values)` **avant** `_apply_topology` (qui rajoute les
  hubs), et avant `_refuse_rate_conflicts`.
- `MeshGroupInput.properties["MEMBER_UIDS"] = {"type": "array", "items": {"type": "string"}, "description":
  "Exact list of member clients; omit to leave membership unchanged. Hubs always stay members."}`.
- `fr.json` : `"Declared clients only": "Clients déclarés uniquement"`, et la description OpenAPI si
  `i18n_extract` la relève.

- [ ] **Step 4: Vérifier**

Run: `sh /tmp/dtest.sh lab/tests/test_mesh_group_ops.py lab/tests/test_auth.py lab/tests/test_i18n.py lab/tests/test_capacity_ops.py lab/tests/test_mesh_topology.py lab/tests/test_fuzz_api.py`
Expected: tout PASS.

- [ ] **Step 5: Commit**

```bash
git add lib/st_mesh_group_ops.py lib/webui/st_api_v1.py lib/webui/static/i18n/fr.json lab/tests/test_mesh_group_ops.py lab/tests/test_auth.py
git commit -m "feat(mesh-group): membres du groupe modifiables par MEMBER_UIDS (création et modification)"
```

### Task 2: liste des membres dans la fenêtre du groupe

**Files:**
- Modify: `lib/webui/templates/mesh_group_config.html` (formulaire ; `fillTopology` l. 336, `openForm` l. 358,
  `renderTopologySummary` / `unmeasuredPairs` l. 288-331, envoi l. 398-407)
- Modify: `lib/webui/static/i18n/fr.json`
- Test: `lab/tests/test_i18n.py` (existant) + vérification manuelle dans le lab

**Interfaces:**
- Consumes: `MEMBER_UIDS` de la Tâche 1 ; `GET /api/v1/config/clients` (déjà appelé par `fillTopology`) donne
  `UID`, `DESCRIPTION`, `PAUSED`, `BEHIND_NAT`.

- [ ] **Step 1: Tableau des membres**

Sous le choix des hubs, un bloc « Members » : en-tête `{n} members · +{a} / −{b}`, interrupteur « Members only »,
puis un tableau `bootstrap-table` (`id="mg_members"`) : colonne case, `UID` (« Name », triable), `DESCRIPTION`,
colonne « Notes » (badges `hub`, `paused`, `outbound only`). Options : `search: true` (recherche « contient » sans
casse, intégrée), `pagination: true`, `pageSize: 10`, `maintainMetaData: true` (sélection conservée à travers
recherche et pages), `clickToSelect: true`, `idField/uniqueId: "UID"`. Données : la liste de `fillTopology`, membres
actuels en tête puis ordre alphabétique. Hubs cochés et non décochables (`checkboxEnabled` faux et coche forcée à
chaque changement de hub).

- [ ] **Step 2: Brancher la sélection**

- `initialMembers` = `MEMBER_UIDS` du groupe à l'ouverture (vide en création) ; `selectedMembers()` = UID cochés.
- Remplacer l'usage de `groupMembers` dans `renderTopologySummary` et `unmeasuredPairs` par `selectedMembers()` ;
  appeler `renderTopologySummary` et la mise à jour du compteur sur `check`, `uncheck`, `check-all`,
  `uncheck-all` et au changement de hub.
- Envoi (`submit`) : ajouter `MEMBER_UIDS: selectedMembers()` au corps seulement si l'ensemble diffère de
  `initialMembers` (création : si non vide). L'aperçu existant affiche le diff ; aucun autre changement.
- Retirer la phrase « flows appear once the group has at least two members (Clients page) » au profit de « Select at
  least two members ».

- [ ] **Step 3: Traductions**

Ajouter dans `fr.json` chaque nouveau texte (« Members only », « Select at least two members », « outbound only »,
« paused », compteur, etc.).
Run: `python -m lib.webui.i18n_extract` puis `sh /tmp/dtest.sh lab/tests/test_i18n.py`
Expected: aucun texte manquant, PASS.

- [ ] **Step 4: Vérification manuelle dans le lab** (`python lab/labctl.py`, UI 127.0.0.1:18080, déployer le code
  sans `docker restart` du serveur si possible, sinon restaurer la version de config ensuite)

Cocher que : (a) recherche « node » puis case d'en-tête coche seulement les résultats, et une case cochée avant la
recherche le reste ; (b) changer de page garde la sélection ; (c) « Members only » ne montre que les cochés ;
(d) le hub est verrouillé ; (e) le résumé de topologie et `+a / −b` suivent chaque case ; (f) enregistrer sans
toucher aux cases n'envoie pas `MEMBER_UIDS` (onglet réseau) ; (g) l'aperçu montre les clients touchés puis
l'application modifie bien la colonne Mesh groups de la page Clients ; (h) l'interface en français est traduite.

- [ ] **Step 5: Commit**

```bash
git add lib/webui/templates/mesh_group_config.html lib/webui/static/i18n/fr.json
git commit -m "feat(webui): choisir les membres d'un mesh group depuis sa fenêtre (recherche, sélection en lot)"
```

### Task 3: documentation

**Files:**
- Modify: `docs/html/` (page de l'interface web, section mesh groups — trouver avec `rg -l "mesh group" docs/html`),
  `README.md` si la phrase sur les membres y figure
- Add: `docs/superpowers/specs/2026-11-30-membres-mesh-group-design.md`, ce plan

- [ ] **Step 1:** décrire la liste des membres (recherche, sélection en lot, hubs verrouillés) et `MEMBER_UIDS` dans
  la référence de l'API.
- [ ] **Step 2: Commit**

```bash
git add docs/html docs/superpowers/specs/2026-11-30-membres-mesh-group-design.md docs/superpowers/plans/2026-11-30-membres-mesh-group.md
git commit -m "docs: membres d'un mesh group depuis sa fenêtre"
```
