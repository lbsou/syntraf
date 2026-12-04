"""Flux désactivés, suites de la campagne : tableaux Grafana, règles orphelines, lecture concurrente, entrées hostiles,
règles sans effet, aucun changement. La partie Grafana tourne sous Windows ; le reste dans l'image du lab.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))


# --- P3 Grafana : flux attendus --------------------------------------------------------------------------------------
def test_expected_matches_on_every_label_and_newest_publication_from_all_series():
    from lib import st_grafana_dashboards as d
    for kind in ("udp", "echo"):
        expr = d.expected(kind=kind)
        # `and` sur toutes les étiquettes : une ancienne série d'autres étiquettes ne double pas le flux (HTTP 422)
        assert "on(" not in expr, expr
        # la dernière publication se lit sur toutes les séries, pas sur la sélection filtrée par sorte (faux no data)
        assert "max(tlast_over_time(SYNTRAF_FLOW_EXPECTED[90s]))" in expr, expr


def test_only_the_exact_newest_publication_counts():
    """Audit du lot B : deux publications à moins d'une seconde (publication forcée pendant une autre) passaient toutes
    les deux la tolérance d'1 s (HTTP 422, faux « no data ») ; une publication porte un seul horodatage exact."""
    from lib import st_grafana_dashboards as d
    expr = d.expected()
    assert ">= scalar(max(tlast_over_time(SYNTRAF_FLOW_EXPECTED[90s]))))" in expr, expr
    assert "- 1)" not in expr and "- 5)" not in expr


def test_the_latest_tcp_matrix_keeps_the_most_recent_result_of_each_direction():
    """Troisième audit : après un changement d'initiateur (sens TCP coupé, NAT détecté...), deux séries donnent le même
    sens de données ; la matrice « dernier test » doit montrer la plus récente, pas la plus haute (périmée 7 jours)."""
    from lib import st_grafana_dashboards as d
    expr = d.tcp_latest("BITRATE_MBPS", 'MESH_GROUP=~"$mesh_group"')
    assert "tlast_over_time(" in expr and "group_left" in expr, expr
    # décision de l'utilisateur (après les audits n° 4 et 5) : le dernier test réussi de ce sens, toutes tâches et
    # tous groupes confondus — le résultat d'une tâche supprimée, désactivée ou déplacée est supplanté par tout test
    # plus récent de ce sens
    assert "on(SRC, DST) group_left max by (SRC, DST)" in expr, expr
    assert "MESH_GROUP, TEST" not in expr, expr


def test_every_tcp_matrix_shows_the_same_latest_successful_test():
    """Sixième audit : chaque métrique choisissait son « dernier test » ; un test sans RTT laissait le RTT d'un test plus
    ancien à côté du débit du plus récent. Le dernier test réussi est repéré par le débit (écrit à chaque réussite) ; une
    métrique absente de ce test laisse la cellule vide."""
    from lib import st_grafana_dashboards as d
    for metric in ("RTT_MS", "RETRANSMITS"):
        expr = d.tcp_latest(metric, 'MESH_GROUP=~"$mesh_group"')
        assert "tlast_over_time(SYNTRAF_TCP_BITRATE_MBPS" in expr and f"tlast_over_time(SYNTRAF_TCP_{metric}" in expr
    assert "dernier test réussi" in d.TCP_HELP


def test_tied_tests_and_the_nat_fallback_keep_every_matrix_on_one_test():
    """Septième audit : à égalité d'horodatage, chaque métrique prenait son maximum (débit d'un test, RTT d'un autre) ;
    le repli « NAT ↔ NAT » remplissait la case RTT laissée vide. Le test retenu est celui au plus haut débit parmi les
    ex aequo ; le repli NAT ne s'applique que là où le débit est absent ; l'aide ne promet la case vide que pour le RTT."""
    from lib import st_grafana_dashboards as d
    rtt = d.tcp_latest("RTT_MS", 'MESH_GROUP=~"$mesh_group"')
    assert "last_over_time(SYNTRAF_TCP_BITRATE_MBPS" in rtt, rtt          # ex aequo départagés par le débit
    panel = next(p for p in d.tcp_dashboard()["panels"] if p.get("title") == "RTT TCP · dernier test")
    fallback = panel["targets"][0]["expr"].split("unless on(SRC, DST)", 1)[1]
    assert "SYNTRAF_TCP_BITRATE_MBPS" in fallback and "SYNTRAF_TCP_RTT_MS" not in fallback
    assert "n'a pas fourni de RTT, la case « RTT TCP » reste vide" in d.TCP_HELP


def test_the_scheduler_accepts_a_direction_written_with_spaces():
    """Même normalisation que field_errors (espaces retirés, casse gardée : « Download » y est refusé)."""
    from lib import st_tcp_tests as tt
    assert "DIRECTION" not in tt.field_errors({"UID": "T1", "MESH_GROUP": "G", "EVERY": "1h", "DURATION": "10",
                                               "DIRECTION": " download "}, ["G"])
    s = tt.Scheduler(start_delay_s=0)
    t = {"UID": "T1", "MESH_GROUP": "G", "EVERY": "1h", "DURATION": "10", "DIRECTION": " download ", "ENABLED": True}
    s.run_now("T1")
    jobs = s.tick(1000.0, [t], lambda t: [("A", "B", "10.0.0.2", True)])
    assert [j["direction"] for j in jobs + list(s.queue)] == ["upload"]


# --- le reste tourne dans l'image du lab -----------------------------------------------------------------------------
import pytest  # noqa: E402

try:
    import lib.st_process_and_thread  # noqa: E402,F401  (avant st_mesh : import circulaire sinon)
    import toml  # noqa: E402
    from lib import st_disabled_flows as df, st_mesh_group_ops as ops  # noqa: E402
    from test_disabled_flows_ops import state, request  # noqa: E402,F401
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


def disk_group(state, uid="VOIX"):
    return next(g for g in toml.loads(Path(state["config_file_path"]).read_text())["MESH_GROUP"] if g["UID"] == uid)


def pairs(group):
    return sorted((e["SRC"], e["DST"], tuple(e["TESTS"])) for e in group.get("DISABLED_FLOWS", []))


# --- P3 règles orphelines --------------------------------------------------------------------------------------------
def test_delete_client_removes_its_rules_in_every_group(state):
    ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"], "NODE_B>NODE_A": ["iperf3-tcp"]},
                                          groups=("VOIX", "DATA")), actor="admin")
    ops.set_disabled_flows(state, request({"NODE_B>NODE_C": ["echo"]}) | {"A": "NODE_B", "B": "NODE_C"}, actor="admin")
    ops.delete_client(state, "NODE_A", actor="admin")
    assert pairs(disk_group(state, "DATA")) == []
    assert "DISABLED_FLOWS" not in disk_group(state, "DATA")
    assert pairs(disk_group(state)) == [("NODE_B", "NODE_C", ("echo",))]


def test_rename_onto_a_ghost_uid_merges_the_rules(state):
    ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"]}), actor="admin")
    # règle fantôme posée à la main (la sonde supprimée a laissé sa règle, ancien fichier)
    path = Path(state["config_file_path"])
    disk = toml.loads(path.read_text())
    disk["SERVER_CLIENT"] = [c for c in disk["SERVER_CLIENT"] if c["UID"] != "NODE_A"]
    path.write_text(toml.dumps(disk))
    ops.set_disabled_flows(state, request({"NODE_C>NODE_B": ["iperf3-udp"]}) | {"A": "NODE_C"}, actor="admin")
    ops.rename_client(state, "NODE_C", {"NEW_UID": "NODE_A"}, actor="admin")
    group = disk_group(state)
    assert pairs(group) == [("NODE_A", "NODE_B", ("echo", "iperf3-udp"))]
    import logging
    df.clean(group, logging.getLogger("t"))
    assert pairs(group) == [("NODE_A", "NODE_B", ("echo", "iperf3-udp"))]


# --- P3 course de lecture --------------------------------------------------------------------------------------------
class WatchedDict(dict):
    """Dict partagé dont chaque écriture déclenche aussitôt une lecture (un autre fil qui passerait à cet instant)."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.on_write = None

    def _seen(self):
        if self.on_write:
            self.on_write(self)

    def __setitem__(self, k, v):
        super().__setitem__(k, v)
        self._seen()

    def __delitem__(self, k):
        super().__delitem__(k)
        self._seen()

    def pop(self, *a):
        r = super().pop(*a)
        self._seen()
        return r

    def clear(self):
        super().clear()
        self._seen()


def test_a_reader_never_sees_a_half_regenerated_probe(state):
    import copy
    from lib.st_conf_validation import generate_client_config_mesh
    old = state["_dict_by_node_generated_config"]
    shared = WatchedDict(copy.deepcopy(old))
    before = copy.deepcopy(dict(shared))
    # un flux coupé : la configuration générée change pour NODE_A et NODE_B, pas pour NODE_C sauf sa paire

    df.apply_change(state["config"], request({"NODE_A>NODE_B": ["echo", "iperf3-udp"]}), "admin")
    uids = list(before)
    seen = []
    shared.on_write = lambda d: seen.extend((u, copy.deepcopy(d.get(u))) for u in uids)
    ident = id(shared)
    generate_client_config_mesh(state["config"], shared)
    after = copy.deepcopy(dict(shared))
    assert id(shared) == ident and any(before[u] != after[u] for u in uids), "le scénario doit changer la configuration"
    bad = [(u, v) for u, v in seen if v != before[u] and v != after[u]]
    assert not bad, f"lecture d'une configuration à moitié régénérée : {bad[:2]}"


def test_undeclared_probes_are_still_removed_from_the_shared_dict(state):
    from lib.st_conf_validation import generate_client_config_mesh
    gen = state["_dict_by_node_generated_config"]
    gen["GHOST"] = {"LISTENERS": {}, "CONNECTORS": {}}
    ident = id(gen)
    generate_client_config_mesh(state["config"], gen)
    assert "GHOST" not in gen and id(gen) == ident and set(gen) == {"NODE_A", "NODE_B", "NODE_C"}


# --- P3 note_capabilities : ne régénère que si la capacité peut changer la génération -------------------------------
def test_note_capabilities_skips_the_regeneration_when_no_rule_needs_the_capability(state, monkeypatch):
    from lib import st_mesh
    calls = []
    monkeypatch.setattr(st_mesh, "generate_client_config_mesh", lambda *a, **k: calls.append(a))
    args = (state["config"], state["_dict_by_node_generated_config"], state["dict_of_clients"],
            state["dict_of_commands_for_network_clients"])
    # aucune règle : le changement ne touche que CAPABLE
    assert st_mesh.note_capabilities(*args, "NODE_A", ["FLOW_SWITCHES"]) == []
    assert "NODE_A" in df.CAPABLE and not calls
    # règle qui coupe echo ET udp : même forme pour toutes les versions
    df.apply_change(state["config"], request({"NODE_A>NODE_B": ["echo", "iperf3-udp"]}), "admin")
    assert st_mesh.note_capabilities(*args, "NODE_A", []) == [] and not calls
    # règle qui coupe seulement echo : la capacité de NODE_A compte
    df.apply_change(state["config"], request({"NODE_A>NODE_B": ["iperf3-udp"]}, action="enable"), "admin")
    st_mesh.note_capabilities(*args, "NODE_A", ["FLOW_SWITCHES"])
    assert len(calls) == 1
    # et la capacité d'une sonde qui n'est SRC d'aucune règle ne compte pas
    st_mesh.note_capabilities(*args, "NODE_C", ["FLOW_SWITCHES"])
    assert len(calls) == 1


# --- P4 entrées hostiles ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("patch,field", [
    ({"A": ["NODE_A"]}, "A"), ({"A": {"x": 1}}, "A"), ({"A": 5}, "A"), ({"A": None}, "A"),
    ({"B": ["NODE_B"]}, "B"), ({"B": {"x": 1}}, "B"),
    ({"MESH_GROUPS": [["VOIX"]]}, "MESH_GROUPS"), ({"MESH_GROUPS": [{"a": 1}]}, "MESH_GROUPS"),
    ({"MESH_GROUPS": ["VOIX", 3]}, "MESH_GROUPS"),
])
def test_hostile_values_are_refused_per_field_never_an_exception(state, patch, field):
    with pytest.raises(ops.OpError) as e:
        ops.set_disabled_flows(state, dict(request({"NODE_A>NODE_B": ["echo"]}), **patch), actor="admin")
    assert e.value.status == 422 and field in e.value.fields


# --- P4 règle sans effet ---------------------------------------------------------------------------------------------
def hub_spoke(state):
    ops.update(state, "VOIX", {"BANDWIDTH": "100K", "DSCP": "46", "PACKET_SIZE": "218", "INTERVAL": "1",
                               "TOPOLOGY": "HUB_SPOKE", "HUBS": ["NODE_C"]}, actor="admin")


def test_a_direction_the_group_does_not_measure_is_refused_to_disable_but_allowed_to_enable(state):
    hub_spoke(state)
    with pytest.raises(ops.OpError) as e:
        ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"]}), actor="admin")
    assert e.value.status == 422 and "VOIX" in e.value.fields["MESH_GROUPS"]
    assert "DISABLED_FLOWS" not in disk_group(state)
    ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"]}, action="enable"), actor="admin")  # nettoyage
    ops.set_disabled_flows(state, request({"NODE_A>NODE_C": ["echo"]}) | {"B": "NODE_C"}, actor="admin")  # paire hub
    assert pairs(disk_group(state)) == [("NODE_A", "NODE_C", ("echo",))]


def test_an_excluded_pair_is_refused_but_a_paused_probe_is_not(state):
    ops.set_client_paused(state, "NODE_B", True, actor="admin")
    ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"]}), actor="admin")     # pause : temporaire
    assert pairs(disk_group(state)) == [("NODE_A", "NODE_B", ("echo",))]
    path = Path(state["config_file_path"])
    disk = toml.loads(path.read_text())
    next(c for c in disk["SERVER_CLIENT"] if c["UID"] == "NODE_A")["EXCLUDED_CLIENT_UID"] = {"VOIX": ["NODE_C"]}
    path.write_text(toml.dumps(disk))
    with pytest.raises(ops.OpError) as e:
        ops.set_disabled_flows(state, request({"NODE_A>NODE_C": ["echo"]}) | {"B": "NODE_C"}, actor="admin")
    assert e.value.status == 422 and "VOIX" in e.value.fields["MESH_GROUPS"]


# --- P4 aucun changement ---------------------------------------------------------------------------------------------
def test_enabling_where_nothing_is_cut_writes_neither_version_nor_audit_entry(state):
    path = Path(state["config_file_path"])
    audit = Path(str(path) + ".audit.jsonl")
    text, n = path.read_text(), len(audit.read_text().splitlines()) if audit.exists() else 0
    r = ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"]}, action="enable"), actor="admin")
    assert r["message"] == "Nothing to change" and r["dry_run"] is False and "version" not in r
    assert path.read_text() == text
    assert (len(audit.read_text().splitlines()) if audit.exists() else 0) == n
    r = ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"]}, action="enable"), actor="admin", dry_run=True)
    assert r["message"] == "Nothing to change" and r["dry_run"] is True


# --- audit du lot B ---------------------------------------------------------------------------------------------------
def test_rename_survives_a_hand_written_entry_without_src(state):
    disk = toml.loads(Path(state["config_file_path"]).read_text())
    voix = next(g for g in disk["MESH_GROUP"] if g["UID"] == "VOIX")
    voix["DISABLED_FLOWS"] = [{"SRC": "NODE_A", "DST": "NODE_B", "TESTS": ["echo"], "REASON": "MAINTENANCE"},
                              {"SOURCE": "NODE_B", "DST": "NODE_A", "TESTS": ["echo"], "REASON": "MAINTENANCE"}]
    Path(state["config_file_path"]).write_text(toml.dumps(disk))
    ops.rename_client(state, "NODE_C", {"NEW_UID": "NODE_Z"}, actor="admin")          # aucune exception


def test_rename_leaves_unrelated_rules_alone():
    cfg = {"SERVER_CLIENT": [], "MESH_GROUP": [{"UID": "VOIX", "DISABLED_FLOWS": [
        {"SRC": "NODE_A", "DST": "NODE_B", "TESTS": ["echo"], "REASON": "MAINTENANCE"},
        {"SRC": "NODE_A", "DST": "NODE_B", "TESTS": ["echo", "iperf3-udp"], "REASON": "OTHER", "COMMENT": "x"}]}]}
    before = [dict(e) for e in cfg["MESH_GROUP"][0]["DISABLED_FLOWS"]]
    df.rename(cfg, "NODE_C", "NODE_Z")
    assert cfg["MESH_GROUP"][0]["DISABLED_FLOWS"] == before


def test_rename_merges_into_the_live_rule_and_keeps_its_reason():
    cfg = {"SERVER_CLIENT": [], "MESH_GROUP": [{"UID": "VOIX", "DISABLED_FLOWS": [
        {"SRC": "NODE_X", "DST": "NODE_B", "TESTS": ["iperf3-tcp"], "REASON": "OTHER", "COMMENT": "fantôme"},
        {"SRC": "NODE_A", "DST": "NODE_B", "TESTS": ["echo"], "REASON": "MAINTENANCE"}]}]}
    df.rename(cfg, "NODE_A", "NODE_X")
    [e] = cfg["MESH_GROUP"][0]["DISABLED_FLOWS"]
    assert (e["SRC"], e["TESTS"]) == ("NODE_X", ["echo", "iperf3-tcp"]) and e["REASON"] == "MAINTENANCE"


def test_nothing_to_change_still_realigns_a_diverging_live_config(state):
    live_voix = next(g for g in state["config"]["MESH_GROUP"] if g["UID"] == "VOIX")
    live_voix["DISABLED_FLOWS"] = [{"SRC": "NODE_A", "DST": "NODE_B", "TESTS": ["echo"], "REASON": "MAINTENANCE"}]
    ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"]}, action="enable"), actor="admin")
    live_voix = next(g for g in state["config"]["MESH_GROUP"] if g["UID"] == "VOIX")
    assert "DISABLED_FLOWS" not in live_voix


# --- second audit (096ee9e, 85b55f5) ------------------------------------------------------------------------------------
from test_disabled_flows_ops import TCP, disable  # noqa: E402


def tcp_jobs_for(state, monkeypatch, test):
    from lib import st_tcp_tests as tt
    sched = tt.Scheduler(start_delay_s=10)
    monkeypatch.setattr(tt, "SCHEDULER", sched)
    ops.create_tcp_test(state, test, actor="admin")
    ops.run_tcp_test_now(state, test["UID"], actor="admin")
    first = ops.tcp_tests_tick(state, now=1000.0)
    return {(j["initiator"], j["responder"], j["direction"]) for j in first + list(sched.queue)}


def test_a_disconnected_initiator_does_not_stop_the_tcp_tests_of_the_group(state, monkeypatch):
    disable(state, {"NODE_A>NODE_B": ["iperf3-tcp"]})
    state["dict_of_clients"]["NODE_A"].status = "DISCONNECTED"
    jobs = tcp_jobs_for(state, monkeypatch, TCP)
    assert ("NODE_B", "NODE_C", "upload") in jobs                  # les autres paires du groupe sont testées


def test_a_download_only_task_keeps_the_open_direction(state, monkeypatch):
    """A → B coupé, tâche « download » seule (données répondeur → initiateur) : B → A reste mesuré, par un upload
    ouvert par B ; une tâche « upload » seule (A → B, coupé) ne mesure rien sur cette paire."""
    disable(state, {"NODE_A>NODE_B": ["iperf3-tcp"]})
    down = tcp_jobs_for(state, monkeypatch, dict(TCP, DIRECTION="download"))
    assert {j for j in down if {j[0], j[1]} == {"NODE_A", "NODE_B"}} == {("NODE_B", "NODE_A", "upload")}


def test_an_upload_only_task_measures_nothing_on_a_cut_direction(state, monkeypatch):
    disable(state, {"NODE_A>NODE_B": ["iperf3-tcp"]})
    up = tcp_jobs_for(state, monkeypatch, dict(TCP, DIRECTION="upload"))
    assert {j for j in up if {j[0], j[1]} == {"NODE_A", "NODE_B"}} == set()


def test_rename_survives_an_entry_without_src_that_names_the_probe(state):
    cfg = {"SERVER_CLIENT": [], "MESH_GROUP": [{"UID": "VOIX", "DISABLED_FLOWS": [
        {"DST": "NODE_C", "TESTS": ["echo"], "REASON": "MAINTENANCE"}]}]}
    df.rename(cfg, "NODE_C", "NODE_Z")
    disk = toml.loads(Path(state["config_file_path"]).read_text())
    next(g for g in disk["MESH_GROUP"] if g["UID"] == "VOIX")["DISABLED_FLOWS"] = cfg["MESH_GROUP"][0]["DISABLED_FLOWS"]
    Path(state["config_file_path"]).write_text(toml.dumps(disk))
    ops.rename_client(state, "NODE_C", {"NEW_UID": "NODE_Y"}, actor="admin")


def test_nothing_to_change_with_an_invalid_entry_on_disk_writes_nothing(state):
    from lib.st_conf_validation import validate_group
    path = Path(state["config_file_path"])
    disk = toml.loads(path.read_text())
    next(g for g in disk["MESH_GROUP"] if g["UID"] == "VOIX")["DISABLED_FLOWS"] = [
        {"SRC": "NODE_A", "DST": "NODE_C", "TESTS": ["echo"], "REASON": "maintenance"}]   # invalide : écartée en service
    path.write_text(toml.dumps(disk))
    live = toml.loads(path.read_text())
    assert validate_group(live, "MESH_GROUP")
    state["config"]["MESH_GROUP"][:] = live["MESH_GROUP"]
    audit = Path(str(path) + ".audit.jsonl")
    before = audit.read_text() if audit.exists() else ""
    for _ in range(2):
        r = ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"]}, action="enable"), actor="admin")
        assert r["message"] == "Nothing to change"
    assert (audit.read_text() if audit.exists() else "") == before
