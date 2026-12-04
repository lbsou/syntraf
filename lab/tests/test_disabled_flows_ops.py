"""Flux désactivés côté serveur : tests TCP, opération et API, données de la carte en direct.
Tourne dans l'image du lab (dépendances de SYNTRAF).
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    import toml
    from lib import st_disabled_flows, st_mesh_group_ops as ops
    from lib.st_conf_validation import validate_group, generate_client_config_mesh
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)

NODES = ("NODE_A", "NODE_B", "NODE_C")
TCP = {"UID": "WAN_TCP", "MESH_GROUP": "VOIX", "EVERY": "1h", "DURATION": "5", "DIRECTION": "both",
       "PARALLEL": "1", "MODE": "fixed", "ENABLED": True}


class FakeClient:
    def __init__(self, ip):
        self.status, self.capabilities, self.ip_address = "CONNECTED", {"LIVE_CONFIG"}, ip
        self.nat_detected = False


@pytest.fixture
def state(tmp_path):
    st_disabled_flows.CAPABLE.clear()
    groups = [{"UID": u, "BANDWIDTH": "100K", "DSCP": d, "PACKET_SIZE": "218", "INTERVAL": "1"}
              for u, d in (("VOIX", "46"), ("DATA", "0"))]
    cfg = {"SERVER": {"BIND_ADDRESS": "0.0.0.0", "SERVER_PORT": "6531", "MESH_LISTENERS_PORT_RANGE": "15000-15100",
                      "TOKEN": {"t": "secret-token"}},
           "GLOBAL": {}, "MESH_GROUP": groups,
           "SERVER_CLIENT": [{"UID": u, "IP_ADDRESS": f"10.0.0.{i + 1}", "MESH_GROUP_UID_LIST": ["VOIX", "DATA"]}
                             for i, u in enumerate(NODES)]}
    path = tmp_path / "config.toml"
    path.write_text(toml.dumps(cfg))
    live = toml.loads(path.read_text())
    assert validate_group(live, "MESH_GROUP")
    generated = {}
    _, tuples = generate_client_config_mesh(live, generated)
    yield {"config": live, "config_file_path": str(path), "_dict_by_node_generated_config": generated,
           "_dict_by_group_of_generated_tuple_for_map": tuples,
           "dict_of_clients": {u: FakeClient(f"10.0.0.{i + 1}") for i, u in enumerate(NODES)},
           "dict_of_commands_for_network_clients": {}, "dynamic_uids": set()}
    st_disabled_flows.CAPABLE.clear()


def request(directions, groups=("VOIX",), action="disable", **extra):
    return dict({"A": "NODE_A", "B": "NODE_B", "MESH_GROUPS": list(groups), "ACTION": action,
                 "DIRECTIONS": directions, "REASON": "FULL_SEGMENTATION"}, **extra)


def disable(state, directions, groups=("VOIX",), **extra):
    """Règle posée directement dans le fichier et la configuration en service (l'opération est testée plus bas)."""
    path = Path(state["config_file_path"])
    disk = toml.loads(path.read_text())
    st_disabled_flows.apply_change(disk, request(directions, groups, **extra), "admin")
    path.write_text(toml.dumps(disk))
    st_disabled_flows.apply_change(state["config"], request(directions, groups, **extra), "admin")


def tcp_jobs(state, monkeypatch):
    """Tous les travaux TCP mis en file pour WAN_TCP (le planificateur n'en lance qu'un à la fois)."""
    from lib import st_tcp_tests as tt
    scheduler = tt.Scheduler(start_delay_s=10)
    monkeypatch.setattr(tt, "SCHEDULER", scheduler)
    ops.create_tcp_test(state, TCP, actor="admin")
    ops.run_tcp_test_now(state, "WAN_TCP", actor="admin")
    first = ops.tcp_tests_tick(state, now=1000.0)
    return {(j["initiator"], j["responder"], j["direction"]) for j in first + list(scheduler.queue)}


def test_tcp_tests_cover_every_pair_and_both_directions(state, monkeypatch):
    jobs = tcp_jobs(state, monkeypatch)
    assert {(i, r) for i, r, _ in jobs} == {("NODE_A", "NODE_B"), ("NODE_A", "NODE_C"), ("NODE_B", "NODE_C")}
    assert len(jobs) == 6


def test_a_pair_with_all_udp_cut_is_still_tested_in_tcp(state, monkeypatch):
    disable(state, {"NODE_A>NODE_B": ["echo", "iperf3-udp"], "NODE_B>NODE_A": ["echo", "iperf3-udp"]})
    assert ("NODE_A", "NODE_B", "upload") in tcp_jobs(state, monkeypatch)


def test_a_pair_with_tcp_cut_from_a_to_b_is_tested_from_b_only(state, monkeypatch):
    """A → B coupé (A ne joint pas B) : le sens B → A est un upload ouvert par B, et non un download ouvert par A."""
    disable(state, {"NODE_A>NODE_B": ["iperf3-tcp"]})
    jobs = tcp_jobs(state, monkeypatch)
    ab = {j for j in jobs if {j[0], j[1]} == {"NODE_A", "NODE_B"}}
    assert ab == {("NODE_B", "NODE_A", "upload")}
    assert ("NODE_A", "NODE_C", "upload") in jobs and ("NODE_A", "NODE_C", "download") in jobs


def test_the_initiator_reaches_the_responder_at_its_address(state, monkeypatch):
    from lib import st_tcp_tests as tt
    disable(state, {"NODE_A>NODE_B": ["iperf3-tcp"]})
    tcp_jobs(state, monkeypatch)
    job = next(j for j in list(tt.SCHEDULER.last_jobs) + list(tt.SCHEDULER.queue) if j["initiator"] == "NODE_B"
               and j["responder"] == "NODE_A")
    assert job["address"] == "10.0.0.1"


def test_tcp_cut_in_another_group_does_not_matter(state, monkeypatch):
    disable(state, {"NODE_A>NODE_B": ["iperf3-tcp"], "NODE_B>NODE_A": ["iperf3-tcp"]}, groups=("DATA",))
    assert len(tcp_jobs(state, monkeypatch)) == 6


# ------------------------------------------------------------------------------------------ opération

def audit(state):
    import json
    with open(state["config_file_path"] + ".audit.jsonl", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def connector(state, src, dst, group="VOIX"):
    found = [c for c in (state["_dict_by_node_generated_config"].get(src, {}).get("CONNECTORS") or {}).values()
             if c["UID_SERVER"] == dst and c["MESH_GROUP"] == group]
    return found[0] if found else None


def test_disable_then_enable_writes_the_config_and_the_audit(state):
    r = ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo", "iperf3-udp"]}, ("VOIX", "DATA"),
                                              COMMENT="FW-12"), actor="admin")
    assert r["mesh_groups"] == ["VOIX", "DATA"] and not r["dry_run"]
    disk = toml.load(state["config_file_path"])
    assert [g["DISABLED_FLOWS"][0]["TESTS"] for g in disk["MESH_GROUP"]] == [["echo", "iperf3-udp"]] * 2
    entry = audit(state)[-1]
    assert (entry["action"], entry["actor"]) == ("DISABLE_FLOWS", "admin")
    assert entry["summary"] == "Measurements disabled between NODE_A and NODE_B in VOIX, DATA: Full segmentation"
    ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo", "iperf3-udp"]}, ("VOIX", "DATA"),
                                          action="enable"), actor="admin")
    assert all("DISABLED_FLOWS" not in g for g in toml.load(state["config_file_path"])["MESH_GROUP"])
    assert audit(state)[-1]["action"] == "ENABLE_FLOWS"
    assert audit(state)[-1]["summary"] == "Measurements re-enabled between NODE_A and NODE_B in VOIX, DATA"


def test_dry_run_writes_nothing(state):
    before = Path(state["config_file_path"]).read_text()
    r = ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"]}), actor="admin", dry_run=True)
    assert r["dry_run"] and Path(state["config_file_path"]).read_text() == before


def test_errors_come_back_per_field(state):
    with pytest.raises(ops.OpError) as e:
        ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo"]}, REASON="OTHER"), actor="admin")
    assert e.value.status == 422 and "COMMENT" in e.value.fields


def test_the_live_generation_follows(state):
    assert connector(state, "NODE_A", "NODE_B") is not None
    ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo", "iperf3-udp"]}), actor="admin")
    assert connector(state, "NODE_A", "NODE_B") is None
    assert connector(state, "NODE_A", "NODE_B", "DATA") is not None
    assert state["dict_of_commands_for_network_clients"]          # les sondes touchées reçoivent leur configuration


# ------------------------------------------------------------------------------------------ carte en direct

def test_the_live_map_shows_the_disabled_directions_and_the_common_groups(state):
    ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo", "iperf3-udp"]}, COMMENT="FW-12"), actor="admin")
    topo = ops.live_topology(state, "VOIX")
    ab = [l for l in topo["links"] if {l["a"], l["b"]} == {"NODE_A", "NODE_B"}][0]
    assert ab["common_groups"] == ["DATA", "VOIX"]
    dirs = {(d["from"], d["to"]): d for d in ab["directions"]}
    assert dirs[("NODE_A", "NODE_B")]["disabled"]["comment"] == "FW-12"
    assert dirs[("NODE_A", "NODE_B")]["disabled"]["pending"] == []
    assert dirs[("NODE_B", "NODE_A")]["disabled"] is None


def test_renaming_a_probe_keeps_its_rules(state):
    ops.set_disabled_flows(state, request({"NODE_A>NODE_B": ["echo", "iperf3-udp"]}), actor="admin")
    ops.rename_client(state, "NODE_A", {"NEW_UID": "NODE_X"}, actor="admin")
    voix = [g for g in toml.load(state["config_file_path"])["MESH_GROUP"] if g["UID"] == "VOIX"][0]
    assert [(e["SRC"], e["DST"]) for e in voix["DISABLED_FLOWS"]] == [("NODE_X", "NODE_B")]


def test_the_map_knows_which_probes_are_declared_behind_a_nat(state):
    state["dict_of_clients"]["NODE_C"].nat_detected = True               # détecté, pas déclaré
    nodes = {n["id"]: n for n in ops.live_topology(state, "VOIX")["nodes"]}
    assert nodes["NODE_C"]["behind_nat"] is True and nodes["NODE_C"]["nat_declared"] is False
