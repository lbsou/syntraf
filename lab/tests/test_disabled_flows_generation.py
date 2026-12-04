"""Flux désactivés dans la génération de la configuration des sondes (lib/st_conf_validation.py).
Tourne dans l'image du lab (dépendances de SYNTRAF).
"""
import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from lib import st_disabled_flows
    from lib.st_conf_validation import validate_group, generate_client_config_mesh
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)


@pytest.fixture(autouse=True)
def no_capable_probe():
    st_disabled_flows.CAPABLE.clear()
    yield
    st_disabled_flows.CAPABLE.clear()


def U(x):
    return f"NODE_{x}"  # UID de 4 caractères au moins


def capable(*names):
    st_disabled_flows.CAPABLE.update(U(n) for n in names)


def config(rules=(), nat=(), nodes=("A", "B", "C")):
    group = {"UID": "GROUP1", "BANDWIDTH": "100K", "DSCP": "0", "PACKET_SIZE": "218", "INTERVAL": "1"}
    if rules:
        group["DISABLED_FLOWS"] = [{"SRC": U(s), "DST": U(d), "TESTS": list(t), "REASON": "FULL_SEGMENTATION"}
                                   for s, d, t in rules]
    return {"SERVER": {"MESH_LISTENERS_PORT_RANGE": "15000-15100"}, "GLOBAL": {}, "MESH_GROUP": [group],
            "SERVER_CLIENT": [dict({"UID": U(u), "IP_ADDRESS": f"10.0.0.{i + 1}", "MESH_GROUP_UID_LIST": ["GROUP1"]},
                                   **({"BEHIND_NAT": True} if u in nat else {})) for i, u in enumerate(nodes)]}


def generate(cfg, generated=None):
    assert validate_group(cfg, "MESH_GROUP")
    generated = {} if generated is None else generated
    generate_client_config_mesh(cfg, generated)
    return generated


def connector(gen, src, dst):
    found = [c for c in (gen.get(U(src), {}).get("CONNECTORS") or {}).values() if c["UID_SERVER"] == U(dst)]
    assert len(found) <= 1
    return found[0] if found else None


def listener(gen, src, dst):
    """Le listener de dst qui reçoit le flux src → dst."""
    found = [e for e in (gen.get(U(dst), {}).get("LISTENERS") or {}).values() if e["UID_CLIENT"] == U(src)]
    return found[0] if found else None


def test_udp_and_echo_cut_remove_the_connector_and_the_listener():
    gen = generate(config([("A", "B", ("echo", "iperf3-udp"))]))
    assert connector(gen, "A", "B") is None and listener(gen, "A", "B") is None
    assert connector(gen, "B", "A") is not None and listener(gen, "B", "A") is not None
    assert connector(gen, "A", "C") is not None


def test_udp_cut_echo_kept_on_a_capable_probe_keeps_an_echo_only_connector():
    capable("A")
    gen = generate(config([("A", "B", ("iperf3-udp",))]))
    c = connector(gen, "A", "B")
    assert c["IPERF3"] is False and "ECHO" not in c and c["BIDIR"] is False
    assert listener(gen, "A", "B") is None


def test_udp_cut_on_an_old_probe_keeps_the_old_form():
    before = generate(config())
    gen = generate(config([("A", "B", ("iperf3-udp",))]))
    assert gen == before


def test_echo_cut_on_a_capable_probe_marks_the_connector():
    capable("A")
    gen = generate(config([("A", "B", ("echo",))]))
    assert connector(gen, "A", "B")["ECHO"] is False and "IPERF3" not in connector(gen, "A", "B")
    assert listener(gen, "A", "B") is not None
    st_disabled_flows.CAPABLE.clear()
    assert generate(config([("A", "B", ("echo",))])) == generate(config())


def test_tcp_only_rules_change_nothing_in_the_probe_config():
    capable("A", "B")
    assert generate(config([("A", "B", ("iperf3-tcp",))])) == generate(config())


def test_untouched_connectors_are_byte_identical():
    capable("A", "B", "C")
    before = generate(config())
    gen = generate(config([("A", "B", ("echo", "iperf3-udp"))]), copy.deepcopy(before))   # comme le serveur
    for src, dst in (("B", "A"), ("A", "C"), ("C", "A"), ("B", "C"), ("C", "B")):
        assert connector(gen, src, dst) == connector(before, src, dst)
        assert set(connector(gen, src, dst)) == set(connector(before, src, dst))


def test_nat_pair_return_direction_cut_drops_bidir_on_any_probe():
    gen = generate(config([("B", "A", ("iperf3-udp",))], nat=("A",)))
    assert connector(gen, "A", "B")["BIDIR"] is False
    assert listener(gen, "A", "B") is not None and connector(gen, "B", "A") is None


def test_nat_pair_udp_cut_both_ways_with_echo_kept():
    rules = [("A", "B", ("iperf3-udp",)), ("B", "A", ("iperf3-udp",))]
    capable("A")
    gen = generate(config(rules, nat=("A",)))
    c = connector(gen, "A", "B")
    assert c["IPERF3"] is False and c["BIDIR"] is False and listener(gen, "A", "B") is None
    st_disabled_flows.CAPABLE.clear()
    assert generate(config(rules, nat=("A",))) == generate(config(nat=("A",)))   # ancienne sonde : ancienne forme


def test_nat_pair_everything_cut_leaves_nothing():
    rules = [("A", "B", ("echo", "iperf3-udp"))]
    gen = generate(config(rules, nat=("A",)))
    assert connector(gen, "A", "B") is None and listener(gen, "A", "B") is None


def test_nat_pair_echo_cut_on_a_capable_nat_probe():
    capable("A")
    gen = generate(config([("A", "B", ("echo",))], nat=("A",)))
    c = connector(gen, "A", "B")
    assert c["ECHO"] is False and c["BIDIR"] is True


def test_no_port_is_reserved_for_a_cut_direction():
    first = generate(config())
    port_b_from_a = listener(first, "A", "B")["PORT"]
    others = {(s, d): listener(first, s, d)["PORT"] for s, d in (("B", "A"), ("A", "C"), ("C", "A"), ("C", "B"))}
    gen = generate(config([("A", "B", ("echo", "iperf3-udp"))]), copy.deepcopy(first))
    assert listener(gen, "A", "B") is None
    assert {(s, d): listener(gen, s, d)["PORT"] for s, d in others} == others   # les autres gardent leur port
    assert port_b_from_a not in {e["PORT"] for e in gen[U("B")]["LISTENERS"].values()}


def test_an_echo_only_connector_does_not_count_in_max_bandwidth():
    capable("A")
    cfg = config([("A", "B", ("iperf3-udp",)), ("A", "C", ("iperf3-udp",))])
    cfg["SERVER_CLIENT"][0]["MAX_BANDWIDTH"] = "50K"   # moins que le débit d'un seul flux : sys.exit si compté
    generate(cfg)


def test_validate_group_cleans_invalid_entries():
    cfg = config()
    cfg["MESH_GROUP"][0]["DISABLED_FLOWS"] = [{"SRC": U("A"), "DST": U("B"), "TESTS": ["ping"], "REASON": "OTHER"}]
    assert validate_group(cfg, "MESH_GROUP")
    assert "DISABLED_FLOWS" not in cfg["MESH_GROUP"][0]


class FakeClient:
    def __init__(self):
        self.status, self.capabilities = "CONNECTED", {"LIVE_CONFIG"}


@pytest.fixture
def server():
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib import st_mesh
    cfg = config([("A", "B", ("iperf3-udp",))])
    generated = generate(cfg)
    return st_mesh, cfg, generated, {U(u): FakeClient() for u in "ABC"}, {}


def test_a_probe_announcing_flow_switches_gets_the_echo_only_connector_and_its_peer_loses_the_listener(server):
    st_mesh, cfg, generated, clients, commands = server
    assert listener(generated, "A", "B") is not None                       # ancienne forme tant que A n'a rien dit
    pushed = st_mesh.note_capabilities(cfg, generated, clients, commands, U("A"), {"LIVE_CONFIG", "FLOW_SWITCHES"})
    assert pushed == [U("B")]
    assert listener(generated, "A", "B") is None and connector(generated, "A", "B")["IPERF3"] is False
    assert commands[U("B")] == [{"ACTION": "NEWCONFIG"}]
    assert U("A") not in commands                                          # A reçoit sa configuration à la connexion


def test_no_regeneration_when_nothing_changes(server):
    st_mesh, cfg, generated, clients, commands = server
    st_mesh.note_capabilities(cfg, generated, clients, commands, U("A"), {"FLOW_SWITCHES"})
    commands.clear()
    assert st_mesh.note_capabilities(cfg, generated, clients, commands, U("A"), {"FLOW_SWITCHES"}) == []
    assert st_mesh.note_capabilities(cfg, generated, clients, commands, U("C"), {"LIVE_CONFIG"}) == []
    assert commands == {}


def test_a_probe_downgraded_loses_its_capability(server):
    st_mesh, cfg, generated, clients, commands = server
    st_mesh.note_capabilities(cfg, generated, clients, commands, U("A"), {"FLOW_SWITCHES"})
    assert st_mesh.note_capabilities(cfg, generated, clients, commands, U("A"), {"LIVE_CONFIG"}) == [U("B")]
    assert U("A") not in st_disabled_flows.CAPABLE
    assert listener(generated, "A", "B") is not None and "IPERF3" not in connector(generated, "A", "B")


def test_the_authentication_notes_the_capabilities_before_sending_the_config():
    import inspect
    import lib.st_process_and_thread  # noqa: F401
    from lib import st_mesh
    source = inspect.getsource(st_mesh.server_auth)
    assert "note_capabilities(" in source
    assert source.index("note_capabilities(") < source.index("send_config(_dict_by_node_generated_config")
