"""Carte de la topologie en direct (lib/st_live_map.py) : sondes, liens par paire, qualité de chaque sens.
Tourne dans l'image du lab (dépendances de SYNTRAF)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lib import st_live_map as lm  # noqa: E402

FLOWS = [{"MESH_GROUP": "G", "CLIENT": "A", "SERVER": "B"}, {"MESH_GROUP": "G", "CLIENT": "B", "SERVER": "A"},
         {"MESH_GROUP": "G", "CLIENT": "A", "SERVER": "C"}, {"MESH_GROUP": "H", "CLIENT": "C", "SERVER": "B"}]
CLIENTS = [{"uid": "A", "status": "CONNECTED", "behind_nat": False}, {"uid": "B", "status": "CONNECTED"},
           {"uid": "C", "status": "DISCONNECTED", "behind_nat": True}]
METRICS = {
    "loss": {("A", "B", "G"): 0.0, ("B", "A", "G"): 6.0},
    "jitter": {("A", "B", "G"): 1.5, ("B", "A", "G"): 4.0},
    "mos": {("A", "B", "G"): 4.4, ("B", "A", "G"): 3.7},
    "rtt": {("A", "B"): 40.0},
}


def build(**kw):
    return lm.build(FLOWS, CLIENTS, METRICS, **kw)


def test_nodes_carry_status_and_nat():
    nodes = {n["id"]: n for n in build()["nodes"]}
    assert nodes["A"]["status"] == "CONNECTED" and nodes["C"]["behind_nat"] is True
    assert set(nodes) == {"A", "B", "C"}


def test_one_link_per_pair_with_both_directions():
    links = {tuple(sorted((l["a"], l["b"]))) + (l["mesh_group"],): l for l in build()["links"]}
    ab = links[("A", "B", "G")]
    assert {d["from"] for d in ab["directions"]} == {"A", "B"}
    assert ab["rtt_ms"] == 40.0


def test_a_link_takes_the_worst_direction():
    ab = [l for l in build()["links"] if {l["a"], l["b"]} == {"A", "B"}][0]
    assert ab["loss_pct"] == 6.0 and ab["mos"] == 3.7 and ab["jitter_ms"] == 4.0
    assert ab["grade"]["loss"] == "orange" and ab["grade"]["mos"] == "yellow"


def test_an_expected_flow_without_measurement_is_shown_as_no_data():
    ac = [l for l in build()["links"] if {l["a"], l["b"]} == {"A", "C"}][0]
    assert ac["loss_pct"] is None and ac["grade"]["loss"] == "nodata"


def test_filter_by_mesh_group():
    links = build(mesh_group="H")["links"]
    assert [(l["a"], l["b"]) for l in links] == [("B", "C")] or [(l["a"], l["b"]) for l in links] == [("C", "B")]
    assert {n["id"] for n in build(mesh_group="H")["nodes"]} == {"B", "C"}


def test_grades():
    assert lm.grade("loss", 0.2) == "green" and lm.grade("loss", 25) == "red"
    assert lm.grade("mos", 4.2) == "green" and lm.grade("mos", 2.0) == "red"
    assert lm.grade("rtt", 50) == "green" and lm.grade("rtt", 350) == "red"
    assert lm.grade("rtt", None) == "nodata"


def test_metrics_are_read_from_victoriametrics():
    class FakeVm:
        def query(self, expr):
            if "RX_PCT_LOSS" in expr:
                return [{"metric": {"CLIENT": "A", "SERVER": "B", "MESH_GROUP": "G"}, "value": [0, "2.5"]}]
            if "LATENCY_RTT_MS" in expr:
                return [{"metric": {"CLIENT": "A", "SERVER": "B"}, "value": [0, "33"]}]
            return []

    m = lm.read_metrics(FakeVm())
    assert m["loss"][("A", "B", "G")] == 2.5 and m["rtt"][("A", "B")] == 33.0


def test_victoriametrics_instant_queries():
    pytest.importorskip("toml")
    try:
        from lib.st_vm_admin import VmAdmin
    except (ImportError, SystemExit):
        pytest.skip("dépendances du serveur absentes")
    import json
    calls = []

    def http(method, path, params=None, body=None):
        calls.append((path, params))
        return 200, json.dumps({"status": "success", "data": {"resultType": "vector", "result": [{"value": [0, "1"]}]}})

    assert VmAdmin({"DB_UID": "VM", "DB_SERVER": "h", "DB_PORT": "1"}, http=http).query("up") == [{"value": [0, "1"]}]
    assert calls == [("/api/v1/query", {"query": "up"})]


# ------------------------------------------------------------------------------- relecture d'un incident

class HistoryVm:
    """VictoriaMetrics au passé : chaque requête est notée avec son instant."""

    def __init__(self):
        self.calls = []

    def query(self, expr, time=None):
        self.calls.append((expr, time))
        if "RX_PCT_LOSS" in expr:
            return [{"metric": {"CLIENT": "A", "SERVER": "B", "MESH_GROUP": "G"}, "value": [time, "30"]}]
        if "syntraf_client_connected" in expr:
            return [{"metric": {"client": "A"}, "value": [time, "1"]}, {"metric": {"client": "B"}, "value": [time, "0"]}]
        if "SYNTRAF_BASELINE_ALERT" in expr:
            return [{"metric": {"CLIENT": "A", "SERVER": "B", "MESH_GROUP": "G", "METRIC": "loss"}, "value": [time, "1"]}]
        return []

    def query_range(self, expr, start, end, step):
        self.calls.append((expr, (start, end, step)))
        pts = lambda vals: [[start + i * step, str(v)] for i, v in enumerate(vals)]  # noqa: E731
        if "RX_PCT_LOSS" in expr:
            return [{"metric": {}, "values": pts([0.1, 25.0, 0.2])}]
        if "SYNTRAF_BASELINE_ALERT" in expr:
            return [{"metric": {}, "values": pts([0, 2, 1])}]
        return []


def test_the_map_is_read_at_a_past_instant():
    vm = HistoryVm()
    m = lm.read_metrics(vm, at=1000)
    assert m["loss"][("A", "B", "G")] == 30.0
    assert {t for _, t in vm.calls} == {1000}


def test_probe_states_and_open_alerts_at_that_instant():
    vm = HistoryVm()
    assert lm.read_status(vm, 1000) == {"A": "CONNECTED", "B": "DISCONNECTED"}
    assert lm.read_alerts(vm, 1000) == [{"CLIENT": "A", "SERVER": "B", "MESH_GROUP": "G", "METRIC": "loss"}]


def test_a_link_shows_the_alerts_open_on_either_direction():
    m = lm.build(FLOWS, CLIENTS, METRICS, alerts=[{"CLIENT": "B", "SERVER": "A", "MESH_GROUP": "G", "METRIC": "loss"},
                                                  {"CLIENT": "A", "SERVER": "B", "MESH_GROUP": "G", "METRIC": "jitter"},
                                                  {"CLIENT": "A", "SERVER": "C", "MESH_GROUP": "H", "METRIC": "loss"}])
    ab = next(l for l in m["links"] if (l["a"], l["b"], l["mesh_group"]) == ("A", "B", "G"))
    ac = next(l for l in m["links"] if (l["a"], l["b"], l["mesh_group"]) == ("A", "C", "G"))
    assert ab["alerts"] == ["B → A loss", "A → B jitter"] and ac["alerts"] == []  # autre groupe : pas ce lien


def test_the_timeline_gives_the_worst_state_per_step_to_find_the_incident():
    vm = HistoryVm()
    t = lm.timeline(vm, 1000, 1120, 60, mesh_group='G"x')
    assert t["t"] == [1000, 1060, 1120]
    assert t["loss"] == [0.1, 25.0, 0.2] and t["alerts"] == [0, 2, 1]
    assert t["grade"]["loss"] == ["green", "red", "green"]
    exprs = [e for e, _ in vm.calls]
    assert all('MESH_GROUP="G\\"x"' in e for e in exprs if "RX_PCT_LOSS" in e)  # guillemets échappés


def test_victoriametrics_queries_at_an_instant():
    pytest.importorskip("toml")
    try:
        from lib.st_vm_admin import VmAdmin
    except (ImportError, SystemExit):
        pytest.skip("dépendances du serveur absentes")
    import json
    calls = []

    def http(method, path, params=None, body=None):
        calls.append((path, params))
        return 200, json.dumps({"status": "success", "data": {"resultType": "vector", "result": []}})

    VmAdmin({"DB_UID": "VM", "DB_SERVER": "h", "DB_PORT": "1"}, http=http).query("up", time=1234)
    assert calls == [("/api/v1/query", {"query": "up", "time": 1234})]


def test_each_direction_has_its_own_grade():
    """Carte : une flèche par sens, colorée par la qualité de CE sens (et non par le pire des deux)."""
    ab = [l for l in build()["links"] if {l["a"], l["b"]} == {"A", "B"}][0]
    by = {(d["from"], d["to"]): d for d in ab["directions"]}
    assert by[("A", "B")]["grade"]["loss"] == "green" and by[("B", "A")]["grade"]["loss"] == "orange"
    assert by[("A", "B")]["grade"]["mos"] == "green" and by[("B", "A")]["grade"]["mos"] == "yellow"
    ac = [l for l in build()["links"] if {l["a"], l["b"]} == {"A", "C"}][0]
    assert ac["directions"][0]["grade"]["loss"] == "nodata"


# --- Réseau local ou Internet : par l'adresse de destination de chaque flux (GLOBAL.INTERNAL_NETWORKS)

def test_an_address_is_local_when_it_belongs_to_an_internal_network():
    from lib import st_addresses as sa
    nets = sa.internal_networks({"GLOBAL": {"INTERNAL_NETWORKS": "10.0.0.0/8, 142.83.130.0/23"}})
    assert sa.classify("10.249.77.29", nets) == "local"
    assert sa.classify("142.83.130.23", nets) == "local"          # plage publique déclarée interne
    assert sa.classify("69.159.150.87", nets) == "internet"
    assert sa.classify("192.168.1.10", nets) == "internet"        # non déclarée : la configuration décide
    assert sa.classify("0.0.0.0", nets) == sa.classify("probe.example.org", nets) == "unknown"


def test_the_internal_networks_default_to_10_slash_8_and_ignore_mistakes():
    from lib import st_addresses as sa
    assert [str(n) for n in sa.internal_networks({})] == ["10.0.0.0/8"]
    assert [str(n) for n in sa.internal_networks({"GLOBAL": {"INTERNAL_NETWORKS": "10.0.0.0/8;pas un réseau 172.16.0.0/12"}})] \
        == ["10.0.0.0/8", "172.16.0.0/12"]


def test_each_direction_knows_its_path_from_the_generated_connectors():
    generated = {
        "A": {"CONNECTORS": {"k1": {"UID_CLIENT": "A", "UID_SERVER": "B", "DESTINATION_ADDRESS": "10.0.0.2",
                                    "MESH_GROUP": "G", "BIDIR": False}}},
        "B": {"CONNECTORS": {"k2": {"UID_CLIENT": "B", "UID_SERVER": "A", "DESTINATION_ADDRESS": "203.0.113.1",
                                    "MESH_GROUP": "G", "BIDIR": False}}},
        "C": {"CONNECTORS": {"k3": {"UID_CLIENT": "C", "UID_SERVER": "A", "DESTINATION_ADDRESS": "203.0.113.1",
                                    "MESH_GROUP": "G", "BIDIR": True}}},  # C derrière un NAT : les deux sens
    }
    from lib import st_addresses as sa
    paths = lm.flow_paths(generated, sa.internal_networks({}))
    assert paths[("A", "B", "G")] == {"address": "10.0.0.2", "via": "local"}
    assert paths[("B", "A", "G")] == {"address": "203.0.113.1", "via": "internet"}
    assert paths[("C", "A", "G")] == paths[("A", "C", "G")] == {"address": "203.0.113.1", "via": "internet"}


def test_the_map_carries_the_path_of_each_direction():
    paths = {("A", "B", "G"): {"address": "10.0.0.2", "via": "local"},
             ("B", "A", "G"): {"address": "203.0.113.1", "via": "internet"}}
    ab = [l for l in lm.build(FLOWS, CLIENTS, METRICS, paths=paths)["links"] if {l["a"], l["b"]} == {"A", "B"}][0]
    by = {(d["from"], d["to"]): d for d in ab["directions"]}
    assert (by[("A", "B")]["via"], by[("A", "B")]["address"]) == ("local", "10.0.0.2")
    assert (by[("B", "A")]["via"], by[("B", "A")]["address"]) == ("internet", "203.0.113.1")
    ac = [l for l in lm.build(FLOWS, CLIENTS, METRICS, paths=paths)["links"] if {l["a"], l["b"]} == {"A", "C"}][0]
    assert ac["directions"][0]["via"] == "unknown" and ac["directions"][0]["address"] is None


# --- VPN : sous-réseaux d'accès VPN (GLOBAL.VPN_NETWORKS) et tunnel partagé ou complet (GLOBAL.VPN_MODE)

def test_a_flow_through_the_vpn_split_or_full_tunnel():
    from lib import st_addresses as sa
    nets = sa.internal_networks({})
    vpn = sa.parse_networks("10.251.0.0/16")[0]
    c = lambda addr, on_vpn=False, full=False: sa.classify(addr, nets, vpn, on_vpn, full)  # noqa: E731
    assert c("10.251.243.248") == "vpn"                        # destination dans le VPN
    assert c("10.249.77.29", on_vpn=True) == "vpn"             # sonde au bout du VPN vers le réseau interne
    assert c("10.249.77.29") == "local"
    assert c("142.83.130.23", on_vpn=True) == "internet"       # tunnel partagé : le public sort par Internet
    assert c("142.83.130.23", on_vpn=True, full=True) == "vpn"  # tunnel complet : tout passe par le VPN
    assert c("142.83.130.23") == "internet"


def test_the_initiator_of_a_connection_decides_if_it_starts_from_the_vpn():
    from lib import st_addresses as sa
    generated = {"H": {"CONNECTORS": {
        "k1": {"UID_CLIENT": "H", "UID_SERVER": "S", "DESTINATION_ADDRESS": "142.83.130.23", "MESH_GROUP": "G", "BIDIR": True},
        "k2": {"UID_CLIENT": "H", "UID_SERVER": "P", "DESTINATION_ADDRESS": "10.249.77.29", "MESH_GROUP": "G", "BIDIR": True}}}}
    nets, vpn = sa.internal_networks({}), sa.parse_networks("10.251.0.0/16")[0]
    split = lm.flow_paths(generated, nets, vpn, vpn_clients={"H"}, full_tunnel=False)
    assert split[("H", "S", "G")]["via"] == split[("S", "H", "G")]["via"] == "internet"
    assert split[("H", "P", "G")]["via"] == split[("P", "H", "G")]["via"] == "vpn"
    full = lm.flow_paths(generated, nets, vpn, vpn_clients={"H"}, full_tunnel=True)
    assert full[("H", "S", "G")]["via"] == "vpn"


def test_a_probe_is_on_the_vpn_when_one_of_its_addresses_is_in_a_vpn_subnet():
    from lib import st_addresses as sa
    store = sa.Learned()
    store.record("H", [{"address": "10.251.243.248", "prefix": 32, "interface": "Ethernet 4"},
                       {"address": "192.168.3.41", "prefix": 24, "interface": "Ethernet 7"}], "10.251.243.248", now=1.0)
    store.record("P", [{"address": "10.249.77.29", "prefix": 22, "interface": "ens192"}], "10.249.77.29", now=1.0)
    clients = [{"UID": "H", "IP_ADDRESS": "0.0.0.0"}, {"UID": "P", "IP_ADDRESS": "10.249.77.29"}]
    assert sa.vpn_clients(clients, sa.parse_networks("10.251.0.0/16")[0], store) == {"H"}
    assert sa.vpn_clients(clients, [], store) == set()


def test_the_vpn_networks_default_to_192_168_1_0_slash_24():
    from lib import st_addresses as sa
    assert [str(n) for n in sa.vpn_networks({})] == ["192.168.1.0/24"]
    assert [str(n) for n in sa.vpn_networks({"GLOBAL": {"VPN_NETWORKS": "10.251.0.0/16"}})] == ["10.251.0.0/16"]


class HostVm:
    """VictoriaMetrics simulé : charge des postes publiée sur /metrics."""
    def __init__(self):
        self.calls = []

    def query(self, expr, time=None):
        self.calls.append((expr, time))
        values = {"syntraf_client_cpu_percent": {"A": 12.34}, "syntraf_client_memory_used_percent": {"A": 61, "B": 97.5},
                  "syntraf_client_nic_rx_bits_per_second": {"B": 25_000_000}}
        metric = next((m for m in values if f"({m}[" in expr), None)
        return [{"metric": {"client": c}, "value": [time, str(v)]} for c, v in values.get(metric, {}).items()]


def test_the_load_of_each_probe_host_is_read_at_a_past_instant():
    vm = HostVm()
    assert lm.read_host(vm, 1000) == {"A": {"cpu_pct": 12.3, "mem_used_pct": 61.0},
                                      "B": {"mem_used_pct": 97.5, "nic_rx_bps": 25000000.0}}
    assert {t for _, t in vm.calls} == {1000}


def test_a_probe_on_the_map_carries_the_load_of_its_host():
    host = {"cpu_pct": 40.0, "mem_used_pct": 70.0}
    clients = [dict(c, host=host if c["uid"] == "A" else None) for c in CLIENTS]
    m = lm.build(FLOWS, clients, METRICS)
    nodes = {n["id"]: n for n in m["nodes"]}
    assert nodes["A"]["host"] == host and nodes["B"]["host"] is None


def test_a_nan_load_is_not_shown_on_the_map():
    class NanVm:
        def query(self, expr, time=None):
            return [{"metric": {"client": "A"}, "value": [time, "NaN"]}] if "cpu_percent[" in expr else []
    assert lm.read_host(NanVm(), 1000) == {}


RULE = {"tests": ["echo", "iperf3-udp", "iperf3-tcp"], "reason": "FULL_SEGMENTATION", "comment": "FW-12", "by": "admin",
        "at": "2026-12-03T14:05:00Z", "pending": []}


def test_a_fully_disabled_pair_keeps_its_link_with_the_reason():
    flows = [f for f in FLOWS if {f["CLIENT"], f["SERVER"]} != {"A", "B"}]
    disabled = {("G", "A", "B"): RULE, ("G", "B", "A"): RULE}
    links = [l for l in lm.build(flows, CLIENTS, METRICS, mesh_group="G", disabled=disabled)["links"]
             if {l["a"], l["b"]} == {"A", "B"}]
    assert len(links) == 1
    dirs = {(d["from"], d["to"]): d for d in links[0]["directions"]}
    assert set(dirs) == {("A", "B"), ("B", "A")}
    assert dirs[("A", "B")]["disabled"]["reason"] == "FULL_SEGMENTATION"
    assert dirs[("A", "B")]["loss_pct"] is None


def test_a_partly_disabled_direction_keeps_its_quality():
    rule = dict(RULE, tests=["iperf3-tcp"])
    ab = [l for l in build(mesh_group="G", disabled={("G", "A", "B"): rule})["links"] if {l["a"], l["b"]} == {"A", "B"}][0]
    dirs = {(d["from"], d["to"]): d for d in ab["directions"]}
    assert dirs[("A", "B")]["disabled"]["tests"] == ["iperf3-tcp"] and dirs[("A", "B")]["loss_pct"] == 0.0
    assert dirs[("B", "A")]["disabled"] is None


def test_rules_of_another_group_are_not_drawn():
    links = build(mesh_group="H", disabled={("G", "A", "B"): RULE})["links"]
    assert all(l["mesh_group"] == "H" for l in links)


OOO = dict(METRICS, ooo={("A", "B", "G"): 0.2, ("B", "A", "G"): 3.0})


def ab_link(metrics, **kw):
    return [l for l in lm.build(FLOWS, CLIENTS, metrics, mesh_group="G", **kw)["links"] if {l["a"], l["b"]} == {"A", "B"}][0]


def test_each_direction_carries_its_out_of_order_share_and_grade():
    dirs = {(d["from"], d["to"]): d for d in ab_link(OOO)["directions"]}
    assert dirs[("A", "B")]["ooo_pct"] == 0.2 and dirs[("A", "B")]["grade"]["ooo"] == "green"
    assert dirs[("B", "A")]["ooo_pct"] == 3.0 and dirs[("B", "A")]["grade"]["ooo"] == "orange"


def test_the_link_shows_the_worse_out_of_order_direction():
    link = ab_link(OOO)
    assert link["ooo_pct"] == 3.0 and link["grade"]["ooo"] == "orange"


def test_no_out_of_order_value_is_none_not_zero():
    link = ab_link(METRICS)
    assert link["ooo_pct"] is None and all(d["ooo_pct"] is None for d in link["directions"])


def test_a_direction_with_udp_disabled_hides_out_of_order():
    rule = dict(RULE, tests=["iperf3-udp"])
    dirs = {(d["from"], d["to"]): d for d in ab_link(OOO, disabled={("G", "B", "A"): rule})["directions"]}
    assert dirs[("B", "A")]["ooo_pct"] is None and dirs[("A", "B")]["ooo_pct"] == 0.2


def test_out_of_order_grades():
    assert [lm.grade("ooo", v) for v in (0.1, 0.5, 2.0, 5.0, None)] == ["green", "yellow", "orange", "red", "nodata"]


def test_the_live_queries_and_the_timeline_know_out_of_order():
    assert "SYNTRAF_RX_PCT_OUT_OF_ORDER" in lm.QUERIES["ooo"]
    assert "SYNTRAF_RX_PCT_OUT_OF_ORDER" in lm.TIMELINE["ooo"]


PMTU = dict(METRICS, pmtu={("A", "B", "G"): 1500.0, ("B", "A", "G"): 1400.0}, pmtu_capped={("B", "A", "G"): 1400.0})


def test_each_direction_of_the_map_carries_its_path_mtu():
    dirs = {(d["from"], d["to"]): d for d in ab_link(PMTU)["directions"]}
    assert dirs[("A", "B")]["pmtu_bytes"] == 1500 and dirs[("A", "B")]["pmtu_capped"] is False
    assert ab_link(METRICS)["directions"][0]["pmtu_bytes"] is None


def test_a_capped_reverse_mtu_is_marked():
    dirs = {(d["from"], d["to"]): d for d in ab_link(PMTU)["directions"]}
    assert dirs[("B", "A")]["pmtu_bytes"] == 1400 and dirs[("B", "A")]["pmtu_capped"] is True


def test_a_direction_with_echo_disabled_hides_its_path_mtu():
    rule = dict(RULE, tests=["echo"])
    dirs = {(d["from"], d["to"]): d for d in ab_link(PMTU, disabled={("G", "A", "B"): rule})["directions"]}
    assert dirs[("A", "B")]["pmtu_bytes"] is None and dirs[("B", "A")]["pmtu_bytes"] == 1400


def test_the_path_mtu_is_read_by_direction():
    assert "SYNTRAF_PMTU_BYTES" in lm.QUERIES["pmtu"] and '"SRC"' in lm.QUERIES["pmtu"]
    assert "SYNTRAF_PMTU_CAPPED" in lm.QUERIES["pmtu_capped"]


def test_capped_is_a_field_so_a_change_of_state_leaves_no_stale_series():
    # une série par sens : le « plafonné » se lit dans son propre champ, jamais dans une étiquette du point
    assert 'CAPPED="' not in lm.QUERIES["pmtu"] + lm.QUERIES["pmtu_capped"]
    # BYTES n'y sert qu'à désigner la série la plus récente (freshest_series), jamais à porter ou filtrer le drapeau
    assert "SYNTRAF_PMTU_BYTES{" not in lm.QUERIES["pmtu_capped"]
    assert lm.QUERIES["pmtu_capped"].count("== 1") == 1


# --------------------------------------------------- latence aller simple (tâche 5)

class _OwdVm:
    """Deux mesures de la paire A ↔ B (sans NAT : chaque sonde mesure les deux sens), marges différentes."""
    SERIES = {  # (CLIENT = pair, SERVER = sonde qui mesure) → valeurs
        ("B", "A"): {"FWD": 40.0, "REV": 5.0, "ERR": 0.8, "REL": 1},   # mesurée par A : A → B = 40, B → A = 5
        ("A", "B"): {"FWD": 6.0, "REV": 41.0, "ERR": 0.3, "REL": 1},   # mesurée par B : B → A = 6, A → B = 41
        ("C", "A"): {"FWD": 12.0, "REV": 8.0, "ERR": 9.0, "REL": 0},
    }

    def query(self, expr, time=None):
        for name, key in (("OWD_FWD_MS", "FWD"), ("OWD_REV_MS", "REV"), ("OWD_ERR_MS", "ERR"), ("OWD_RELIABLE", "REL")):
            if f"SYNTRAF_LATENCY_{name}" in expr:
                return [{"metric": {"CLIENT": c, "SERVER": s}, "value": [0, str(v[key])]}
                        for (c, s), v in self.SERIES.items()]
        return []


def test_one_way_keeps_the_smallest_error_per_direction():
    m = lm.one_way(_OwdVm())
    assert m["owd"][("A", "B")] == 41.0 and m["owd_err"][("A", "B")] == 0.3
    assert m["owd"][("B", "A")] == 6.0 and m["owd_reliable"][("B", "A")] is True
    assert m["owd"][("A", "C")] == 12.0 and m["owd_reliable"][("A", "C")] is False
    assert lm.read_metrics(_OwdVm())["owd"][("C", "A")] == 8.0


class _HalfReliableVm(_OwdVm):
    SERIES = {("B", "A"): {"FWD": 40.0, "REV": 5.0, "ERR": 0.5, "REL": 0},   # mesurée par A : marge faible, non fiable
              ("A", "B"): {"FWD": 6.0, "REV": 41.0, "ERR": 2.0, "REL": 1}}   # mesurée par B : fiable


def test_a_reliable_measure_wins_over_an_unreliable_one_with_a_smaller_margin():
    """Chasse (P3-2) : la plus petite marge l'emportait même non fiable ; le sens restait « nodata » alors que l'autre
    sonde en donnait une mesure fiable."""
    m = lm.one_way(_HalfReliableVm())
    assert m["owd_reliable"][("A", "B")] is True and m["owd"][("A", "B")] == 41.0
    assert m["owd_reliable"][("B", "A")] is True and m["owd"][("B", "A")] == 6.0


def test_each_direction_shows_its_one_way_delay_with_its_margin():
    metrics = dict(METRICS, owd={("A", "B"): 41.0, ("B", "A"): 6.0}, owd_err={("A", "B"): 0.3, ("B", "A"): 9.0},
                   owd_reliable={("A", "B"): True, ("B", "A"): False})
    link = [l for l in lm.build(FLOWS, CLIENTS, metrics)["links"] if {l["a"], l["b"]} == {"A", "B"}][0]
    d = {(x["from"], x["to"]): x for x in link["directions"]}
    assert (d[("A", "B")]["owd_ms"], d[("A", "B")]["owd_err_ms"], d[("A", "B")]["owd_reliable"]) == (41.0, 0.3, True)
    assert d[("A", "B")]["grade"]["owd"] == "green"
    # 6 ± 9 ms : marge trop large pour la valeur, mais [0, 15] reste sous 50 ms : vert sans doute possible
    assert d[("B", "A")]["owd_reliable"] is False and d[("B", "A")]["grade"]["owd"] == "green"
    assert d[("A", "B")]["owd_uncertain"] is False and d[("B", "A")]["owd_uncertain"] is False
    assert lm.GRADES["owd"] == (50, 100, 150)


def test_a_one_way_delay_is_coloured_unless_its_margin_crosses_a_threshold():
    # Production : horloges bornées à 1-5 ms par sonde, marge ~5-9 ms pour 5-10 ms ; la carte était toute grise
    cases = {("A", "B"): (45.0, 9.0, False), ("B", "A"): (-12.0, 9.0, False), ("A", "C"): (120.0, 2.0, False),
             ("C", "B"): (None, None, None)}
    metrics = dict(METRICS, owd={k: v[0] for k, v in cases.items() if v[0] is not None},
                   owd_err={k: v[1] for k, v in cases.items() if v[1] is not None},
                   owd_reliable={k: v[2] for k, v in cases.items() if v[2] is not None})
    d = {(x["from"], x["to"]): x for l in lm.build(FLOWS, CLIENTS, metrics)["links"] for x in l["directions"]}
    assert (d[("A", "B")]["grade"]["owd"], d[("A", "B")]["owd_uncertain"]) == ("green", True)    # [36, 54] : 50 franchi
    assert (d[("B", "A")]["grade"]["owd"], d[("B", "A")]["owd_uncertain"]) == ("nodata", False)  # horloges incohérentes
    assert (d[("A", "C")]["grade"]["owd"], d[("A", "C")]["owd_uncertain"]) == ("orange", False)  # [118, 122]
    assert (d[("C", "B")]["grade"]["owd"], d[("C", "B")]["owd_uncertain"]) == ("nodata", False)


def test_the_one_way_delay_is_hidden_when_the_echo_is_disabled():
    metrics = dict(METRICS, owd={("A", "B"): 41.0}, owd_err={("A", "B"): 0.3}, owd_reliable={("A", "B"): True})
    disabled = {("G", "A", "B"): {"tests": ["echo"], "pending": []}}
    link = [l for l in lm.build(FLOWS, CLIENTS, metrics, disabled=disabled)["links"] if {l["a"], l["b"]} == {"A", "B"}][0]
    assert [x["owd_ms"] for x in link["directions"] if (x["from"], x["to"]) == ("A", "B")] == [None]


def test_the_timeline_has_the_worst_one_way_delay():
    assert "OWD_FWD_MS" in lm.TIMELINE["owd"] and "OWD_REV_MS" in lm.TIMELINE["owd"]


# ---------------------------------------- âge de la mesure du MTU (un balayage peu fiable garde l'ancienne valeur)

def test_the_path_mtu_age_is_read_from_the_last_point_with_a_long_window():
    q = lm.QUERIES
    assert "tlast_over_time(SYNTRAF_PMTU_BYTES[6h])" in q["pmtu_age"] and "time() -" in q["pmtu_age"]
    assert "[6h]" in q["pmtu"] and "[6h]" in q["pmtu_capped"] and "[30m]" not in q["pmtu"] + q["pmtu_capped"]


def test_a_recent_path_mtu_is_not_marked_old_but_an_old_one_is():
    from lib import st_pmtu
    recent = dict(PMTU, pmtu_age={("A", "B", "G"): 120.0, ("B", "A", "G"): float(st_pmtu.STALE_AFTER_S)})
    dirs = {(d["from"], d["to"]): d for d in ab_link(recent)["directions"]}
    assert dirs[("A", "B")]["pmtu_age_s"] == 120 and dirs[("A", "B")]["pmtu_stale"] is False
    assert dirs[("B", "A")]["pmtu_stale"] is False  # pile à la limite : encore récente
    old = dict(PMTU, pmtu_age={("A", "B", "G"): st_pmtu.STALE_AFTER_S + 1.0, ("B", "A", "G"): 4 * 3600.0})
    dirs = {(d["from"], d["to"]): d for d in ab_link(old)["directions"]}
    assert dirs[("A", "B")]["pmtu_stale"] is True and dirs[("B", "A")]["pmtu_age_s"] == 14400
    assert dirs[("B", "A")]["pmtu_stale"] is True and dirs[("B", "A")]["pmtu_bytes"] == 1400  # la valeur reste visible


def test_without_an_age_the_path_mtu_is_shown_unmarked():
    d = {(d["from"], d["to"]): d for d in ab_link(PMTU)["directions"]}[("A", "B")]
    assert d["pmtu_age_s"] is None and d["pmtu_stale"] is False


def test_an_age_without_a_value_is_ignored():
    d = {(d["from"], d["to"]): d for d in ab_link(dict(METRICS, pmtu_age={("A", "B", "G"): 99999.0}))["directions"]}[("A", "B")]
    assert d["pmtu_bytes"] is None and d["pmtu_age_s"] is None and d["pmtu_stale"] is False


def test_the_map_shows_the_age_of_the_path_mtu_and_greys_an_old_value():
    html = (Path(__file__).resolve().parents[2] / "lib/webui/templates/live_map.html").read_text(encoding="utf-8")
    assert "d.pmtu_stale" in html and "Measured ${min} min ago" in html and "pmtu_age_s" in html
    import json
    fr = json.loads((Path(__file__).resolve().parents[2] / "lib/webui/static/i18n/fr.json").read_text(encoding="utf-8"))
    assert fr["Measured {0} min ago"].startswith("Mesurée") and "Measured {0} h ago" in fr


def test_a_sense_with_two_series_shows_the_value_and_the_age_of_the_same_one():
    # W4 : paire NAT devenue directe = deux séries pour un même sens (mesurées par chacune des deux sondes). Valeur en
    # `max` et âge en `min` pouvaient venir de séries différentes : une valeur ancienne datée de la mesure récente.
    # Les deux se lisent maintenant sur la série la plus récente du sens.
    from lib import st_pmtu
    fresh = st_pmtu.freshest_series(lm.PMTU_WINDOW)
    assert f"and on ({st_pmtu.SERIES_KEYS}) {fresh}" in lm.QUERIES["pmtu"]
    assert "min by (SRC, DST, MESH_GROUP) ((time() - tlast_over_time(SYNTRAF_PMTU_BYTES[6h])))" in fresh
    assert "(time() - tlast_over_time(SYNTRAF_PMTU_BYTES[6h]))" in lm.QUERIES["pmtu_age"]


def test_the_capped_flag_comes_from_the_same_series_as_the_displayed_value():
    # W5 : `min by` sur toutes les séries du sens affichait « 1400 » (exact) pour une borne basse « ≥ 1400 » quand la série
    # fraîche était CAPPED = 1 et une ancienne (gardée 6 h) CAPPED = 0 ; le drapeau se lit sur la série la plus récente
    from lib import st_pmtu
    fresh = st_pmtu.freshest_series(lm.PMTU_WINDOW)
    assert f"and on ({st_pmtu.SERIES_KEYS}) {fresh}" in lm.QUERIES["pmtu_capped"]
    assert "last_over_time(SYNTRAF_PMTU_CAPPED[6h])" in lm.QUERIES["pmtu_capped"]


# ------------------------------------------------------------------ icône Wi-Fi des sondes

def test_a_probe_on_the_map_carries_its_wifi_summary():
    wifi = {"interfaces": ["Wi-Fi"], "ssid": "CORP", "bssid": None, "signal_dbm": -60, "weak": False}
    clients = [dict(c, wifi=wifi if c["uid"] == "A" else None) for c in CLIENTS]
    nodes = {n["id"]: n for n in lm.build(FLOWS, clients, METRICS)["nodes"]}
    assert nodes["A"]["wifi"] == wifi and nodes["B"]["wifi"] is None
    assert all("wifi" in n for n in lm.build(FLOWS, [], METRICS)["nodes"])  # sondes inconnues aussi


class WifiVm:
    """VictoriaMetrics simulé : interfaces et Wi-Fi publiés sur /metrics (lib/webui/st_status.py)."""
    def __init__(self):
        self.calls = []

    def query(self, expr, time=None):
        self.calls.append((expr, time))
        if "syntraf_client_interface_info" in expr:
            return [{"metric": {"client": "A", "interface": "Wi-Fi", "type": "wifi"}, "value": [time, "1"]},
                    {"metric": {"client": "B", "interface": "eth0", "type": "ethernet"}, "value": [time, "1"]}]
        if "syntraf_client_wifi_signal_dbm" in expr:
            return [{"metric": {"client": "A", "interface": "Wi-Fi", "ssid": "CORP", "bssid": "3c:37:86:aa:bb:cc",
                                "channel": "36", "band": "5 GHz"}, "value": [time, "-72"]}]
        return []


def test_the_wifi_of_each_probe_is_read_at_a_past_instant():
    vm = WifiVm()
    assert lm.read_wifi(vm, 1000) == {"A": {"interfaces": ["Wi-Fi"], "ssid": "CORP", "bssid": "3c:37:86:aa:bb:cc",
                                            "signal_dbm": -72.0, "weak": True}}
    assert {t for _, t in vm.calls} == {1000}


def test_reading_the_past_wifi_never_raises():
    class Broken:
        def query(self, expr, time=None):
            raise OSError("base indisponible")
    assert lm.read_wifi(Broken(), 1000) == {}

    class Junk:
        def query(self, expr, time=None):
            return [{"metric": {}}, {"value": "x"}, {"metric": {"client": "A", "interface": "W", "type": "wifi"},
                                                      "value": [time, "NaN"]}]
    assert lm.read_wifi(Junk(), 1000) == {"A": {"interfaces": ["W"], "ssid": None, "bssid": None,
                                                "signal_dbm": None, "weak": False}}


def test_a_probe_that_roamed_within_two_minutes_shows_its_worst_signal_whatever_the_order():
    """Changement de borne dans la fenêtre : deux séries (BSSID différents) pour la même interface."""
    def vm(order):
        class Vm:
            def query(self, expr, time=None):
                if "interface_info" in expr:
                    return [{"metric": {"client": "A", "interface": "Wi-Fi", "type": "wifi"}, "value": [time, "1"]}]
                rows = [{"metric": {"client": "A", "interface": "Wi-Fi", "ssid": "CORP", "bssid": b}, "value": [time, v]}
                        for b, v in (("aa:aa:aa:aa:aa:aa", "-80"), ("bb:bb:bb:bb:bb:bb", "-50"))]
                return rows[::order]
        return Vm()
    for order in (1, -1):
        assert lm.read_wifi(vm(order), 1000)["A"]["signal_dbm"] == -80.0
