"""Lot 12 : défauts de la génération des flux trouvés par les tests de propriétés (test_props_generation.py).

- paires dont les UID se concatènent pareil (« _ » est permis) : la seconde était prise pour déjà faite ;
- INCLUDE_ONLY_CLIENT_UID d'un autre groupe : faisait ignorer EXCLUDED_CLIENT_UID ;
- ports : ceux des flux disparus et celui d'une sonde derrière un NAT (qui n'écoute rien) épuisaient sa plage ;
- sonde retirée : son ancienne entrée restait dans la configuration générée (et comptée dans la capacité) ;
- dictionnaire par défaut partagé entre les appels ;
- capacité : INTERVAL décimal (« 1.5 ») levait ValueError ;
- paires NAT publiées pour des sondes en pause, hors topologie ou exclues ;
- BANDWIDTH infini : OverflowError au lieu d'un refus.
"""
import copy
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from lib import st_conf_validation as v  # noqa: E402
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)
from lib import st_capacity, st_flow_catalog  # noqa: E402


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    from lib import st_addresses
    monkeypatch.setattr(st_addresses, "LEARNED", st_addresses.Learned())
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


def config(probes, groups=("GRP1",), ports="15000-15100", **group):
    """probes : {UID: {clés de la sonde}} ; chacune est membre de tous les groupes sauf MESH_GROUP_UID_LIST donné."""
    clients = []
    for i, (uid, extra) in enumerate(probes.items()):
        c = {"UID": uid, "IP_ADDRESS": f"10.0.0.{i + 1}", "MESH_GROUP_UID_LIST": list(groups)}
        c.update(extra)
        clients.append(c)
    cfg = {"SERVER": {"MESH_LISTENERS_PORT_RANGE": ports}, "GLOBAL": {},
           "MESH_GROUP": [dict({"UID": g, "BANDWIDTH": "100K", "DSCP": "0", "PACKET_SIZE": "218", "INTERVAL": "1"},
                               **group) for g in groups],
           "SERVER_CLIENT": clients}
    assert v.validate_group(cfg, "MESH_GROUP")
    return cfg


def flows(cfg, previous=None):
    generated, _ = v.generate_client_config_mesh(cfg, {} if previous is None else previous)
    return {(f["MESH_GROUP"], f["CLIENT"], f["SERVER"]) for f in st_flow_catalog.expected_flows(cfg, generated)}


def test_pairs_whose_names_concatenate_alike_are_all_measured():
    # groupe_AAAA_DDDD_AAAA : (AAAA, DDDD_AAAA) et (AAAA_DDDD, AAAA) donnaient la même clé, la seconde paire disparaissait
    cfg = config({"AAAA": {}, "DDDD_AAAA": {}, "AAAA_DDDD": {}})
    assert len(flows(cfg)) == 6
    assert ("GRP1", "AAAA_DDDD", "AAAA") in flows(cfg)


def test_names_that_concatenate_alike_across_groups_are_all_measured():
    cfg = config({"XXXX_YYYY": {"MESH_GROUP_UID_LIST": ["GRP1"]}, "ZZZZ": {"MESH_GROUP_UID_LIST": ["GRP1", "GRP1_XXXX"]},
                  "YYYY": {"MESH_GROUP_UID_LIST": ["GRP1_XXXX"]}}, groups=("GRP1", "GRP1_XXXX"))
    assert flows(cfg) == {("GRP1", "XXXX_YYYY", "ZZZZ"), ("GRP1", "ZZZZ", "XXXX_YYYY"),
                          ("GRP1_XXXX", "YYYY", "ZZZZ"), ("GRP1_XXXX", "ZZZZ", "YYYY")}


def test_excluded_clients_apply_even_when_the_probe_restricts_another_group():
    cfg = config({"NODE_A": {"INCLUDE_ONLY_CLIENT_UID": {"GRP2": ["NODE_C"]}, "EXCLUDED_CLIENT_UID": {"GRP1": ["NODE_B"]}},
                  "NODE_B": {}, "NODE_C": {}}, groups=("GRP1", "GRP2"))
    assert not {f for f in flows(cfg) if f[0] == "GRP1" and {"NODE_A", "NODE_B"} == set(f[1:])}
    cfg = config({"NODE_A": {"INCLUDE_ONLY_CLIENT_UID": {}}, "NODE_B": {"EXCLUDED_CLIENT_UID": {"GRP1": ["NODE_A"]}}})
    assert flows(cfg) == set()  # une liste vide n'est pas une restriction : l'exclusion de NODE_B reste appliquée
    # inchangé : la liste INCLUDE_ONLY du groupe lui-même restreint, et l'autre sonde n'a pas à la reprendre
    cfg = config({"NODE_A": {"INCLUDE_ONLY_CLIENT_UID": {"GRP1": ["NODE_B"]}}, "NODE_B": {}, "NODE_C": {}})
    assert flows(cfg) == {("GRP1", "NODE_A", "NODE_B"), ("GRP1", "NODE_B", "NODE_A"),
                          ("GRP1", "NODE_B", "NODE_C"), ("GRP1", "NODE_C", "NODE_B")}  # seule A-C est écartée


def test_ports_of_vanished_flows_do_not_exhaust_the_range():
    # NODE_X a 2 ports (11 et 12 ; la borne basse n'est jamais attribuée) : ses pairs sont remplacés par deux autres
    probes = {"NODE_X": {"MESH_LISTENERS_PORT_RANGE": "10-12"}, "NODE_A": {}, "NODE_B": {}}
    previous = {}
    v.generate_client_config_mesh(config(probes), previous)
    swapped = {"NODE_X": probes["NODE_X"], "NODE_C": {}, "NODE_D": {}}
    generated, _ = v.generate_client_config_mesh(config(swapped), previous)
    assert sorted(e["PORT"] for e in generated["NODE_X"]["LISTENERS"].values()) == [11, 12]


def test_ports_of_flows_that_stay_are_kept_and_new_ones_avoid_the_vanished():
    previous = {}
    v.generate_client_config_mesh(config({"NODE_X": {}, "NODE_A": {}, "NODE_B": {}}), previous)
    kept = {e["UID_CLIENT"]: e["PORT"] for e in previous["NODE_X"]["LISTENERS"].values()}
    cfg = config({"NODE_X": {}, "NODE_A": {}, "NODE_C": {}})  # NODE_B part, NODE_C arrive
    generated, _ = v.generate_client_config_mesh(cfg, previous)
    now = {e["UID_CLIENT"]: e["PORT"] for e in generated["NODE_X"]["LISTENERS"].values()}
    assert now["NODE_A"] == kept["NODE_A"]
    assert now["NODE_C"] not in kept.values()  # le port de NODE_B n'est pas repris sans nécessité


def test_a_probe_behind_a_nat_uses_no_port():
    cfg = config({"NODE_N": {"BEHIND_NAT": True, "MESH_LISTENERS_PORT_RANGE": "10-11"}, "NODE_A": {}, "NODE_B": {}})
    generated, _ = v.generate_client_config_mesh(cfg, {})  # PortExhausted : un port pris par pair pour une sonde muette
    assert not generated["NODE_N"]["LISTENERS"] and len(generated["NODE_N"]["CONNECTORS"]) == 2


def test_a_removed_probe_leaves_no_entry_in_the_generated_config():
    previous = {}
    v.generate_client_config_mesh(config({"NODE_A": {}, "NODE_B": {}, "NODE_C": {}}), previous)
    assert st_capacity.measure(previous)["total_flows"] == 6
    generated, _ = v.generate_client_config_mesh(config({"NODE_A": {}, "NODE_B": {}}), previous)
    assert set(generated) == {"NODE_A", "NODE_B"}
    assert st_capacity.measure(generated)["total_flows"] == 2


def test_the_default_generated_dict_is_not_shared_between_calls():
    v.generate_client_config_mesh(config({"NODE_A": {}, "NODE_B": {}}))
    generated, _ = v.generate_client_config_mesh(config({"NODE_C": {}, "NODE_D": {}}))
    assert set(generated) == {"NODE_C", "NODE_D"}


def test_capacity_accepts_a_decimal_interval():
    cfg = config({"NODE_A": {}, "NODE_B": {}}, INTERVAL="1.5")
    generated, _ = v.generate_client_config_mesh(cfg, {})
    measured = st_capacity.measure(generated)  # ValueError: invalid literal for int() with base 10: '1.5'
    assert measured["total_flows"] == 2 and measured["points_per_s"] == pytest.approx(1.3, abs=0.05)
    assert st_capacity.measure({"A": {"CONNECTORS": {"c": {"INTERVAL": "2"}}}})["points_per_s"] == 0.5


def test_nat_pairs_only_lists_pairs_that_would_be_measured():
    nat = {"BEHIND_NAT": True}
    both = config({"NODE_A": nat, "NODE_B": nat, "NODE_C": {}})
    assert {(p["CLIENT"], p["SERVER"]) for p in st_flow_catalog.nat_pairs(both)} == {("NODE_A", "NODE_B"),
                                                                                     ("NODE_B", "NODE_A")}
    paused = config({"NODE_A": nat, "NODE_B": dict(nat, PAUSED=True), "NODE_C": {}})
    assert st_flow_catalog.nat_pairs(paused) == []
    excluded = config({"NODE_A": dict(nat, EXCLUDED_CLIENT_UID={"GRP1": ["NODE_B"]}), "NODE_B": nat, "NODE_C": {}})
    assert st_flow_catalog.nat_pairs(excluded) == []
    spokes = config({"NODE_A": nat, "NODE_B": nat, "NODE_C": {}}, TOPOLOGY="HUB_SPOKE", HUBS=["NODE_C"])
    assert st_flow_catalog.nat_pairs(spokes) == []  # deux satellites ne se mesurent jamais, NAT ou non
    nat_hub = config({"NODE_A": nat, "NODE_B": nat, "NODE_C": {}}, TOPOLOGY="HUB_SPOKE", HUBS=["NODE_A"])
    assert {(p["CLIENT"], p["SERVER"]) for p in st_flow_catalog.nat_pairs(nat_hub)} == {("NODE_A", "NODE_B"),
                                                                                       ("NODE_B", "NODE_A")}


@pytest.mark.parametrize("bandwidth", ["inf", "1e999", "1e308M"])
def test_an_infinite_bandwidth_is_refused_like_any_invalid_value(bandwidth):
    assert v.validate_bandwidth(bandwidth) == -1
    cfg = {"MESH_GROUP": [{"UID": "GRP1", "BANDWIDTH": bandwidth, "PACKET_SIZE": "218", "DSCP": "0", "INTERVAL": "1"}]}
    assert v.validate_group(copy.deepcopy(cfg), "MESH_GROUP")  # valeur par défaut appliquée, plus d'OverflowError
    assert v.validate_group(cfg, "MESH_GROUP") and cfg["MESH_GROUP"][0]["BANDWIDTH"] == "100k"
