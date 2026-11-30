"""Tests de propriétés (hypothesis) sur la génération des flux : validate_group, generate_client_config_mesh,
st_flow_catalog.expected_flows / nat_pairs et st_capacity.measure.

Des configurations aléatoires mais VALIDES (2 à 8 sondes, IP fixes et dynamiques, BEHIND_NAT, PAUSED, OVERRIDE_DST_NODE_IP,
1 à 3 mesh groups MESH / HUB_SPOKE / DUAL_HUB, DISABLED, INCLUDE_ONLY / EXCLUDED, profils, plages de ports par sonde) sont
comparées à un modèle indépendant, écrit à partir de la règle (et non du code) : qui mesure qui, avec quels paramètres, sur
quel port. Graine fixe (derandomize), chaque test sous 60 s. Ignoré si hypothesis ou les dépendances de SYNTRAF manquent.
"""
import copy
import itertools
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
hypothesis = pytest.importorskip("hypothesis", reason="hypothesis absent")
from hypothesis import HealthCheck, given, settings, strategies as st  # noqa: E402

try:
    from lib import st_conf_validation as v  # noqa: E402
except (ImportError, SystemExit):
    pytest.skip("dépendances de SYNTRAF absentes (lancer dans l'image du lab)", allow_module_level=True)
from lib import st_addresses, st_capacity, st_flow_catalog, st_topology  # noqa: E402

PROPS = settings(max_examples=500, derandomize=True, deadline=None, print_blob=True,
                 suppress_health_check=list(HealthCheck))
DYNAMIC = "0.0.0.0"
WIDE = "15000-15100"


@pytest.fixture(autouse=True, scope="module")
def _isolated():
    """Journaux muets (des centaines d'avertissements par exemple) et mémoire des adresses apprises vide."""
    old_store = st_addresses.LEARNED
    st_addresses.LEARNED = st_addresses.Learned()
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)
    st_addresses.LEARNED = old_store


# ---------------------------------------------------------------------------------------------- générateurs

FRAGMENTS = ("AAAA", "BBBB", "CCCC", "DDDD")
# Des identifiants avec « _ » (autorisé : A-Za-z0-9_-) : deux (groupe, sonde, sonde) distincts peuvent s'écrire pareil
PROBE_NAMES = FRAGMENTS + tuple(f"{a}_{b}" for a, b in itertools.permutations(FRAGMENTS, 2)) + ("NODE_A", "NODE_B")
GROUP_NAMES = ("GRP1", "GRP2", "GRP3") + tuple(f"GRP1_{f}" for f in FRAGMENTS) + tuple(
    f"GRP1_{a}_{b}" for a, b in itertools.permutations(FRAGMENTS, 2))


@st.composite
def group_params(draw, profile_uid=None):
    """Paramètres d'un mesh group : deux sur trois de PACKET_SIZE / BANDWIDTH / PACKET_PER_SECOND."""
    p = {"DSCP": draw(st.sampled_from(("0", "10", "46"))), "INTERVAL": draw(st.sampled_from(("1", "2", "5", "1.5")))}
    shape = draw(st.sampled_from(("size_bw", "size_pps", "bw_pps")))
    size = draw(st.sampled_from(("64", "218", "1000")))
    bw = draw(st.sampled_from(("100K", "1M", "64K", "2M")))
    pps = draw(st.sampled_from(("50", "100", "500")))
    if shape == "size_bw":
        p.update(PACKET_SIZE=size, BANDWIDTH=bw)
    elif shape == "size_pps":
        p.update(PACKET_SIZE=size, PACKET_PER_SECOND=pps)
    else:
        p.update(BANDWIDTH="1M", PACKET_PER_SECOND=pps)
    if profile_uid:
        p["IPERF3_PROFILE"] = profile_uid
    return p


@st.composite
def configs(draw, min_probes=2, max_probes=8, narrow=False):
    n = draw(st.integers(min_probes, max_probes))
    uids = draw(st.lists(st.sampled_from(PROBE_NAMES), min_size=n, max_size=n, unique=True))
    group_uids = draw(st.lists(st.sampled_from(GROUP_NAMES), min_size=1, max_size=3, unique=True))
    profiles = []
    for i in range(draw(st.integers(0, 2))):
        prof = {"UID": f"PROFILE{i}"}
        prof.update(draw(st.sampled_from(({"BANDWIDTH": "500K"}, {"DSCP": "26"}, {"INTERVAL": "3"},
                                          {"PACKET_SIZE": "500", "DSCP": "34"}, {}))))
        profiles.append(prof)
    members = {g: [] for g in group_uids}
    clients = []
    for i, uid in enumerate(uids):
        joined = [g for g in group_uids if draw(st.booleans())]
        for g in joined:
            members[g].append(uid)
        c = {"UID": uid, "IP_ADDRESS": DYNAMIC if draw(st.integers(0, 5)) == 0 else f"10.0.0.{i + 1}",
             "MESH_GROUP_UID_LIST": joined}
        nat = draw(st.sampled_from((None, None, False, True)))
        if nat is not None:
            c["BEHIND_NAT"] = nat
        paused = draw(st.sampled_from((None, None, None, False, True)))
        if paused is not None:
            c["PAUSED"] = paused
        others = [u for u in uids if u != uid]
        if others and draw(st.integers(0, 3)) == 0:
            c["OVERRIDE_DST_NODE_IP"] = {u: f"192.0.2.{j + 1}" for j, u in enumerate(others) if draw(st.booleans())}
        if draw(st.integers(0, 4)) == 0:
            low = draw(st.integers(20000, 20050))
            c["MESH_LISTENERS_PORT_RANGE"] = f"{low}-{low + draw(st.integers(8, 60))}"
        if others and draw(st.integers(0, 5)) == 0:
            c["INCLUDE_ONLY_CLIENT_UID"] = {g: draw(st.lists(st.sampled_from(others), max_size=3, unique=True))
                                            for g in group_uids if draw(st.booleans())}
        if others and draw(st.integers(0, 4)) == 0:
            c["EXCLUDED_CLIENT_UID"] = {g: draw(st.lists(st.sampled_from(others), max_size=3, unique=True))
                                        for g in group_uids if draw(st.booleans())}
        clients.append(c)
    groups = []
    for g in group_uids:
        grp = {"UID": g}
        grp.update(draw(group_params(draw(st.sampled_from([None] + [p["UID"] for p in profiles])))))
        topo = draw(st.sampled_from(("MESH", "MESH", "HUB_SPOKE", "DUAL_HUB")))
        k = st_topology.HUB_COUNT[topo]
        if k and len(members[g]) >= k:
            grp["TOPOLOGY"] = topo
            grp["HUBS"] = draw(st.lists(st.sampled_from(members[g]), min_size=k, max_size=k, unique=True))
        if draw(st.integers(0, 4)) == 0:
            grp["DISABLED"] = draw(st.booleans())
        groups.append(grp)
    server_range = f"20000-{20000 + draw(st.integers(2, 12))}" if narrow else WIDE
    cfg = {"SERVER": {"MESH_LISTENERS_PORT_RANGE": server_range}, "GLOBAL": {}, "MESH_GROUP": groups,
           "SERVER_CLIENT": clients}
    if profiles:
        cfg["IPERF3_PROFILE"] = profiles
    return cfg


def validated(cfg):
    cfg = copy.deepcopy(cfg)
    assert v.validate_group(cfg, "MESH_GROUP")
    return cfg


def generate(cfg, previous=None):
    previous = {} if previous is None else previous
    out, tuples = v.generate_client_config_mesh(cfg, previous)
    assert out is previous
    return out, tuples


# -------------------------------------------------------------------------------------------- modèle (la règle)

def _include_only(c, g):
    return (c.get("INCLUDE_ONLY_CLIENT_UID") or {}).get(g)


def kept_pairs(cfg):
    """{(groupe, frozenset({a, b}))} : paires qui doivent se mesurer, selon la règle et pas selon le code.
    Groupe actif ; sondes membres et non en pause ; topologie ; INCLUDE_ONLY (si l'une des deux le fixe pour CE groupe,
    l'autre doit figurer dans sa liste ; sinon EXCLUDED_CLIENT_UID retire la paire)."""
    out = set()
    for grp in cfg["MESH_GROUP"]:
        g = grp["UID"]
        if grp.get("DISABLED") is True:
            continue
        members = [c for c in cfg["SERVER_CLIENT"] if g in c["MESH_GROUP_UID_LIST"] and c.get("PAUSED") is not True]
        for a, b in itertools.combinations(members, 2):
            if not st_topology.allows(grp, a["UID"], b["UID"]):
                continue
            ia, ib = _include_only(a, g), _include_only(b, g)
            if ia is not None or ib is not None:
                if b["UID"] not in (ia or []) and a["UID"] not in (ib or []):
                    continue
            elif (b["UID"] in (a.get("EXCLUDED_CLIENT_UID") or {}).get(g, [])
                  or a["UID"] in (b.get("EXCLUDED_CLIENT_UID") or {}).get(g, [])):
                continue
            out.add((g, frozenset((a["UID"], b["UID"]))))
    return out


def by_uid(cfg):
    return {c["UID"]: c for c in cfg["SERVER_CLIENT"]}


def nat(c):
    return bool(c.get("BEHIND_NAT"))


def model_flows(cfg):
    """{(groupe, émetteur, récepteur)} mesurés : deux sens par paire, sauf si les deux sondes sont derrière un NAT."""
    clients = by_uid(cfg)
    out = set()
    for g, pair in kept_pairs(cfg):
        a, b = sorted(pair)
        if nat(clients[a]) and nat(clients[b]):
            continue
        out |= {(g, a, b), (g, b, a)}
    return out


def listeners_of(generated):
    return {(e["MESH_GROUP"], uid, e["UID_CLIENT"]): e for uid, node in generated.items()
            for e in (node.get("LISTENERS") or {}).values()}


def connectors_of(generated):
    return {(e["MESH_GROUP"], e["UID_CLIENT"], e["UID_SERVER"]): e for node in generated.values()
            for e in (node.get("CONNECTORS") or {}).values()}


def all_listeners(generated):
    return [(uid, e) for uid, node in generated.items() for e in (node.get("LISTENERS") or {}).values()]


def all_connectors(generated):
    return [(uid, e) for uid, node in generated.items() for e in (node.get("CONNECTORS") or {}).values()]


def port_range(cfg, uid):
    text = by_uid(cfg)[uid].get("MESH_LISTENERS_PORT_RANGE") or cfg["SERVER"]["MESH_LISTENERS_PORT_RANGE"]
    low, high = (int(p) for p in text.split("-"))
    return low, high


# ---------------------------------------------------------------------------------------------- propriétés

@PROPS
@given(configs())
def test_flows_match_the_rule(raw):
    cfg = validated(raw)
    generated, _ = generate(cfg)
    clients = by_uid(cfg)
    listeners, connectors = listeners_of(generated), connectors_of(generated)

    # listeners : un par (groupe, récepteur, émetteur) dont le récepteur n'est pas derrière un NAT
    want_listeners, want_connectors = set(), {}
    for g, pair in kept_pairs(cfg):
        for x, y in itertools.permutations(sorted(pair), 2):
            if nat(clients[x]) and nat(clients[y]):
                continue
            if not nat(clients[y]):
                want_listeners.add((g, y, x))
                want_connectors[(g, x, y)] = nat(clients[x])  # BIDIR quand l'émetteur est derrière un NAT
    assert set(listeners) == want_listeners
    assert {k: e["BIDIR"] for k, e in connectors.items()} == want_connectors
    # rien pour une sonde en pause, un groupe désactivé ou une sonde hors du groupe
    for uid, node in generated.items():
        assert uid in clients  # aucune sonde fantôme
        if clients[uid].get("PAUSED") is True:
            assert not node.get("LISTENERS") and not node.get("CONNECTORS")
    # aucune paire NAT <-> NAT, aucune sonde derrière un NAT n'écoute
    for (g, uid, sender), _ in listeners.items():
        assert not nat(clients[uid])
    # chaque sonde déclarée figure dans le résultat, vide au besoin
    assert set(generated) == set(clients)


@PROPS
@given(configs())
def test_connectors_point_to_an_existing_listener_with_the_same_parameters(raw):
    cfg = validated(raw)
    generated, _ = generate(cfg)
    clients, groups = by_uid(cfg), {g["UID"]: g for g in cfg["MESH_GROUP"]}
    listeners = listeners_of(generated)
    for uid, c in all_connectors(generated):
        grp = groups[c["MESH_GROUP"]]
        assert c["UID_CLIENT"] == uid and c["UID_SERVER"] != uid  # jamais vers soi-même
        peer = listeners[(c["MESH_GROUP"], c["UID_SERVER"], uid)]  # KeyError : connecteur sans écouteur
        assert peer["PORT"] == c["PORT"]
        assert peer["DSCP"] == c["DSCP"] == grp["DSCP"]
        assert peer["PACKET_SIZE"] == c["PACKET_SIZE"] == grp["PACKET_SIZE"]
        assert peer["INTERVAL"] == c["INTERVAL"] == grp["INTERVAL"]
        assert c["BANDWIDTH"] == grp["BANDWIDTH"] and c["PACKET_PACING"] == grp["PACKET_PACING"]
        forced = (clients[uid].get("OVERRIDE_DST_NODE_IP") or {}).get(c["UID_SERVER"])
        assert c["DESTINATION_ADDRESS"] == (forced or clients[c["UID_SERVER"]]["IP_ADDRESS"])
        assert peer["BIND_ADDRESS"] == clients[c["UID_SERVER"]]["IP_ADDRESS"]
    # et chaque écouteur est joint par un connecteur de son émetteur (direct ou, derrière un NAT, bidirectionnel)
    connectors = connectors_of(generated)
    for uid, e in all_listeners(generated):
        c = connectors[(e["MESH_GROUP"], e["UID_CLIENT"], uid)]
        assert c["PORT"] == e["PORT"]


@PROPS
@given(configs())
def test_ports_are_unique_per_probe_and_inside_its_range(raw):
    cfg = validated(raw)
    generated, _ = generate(cfg)
    for uid, node in generated.items():
        low, high = port_range(cfg, uid)
        ports = [e["PORT"] for e in (node.get("LISTENERS") or {}).values()]
        assert len(ports) == len(set(ports)), (uid, ports)
        assert all(low < p <= high for p in ports), (uid, ports, low, high)


@PROPS
@given(configs())
def test_catalog_expected_flows_are_exactly_the_generated_flows(raw):
    cfg = validated(raw)
    generated, _ = generate(cfg)
    clients, groups = by_uid(cfg), {g["UID"]: g for g in cfg["MESH_GROUP"]}
    flows = st_flow_catalog.expected_flows(cfg, generated)
    assert {(f["MESH_GROUP"], f["CLIENT"], f["SERVER"]) for f in flows} == model_flows(cfg)
    assert len({(f["MESH_GROUP"], f["UID"]) for f in flows}) == len(flows)
    for f in flows:
        grp = groups[f["MESH_GROUP"]]
        assert f["UID"] == f"{f['CLIENT']}__TO__{f['SERVER']}__ON__DSCP{grp['DSCP']}"
        assert f["TOPOLOGY"] == st_topology.topology(grp)
        if f["TOPOLOGY"] == "MESH":
            assert f["CLIENT_ROLE"] == f["SERVER_ROLE"] == "member"
        else:
            hubs = set(st_topology.hubs(grp))
            assert (f["CLIENT_ROLE"] == "hub") == (f["CLIENT"] in hubs)
            assert (f["SERVER_ROLE"] == "hub") == (f["SERVER"] in hubs)
    # paires NAT <-> NAT : celles des sondes actives d'un groupe actif, toutes deux derrière un NAT, sans flux
    pairs = st_flow_catalog.nat_pairs(cfg)
    flow_keys = {(f["MESH_GROUP"], f["CLIENT"], f["SERVER"]) for f in flows}
    assert not [p for p in pairs if (p["MESH_GROUP"], p["CLIENT"], p["SERVER"]) in flow_keys]
    want = set()
    for g, pair in kept_pairs(cfg):
        a, b = sorted(pair)
        if nat(clients[a]) and nat(clients[b]):
            want |= {(g, a, b), (g, b, a)}
    assert {(p["MESH_GROUP"], p["CLIENT"], p["SERVER"]) for p in pairs} == want


@PROPS
@given(configs())
def test_generation_is_deterministic_and_leaves_its_input_alone(raw):
    cfg = validated(raw)
    snapshot = copy.deepcopy(cfg)
    first, tuples = generate(cfg)
    assert cfg == snapshot  # la configuration d'entrée n'est pas modifiée par la génération
    second, tuples2 = generate(copy.deepcopy(cfg))
    assert first == second and tuples == tuples2
    # le même appel sans configuration précédente, deux fois de suite, donne la même chose
    again, _ = v.generate_client_config_mesh(copy.deepcopy(cfg), {})
    assert again == first
    # validate_group est déterministe et le groupe validé redonne le même résultat une fois recalculé
    assert validated(raw) == cfg


@PROPS
@given(configs())
def test_regenerating_keeps_every_port(raw):
    cfg = validated(raw)
    generated, _ = generate(cfg)
    before = copy.deepcopy(generated)
    again, _ = generate(cfg, generated)
    assert again == before


@PROPS
@given(configs(), st.data())
def test_changing_another_probe_keeps_the_ports_of_unrelated_flows(raw, data):
    cfg = validated(raw)
    first, _ = generate(cfg)
    ports = {k: e["PORT"] for k, e in listeners_of(first).items()}
    changed = copy.deepcopy(cfg)
    uid = data.draw(st.sampled_from([c["UID"] for c in changed["SERVER_CLIENT"]]))
    action = data.draw(st.sampled_from(("remove", "pause", "add")))
    if action == "remove":
        changed["SERVER_CLIENT"] = [c for c in changed["SERVER_CLIENT"] if c["UID"] != uid]
        for c in changed["SERVER_CLIENT"]:  # plus de référence à la sonde retirée
            c["OVERRIDE_DST_NODE_IP"] = {u: ip for u, ip in (c.get("OVERRIDE_DST_NODE_IP") or {}).items() if u != uid}
        for grp in changed["MESH_GROUP"]:
            if uid in grp.get("HUBS", []):
                return  # le groupe n'aurait plus son hub : configuration invalide
    elif action == "pause":
        by_uid(changed)[uid]["PAUSED"] = True
    else:
        unused = [n for n in PROBE_NAMES if n not in by_uid(changed)]
        if not unused:
            return
        changed["SERVER_CLIENT"].append({"UID": unused[0], "IP_ADDRESS": "10.0.9.9",
                                         "MESH_GROUP_UID_LIST": [g["UID"] for g in changed["MESH_GROUP"]]})
    previous = copy.deepcopy(first)  # la webui (_commit) régénère sur une copie de l'état courant, sonde retirée comprise
    changed = validated(changed)
    second, _ = generate(changed, previous)
    assert set(second) == set(by_uid(changed))  # pas d'entrée pour une sonde retirée
    fresh, _ = generate(changed)
    assert st_capacity.measure(second)["total_flows"] == st_capacity.measure(fresh)["total_flows"]
    for key, port in listeners_of(second).items():
        g, listening, sending = key
        if uid in (listening, sending) and action != "add":
            continue
        if key in ports:
            assert port["PORT"] == ports[key], (key, ports[key], port["PORT"])


@PROPS
@given(configs(max_probes=5))
def test_capacity_counts_what_is_generated(raw):
    cfg = validated(raw)
    generated, _ = generate(cfg)
    measured = st_capacity.measure(generated)
    assert measured["total_flows"] == sum(len(n.get("CONNECTORS") or {}) for n in generated.values())
    for uid, node in generated.items():
        entry = measured["clients"][uid]
        assert entry["connectors"] == len(node.get("CONNECTORS") or {})
        assert entry["listeners"] == len(node.get("LISTENERS") or {})
        assert entry["kbps_out"] >= 0
    assert measured["points_per_s"] >= 0


@PROPS
@given(configs())
def test_validate_group_derives_consistent_parameters(raw):
    cfg = validated(raw)
    for grp in cfg["MESH_GROUP"]:
        assert int(grp["PACKET_PER_SECOND"]) >= 1
        assert grp["PACKET_PACING"] == int(1_000_000 / int(grp["PACKET_PER_SECOND"]))
        assert v.validate_dscp(grp["DSCP"]) and v.validate_packet_size(grp["PACKET_SIZE"])
        assert v.validate_interval(grp["INTERVAL"]) and v.validate_bandwidth(grp["BANDWIDTH"]) > 0


def needed_ports(cfg):
    """Écouteurs que chaque sonde doit ouvrir selon la règle : un par (groupe, émetteur) joignable."""
    need = {}
    for g, listening, _sender in {(g, y, x) for g, x, y in model_flows(cfg)}:
        need[listening] = need.get(listening, 0) + 1
    return need


@PROPS
@given(configs(narrow=True), st.data())
def test_port_range_is_exhausted_only_when_it_really_is_too_small(raw, data):
    """Plage étroite : si chaque sonde a assez de ports (la borne basse n'est jamais attribuée), la génération réussit,
    même juste après une autre configuration dont les flux disparus ont laissé leurs ports dans la précédente."""
    cfg = validated(raw)
    first = {}
    try:
        generate(cfg, first)
    except v.PortExhausted:
        return  # plage vraiment trop petite : couvert par test_exhaustion_is_reported
    # même sondes, autres appartenances et autres NAT : les flux changent presque tous
    nxt = copy.deepcopy(cfg)
    for grp in nxt["MESH_GROUP"]:
        grp.pop("TOPOLOGY", None), grp.pop("HUBS", None)
    for c in nxt["SERVER_CLIENT"]:
        c["MESH_GROUP_UID_LIST"] = [g["UID"] for g in nxt["MESH_GROUP"] if data.draw(st.booleans())]
        c["BEHIND_NAT"] = data.draw(st.booleans())
        c.pop("INCLUDE_ONLY_CLIENT_UID", None), c.pop("EXCLUDED_CLIENT_UID", None)
    nxt = validated(nxt)
    fits = all(count <= port_range(nxt, uid)[1] - port_range(nxt, uid)[0] for uid, count in needed_ports(nxt).items())
    try:
        generate(nxt, copy.deepcopy(first))
    except v.PortExhausted as exc:
        assert not fits, f"{exc} although {needed_ports(nxt)} fit in the ranges"
    else:
        assert all(low < e["PORT"] <= high for uid, e in all_listeners(generate(nxt, copy.deepcopy(first))[0])
                   for low, high in [port_range(nxt, uid)])


@PROPS
@given(configs(max_probes=5))
def test_an_unchanged_configuration_never_breaks_a_capacity_limit(raw):
    cfg = validated(raw)
    generated, _ = generate(cfg)
    m = st_capacity.measure(generated)
    tight = {"MAX_FLOWS_PER_CLIENT": 1, "MAX_TOTAL_FLOWS": 1, "FLOW_ALERT_ADDED": 1, "FLOW_ALERT_RATIO": 1.0}
    verdict = st_capacity.assess(m, st_capacity.measure(copy.deepcopy(generated)), tight)
    assert verdict["violations"] == [] and verdict["added_flows"] == 0 and not verdict["alert"]
